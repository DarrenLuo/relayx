//! Transformation operation execution engine and JSON path mutation helpers.

use super::{CompiledTransformRule, TransformMessage, TransformOperation};
use crate::schema::{SchemaType, SchemaValidationManager};
use crate::sql::{evaluate_sql, render_template, EvalContext};
use base64::Engine as _;
use serde_json::{Map, Value};

struct TransformState {
    msg: TransformMessage,
    working_json: Option<Value>,
    json_dirty: bool,
}

pub(super) fn apply_operations(
    compiled: &CompiledTransformRule,
    input: &TransformMessage,
    schemas: Option<&SchemaValidationManager>,
) -> Result<TransformMessage, String> {
    let mut st = TransformState {
        msg: input.clone(),
        working_json: None,
        json_dirty: false,
    };

    for (idx, op) in compiled.rule.operations.iter().enumerate() {
        apply_single_op(&mut st, compiled, idx, op, schemas)?;
    }

    flush_dirty_json(&mut st)?;
    Ok(st.msg)
}

fn flush_dirty_json(st: &mut TransformState) -> Result<(), String> {
    if st.json_dirty {
        let doc = st.working_json.as_ref().expect("dirty JSON has a document");
        st.msg.payload = serde_json::to_vec(doc).map_err(|e| format!("json encode failed: {e}"))?;
        st.json_dirty = false;
    }
    Ok(())
}

fn apply_single_op(
    st: &mut TransformState,
    compiled: &CompiledTransformRule,
    idx: usize,
    op: &TransformOperation,
    schemas: Option<&SchemaValidationManager>,
) -> Result<(), String> {
    match op {
        TransformOperation::DecodeJson
        | TransformOperation::DecodeSchema { .. }
        | TransformOperation::DecodeProtobuf { .. }
        | TransformOperation::DecodeAvro { .. }
        | TransformOperation::EncodeJson
        | TransformOperation::SetJsonField { .. }
        | TransformOperation::CopyField { .. }
        | TransformOperation::RemoveJsonField { .. }
        | TransformOperation::RenameJsonField { .. } => apply_json_op(st, op, schemas),
        TransformOperation::SetPayload { .. }
        | TransformOperation::Base64EncodePayload
        | TransformOperation::Base64DecodePayload
        | TransformOperation::SqlSelect { .. } => apply_payload_op(st, compiled, idx, op),
        TransformOperation::RewriteTopic { .. }
        | TransformOperation::SetQos { .. }
        | TransformOperation::SetRetain { .. }
        | TransformOperation::SetContentType { .. }
        | TransformOperation::SetUserProperty { .. }
        | TransformOperation::RemoveUserProperty { .. } => apply_metadata_op(st, op),
    }
}

fn apply_json_op(
    st: &mut TransformState,
    op: &TransformOperation,
    schemas: Option<&SchemaValidationManager>,
) -> Result<(), String> {
    match op {
        TransformOperation::DecodeJson => {
            flush_dirty_json(st)?;
            let parsed: Value = serde_json::from_slice(&st.msg.payload)
                .map_err(|e| format!("json decode failed: {}", e))?;
            st.working_json = Some(parsed);
        }
        TransformOperation::DecodeSchema {
            schema_name,
            message_type,
        } => {
            decode_with_registry(st, schemas, schema_name, None, message_type.as_deref())?;
        }
        TransformOperation::DecodeProtobuf {
            schema,
            message_type,
        } => {
            decode_with_registry(
                st,
                schemas,
                schema,
                Some(SchemaType::Protobuf),
                message_type.as_deref(),
            )?;
        }
        TransformOperation::DecodeAvro { schema } => {
            decode_with_registry(st, schemas, schema, Some(SchemaType::Avro), None)?;
        }
        TransformOperation::EncodeJson => {
            let val = match &st.working_json {
                Some(v) => v.clone(),
                None => serde_json::from_slice::<Value>(&st.msg.payload)
                    .map_err(|e| format!("no JSON document to encode: {}", e))?,
            };
            st.msg.payload =
                serde_json::to_vec(&val).map_err(|e| format!("json encode failed: {}", e))?;
            st.json_dirty = false;
        }
        TransformOperation::SetJsonField { path, value } => {
            let ctx = build_template_context(&st.msg, st.working_json.as_ref());
            let rendered_val = render_json_value(value, &ctx);
            let doc = ensure_json_object(&mut st.working_json, &st.msg.payload)?;
            set_json_path(doc, path, rendered_val)?;
            st.json_dirty = true;
        }
        TransformOperation::CopyField { from, to } => {
            let doc = ensure_json_object(&mut st.working_json, &st.msg.payload)?;
            if let Some(val) = get_json_path(doc, from).cloned() {
                set_json_path(doc, to, val)?;
                st.json_dirty = true;
            }
        }
        TransformOperation::RemoveJsonField { path } => {
            let doc = ensure_json_object(&mut st.working_json, &st.msg.payload)?;
            remove_json_path(doc, path);
            st.json_dirty = true;
        }
        TransformOperation::RenameJsonField { from, to } => {
            let doc = ensure_json_object(&mut st.working_json, &st.msg.payload)?;
            if let Some(val) = remove_json_path(doc, from) {
                set_json_path(doc, to, val)?;
                st.json_dirty = true;
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_payload_op(
    st: &mut TransformState,
    compiled: &CompiledTransformRule,
    idx: usize,
    op: &TransformOperation,
) -> Result<(), String> {
    match op {
        TransformOperation::SetPayload { template } => {
            let ctx = build_template_context(&st.msg, st.working_json.as_ref());
            st.msg.payload = render_template(template, &ctx).into_bytes();
            st.working_json = None;
            st.json_dirty = false;
        }
        TransformOperation::Base64EncodePayload => {
            flush_dirty_json(st)?;
            st.msg.payload = base64::engine::general_purpose::STANDARD
                .encode(&st.msg.payload)
                .into_bytes();
            st.working_json = None;
        }
        TransformOperation::Base64DecodePayload => {
            flush_dirty_json(st)?;
            let s = std::str::from_utf8(&st.msg.payload)
                .map_err(|_| "payload is not valid UTF-8 for base64 decode".to_string())?;
            st.msg.payload = base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .map_err(|e| format!("base64 decode failed: {}", e))?;
            st.working_json = None;
        }
        TransformOperation::SqlSelect { .. } => {
            let Some(sql) = compiled.compiled_sqls.get(idx).and_then(|s| s.as_ref()) else {
                return Err("missing compiled SQL for SqlSelect operation".into());
            };
            let eval_ctx = build_sql_context(&st.msg, st.working_json.as_ref());
            let outputs = evaluate_sql(sql, &eval_ctx);
            if let Some(first) = outputs.into_iter().next() {
                st.msg.payload = serde_json::to_vec(&first)
                    .map_err(|e| format!("sql output json encode failed: {}", e))?;
                st.working_json = Some(first);
                st.json_dirty = false;
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_metadata_op(st: &mut TransformState, op: &TransformOperation) -> Result<(), String> {
    match op {
        TransformOperation::RewriteTopic { template } => {
            let ctx = build_template_context(&st.msg, st.working_json.as_ref());
            let new_topic = render_template(template, &ctx);
            if new_topic.is_empty() {
                return Err("rewritten topic cannot be empty".into());
            }
            st.msg.topic = new_topic;
        }
        TransformOperation::SetQos { qos } => st.msg.qos = (*qos).min(2),
        TransformOperation::SetRetain { retain } => st.msg.retain = *retain,
        TransformOperation::SetContentType { content_type } => {
            let ctx = build_template_context(&st.msg, st.working_json.as_ref());
            st.msg.content_type = Some(render_template(content_type, &ctx));
        }
        TransformOperation::SetUserProperty { key, value } => {
            let ctx = build_template_context(&st.msg, st.working_json.as_ref());
            let rendered = render_template(value, &ctx);
            if let Some((_, existing_v)) = st.msg.user_properties.iter_mut().find(|(k, _)| k == key)
            {
                *existing_v = rendered;
            } else {
                st.msg.user_properties.push((key.clone(), rendered));
            }
        }
        TransformOperation::RemoveUserProperty { key } => {
            st.msg.user_properties.retain(|(k, _)| k != key);
        }
        _ => {}
    }
    Ok(())
}

fn ensure_json_object<'a>(
    working: &'a mut Option<Value>,
    raw_payload: &[u8],
) -> Result<&'a mut Value, String> {
    let val = match working {
        Some(v) => v,
        None => {
            let parsed: Value = serde_json::from_slice(raw_payload)
                .map_err(|e| format!("payload is not valid JSON: {}", e))?;
            working.insert(parsed)
        }
    };
    if !val.is_object() {
        return Err("working JSON payload is not an object".into());
    }
    Ok(val)
}

fn set_json_path(root: &mut Value, path: &str, value: Value) -> Result<(), String> {
    let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Err("JSON path cannot be empty".into());
    }
    let mut cur = root;
    for seg in &segs[..segs.len() - 1] {
        let obj = cur
            .as_object_mut()
            .ok_or_else(|| format!("cannot traverse non-object at '{}'", seg))?;
        cur = obj
            .entry((*seg).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
    }
    let last = segs[segs.len() - 1];
    let obj = cur
        .as_object_mut()
        .ok_or_else(|| format!("cannot set field '{}' on non-object", last))?;
    obj.insert(last.to_string(), value);
    Ok(())
}

fn decode_with_registry(
    st: &mut TransformState,
    schemas: Option<&SchemaValidationManager>,
    schema_name: &str,
    expected_type: Option<SchemaType>,
    message_type: Option<&str>,
) -> Result<(), String> {
    let Some(mgr) = schemas else {
        return Err("schema decode requires SchemaValidationManager to be configured".into());
    };
    flush_dirty_json(st)?;
    let result = match expected_type {
        Some(ty) => mgr.decode_payload_as_type(schema_name, ty, &st.msg.payload, message_type),
        None => mgr.decode_payload(schema_name, &st.msg.payload, message_type),
    };
    let decoded = result.map_err(|errs| {
        format!(
            "schema '{}' decode failed: {}",
            schema_name,
            errs.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    st.working_json = Some(decoded);
    st.json_dirty = true;
    Ok(())
}

fn get_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    let mut cur = root;
    for seg in segs {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn remove_json_path(root: &mut Value, path: &str) -> Option<Value> {
    let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    let mut cur = root;
    for seg in &segs[..segs.len() - 1] {
        cur = cur.as_object_mut()?.get_mut(*seg)?;
    }
    cur.as_object_mut()?.remove(segs[segs.len() - 1])
}

fn render_json_value(val: &Value, ctx: &Value) -> Value {
    match val {
        Value::String(s) if s.contains("${") => Value::String(render_template(s, ctx)),
        Value::Array(arr) => Value::Array(arr.iter().map(|v| render_json_value(v, ctx)).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), render_json_value(v, ctx));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn build_template_context(msg: &TransformMessage, working_json: Option<&Value>) -> Value {
    let ts_ms = relayx_common::time::now_epoch_ms();
    let payload_val = working_json.cloned().unwrap_or_else(|| {
        serde_json::from_slice::<Value>(&msg.payload)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&msg.payload).into_owned()))
    });
    let mut m = Map::new();
    m.insert("topic".into(), Value::String(msg.topic.clone()));
    m.insert("clientid".into(), Value::String(msg.client_id.clone()));
    m.insert(
        "username".into(),
        msg.username
            .as_ref()
            .map(|u| Value::String(u.clone()))
            .unwrap_or(Value::Null),
    );
    m.insert("qos".into(), Value::Number(msg.qos.into()));
    m.insert("retain".into(), Value::Bool(msg.retain));
    m.insert("timestamp".into(), Value::Number(ts_ms.into()));
    m.insert("payload".into(), payload_val);
    if let Some(ct) = &msg.content_type {
        m.insert("content_type".into(), Value::String(ct.clone()));
    }
    Value::Object(m)
}

fn build_sql_context(msg: &TransformMessage, working_json: Option<&Value>) -> EvalContext {
    let ctx_val = build_template_context(msg, working_json);
    let fields = match ctx_val {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    EvalContext::new(msg.topic.clone(), fields)
}
