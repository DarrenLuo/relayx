//! Transformation operation execution engine and JSON path mutation helpers.

use super::{CompiledTransformRule, TransformMessage, TransformOperation};
use crate::events::parse_payload_value;
use crate::schema::{SchemaType, SchemaValidationManager};
use crate::sql::{evaluate_sql, lookup_json_path, CompiledTemplate, EvalContext};
use base64::Engine as _;
use serde_json::{Map, Value};
use std::collections::HashMap;

struct TransformState {
    msg: TransformMessage,
    working_json: Option<Value>,
    json_dirty: bool,
}

pub(super) fn apply_operations(
    compiled: &CompiledTransformRule,
    input: TransformMessage,
    schemas: Option<&SchemaValidationManager>,
) -> Result<TransformMessage, String> {
    let mut st = TransformState {
        msg: input,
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
        | TransformOperation::RenameJsonField { .. } => {
            apply_json_op(st, op, schemas, &compiled.templates[idx])
        }
        TransformOperation::SetPayload { .. }
        | TransformOperation::Base64EncodePayload
        | TransformOperation::Base64DecodePayload
        | TransformOperation::SqlSelect { .. } => apply_payload_op(st, compiled, idx, op),
        TransformOperation::RewriteTopic { .. }
        | TransformOperation::SetQos { .. }
        | TransformOperation::SetRetain { .. }
        | TransformOperation::SetContentType { .. }
        | TransformOperation::SetUserProperty { .. }
        | TransformOperation::RemoveUserProperty { .. } => {
            apply_metadata_op(st, op, &compiled.templates[idx])
        }
    }
}

fn apply_json_op(
    st: &mut TransformState,
    op: &TransformOperation,
    schemas: Option<&SchemaValidationManager>,
    templates: &OperationTemplates,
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
            if st.working_json.is_none() {
                st.working_json = Some(
                    serde_json::from_slice(&st.msg.payload)
                        .map_err(|e| format!("no JSON document to encode: {e}"))?,
                );
            }
            st.json_dirty = true;
            flush_dirty_json(st)?;
        }
        TransformOperation::SetJsonField { path, value } => {
            let doc = ensure_json_object(&mut st.working_json, &st.msg.payload)?;
            let rendered_val = if templates.contains_template {
                let ctx = TemplateContext::new(&st.msg, templates.uses_payload.then_some(&*doc));
                templates.render_json(value, &ctx)
            } else {
                value.clone()
            };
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
            st.msg.payload = compiled.templates[idx].render(template, st).into_bytes();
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
            let sql = compiled.compiled_sqls[idx].as_ref().unwrap();
            let mut eval_ctx = build_sql_context(&st.msg, st.working_json.take());
            let outputs = evaluate_sql(sql, &eval_ctx);
            if let Some(first) = outputs.into_iter().next() {
                st.msg.payload = serde_json::to_vec(&first)
                    .map_err(|e| format!("sql output json encode failed: {}", e))?;
                st.working_json = Some(first);
                st.json_dirty = false;
            } else if st.json_dirty {
                st.working_json = eval_ctx.fields.remove("payload");
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_metadata_op(
    st: &mut TransformState,
    op: &TransformOperation,
    templates: &OperationTemplates,
) -> Result<(), String> {
    match op {
        TransformOperation::RewriteTopic { template } => {
            let new_topic = templates.render(template, st);
            if new_topic.is_empty() {
                return Err("rewritten topic cannot be empty".into());
            }
            st.msg.topic = new_topic;
        }
        TransformOperation::SetQos { qos } => st.msg.qos = (*qos).min(2),
        TransformOperation::SetRetain { retain } => st.msg.retain = *retain,
        TransformOperation::SetContentType { content_type } => {
            st.msg.content_type = Some(templates.render(content_type, st));
        }
        TransformOperation::SetUserProperty { key, value } => {
            let rendered = templates.render(value, st);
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

#[derive(Default)]
pub(super) struct OperationTemplates {
    values: HashMap<String, CompiledTemplate>,
    contains_template: bool,
    uses_payload: bool,
}

impl OperationTemplates {
    pub(super) fn compile(op: &TransformOperation) -> Self {
        let mut templates = Self::default();
        match op {
            TransformOperation::SetJsonField { value, .. } => templates.collect(value),
            TransformOperation::SetPayload { template }
            | TransformOperation::RewriteTopic { template }
            | TransformOperation::SetContentType {
                content_type: template,
            }
            | TransformOperation::SetUserProperty {
                value: template, ..
            } => templates.add(template),
            _ => {}
        }
        templates
    }

    fn collect(&mut self, value: &Value) {
        match value {
            Value::String(s) => self.add(s),
            Value::Array(items) => items.iter().for_each(|v| self.collect(v)),
            Value::Object(map) => map.values().for_each(|v| self.collect(v)),
            _ => {}
        }
    }

    fn add(&mut self, s: &str) {
        let template = CompiledTemplate::new(s);
        if template.has_placeholders {
            self.contains_template = true;
            self.uses_payload |= template.uses_payload;
            self.values.insert(s.into(), template);
        }
    }

    fn render(&self, s: &str, st: &TransformState) -> String {
        if !self.contains_template {
            return s.to_owned();
        }
        let parsed;
        let payload = if !self.uses_payload {
            None
        } else if let Some(doc) = &st.working_json {
            Some(doc)
        } else {
            parsed = parse_payload_value(&st.msg.payload);
            Some(&parsed)
        };
        let ctx = TemplateContext::new(&st.msg, payload);
        self.values[s].render_with(|key| ctx.lookup(key))
    }

    fn render_json(&self, value: &Value, ctx: &TemplateContext<'_>) -> Value {
        match value {
            Value::String(s) => Value::String(match self.values.get(s) {
                Some(tpl) => tpl.render_with(|key| ctx.lookup(key)),
                None => s.clone(),
            }),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.render_json(v, ctx)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), self.render_json(v, ctx)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

struct TemplateContext<'a> {
    msg: &'a TransformMessage,
    payload: Option<&'a Value>,
    timestamp: u64,
}

impl<'a> TemplateContext<'a> {
    fn new(msg: &'a TransformMessage, payload: Option<&'a Value>) -> Self {
        Self {
            msg,
            payload,
            timestamp: relayx_common::time::now_epoch_ms(),
        }
    }

    fn lookup(&self, key: &str) -> Option<String> {
        let msg = self.msg;
        Some(match key {
            "topic" => msg.topic.clone(),
            "clientid" => msg.client_id.clone(),
            "username" => msg.username.clone().unwrap_or_default(),
            "qos" => msg.qos.to_string(),
            "retain" => msg.retain.to_string(),
            "timestamp" => self.timestamp.to_string(),
            "content_type" => msg.content_type.clone()?,
            _ => {
                let payload = self.payload?;
                let value = if key == "payload" {
                    payload
                } else {
                    lookup_json_path(payload, key.strip_prefix("payload.")?)?
                };
                match value {
                    Value::Null => String::new(),
                    Value::String(s) => s.clone(),
                    v => v.to_string(),
                }
            }
        })
    }
}

fn build_sql_context(msg: &TransformMessage, working_json: Option<Value>) -> EvalContext {
    let ts_ms = relayx_common::time::now_epoch_ms();
    let payload_val = working_json.unwrap_or_else(|| parse_payload_value(&msg.payload));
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
    EvalContext::new(msg.topic.clone(), m)
}
