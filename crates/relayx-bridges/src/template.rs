//! Fast `${field}` / `${payload.nested.path}` template rendering for data bridges.

use crate::types::BridgeMessage;
use serde_json::Value;

/// Render `${key}` and `${payload.a.b}` placeholders using a `BridgeMessage`.
pub fn render_message_template(tpl: &str, msg: &BridgeMessage) -> String {
    if !tpl.contains("${") {
        return tpl.to_string();
    }
    let ctx = msg.to_template_value();
    render_value_template(tpl, &ctx)
}

/// Render `${key}` and `${nested.path}` placeholders against a JSON `Value`.
pub fn render_value_template(tpl: &str, data: &Value) -> String {
    let mut out = String::with_capacity(tpl.len());
    let bytes = tpl.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = tpl[i + 2..].find('}') {
                let path = &tpl[i + 2..i + 2 + rel_end];
                if let Some(val) = lookup_path(data, path) {
                    match val {
                        Value::String(s) => out.push_str(s),
                        Value::Null => {}
                        other => out.push_str(&other.to_string()),
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        if let Some(ch) = tpl[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Resolve a dotted JSON path (e.g. `payload.sensor.temp`) against `root`.
pub fn lookup_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(obj) = root.as_object() {
        if let Some(v) = obj.get(path) {
            return Some(v);
        }
    }
    let mut cur = root;
    for seg in path.split('.') {
        match cur {
            Value::Object(m) => cur = m.get(seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}
