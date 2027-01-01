//! Lazy per-message template evaluation for bridge sinks.

use crate::types::BridgeMessage;
use serde_json::Value;
use std::borrow::Cow;
use std::cell::OnceCell;

/// String escaping rules of the destination SQL engine.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    /// SQL single quotes escape themselves.
    Standard,
    /// TDengine additionally interprets backslash escapes.
    Tdengine,
}

/// Shared by all templates rendered for one message.
pub struct MessageRenderCtx<'a> {
    pub(crate) msg: &'a BridgeMessage,
    payload_json: OnceCell<Value>,
    payload_raw: OnceCell<Cow<'a, str>>,
}

impl<'a> MessageRenderCtx<'a> {
    /// Borrow a message without decoding its payload.
    pub fn new(msg: &'a BridgeMessage) -> Self {
        Self {
            msg,
            payload_json: OnceCell::new(),
            payload_raw: OnceCell::new(),
        }
    }

    pub(crate) fn raw(&self) -> &str {
        self.payload_raw
            .get_or_init(|| String::from_utf8_lossy(&self.msg.payload))
    }

    pub(crate) fn payload(&self) -> &Value {
        self.payload_json.get_or_init(|| {
            serde_json::from_slice(&self.msg.payload)
                .unwrap_or_else(|_| Value::String(self.raw().to_owned()))
        })
    }

    pub(crate) fn into_value(self) -> Value {
        let raw = self
            .payload_raw
            .into_inner()
            .map_or_else(|| self.msg.payload_utf8_lossy(), Cow::into_owned);
        let payload = self.payload_json.into_inner().unwrap_or_else(|| {
            serde_json::from_slice(&self.msg.payload).unwrap_or_else(|_| Value::String(raw.clone()))
        });
        self.msg.template_value(payload, raw)
    }

    fn resolve(&self, path: &str) -> Option<Cow<'_, str>> {
        let msg = self.msg;
        let mut keys = path.split('.');
        let root = keys.next().unwrap();
        let value = match root {
            "payload" => self.payload(),
            "metadata" if !msg.metadata.is_null() => &msg.metadata,
            _ if root != path => return None,
            "id" => return Some(Cow::Borrowed(&msg.id)),
            "topic" => return Some(Cow::Borrowed(&msg.topic)),
            "qos" => return Some(Cow::Owned(msg.qos.to_string())),
            "retain" => return Some(Cow::Owned(msg.retain.to_string())),
            "clientid" => return Some(Cow::Borrowed(&msg.client_id)),
            "username" => return Some(Cow::Borrowed(msg.username.as_deref().unwrap_or(""))),
            "timestamp" => return Some(Cow::Owned(msg.timestamp_ms.to_string())),
            "payload_raw" => return Some(Cow::Borrowed(self.raw())),
            _ => return None,
        };
        Some(value_text(descend(value, keys)?))
    }

    /// Render plain text, preserving unknown placeholders.
    pub fn render(&self, tpl: &str) -> String {
        interpolate(tpl, |_, path, out| {
            out.push_str(&self.resolve(path)?);
            Some(())
        })
    }

    /// Transform each substitution independently of the literal template text.
    pub fn render_with(&self, tpl: &str, encode: impl Fn(&str) -> String) -> String {
        interpolate(tpl, |_, path, out| {
            out.push_str(&encode(&self.resolve(path)?));
            Some(())
        })
    }

    /// Escape values in string literals and quote non-numeric text outside them.
    pub fn render_sql(&self, tpl: &str, dialect: SqlDialect) -> String {
        let mut quoted = false;
        interpolate(tpl, |literal, path, out| {
            let mut chars = literal.chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    '\'' if quoted && chars.next_if_eq(&'\'').is_some() => {}
                    '\'' => quoted = !quoted,
                    '\\' if quoted && dialect == SqlDialect::Tdengine => {
                        chars.next_if(|c| matches!(c, '\\' | '\''));
                    }
                    _ => {}
                }
            }
            write_sql_value(out, &self.resolve(path)?, quoted, dialect);
            Some(())
        })
    }
}

pub(crate) fn write_sql_value(out: &mut String, value: &str, quoted: bool, dialect: SqlDialect) {
    if !quoted
        && (value.parse::<i64>().is_ok()
            || value.parse::<f64>().is_ok_and(f64::is_finite)
            || ["true", "false", "null"]
                .iter()
                .any(|s| value.eq_ignore_ascii_case(s)))
    {
        out.push_str(value);
        return;
    }
    if !quoted {
        out.push('\'');
    }
    for ch in value.chars() {
        match ch {
            '\0' => continue,
            '\'' => out.push('\''),
            '\\' if dialect == SqlDialect::Tdengine => out.push('\\'),
            _ => {}
        }
        out.push(ch);
    }
    if !quoted {
        out.push('\'');
    }
}

fn interpolate(
    mut tpl: &str,
    mut emit: impl FnMut(&str, &str, &mut String) -> Option<()>,
) -> String {
    let mut out = String::with_capacity(tpl.len());
    while let Some((literal, rest)) = tpl.split_once("${") {
        let Some((path, remaining)) = rest.split_once('}') else {
            break;
        };
        out.push_str(literal);
        if emit(literal, path, &mut out).is_none() {
            out.push_str(&tpl[literal.len()..tpl.len() - remaining.len()]);
        }
        tpl = remaining;
    }
    out.push_str(tpl);
    out
}

fn value_text(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(s) => Cow::Borrowed(s),
        Value::Null => Cow::Borrowed(""),
        other => Cow::Owned(other.to_string()),
    }
}

// Limit the number of distinct INSERT statements cached per connection.
#[cfg(any(feature = "db", test))]
pub(crate) fn insert_chunk_size(remaining: usize, columns: usize, limit: usize) -> usize {
    [128, 64, 32, 16, 8, 4, 2, 1]
        .into_iter()
        .find(|&n| n <= remaining && n * columns <= limit)
        .expect("validated column count")
}

/// Render a message template.
pub fn render_message_template(tpl: &str, msg: &BridgeMessage) -> String {
    MessageRenderCtx::new(msg).render(tpl)
}

/// Render a template against a JSON value.
pub fn render_value_template(tpl: &str, data: &Value) -> String {
    interpolate(tpl, |_, path, out| {
        out.push_str(&value_text(lookup_path(data, path)?));
        Some(())
    })
}

/// Resolve a dotted JSON path (e.g. payload.sensor.temp) against root.
pub fn lookup_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    root.get(path).or_else(|| descend(root, path.split('.')))
}

fn descend<'a, 'b>(mut value: &'a Value, keys: impl Iterator<Item = &'b str>) -> Option<&'a Value> {
    for key in keys {
        value = match value {
            Value::Object(m) => m.get(key)?,
            Value::Array(arr) => arr.get(key.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_lazy_and_match_value_rendering() {
        for payload in [br#"{"v":[null,"yes"],"a.b":1}"#.to_vec(), vec![0xff, 0]] {
            let mut msg = BridgeMessage::new("a/b", payload);
            let ctx = MessageRenderCtx::new(&msg);
            assert_eq!(
                ctx.render("${topic}|${username}|${metadata}|${missing}"),
                "a/b||${metadata}|${missing}"
            );
            assert!(ctx.payload_json.get().is_none() && ctx.payload_raw.get().is_none());
            msg.metadata = serde_json::json!({"obj":{"field":3}});
            let ctx = MessageRenderCtx::new(&msg);
            for tpl in ["${payload.v.0}|${payload.v.1}|${payload.a.b}|${payload}","${payload_raw}|${username}|${id}|${qos}|${retain}|${clientid}|${timestamp}|${metadata.obj.field}|${topic.bad}|${bad"] {
                assert_eq!(ctx.render(tpl),render_value_template(tpl,&msg.to_template_value()));
            }
            assert!(ctx.payload_json.get().is_some() && ctx.payload_raw.get().is_some());
            assert!(std::ptr::eq(ctx.payload(), ctx.payload()));
        }
    }

    #[test]
    fn dialects_preserve_quote_context_and_only_allow_finite_literals() {
        let msg = BridgeMessage::new(
            "a\\'b\0;--",
            br#"{"n":3,"bool":"trUE","empty":"NULL","bad":"NaN","inf":"1e999"}"#.to_vec(),
        );
        let ctx = MessageRenderCtx::new(&msg);
        let tpl="VALUES ('a''${topic}', ${topic}, '${payload.n}', ${payload.n}, ${payload.bool}, ${payload.empty}, ${payload.bad}, ${payload.inf})";
        assert_eq!(
            ctx.render_sql(tpl, SqlDialect::Standard),
            r"VALUES ('a''a\''b;--', 'a\''b;--', '3', 3, trUE, NULL, 'NaN', '1e999')"
        );
        assert_eq!(
            ctx.render_sql(
                r"VALUES ('x\'${topic}', '\\${topic}', ${topic})",
                SqlDialect::Tdengine
            ),
            r"VALUES ('x\'a\\''b;--', '\\a\\''b;--', 'a\\''b;--')"
        );
    }

    #[test]
    fn sql_chunks_respect_protocol_parameter_limits() {
        assert_eq!(insert_chunk_size(300, 2, 32767), 128);
        assert_eq!(insert_chunk_size(127, 2, 65535), 64);
        assert_eq!(insert_chunk_size(128, 1024, 32767), 16);
        assert_eq!(insert_chunk_size(128, 1024, 65535), 32);
    }
}
