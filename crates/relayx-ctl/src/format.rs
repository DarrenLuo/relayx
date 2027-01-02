//! Clean human-readable ASCII table & key-value formatters for `relayx-ctl`.

use serde_json::Value;

/// Format a JSON object as aligned `key : value` lines sorted by key.
pub fn format_kv(val: &Value) -> String {
    let Some(obj) = val.as_object() else {
        return serde_json::to_string_pretty(val).unwrap_or_default();
    };
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    let width = keys.iter().map(|k| k.len()).max().unwrap_or(10).min(40);
    let mut lines = Vec::with_capacity(keys.len());
    for k in keys {
        let v = &obj[k];
        lines.push(format!("{:<width$} : {}", k, scalar_str(v), width = width));
    }
    lines.join("\n")
}

/// Render JSON objects into a fixed-width ASCII table using `(HEADER, dot.path)` columns.
pub fn format_table(rows: &[Value], columns: &[(&str, &str)]) -> String {
    if rows.is_empty() {
        return "(empty)".to_string();
    }

    let mut widths: Vec<usize> = columns.iter().map(|(h, _)| h.len()).collect();
    let mut grid: Vec<Vec<String>> = Vec::with_capacity(rows.len());

    for row in rows {
        let mut line = Vec::with_capacity(columns.len());
        for (idx, (_, path)) in columns.iter().enumerate() {
            let cell = extract_path(row, path);
            let char_len = cell.chars().count();
            if char_len > widths[idx] {
                widths[idx] = char_len.min(60);
            }
            line.push(cell);
        }
        grid.push(line);
    }

    let mut out = String::new();
    // Header
    for (idx, (header, _)) in columns.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        out.push_str(&format!("{:<w$}", header, w = widths[idx]));
    }
    out.push('\n');
    // Divider
    for (idx, w) in widths.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        out.push_str(&"-".repeat(*w));
    }
    out.push('\n');
    // Body
    for line in grid {
        for (idx, cell) in line.iter().enumerate() {
            if idx > 0 {
                out.push_str("  ");
            }
            let truncated = if cell.chars().count() > 60 {
                let prefix: String = cell.chars().take(57).collect();
                format!("{}...", prefix)
            } else {
                cell.clone()
            };
            out.push_str(&format!("{:<w$}", truncated, w = widths[idx]));
        }
        out.push('\n');
    }
    out.trim_end().to_string()
}

/// Extract a list of JSON objects from either a raw array or a `{ "data": [...] }` envelope.
pub fn extract_array(val: &Value) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
        return arr.clone();
    }
    Vec::new()
}

fn extract_path(val: &Value, path: &str) -> String {
    let mut cur = val;
    for seg in path.split('.') {
        match cur.get(seg) {
            Some(next) => cur = next,
            None => return "-".to_string(),
        }
    }
    scalar_str(cur)
}

fn scalar_str(val: &Value) -> String {
    match val {
        Value::Null => "-".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) if a.is_empty() => "none".to_string(),
        Value::Array(a) if a.iter().all(Value::is_string) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Array(a) => format!("[{} items]", a.len()),
        Value::Object(_) => serde_json::to_string(val).unwrap_or_else(|_| "{}".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn empty_array_renders_as_none() {
        assert_eq!(scalar_str(&json!([])), "none");
    }

    #[test]
    fn string_array_lists_values_in_order() {
        assert_eq!(
            scalar_str(&json!(["bridges", "grpc", "quic"])),
            "bridges, grpc, quic"
        );
    }

    #[test]
    fn object_and_mixed_arrays_keep_item_counts() {
        assert_eq!(scalar_str(&json!([{"id": 1}, {"id": 2}])), "[2 items]");
        assert_eq!(scalar_str(&json!(["grpc", 1])), "[2 items]");
    }

    #[test]
    fn status_lists_features_alongside_profile() {
        let status = json!({"profile": "custom", "features": ["bridges", "grpc", "quic"]});
        assert_eq!(
            format_kv(&status),
            "features : bridges, grpc, quic\nprofile  : custom"
        );
    }

    #[test]
    fn test_format_table_multibyte_utf8_truncation() {
        let long_utf8 = "传感器数据测试".repeat(15);
        let rendered = format_table(&[json!({ "topic": long_utf8 })], &[("TOPIC", "topic")]);
        assert!(rendered.contains("..."));
    }
}
