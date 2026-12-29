//! Pure-Rust HOCON parser and tree query utilities for EMQX v5 `emqx.conf`.

use super::HoconValue;
use std::collections::BTreeMap;

const MAX_PARSE_DEPTH: usize = 32;

/// Parse HOCON text into a nested key-value map.
/// Automatically strips a leading UTF-8 BOM (`\u{FEFF}`) common on Windows-authored files.
pub fn parse_hocon(input: &str) -> Result<BTreeMap<String, HoconValue>, String> {
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = HoconParser::new(stripped);
    parser.skip_root_ws_and_comments();
    if parser.peek() != Some(b'{') {
        return parser.parse_object_body(false, 0);
    }
    parser.advance();
    let root = parser.parse_object_body(true, 0)?;
    parser.skip_root_ws_and_comments();
    if parser.peek().is_some() {
        return Err(format!(
            "line {}: trailing content after root object",
            parser.line
        ));
    }
    Ok(root)
}

pub(super) fn normalize_bind_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.parse::<u16>().is_ok() {
        format!("0.0.0.0:{}", trimmed)
    } else if let Some(rest) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{}", rest)
    } else {
        trimmed.to_string()
    }
}

pub(super) fn lookup<'a>(
    root: &'a BTreeMap<String, HoconValue>,
    dotted: &str,
) -> Option<&'a HoconValue> {
    let mut parts = dotted.split('.');
    let first = parts.next()?;
    let mut cur = root.get(first)?;
    for p in parts {
        cur = cur.as_object()?.get(p)?;
    }
    Some(cur)
}

pub(super) fn collect_leaf_paths(
    map: &BTreeMap<String, HoconValue>,
    prefix: &str,
    out: &mut Vec<String>,
) {
    for (k, v) in map {
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{}.{}", prefix, k)
        };
        match v {
            HoconValue::Object(sub) if !sub.is_empty() => collect_leaf_paths(sub, &path, out),
            _ => out.push(path),
        }
    }
}

struct HoconParser<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> HoconParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek2(&self) -> Option<u8> {
        self.src.get(self.pos + 1).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.src.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_root_ws_and_comments(&mut self) {
        loop {
            while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
                self.advance();
            }
            if self.peek() == Some(b'#')
                || (self.peek() == Some(b'/') && self.peek2() == Some(b'/'))
            {
                while let Some(b) = self.advance() {
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        self.skip_root_ws_and_comments();
        while matches!(self.peek(), Some(b',' | b';')) {
            self.advance();
            self.skip_root_ws_and_comments();
        }
    }

    fn skip_inline_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.advance();
            } else {
                break;
            }
        }
    }

    fn parse_object_body(
        &mut self,
        expect_closing_brace: bool,
        depth: usize,
    ) -> Result<BTreeMap<String, HoconValue>, String> {
        if depth > MAX_PARSE_DEPTH {
            return Err("HOCON nesting depth limit exceeded".to_string());
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            match self.peek() {
                None => {
                    if expect_closing_brace {
                        return Err(format!("line {}: unexpected EOF inside '{{'", self.line));
                    }
                    break;
                }
                Some(b'}') => {
                    if expect_closing_brace {
                        self.advance();
                        break;
                    }
                    return Err(format!("line {}: unexpected '}}'", self.line));
                }
                Some(_) => {
                    let path = self.parse_key_path()?;
                    self.skip_inline_ws();
                    let val = match self.peek() {
                        Some(b'=') | Some(b':') => {
                            self.advance();
                            self.skip_ws_and_comments();
                            self.parse_value(depth + 1)?
                        }
                        Some(b'{') => self.parse_value(depth + 1)?,
                        other => {
                            return Err(format!(
                                "line {}: expected '=', ':', or '{{' after key '{}', got {:?}",
                                self.line,
                                path.join("."),
                                other.map(|c| c as char)
                            ));
                        }
                    };
                    insert_path(&mut map, &path, val);
                }
            }
        }
        Ok(map)
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, String> {
        let mut parts = Vec::new();
        loop {
            let seg = if self.peek() == Some(b'"') {
                self.parse_quoted_string()?
            } else {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if matches!(
                        b,
                        b'.' | b'=' | b':' | b'{' | b'}' | b' ' | b'\t' | b'\r' | b'\n'
                    ) {
                        break;
                    }
                    self.advance();
                }
                std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|e| format!("invalid UTF-8 key: {}", e))?
                    .to_string()
            };
            if seg.is_empty() {
                return Err(format!("line {}: expected key identifier", self.line));
            }
            parts.push(seg);
            if self.peek() == Some(b'.') {
                self.advance();
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_value(&mut self, depth: usize) -> Result<HoconValue, String> {
        if depth > MAX_PARSE_DEPTH {
            return Err("HOCON nesting depth limit exceeded".to_string());
        }
        self.skip_ws_and_comments();
        match self.peek() {
            Some(b'{') => {
                self.advance();
                let obj = self.parse_object_body(true, depth + 1)?;
                Ok(HoconValue::Object(obj))
            }
            Some(b'[') => {
                self.advance();
                let mut arr = Vec::new();
                loop {
                    self.skip_ws_and_comments();
                    match self.peek() {
                        None => {
                            return Err(format!("line {}: unexpected EOF inside '['", self.line))
                        }
                        Some(b']') => {
                            self.advance();
                            break;
                        }
                        Some(_) => {
                            arr.push(self.parse_value(depth + 1)?);
                        }
                    }
                }
                Ok(HoconValue::Array(arr))
            }
            Some(b'"') => Ok(HoconValue::String(self.parse_quoted_string()?)),
            Some(_) => self.parse_unquoted_scalar(),
            None => Err(format!(
                "line {}: unexpected EOF expecting value",
                self.line
            )),
        }
    }

    fn parse_quoted_string(&mut self) -> Result<String, String> {
        // Check triple quotes """..."""
        if self.src.get(self.pos..self.pos + 3) == Some(b"\"\"\"") {
            self.pos += 3;
            let start = self.pos;
            while self.pos + 2 < self.src.len() {
                if &self.src[self.pos..self.pos + 3] == b"\"\"\"" {
                    let s = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
                    self.pos += 3;
                    return Ok(s);
                }
                self.advance();
            }
            return Err(format!(
                "line {}: unterminated triple-quoted string",
                self.line
            ));
        }

        // Standard double-quoted string (UTF-8 preserving)
        self.advance(); // consume opening "
        let mut out: Vec<u8> = Vec::new();
        while let Some(b) = self.advance() {
            match b {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|e| format!("line {}: invalid UTF-8 string: {}", self.line, e));
                }
                b'\\' => {
                    let esc = self
                        .advance()
                        .ok_or_else(|| format!("line {}: unterminated escape", self.line))?;
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(esc),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let ch = self.parse_unicode_escape()?;
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        other => {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                }
                other => out.push(other),
            }
        }
        Err(format!("line {}: unterminated quoted string", self.line))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, String> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = self
                .peek()
                .and_then(|b| char::from(b).to_digit(16))
                .ok_or_else(|| format!("line {}: expected four hex digits after \\u", self.line))?;
            self.advance();
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let first = self.parse_hex_u16()?;
        if let Some(ch) = char::from_u32(u32::from(first)) {
            return Ok(ch);
        }
        if !(0xD800..=0xDBFF).contains(&first) || !self.src[self.pos..].starts_with(br"\u") {
            return Err(format!("line {}: unpaired UTF-16 surrogate", self.line));
        }
        self.pos += 2;
        let second = self.parse_hex_u16()?;
        char::decode_utf16([first, second])
            .next()
            .unwrap()
            .map_err(|_| format!("line {}: expected low UTF-16 surrogate", self.line))
    }

    fn parse_unquoted_scalar(&mut self) -> Result<HoconValue, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b'\n' | b'\r' | b',' | b']' | b'}' | b'#' | b';') {
                break;
            }
            if b == b'/' && self.peek2() == Some(b'/') {
                break;
            }
            self.advance();
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| format!("invalid UTF-8 value: {}", e))?
            .trim();

        if raw.eq_ignore_ascii_case("true") {
            Ok(HoconValue::Bool(true))
        } else if raw.eq_ignore_ascii_case("false") {
            Ok(HoconValue::Bool(false))
        } else if let Ok(i) = raw.parse::<i64>() {
            Ok(HoconValue::Int(i))
        } else if raw.contains('.') {
            if let Ok(f) = raw.parse::<f64>() {
                Ok(HoconValue::Float(f))
            } else {
                Ok(HoconValue::String(raw.to_string()))
            }
        } else {
            Ok(HoconValue::String(raw.to_string()))
        }
    }
}

fn insert_path(target: &mut BTreeMap<String, HoconValue>, path: &[String], val: HoconValue) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        let key = path[0].clone();
        match (target.get_mut(&key), val) {
            (Some(HoconValue::Object(existing)), HoconValue::Object(incoming)) => {
                merge_objects(existing, incoming);
            }
            (_, v) => {
                target.insert(key, v);
            }
        }
        return;
    }
    let entry = target
        .entry(path[0].clone())
        .or_insert_with(|| HoconValue::Object(BTreeMap::new()));
    if !matches!(entry, HoconValue::Object(_)) {
        *entry = HoconValue::Object(BTreeMap::new());
    }
    if let HoconValue::Object(sub) = entry {
        insert_path(sub, &path[1..], val);
    }
}

fn merge_objects(dst: &mut BTreeMap<String, HoconValue>, src: BTreeMap<String, HoconValue>) {
    for (k, v) in src {
        match (dst.get_mut(&k), v) {
            (Some(HoconValue::Object(d)), HoconValue::Object(s)) => merge_objects(d, s),
            (_, v) => {
                dst.insert(k, v);
            }
        }
    }
}
