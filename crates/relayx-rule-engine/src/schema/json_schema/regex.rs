//! Limit regex compilation work at schema admission.
use regex_automata::{meta::Regex, util::syntax};

const MAX_SCHEMA_REGEX_PATTERN_BYTES: usize = 2048;

pub(super) fn compile(pattern: &str) -> Result<Regex, String> {
    if pattern.len() > MAX_SCHEMA_REGEX_PATTERN_BYTES {
        return Err("JSON schema pattern exceeds 2048 bytes".into());
    }
    Regex::builder()
        .configure(Regex::config().nfa_size_limit(Some(256 * 1024)))
        .syntax(syntax::Config::new().nest_limit(64))
        .build(pattern)
        .map_err(|e| format!("invalid JSON schema pattern: {e}"))
}

/// Match a string with a bounded JSON Schema regex.
pub fn regex_is_match(pattern: &str, text: &str) -> bool {
    compile(pattern).is_ok_and(|re| re.is_match(text))
}
