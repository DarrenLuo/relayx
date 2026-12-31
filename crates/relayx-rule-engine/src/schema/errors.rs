use super::SchemaValidationError;

const MAX_VALIDATION_ERRORS: usize = 32;
pub(super) const MAX_VALIDATION_ERROR_BYTES: usize = 4096;
const MAX_PATH_BYTES: usize = 256;

pub(super) fn bounded(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn child_path(path: &str, key: &str) -> String {
    let mut out = path.to_owned();
    if out.len() >= MAX_PATH_BYTES {
        return out;
    }
    out.push('/');
    for ch in key.chars() {
        let len = if matches!(ch, '~' | '/') {
            2
        } else {
            ch.len_utf8()
        };
        if out.len() + len > MAX_PATH_BYTES {
            break;
        }
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            c => out.push(c),
        }
    }
    out
}

pub(super) struct ValidationErrorCollector {
    pub(super) errors: Vec<SchemaValidationError>,
    max_errors: usize,
    bytes_left: usize,
}

impl ValidationErrorCollector {
    pub(super) fn new() -> Self {
        Self {
            errors: Vec::new(),
            max_errors: MAX_VALIDATION_ERRORS,
            bytes_left: MAX_VALIDATION_ERROR_BYTES,
        }
    }

    pub(super) fn probe() -> Self {
        Self {
            max_errors: 1,
            ..Self::new()
        }
    }

    pub(super) fn full(&self) -> bool {
        self.errors.len() >= self.max_errors || self.bytes_left <= 5
    }

    pub(super) fn push(&mut self, mut error: SchemaValidationError) {
        if self.full() {
            return;
        }
        error
            .path
            .truncate(bounded(&error.path, MAX_PATH_BYTES).len());
        // Account for the rendered path, ": " and a "; " separator.
        let overhead = error.path.len().max(1) + 4;
        if self.bytes_left <= overhead {
            self.bytes_left = 0;
            return;
        }
        error
            .message
            .truncate(bounded(&error.message, self.bytes_left - overhead).len());
        self.bytes_left -= error.message.len() + overhead;
        self.errors.push(error);
    }

    pub(super) fn finish(self) -> Result<(), Vec<SchemaValidationError>> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(self.errors)
        }
    }
}
