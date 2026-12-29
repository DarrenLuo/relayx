//! RFC 4180 bulk CSV credential importer for built-in MQTT authentication users.
//!
//! Supports optional EMQX header rows (`user_id,password,is_superuser[,salt]` or
//! `username,password_hash,salt,is_superuser`), quoted fields with embedded commas, newlines and
//! escaped `""` quotes, UTF-8 BOM stripping, plaintext hashing via [`hash_password_with_algo`],
//! and validation of pre-hashed credentials.

use crate::auth_ext::password::{has_digest_prefix, parse_digest};
use crate::{generate_salt, hash_password_with_algo, PasswordHashAlgo};
use relayx_storage::StoredUser;
use serde::{Deserialize, Serialize};

const MAX_CSV_IMPORT_ROWS: usize = 100_000;

/// Line-level validation failure reported inside [`CsvImportReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvImportRowError {
    /// 1-based line number in the uploaded CSV input.
    pub line: usize,
    /// Human-readable reason the row was rejected.
    pub reason: String,
}

/// Summary report emitted after importing credentials from CSV.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvImportReport {
    /// Total non-empty data rows encountered (excluding header row).
    pub total_rows: usize,
    /// Number of valid user records successfully imported.
    pub imported: usize,
    /// Number of blank/comment rows skipped.
    pub skipped: usize,
    /// Number of malformed or invalid rows rejected.
    pub failed: usize,
    /// Detailed per-line validation errors (bounded to first 100 entries).
    pub errors: Vec<CsvImportRowError>,
}

/// Single parsed credential row emitted by [`parse_users_csv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCsvUser {
    /// MQTT username / `user_id`.
    pub username: String,
    /// Plaintext password or pre-hashed password string.
    pub password: String,
    /// Superuser flag.
    pub is_superuser: bool,
    /// Optional explicit salt value.
    pub salt: Option<String>,
    /// `true` when `password` is already hashed (`password_hash` header or recognized digest prefix).
    pub is_prehashed: bool,
}

#[derive(Debug, Clone, Copy)]
struct ColumnMap {
    user_col: usize,
    pass_col: usize,
    super_col: Option<usize>,
    salt_col: Option<usize>,
    header_is_hashed: bool,
}

impl Default for ColumnMap {
    fn default() -> Self {
        Self {
            user_col: 0,
            pass_col: 1,
            super_col: Some(2),
            salt_col: Some(3),
            header_is_hashed: false,
        }
    }
}

/// Parse an RFC 4180 CSV document into validated [`ParsedCsvUser`] rows plus a [`CsvImportReport`].
pub fn parse_users_csv(csv: &str) -> (Vec<ParsedCsvUser>, CsvImportReport) {
    let content = csv.strip_prefix('\u{feff}').unwrap_or(csv);
    let mut users = Vec::new();
    let mut report = CsvImportReport::default();
    let mut col_map = ColumnMap::default();
    let mut seen_first_row = false;

    for record in csv_records(content) {
        let (line_no, fields) = match record {
            Ok((_, fields)) if fields.is_empty() => {
                report.skipped += 1;
                continue;
            }
            Ok(row) => row,
            Err((line, reason)) => {
                report.total_rows += 1;
                push_error(&mut report, line, reason.to_string());
                break;
            }
        };

        if !seen_first_row {
            seen_first_row = true;
            if let Some(detected) = detect_header(&fields) {
                col_map = detected;
                continue;
            }
        }

        if report.total_rows >= MAX_CSV_IMPORT_ROWS {
            push_error(
                &mut report,
                line_no,
                format!("CSV row cap ({MAX_CSV_IMPORT_ROWS}) exceeded"),
            );
            break;
        }
        report.total_rows += 1;

        match extract_user_row(&fields, col_map) {
            Ok(user) => {
                users.push(user);
                report.imported += 1;
            }
            Err(reason) => push_error(&mut report, line_no, reason),
        }
    }

    (users, report)
}

/// Parse CSV rows, hash plaintext passwords using `default_algo`, and upsert every valid [`StoredUser`].
pub fn import_users_csv_with<F>(
    csv: &str,
    default_algo: PasswordHashAlgo,
    mut upsert: F,
) -> CsvImportReport
where
    F: FnMut(StoredUser),
{
    let (users, report) = parse_users_csv(csv);
    for parsed in users {
        let (salt, password_hash) = if parsed.is_prehashed {
            (parsed.salt.unwrap_or_default(), parsed.password)
        } else {
            let salt = parsed.salt.unwrap_or_else(generate_salt);
            let hash = hash_password_with_algo(parsed.password.as_bytes(), &salt, default_algo);
            (salt, hash)
        };
        upsert(StoredUser {
            username: parsed.username,
            password_hash,
            salt,
            is_superuser: parsed.is_superuser,
        });
    }
    report
}

fn push_error(report: &mut CsvImportReport, line: usize, reason: String) {
    report.failed += 1;
    if report.errors.len() < 100 {
        report.errors.push(CsvImportRowError { line, reason });
    }
}

fn detect_header(fields: &[String]) -> Option<ColumnMap> {
    let lower: Vec<String> = fields
        .iter()
        .map(|f| f.trim().to_ascii_lowercase())
        .collect();
    let user_col = lower
        .iter()
        .position(|h| h == "user_id" || h == "username" || h == "user")?;
    let (pass_col, header_is_hashed) = if let Some(p) = lower.iter().position(|h| h == "password") {
        (p, false)
    } else {
        let p = lower.iter().position(|h| h == "password_hash")?;
        (p, true)
    };
    let super_col = lower
        .iter()
        .position(|h| h == "is_superuser" || h == "superuser");
    let salt_col = lower.iter().position(|h| h == "salt");
    Some(ColumnMap {
        user_col,
        pass_col,
        super_col,
        salt_col,
        header_is_hashed,
    })
}

fn extract_user_row(fields: &[String], map: ColumnMap) -> Result<ParsedCsvUser, String> {
    let username = fields
        .get(map.user_col)
        .map(|s| s.trim())
        .unwrap_or("")
        .to_string();
    if username.is_empty() {
        return Err("missing username".to_string());
    }
    let Some(password) = fields.get(map.pass_col).cloned() else {
        return Err("missing password column".to_string());
    };
    if password.is_empty() {
        return Err("empty password".to_string());
    }
    let is_superuser = map
        .super_col
        .and_then(|c| fields.get(c))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(parse_csv_bool)
        .transpose()?
        .unwrap_or(false);
    let salt = map
        .salt_col
        .and_then(|c| fields.get(c))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Explicit hash columns always require validation. In a plaintext column
    // only supported digest schemes are reserved, so "$plain$..." stays literal.
    let is_prehashed = map.header_is_hashed || has_digest_prefix(&password);
    let (password, salt) = if is_prehashed {
        let parsed = parse_digest(&password, salt.as_deref().unwrap_or_default())?;
        (
            parsed.canonical(),
            (!parsed.salt.is_empty()).then(|| parsed.salt.to_owned()),
        )
    } else {
        (password, salt)
    };

    Ok(ParsedCsvUser {
        username,
        password,
        is_superuser,
        salt,
        is_prehashed,
    })
}

fn parse_csv_bool(raw: &str) -> Result<bool, String> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "t" => Ok(true),
        "false" | "0" | "no" | "f" => Ok(false),
        other => Err(format!("invalid boolean value '{other}'")),
    }
}

/// Empty field lists represent blank or comment lines, distinct from a quoted empty field.
fn csv_records(
    content: &str,
) -> impl Iterator<Item = Result<(usize, Vec<String>), (usize, &'static str)>> + '_ {
    let mut chars = content.chars().peekable();
    let mut line_no = 1;
    std::iter::from_fn(move || {
        chars.peek()?;
        let record_start_line = line_no;
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut in_quotes = false;
        let mut field_start = true;
        let mut record_start = true;

        while let Some(ch) = chars.next() {
            if ch == '\n' {
                line_no += 1;
            }
            if in_quotes {
                match ch {
                    '"' if chars.next_if_eq(&'"').is_some() => field.push('"'),
                    '"' => in_quotes = false,
                    _ => field.push(ch),
                }
                continue;
            }

            match ch {
                '\n' => break,
                '\r' if chars.peek() == Some(&'\n') => continue,
                '#' if record_start => {
                    if chars.by_ref().any(|c| c == '\n') {
                        line_no += 1;
                    }
                    break;
                }
                '"' if field_start => in_quotes = true,
                ',' => fields.push(std::mem::take(&mut field)),
                _ => field.push(ch),
            }
            field_start = ch == ',';
            record_start &= ch.is_whitespace();
        }

        if in_quotes {
            return Some(Err((record_start_line, "unclosed quoted CSV field")));
        }
        if !record_start {
            fields.push(field);
        }
        Some(Ok((record_start_line, fields)))
    })
}
