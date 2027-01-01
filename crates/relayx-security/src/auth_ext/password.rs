//! Multi-algorithm password hashing (`SHA-256`, `SHA-512`, `PBKDF2-HMAC-SHA256`) and
//! constant-time verification for built-in and database authenticators.
//!
//! Backed by `ring::pbkdf2` (`PBKDF2_HMAC_SHA256`), `sha2`, and `subtle::ConstantTimeEq`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Derive a key of `dk_len` bytes using audited `ring::pbkdf2` (`PBKDF2-HMAC-SHA256`).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    if dk_len == 0 {
        return Vec::new();
    }
    let Some(iters) = NonZeroU32::new(iterations) else {
        return Vec::new();
    };
    let mut out = vec![0u8; dk_len];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        password,
        &mut out,
    );
    out
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

const MAX_ITERATIONS: u32 = 1_000_000;

/// Password hashing algorithm selected for built-in user accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasswordHashAlgo {
    /// Legacy-compatible salted SHA-256 hex digest.
    Sha256,
    /// Salted SHA-512 digest prefixed with `$sha512$`.
    Sha512,
    /// RFC 2898 PBKDF2-HMAC-SHA256 prefixed with `$pbkdf2-sha256$i=<N>$`.
    Pbkdf2Sha256 {
        /// PBKDF2 iteration count (bounded to 1..=1_000_000).
        iterations: u32,
    },
}

impl Default for PasswordHashAlgo {
    fn default() -> Self {
        Self::Pbkdf2Sha256 { iterations: 10_000 }
    }
}

/// Generate a cryptographically random 16-byte hex salt.
pub fn generate_salt() -> String {
    let mut buf = [0u8; 16];
    if getrandom::getrandom(&mut buf).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        buf.copy_from_slice(&nanos.to_le_bytes());
    }
    hex::encode(buf)
}

/// Legacy-compatible salted SHA-256 hash (`hex(sha256(salt + ":" + password))`).
pub fn hash_password_sha256(password: &[u8], salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password);
    hex::encode(hasher.finalize())
}

/// Hash a password with the chosen algorithm.
///
/// Format:
/// - `Sha256`: bare 64-char hex (backward-compatible with existing stored users)
/// - `Sha512`: `$sha512$<128-char-hex>`
/// - `Pbkdf2Sha256`: `$pbkdf2-sha256$i=<iterations>$<64-char-hex>`
pub fn hash_password_with_algo(password: &[u8], salt: &str, algo: PasswordHashAlgo) -> String {
    match algo {
        PasswordHashAlgo::Sha256 => hash_password_sha256(password, salt),
        PasswordHashAlgo::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(salt.as_bytes());
            hasher.update(b":");
            hasher.update(password);
            format!("$sha512${}", hex::encode(hasher.finalize()))
        }
        PasswordHashAlgo::Pbkdf2Sha256 { iterations } => {
            let iters = iterations.clamp(1, MAX_ITERATIONS);
            let dk = pbkdf2_hmac_sha256(password, salt.as_bytes(), iters, 32);
            format!("$pbkdf2-sha256$i={}${}", iters, hex::encode(dk))
        }
    }
}

/// Reserve digest prefixes even in columns that also accept cleartext.
pub(crate) fn has_digest_prefix(raw: &str) -> bool {
    [
        "$sha256$",
        "$sha512$",
        "$pbkdf2-sha256$",
        "sha256:",
        "sha512:",
        "pbkdf2_sha256:",
    ]
    .iter()
    .any(|prefix| raw.starts_with(prefix))
}

pub(crate) struct ParsedDigest<'a> {
    pub(crate) salt: &'a str,
    algo: PasswordHashAlgo,
    bytes: Vec<u8>,
}

impl ParsedDigest<'_> {
    pub(crate) fn canonical(&self) -> String {
        let digest = hex::encode(&self.bytes);
        match self.algo {
            PasswordHashAlgo::Sha256 => format!("$sha256${digest}"),
            PasswordHashAlgo::Sha512 => format!("$sha512${digest}"),
            PasswordHashAlgo::Pbkdf2Sha256 { iterations } => {
                format!("$pbkdf2-sha256$i={iterations}${digest}")
            }
        }
    }
}

fn parse_iterations(value: &str) -> Result<PasswordHashAlgo, String> {
    let iterations = value
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=MAX_ITERATIONS).contains(n) && value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or("invalid PBKDF2 iteration count (expected 1..=1000000)")?;
    Ok(PasswordHashAlgo::Pbkdf2Sha256 { iterations })
}

fn split_salt<'a>(value: &'a str, separate: &'a str) -> Result<(&'a str, &'a str), String> {
    match value.split_once(':') {
        Some(("", _)) => Err("empty embedded salt".into()),
        Some((salt, _)) if !separate.is_empty() && separate != salt => {
            Err("embedded salt conflicts with salt column".into())
        }
        Some(parts) => Ok(parts),
        None => Ok((separate, value)),
    }
}

/// Validate before storing a migrated digest or deriving a password candidate.
pub(crate) fn parse_digest<'a>(
    raw: &'a str,
    separate: &'a str,
) -> Result<ParsedDigest<'a>, String> {
    use PasswordHashAlgo::{Sha256, Sha512};
    let (algo, salt, encoded) = if let Some(hex) = raw.strip_prefix("$sha256$") {
        (Sha256, separate, hex)
    } else if let Some(hex) = raw.strip_prefix("$sha512$") {
        (Sha512, separate, hex)
    } else if let Some(rest) = raw.strip_prefix("$pbkdf2-sha256$") {
        let (n, hex) = rest.split_once('$').ok_or("missing PBKDF2 digest")?;
        (
            parse_iterations(n.strip_prefix("i=").unwrap_or(n))?,
            separate,
            hex,
        )
    } else if let Some(rest) = raw.strip_prefix("sha256:") {
        let (salt, hex) = split_salt(rest, separate)?;
        (Sha256, salt, hex)
    } else if let Some(rest) = raw.strip_prefix("sha512:") {
        let (salt, hex) = split_salt(rest, separate)?;
        (Sha512, salt, hex)
    } else if let Some(rest) = raw.strip_prefix("pbkdf2_sha256:") {
        let (n, value) = rest.split_once(':').ok_or("missing PBKDF2 digest")?;
        let (salt, hex) = split_salt(value, separate)?;
        if salt.is_empty() {
            return Err("missing PBKDF2 salt".into());
        }
        (parse_iterations(n)?, salt, hex)
    } else if raw.len() == 64 {
        (Sha256, separate, raw) // Legacy built-in accounts use bare hex.
    } else {
        return Err("unsupported or malformed password digest".into());
    };
    let valid_length = match algo {
        Sha256 => encoded.len() == 64,
        Sha512 => encoded.len() == 128,
        PasswordHashAlgo::Pbkdf2Sha256 { .. } => {
            (32..=256).contains(&encoded.len()) && encoded.len() % 2 == 0
        }
    };
    if !valid_length {
        return Err("invalid password digest length".into());
    }
    let bytes = hex::decode(encoded).map_err(|_| "invalid hex in password digest")?;
    Ok(ParsedDigest { salt, algo, bytes })
}

/// Verify canonical, legacy bare SHA-256 and colon-delimited migration digests.
pub fn verify_password(password: &[u8], salt: &str, stored_hash: &str) -> bool {
    if password.is_empty() {
        return false;
    }
    let Ok(ParsedDigest { salt, algo, bytes }) = parse_digest(stored_hash, salt) else {
        return false;
    };
    match algo {
        PasswordHashAlgo::Pbkdf2Sha256 { iterations } => {
            let computed = pbkdf2_hmac_sha256(password, salt.as_bytes(), iterations, bytes.len());
            ct_eq(&computed, &bytes)
        }
        PasswordHashAlgo::Sha256 => verify_sha::<Sha256>(password, salt, &bytes),
        PasswordHashAlgo::Sha512 => verify_sha::<Sha512>(password, salt, &bytes),
    }
}

/// Whether a digest uses a CPU-intensive password derivation algorithm.
pub fn is_expensive_hash(stored_hash: &str) -> bool {
    stored_hash.starts_with("$pbkdf2-sha256$") || stored_hash.starts_with("pbkdf2_sha256:")
}

pub(crate) async fn run_password_work<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    use std::sync::{Arc, LazyLock};
    use tokio::sync::Semaphore;
    static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
        let cpus = std::thread::available_parallelism().map_or(2, usize::from);
        Arc::new(Semaphore::new(cpus.clamp(2, 32)))
    });
    let permit = SLOTS
        .clone()
        .acquire_owned()
        .await
        .expect("password semaphore never closes");
    tokio::task::spawn_blocking(move || {
        // Keep the slot even when the awaiting request is cancelled.
        let _permit = permit;
        work()
    })
    .await
    .expect("password worker panicked")
}

/// Verify SHA digests inline and run PBKDF2 on a bounded blocking pool.
pub async fn verify_password_async(password: &[u8], salt: &str, stored_hash: &str) -> bool {
    if !is_expensive_hash(stored_hash) || password.is_empty() {
        return verify_password(password, salt, stored_hash);
    }
    let (password, salt, hash) = (password.to_vec(), salt.to_owned(), stored_hash.to_owned());
    run_password_work(move || verify_password(&password, &salt, &hash)).await
}

fn verify_sha<D: Digest>(password: &[u8], salt: &str, expected: &[u8]) -> bool {
    let computed = D::new()
        .chain_update(salt.as_bytes())
        .chain_update(b":")
        .chain_update(password)
        .finalize();
    let matches = ct_eq(&computed, expected);
    // Unsalted imports can omit the legacy ':' separator.
    matches | (salt.is_empty() && ct_eq(&D::digest(password), expected))
}
