//! TLS-PSK credential store, RFC 4279 / RFC 8446 binder, and NB-IoT PSK gateway
//! (mirrors EMQX `emqx_psk`).
//!
//! Features:
//! - [`PskStore`]: lock-free `DashMap` key store with constant-time secret verification
//!   ([`subtle::ConstantTimeEq`]), secret-redacted `Debug`, CRUD, CSV/JSON loaders,
//!   atomic hot reload, and live lookup/verification metrics.
//! - [`binder`]: RFC 8446 §4.2.11.2 TLS 1.3 PSK binder (`HKDF-Extract`, `HKDF-Expand-Label`,
//!   `HMAC-SHA256`) and RFC 4279 §2 pre-master secret framing.
//! - [`gateway`]: NB-IoT PSK TCP gateway integrated into [`crate::GatewayManager`] (`psk`).

pub mod binder;
pub mod gateway;
#[cfg(test)]
mod tests;

pub use binder::{
    build_rfc4279_premaster_secret, compute_psk_challenge_binder, compute_tls13_psk_binder,
    hkdf_expand_label_sha256, hkdf_extract_sha256, verify_psk_challenge_binder,
    verify_tls13_psk_binder, PskBinderKind, PSK_BINDER_LEN,
};
pub use gateway::{
    start_psk_gateway, PskGatewayConfig, PSK_OP_PINGREQ, PSK_OP_PINGRESP, PSK_OP_PUBLISH,
    PSK_OP_SUBSCRIBE, PSK_OP_UNSUBSCRIBE,
};

use crate::bridge::{now_epoch_ms, GatewayError};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;

/// Maximum byte length of a PSK client identity (`128` bytes).
pub const MAX_PSK_ID_LEN: usize = 128;

/// Maximum byte length of a raw PSK secret (`1024` bytes).
pub const MAX_PSK_SECRET_BYTES: usize = 1_024;

/// Default maximum number of identities stored in a [`PskStore`].
pub const DEFAULT_MAX_PSK_ENTRIES: usize = 100_000;

/// Stored PSK credential entry (secret bytes are redacted in `Debug` output).
#[derive(Clone)]
pub struct PskEntry {
    /// PSK identity string (typically client ID or NB-IoT IMEI/IMSI).
    pub id: String,
    /// Raw pre-shared secret bytes.
    pub secret: Vec<u8>,
    /// Optional human-readable description.
    pub description: Option<String>,
    /// Whether this PSK identity is currently enabled for authentication.
    pub enabled: bool,
    /// Last modification timestamp in epoch milliseconds.
    pub updated_at_ms: u64,
}

impl fmt::Debug for PskEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PskEntry")
            .field("id", &self.id)
            .field("secret", &"[REDACTED]")
            .field("secret_len", &self.secret.len())
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Safe serializable view of a [`PskEntry`] (never exposes raw secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PskEntryView {
    /// PSK identity string.
    pub id: String,
    /// Length of the stored secret in bytes.
    pub secret_len: usize,
    /// Whether this identity is enabled.
    pub enabled: bool,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Last modification timestamp in epoch milliseconds.
    pub updated_at_ms: u64,
}

impl From<&PskEntry> for PskEntryView {
    fn from(e: &PskEntry) -> Self {
        Self {
            id: e.id.clone(),
            secret_len: e.secret.len(),
            enabled: e.enabled,
            description: e.description.clone(),
            updated_at_ms: e.updated_at_ms,
        }
    }
}

/// Point-in-time metrics snapshot for a [`PskStore`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PskMetricsSnapshot {
    /// Current number of identities stored.
    pub entries_count: usize,
    /// Cumulative lookup calls.
    pub lookups_total: u64,
    /// Cumulative lookups matching an enabled identity.
    pub lookups_hit: u64,
    /// Cumulative lookups finding no enabled identity.
    pub lookups_miss: u64,
    /// Cumulative successful constant-time secret/binder verifications.
    pub verifications_ok: u64,
    /// Cumulative failed secret/binder verifications.
    pub verifications_failed: u64,
    /// Cumulative successful atomic hot reloads.
    pub reloads_total: u64,
}

#[derive(Debug, Deserialize)]
struct JsonPskRecord {
    id: String,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    secret_hex: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    description: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Thread-safe, constant-time TLS-PSK identity-to-secret store with hot reload.
pub struct PskStore {
    entries: DashMap<String, PskEntry>,
    max_entries: usize,
    lookups_total: AtomicU64,
    lookups_hit: AtomicU64,
    lookups_miss: AtomicU64,
    verifications_ok: AtomicU64,
    verifications_failed: AtomicU64,
    reloads_total: AtomicU64,
}

impl Default for PskStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PskStore {
    /// Create a new [`PskStore`] with [`DEFAULT_MAX_PSK_ENTRIES`] capacity.
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_MAX_PSK_ENTRIES)
    }

    /// Create a new [`PskStore`] capped at `max_entries` distinct identities.
    pub fn with_capacity_limit(max_entries: usize) -> Self {
        Self {
            entries: DashMap::new(),
            max_entries: max_entries.max(1),
            lookups_total: AtomicU64::new(0),
            lookups_hit: AtomicU64::new(0),
            lookups_miss: AtomicU64::new(0),
            verifications_ok: AtomicU64::new(0),
            verifications_failed: AtomicU64::new(0),
            reloads_total: AtomicU64::new(0),
        }
    }

    /// Insert or update a raw PSK secret for `id`.
    pub fn upsert(
        &self,
        id: impl Into<String>,
        secret: Vec<u8>,
        description: Option<String>,
    ) -> Result<PskEntryView, GatewayError> {
        let id = id.into();
        validate_psk_id(&id)?;
        validate_psk_secret(&secret)?;
        if !self.entries.contains_key(&id) && self.entries.len() >= self.max_entries {
            return Err(GatewayError::Protocol(format!(
                "PSK store reached capacity limit ({})",
                self.max_entries
            )));
        }
        let entry = PskEntry {
            id: id.clone(),
            secret,
            description,
            enabled: true,
            updated_at_ms: now_epoch_ms(),
        };
        let view = PskEntryView::from(&entry);
        self.entries.insert(id, entry);
        Ok(view)
    }

    /// Insert or update a hex-encoded PSK secret for `id`.
    pub fn upsert_hex(
        &self,
        id: impl Into<String>,
        secret_hex: &str,
        description: Option<String>,
    ) -> Result<PskEntryView, GatewayError> {
        let bytes = hex::decode(secret_hex.trim())
            .map_err(|e| GatewayError::Protocol(format!("invalid hex PSK secret: {}", e)))?;
        self.upsert(id, bytes, description)
    }

    /// Insert or update a secret encoded either as `hex:<hex_bytes>` or UTF-8 bytes.
    pub fn upsert_encoded(
        &self,
        id: impl Into<String>,
        raw_secret: &str,
        description: Option<String>,
    ) -> Result<PskEntryView, GatewayError> {
        let bytes = decode_secret_str(raw_secret)?;
        self.upsert(id, bytes, description)
    }

    /// Enable or disable an existing PSK identity without deleting it.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<PskEntryView, GatewayError> {
        let Some(mut entry) = self.entries.get_mut(id) else {
            return Err(GatewayError::Protocol(format!(
                "PSK identity '{}' not found",
                id
            )));
        };
        entry.enabled = enabled;
        entry.updated_at_ms = now_epoch_ms();
        Ok(PskEntryView::from(&*entry))
    }

    /// Remove a PSK identity from the store, returning `true` if it existed.
    pub fn remove(&self, id: &str) -> bool {
        self.entries.remove(id).is_some()
    }

    /// Return the safe metadata view for `id` (never exposes secret bytes).
    pub fn get(&self, id: &str) -> Option<PskEntryView> {
        self.entries.get(id).map(|e| PskEntryView::from(e.value()))
    }

    /// List all stored PSK metadata views in deterministic ascending `id` order.
    pub fn list(&self) -> Vec<PskEntryView> {
        let mut out: Vec<PskEntryView> = self
            .entries
            .iter()
            .map(|e| PskEntryView::from(e.value()))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Number of stored PSK identities.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the PSK store currently contains zero identities.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remove all entries from the PSK store.
    pub fn clear(&self) {
        self.entries.clear();
    }

    /// Look up the raw secret for an enabled `id` (updates hit/miss counters).
    pub fn lookup_secret(&self, id: &str) -> Option<Vec<u8>> {
        self.lookups_total.fetch_add(1, Ordering::Relaxed);
        if let Some(entry) = self.entries.get(id) {
            if entry.enabled {
                self.lookups_hit.fetch_add(1, Ordering::Relaxed);
                return Some(entry.secret.clone());
            }
        }
        self.lookups_miss.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Verify `candidate_secret` against the stored enabled PSK for `id` in constant time.
    pub fn verify_secret(&self, id: &str, candidate_secret: &[u8]) -> bool {
        let Some(stored) = self.lookup_secret(id) else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let matched =
            stored.len() == candidate_secret.len() && bool::from(stored.ct_eq(candidate_secret));
        if matched {
            self.verifications_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
        }
        matched
    }

    /// Verify an RFC 8446 §4.2.11.2 PSK binder for `id` in constant time.
    pub fn verify_tls13_binder(
        &self,
        id: &str,
        kind: PskBinderKind,
        transcript: &[u8],
        presented_binder: &[u8],
    ) -> bool {
        let Some(secret) = self.lookup_secret(id) else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let ok = verify_tls13_psk_binder(&secret, kind, transcript, presented_binder);
        if ok {
            self.verifications_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Verify a mutual NB-IoT PSK challenge binder for `id` in constant time.
    pub fn verify_challenge_binder(
        &self,
        id: &str,
        challenge: &[u8],
        presented_binder: &[u8],
    ) -> bool {
        let Some(secret) = self.lookup_secret(id) else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let ok = verify_psk_challenge_binder(&secret, id, challenge, presented_binder);
        if ok {
            self.verifications_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Parse and merge CSV/colon-delimited PSK lines (`id<sep>secret`, supporting `hex:` prefix).
    pub fn load_csv(&self, csv_text: &str, separator: char) -> Result<usize, GatewayError> {
        let parsed = parse_csv_entries(csv_text, separator, self.max_entries)?;
        let count = parsed.len();
        for entry in parsed {
            if !self.entries.contains_key(&entry.id) && self.entries.len() >= self.max_entries {
                return Err(GatewayError::Protocol(format!(
                    "PSK store reached capacity limit ({})",
                    self.max_entries
                )));
            }
            self.entries.insert(entry.id.clone(), entry);
        }
        Ok(count)
    }

    /// Parse and merge JSON PSK entries (either `{"id": "secret"}` map or record array).
    pub fn load_json(&self, json_text: &str) -> Result<usize, GatewayError> {
        let parsed = parse_json_entries(json_text, self.max_entries)?;
        let count = parsed.len();
        for entry in parsed {
            if !self.entries.contains_key(&entry.id) && self.entries.len() >= self.max_entries {
                return Err(GatewayError::Protocol(format!(
                    "PSK store reached capacity limit ({})",
                    self.max_entries
                )));
            }
            self.entries.insert(entry.id.clone(), entry);
        }
        Ok(count)
    }

    /// Atomically hot-reload the store from CSV text (validates all lines before mutating live map).
    pub fn hot_reload_csv(&self, csv_text: &str, separator: char) -> Result<usize, GatewayError> {
        let parsed = parse_csv_entries(csv_text, separator, self.max_entries)?;
        Ok(self.apply_hot_reload(parsed))
    }

    /// Atomically hot-reload the store from JSON text (validates all records before mutating live map).
    pub fn hot_reload_json(&self, json_text: &str) -> Result<usize, GatewayError> {
        let parsed = parse_json_entries(json_text, self.max_entries)?;
        Ok(self.apply_hot_reload(parsed))
    }

    /// Atomically hot-reload from a CSV or JSON file on disk (auto-detects `.json` extension).
    pub fn hot_reload_file(&self, path: &Path, separator: char) -> Result<usize, GatewayError> {
        const MAX_PSK_FILE_BYTES: u64 = 16 * 1024 * 1024;
        let meta = std::fs::metadata(path).map_err(|e| {
            GatewayError::Protocol(format!(
                "failed reading PSK file '{}': {}",
                path.display(),
                e
            ))
        })?;
        if meta.len() > MAX_PSK_FILE_BYTES {
            return Err(GatewayError::Protocol(format!(
                "PSK file '{}' ({} bytes) exceeds 16 MiB safety cap",
                path.display(),
                meta.len()
            )));
        }
        let content = std::fs::read_to_string(path).map_err(|e| {
            GatewayError::Protocol(format!(
                "failed reading PSK file '{}': {}",
                path.display(),
                e
            ))
        })?;
        let is_json = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        if is_json {
            self.hot_reload_json(&content)
        } else {
            self.hot_reload_csv(&content, separator)
        }
    }

    /// Capture a point-in-time metrics snapshot.
    pub fn metrics(&self) -> PskMetricsSnapshot {
        PskMetricsSnapshot {
            entries_count: self.entries.len(),
            lookups_total: self.lookups_total.load(Ordering::Relaxed),
            lookups_hit: self.lookups_hit.load(Ordering::Relaxed),
            lookups_miss: self.lookups_miss.load(Ordering::Relaxed),
            verifications_ok: self.verifications_ok.load(Ordering::Relaxed),
            verifications_failed: self.verifications_failed.load(Ordering::Relaxed),
            reloads_total: self.reloads_total.load(Ordering::Relaxed),
        }
    }

    fn apply_hot_reload(&self, entries: Vec<PskEntry>) -> usize {
        let mut keep = HashSet::with_capacity(entries.len());
        for entry in entries {
            keep.insert(entry.id.clone());
            self.entries.insert(entry.id.clone(), entry);
        }
        self.entries.retain(|k, _| keep.contains(k));
        self.reloads_total.fetch_add(1, Ordering::Relaxed);
        keep.len()
    }
}

fn validate_psk_id(id: &str) -> Result<(), GatewayError> {
    if id.is_empty() || id.len() > MAX_PSK_ID_LEN {
        return Err(GatewayError::Protocol(format!(
            "PSK identity length must be in 1..={}",
            MAX_PSK_ID_LEN
        )));
    }
    if id
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == b'+' || b == b'#' || b == b'/')
    {
        return Err(GatewayError::Protocol(format!(
            "PSK identity '{}' contains forbidden control or wildcard characters",
            id
        )));
    }
    Ok(())
}

fn validate_psk_secret(secret: &[u8]) -> Result<(), GatewayError> {
    if secret.is_empty() || secret.len() > MAX_PSK_SECRET_BYTES {
        return Err(GatewayError::Protocol(format!(
            "PSK secret length must be in 1..={} bytes",
            MAX_PSK_SECRET_BYTES
        )));
    }
    Ok(())
}

fn decode_secret_str(raw: &str) -> Result<Vec<u8>, GatewayError> {
    if let Some(hex_body) = raw.strip_prefix("hex:") {
        hex::decode(hex_body.trim())
            .map_err(|e| GatewayError::Protocol(format!("invalid hex: PSK secret: {}", e)))
    } else {
        Ok(raw.as_bytes().to_vec())
    }
}

fn parse_csv_entries(
    csv_text: &str,
    separator: char,
    max_entries: usize,
) -> Result<Vec<PskEntry>, GatewayError> {
    let now = now_epoch_ms();
    let mut out = Vec::new();
    for (idx, raw_line) in csv_text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_id, raw_secret)) = line.split_once(separator) else {
            return Err(GatewayError::Protocol(format!(
                "PSK CSV line {} missing separator '{}'",
                idx + 1,
                separator
            )));
        };
        let id = raw_id.trim().to_string();
        let secret = decode_secret_str(raw_secret.trim())?;
        validate_psk_id(&id)?;
        validate_psk_secret(&secret)?;
        if out.len() >= max_entries {
            return Err(GatewayError::Protocol(format!(
                "PSK CSV exceeds max entries ({})",
                max_entries
            )));
        }
        out.push(PskEntry {
            id,
            secret,
            description: None,
            enabled: true,
            updated_at_ms: now,
        });
    }
    Ok(out)
}

fn parse_json_entries(json_text: &str, max_entries: usize) -> Result<Vec<PskEntry>, GatewayError> {
    let val: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|e| GatewayError::Protocol(format!("invalid PSK JSON: {}", e)))?;
    let now = now_epoch_ms();
    let mut out = Vec::new();

    if let Some(obj) = val.as_object() {
        if obj.len() > max_entries {
            return Err(GatewayError::Protocol(format!(
                "PSK JSON exceeds max entries ({})",
                max_entries
            )));
        }
        for (id, sec_val) in obj {
            let raw = sec_val.as_str().ok_or_else(|| {
                GatewayError::Protocol(format!("PSK JSON value for '{}' must be a string", id))
            })?;
            let secret = decode_secret_str(raw)?;
            validate_psk_id(id)?;
            validate_psk_secret(&secret)?;
            out.push(PskEntry {
                id: id.clone(),
                secret,
                description: None,
                enabled: true,
                updated_at_ms: now,
            });
        }
        return Ok(out);
    }

    let records: Vec<JsonPskRecord> = serde_json::from_value(val).map_err(|e| {
        GatewayError::Protocol(format!(
            "PSK JSON must be an object or array of PSK records: {}",
            e
        ))
    })?;
    if records.len() > max_entries {
        return Err(GatewayError::Protocol(format!(
            "PSK JSON exceeds max entries ({})",
            max_entries
        )));
    }
    for rec in records {
        validate_psk_id(&rec.id)?;
        let secret = match (rec.secret, rec.secret_hex) {
            (Some(s), None) => decode_secret_str(&s)?,
            (None, Some(h)) => hex::decode(h.trim())
                .map_err(|e| GatewayError::Protocol(format!("invalid secret_hex: {}", e)))?,
            _ => {
                return Err(GatewayError::Protocol(format!(
                    "PSK record '{}' must specify either 'secret' or 'secret_hex'",
                    rec.id
                )));
            }
        };
        validate_psk_secret(&secret)?;
        out.push(PskEntry {
            id: rec.id,
            secret,
            description: rec.description,
            enabled: rec.enabled,
            updated_at_ms: now,
        });
    }
    Ok(out)
}
