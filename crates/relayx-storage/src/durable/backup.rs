//! CRC32-verified online backup & restore envelope for EMQX `/api/v5/backup` / `/api/v5/data/export` parity.

use super::now_ms;
use crate::StorageSnapshot;
use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

/// Feature-flag-independent canonical JSON value guaranteeing alphabetical object key order
/// even when workspace feature unification enables `serde_json/preserve_order` (`IndexMap`).
#[derive(Serialize)]
#[serde(untagged)]
enum CanonicalJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<CanonicalJson>),
    Object(BTreeMap<String, CanonicalJson>),
}

impl From<serde_json::Value> for CanonicalJson {
    fn from(value: serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(b),
            serde_json::Value::Number(n) => Self::Number(n),
            serde_json::Value::String(s) => Self::String(s),
            serde_json::Value::Array(arr) => Self::Array(arr.into_iter().map(Self::from).collect()),
            serde_json::Value::Object(map) => {
                let sorted = map.into_iter().map(|(k, v)| (k, Self::from(v))).collect();
                Self::Object(sorted)
            }
        }
    }
}

/// CRC32-verified online backup envelope for EMQX `/api/v5/backup` / `/api/v5/data/export` parity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageBackup {
    /// Backup envelope schema version ([`Self::FORMAT_VERSION`]).
    pub version: u32,
    /// Unix epoch timestamp in milliseconds when this backup was generated.
    pub created_at_ms: u64,
    /// Deterministic IEEE CRC32 checksum computed over the canonical JSON snapshot.
    pub crc32: u32,
    /// Captured durable broker state snapshot.
    pub snapshot: StorageSnapshot,
}

impl StorageBackup {
    /// Current backup envelope format version.
    pub const FORMAT_VERSION: u32 = 1;

    fn canonical_snapshot_crc(snapshot: &StorageSnapshot) -> io::Result<u32> {
        // Recursively sort all JSON object keys via `BTreeMap` so CRC32 stays 100% deterministic
        // regardless of `HashMap` iteration order or Cargo `serde_json/preserve_order` unification.
        let value = serde_json::to_value(snapshot)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let canonical = CanonicalJson::from(value);
        let snap_bytes = serde_json::to_vec(&canonical)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut h = Crc32Hasher::new();
        h.update(&snap_bytes);
        Ok(h.finalize())
    }

    /// Wrap a [`StorageSnapshot`] in a CRC32-checksummed [`StorageBackup`] envelope.
    pub fn from_snapshot(snapshot: StorageSnapshot) -> Self {
        let crc32 = Self::canonical_snapshot_crc(&snapshot).unwrap_or(0);
        Self {
            version: Self::FORMAT_VERSION,
            created_at_ms: now_ms(),
            crc32,
            snapshot,
        }
    }

    /// Serialize this backup envelope into pretty-printed JSON.
    pub fn to_json(&self) -> io::Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Parse a [`StorageBackup`] JSON (verifying its CRC32 checksum) or fall back to raw [`StorageSnapshot`] JSON.
    pub fn parse_and_verify(json: &str) -> io::Result<StorageSnapshot> {
        if let Ok(backup) = serde_json::from_str::<StorageBackup>(json) {
            let computed = Self::canonical_snapshot_crc(&backup.snapshot)?;
            if computed != backup.crc32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "backup CRC32 checksum mismatch",
                ));
            }
            return Ok(backup.snapshot);
        }
        serde_json::from_str::<StorageSnapshot>(json)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoredRetained;

    #[test]
    fn test_backup_crc_is_deterministic_across_hashmap_key_orders() {
        let mut snap_a = StorageSnapshot::default();
        let mut snap_b = StorageSnapshot::default();
        let keys = ["z/1", "a/2", "m/3", "b/4", "k/5", "c/6", "y/7", "d/8"];
        for k in keys {
            snap_a.retained.insert(
                k.to_string(),
                StoredRetained {
                    topic: k.to_string(),
                    payload: k.as_bytes().to_vec(),
                    qos: 1,
                    message_expiry_interval: None,
                    content_type: None,
                    stored_at_ms: 1000,
                },
            );
        }
        for k in keys.iter().rev() {
            snap_b.retained.insert(
                (*k).to_string(),
                StoredRetained {
                    topic: (*k).to_string(),
                    payload: k.as_bytes().to_vec(),
                    qos: 1,
                    message_expiry_interval: None,
                    content_type: None,
                    stored_at_ms: 1000,
                },
            );
        }

        let b_a = StorageBackup::from_snapshot(snap_a);
        let b_b = StorageBackup::from_snapshot(snap_b);
        assert_eq!(b_a.crc32, b_b.crc32);

        for _ in 0..10 {
            let json = b_a.to_json().expect("serialize backup");
            let restored = StorageBackup::parse_and_verify(&json).expect("verify backup CRC");
            assert_eq!(restored.retained.len(), keys.len());
        }
    }
}
