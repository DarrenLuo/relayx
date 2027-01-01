//! MQTT File Transfer protocol handler (`$file/{file_id}/{init|offset|fin}`).
//!
//! Bridges MQTT publishes targeting the `$file/` system topic namespace directly onto
//! [`relayx_storage::FileTransferManager`]:
//! - `$file/{file_id}/init`: JSON [`FileTransferMeta`] payload initializing staged assembly.
//! - `$file/{file_id}/{offset}`: Binary chunk payload written at byte `offset`.
//! - `$file/{file_id}/fin`, `$file/{file_id}/fin/{size}`, or
//!   `$file/{file_id}/fin/{size}/{sha256}`: Streaming SHA-256 verification and atomic promotion.

use relayx_proto::{MqttStr, ReasonCode};
use relayx_storage::{CompletedFileInfo, FileTransferError, FileTransferManager, FileTransferMeta};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Parsed MQTT File Transfer topic command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferCommand<'a> {
    /// Initialize staged upload (`$file/{file_id}/init`).
    Init {
        /// Transfer identifier.
        file_id: &'a str,
    },
    /// Write binary chunk at byte offset (`$file/{file_id}/{offset}`).
    Chunk {
        /// Transfer identifier.
        file_id: &'a str,
        /// Byte offset within the staged file.
        offset: u64,
    },
    /// Finalize, verify, and promote (`$file/{file_id}/fin[/{size}[/{sha256}]]`).
    Finalize {
        /// Transfer identifier.
        file_id: &'a str,
        /// Optional expected total byte length.
        size: Option<u64>,
        /// Optional expected SHA-256 hex digest.
        sha256: Option<&'a str>,
    },
}

/// Outcome of handling a `$file/` publish command.
#[derive(Debug)]
pub enum FileTransferOutcome {
    /// Transfer initialized cleanly.
    Initialized,
    /// Chunk written; carries updated high-water file length.
    ChunkWritten(u64),
    /// Transfer verified and promoted to completed storage.
    Completed(Box<CompletedFileInfo>),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct InitPayload {
    name: String,
    size: Option<u64>,
    #[serde(alias = "checksum", alias = "sha256")]
    checksum_sha256: Option<String>,
    #[serde(alias = "expire_at")]
    expire_at_secs: Option<u64>,
    user_data: serde_json::Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FinPayload {
    size: Option<u64>,
    #[serde(alias = "checksum", alias = "checksum_sha256")]
    sha256: Option<String>,
}

/// Parse an MQTT `$file/...` topic into a structured [`FileTransferCommand`].
///
/// Returns `None` for any topic outside `$file/` or with malformed command segments.
pub fn parse_file_topic(topic: &str) -> Option<FileTransferCommand<'_>> {
    let rest = topic.strip_prefix("$file/")?;
    let (file_id, cmd_part) = rest.split_once('/')?;
    if file_id.is_empty() || cmd_part.is_empty() {
        return None;
    }

    if cmd_part == "init" {
        return Some(FileTransferCommand::Init { file_id });
    }
    if cmd_part == "fin" {
        return Some(FileTransferCommand::Finalize {
            file_id,
            size: None,
            sha256: None,
        });
    }
    if let Some(fin_args) = cmd_part.strip_prefix("fin/") {
        return parse_fin_args(file_id, fin_args);
    }
    if let Ok(offset) = cmd_part.parse::<u64>() {
        return Some(FileTransferCommand::Chunk { file_id, offset });
    }
    None
}

fn parse_fin_args<'a>(file_id: &'a str, args: &'a str) -> Option<FileTransferCommand<'a>> {
    let mut parts = args.split('/');
    let size_str = parts.next()?;
    let size = if size_str.is_empty() {
        None
    } else {
        Some(size_str.parse::<u64>().ok()?)
    };
    let sha256 = parts.next().filter(|s| !s.is_empty());
    if parts.next().is_some() {
        return None;
    }
    Some(FileTransferCommand::Finalize {
        file_id,
        size,
        sha256,
    })
}

/// Use a fixed-length, filesystem-safe ID per mountpoint. Reserve the prefix
/// on the unmounted MQTT path so a raw client cannot name another tenant's file.
pub(crate) fn scope_file_command(
    topic: &str,
    mountpoint: &str,
) -> Result<Option<MqttStr>, ReasonCode> {
    use sha2::{Digest, Sha256};
    let Some(rest) = topic.strip_prefix("$file/") else {
        return Ok(None);
    };
    let (id, command) = rest.split_once('/').ok_or(ReasonCode::TopicNameInvalid)?;
    if mountpoint.is_empty() {
        if id.to_ascii_lowercase().starts_with("rx-tenant-") {
            return Err(ReasonCode::NotAuthorized);
        }
        return Ok(None);
    }
    relayx_storage::file_transfer::validate_file_id(id)
        .map_err(|_| ReasonCode::TopicNameInvalid)?;
    let hash = Sha256::new()
        .chain_update(mountpoint)
        .chain_update([0])
        .chain_update(id)
        .finalize();
    Ok(Some(MqttStr::from(format!(
        "$file/rx-tenant-{hash:x}/{command}"
    ))))
}

/// Execute a parsed `$file/` publish against [`FileTransferManager`].
///
/// Returns `None` if `topic` is not a recognized `$file/` command topic.
pub fn handle_file_transfer_publish(
    mgr: &FileTransferManager,
    topic: &str,
    payload: &[u8],
    client_id: Option<&str>,
) -> Option<Result<FileTransferOutcome, FileTransferError>> {
    let cmd = parse_file_topic(topic)?;
    let client_id = client_id.filter(|id| !id.is_empty());
    Some(match cmd {
        FileTransferCommand::Init { file_id } => parse_init_meta(payload, client_id)
            .and_then(|meta| mgr.init(file_id, meta))
            .map(|()| FileTransferOutcome::Initialized),
        FileTransferCommand::Chunk { file_id, offset } => mgr
            .write_chunk_for_client(file_id, offset, payload, client_id)
            .map(FileTransferOutcome::ChunkWritten),
        FileTransferCommand::Finalize {
            file_id,
            size,
            sha256,
        } => parse_metadata::<FinPayload>(payload).and_then(|body| {
            let exp_size = size.or(body.size);
            let exp_sha = sha256.or(body.sha256.as_deref());
            mgr.finalize_for_client(file_id, exp_size, exp_sha, client_id)
                .map(|info| FileTransferOutcome::Completed(Box::new(info)))
        }),
    })
}

fn parse_metadata<T: serde::de::DeserializeOwned + Default>(
    payload: &[u8],
) -> Result<T, FileTransferError> {
    if payload.is_empty() {
        return Ok(T::default());
    }
    if !payload.trim_ascii_start().starts_with(b"{") {
        return Err(FileTransferError::InvalidMetadata);
    }
    serde_json::from_slice(payload).map_err(|_| FileTransferError::InvalidMetadata)
}

fn parse_init_meta(
    payload: &[u8],
    client_id: Option<&str>,
) -> Result<FileTransferMeta, FileTransferError> {
    let parsed = parse_metadata::<InitPayload>(payload)?;
    Ok(FileTransferMeta {
        name: parsed.name,
        size: parsed.size,
        checksum_sha256: parsed.checksum_sha256,
        client_id: client_id.map(str::to_owned),
        expire_at_secs: parsed.expire_at_secs,
        user_data: parsed.user_data,
    })
}

/// Spawn a periodic background reaper cleaning up expired incomplete file transfers.
pub fn spawn_file_transfer_reaper(
    mgr: Arc<FileTransferManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if !mgr.is_enabled() {
        return;
    }
    let ttl_secs = mgr.config().transfer_ttl_secs;
    let period = Duration::from_secs((ttl_secs / 2).clamp(5, 60));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let manager = Arc::clone(&mgr);
                    let reaped = tokio::task::spawn_blocking(move || manager.reap_expired())
                        .await.expect("file transfer reaper failed");
                    if reaped > 0 {
                        tracing::info!(reaped, "Reaped expired incomplete MQTT file transfers");
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use relayx_storage::FileTransferConfig;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_init_prefers_authenticated_client_id_over_payload() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("relayx-ft-cid-{}-{}", std::process::id(), nanos));
        let mgr = FileTransferManager::new(FileTransferConfig {
            enabled: true,
            root_dir: dir.clone(),
            ..FileTransferConfig::default()
        })
        .expect("ft mgr");

        assert!(matches!(
            handle_file_transfer_publish(
                &mgr,
                "$file/auth-check/init",
                br#"{"name":"fw.bin","client_id":"spoofed-victim"}"#,
                Some("real-auth-client"),
            ),
            Some(Ok(FileTransferOutcome::Initialized))
        ));
        assert!(matches!(
            handle_file_transfer_publish(
                &mgr,
                "$file/auth-check/0",
                b"ok",
                Some("real-auth-client")
            ),
            Some(Ok(FileTransferOutcome::ChunkWritten(2)))
        ));
        match handle_file_transfer_publish(
            &mgr,
            "$file/auth-check/fin/2",
            b"",
            Some("real-auth-client"),
        ) {
            Some(Ok(FileTransferOutcome::Completed(info))) => {
                assert_eq!(info.meta.client_id.as_deref(), Some("real-auth-client"));
            }
            other => panic!("expected Completed, got {:?}", other),
        }

        let send = |topic, payload: &[u8], caller| {
            handle_file_transfer_publish(&mgr, topic, payload, Some(caller)).unwrap()
        };
        assert!(matches!(
            send("$file/t/init", b"{", "a"),
            Err(FileTransferError::InvalidMetadata)
        ));
        send("$file/t/init", b"", "a").unwrap();
        assert!(matches!(
            send("$file/t/0", b"x", "b"),
            Err(FileTransferError::WrongOwner)
        ));
        send("$file/t/0", b"x", "a").unwrap();
        assert!(matches!(
            send("$file/t/fin", b"[]", "a"),
            Err(FileTransferError::InvalidMetadata)
        ));
        assert!(matches!(
            send("$file/t/fin", b"{}", "b"),
            Err(FileTransferError::WrongOwner)
        ));
        send("$file/t/fin", b"{}", "a").unwrap();

        // JSON cannot supply an identity even when the caller is anonymous.
        assert!(matches!(
            handle_file_transfer_publish(
                &mgr,
                "$file/anon-check/init",
                br#"{"name":"anon.bin","client_id":"payload-fallback"}"#,
                None,
            ),
            Some(Ok(FileTransferOutcome::Initialized))
        ));
        assert!(matches!(
            handle_file_transfer_publish(&mgr, "$file/anon-check/0", b"ok", None),
            Some(Ok(FileTransferOutcome::ChunkWritten(2)))
        ));
        match handle_file_transfer_publish(&mgr, "$file/anon-check/fin/2", b"", None) {
            Some(Ok(FileTransferOutcome::Completed(info))) => {
                assert!(info.meta.client_id.is_none());
            }
            other => panic!("expected Completed, got {:?}", other),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
