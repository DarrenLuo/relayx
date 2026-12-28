//! Durable storage initialization and startup hydration for retained messages,
//! crash-safe delayed timers ([`DurableTimerStore`]), offline persistent sessions
//! ([`DurableSessionStore`]), and pure-Rust `fjall` LSM storage ([`LsmDurableStore`]).

use super::Broker;
use crate::config::BrokerConfig;
use crate::delayed::DelayedHydrateRequest;
use crate::router::Message;
use bytes::Bytes;
use relayx_proto::{MqttStr, PublishProperties, QoS};
use relayx_storage::{
    DurableSessionConfig, DurableSessionStore, DurableTimerConfig, DurableTimerStore, LsmConfig,
    LsmDurableStore, SegmentedDurableStorage, StorageBackend, SyncMode,
};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

pub(super) struct OpenedDurableStores {
    pub(super) durable_storage: Option<Arc<SegmentedDurableStorage>>,
    pub(super) storage: Option<Arc<dyn StorageBackend>>,
    pub(super) durable_timers: Option<Arc<DurableTimerStore>>,
    pub(super) durable_sessions: Option<Arc<DurableSessionStore>>,
    pub(super) lsm_store: Option<Arc<LsmDurableStore>>,
}

pub(super) fn open_all_durable_stores(
    config: &BrokerConfig,
    strict: bool,
) -> std::io::Result<OpenedDurableStores> {
    let Some(dir) = config.data_dir.as_ref() else {
        return Ok(OpenedDurableStores {
            durable_storage: None,
            storage: None,
            durable_timers: None,
            durable_sessions: None,
            lsm_store: None,
        });
    };

    let durable_storage = open_segmented_storage(dir, config, strict)?;
    let durable_timers = open_timer_store(dir, config, strict)?;
    let durable_sessions = open_session_store(dir, config, strict)?;
    let lsm_store = open_lsm_store(dir, config, strict)?;
    let storage: Option<Arc<dyn StorageBackend>> = durable_storage
        .as_ref()
        .map(|ds| Arc::clone(ds) as Arc<dyn StorageBackend>);

    Ok(OpenedDurableStores {
        durable_storage,
        storage,
        durable_timers,
        durable_sessions,
        lsm_store,
    })
}

fn open_segmented_storage(
    dir: &str,
    config: &BrokerConfig,
    strict: bool,
) -> std::io::Result<Option<Arc<SegmentedDurableStorage>>> {
    let mut storage = config.storage.clone();
    storage.sync_mode = config.storage.effective_sync_mode();
    match SegmentedDurableStorage::open_with_config(dir, storage) {
        Ok(ds) => {
            tracing::info!("Segmented durable storage opened at {}", dir);
            Ok(Some(Arc::new(ds)))
        }
        Err(e) if strict => Err(e),
        Err(e) => {
            tracing::error!("Failed to open durable storage at {}: {}", dir, e);
            Ok(None)
        }
    }
}

fn open_timer_store(
    dir: &str,
    config: &BrokerConfig,
    strict: bool,
) -> std::io::Result<Option<Arc<DurableTimerStore>>> {
    let timer_dir = Path::new(dir).join("timers");
    let timer_cfg = DurableTimerConfig {
        sync_mode: config.storage.effective_sync_mode(),
        ..DurableTimerConfig::default()
    };
    match DurableTimerStore::open_with_config(&timer_dir, timer_cfg) {
        Ok(ts) => {
            tracing::info!("Durable timer store opened at {}", timer_dir.display());
            Ok(Some(Arc::new(ts)))
        }
        Err(e) if strict => Err(e),
        Err(e) => {
            tracing::error!(
                "Failed to open durable timer store at {}: {}",
                timer_dir.display(),
                e
            );
            Ok(None)
        }
    }
}

fn open_session_store(
    dir: &str,
    config: &BrokerConfig,
    strict: bool,
) -> std::io::Result<Option<Arc<DurableSessionStore>>> {
    let sess_dir = Path::new(dir).join("sessions");
    let sess_cfg = DurableSessionConfig {
        max_messages_per_client: config.max_mqueue_len.max(10_000),
        // A single QoS exchange updates the session WAL several times. Batch
        // its syncs while preserving explicit periodic and OS-buffered policies.
        sync_mode: match config.storage.effective_sync_mode() {
            SyncMode::Always => SyncMode::PeriodicMs(50),
            mode => mode,
        },
        ..DurableSessionConfig::default()
    };
    match DurableSessionStore::open_with_config(&sess_dir, sess_cfg) {
        Ok(ss) => {
            tracing::info!("Durable session store opened at {}", sess_dir.display());
            Ok(Some(Arc::new(ss)))
        }
        Err(e) if strict => Err(e),
        Err(e) => {
            tracing::error!(
                "Failed to open durable session store at {}: {}",
                sess_dir.display(),
                e
            );
            Ok(None)
        }
    }
}

fn open_lsm_store(
    dir: &str,
    config: &BrokerConfig,
    strict: bool,
) -> std::io::Result<Option<Arc<LsmDurableStore>>> {
    let lsm_dir = Path::new(dir).join("lsm");
    let lsm_cfg = LsmConfig {
        sync_mode: config.storage.effective_sync_mode(),
        max_session_messages_per_client: config.max_mqueue_len.max(10_000),
        ..LsmConfig::default()
    };
    match LsmDurableStore::open_with_config(&lsm_dir, lsm_cfg) {
        Ok(store) => {
            tracing::info!("LSM durable store opened at {}", lsm_dir.display());
            Ok(Some(Arc::new(store)))
        }
        Err(e) if strict => Err(e),
        Err(e) => {
            tracing::error!(
                "Failed to open LSM durable store at {}: {}",
                lsm_dir.display(),
                e
            );
            Ok(None)
        }
    }
}

pub(super) fn hydrate_from_all_stores(broker: &Arc<Broker>) {
    if let Some(st) = &broker.storage {
        hydrate_legacy_wal(broker, st.as_ref());
    }
    if let Some(ds) = &broker.durable_sessions {
        broker.cm.hydrate_durable_sessions(ds.as_ref(), broker);
    }
    if let Some(ts) = &broker.durable_timers {
        let pending = ts.load_pending();
        if !pending.is_empty() {
            let weak = Arc::downgrade(broker);
            let node_id = broker.cluster.config.node_id.clone();
            for rec in pending {
                broker
                    .delayed
                    .hydrate_timer_record(rec, weak.clone(), node_id.clone());
            }
        }
    }
}

fn hydrate_legacy_wal(broker: &Arc<Broker>, storage: &dyn StorageBackend) {
    let Ok(snap) = storage.load_snapshot() else {
        return;
    };
    for r in snap.retained.into_values() {
        let msg = Arc::new(Message {
            topic: MqttStr::from(r.topic),
            payload: Bytes::from(r.payload),
            qos: QoS::from_u8(r.qos).unwrap_or(QoS::AtMostOnce),
            retain: true,
            sender_session_id: 0,
            properties: (r.message_expiry_interval.is_some() || r.content_type.is_some()).then(
                || {
                    Box::new(PublishProperties {
                        message_expiry_interval: r.message_expiry_interval,
                        content_type: r.content_type.map(MqttStr::from),
                        ..Default::default()
                    })
                },
            ),
            created_at: Instant::now(),
        });
        let cnt = broker.retainer.store(msg);
        broker
            .metrics
            .retained_count
            .store(cnt as u64, Ordering::Relaxed);
    }
    if broker.durable_sessions.is_none() {
        let stored_sessions: Vec<_> = snap.sessions.into_values().collect();
        if !stored_sessions.is_empty() {
            broker
                .cm
                .hydrate_persisted_sessions(stored_sessions, broker);
        }
    }
    if broker.durable_timers.is_none() && !snap.delayed.is_empty() {
        let weak = Arc::downgrade(broker);
        let node_id = broker.cluster.config.node_id.clone();
        for d in snap.delayed.into_values() {
            let id = d.id.parse::<u64>().unwrap_or(1);
            let interval_secs = d.publish_at_ms.saturating_sub(d.created_at_ms) / 1000;
            broker.delayed.hydrate(DelayedHydrateRequest {
                id,
                broker_weak: weak.clone(),
                node: node_id.clone(),
                target_topic: d.topic,
                payload: Bytes::from(d.payload),
                qos: QoS::from_u8(d.qos).unwrap_or(QoS::AtMostOnce),
                retain: d.retain,
                from_clientid: d.from_client_id.unwrap_or_default(),
                publish_at_ms: d.created_at_ms,
                deliver_at_ms: d.publish_at_ms,
                delay_interval_secs: interval_secs,
            });
        }
    }
}
