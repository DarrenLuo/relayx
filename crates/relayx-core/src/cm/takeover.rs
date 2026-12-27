//! Cross-node session takeover, graceful eviction migration, route teardown, and Will publishing.

use super::{now_epoch_ms, ActiveConn, ConnectionManager, ControlSignal, ParkedSession};
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::router::{Message, Router, SessionId};
use crate::session::Session;
use relayx_cluster::SessionTransfer;
use relayx_proto::{MqttStr, PublishProperties, WillMessage};
use relayx_storage::{DurableSessionStore, WalOp};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

// SessionTransfer has no expiry field. Keep the existing receiving-node default
// when there is no local durable deadline to recover.
const TRANSFER_EXPIRY_SECS: u32 = 300;

impl ConnectionManager {
    /// Remove an active connection (via Takeover or Evict) or parked persistent session under the
    /// caller's already-held stripe lock.
    pub(super) async fn take_local_or_parked(
        &self,
        client_id: &MqttStr,
        clean_start: bool,
        evict_redirect: Option<Option<String>>,
        broker: &Broker,
    ) -> Option<Session> {
        if let Some((_, old_conn)) = self.active.remove(client_id) {
            return Self::request_handoff(old_conn, clean_start, evict_redirect).await;
        }
        self.take_parked(client_id, broker)
    }

    async fn request_handoff(
        old_conn: ActiveConn,
        clean_start: bool,
        evict_redirect: Option<Option<String>>,
    ) -> Option<Session> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let sig = match evict_redirect {
            Some(redirect_addr) => ControlSignal::Evict {
                redirect_addr,
                reply: reply_tx,
            },
            None => ControlSignal::Takeover {
                clean_start,
                reply: reply_tx,
            },
        };
        old_conn.control_tx.send(sig).await.ok()?;
        tokio::time::timeout(Duration::from_secs(2), reply_rx)
            .await
            .ok()?
            .ok()?
    }

    fn take_parked(&self, client_id: &MqttStr, broker: &Broker) -> Option<Session> {
        if let Some((_, mut parked)) = self.parked.remove(client_id) {
            broker
                .metrics
                .sessions_persistent
                .fetch_sub(1, Ordering::Relaxed);
            if let Some(c) = parked.expiry_cancel.take() {
                let _ = c.send(());
            }
            if let Some(c) = parked.will_cancel.take() {
                let _ = c.send(());
            }
            return Some(parked.session);
        }
        None
    }

    /// Execute remote takeover requested by another cluster node: disconnect old socket (`0x8E`),
    /// clean local routes, and return serialized `SessionTransfer`.
    pub async fn takeover_local_for_remote_ref(
        &self,
        client_id: &str,
        clean_start: bool,
        broker: &Broker,
    ) -> Option<SessionTransfer> {
        let key = MqttStr::from(client_id);
        let _guard = self.stripe_for(client_id).lock().await;

        let mut sess = self
            .take_local_or_parked(&key, clean_start, None, broker)
            .await?;
        destroy_session_routes(&sess, broker);
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
        if clean_start {
            if let Some(ds) = &broker.durable_sessions {
                let _ = ds.remove_client(client_id);
            }
            None
        } else {
            if let Some(ds) = &broker.durable_sessions {
                self.restore_durable_spill_on_resume(&mut sess, ds, &broker.metrics);
                let _ = ds.remove_client(client_id);
            }
            Some(sess.export_transfer(&broker.cluster.config.node_id))
        }
    }

    /// Evict a single client (active or parked), optionally redirecting via MQTT 5.0 `ServerReference`,
    /// and export its `SessionTransfer` for migration to a peer Replicant.
    pub async fn evict_local_client(
        &self,
        client_id: &str,
        redirect_addr: Option<String>,
        broker: &Broker,
    ) -> Option<SessionTransfer> {
        let key = MqttStr::from(client_id);
        let old_conn = {
            let _guard = self.stripe_for(client_id).lock().await;
            if let Some((_, conn)) = self.active.remove(&key) {
                conn
            } else {
                let session = self.take_parked(&key, broker)?;
                return self.export_eviction(session, true, broker);
            }
        };
        let sess = Self::request_handoff(old_conn, false, Some(redirect_addr)).await?;
        let _guard = self.stripe_for(client_id).lock().await;
        if self.has_local_session(client_id) {
            // A reconnect won the race with the socket handoff. Its records now
            // own the client ID, so only tear down routes for the old session ID.
            destroy_session_routes_raw(&sess, &broker.router, &broker.metrics);
            broker
                .metrics
                .sessions_active
                .fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        self.export_eviction(sess, false, broker)
    }

    fn has_local_session(&self, client_id: &str) -> bool {
        self.active.contains_key(client_id) || self.parked.contains_key(client_id)
    }

    fn export_eviction(
        &self,
        mut sess: Session,
        parked: bool,
        broker: &Broker,
    ) -> Option<SessionTransfer> {
        destroy_session_routes(&sess, broker);
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
        if let Some(ds) = &broker.durable_sessions {
            if let Err(err) = checkpoint_eviction(&mut sess, parked, ds, &broker.metrics) {
                tracing::warn!(%err, "Cannot checkpoint eviction, keeping session locally");
                // Keep any unpersisted messages in memory. Retrying an ordinary
                // disconnect spill here would drain them into a failing store.
                let deadline = ds.get_session_meta(sess.client_id.as_str()).map_or_else(
                    || expiry_deadline(sess.session_expiry_interval),
                    |meta| meta.expires_at_ms,
                );
                self.park_checkpoint(sess, deadline, broker);
                return None;
            }
            // Unlike a reconnect, exporting must neither acknowledge the queue
            // cursor nor clear the donor's inflight checkpoint.
            let cid = sess.client_id.as_str();
            let spill = ds.drain_since(cid, ds.cursor(cid), usize::MAX);
            sess.max_mqueue_len = sess.max_mqueue_len.max(spill.len());
            sess.import_spilled_messages(spill, &broker.metrics);
        }
        Some(sess.export_transfer(&broker.cluster.config.node_id))
    }

    /// Release the donor checkpoint only if no local reconnect has claimed it.
    pub async fn commit_evicted_session(&self, client_id: &str, broker: &Broker) {
        let _guard = self.stripe_for(client_id).lock().await;
        if self.has_local_session(client_id) {
            return;
        }
        if let Some(ds) = &broker.durable_sessions {
            if let Err(err) = ds.remove_client(client_id) {
                tracing::warn!(%client_id, %err, "Failed to release migrated durable session");
            }
        } else if let Some(st) = &broker.storage {
            let _ = st.append(&WalOp::DelSession(client_id.to_owned()));
        }
    }

    /// Restore a rejected or unconfirmed migration without clobbering a newer local owner.
    pub async fn restore_evicted_session(
        &self,
        mut transfer: SessionTransfer,
        broker: &Broker,
    ) -> bool {
        let _guard = self.stripe_for(&transfer.client_id).lock().await;
        if self.has_local_session(&transfer.client_id) {
            return false;
        }
        let mut sess = self.new_eviction_session(&transfer.client_id, broker);
        if let Some(ds) = &broker.durable_sessions {
            if let Some(meta) = ds.get_session_meta(&transfer.client_id) {
                // The checkpoint already contains these messages. Keep them on
                // disk for normal resume instead of spilling a second copy.
                transfer.queued_messages.clear();
                sess.import_inflight_packets(ds.load_inflight(&transfer.client_id));
                sess.session_expiry_interval = meta.session_expiry_interval;
                sess.import_transfer(transfer);
                return self.park_checkpoint(sess, meta.expires_at_ms, broker);
            }
        }
        sess.import_transfer(transfer);
        self.park_eviction(sess, broker)
    }

    /// Receive an evicted session migrated from a draining peer node and park it ready for reconnect.
    /// Cleans up any previously parked session for the same `client_id` before installing new routes.
    pub async fn receive_evicted_session(
        &self,
        transfer: SessionTransfer,
        broker: &Broker,
    ) -> bool {
        let client_id = MqttStr::from(transfer.client_id.clone());
        let _guard = self.stripe_for(client_id.as_str()).lock().await;

        if self.active.contains_key(&client_id) {
            return false;
        }
        if let Some(old) = self.take_parked(&client_id, broker) {
            destroy_session_routes(&old, broker);
            broker
                .metrics
                .sessions_active
                .fetch_sub(1, Ordering::Relaxed);
        }

        let mut sess = self.new_eviction_session(&transfer.client_id, broker);
        sess.import_transfer(transfer);
        self.park_eviction(sess, broker)
    }

    fn new_eviction_session(&self, client_id: &str, broker: &Broker) -> Session {
        let mut sess = Session::new(
            self.gen_session_id(),
            MqttStr::from(client_id),
            broker.config.channel_capacity,
            broker.config.max_inflight,
            broker.config.max_mqueue_len,
            TRANSFER_EXPIRY_SECS,
            None,
        );
        sess.mqueue_store_qos0 = broker.config.mqueue_store_qos0;
        sess
    }

    fn park_eviction(&self, mut sess: Session, broker: &Broker) -> bool {
        let expiry = sess.session_expiry_interval;
        if let Some(ds) = &broker.durable_sessions {
            self.persist_parked_to_durable(&mut sess, expiry, ds, &broker.metrics);
        } else if let Some(st) = &broker.storage {
            let _ = st.append(&WalOp::PutSession(sess.export_stored()));
        }
        self.park_checkpoint(sess, expiry_deadline(expiry), broker)
    }

    fn park_checkpoint(&self, sess: Session, deadline: Option<u64>, broker: &Broker) -> bool {
        let client_id = sess.client_id.clone();
        for (filter, opts) in &sess.subscriptions {
            let _ = broker.subscribe_client(&client_id, filter, sess.id, *opts, sess.tx.clone());
        }
        let expiry_cancel = deadline.and_then(|at| {
            let weak = broker.self_weak.get()?.clone();
            let id = sess.id;
            let key = client_id.clone();
            let delay = Duration::from_millis(at.saturating_sub(now_epoch_ms()));
            let (tx, rx) = oneshot::channel();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {
                        if let Some(broker) = weak.upgrade() {
                            broker.cm.expire_parked_session(&key, id, &broker).await;
                        }
                    }
                    _ = rx => {}
                }
            });
            Some(tx)
        });
        self.parked.insert(
            client_id,
            ParkedSession {
                session: sess,
                expiry_cancel,
                will_cancel: None,
            },
        );
        broker
            .metrics
            .sessions_active
            .fetch_add(1, Ordering::Relaxed);
        broker
            .metrics
            .sessions_persistent
            .fetch_add(1, Ordering::Relaxed);
        true
    }
}

fn expiry_deadline(expiry: u32) -> Option<u64> {
    (expiry != u32::MAX).then(|| now_epoch_ms().saturating_add(u64::from(expiry) * 1000))
}

/// Append deliveries still in memory to the existing durable queue before reading
/// it back. A parked session keeps its original expiry deadline across retries.
fn checkpoint_eviction(
    sess: &mut Session,
    parked: bool,
    ds: &DurableSessionStore,
    metrics: &BrokerMetrics,
) -> std::io::Result<()> {
    let cid = sess.client_id.clone();
    if !parked || ds.get_session_meta(cid.as_str()).is_none() {
        let expiry = sess.session_expiry_interval;
        ds.upsert_session_meta(
            cid.as_str(),
            expiry,
            expiry_deadline(expiry),
            sess.export_stored_subs(),
        )?;
        for packet in sess.export_inflight_packets() {
            ds.save_inflight(cid.as_str(), packet)?;
        }
    }
    let mut pending = sess.drain_for_durable_spill(metrics).into_iter();
    while let Some(msg) = pending.next() {
        if let Err(err) = ds.enqueue(cid.as_str(), msg.clone()) {
            sess.import_spilled_messages(std::iter::once(msg).chain(pending).collect(), metrics);
            return Err(err);
        }
    }
    Ok(())
}

/// Remove all router entries, subscription metadata, ExHook notifications, and cluster route
/// registrations belonging to `session`.
pub fn destroy_session_routes(session: &Session, broker: &Broker) {
    let filters: Vec<MqttStr> = session.subscriptions.keys().cloned().collect();
    destroy_session_routes_raw(session, &broker.router, &broker.metrics);
    broker.remove_client_subscription_records(&session.client_id, &filters);
    if broker
        .exhook
        .has_hook(relayx_exhook::HookPoint::SessionTerminated)
    {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let exhook = Arc::clone(&broker.exhook);
            let ci = relayx_exhook::HookClientInfo {
                node: broker.cluster.config.node_id.clone(),
                clientid: session.client_id.as_str().to_string(),
                ..Default::default()
            };
            handle.spawn(async move {
                exhook.on_session_terminated(ci, "terminated").await;
            });
        }
    }
    if broker.cluster.config.enabled {
        for filter in &filters {
            let eff =
                relayx_proto::parse_exclusive_filter(filter.as_str()).unwrap_or(filter.as_str());
            broker.cluster.on_local_unsubscribe(eff);
        }
    }
}

/// Unsubscribe every topic filter in `session` directly from `router` and decrement `metrics`.
pub fn destroy_session_routes_raw(session: &Session, router: &Router, metrics: &BrokerMetrics) {
    let mut removed = 0u64;
    for filter in session.subscriptions.keys() {
        if router.unsubscribe(filter.as_str(), session.id) {
            removed += 1;
        }
    }
    if removed > 0 {
        metrics
            .subscriptions_active
            .fetch_sub(removed, Ordering::Relaxed);
    }
}

pub(super) fn publish_will_msg(broker: &Arc<Broker>, session_id: SessionId, will: WillMessage) {
    let props = will.properties.map(|wp| {
        Box::new(PublishProperties {
            payload_format_indicator: wp.payload_format_indicator,
            message_expiry_interval: wp.message_expiry_interval,
            topic_alias: None,
            response_topic: wp.response_topic,
            correlation_data: wp.correlation_data,
            user_properties: wp.user_properties,
            subscription_identifiers: Vec::new(),
            content_type: wp.content_type,
        })
    });
    let msg = Arc::new(Message {
        topic: will.topic,
        payload: will.payload,
        qos: will.qos,
        retain: will.retain,
        sender_session_id: session_id,
        properties: props,
        created_at: Instant::now(),
    });
    broker.publish(msg);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BrokerConfig;
    use relayx_cluster::{
        ClusterCallbacks, ClusterConfig, ClusterEngine, ClusterError, EvictionConfig, NodeRole,
        RebalanceConfig, RebalancePlan, RebalanceTransfer,
    };
    use relayx_storage::{
        SessionSpillMessage, StoredInflightPacket, StoredInflightPhase, StoredSub,
    };
    use std::io;
    use std::sync::Weak;
    use tokio::sync::watch;

    const CID: &str = "offline-client";

    fn engine(node: &str) -> Arc<ClusterEngine> {
        ClusterEngine::new(ClusterConfig {
            enabled: true,
            node_id: node.into(),
            bind_addr: "127.0.0.1:0".into(),
            advertise_addr: "127.0.0.1:0".into(),
            role: NodeRole::Replicant,
            ..Default::default()
        })
    }

    fn seed_durable_session(broker: &Arc<Broker>, ds: &DurableSessionStore) -> io::Result<()> {
        let sub = StoredSub {
            filter: "evict/#".into(),
            qos: 1,
            no_local: false,
            retain_as_published: false,
            retain_handling: 0,
            sub_id: None,
        };
        ds.upsert_session_meta(CID, 600, expiry_deadline(600), vec![sub])?;
        ds.enqueue(
            CID,
            SessionSpillMessage {
                seq: 0,
                topic: "evict/1".into(),
                payload: vec![42],
                qos: 1,
                retain: false,
                sub_id: None,
                enqueued_at_ms: now_epoch_ms(),
                expiry_at_ms: None,
            },
        )?;
        ds.save_inflight(
            CID,
            StoredInflightPacket {
                packet_id: 7,
                phase: StoredInflightPhase::PubAck,
                topic: "evict/2".into(),
                payload: vec![17],
                qos: 1,
                retain: false,
                sub_id: None,
                sent_at_ms: now_epoch_ms(),
            },
        )?;
        broker.cm.hydrate_durable_sessions(ds, broker);
        Ok(())
    }

    async fn migrate(
        engine: &Arc<ClusterEngine>,
        rebalance: bool,
    ) -> Result<(u64, u64, u64), ClusterError> {
        if !rebalance {
            let report = engine.try_evict_all(EvictionConfig::default()).await?;
            engine.eviction.reset();
            return Ok((
                report.evicted_connections,
                report.migrated_sessions,
                report.failed_migrations,
            ));
        }
        let plan = RebalancePlan {
            total_to_migrate: 1,
            transfers: vec![RebalanceTransfer {
                donor_node: "donor".into(),
                recipient_node: "peer".into(),
                recipient_mqtt_addr: String::new(),
                conn_quota: 1,
            }],
            ..Default::default()
        };
        let cfg = RebalanceConfig {
            wait_takeover_secs: 0,
            ..Default::default()
        };
        let status = engine
            .rebalance
            .execute_local_donor_plan(plan, "donor", &cfg, engine)
            .await?;
        Ok((
            status.migrated_connections,
            status.migrated_sessions,
            status.failed_migrations,
        ))
    }

    #[tokio::test]
    async fn eviction_and_rebalance_preserve_donor_until_peer_accepts(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for rebalance in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "relayx-evict-{}-{}-{rebalance}",
                std::process::id(),
                now_epoch_ms()
            ));
            std::fs::create_dir(&dir)?;
            let broker = Broker::try_new(BrokerConfig {
                data_dir: Some(dir.to_string_lossy().into_owned()),
                ..Default::default()
            })?;
            let ds = broker
                .durable_sessions
                .as_ref()
                .ok_or("missing session store")?;
            seed_durable_session(&broker, ds)?;
            let meta = ds.get_session_meta(CID).ok_or("missing durable metadata")?;
            let original_id = broker
                .cm
                .parked
                .get(CID)
                .ok_or("missing parked session")?
                .session
                .id;
            let donor = engine("donor");
            donor.set_callbacks(Arc::downgrade(&broker) as Weak<dyn ClusterCallbacks>);
            assert_eq!(migrate(&donor, rebalance).await?, (0, 0, 1));
            assert!(broker
                .cm
                .parked
                .get(CID)
                .is_some_and(|p| p.session.id == original_id));
            assert!(ds.get_session_meta(CID).is_some());

            // A real peer with no receiving callback rejects the request.
            let peer = engine("peer");
            let (stop, rx) = watch::channel(false);
            let addr = peer.start(rx).await?;
            donor.try_join(&addr.to_string()).await?;
            assert_eq!(migrate(&donor, rebalance).await?, (1, 0, 1));
            assert!(broker
                .cm
                .parked
                .get(CID)
                .is_some_and(|p| p.session.id != original_id
                    && p.expiry_cancel.is_some()
                    && p.session.has_inflight()));
            assert_eq!(broker.list_client_subscriptions(CID).len(), 1);
            assert_eq!(broker.metrics.sessions_active.load(Ordering::Relaxed), 1);
            assert_eq!(
                broker.metrics.sessions_persistent.load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                ds.get_session_meta(CID).and_then(|m| m.expires_at_ms),
                meta.expires_at_ms
            );
            assert_eq!(ds.cursor(CID), 0);
            assert_eq!(ds.drain_since(CID, 0, 10).len(), 1);
            assert_eq!(ds.load_inflight(CID).len(), 1);

            // Stale responses must leave the new parked owner alone.
            broker.cm.commit_evicted_session(CID, &broker).await;
            let stale = SessionTransfer {
                client_id: CID.into(),
                subscriptions: vec![],
                queued_messages: vec![],
            };
            assert!(!broker.cm.restore_evicted_session(stale, &broker).await);
            assert!(ds.get_session_meta(CID).is_some());
            let receiver = Broker::new(BrokerConfig::default());
            peer.set_callbacks(Arc::downgrade(&receiver) as Weak<dyn ClusterCallbacks>);
            assert_eq!(migrate(&donor, rebalance).await?, (1, 1, 0));
            assert!(!broker.cm.parked.contains_key(CID));
            assert!(ds.get_session_meta(CID).is_none());
            assert_eq!(receiver.list_client_subscriptions(CID).len(), 1);
            let received = receiver
                .cm
                .evict_local_client(CID, None, &receiver)
                .await
                .ok_or("missing migrated session")?;
            assert!(matches!(received.queued_messages.as_slice(), [msg] if msg.payload == [42]));
            let _ = stop.send(true);
            receiver.shutdown_subsystems();
            broker.shutdown_subsystems();
            drop(broker);
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }
}
