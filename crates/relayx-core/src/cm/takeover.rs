//! Cross-node session takeover, graceful eviction migration, route teardown, and Will publishing.

use super::{
    now_epoch_ms, publish_pending_will, remove_persisted, ActiveConn, ConnectionManager,
    ControlSignal,
};
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::router::{Message, Router, SessionId};
use crate::session::{NamespaceSessionLease, Session};
use relayx_cluster::SessionTransfer;
use relayx_proto::{MqttStr, PublishProperties, ReasonCode, WillMessage};
use relayx_storage::WalOp;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

impl ConnectionManager {
    // Called under the same client stripe as handoff, before sending any control signal.
    pub(super) fn check_session_owner(
        &self,
        req: &super::OpenSessionRequest,
        broker: &Broker,
    ) -> Result<(), ReasonCode> {
        let incoming = req.client_meta.username.as_deref();
        let check = |owner: Option<&str>| {
            if owner == incoming
                || (owner.is_none() && req.clean_start)
                || (owner.is_some() && req.is_superuser)
            {
                Ok(())
            } else {
                Err(ReasonCode::NotAuthorized)
            }
        };
        let id = &req.client_id;
        if let Some(active) = self.active.get(id) {
            return check(active.info.username.as_deref());
        }
        if let Some(parked) = self.parked.get(id) {
            if parked.expires_at_ms.is_some_and(|at| at <= now_epoch_ms()) {
                return Ok(());
            }
            return check(parked.session.owner_username.as_deref());
        }
        if let Some(meta) = broker
            .durable_sessions
            .as_ref()
            .and_then(|store| store.get_session_meta(id.as_str()))
        {
            if meta.expires_at_ms.is_none_or(|at| at > now_epoch_ms()) {
                return check(meta.owner_username.as_deref());
            }
        }
        Ok(())
    }

    /// Reserve a new slot under the client stripe unless a live local lease can be reused.
    pub(super) fn reserve_namespace(
        &self,
        req: &super::OpenSessionRequest,
        broker: &Broker,
    ) -> Result<Option<NamespaceSessionLease>, ReasonCode> {
        let namespaces = &broker.security.namespaces;
        let existing = if let Some(active) = self.active.get(&req.client_id) {
            active.namespace.clone()
        } else {
            self.parked
                .get(&req.client_id)
                .filter(|p| p.expires_at_ms.is_none_or(|at| at > now_epoch_ms()))
                .and_then(|p| p.session.namespace().map(str::to_owned))
        };
        let Some(target) = req.namespace.as_deref() else {
            // Tenant resolution omits disabled namespaces. Do not let a reconnect
            // take over their live sessions as an unscoped client.
            if existing
                .as_deref()
                .and_then(|ns| namespaces.get(ns))
                .is_some_and(|ns| !ns.enabled)
            {
                return Err(ReasonCode::NotAuthorized);
            }
            return Ok(None);
        };
        if existing.as_deref() != Some(target) {
            return Self::acquire_namespace(target, broker).map(Some);
        }
        if !namespaces.is_namespace_enabled(target) {
            return Err(ReasonCode::NotAuthorized);
        }
        Ok(None)
    }

    /// Convert successful quota admission into a lease owned by the incoming session.
    pub(super) fn acquire_namespace(
        namespace: &str,
        broker: &Broker,
    ) -> Result<NamespaceSessionLease, ReasonCode> {
        broker
            .security
            .namespaces
            .try_acquire_session(namespace)
            .map_err(|e| match e {
                relayx_security::NamespaceError::Disabled(_) => ReasonCode::NotAuthorized,
                _ => ReasonCode::QuotaExceeded,
            })?;
        Ok(NamespaceSessionLease::new(
            namespace.to_owned(),
            Arc::clone(&broker.security),
        ))
    }

    /// Take over an active or parked session under the caller's client stripe.
    pub(super) async fn take_local_or_parked(
        &self,
        client_id: &MqttStr,
        clean_start: bool,
        local_conn_id: Option<u64>,
        broker: &Broker,
    ) -> Option<Session> {
        if let Some((_, old_conn)) = self.active.remove(client_id) {
            if let Some(conn_id) = local_conn_id {
                broker
                    .security
                    .claim_client_takeover(client_id.as_str(), conn_id);
            }
            let mut session = Self::request_handoff(old_conn, clean_start, None).await?;
            if clean_start
                || session.session_expiry_interval == 0
                || session
                    .will
                    .as_ref()
                    .and_then(|w| w.properties.as_ref()?.will_delay_interval)
                    .unwrap_or(0)
                    == 0
            {
                publish_pending_will(&mut session, broker);
            }
            if !clean_start && session.session_expiry_interval == 0 {
                self.end_session(session, broker);
                return None;
            }
            return Some(session);
        }
        self.take_parked(client_id, clean_start, broker)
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

    fn take_parked(
        &self,
        client_id: &MqttStr,
        clean_start: bool,
        broker: &Broker,
    ) -> Option<Session> {
        if let Some(mut parked) = self.remove_parked(client_id) {
            broker
                .metrics
                .sessions_persistent
                .fetch_sub(1, Ordering::Relaxed);
            if let Some(c) = parked.expiry_cancel.take() {
                let _ = c.send(());
            }
            let now = now_epoch_ms();
            let expired = parked.expires_at_ms.is_some_and(|at| at <= now);
            if clean_start || expired || parked.will_at_ms.is_some_and(|at| at <= now) {
                publish_pending_will(&mut parked.session, broker);
            }
            if expired {
                self.end_session(parked.session, broker);
                return None;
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
        let _guard = self.lock_client(client_id).await;

        let mut sess = self
            .take_local_or_parked(&key, clean_start, None, broker)
            .await?;
        destroy_session_routes(&sess, broker);
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
        let transfer = if clean_start {
            None
        } else {
            if let Some(ds) = &broker.durable_sessions {
                let spill = ds.drain_since(client_id, ds.cursor(client_id), usize::MAX);
                sess.import_spilled_messages(spill, &broker.metrics);
            }
            Some(sess.export_transfer(&broker.cluster.config.node_id))
        };
        remove_persisted(client_id, broker);
        transfer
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
            let _guard = self.lock_client(client_id).await;
            if let Some((_, conn)) = self.active.remove(&key) {
                conn
            } else {
                // A parked Will remains owned by this node until it fires or
                // the client resumes. Eviction is neither of those events.
                if self
                    .parked
                    .get(&key)
                    .is_some_and(|p| p.will_at_ms.is_some())
                {
                    return None;
                }
                let session = self.take_parked(&key, false, broker)?;
                return self.export_eviction(session, true, broker);
            }
        };
        let sess = Self::request_handoff(old_conn, false, Some(redirect_addr)).await?;
        let _guard = self.lock_client(client_id).await;
        if self.has_local_session(client_id) {
            // A reconnect won the race with the socket handoff. Its records now
            // own the client ID, so only tear down routes for the old session ID.
            destroy_session_id_routes(&sess, broker);
            broker
                .metrics
                .sessions_active
                .fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        self.export_eviction(sess, false, broker)
    }

    /// The handoff receiver timed out. A reconnect may already own client-wide records.
    pub(crate) async fn cleanup_orphaned_handoff(&self, session: Session, broker: &Broker) {
        let _guard = self.lock_client(session.client_id.as_str()).await;
        if self.has_local_session(session.client_id.as_str()) {
            destroy_session_id_routes(&session, broker);
        } else {
            destroy_session_routes(&session, broker);
        }
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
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
        if !parked {
            sess.expires_at_ms = expiry_deadline(sess.session_expiry_interval);
        }
        if let Some(ds) = &broker.durable_sessions {
            let deadline = sess.expires_at_ms;
            if let Err(err) =
                self.persist_parked_to_durable(&mut sess, deadline, ds, &broker.metrics)
            {
                tracing::warn!(%err, "Cannot checkpoint eviction, keeping session locally");
                // Keep any unpersisted messages in memory. Retrying an ordinary
                // disconnect spill here would drain them into a failing store.
                self.park_checkpoint(sess, deadline, broker);
                return None;
            }
            // Unlike a reconnect, exporting must neither acknowledge the queue
            // cursor nor clear the donor's inflight checkpoint.
            let cid = sess.client_id.as_str();
            let spill = ds.drain_since(cid, ds.cursor(cid), usize::MAX);
            sess.import_spilled_messages(spill, &broker.metrics);
        }
        Some(sess.export_transfer(&broker.cluster.config.node_id))
    }

    /// Release the donor checkpoint only if no local reconnect has claimed it.
    pub async fn commit_evicted_session(&self, client_id: &str, broker: &Broker) {
        let _guard = self.lock_client(client_id).await;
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
        let _guard = self.lock_client(&transfer.client_id).await;
        if self.has_local_session(&transfer.client_id) {
            return false;
        }
        let mut sess = self.new_eviction_session(&transfer.client_id, broker);
        if let Some(ds) = &broker.durable_sessions {
            if let Some(meta) = ds.get_session_meta(&transfer.client_id) {
                // The checkpoint already contains these messages. Keep them on
                // disk for normal resume instead of spilling a second copy.
                transfer.queued_messages.clear();
                if transfer.inflight.is_empty() {
                    sess.import_inflight_packets(ds.load_inflight(&transfer.client_id));
                }
                sess.restore_awaiting_rel(ds.load_inbound_qos2(&transfer.client_id));
                sess.session_expiry_interval = meta.session_expiry_interval;
                transfer.owner_username = transfer.owner_username.or(meta.owner_username);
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
        let _guard = self.lock_client(client_id.as_str()).await;

        if self.active.contains_key(&client_id) {
            return false;
        }
        if transfer
            .expires_at_ms
            .is_some_and(|at| at <= now_epoch_ms())
        {
            return false;
        }
        if let Some(old) = self.take_parked(&client_id, true, broker) {
            remove_persisted(client_id.as_str(), broker);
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
        let cfg = broker.config_snapshot();
        let mut sess = Session::new(
            self.gen_session_id(),
            MqttStr::from(client_id),
            cfg.channel_capacity,
            cfg.max_inflight,
            cfg.max_mqueue_len,
            u32::MAX,
            None,
        );
        sess.mqueue_store_qos0 = cfg.mqueue_store_qos0;
        sess
    }

    fn park_eviction(&self, mut sess: Session, broker: &Broker) -> bool {
        let deadline = sess
            .expires_at_ms
            .or_else(|| expiry_deadline(sess.session_expiry_interval));
        if let Some(ds) = &broker.durable_sessions {
            if let Err(err) =
                self.persist_parked_to_durable(&mut sess, deadline, ds, &broker.metrics)
            {
                tracing::warn!(%err, "Failed to persist received session");
                remove_persisted(sess.client_id.as_str(), broker);
                return false;
            }
        } else if let Some(st) = &broker.storage {
            let mut stored = sess.export_stored();
            if let Some(at) = deadline {
                stored.saved_at_ms = at.saturating_sub(u64::from(stored.expiry_interval) * 1000);
            }
            if st.append(&WalOp::PutSession(stored)).is_err() {
                return false;
            }
        }
        self.park_checkpoint(sess, deadline, broker)
    }

    pub(super) fn park_checkpoint(
        &self,
        sess: Session,
        deadline: Option<u64>,
        broker: &Broker,
    ) -> bool {
        for (filter, opts) in &sess.subscriptions {
            let _ =
                broker.subscribe_client(&sess.client_id, filter, sess.id, *opts, sess.tx.clone());
        }
        broker
            .metrics
            .sessions_active
            .fetch_add(1, Ordering::Relaxed);
        self.park(sess, deadline, None, broker);
        true
    }
}

fn expiry_deadline(expiry: u32) -> Option<u64> {
    (expiry != u32::MAX).then(|| now_epoch_ms().saturating_add(u64::from(expiry) * 1000))
}

/// Remove all router entries, subscription metadata, ExHook notifications, and cluster route
/// registrations belonging to `session`.
pub fn destroy_session_routes(session: &Session, broker: &Broker) {
    let filters: Vec<MqttStr> = session.subscriptions.keys().cloned().collect();
    destroy_session_id_routes(session, broker);
    broker.remove_client_subscription_records(&session.client_id, &filters);
    if broker
        .exhook
        .has_hook(relayx_exhook::HookPoint::SessionTerminated)
    {
        broker.spawn_exhook_notification(|exhook| {
            let ci = relayx_exhook::HookClientInfo {
                node: broker.cluster.config.node_id.clone(),
                clientid: session.client_id.as_str().to_string(),
                ..Default::default()
            };
            async move {
                exhook.on_session_terminated(ci, "terminated").await;
            }
        });
    }
    if broker.cluster.config.enabled {
        for filter in &filters {
            let eff =
                relayx_proto::parse_exclusive_filter(filter.as_str()).unwrap_or(filter.as_str());
            broker.cluster.on_local_unsubscribe(eff);
        }
    }
}

fn destroy_session_id_routes(session: &Session, broker: &Broker) {
    destroy_session_routes_raw(session, &broker.router, &broker.metrics);
    for filter in session.subscriptions.keys() {
        if let Some(queue) = relayx_cluster::parse_queue_topic(filter.as_str()) {
            broker.remove_session_queue_consumer(queue, &session.client_id, session.id);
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

pub(super) fn publish_will_msg(
    broker: &Broker,
    session_id: SessionId,
    client_id: &str,
    username: Option<&str>,
    is_superuser: bool,
    will: WillMessage,
) {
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
    if is_superuser && msg.topic.starts_with("$delayed/") {
        // Preserve the authorization granted at CONNECT after the client has disconnected.
        if let Err(reason) =
            broker.publish_from_client_checked(msg, client_id, username, is_superuser)
        {
            tracing::warn!(client_id, ?reason, "Rejected delayed Will");
        }
    } else {
        broker.publish_from_client(msg, client_id, username);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BrokerConfig;
    use relayx_cluster::{
        ClusterCallbacks, ClusterConfig, ClusterEngine, ClusterError, EvictionConfig, NodeRole,
        RebalanceConfig, RebalancePlan, RebalanceTransfer,
    };
    use relayx_storage::DurableSessionStore;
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
        ds.upsert_session_meta_with_owner(
            CID,
            600,
            expiry_deadline(600),
            vec![sub],
            Some("alice".into()),
        )?;
        ds.enqueue(
            CID,
            SessionSpillMessage {
                queue_lease: None,
                seq: 0,
                topic: "evict/1".into(),
                payload: vec![42],
                qos: 1,
                retain: false,
                sub_id: None,
                sub_ids: Vec::new(),
                properties: None,
                enqueued_at_ms: now_epoch_ms(),
                expiry_at_ms: None,
            },
        )?;
        ds.save_inflight(
            CID,
            StoredInflightPacket {
                queue_lease: None,
                packet_id: 7,
                phase: StoredInflightPhase::PubAck,
                topic: "evict/2".into(),
                payload: vec![17],
                qos: 1,
                retain: false,
                sub_id: None,
                sub_ids: Vec::new(),
                properties: None,
                expiry_at_ms: None,
                sent_at_ms: now_epoch_ms(),
            },
        )?;
        ds.save_inbound_qos2(CID, 42)?;
        broker.cm.hydrate_durable_sessions(ds, broker);
        Ok(())
    }

    fn verify_destination(receiver: &Broker, deadline: Option<u64>) {
        assert_eq!(receiver.list_client_subscriptions(CID).len(), 1);
        let ds = receiver.durable_sessions.as_ref().unwrap();
        let meta = ds.get_session_meta(CID).unwrap();
        assert_eq!(meta.owner_username.as_deref(), Some("alice"));
        assert_eq!(meta.session_expiry_interval, 600);
        assert_eq!(meta.expires_at_ms, deadline);
        assert_eq!(ds.load_inbound_qos2(CID), [42]);
        assert_eq!(ds.load_inflight(CID)[0].packet_id, 7);
        assert_eq!(ds.drain_since(CID, 0, 10).len(), 1);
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
                    && p.session.owner_username.as_deref() == Some("alice")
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
                ..SessionTransfer::default()
            };
            assert!(!broker.cm.restore_evicted_session(stale, &broker).await);
            assert!(ds.get_session_meta(CID).is_some());

            // A rollback missing the wire owner must recover it from the checkpoint.
            let mut rollback = broker
                .cm
                .evict_local_client(CID, None, &broker)
                .await
                .unwrap();
            rollback.owner_username = None;
            assert!(broker.cm.restore_evicted_session(rollback, &broker).await);
            let receiver = Broker::try_new(BrokerConfig {
                data_dir: Some(dir.join("receiver").to_string_lossy().into_owned()),
                ..Default::default()
            })?;
            peer.set_callbacks(Arc::downgrade(&receiver) as Weak<dyn ClusterCallbacks>);
            assert_eq!(migrate(&donor, rebalance).await?, (1, 1, 0));
            assert!(!broker.cm.parked.contains_key(CID));
            assert!(ds.get_session_meta(CID).is_none());
            verify_destination(&receiver, meta.expires_at_ms);
            let received = receiver
                .cm
                .evict_local_client(CID, None, &receiver)
                .await
                .ok_or("missing migrated session")?;
            assert!(matches!(received.queued_messages.as_slice(), [msg] if msg.payload == [42]));
            let _ = stop.send(true);
            assert_eq!(received.awaiting_rel, [42]);
            assert_eq!(received.inflight[0].packet_id, 7);
            assert_eq!(received.expires_at_ms, meta.expires_at_ms);
            receiver.shutdown_subsystems();
            drop(receiver);
            broker.shutdown_subsystems();
            drop(broker);
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }
}
