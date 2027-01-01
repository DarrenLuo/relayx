//! Connection Manager mirroring `emqx_cm` & `emqx_cm_takeover`.
//!
//! Coordinates active client registration, local & cross-node atomic session takeover (`0x8E`),
//! cross-node client kick, persistent detached sessions (`session_expiry_interval > 0`),
//! WAL session persistence across restarts, and delayed Will messages.

mod durable;
mod takeover;

pub use relayx_common::time::now_epoch_ms;
pub use takeover::{destroy_session_routes, destroy_session_routes_raw};

use crate::broker::Broker;
use crate::router::SessionId;
use crate::session::{NamespaceSessionLease, Session};
use ahash::RandomState;
use dashmap::{DashMap, DashSet};
use relayx_proto::{MqttStr, ReasonCode, WillMessage};
use relayx_storage::WalOp;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use takeover::publish_will_msg;
use tokio::sync::{mpsc, oneshot, Mutex, MutexGuard, Notify};

const NUM_STRIPES: usize = 64;

/// Control-plane message pushed from [`ConnectionManager`] to an active connection task.
pub enum ControlSignal {
    /// Another connection (local or remote cluster node) took over this session.
    Takeover {
        /// Whether the new client requested a clean session start.
        clean_start: bool,
        /// Channel returning the previous [`Session`] when `clean_start == false`.
        reply: oneshot::Sender<Option<Session>>,
    },
    /// Administrative kick via `/api/v5/clients/{clientid}` DELETE.
    Kick {
        /// Acknowledgement channel signaled once disconnect has been encoded.
        reply: oneshot::Sender<bool>,
    },
    /// Graceful node eviction (disconnects client with optional MQTT 5.0 ServerReference redirect and exports session).
    Evict {
        /// Optional MQTT 5.0 `ServerReference` address for client redirection.
        redirect_addr: Option<String>,
        /// Channel returning the evicted [`Session`] for migration to a peer node.
        reply: oneshot::Sender<Option<Session>>,
    },
    /// Broker shutting down cleanly.
    Shutdown,
}

/// Serializable runtime view of a connected MQTT client for `/api/v5/clients` and `$SYS` events.
#[derive(Debug, Clone, Serialize)]
pub struct ClientInfoView {
    /// MQTT client identifier.
    pub clientid: String,
    /// Authenticated username, if provided.
    pub username: Option<String>,
    /// Cluster node identifier hosting this connection.
    pub node: String,
    /// Peer IP address string.
    pub ip_address: String,
    /// MQTT protocol version byte (`4` = v3.1.1, `5` = v5.0).
    pub proto_ver: u8,
    /// Client `clean_start` / `clean_session` flag.
    pub clean_start: bool,
    /// Negotiated keepalive interval in seconds.
    pub keepalive: u16,
    /// Transport label (`"tcp"`, `"tls"`, `"ws"`, `"wss"`).
    pub transport: &'static str,
    /// Whether the client is currently online.
    pub connected: bool,
    /// Connection establishment timestamp (Unix epoch ms).
    pub connected_at: u64,
}

pub(super) struct ActiveConn {
    pub(super) conn_id: u64,
    session_id: SessionId,
    namespace: Option<String>,
    pub(super) control_tx: mpsc::Sender<ControlSignal>,
    pub(super) info: ClientInfoView,
}

pub(super) struct ParkedSession {
    pub(super) session: Session,
    pub(super) expiry_cancel: Option<oneshot::Sender<()>>,
    expires_at_ms: Option<u64>,
    will_at_ms: Option<u64>,
}

/// Parameters for opening, resuming, or taking over a client session via [`ConnectionManager::open_session`].
pub struct OpenSessionRequest {
    /// MQTT client identifier.
    pub client_id: MqttStr,
    /// Resolved tenant whose quota must be reserved before takeover.
    pub namespace: Option<String>,
    /// Whether the incoming principal can take over another user's session.
    pub is_superuser: bool,
    /// Whether to discard any existing persistent session state.
    pub clean_start: bool,
    /// Negotiated MQTT 5.0 session expiry interval in seconds.
    pub session_expiry_interval: u32,
    /// Negotiated maximum outbound QoS 1/2 inflight window.
    pub max_inflight: u16,
    /// Maximum per-session outbound message queue length.
    pub max_mqueue_len: usize,
    /// Bounded delivery channel capacity.
    pub channel_capacity: usize,
    /// Optional validated Last Will message.
    pub will: Option<WillMessage>,
    /// Client connection metadata view.
    pub client_meta: ClientInfoView,
}

/// Result returned by [`ConnectionManager::open_session`].
pub struct OpenSessionResult {
    /// Unique connection instance identifier.
    pub conn_id: u64,
    /// Active or resumed session state machine.
    pub session: Session,
    /// Whether an existing session was resumed (`CONNACK.session_present`).
    pub session_present: bool,
    /// Receiver for takeover, kick, eviction, and shutdown control signals.
    pub control_rx: mpsc::Receiver<ControlSignal>,
}

#[derive(Default)]
struct ConnectionTasks {
    count: AtomicUsize,
    drained: Notify,
}

/// Counts a connection until its final session teardown or handoff returns.
#[must_use]
pub struct ConnectionTaskGuard(Arc<ConnectionTasks>);

impl Drop for ConnectionTaskGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

/// Keeps only this generated identifier unavailable while authentication runs.
pub(crate) struct AutoIdReservation<'a> {
    pending: &'a DashSet<MqttStr, RandomState>,
    pub(crate) id: MqttStr,
}

impl Drop for AutoIdReservation<'_> {
    fn drop(&mut self) {
        self.pending.remove(&self.id);
    }
}

// Serialize operations for the claimed ID while the stripe is released for cluster RPCs.
struct ClusterClaim<'a> {
    manager: &'a ConnectionManager,
    id: &'a MqttStr,
}

impl Drop for ClusterClaim<'_> {
    fn drop(&mut self) {
        if let Some((_, done)) = self.manager.cluster_claims.remove(self.id) {
            done.notify_waiters();
        }
    }
}

/// Striped registry managing active MQTT connections and parked persistent sessions.
pub struct ConnectionManager {
    pub(super) active: DashMap<MqttStr, ActiveConn, RandomState>,
    pub(super) parked: DashMap<MqttStr, ParkedSession, RandomState>,
    parked_by_id: DashMap<SessionId, MqttStr, RandomState>,
    dirty_parked: DashSet<MqttStr, RandomState>,
    dirty_parked_count: AtomicUsize,
    spill_stripes: Vec<parking_lot::Mutex<()>>,
    pending_auto_ids: DashSet<MqttStr, RandomState>,
    cluster_claims: DashMap<MqttStr, Arc<Notify>, RandomState>,
    stripes: Vec<Mutex<()>>,
    stripe_hasher: RandomState,
    next_conn_id: AtomicU64,
    next_session_id: AtomicU64,
    tasks: Arc<ConnectionTasks>,
    pub(crate) subsystems_stopped: AtomicBool,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionManager {
    /// Construct an empty striped connection manager.
    pub fn new() -> Self {
        let mut stripes = Vec::with_capacity(NUM_STRIPES);
        for _ in 0..NUM_STRIPES {
            stripes.push(Mutex::new(()));
        }
        Self {
            active: DashMap::with_hasher(RandomState::new()),
            parked: DashMap::with_hasher(RandomState::new()),
            parked_by_id: DashMap::with_hasher(RandomState::new()),
            dirty_parked: DashSet::with_hasher(RandomState::new()),
            dirty_parked_count: AtomicUsize::new(0),
            spill_stripes: (0..NUM_STRIPES)
                .map(|_| parking_lot::Mutex::new(()))
                .collect(),
            pending_auto_ids: DashSet::with_hasher(RandomState::new()),
            cluster_claims: DashMap::with_hasher(RandomState::new()),
            stripes,
            stripe_hasher: RandomState::new(),
            next_conn_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
            tasks: Arc::default(),
            subsystems_stopped: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn stripe_for(&self, client_id: &str) -> &Mutex<()> {
        let idx = (self.stripe_hasher.hash_one(client_id) as usize) % NUM_STRIPES;
        &self.stripes[idx]
    }

    // Lock order: client stripe, spill stripe, parked shard. Release before publishing a Will.
    fn spill_stripe_for(&self, client_id: &str) -> &parking_lot::Mutex<()> {
        &self.spill_stripes[self.stripe_hasher.hash_one(client_id) as usize % NUM_STRIPES]
    }

    fn remove_parked(&self, key: &MqttStr) -> Option<ParkedSession> {
        let _spill = self.spill_stripe_for(key).lock();
        let (_, parked) = self.parked.remove(key)?;
        self.parked_by_id.remove(&parked.session.id);
        self.clear_dirty_if(key, || true);
        Some(parked)
    }

    async fn lock_client(&self, client_id: &str) -> MutexGuard<'_, ()> {
        loop {
            let guard = self.stripe_for(client_id).lock().await;
            if let Some(done) = self
                .cluster_claims
                .get(client_id)
                .map(|n| n.clone().notified_owned())
            {
                drop(guard);
                done.await;
            } else {
                return guard;
            }
        }
    }

    /// Register before admitting a connection or opening its session.
    pub fn begin_connection_task(&self) -> ConnectionTaskGuard {
        self.tasks.count.fetch_add(1, Ordering::AcqRel);
        ConnectionTaskGuard(self.tasks.clone())
    }

    /// Return the number of tasks still running at the shutdown deadline.
    pub async fn wait_connection_tasks_drain(&self, deadline: std::time::Instant) -> usize {
        loop {
            let drained = self.tasks.drained.notified();
            if self.tasks.count.load(Ordering::Acquire) == 0 {
                return 0;
            }
            if tokio::time::timeout_at(deadline.into(), drained)
                .await
                .is_err()
            {
                return self.tasks.count.load(Ordering::Acquire);
            }
        }
    }

    fn id_in_use(&self, broker: &Broker, id: &MqttStr) -> bool {
        self.active.contains_key(id)
            || self.parked.contains_key(id)
            || self.cluster_claims.contains_key(id)
            || broker
                .durable_sessions
                .as_ref()
                .is_some_and(|ds| ds.get_session_meta(id.as_str()).is_some())
    }

    pub(crate) fn reserve_auto_id(&self, broker: &Broker, seed: &str) -> AutoIdReservation<'_> {
        let mut id = MqttStr::from(seed);
        loop {
            if !self.id_in_use(broker, &id) && self.pending_auto_ids.insert(id.clone()) {
                return AutoIdReservation {
                    pending: &self.pending_auto_ids,
                    id,
                };
            }
            let node = self.stripe_hasher.hash_one(&broker.cluster.config.node_id);
            let nonce = RandomState::new().hash_one((seed, now_epoch_ms(), node));
            id = MqttStr::from(format!("relayx-auto-{node:016x}-{nonce:016x}"));
        }
    }

    /// Allocate a globally unique monotonically increasing [`SessionId`].
    #[inline]
    pub fn gen_session_id(&self) -> SessionId {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Hydrate persisted offline sessions from WAL storage on node startup.
    pub fn hydrate_persisted_sessions(
        &self,
        sessions: Vec<relayx_storage::StoredSession>,
        broker: &Arc<Broker>,
    ) {
        let now_ms = now_epoch_ms();
        let cfg = broker.config_snapshot();
        for stored in sessions {
            let elapsed_secs = now_ms.saturating_sub(stored.saved_at_ms) / 1000;
            if stored.expiry_interval < u32::MAX && elapsed_secs >= stored.expiry_interval as u64 {
                continue;
            }
            let client_id = MqttStr::from(stored.client_id.clone());
            let mut sess = Session::new(
                self.gen_session_id(),
                client_id.clone(),
                cfg.channel_capacity,
                cfg.max_inflight,
                cfg.max_mqueue_len,
                stored.expiry_interval,
                None,
            );
            sess.mqueue_store_qos0 = cfg.mqueue_store_qos0;
            let deadline = (stored.expiry_interval != u32::MAX).then(|| {
                stored
                    .saved_at_ms
                    .saturating_add(u64::from(stored.expiry_interval) * 1000)
            });
            sess.import_stored(stored);
            self.park_checkpoint(sess, deadline, broker);
        }
    }

    /// Atomically open or resume/takeover (locally or across cluster) a session for `req.client_id`.
    pub async fn open_session(
        &self,
        req: OpenSessionRequest,
        broker: &Arc<Broker>,
    ) -> Result<OpenSessionResult, ReasonCode> {
        self.open_reserved_session(req, broker, None).await
    }

    pub(crate) async fn open_reserved_session(
        &self,
        req: OpenSessionRequest,
        broker: &Arc<Broker>,
        reservation: Option<AutoIdReservation<'_>>,
    ) -> Result<OpenSessionResult, ReasonCode> {
        let mut guard = self.lock_client(req.client_id.as_str()).await;
        // A named client can register during authentication. Never take it
        // over or substitute a different ID after authorizing this one.
        if let Some(auto) = &reservation {
            if auto.id != req.client_id || self.id_in_use(broker, &req.client_id) {
                return Err(ReasonCode::ClientIdentifierNotValid);
            }
        }
        self.check_session_owner(&req, broker)?;
        let mut pre_lease = self.reserve_namespace(&req, broker)?;

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (control_tx, control_rx) = mpsc::channel(4);

        let taken_session = if reservation.is_some() {
            None
        } else {
            self.take_local_or_parked(&req.client_id, req.clean_start, Some(conn_id), broker)
                .await
        };

        // A predicted handoff may time out, or the session may expire during takeover.
        if let Some(ns) = req.namespace.as_deref() {
            if pre_lease.is_none()
                && taken_session.as_ref().and_then(Session::namespace) != Some(ns)
            {
                pre_lease = Some(Self::acquire_namespace(ns, broker).inspect_err(|_| {
                    broker
                        .security
                        .discard_client_security_state(&req.client_id, conn_id);
                })?);
            }
        }
        let remote_transfer = if broker.cluster.config.enabled {
            let claim = ClusterClaim {
                manager: self,
                id: &req.client_id,
            };
            self.cluster_claims
                .insert(req.client_id.clone(), Arc::new(Notify::new()));
            drop(guard);
            let transfer = broker
                .cluster
                .claim_and_takeover_client(req.client_id.as_str(), req.clean_start)
                .await;
            guard = self.stripe_for(req.client_id.as_str()).lock().await;
            drop(claim);
            transfer
        } else {
            None
        };

        let imported = !req.clean_start && taken_session.is_none() && remote_transfer.is_some();
        let (mut session, session_present) =
            self.resolve_opened_session(&req, taken_session, remote_transfer, pre_lease, broker);
        session.owner_username = req.client_meta.username.clone();
        session.will_superuser = req.is_superuser;
        session.expires_at_ms = None;
        if let Some(ds) = &broker.durable_sessions {
            if session.session_expiry_interval > 0 || session_present {
                self.activate_durable(&mut session, ds, imported, &broker.metrics);
            }
        }

        self.active.insert(
            req.client_id.clone(),
            ActiveConn {
                session_id: session.id,
                namespace: req.namespace,
                conn_id,
                control_tx,
                info: req.client_meta,
            },
        );

        // A handshake in progress when shutdown_all took its snapshot must
        // also leave the loop before the drain barrier can complete.
        if broker.is_shutting_down() {
            if let Some(conn) = self.active.get(&req.client_id) {
                let _ = conn.control_tx.try_send(ControlSignal::Shutdown);
            }
        }
        drop(guard);
        Ok(OpenSessionResult {
            conn_id,
            session,
            session_present,
            control_rx,
        })
    }

    fn resolve_opened_session(
        &self,
        req: &OpenSessionRequest,
        taken_session: Option<Session>,
        remote_transfer: Option<relayx_cluster::SessionTransfer>,
        mut pre_lease: Option<NamespaceSessionLease>,
        broker: &Arc<Broker>,
    ) -> (Session, bool) {
        if let Some(mut existing) = taken_session {
            if !req.clean_start {
                if existing.namespace() != req.namespace.as_deref() {
                    existing.set_namespace_lease(pre_lease);
                }
                existing.session_expiry_interval = req.session_expiry_interval;
                existing.max_inflight = req.max_inflight.max(1);
                existing.max_mqueue_len = req.max_mqueue_len;
                existing.mqueue_store_qos0 = broker.config_snapshot().mqueue_store_qos0;
                existing.will = req.will.clone();
                return (existing, true);
            }
            if existing.namespace() == req.namespace.as_deref() {
                pre_lease = existing.take_namespace_lease();
            }
            destroy_session_routes(&existing, broker);
            broker
                .metrics
                .sessions_active
                .fetch_sub(1, Ordering::Relaxed);
        }
        if req.clean_start {
            remove_persisted(req.client_id.as_str(), broker);
        }
        let mut sess = self.build_fresh_session(req, req.will.clone(), broker);
        sess.set_namespace_lease(pre_lease);
        let mut resumed = false;
        if let Some(transfer) = remote_transfer.filter(|_| !req.clean_start) {
            sess.import_transfer(transfer);
            // CONNECT supersedes the previous owner's expiry interval.
            sess.session_expiry_interval = req.session_expiry_interval;
            for (filter, opts) in &sess.subscriptions {
                let _ = broker.subscribe_client(
                    &req.client_id,
                    filter,
                    sess.id,
                    *opts,
                    sess.tx.clone(),
                );
            }
            resumed = true;
        }
        broker
            .metrics
            .sessions_active
            .fetch_add(1, Ordering::Relaxed);
        (sess, resumed)
    }

    fn build_fresh_session(
        &self,
        req: &OpenSessionRequest,
        will: Option<WillMessage>,
        broker: &Broker,
    ) -> Session {
        let mut sess = Session::new(
            self.gen_session_id(),
            req.client_id.clone(),
            req.channel_capacity,
            req.max_inflight,
            req.max_mqueue_len,
            req.session_expiry_interval,
            will,
        );
        sess.mqueue_store_qos0 = broker.config_snapshot().mqueue_store_qos0;
        sess
    }

    /// Kick a locally connected client (used by REST `/api/v5/clients/{clientid}` DELETE).
    pub async fn kick_local(&self, client_id: &str) -> bool {
        let key = MqttStr::from(client_id);
        let _guard = self.lock_client(client_id).await;
        let control = self.active.get(&key).map(|conn| conn.control_tx.clone());
        if let Some(control) = control {
            let (tx, rx) = oneshot::channel();
            if control
                .send(ControlSignal::Kick { reply: tx })
                .await
                .is_ok()
            {
                return tokio::time::timeout(Duration::from_secs(2), rx)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(true);
            }
            return true;
        }
        false
    }

    /// Cleanly finalize a disconnecting connection (unless already taken over).
    pub async fn close_session(
        &self,
        conn_id: u64,
        session: Session,
        publish_will: bool,
        broker: &Arc<Broker>,
    ) {
        let _guard = self.lock_client(session.client_id.as_str()).await;
        self.close_current(conn_id, session, publish_will, broker);
    }

    /// A reconnect can own the stripe just as EOF ends the socket loop.
    /// Keep accepting its handoff request until teardown owns the stripe,
    /// otherwise the two tasks would wait on each other and lose the session.
    pub(crate) async fn close_after_loop(
        &self,
        conn_id: u64,
        mut session: Session,
        publish_will: bool,
        mut control: mpsc::Receiver<ControlSignal>,
        broker: &Arc<Broker>,
    ) {
        let client_id = session.client_id.clone();
        let orphaned = {
            let lock = self.lock_client(client_id.as_str());
            tokio::pin!(lock);
            loop {
                tokio::select! {
                    biased;
                    Some(signal) = control.recv() => match signal {
                        ControlSignal::Takeover { reply, .. } | ControlSignal::Evict { reply, .. } => {
                            if !publish_will { session.will = None; }
                            if let Err(Some(orphaned)) = reply.send(Some(session)) {
                                break orphaned;
                            }
                            return;
                        }
                        ControlSignal::Kick { reply } => { let _ = reply.send(true); }
                        ControlSignal::Shutdown => {}
                    },
                    _guard = &mut lock => {
                        self.close_current(conn_id, session, publish_will, broker);
                        return;
                    }
                }
            }
        };
        // Cancel the queued stripe waiter before cleanup acquires the same lock.
        self.cleanup_orphaned_handoff(orphaned, broker).await;
    }

    fn close_current(
        &self,
        conn_id: u64,
        mut session: Session,
        publish_will: bool,
        broker: &Broker,
    ) {
        let client_id = session.client_id.clone();
        if self
            .active
            .remove_if(&client_id, |_, c| {
                c.conn_id == conn_id && c.session_id == session.id
            })
            .is_none()
        {
            return;
        }
        let now = now_epoch_ms();
        let expiry = session.session_expiry_interval;
        let expires_at_ms =
            (expiry != u32::MAX).then(|| now.saturating_add(u64::from(expiry) * 1000));
        if !publish_will {
            session.will = None;
        }
        let will_at_ms = session.will.as_ref().map(|will| {
            let delay = will
                .properties
                .as_ref()
                .and_then(|p| p.will_delay_interval)
                .unwrap_or(0);
            now.saturating_add(u64::from(delay.min(expiry)) * 1000)
        });
        if expiry == 0 {
            publish_pending_will(&mut session, broker);
            self.end_session(session, broker);
            return;
        }
        if let Some(ds) = &broker.durable_sessions {
            if let Err(err) =
                self.persist_parked_to_durable(&mut session, expires_at_ms, ds, &broker.metrics)
            {
                tracing::warn!(client_id = %client_id, %err, "Failed to checkpoint parked session");
            }
        } else if let Some(st) = &broker.storage {
            let mut stored = session.export_stored();
            stored.saved_at_ms = now;
            let _ = st.append(&WalOp::PutSession(stored));
        }
        self.park(session, expires_at_ms, will_at_ms, broker);
    }

    fn end_session(&self, session: Session, broker: &Broker) {
        let cid = session.client_id.as_str();
        broker.cluster.unregister_client(cid);
        remove_persisted(cid, broker);
        destroy_session_routes(&session, broker);
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
    }

    fn park(
        &self,
        mut session: Session,
        expires_at_ms: Option<u64>,
        mut will_at_ms: Option<u64>,
        broker: &Broker,
    ) {
        let key = session.client_id.clone();
        let id = session.id;
        session.expires_at_ms = expires_at_ms;
        if will_at_ms.is_some_and(|at| at <= now_epoch_ms()) {
            publish_pending_will(&mut session, broker);
            will_at_ms = None;
        }
        let (tx, rx) = oneshot::channel();
        let first = will_at_ms.or(expires_at_ms);
        let spill = self.spill_stripe_for(&key).lock();
        self.parked.insert(
            key.clone(),
            ParkedSession {
                session,
                expires_at_ms,
                will_at_ms,
                expiry_cancel: first.map(|_| tx),
            },
        );
        self.parked_by_id.insert(id, key.clone());
        broker
            .metrics
            .sessions_persistent
            .fetch_add(1, Ordering::Release);
        // Cover deliveries racing the transition from active to parked, including a failed checkpoint.
        let pending = broker.durable_sessions.is_some() && {
            let parked = self.parked.get(&key).unwrap();
            parked.session.mqueue_len() != 0 || parked.session.mailbox_len() != 0
        };
        drop(spill);
        if pending {
            self.mark_parked_dirty_if_present(id);
        }
        let (Some(mut at), Some(weak), Ok(handle)) = (
            first,
            broker.self_weak.get().cloned(),
            tokio::runtime::Handle::try_current(),
        ) else {
            return;
        };
        handle.spawn(async move {
            let timer = async {
                loop {
                    tokio::time::sleep(Duration::from_millis(at.saturating_sub(now_epoch_ms())))
                        .await;
                    let Some(broker) = weak.upgrade() else { return };
                    let _guard = broker.cm.lock_client(key.as_str()).await;
                    let Some(next) = broker.cm.fire_parked_timer(&key, id, &broker) else {
                        return;
                    };
                    at = next;
                }
            };
            tokio::select! {
                biased;
                _ = rx => {}
                _ = timer => {}
            }
        });
    }

    // Called under the client stripe. Take the Will out before publishing so
    // reentrant routing never holds a parked-map lock.
    fn fire_parked_timer(&self, key: &MqttStr, id: SessionId, broker: &Broker) -> Option<u64> {
        let now = now_epoch_ms();
        let mut parked = self.parked.get_mut(key)?;
        if parked.session.id != id {
            return None;
        }
        let deadline = parked.expires_at_ms;
        let will = if parked.will_at_ms.is_some_and(|at| at <= now) {
            parked.will_at_ms = None;
            parked.session.will.take()
        } else {
            None
        };
        let next = parked.will_at_ms.or(deadline);
        let superuser = parked.session.will_superuser;
        let owner = parked.session.owner_username.clone();
        drop(parked);
        if let Some(will) = will {
            publish_will_msg(broker, id, key.as_str(), owner.as_deref(), superuser, will);
        }
        if deadline.is_some_and(|at| at <= now) {
            let parked = self.remove_parked(key)?;
            broker
                .metrics
                .sessions_persistent
                .fetch_sub(1, Ordering::Relaxed);
            self.end_session(parked.session, broker);
            return None;
        }
        next
    }

    /// List all currently connected clients on this node (for `/api/v5/clients`).
    pub fn list_clients(&self) -> Vec<ClientInfoView> {
        self.list_clients_page(None, None, None, 0, usize::MAX).0
    }

    /// Filter online clients by ASCII case-insensitive ID substring, exact username and node.
    /// Return only the requested window and the total number of matches.
    pub fn list_clients_page(
        &self,
        like_clientid: Option<&str>,
        username: Option<&str>,
        node: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> (Vec<ClientInfoView>, usize) {
        let needle = like_clientid.filter(|s| !s.is_empty()).map(str::as_bytes);
        let mut total = 0;
        let mut page = Vec::new();
        for entry in &self.active {
            let info = &entry.info;
            if username.is_some_and(|u| info.username.as_deref() != Some(u))
                || node.is_some_and(|n| info.node != n)
                || needle.is_some_and(|s| {
                    !info
                        .clientid
                        .as_bytes()
                        .windows(s.len())
                        .any(|w| w.eq_ignore_ascii_case(s))
                })
            {
                continue;
            }
            if total >= offset && page.len() < limit {
                page.push(info.clone());
            }
            total += 1;
        }
        (page, total)
    }

    /// Look up metadata for a currently connected client by ID.
    pub fn get_client(&self, client_id: &str) -> Option<ClientInfoView> {
        self.active.get(client_id).map(|e| e.value().info.clone())
    }

    /// List all client IDs (active + parked persistent sessions) for graceful eviction.
    pub fn list_all_client_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .active
            .iter()
            .map(|e| e.key().as_str().to_string())
            .collect();
        for p in self.parked.iter() {
            let id = p.key().as_str().to_string();
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }

    /// Broadcast shutdown to all active connections.
    pub fn shutdown_all(&self) {
        for entry in self.active.iter() {
            let _ = entry.control_tx.try_send(ControlSignal::Shutdown);
        }
    }
}

fn publish_pending_will(session: &mut Session, broker: &Broker) {
    if let Some(will) = session.will.take() {
        publish_will_msg(
            broker,
            session.id,
            session.client_id.as_str(),
            session.owner_username.as_deref(),
            session.will_superuser,
            will,
        );
    }
}

fn remove_persisted(cid: &str, broker: &Broker) {
    if let Some(ds) = &broker.durable_sessions {
        if let Err(err) = ds.remove_client(cid) {
            tracing::warn!(cid, %err, "Failed to delete durable session");
        }
    }
    if let Some(st) = &broker.storage {
        if let Err(err) = st.append(&WalOp::DelSession(cid.to_owned())) {
            tracing::warn!(cid, %err, "Failed to tombstone legacy session");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: &str) -> OpenSessionRequest {
        OpenSessionRequest {
            client_id: id.into(),
            namespace: None,
            is_superuser: false,
            clean_start: true,
            session_expiry_interval: 0,
            max_inflight: 1,
            max_mqueue_len: 1,
            channel_capacity: 1,
            will: None,
            client_meta: ClientInfoView {
                clientid: id.into(),
                username: None,
                node: "local".into(),
                ip_address: "127.0.0.1".into(),
                proto_ver: 5,
                clean_start: true,
                keepalive: 0,
                transport: "tcp",
                connected: true,
                connected_at: now_epoch_ms(),
            },
        }
    }

    #[tokio::test]
    async fn disabled_or_full_namespace_cannot_evict_and_clean_start_transfers_slot() {
        let broker = Broker::new(Default::default());
        let cm = &broker.cm;
        let namespaces = &broker.security.namespaces;
        let configure = |name: &str, enabled| {
            namespaces
                .upsert(relayx_security::NamespaceConfig {
                    name: name.into(),
                    max_sessions: 1,
                    enabled,
                    ..Default::default()
                })
                .unwrap();
        };
        let connect = |name: &str| {
            let mut req = request("device");
            req.namespace = Some(name.into());
            req.session_expiry_interval = 600;
            req
        };
        configure("one", true);
        configure("full", true);
        namespaces.try_acquire_session("full").unwrap();
        let mut first = cm.open_session(connect("one"), &broker).await.unwrap();
        assert!(matches!(
            cm.open_session(connect("full"), &broker).await,
            Err(ReasonCode::QuotaExceeded)
        ));
        configure("one", false);
        for req in [connect("one"), request("device")] {
            assert!(matches!(
                cm.open_session(req, &broker).await,
                Err(ReasonCode::NotAuthorized)
            ));
        }
        assert!(matches!(
            first.control_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(cm.active.get("device").unwrap().conn_id, first.conn_id);
        configure("one", true);
        cm.close_session(first.conn_id, first.session, false, &broker)
            .await;
        let second = cm.open_session(connect("one"), &broker).await.unwrap();
        assert!(!second.session_present);
        assert_eq!(second.session.namespace(), Some("one"));
        assert_eq!(namespaces.metrics("one").unwrap().active_sessions, 1);
        drop(second.session);
        assert_eq!(namespaces.metrics("one").unwrap().active_sessions, 0);
    }

    #[tokio::test]
    async fn failed_handoff_rechecks_quota_and_releases_claimed_security_state() {
        let broker = Broker::new(Default::default());
        broker
            .security
            .namespaces
            .upsert(relayx_security::NamespaceConfig {
                name: "one".into(),
                max_sessions: 1,
                ..Default::default()
            })
            .unwrap();
        let connect = || {
            let mut req = request("device");
            req.namespace = Some("one".into());
            req
        };
        let old = broker.cm.open_session(connect(), &broker).await.unwrap();
        broker
            .security
            .commit_client_security_state("device", old.conn_id, Default::default());
        let cache = &broker.security.authz_cache;
        let action = relayx_security::AclAction::Publish;
        cache.put("device", action, "jobs", true);
        // The old task still owns the slot but can no longer send a handoff.
        drop(old.control_rx);
        assert!(matches!(
            broker.cm.open_session(connect(), &broker).await,
            Err(ReasonCode::QuotaExceeded)
        ));
        assert!(broker.cm.get_client("device").is_none());
        assert_eq!(cache.get("device", action, "jobs"), None);
        drop(old.session);
        let new = broker.cm.open_session(connect(), &broker).await.unwrap();
        assert_eq!(new.session.namespace(), Some("one"));
    }

    #[tokio::test]
    async fn client_page_counts_filtered_rows_beyond_the_window() {
        let broker = Broker::new(Default::default());
        for id in ["Test-1", "test-2", "test-3", "other"] {
            let mut req = request(id);
            if id != "test-3" {
                req.client_meta.username = Some("alice".into());
            }
            broker.cm.open_session(req, &broker).await.unwrap();
        }
        let page = |offset| {
            broker
                .cm
                .list_clients_page(Some("TeST"), Some("alice"), Some("local"), offset, 1)
        };
        let (first, total) = page(0);
        assert_eq!(total, 2);
        assert_eq!(first.len(), 1);
        assert_ne!(first[0].clientid, page(1).0[0].clientid);
        assert!(page(2).0.is_empty());
        assert_eq!(
            broker
                .cm
                .list_clients_page(Some(""), None, Some("remote"), 0, 5)
                .1,
            0
        );
    }

    #[tokio::test]
    async fn owner_survives_durable_restart_and_anonymous_state_requires_clean_start() {
        let root = std::env::temp_dir().join(format!(
            "relayx-owner-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let cfg = crate::BrokerConfig {
            data_dir: Some(root.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let connect = |id: &str, username: Option<&str>, clean_start| {
            let mut req = request(id);
            req.client_meta.username = username.map(str::to_owned);
            req.clean_start = clean_start;
            req.session_expiry_interval = 600;
            req
        };
        {
            let broker = Broker::try_new(cfg.clone()).unwrap();
            for (id, user) in [("owned", Some("alice")), ("anon", None)] {
                let open = broker
                    .cm
                    .open_session(connect(id, user, true), &broker)
                    .await
                    .unwrap();
                broker
                    .cm
                    .close_session(open.conn_id, open.session, false, &broker)
                    .await;
            }
        }
        {
            let broker = Broker::try_new(cfg).unwrap();
            let cm = &broker.cm;
            for (id, user, clean) in [
                ("owned", None, true),
                ("owned", Some("bob"), false),
                ("anon", Some("alice"), false),
            ] {
                let result = cm.open_session(connect(id, user, clean), &broker).await;
                assert!(matches!(result, Err(ReasonCode::NotAuthorized)));
            }
            let mut admin = connect("owned", Some("root"), false);
            admin.is_superuser = true;
            let resumed = cm.open_session(admin, &broker).await.unwrap();
            assert!(resumed.session_present);
            assert_eq!(resumed.session.owner_username.as_deref(), Some("root"));
            let fresh = cm
                .open_session(connect("anon", Some("alice"), true), &broker)
                .await
                .unwrap();
            assert!(!fresh.session_present);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn auto_reservation_releases_on_drop_and_never_overwrites_a_named_racer() {
        let broker = Broker::new(Default::default());
        let cm = &broker.cm;
        let id = "generated";
        let reservation = cm.reserve_auto_id(&broker, id);
        assert!(cm.stripe_for(id).try_lock().is_ok());
        assert_ne!(cm.reserve_auto_id(&broker, id).id, id);
        drop(reservation);
        let reservation = cm.reserve_auto_id(&broker, id);
        assert_eq!(reservation.id, id);
        let named = cm.open_session(request(id), &broker).await.unwrap();
        let auto = cm
            .open_reserved_session(request(id), &broker, Some(reservation))
            .await;
        assert!(matches!(auto, Err(ReasonCode::ClientIdentifierNotValid)));
        assert_eq!(cm.active.get(id).unwrap().conn_id, named.conn_id);
        assert!(cm.pending_auto_ids.is_empty());
        assert_ne!(cm.reserve_auto_id(&broker, id).id, id);
    }

    #[tokio::test]
    async fn late_handoff_cleans_only_orphaned_routes_and_queue_consumers() {
        for reconnect in [false, true] {
            let broker = Broker::new(Default::default());
            let cm = &broker.cm;
            let cid = "late";
            broker
                .cluster
                .mq
                .create_queue(relayx_cluster::QueueConfig {
                    name: "jobs".into(),
                    topic_filter: "jobs".into(),
                    ..Default::default()
                })
                .unwrap();
            let subscribe = |session: &mut Session| {
                for name in ["regular", "$q/jobs"] {
                    let filter = MqttStr::from(name);
                    let opts = relayx_proto::SubOptions::default();
                    broker
                        .subscribe_client(
                            &session.client_id,
                            &filter,
                            session.id,
                            opts,
                            session.tx.clone(),
                        )
                        .unwrap();
                    session.subscriptions.insert(filter, opts);
                }
            };
            let mut old = cm.open_session(request(cid), &broker).await.unwrap();
            subscribe(&mut old.session);
            let (_, conn) = cm.active.remove(cid).unwrap();
            let mut current = if reconnect {
                let mut new = cm.open_session(request(cid), &broker).await.unwrap();
                subscribe(&mut new.session);
                Some(new)
            } else {
                None
            };
            let guard = cm.lock_client(cid).await;
            let close =
                cm.close_after_loop(old.conn_id, old.session, false, old.control_rx, &broker);
            tokio::pin!(close);
            assert!(futures_util::poll!(&mut close).is_pending());
            let (reply, receiver) = oneshot::channel();
            drop(receiver);
            conn.control_tx
                .send(ControlSignal::Takeover {
                    clean_start: true,
                    reply,
                })
                .await
                .unwrap();
            assert!(futures_util::poll!(&mut close).is_pending());
            drop(guard);
            tokio::time::timeout(Duration::from_secs(1), close)
                .await
                .unwrap();
            let remaining = usize::from(reconnect);
            assert_eq!(broker.list_client_subscriptions(cid).len(), 2 * remaining);
            let metrics = broker.metrics.snapshot();
            assert_eq!(metrics.sessions_active, remaining as u64);
            assert_eq!(metrics.subscriptions_active, (2 * remaining) as u64);
            if let Some(new) = current.as_mut() {
                broker
                    .cluster
                    .mq
                    .enqueue_for_topic("jobs", vec![1], 0, Default::default());
                broker.dispatch_queue_leases("jobs");
                assert_eq!(new.session.rx.try_recv().unwrap().msg.topic, "$q/jobs");
            }
        }
    }

    #[tokio::test]
    async fn cluster_claim_waits_only_for_its_own_id() {
        let cm = ConnectionManager::new();
        let id = MqttStr::from("remote");
        let claim = ClusterClaim {
            manager: &cm,
            id: &id,
        };
        cm.cluster_claims
            .insert(id.clone(), Arc::new(Notify::new()));
        let wait = cm.lock_client(id.as_str());
        tokio::pin!(wait);
        assert!(futures_util::poll!(&mut wait).is_pending());
        assert!(cm.stripe_for(id.as_str()).try_lock().is_ok());
        drop(claim);
        assert!(futures_util::poll!(&mut wait).is_ready());
    }
}
