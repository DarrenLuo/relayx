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
use crate::session::Session;
use ahash::RandomState;
use dashmap::DashMap;
use relayx_proto::{MqttStr, WillMessage};
use relayx_storage::WalOp;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use takeover::publish_will_msg;
use tokio::sync::{mpsc, oneshot, Mutex};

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
    pub(super) control_tx: mpsc::Sender<ControlSignal>,
    pub(super) info: ClientInfoView,
}

pub(super) struct ParkedSession {
    pub(super) session: Session,
    pub(super) expiry_cancel: Option<oneshot::Sender<()>>,
    pub(super) will_cancel: Option<oneshot::Sender<()>>,
}

/// Parameters for opening, resuming, or taking over a client session via [`ConnectionManager::open_session`].
pub struct OpenSessionRequest {
    /// MQTT client identifier.
    pub client_id: MqttStr,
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

/// Striped registry managing active MQTT connections and parked persistent sessions.
pub struct ConnectionManager {
    pub(super) active: DashMap<MqttStr, ActiveConn, RandomState>,
    pub(super) parked: DashMap<MqttStr, ParkedSession, RandomState>,
    stripes: Vec<Mutex<()>>,
    stripe_hasher: RandomState,
    next_conn_id: AtomicU64,
    next_session_id: AtomicU64,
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
            stripes,
            stripe_hasher: RandomState::new(),
            next_conn_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
        }
    }

    #[inline]
    pub(super) fn stripe_for(&self, client_id: &str) -> &Mutex<()> {
        let idx = (self.stripe_hasher.hash_one(client_id) as usize) % NUM_STRIPES;
        &self.stripes[idx]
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
        for stored in sessions {
            let elapsed_secs = now_ms.saturating_sub(stored.saved_at_ms) / 1000;
            if stored.expiry_interval < u32::MAX && elapsed_secs >= stored.expiry_interval as u64 {
                continue;
            }
            let client_id = MqttStr::from(stored.client_id.clone());
            let mut sess = Session::new(
                self.gen_session_id(),
                client_id.clone(),
                broker.config.channel_capacity,
                broker.config.max_inflight,
                broker.config.max_mqueue_len,
                stored.expiry_interval,
                None,
            );
            sess.mqueue_store_qos0 = broker.config.mqueue_store_qos0;
            sess.import_stored(stored);
            for (filter, opts) in &sess.subscriptions {
                let _ =
                    broker.subscribe_client(&client_id, filter, sess.id, *opts, sess.tx.clone());
            }
            self.parked.insert(
                client_id,
                ParkedSession {
                    session: sess,
                    expiry_cancel: None,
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
        }
    }

    /// Atomically open or resume/takeover (locally or across cluster) a session for `req.client_id`.
    pub async fn open_session(
        &self,
        req: OpenSessionRequest,
        broker: &Arc<Broker>,
    ) -> OpenSessionResult {
        let _guard = self.stripe_for(req.client_id.as_str()).lock().await;

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (control_tx, control_rx) = mpsc::channel(4);

        let taken_session = self
            .take_local_or_parked(&req.client_id, req.clean_start, None, broker)
            .await;

        let remote_transfer = if broker.cluster.config.enabled {
            broker
                .cluster
                .claim_and_takeover_client(req.client_id.as_str(), req.clean_start)
                .await
        } else {
            None
        };

        let (session, session_present) =
            self.resolve_opened_session(&req, taken_session, remote_transfer, broker);

        self.active.insert(
            req.client_id,
            ActiveConn {
                conn_id,
                control_tx,
                info: req.client_meta,
            },
        );

        OpenSessionResult {
            conn_id,
            session,
            session_present,
            control_rx,
        }
    }

    fn resolve_opened_session(
        &self,
        req: &OpenSessionRequest,
        taken_session: Option<Session>,
        remote_transfer: Option<relayx_cluster::SessionTransfer>,
        broker: &Arc<Broker>,
    ) -> (Session, bool) {
        let will = req.will.clone();
        match (req.clean_start, taken_session, remote_transfer) {
            (false, Some(mut existing), _) => {
                existing.session_expiry_interval = req.session_expiry_interval;
                existing.max_inflight = req.max_inflight.max(1);
                existing.max_mqueue_len = req.max_mqueue_len;
                existing.mqueue_store_qos0 = broker.config.mqueue_store_qos0;
                existing.will = will;
                if let Some(ds) = &broker.durable_sessions {
                    self.restore_durable_spill_on_resume(&mut existing, ds, &broker.metrics);
                }
                (existing, true)
            }
            (false, None, Some(transfer)) => {
                let mut sess = self.build_fresh_session(req, will, broker);
                sess.import_transfer(transfer);
                for (filter, opts) in &sess.subscriptions {
                    let _ = broker.subscribe_client(
                        &req.client_id,
                        filter,
                        sess.id,
                        *opts,
                        sess.tx.clone(),
                    );
                }
                broker
                    .metrics
                    .sessions_active
                    .fetch_add(1, Ordering::Relaxed);
                (sess, true)
            }
            (true, Some(existing), _) => {
                destroy_session_routes(&existing, broker);
                broker
                    .metrics
                    .sessions_active
                    .fetch_sub(1, Ordering::Relaxed);
                if let Some(ds) = &broker.durable_sessions {
                    let _ = ds.remove_client(req.client_id.as_str());
                } else if let Some(st) = &broker.storage {
                    let _ = st.append(&WalOp::DelSession(req.client_id.as_str().to_string()));
                }
                let fresh = self.build_fresh_session(req, will, broker);
                broker
                    .metrics
                    .sessions_active
                    .fetch_add(1, Ordering::Relaxed);
                (fresh, false)
            }
            (_, None, _) => {
                if req.clean_start {
                    if let Some(ds) = &broker.durable_sessions {
                        let _ = ds.remove_client(req.client_id.as_str());
                    } else if let Some(st) = &broker.storage {
                        let _ = st.append(&WalOp::DelSession(req.client_id.as_str().to_string()));
                    }
                }
                let fresh = self.build_fresh_session(req, will, broker);
                broker
                    .metrics
                    .sessions_active
                    .fetch_add(1, Ordering::Relaxed);
                (fresh, false)
            }
        }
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
        sess.mqueue_store_qos0 = broker.config.mqueue_store_qos0;
        sess
    }

    /// Kick a locally connected client (used by REST `/api/v5/clients/{clientid}` DELETE).
    pub async fn kick_local(&self, client_id: &str) -> bool {
        let key = MqttStr::from(client_id);
        let _guard = self.stripe_for(client_id).lock().await;
        if let Some((_, conn)) = self.active.remove(&key) {
            let (tx, rx) = oneshot::channel();
            if conn
                .control_tx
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
        mut session: Session,
        publish_will: bool,
        broker: &Arc<Broker>,
    ) {
        let client_id = session.client_id.clone();
        let _guard = self.stripe_for(client_id.as_str()).lock().await;

        let is_current = self
            .active
            .get(&client_id)
            .is_some_and(|c| c.conn_id == conn_id);
        if is_current {
            self.active.remove(&client_id);
        }

        let will_cancel = schedule_or_clear_will(broker, &mut session, publish_will);
        let expiry = session.session_expiry_interval;
        if expiry > 0 && is_current {
            self.park_persistent_session(client_id, session, expiry, will_cancel, broker);
        } else {
            if is_current {
                broker.cluster.unregister_client(client_id.as_str());
            }
            destroy_session_routes(&session, broker);
            broker
                .metrics
                .sessions_active
                .fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn park_persistent_session(
        &self,
        client_id: MqttStr,
        mut session: Session,
        expiry: u32,
        will_cancel: Option<oneshot::Sender<()>>,
        broker: &Arc<Broker>,
    ) {
        if let Some(ds) = &broker.durable_sessions {
            self.persist_parked_to_durable(&mut session, expiry, ds, &broker.metrics);
        } else if let Some(st) = &broker.storage {
            let stored = session.export_stored();
            let _ = st.append(&WalOp::PutSession(stored));
        }
        let session_id = session.id;
        let (exp_tx, exp_rx) = oneshot::channel();
        self.parked.insert(
            client_id.clone(),
            ParkedSession {
                session,
                expiry_cancel: Some(exp_tx),
                will_cancel,
            },
        );
        broker
            .metrics
            .sessions_persistent
            .fetch_add(1, Ordering::Relaxed);

        if expiry < u32::MAX {
            let broker_clone = Arc::clone(broker);
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(expiry as u64)) => {
                        broker_clone.cm.expire_parked_session(&client_id, session_id, &broker_clone).await;
                    }
                    _ = exp_rx => {}
                }
            });
        }
    }

    async fn expire_parked_session(
        &self,
        client_id: &MqttStr,
        expected_session_id: SessionId,
        broker: &Arc<Broker>,
    ) {
        let _guard = self.stripe_for(client_id.as_str()).lock().await;
        let matches = self
            .parked
            .get(client_id)
            .is_some_and(|p| p.session.id == expected_session_id);
        if matches {
            if let Some((_, parked)) = self.parked.remove(client_id) {
                broker
                    .metrics
                    .sessions_persistent
                    .fetch_sub(1, Ordering::Relaxed);
                broker.cluster.unregister_client(client_id.as_str());
                if let Some(ds) = &broker.durable_sessions {
                    let _ = ds.remove_client(client_id.as_str());
                } else if let Some(st) = &broker.storage {
                    let _ = st.append(&WalOp::DelSession(client_id.as_str().to_string()));
                }
                destroy_session_routes(&parked.session, broker);
                broker
                    .metrics
                    .sessions_active
                    .fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// List all currently connected clients on this node (for `/api/v5/clients`).
    pub fn list_clients(&self) -> Vec<ClientInfoView> {
        self.active.iter().map(|e| e.value().info.clone()).collect()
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

fn schedule_or_clear_will(
    broker: &Arc<Broker>,
    session: &mut Session,
    publish_will: bool,
) -> Option<oneshot::Sender<()>> {
    if !publish_will {
        session.will = None;
        return None;
    }
    let will = session.will.take()?;
    let will_delay = will
        .properties
        .as_ref()
        .and_then(|p| p.will_delay_interval)
        .unwrap_or(0);
    let effective_delay = will_delay.min(session.session_expiry_interval);
    if effective_delay == 0 {
        publish_will_msg(broker, session.id, will);
        return None;
    }
    let (tx, rx) = oneshot::channel();
    let broker_clone = Arc::clone(broker);
    let sid = session.id;
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(effective_delay as u64)) => {
                publish_will_msg(&broker_clone, sid, will);
            }
            _ = rx => {}
        }
    });
    Some(tx)
}
