use super::*;
use crate::bpapi::CapabilityFlags;
use crate::discovery::EvictionPhase;
use crate::raft::{
    raft_node_id, ClusterRaftNetworkFactory, CoreRaftHandle, EmqxLogStore, EmqxStateMachine,
    SharedCoreState,
};
use crate::transport::EnqueueOutcome;
use crate::{ClusterError, ClusterTlsConfig, EvictionConfig};
use async_trait::async_trait;
use openraft::raft::VoteRequest;
use openraft::{CommittedLeaderId, LogId, Vote};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

struct MockNodeCallbacks {
    received_publishes: Mutex<Vec<ForwardedMessage>>,
    received_users: Mutex<Vec<ReplicatedUser>>,
    received_acls: Mutex<Vec<ReplicatedAclRule>>,
    received_banned: Mutex<Vec<(String, ReplicatedBanned)>>,
    received_rules: Mutex<Vec<ReplicatedRule>>,
    received_strategy: Mutex<Option<SharedDispatchStrategy>>,
    received_cluster_config: Mutex<Vec<BTreeMap<String, String>>>,
    local_sessions: Mutex<HashMap<String, SessionTransfer>>,
    evicted_redirects: Mutex<Vec<(String, Option<String>)>>,
}

impl MockNodeCallbacks {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            received_publishes: Mutex::new(Vec::new()),
            received_users: Mutex::new(Vec::new()),
            received_acls: Mutex::new(Vec::new()),
            received_banned: Mutex::new(Vec::new()),
            received_rules: Mutex::new(Vec::new()),
            received_strategy: Mutex::new(None),
            received_cluster_config: Mutex::new(Vec::new()),
            local_sessions: Mutex::new(HashMap::new()),
            evicted_redirects: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl ClusterCallbacks for MockNodeCallbacks {
    fn on_remote_publish(&self, msg: ForwardedMessage) {
        self.received_publishes.lock().push(msg);
    }
    fn on_remote_shared_publish(&self, _group: String, _filter: String, msg: ForwardedMessage) {
        self.received_publishes.lock().push(msg);
    }
    fn on_remote_retained_put(&self, _msg: ForwardedMessage) {}
    fn on_remote_retained_del(&self, _topic: String) {}
    async fn on_remote_takeover(
        &self,
        client_id: String,
        _clean_start: bool,
    ) -> Option<SessionTransfer> {
        self.local_sessions.lock().remove(&client_id)
    }
    async fn on_remote_kick(&self, _client_id: String) -> bool {
        false
    }
    fn collect_local_stats(&self) -> NodeStatsSummary {
        NodeStatsSummary::default()
    }
    fn on_remote_user_put(&self, user: ReplicatedUser) {
        self.received_users.lock().push(user);
    }
    fn on_remote_acl_put(&self, rule: ReplicatedAclRule) {
        self.received_acls.lock().push(rule);
    }
    fn on_remote_acl_set(&self, rules: Vec<ReplicatedAclRule>) {
        *self.received_acls.lock() = rules;
    }
    fn on_remote_banned_put(&self, key: String, banned: ReplicatedBanned) {
        self.received_banned.lock().push((key, banned));
    }
    fn on_remote_rule_put(&self, rule: ReplicatedRule) {
        self.received_rules.lock().push(rule);
    }
    fn on_remote_shared_strategy(&self, strategy: SharedDispatchStrategy) {
        *self.received_strategy.lock() = Some(strategy);
    }
    fn on_remote_cluster_config(&self, patch: BTreeMap<String, String>) {
        self.received_cluster_config.lock().push(patch);
    }
    async fn on_evict_list_clients(&self) -> Vec<String> {
        self.local_sessions.lock().keys().cloned().collect()
    }
    async fn on_evict_disconnect_client(
        &self,
        client_id: String,
        redirect_addr: Option<String>,
    ) -> Option<SessionTransfer> {
        self.evicted_redirects
            .lock()
            .push((client_id.clone(), redirect_addr));
        self.local_sessions.lock().remove(&client_id)
    }
    async fn on_evict_receive_session(&self, session: SessionTransfer) -> bool {
        self.local_sessions
            .lock()
            .insert(session.client_id.clone(), session);
        true
    }
}

fn reserve_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn add_core_link(
    engine: &ClusterEngine,
    id: &str,
    caps: CapabilityFlags,
) -> (Arc<PeerLink>, mpsc::Receiver<ClusterFrame>) {
    let (ctrl_tx, rx) = mpsc::channel(1);
    let link = Arc::new(PeerLink {
        link_id: engine.next_req_id.fetch_add(1, Ordering::Relaxed),
        info: NodeInfo {
            node_id: id.into(),
            role: NodeRole::Core,
            ..engine.self_info.clone()
        },
        negotiation: PeerNegotiation::new(id.into(), 2, 1, 2, caps, caps),
        ctrl_tx,
        snapshot_rx: Default::default(),
        pool: Arc::new(ShardedPeerPool::new(
            &engine.options.transport,
            Arc::clone(&engine.transport_metrics),
        )),
        last_seen: Mutex::new(Instant::now()),
        stats: Mutex::default(),
        closed: AtomicBool::new(false),
        close_tx: watch::channel(false).0,
    });
    engine.links.insert(id.into(), Arc::clone(&link));
    (link, rx)
}

fn ds_ack(req_id: u64) -> ClusterFrame {
    ClusterFrame::DsAckReq {
        req_id,
        stream_id: "events".into(),
        consumer_id: "client".into(),
        ack_seq: 1,
        prune_acked: false,
    }
}

#[tokio::test]
async fn rpc_call_times_out_while_control_channel_is_full() {
    let engine = ClusterEngine::new(ClusterConfig::default());
    let (link, mut rx) = add_core_link(&engine, "core", CapabilityFlags::ALL_CURRENT);
    link.ctrl_tx.try_send(ds_ack(1)).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        engine.rpc_call(&link, 2, ds_ack(2), Duration::from_millis(20)),
    )
    .await
    .expect("queue wait must respect the RPC deadline");
    assert!(result.is_none());
    assert!(engine.pending_rpcs.is_empty());
    assert!(matches!(
        rx.try_recv(),
        Ok(ClusterFrame::DsAckReq { req_id: 1, .. })
    ));
    assert!(rx.is_empty());
}

#[tokio::test]
async fn rpc_call_cancellation_removes_waiter_during_send_and_reply() {
    let engine = ClusterEngine::new(ClusterConfig::default());
    let (link, mut rx) = add_core_link(&engine, "core", CapabilityFlags::ALL_CURRENT);
    link.ctrl_tx.try_send(ds_ack(1)).unwrap();
    for id in [2, 3] {
        tokio::select! {
            biased;
            _ = engine.rpc_call(&link, id, ds_ack(id), Duration::from_secs(5)) => panic!("RPC completed"),
            () = async { assert!(engine.pending_rpcs.contains_key(&id)); } => {}
        }
        assert!(engine.pending_rpcs.is_empty());
        // Draining the full queue lets the second call advance to waiting for a reply.
        let ClusterFrame::DsAckReq { req_id, .. } = rx.try_recv().unwrap() else {
            panic!("expected DS ack");
        };
        assert_eq!(req_id, if id == 2 { 1 } else { 3 });
    }
}

#[tokio::test]
async fn ds_write_requires_a_leader_even_before_core_raft_startup() {
    let engine = ClusterEngine::new(ClusterConfig {
        enabled: true,
        role: NodeRole::Core,
        ..Default::default()
    });
    let (_, rx) = add_core_link(&engine, "other", CapabilityFlags::ALL_CURRENT);
    assert!(matches!(
        engine.rpc_ds_write(ds_ack, Duration::ZERO).await,
        Err(ClusterError::NotLeader { leader_hint: None })
    ));
    assert!(rx.is_empty());
}

#[tokio::test]
async fn ds_rpcs_only_use_cores_with_negotiated_replicated_ds() {
    let engine = ClusterEngine::new(ClusterConfig {
        role: NodeRole::Replicant,
        ..Default::default()
    });
    let (_, legacy) = add_core_link(&engine, "legacy", CapabilityFlags::OPENRAFT_V2);
    let (link, mut rx) = add_core_link(&engine, "capable", CapabilityFlags::ALL_CURRENT);
    let client = Arc::clone(&engine);
    let responder = tokio::spawn(async move {
        for _ in 0..3 {
            let response = match rx.recv().await.unwrap() {
                ClusterFrame::DsAckReq { req_id, .. } => ClusterFrame::DsWriteResp {
                    req_id,
                    ok: true,
                    first_seq: 1,
                    last_seq: 1,
                    error: None,
                },
                ClusterFrame::DsReadReq { req_id, .. }
                | ClusterFrame::DsTimeRangeReq { req_id, .. } => ClusterFrame::DsReadResp {
                    req_id,
                    records: Vec::new(),
                    cursor: 1,
                },
                _ => panic!("unexpected DS request"),
            };
            client.handle_ds_rpc_frame(&link, response);
        }
    });
    let timeout = Duration::from_secs(1);
    engine.rpc_ds_write(ds_ack, timeout).await.unwrap();
    engine
        .rpc_ds_read("events", None, 0, 1, timeout)
        .await
        .unwrap();
    engine
        .rpc_ds_time_range("events", 0, 10, 1, timeout)
        .await
        .unwrap();
    responder.await.unwrap();
    assert!(legacy.is_empty());

    engine.links.remove("capable");
    let assert_unsupported = |error| {
        assert!(matches!(error, ClusterError::Operation(msg) if msg.contains("REPLICATED_DS")));
    };
    assert_unsupported(
        engine
            .rpc_ds_write(ds_ack, Duration::ZERO)
            .await
            .unwrap_err(),
    );
    assert_unsupported(
        engine
            .rpc_ds_read("events", None, 0, 1, Duration::ZERO)
            .await
            .unwrap_err(),
    );
    assert_unsupported(
        engine
            .rpc_ds_time_range("events", 0, 10, 1, Duration::ZERO)
            .await
            .unwrap_err(),
    );
    assert!(legacy.is_empty());
}

async fn spawn_engine(
    node_id: &str,
    role: NodeRole,
    seeds: Vec<String>,
    options: ClusterOptions,
) -> (
    Arc<ClusterEngine>,
    Arc<MockNodeCallbacks>,
    SocketAddr,
    watch::Sender<bool>,
) {
    for attempt in 0..5 {
        let addr = reserve_port();
        let cfg = ClusterConfig {
            enabled: true,
            node_id: node_id.to_string(),
            role,
            bind_addr: addr.to_string(),
            advertise_addr: addr.to_string(),
            mqtt_addr: format!("127.0.0.1:{}", 18830 + (addr.port() % 1000)),
            seeds: seeds.clone(),
            heartbeat_interval_secs: 1,
            peer_timeout_secs: 6,
        };
        let eng = ClusterEngine::with_options(cfg, options.clone());
        let cb = MockNodeCallbacks::new();
        eng.set_callbacks(Arc::downgrade(&cb) as Weak<dyn ClusterCallbacks>);
        let (tx, rx) = watch::channel(false);
        match eng.start(rx).await {
            Ok(bound) => return (eng, cb, bound, tx),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < 4 => continue,
            Err(e) => panic!("spawn_engine failed on {addr}: {e}"),
        }
    }
    unreachable!("exhausted port bind retries")
}

#[tokio::test]
async fn test_sharded_4channel_pool_qos12_burst_ordering_and_zero_drop() {
    let mut opts = ClusterOptions::default();
    opts.transport.data_channels = 4;
    opts.transport.qos12_window_messages = 32; // tight window forces real ACK flow control
    opts.transport.forward_batch_max = 16;

    let (core, _cb_core, core_addr, _sd1) =
        spawn_engine("core-p", NodeRole::Core, vec![], opts.clone()).await;
    let (rep, cb_rep, _rep_addr, _sd2) = spawn_engine(
        "rep-p",
        NodeRole::Replicant,
        vec![core_addr.to_string()],
        opts,
    )
    .await;

    // Wait for primary link + all 4 parallel TCP data channels to establish
    let mut ready = false;
    for _ in 0..60 {
        if core.peer_active_data_channels("rep-p") == 4
            && rep.peer_active_data_channels("core-p") == 4
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "expected 4 parallel TCP data channels on both peers (core={}, rep={})",
        core.peer_active_data_channels("rep-p"),
        rep.peer_active_data_channels("core-p")
    );

    // Subscribe on rep for 8 distinct topics
    rep.on_local_subscribe("burst/#");
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Burst 600 QoS 1 messages across 8 topics from core -> rep (far exceeding 32-msg window!)
    let total = 600u32;
    for i in 0..total {
        let topic = format!("burst/topic-{}", i % 8);
        core.forward_publish(&ForwardedMessage {
            topic,
            payload: i.to_be_bytes().to_vec(),
            qos: 1,
            retain: false,
            sender_node: "core-p".into(),
            sender_client_id: Some("pub1".into()),
            message_expiry_interval: None,
            content_type: None,
            response_topic: None,
            correlation_data: None,
            user_properties: Vec::new(),
        });
    }

    // Wait for all 600 QoS 1 messages to arrive with zero drops
    for _ in 0..80 {
        if cb_rep.received_publishes.lock().len() == total as usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let received = cb_rep.received_publishes.lock().clone();
    assert_eq!(
        received.len(),
        total as usize,
        "QoS 1 burst must experience ZERO drops"
    );
    assert_eq!(
        core.transport_metrics
            .qos12_overflow_dropped
            .load(Ordering::Relaxed),
        0
    );

    // Verify strict per-topic FIFO ordering!
    let mut last_per_topic: HashMap<String, u32> = HashMap::new();
    for msg in received {
        let seq = u32::from_be_bytes(msg.payload.try_into().unwrap());
        if let Some(&prev) = last_per_topic.get(&msg.topic) {
            assert!(
                seq > prev,
                "per-topic ordering violated on {}: {} after {}",
                msg.topic,
                seq,
                prev
            );
        }
        last_per_topic.insert(msg.topic, seq);
    }
}

fn fast_raft_opts(
    voters: Vec<String>,
    dir: Option<PathBuf>,
    snapshot_threshold: usize,
) -> ClusterOptions {
    let mut opts = ClusterOptions {
        core_voters: voters,
        raft_data_dir: dir,
        raft_fsync: true,
        ..Default::default()
    };
    opts.raft.tick_ms = 25;
    opts.raft.heartbeat_ticks = 2;
    opts.raft.election_timeout_min_ticks = 6;
    opts.raft.election_timeout_max_ticks = 12;
    opts.raft.snapshot_threshold = snapshot_threshold;
    opts
}

async fn wait_for_leader(nodes: &[(&Arc<ClusterEngine>, &str)], min_peers: usize) -> String {
    for _ in 0..80 {
        let leaders: Vec<&str> = nodes
            .iter()
            .filter(|(c, _)| c.is_raft_leader())
            .map(|(_, id)| *id)
            .collect();
        if leaders.len() == 1
            && nodes
                .iter()
                .all(|(c, _)| c.connected_peer_count() >= min_peers)
        {
            return leaders[0].to_string();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("cluster did not elect a single Raft leader");
}

#[tokio::test]
async fn regression_client_churn_sends_one_incremental_route_batch() {
    let (core, _cb, addr, _stop) =
        spawn_engine("core", NodeRole::Core, vec![], ClusterOptions::default()).await;
    wait_for_leader(&[(&core, "core")], 0).await;
    let raft = core.raft_handle().unwrap();
    // Read the Replicant's actual wire feed so a replacement snapshot or an empty
    // padding batch cannot masquerade as successful route delivery.
    let mut feed = tokio::net::TcpStream::connect(addr).await.unwrap();
    let bp = &core.options.bpapi;
    peer::write_frame(
        &mut feed,
        &ClusterFrame::Hello {
            node: NodeInfo {
                node_id: "rep".into(),
                role: NodeRole::Replicant,
                cluster_addr: "127.0.0.1:1".into(),
                ..core.self_info.clone()
            },
            protocol_min: bp.protocol_min,
            protocol_max: bp.protocol_max,
            capabilities: bp.capabilities,
        },
    )
    .await
    .unwrap();
    let ClusterFrame::HelloAck {
        snapshot: Some(snap),
        ..
    } = peer::read_frame(&mut feed).await.unwrap()
    else {
        panic!("missing initial snapshot");
    };
    let timeout = Duration::from_secs(4);
    for i in 0..100 {
        for cmd in [
            RaftCommand::RegisterClient {
                client_id: i.to_string(),
                node_id: "rep".into(),
            },
            RaftCommand::UnregisterClient {
                client_id: i.to_string(),
                node_id: "rep".into(),
            },
        ] {
            raft.propose(cmd, timeout).await.unwrap();
        }
    }
    assert!(core.core_clients.is_empty());
    let route = RlogEntry::RouteAdd {
        filter: "churn/#".into(),
        node_id: "core".into(),
    };
    raft.propose(
        RaftCommand::ApplyRlog {
            origin_node: None,
            entries: vec![route.clone()],
        },
        timeout,
    )
    .await
    .unwrap();
    tokio::time::timeout(timeout, async {
        loop {
            match peer::read_frame(&mut feed).await.unwrap() {
                ClusterFrame::Heartbeat { .. } => continue,
                ClusterFrame::RlogBatch { seq, entries } => {
                    assert_eq!(seq, snap.seq + 1);
                    assert_eq!(entries, [route]);
                    break;
                }
                other => panic!("unexpected feed frame {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(core.export_core_snapshot().seq, snap.seq + 1);
}

fn seed_sample_metadata(rep1: &ClusterEngine) {
    rep1.replicate_user_put(ReplicatedUser {
        username: "iot_admin".into(),
        password_hash: "deadbeef".into(),
        salt: "s1".into(),
        is_superuser: true,
    });
    rep1.replicate_acl_put(ReplicatedAclRule {
        id: "acl-99".into(),
        permission: "allow".into(),
        action: "all".into(),
        username: Some("iot_admin".into()),
        clientid: None,
        ipaddr: None,
        topic: "#".into(),
    });
    rep1.replicate_banned_put(
        "clientid:bad-bot".into(),
        ReplicatedBanned {
            who: "bad-bot".into(),
            as_type: "clientid".into(),
            reason: "flapping".into(),
            until_ms: None,
        },
    );
    rep1.replicate_rule_put(ReplicatedRule {
        id: "rule-temp".into(),
        name: "TempAlert".into(),
        sql: "SELECT * FROM \"temp/#\"".into(),
        actions_json: vec![r#"{"type":"console"}"#.into()],
        enable: true,
        description: "replicated rule".into(),
    });
    rep1.set_shared_dispatch_strategy(SharedDispatchStrategy::HashClientId);
}

fn seed_local_sessions(cb: &MockNodeCallbacks, count: usize) {
    for i in 0..count {
        cb.local_sessions.lock().insert(
            format!("client-{}", i),
            SessionTransfer {
                client_id: format!("client-{}", i),
                subscriptions: vec![SubTransfer {
                    filter: format!("dev/{}/#", i),
                    qos: 1,
                    no_local: false,
                    retain_as_published: false,
                    retain_handling: 0,
                    sub_id: None,
                }],
                queued_messages: Vec::new(),
                ..SessionTransfer::default()
            },
        );
    }
}

#[tokio::test]
async fn test_metadata_rlog_replication_manual_join_leave_and_eviction() {
    let manual = ClusterOptions {
        discovery: Some(DiscoveryStrategy::Manual),
        ..Default::default()
    };
    let (core, _cb_core, core_addr, _sd1) =
        spawn_engine("core-m", NodeRole::Core, vec![], ClusterOptions::default()).await;
    let (rep1, cb_rep1, _, _sd2) =
        spawn_engine("rep-1", NodeRole::Replicant, vec![], manual.clone()).await;
    let (rep2, cb_rep2, _, _sd3) = spawn_engine("rep-2", NodeRole::Replicant, vec![], manual).await;

    let joined_core = rep1.join(&core_addr.to_string()).await.unwrap();
    assert_eq!(joined_core.node_id, "core-m");
    let _ = rep2.join(&core_addr.to_string()).await.unwrap();

    for _ in 0..50 {
        if core.connected_peer_count() == 2
            && rep1.connected_peer_count() == 2
            && rep2.connected_peer_count() == 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rep1.connected_peer_count(), 2);

    seed_sample_metadata(&rep1);
    for _ in 0..40 {
        if !cb_rep2.received_rules.lock().is_empty() && cb_rep2.received_strategy.lock().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(cb_rep2.received_users.lock().len(), 1);
    assert_eq!(cb_rep2.received_acls.lock().len(), 1);
    assert_eq!(cb_rep2.received_banned.lock().len(), 1);
    assert_eq!(cb_rep2.received_rules.lock().len(), 1);
    assert_eq!(
        rep2.shared_dispatch_strategy(),
        SharedDispatchStrategy::HashClientId
    );

    seed_local_sessions(&cb_rep1, 3);
    let report = rep1
        .evict_all(EvictionConfig {
            conn_evict_rate: 0,
            sess_evict_rate: 0,
            migrate_to_nodes: vec!["rep-2".into()],
            server_reference: Some("mqtt.cluster.local:1883".into()),
            wait_takeover_ms: 0,
        })
        .await
        .unwrap();
    assert_eq!(report.phase, EvictionPhase::Completed);
    assert_eq!(
        (
            report.total_clients,
            report.evicted_connections,
            report.migrated_sessions
        ),
        (3, 3, 3)
    );
    assert_eq!(report.failed_migrations, 0);
    assert!(rep1.eviction.is_evicting());
    assert_eq!(cb_rep2.local_sessions.lock().len(), 3);

    rep1.leave().await.unwrap();
    assert_eq!(rep1.connected_peer_count(), 0);
    for _ in 0..30 {
        if core.connected_peer_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(core.connected_peer_count(), 1);
}

#[tokio::test]
async fn test_3core_raft_live_tcp_election_and_failover() {
    let voters = vec!["core-1".into(), "core-2".into(), "core-3".into()];
    let opts = fast_raft_opts(voters, None, 1_000);

    let (c1, _cb1, a1, sd1) = spawn_engine("core-1", NodeRole::Core, vec![], opts.clone()).await;
    let (c2, _cb2, _a2, sd2) =
        spawn_engine("core-2", NodeRole::Core, vec![a1.to_string()], opts.clone()).await;
    let (c3, _cb3, _a3, sd3) =
        spawn_engine("core-3", NodeRole::Core, vec![a1.to_string()], opts).await;

    let all = [(&c1, "core-1"), (&c2, "core-2"), (&c3, "core-3")];
    let first_leader = wait_for_leader(&all, 2).await;

    c1.replicate_user_put(ReplicatedUser {
        username: "raft_user".into(),
        password_hash: "abc".into(),
        salt: "xyz".into(),
        is_superuser: false,
    });
    for _ in 0..40 {
        if [&c1, &c2, &c3]
            .iter()
            .all(|c| c.list_replicated_users().len() == 1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(c1.list_replicated_users().len(), 1);
    assert_eq!(c2.list_replicated_users().len(), 1);
    assert_eq!(c3.list_replicated_users().len(), 1);

    match first_leader.as_str() {
        "core-1" => {
            let _ = c1.leave().await;
            let _ = sd1.send(true);
        }
        "core-2" => {
            let _ = c2.leave().await;
            let _ = sd2.send(true);
        }
        _ => {
            let _ = c3.leave().await;
            let _ = sd3.send(true);
        }
    }

    let survivors: Vec<(&Arc<ClusterEngine>, &str)> = all
        .into_iter()
        .filter(|(_, id)| *id != first_leader)
        .collect();
    let second_leader = wait_for_leader(&survivors, 1).await;
    assert_ne!(second_leader, first_leader);

    let survivor = survivors
        .iter()
        .find(|(_, id)| *id == second_leader)
        .unwrap()
        .0;
    survivor.replicate_rule_put(ReplicatedRule {
        id: "post-failover-rule".into(),
        name: "PostFailover".into(),
        sql: "SELECT * FROM \"after/#\"".into(),
        actions_json: vec![r#"{"type":"console"}"#.into()],
        enable: true,
        description: "committed after leader failover".into(),
    });

    let other = survivors
        .iter()
        .find(|(_, id)| *id != second_leader)
        .unwrap()
        .0;
    for _ in 0..40 {
        if other.list_replicated_rules().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(other.list_replicated_rules().len(), 1);
}

#[tokio::test]
async fn test_forward_publish_async_backpressure_qos2_zero_drop() {
    let mut opts = ClusterOptions::default();
    opts.transport.data_channels = 4;
    opts.transport.qos12_high_watermark = 16;
    opts.transport.qos12_window_messages = 16;
    opts.transport.forward_batch_max = 8;

    let (core, _cb_core, core_addr, _sd1) =
        spawn_engine("core-bp", NodeRole::Core, vec![], opts.clone()).await;
    let (rep, cb_rep, _rep_addr, _sd2) = spawn_engine(
        "rep-bp",
        NodeRole::Replicant,
        vec![core_addr.to_string()],
        opts,
    )
    .await;

    for _ in 0..60 {
        if core.peer_active_data_channels("rep-bp") == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(core.peer_active_data_channels("rep-bp"), 4);

    rep.on_local_subscribe("qos2/stream");
    tokio::time::sleep(Duration::from_millis(120)).await;

    let total = 200u32;
    for i in 0..total {
        let out = core
            .forward_publish_async(&ForwardedMessage {
                topic: "qos2/stream".into(),
                payload: i.to_be_bytes().to_vec(),
                qos: 2,
                retain: false,
                sender_node: "core-bp".into(),
                sender_client_id: Some("pub-qos2".into()),
                message_expiry_interval: None,
                content_type: None,
                response_topic: None,
                correlation_data: None,
                user_properties: Vec::new(),
            })
            .await;
        assert_eq!(out, EnqueueOutcome::Enqueued);
    }

    for _ in 0..60 {
        if cb_rep.received_publishes.lock().len() == total as usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let got: Vec<u32> = cb_rep
        .received_publishes
        .lock()
        .iter()
        .map(|m| u32::from_be_bytes(m.payload.clone().try_into().unwrap()))
        .collect();
    let expected: Vec<u32> = (0..total).collect();
    assert_eq!(
        got, expected,
        "QoS 2 async backpressured stream must arrive in exact FIFO order"
    );
    assert!(
        core.transport_metrics.qos12_acked.load(Ordering::Relaxed) >= total as u64,
        "all QoS 2 messages must be credit-ACKed"
    );
}

fn temp_raft_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("relayx-cluster-p2-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_engine_at(
    node_id: &str,
    role: NodeRole,
    addr: SocketAddr,
    seeds: Vec<String>,
    options: ClusterOptions,
) -> (
    Arc<ClusterEngine>,
    Arc<MockNodeCallbacks>,
    SocketAddr,
    watch::Sender<bool>,
) {
    let cfg = ClusterConfig {
        enabled: true,
        node_id: node_id.to_string(),
        role,
        bind_addr: addr.to_string(),
        advertise_addr: addr.to_string(),
        mqtt_addr: format!("127.0.0.1:{}", 18830 + (addr.port() % 1000)),
        seeds,
        heartbeat_interval_secs: 1,
        peer_timeout_secs: 5,
    };
    let eng = ClusterEngine::open_with_options(cfg, options).unwrap();
    let cb = MockNodeCallbacks::new();
    eng.set_callbacks(Arc::downgrade(&cb) as Weak<dyn ClusterCallbacks>);
    let (tx, rx) = watch::channel(false);
    let bound = eng.start(rx).await.unwrap();
    (eng, cb, bound, tx)
}

fn seed_pre_crash_commits(leader_eng: &ClusterEngine, killed_id: &str) {
    leader_eng.on_local_subscribe("persist/pre/route");
    leader_eng.replicate_retained_put(ForwardedMessage {
        topic: "persist/retained".into(),
        payload: b"v1-durable".to_vec(),
        qos: 1,
        retain: true,
        sender_node: killed_id.to_string(),
        sender_client_id: Some("cli-1".into()),
        message_expiry_interval: None,
        content_type: None,
        response_topic: None,
        correlation_data: None,
        user_properties: Vec::new(),
    });
    leader_eng.replicate_user_put(ReplicatedUser {
        username: "pre_crash_user".into(),
        password_hash: "h1".into(),
        salt: "s1".into(),
        is_superuser: true,
    });
    leader_eng.replicate_acl_put(ReplicatedAclRule {
        id: "acl-pre".into(),
        permission: "allow".into(),
        action: "all".into(),
        username: Some("pre_crash_user".into()),
        clientid: None,
        ipaddr: None,
        topic: "persist/#".into(),
    });
    for i in 0..6 {
        leader_eng.replicate_user_put(ReplicatedUser {
            username: format!("bulk_u_{}", i),
            password_hash: "hp".into(),
            salt: "sp".into(),
            is_superuser: false,
        });
    }
}

async fn assert_disk_raft_prevents_double_vote(
    killed_dir: &std::path::Path,
    killed_id: &str,
    voters: &[String],
    pre_crash_term: u64,
) {
    let st_check = Arc::new(RaftStorage::open(killed_dir, true).unwrap());
    let mut rec = st_check.recover().unwrap();
    let shared =
        SharedCoreState::from_snapshot(SharedDispatchStrategy::RoundRobin, rec.snapshot.take())
            .unwrap();
    let log_store = EmqxLogStore::from_recovered(Arc::clone(&st_check), rec);
    let sm = EmqxStateMachine::new(Arc::clone(&shared), Some(Arc::clone(&st_check)), None, None);
    let raft_cfg = fast_raft_opts(voters.to_vec(), Some(killed_dir.to_path_buf()), 6)
        .raft
        .to_openraft_config("verify-recover".into());
    let recovered = CoreRaftHandle::start(
        killed_id.to_string(),
        raft_cfg,
        ClusterRaftNetworkFactory::new(Weak::new()),
        log_store,
        sm,
        Arc::clone(&shared),
        Some(st_check),
    )
    .await
    .unwrap();

    assert_eq!(recovered.current_term(), pre_crash_term);
    assert!(recovered.status().snapshot_index > 0);
    shared.with_state(|s| {
        assert!(s.users.contains_key("pre_crash_user"));
        assert!(s.retained.contains_key("persist/retained"));
    });

    // Solicit a second vote in the SAME persisted term -> OpenRaft MUST reject!
    let other_nid = raft_node_id("core-other");
    let vote_resp = recovered
        .inner()
        .vote(VoteRequest::new(
            Vote::new(pre_crash_term, other_nid),
            Some(LogId::new(
                CommittedLeaderId::new(pre_crash_term, other_nid),
                999,
            )),
        ))
        .await
        .unwrap();
    assert!(
        !vote_resp.vote_granted,
        "restarted Core MUST NOT double-vote in its persisted term"
    );
    recovered.shutdown().await;
}

async fn commit_post_crash_and_wait(
    new_leader: &ClusterEngine,
    survivors: &[(&Arc<ClusterEngine>, &str)],
) {
    new_leader.replicate_user_put(ReplicatedUser {
        username: "post_crash_user".into(),
        password_hash: "h2".into(),
        salt: "s2".into(),
        is_superuser: false,
    });
    new_leader.replicate_acl_put(ReplicatedAclRule {
        id: "acl-post".into(),
        permission: "deny".into(),
        action: "publish".into(),
        username: None,
        clientid: Some("bad".into()),
        ipaddr: None,
        topic: "admin/#".into(),
    });
    for _ in 0..40 {
        if survivors.iter().all(|(c, _)| {
            c.list_replicated_users()
                .iter()
                .any(|u| u.username == "post_crash_user")
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct Persistent3Core {
    dirs: [PathBuf; 3],
    addrs: [SocketAddr; 3],
    voters: Vec<String>,
    engines: [Option<Arc<ClusterEngine>>; 3],
    sds: [watch::Sender<bool>; 3],
}

impl Persistent3Core {
    async fn start(root_dir: &std::path::Path, prefix: &str, snapshot_threshold: usize) -> Self {
        let dirs = [
            root_dir.join("c1"),
            root_dir.join("c2"),
            root_dir.join("c3"),
        ];
        let addrs = [reserve_port(), reserve_port(), reserve_port()];
        let voters = vec![
            format!("{prefix}-1"),
            format!("{prefix}-2"),
            format!("{prefix}-3"),
        ];
        let (c1, _, _, sd1) = spawn_engine_at(
            &voters[0],
            NodeRole::Core,
            addrs[0],
            vec![addrs[1].to_string(), addrs[2].to_string()],
            fast_raft_opts(voters.clone(), Some(dirs[0].clone()), snapshot_threshold),
        )
        .await;
        let (c2, _, _, sd2) = spawn_engine_at(
            &voters[1],
            NodeRole::Core,
            addrs[1],
            vec![addrs[0].to_string(), addrs[2].to_string()],
            fast_raft_opts(voters.clone(), Some(dirs[1].clone()), snapshot_threshold),
        )
        .await;
        let (c3, _, _, sd3) = spawn_engine_at(
            &voters[2],
            NodeRole::Core,
            addrs[2],
            vec![addrs[0].to_string(), addrs[1].to_string()],
            fast_raft_opts(voters.clone(), Some(dirs[2].clone()), snapshot_threshold),
        )
        .await;
        Self {
            dirs,
            addrs,
            voters,
            engines: [Some(c1), Some(c2), Some(c3)],
            sds: [sd1, sd2, sd3],
        }
    }

    async fn wait_leader_idx(&self) -> usize {
        let nodes: Vec<(&Arc<ClusterEngine>, &str)> = (0..3)
            .filter_map(|i| {
                self.engines[i]
                    .as_ref()
                    .map(|e| (e, self.voters[i].as_str()))
            })
            .collect();
        let leader_id = wait_for_leader(&nodes, 2).await;
        self.voters.iter().position(|v| v == &leader_id).unwrap()
    }

    fn shutdown_all(&self) {
        for sd in &self.sds {
            let _ = sd.send(true);
        }
    }
}

#[tokio::test]
async fn test_3core_raft_crash_recovery_persisted_wal_snapshot_and_no_double_vote() {
    let root_dir = temp_raft_dir("3core-crash-recovery");
    let mut cluster = Persistent3Core::start(&root_dir, "core", 6).await;
    let killed_idx = cluster.wait_leader_idx().await;
    let killed_id = cluster.voters[killed_idx].clone();

    seed_pre_crash_commits(cluster.engines[killed_idx].as_ref().unwrap(), &killed_id);
    for _ in 0..80 {
        if cluster.engines.iter().flatten().all(|c| {
            c.list_replicated_users().len() >= 7
                && c.list_replicated_acl_rules().len() == 1
                && c.raft_status().is_some_and(|st| st.snapshot_index > 0)
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pre_crash_status = cluster.engines[killed_idx]
        .as_ref()
        .unwrap()
        .raft_status()
        .unwrap();
    assert!(pre_crash_status.persisted_term >= 1 && pre_crash_status.snapshot_index > 0);

    // Abruptly kill leader & let survivors elect higher-term leader
    let _ = cluster.sds[killed_idx].send(true);
    cluster.engines[killed_idx] = None;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let survivors: Vec<(&Arc<ClusterEngine>, &str)> = (0..3)
        .filter_map(|i| {
            cluster.engines[i]
                .as_ref()
                .map(|e| (e, cluster.voters[i].as_str()))
        })
        .collect();
    let new_leader_id = wait_for_leader(&survivors, 1).await;
    let new_leader = survivors
        .iter()
        .find(|(_, id)| *id == new_leader_id)
        .unwrap()
        .0;
    assert!(new_leader.raft_status().unwrap().term > pre_crash_status.term);
    commit_post_crash_and_wait(new_leader, &survivors).await;

    assert_disk_raft_prevents_double_vote(
        &cluster.dirs[killed_idx],
        &killed_id,
        &cluster.voters,
        pre_crash_status.term,
    )
    .await;

    let killed_seeds: Vec<String> = (0..3)
        .filter(|&i| i != killed_idx)
        .map(|i| cluster.addrs[i].to_string())
        .collect();
    let (restarted, _, _, sd_restarted) = spawn_engine_at(
        &killed_id,
        NodeRole::Core,
        cluster.addrs[killed_idx],
        killed_seeds,
        fast_raft_opts(
            cluster.voters.clone(),
            Some(cluster.dirs[killed_idx].clone()),
            6,
        ),
    )
    .await;
    assert!(restarted
        .list_replicated_users()
        .iter()
        .any(|u| u.username == "pre_crash_user"));

    let target_term = new_leader.raft_status().unwrap().term;
    for _ in 0..80 {
        let has_user = restarted
            .list_replicated_users()
            .iter()
            .any(|u| u.username == "post_crash_user");
        let has_acl = restarted
            .list_replicated_acl_rules()
            .iter()
            .any(|a| a.id == "acl-post");
        let caught_up_term = restarted
            .raft_status()
            .is_some_and(|st| st.persisted_term >= target_term);
        if has_user && has_acl && caught_up_term {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let final_st = restarted.raft_status().unwrap();
    assert!(final_st.persisted_term >= target_term);
    assert!(final_st.snapshot_index > 0);
    assert!(restarted
        .list_replicated_users()
        .iter()
        .any(|u| u.username == "post_crash_user"));

    let _ = sd_restarted.send(true);
    cluster.shutdown_all();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_dir_all(&root_dir);
}

fn generate_test_ca_and_peer_certs(
    dir: &std::path::Path,
    ca_cn: &str,
    peer_names: &[&str],
) -> (String, Vec<(String, String)>) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, ca_cn);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_kp = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_path = dir.join(format!("{}-ca.pem", ca_cn));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mut out = Vec::new();
    for name in peer_names {
        let mut params = rcgen::CertificateParams::new(vec![
            "cluster.relayx.local".to_string(),
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, *name);
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&kp, &ca_cert, &ca_kp).unwrap();
        let cert_path = dir.join(format!("{}-{}.crt.pem", ca_cn, name));
        let key_path = dir.join(format!("{}-{}.key.pem", ca_cn, name));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, kp.serialize_pem()).unwrap();
        out.push((
            cert_path.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
        ));
    }
    (ca_path.to_string_lossy().to_string(), out)
}

async fn assert_mtls_rejects_untrusted_peers(
    core: &ClusterEngine,
    core_addr: SocketAddr,
    trusted_ca: &str,
    untrusted_ca: &str,
    rogue_cert: &(String, String),
) {
    let (plain_peer, _, _, sd_plain) = spawn_engine_at(
        "plain-intruder",
        NodeRole::Replicant,
        reserve_port(),
        vec![],
        ClusterOptions {
            discovery: Some(DiscoveryStrategy::Manual),
            tls: None,
            ..Default::default()
        },
    )
    .await;
    assert!(plain_peer.join(&core_addr.to_string()).await.is_err());
    assert_eq!(core.connected_peer_count(), 1);

    let rogue_tls_cfg = ClusterTlsConfig {
        cert_path: rogue_cert.0.clone(),
        key_path: rogue_cert.1.clone(),
        ca_cert_path: trusted_ca.to_string(),
        verify_peer: true,
        server_name: Some("cluster.relayx.local".into()),
    };
    let (rogue_peer, _, _, sd_rogue) = spawn_engine_at(
        "rogue-intruder",
        NodeRole::Replicant,
        reserve_port(),
        vec![],
        ClusterOptions {
            discovery: Some(DiscoveryStrategy::Manual),
            tls: Some(rogue_tls_cfg),
            ..Default::default()
        },
    )
    .await;
    assert!(
        rogue_peer.join(&core_addr.to_string()).await.is_err(),
        "peer signed by untrusted CA ({untrusted_ca}) MUST be rejected"
    );
    assert_eq!(core.connected_peer_count(), 1);

    let _ = sd_rogue.send(true);
    let _ = sd_plain.send(true);
}

#[tokio::test]
async fn test_2node_mtls_cluster_and_untrusted_plaintext_rejection() {
    let dir = temp_raft_dir("mtls-cluster");
    let (trusted_ca, trusted_peers) =
        generate_test_ca_and_peer_certs(&dir, "trusted", &["core-tls", "rep-tls"]);
    let (untrusted_ca, untrusted_peers) =
        generate_test_ca_and_peer_certs(&dir, "rogue", &["rogue-node"]);

    let mk_tls = |pair: &(String, String)| ClusterTlsConfig {
        cert_path: pair.0.clone(),
        key_path: pair.1.clone(),
        ca_cert_path: trusted_ca.clone(),
        verify_peer: true,
        server_name: Some("cluster.relayx.local".into()),
    };
    let core_addr = reserve_port();
    let (core, _, _, sd1) = spawn_engine_at(
        "core-tls",
        NodeRole::Core,
        core_addr,
        vec![],
        ClusterOptions {
            tls: Some(mk_tls(&trusted_peers[0])),
            ..Default::default()
        },
    )
    .await;
    let (rep, cb_rep, _, sd2) = spawn_engine_at(
        "rep-tls",
        NodeRole::Replicant,
        reserve_port(),
        vec![core_addr.to_string()],
        ClusterOptions {
            tls: Some(mk_tls(&trusted_peers[1])),
            ..Default::default()
        },
    )
    .await;
    assert!(core.is_tls_enabled() && core.cluster_status().tls_enabled);

    for _ in 0..80 {
        if core.connected_peer_count() == 1
            && rep.connected_peer_count() == 1
            && core.peer_active_data_channels("rep-tls") == 4
            && rep.peer_active_data_channels("core-tls") == 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(core.peer_active_data_channels("rep-tls"), 4);
    assert_eq!(rep.peer_active_data_channels("core-tls"), 4);

    rep.on_local_subscribe("secure/telemetry/#");
    tokio::time::sleep(Duration::from_millis(120)).await;
    for i in 0..20u32 {
        core.forward_publish(&ForwardedMessage {
            topic: format!("secure/telemetry/{}", i % 4),
            payload: format!("secret-{}", i).into_bytes(),
            qos: 1,
            retain: false,
            sender_node: "core-tls".into(),
            sender_client_id: Some("tls-pub".into()),
            message_expiry_interval: None,
            content_type: None,
            response_topic: None,
            correlation_data: None,
            user_properties: Vec::new(),
        });
    }
    for _ in 0..60 {
        if cb_rep.received_publishes.lock().len() == 20 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(cb_rep.received_publishes.lock().len(), 20);

    assert_mtls_rejects_untrusted_peers(
        &core,
        core_addr,
        &trusted_ca,
        &untrusted_ca,
        &untrusted_peers[0],
    )
    .await;

    let _ = sd2.send(true);
    let _ = sd1.send(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

async fn verify_voter_scale_in(
    leader_eng: &Arc<ClusterEngine>,
    leader_name: &str,
    add_idx: u64,
    all_nodes: &[(&str, &Arc<ClusterEngine>)],
    c4: &ClusterEngine,
) {
    let victim = if leader_name == "vc-3" {
        "vc-2"
    } else {
        "vc-3"
    };
    let rem_idx = leader_eng
        .remove_raft_voter(victim.to_string())
        .await
        .expect("leader remove_raft_voter must commit across surviving quorum");
    assert!(rem_idx > add_idx);

    let survivors: Vec<&Arc<ClusterEngine>> = all_nodes
        .iter()
        .filter(|(id, _)| *id != victim)
        .map(|(_, eng)| *eng)
        .collect();
    for _ in 0..60 {
        if survivors.iter().all(|c| {
            c.raft_status()
                .is_some_and(|s| s.voters.len() == 3 && !s.voters.contains(&victim.to_string()))
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for eng in &survivors {
        let st = eng.raft_status().unwrap();
        assert_eq!(st.voters.len(), 3);
        assert!(!st.voters.contains(&victim.to_string()));
        assert!(st.voters.contains(&"vc-4".to_string()));
    }

    leader_eng.replicate_user_put(ReplicatedUser {
        username: "after_scale_in".into(),
        password_hash: "h2".into(),
        salt: "s2".into(),
        is_superuser: false,
    });
    for _ in 0..40 {
        if c4.list_replicated_users().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(c4.list_replicated_users().len(), 2);
}

#[tokio::test]
async fn test_live_dynamic_raft_add_and_remove_voter() {
    let voters = vec!["vc-1".into(), "vc-2".into(), "vc-3".into()];
    let (c1, _, a1, sd1) = spawn_engine(
        "vc-1",
        NodeRole::Core,
        vec![],
        fast_raft_opts(voters.clone(), None, 1_000),
    )
    .await;
    let (c2, _, _, sd2) = spawn_engine(
        "vc-2",
        NodeRole::Core,
        vec![a1.to_string()],
        fast_raft_opts(voters.clone(), None, 1_000),
    )
    .await;
    let (c3, _, _, sd3) = spawn_engine(
        "vc-3",
        NodeRole::Core,
        vec![a1.to_string()],
        fast_raft_opts(voters, None, 1_000),
    )
    .await;

    let leader_name = wait_for_leader(&[(&c1, "vc-1"), (&c2, "vc-2"), (&c3, "vc-3")], 2).await;
    let leader_eng = match leader_name.as_str() {
        "vc-1" => Arc::clone(&c1),
        "vc-2" => Arc::clone(&c2),
        _ => Arc::clone(&c3),
    };
    let follower_eng = if leader_name == "vc-1" {
        Arc::clone(&c2)
    } else {
        Arc::clone(&c1)
    };

    leader_eng.replicate_user_put(ReplicatedUser {
        username: "before_scale_out".into(),
        password_hash: "h".into(),
        salt: "s".into(),
        is_superuser: false,
    });
    let not_leader = follower_eng
        .add_raft_voter("vc-4".into(), "127.0.0.1:5999".into())
        .await;
    assert!(matches!(not_leader, Err(ClusterError::NotLeader { .. })));

    let voters_4 = vec!["vc-1".into(), "vc-2".into(), "vc-3".into(), "vc-4".into()];
    let (c4, _, a4, sd4) = spawn_engine(
        "vc-4",
        NodeRole::Core,
        vec![a1.to_string()],
        fast_raft_opts(voters_4, None, 1_000),
    )
    .await;
    let add_idx = leader_eng
        .add_raft_voter("vc-4".into(), a4.to_string())
        .await
        .expect("leader add_raft_voter must commit across quorum");
    assert!(add_idx > 0);

    for _ in 0..60 {
        let all_four = [&c1, &c2, &c3, &c4].iter().all(|c| {
            c.raft_status()
                .is_some_and(|s| s.voters.len() == 4 && s.voters.contains(&"vc-4".to_string()))
        });
        if all_four && c4.list_replicated_users().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(c4.list_replicated_users().len(), 1);

    let all_nodes = [("vc-1", &c1), ("vc-2", &c2), ("vc-3", &c3), ("vc-4", &c4)];
    verify_voter_scale_in(&leader_eng, &leader_name, add_idx, &all_nodes, &c4).await;

    let _ = sd4.send(true);
    let _ = sd3.send(true);
    let _ = sd2.send(true);
    let _ = sd1.send(true);
}

fn assert_expected_cluster_config(cfg: &BTreeMap<String, String>) {
    assert_eq!(
        cfg.get("mqtt.max_packet_size").map(String::as_str),
        Some("2097152")
    );
    assert_eq!(
        cfg.get("mqtt.max_inflight").map(String::as_str),
        Some("128")
    );
    assert_eq!(
        cfg.get("auth.allow_anonymous").map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn test_raft_replicated_live_cluster_config_and_restart_survival() {
    let root_dir = temp_raft_dir("live-cluster-config");
    let mut cluster = Persistent3Core::start(&root_dir, "cfg", 3).await;
    let (rep, cb_rep, _, sd_rep) = spawn_engine_at(
        "cfg-rep",
        NodeRole::Replicant,
        reserve_port(),
        cluster.addrs.iter().map(ToString::to_string).collect(),
        ClusterOptions::default(),
    )
    .await;

    let leader_idx = cluster.wait_leader_idx().await;
    for _ in 0..40 {
        if rep.connected_peer_count() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Live config patch from Core Leader + 2. Live config patch from Replicant via RPC
    let leader = cluster.engines[leader_idx].as_ref().unwrap();
    let patch1 = BTreeMap::from([
        ("mqtt.max_packet_size".into(), "2097152".into()),
        ("mqtt.max_inflight".into(), "64".into()),
    ]);
    let idx1 = leader.replicate_cluster_config(patch1).await.unwrap();
    let patch2 = BTreeMap::from([
        ("mqtt.max_inflight".into(), "128".into()),
        ("auth.allow_anonymous".into(), "false".into()),
    ]);
    let idx2 = rep.replicate_cluster_config(patch2).await.unwrap();
    assert!(idx1 > 0 && idx2 > idx1);

    // 3. All 3 Cores + Replicant converge to exact merged cluster_config + callback fires
    for _ in 0..60 {
        let cores_ok = cluster.engines.iter().flatten().all(|e| {
            e.cluster_config()
                .get("auth.allow_anonymous")
                .map(String::as_str)
                == Some("false")
        });
        let rep_ok = rep
            .cluster_config()
            .get("auth.allow_anonymous")
            .map(String::as_str)
            == Some("false");
        if cores_ok && rep_ok && !cb_rep.received_cluster_config.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for core in cluster.engines.iter().flatten() {
        assert_expected_cluster_config(&core.cluster_config());
    }
    assert_expected_cluster_config(&rep.cluster_config());
    assert!(!cb_rep.received_cluster_config.lock().is_empty());

    // 4. Restart a Core from disk -> cluster_config survives via Raft snapshot/WAL
    let _ = cluster.sds[0].send(true);
    cluster.engines[0] = None;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (c1_restarted, _, _, sd1_new) = spawn_engine_at(
        "cfg-1",
        NodeRole::Core,
        cluster.addrs[0],
        vec![cluster.addrs[1].to_string(), cluster.addrs[2].to_string()],
        fast_raft_opts(cluster.voters.clone(), Some(cluster.dirs[0].clone()), 3),
    )
    .await;
    for _ in 0..60 {
        let cfg = c1_restarted.cluster_config();
        if cfg.get("mqtt.max_inflight").map(String::as_str) == Some("128")
            && cfg.get("auth.allow_anonymous").map(String::as_str) == Some("false")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_expected_cluster_config(&c1_restarted.cluster_config());

    let _ = sd1_new.send(true);
    let _ = sd_rep.send(true);
    cluster.shutdown_all();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[tokio::test]
async fn route_overflow_reannounces_live_keys_and_removes_stale_routes() {
    let engine = ClusterEngine::new(ClusterConfig {
        enabled: true,
        ..Default::default()
    });
    let rx = engine.route_sync_rx.lock().take().unwrap();
    let mut writes = engine.raft_write_rx.lock().take().unwrap();
    let (shutdown, mut stop) = watch::channel(false);
    engine.on_local_subscribe("a");
    engine.on_local_unsubscribe("a");
    engine.on_local_subscribe("a");
    engine.on_local_subscribe("$share/g/a");
    let worker = Arc::clone(&engine);
    let syncer = tokio::spawn(async move {
        worker.run_route_syncer(rx, &mut stop).await;
    });
    let RaftCommand::ApplyRlog { entries, .. } = writes.recv().await.unwrap() else {
        panic!()
    };
    assert!(
        matches!(entries.as_slice(),[RlogEntry::RouteAdd{filter,..},RlogEntry::SharedAdd{group,..}] if filter=="a" && group=="g")
    );
    assert_eq!(engine.route_sync_tx.max_capacity(), 4096);
    for _ in 0..2048 {
        engine.on_local_subscribe("b");
        engine.on_local_unsubscribe("b");
    }
    engine.on_local_unsubscribe("a");
    engine.on_local_subscribe("c");
    assert!(engine.route_resync_needed.load(Ordering::Acquire));
    let RaftCommand::ApplyRlog { entries, .. } = writes.recv().await.unwrap() else {
        panic!()
    };
    assert!(entries
        .iter()
        .any(|e| matches!(e,RlogEntry::RouteDel{filter,..} if filter=="a")));
    assert!(entries
        .iter()
        .any(|e| matches!(e,RlogEntry::RouteAdd{filter,..} if filter=="c")));
    assert!(entries
        .iter()
        .any(|e| matches!(e,RlogEntry::SharedAdd{group,..} if group=="g")));
    shutdown.send(true).unwrap();
    syncer.await.unwrap();
}

#[tokio::test]
async fn leaderless_writer_drops_backlog_after_one_wait_and_stops_promptly() {
    let config = ClusterConfig {
        node_id: "z".into(),
        enabled: true,
        bind_addr: "127.0.0.1:0".into(),
        ..Default::default()
    };
    let engine = ClusterEngine::with_options(
        config,
        ClusterOptions {
            core_voters: vec!["a".into(), "z".into()],
            ..Default::default()
        },
    );
    let cmd = || RaftCommand::RemoveMember {
        node_id: "gone".into(),
    };
    assert_eq!(engine.raft_write_tx.max_capacity(), 4096);
    for _ in 0..4097 {
        engine.enqueue_raft_write(cmd());
    }
    assert_eq!(engine.raft_write_dropped.load(Ordering::Relaxed), 1);
    let (shutdown, stop) = watch::channel(false);
    engine.start(stop).await.unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        while engine.raft_write_dropped.load(Ordering::Relaxed) < 4097 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (tx, rx) = mpsc::channel(2);
    tx.send(cmd()).await.unwrap();
    let (signal, mut stop) = watch::channel(false);
    let worker = Arc::clone(&engine);
    let task = tokio::spawn(async move {
        worker.run_raft_writer_task(rx, &mut stop).await;
    });
    tokio::task::yield_now().await;
    signal.send(true).unwrap();
    tokio::time::timeout(Duration::from_millis(500), task)
        .await
        .unwrap()
        .unwrap();
    shutdown.send(true).unwrap();
}

#[test]
fn compression_cache_ignores_unrelated_bits_and_counts_each_send() {
    let engine = ClusterEngine::new(ClusterConfig::default());
    let mut state = engine.replication.lock();
    let mut cache = HashMap::new();
    let entries = [RlogEntry::RouteAdd {
        filter: "abc/".repeat(300),
        node_id: "x".into(),
    }];
    for (id, extra) in [
        ("one", CapabilityFlags::empty()),
        ("two", CapabilityFlags::REPLICATED_DS),
        ("three", CapabilityFlags::STREAMS),
    ] {
        let (link, mut rx) = add_core_link(&engine, id, CapabilityFlags::COMPRESSED_SYNC | extra);
        state.sent.insert(link.link_id, 0);
        engine.send_rlog(&mut state, &link, 1, &entries, &mut cache);
        assert!(matches!(
            rx.try_recv(),
            Ok(ClusterFrame::CompressedFrame { .. })
        ));
    }
    assert_eq!(cache.len(), 2);
    assert_eq!(engine.sync_compression_metrics().compressed_frames_sent, 3);
}

#[tokio::test]
async fn primary_writer_survives_local_encode_error() {
    let engine = ClusterEngine::new(ClusterConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut remote = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let caps = CapabilityFlags::ALL_CURRENT;
    let link = engine.attach_peer_stream(
        NodeInfo {
            node_id: "peer".into(),
            ..engine.self_info.clone()
        },
        PeerNegotiation::new("peer".into(), 2, 1, 2, caps, caps),
        crate::tls::ClusterStream::Plain(socket),
        false,
    );
    link.ctrl_tx
        .try_send(ClusterFrame::RetainedDel(
            "x".repeat(MAX_CLUSTER_FRAME_SIZE),
        ))
        .unwrap();
    link.ctrl_tx
        .try_send(ClusterFrame::RetainedDel("next".into()))
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(3), peer::read_frame(&mut remote))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(frame,ClusterFrame::RetainedDel(topic) if topic=="next"));
    assert!(!link.closed.load(Ordering::Acquire));
    link.close();
}

#[test]
fn snapshot_chunks_install_once_and_reject_corrupt_or_out_of_order_data() {
    let core = ClusterEngine::new(ClusterConfig::default());
    let rep = ClusterEngine::new(ClusterConfig {
        role: NodeRole::Replicant,
        ..Default::default()
    });
    core.snapshot_inline_limit.store(64, Ordering::Relaxed);
    let caps = CapabilityFlags::CHUNKED_SNAPSHOT;
    let mut ack = ClusterFrame::HelloAck {
        node: core.self_info.clone(),
        peers: vec![],
        snapshot: None,
        compressed_snapshot: None,
        protocol_min: 1,
        protocol_max: 2,
        capabilities: caps,
    };
    let snapshot = ClusterSnapshot {
        seq: 7,
        cluster_config: BTreeMap::from([("test".into(), "x".repeat(4 * 1024 * 1024))]),
        ..Default::default()
    };
    assert!(core
        .prepare_snapshot(&mut ack, snapshot.clone(), CapabilityFlags::LEGACY_V1)
        .is_err());
    let mut chunks = core.prepare_snapshot(&mut ack, snapshot, caps).unwrap();
    assert_eq!(chunks.len(), 2);
    assert!(matches!(
        ack,
        ClusterFrame::HelloAck {
            snapshot: None,
            compressed_snapshot: None,
            ..
        }
    ));
    let (link, _) = add_core_link(&rep, "sender", caps);
    rep.receive_snapshot_chunk(&link, chunks[0].clone());
    assert_eq!(rep.rlog_seq.load(Ordering::Acquire), 0);
    rep.receive_snapshot_chunk(&link, chunks[1].clone());
    assert_eq!(rep.rlog_seq.load(Ordering::Acquire), 7);
    rep.receive_rlog(&link, 8, vec![RlogEntry::UserDel("x".into())]);
    assert_eq!(rep.rlog_seq.load(Ordering::Acquire), 8);
    let (bad, _) = add_core_link(&rep, "bad", caps);
    rep.receive_snapshot_chunk(&bad, chunks[1].clone());
    assert!(bad.closed.load(Ordering::Acquire));
    if let ClusterFrame::SnapshotChunk { data, .. } = &mut chunks[1] {
        data[0] ^= 1;
    }
    for chunk in chunks {
        rep.receive_snapshot_chunk(&link, chunk);
    }
    assert!(link.closed.load(Ordering::Acquire));
    assert!(link.snapshot_rx.lock().is_none());
    assert_eq!(rep.rlog_seq.load(Ordering::Acquire), 8);
}
