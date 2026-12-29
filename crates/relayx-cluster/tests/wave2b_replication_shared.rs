//! Live Raft and Replicant regression coverage for snapshot cuts and replacements.

use async_trait::async_trait;
use parking_lot::Mutex;
use relayx_cluster::{
    ClusterCallbacks, ClusterConfig, ClusterEngine, ClusterOptions, DiscoveryStrategy,
    ForwardedMessage, NodeRole, NodeStatsSummary, QueueConfig, ReplicatedAclRule, ReplicatedBanned,
    ReplicatedRule, ReplicatedUser, SessionTransfer, StreamConfig,
};
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::watch;

struct Node {
    engine: Arc<ClusterEngine>,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn node(name: &str, role: NodeRole) -> Node {
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let engine = ClusterEngine::open_with_options(
        ClusterConfig {
            enabled: true,
            node_id: name.into(),
            role,
            bind_addr: addr.to_string(),
            advertise_addr: addr.to_string(),
            heartbeat_interval_secs: 1,
            ..Default::default()
        },
        ClusterOptions {
            discovery: Some(DiscoveryStrategy::Manual),
            ..Default::default()
        },
    )
    .unwrap();
    let (stop, rx) = watch::channel(false);
    engine.start(rx).await.unwrap();
    if role == NodeRole::Core {
        wait_for("core leader election", || engine.is_raft_leader()).await;
    }
    Node { engine, addr, stop }
}

async fn wait_for(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(8), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|e| panic!("cluster did not converge ({what}): {e}"))
}

fn user(name: &str) -> ReplicatedUser {
    ReplicatedUser {
        username: name.into(),
        password_hash: "hash".into(),
        salt: "salt".into(),
        is_superuser: false,
    }
}

fn seed_metadata(core: &ClusterEngine) {
    core.replicate_retained_put(ForwardedMessage {
        topic: "retained".into(),
        payload: vec![1],
        qos: 0,
        retain: true,
        sender_node: "core".into(),
        sender_client_id: None,
        message_expiry_interval: None,
        content_type: None,
        response_topic: None,
        correlation_data: None,
        user_properties: vec![],
    });
    core.replicate_user_put(user("alice"));
    core.replicate_acl_put(ReplicatedAclRule {
        id: "acl".into(),
        permission: "deny".into(),
        action: "all".into(),
        username: None,
        clientid: None,
        ipaddr: None,
        topic: "#".into(),
    });
    core.replicate_banned_put(
        "clientid:x".into(),
        ReplicatedBanned {
            who: "x".into(),
            as_type: "clientid".into(),
            reason: "test".into(),
            until_ms: None,
        },
    );
    core.replicate_rule_put(ReplicatedRule {
        id: "rule".into(),
        name: "test".into(),
        sql: "select * from jobs".into(),
        actions_json: vec![],
        enable: true,
        description: String::new(),
    });
}

#[test]
fn unstarted_raft_core_never_exposes_uncommitted_metadata() {
    let core = ClusterEngine::new(ClusterConfig {
        enabled: true,
        ..Default::default()
    });
    seed_metadata(&core);
    assert!(core.list_replicated_users().is_empty());
    assert!(core.list_replicated_acl_rules().is_empty());
    assert!(core.list_replicated_banned().is_empty());
    assert!(core.list_replicated_rules().is_empty());
    assert_eq!(core.raft_status().unwrap().last_applied, 0);
}

#[tokio::test]
async fn leaderless_core_neither_applies_nor_forwards_writes() {
    // With external seeds a singleton waits for admission to an existing quorum.
    let core = ClusterEngine::open_with_options(
        ClusterConfig {
            enabled: true,
            node_id: "waiting".into(),
            bind_addr: "127.0.0.1:0".into(),
            seeds: vec!["127.0.0.1:1".into()],
            ..Default::default()
        },
        ClusterOptions {
            discovery: Some(DiscoveryStrategy::Manual),
            ..Default::default()
        },
    )
    .unwrap();
    let (stop, rx) = watch::channel(false);
    let addr = core.start(rx).await.unwrap();
    let rep = node("edge", NodeRole::Replicant).await;
    rep.engine.try_join(&addr.to_string()).await.unwrap();
    seed_metadata(&core);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(core.raft_status().unwrap().leader_id.is_none());
    for engine in [&core, &rep.engine] {
        assert!(engine.list_replicated_users().is_empty());
        assert!(engine.list_replicated_rules().is_empty());
        assert!(engine.list_replicated_acl_rules().is_empty());
        assert!(engine.list_replicated_banned().is_empty());
    }
    stop.send(true).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_dial_directions_receive_snapshot_and_concurrent_commits() {
    let core = node("core", NodeRole::Core).await;
    core.engine.replicate_user_put(user("before"));
    wait_for("core initial user", || {
        core.engine.list_replicated_users().len() == 1
    })
    .await;
    for (round, core_dials) in [true, false].into_iter().enumerate() {
        let rep = node(&format!("rep-{round}"), NodeRole::Replicant).await;
        rep.engine.on_local_subscribe("reverse/#");
        let (dialer, target) = if core_dials {
            (&core, &rep)
        } else {
            (&rep, &core)
        };
        let addr = target.addr.to_string();
        let writes = async {
            for i in 0..160 {
                core.engine
                    .replicate_user_put(user(&format!("{round}/{i}")));
                tokio::task::yield_now().await;
            }
        };
        let (joined, ()) = tokio::join!(dialer.engine.try_join(&addr), writes);
        joined.unwrap();
        wait_for("rep users after join", || {
            rep.engine.list_replicated_users().len() == 1 + 160 * (round + 1)
        })
        .await;
        wait_for("core reverse route", || {
            core.engine
                .routes
                .match_remote("reverse/test")
                .is_some_and(|m| m.target_nodes.contains(&rep.engine.config.node_id))
        })
        .await;
        rep.engine.leave().await.unwrap();
    }
}

#[derive(Default)]
struct Deletes(Mutex<Vec<String>>);

#[async_trait]
impl ClusterCallbacks for Deletes {
    fn on_remote_publish(&self, _: ForwardedMessage) {}
    fn on_remote_shared_publish(&self, _: String, _: String, _: ForwardedMessage) {}
    fn on_remote_retained_put(&self, _: ForwardedMessage) {}
    fn on_remote_retained_del(&self, key: String) {
        self.0.lock().push(key);
    }
    fn on_remote_user_del(&self, key: String) {
        self.0.lock().push(key);
    }
    fn on_remote_banned_del(&self, key: String) {
        self.0.lock().push(key);
    }
    fn on_remote_rule_del(&self, key: String) {
        self.0.lock().push(key);
    }
    fn on_remote_acl_set(&self, rules: Vec<ReplicatedAclRule>) {
        if rules.is_empty() {
            self.0.lock().push("acl".into());
        }
    }
    async fn on_remote_takeover(&self, _: String, _: bool) -> Option<SessionTransfer> {
        None
    }
    async fn on_remote_kick(&self, _: String) -> bool {
        false
    }
    fn collect_local_stats(&self) -> NodeStatsSummary {
        NodeStatsSummary::default()
    }
}

#[tokio::test]
async fn resnapshot_deletes_absent_records_and_preserves_local_membership() {
    let core = node("core", NodeRole::Core).await;
    let rep = node("rep", NodeRole::Replicant).await;
    let cb = Arc::new(Deletes::default());
    rep.engine
        .set_callbacks(Arc::downgrade(&cb) as Weak<dyn ClusterCallbacks>);
    core.engine.on_local_subscribe("remote/#");
    core.engine
        .mq
        .create_queue(QueueConfig {
            name: "q".into(),
            topic_filter: "queue/#".into(),
            ..Default::default()
        })
        .unwrap();
    core.engine
        .streams
        .create_stream(StreamConfig {
            name: "s".into(),
            topic_filter: "stream/#".into(),
            ..Default::default()
        })
        .unwrap();
    seed_metadata(&core.engine);
    wait_for("core seeded rule", || {
        !core.engine.list_replicated_rules().is_empty()
    })
    .await;
    rep.engine.on_local_subscribe("$share/local/jobs");
    rep.engine.try_join(&core.addr.to_string()).await.unwrap();
    wait_for("rep initial remote/# route", || {
        rep.engine.routes.match_remote("remote/x").is_some()
    })
    .await;
    assert!(rep.engine.mq.has_queues() && rep.engine.streams.has_streams());
    assert_eq!(rep.engine.list_replicated_acl_rules().len(), 1);
    rep.engine.leave().await.unwrap();
    wait_for("core disconnect rep", || {
        core.engine.connected_peer_count() == 0
    })
    .await;
    core.engine.on_local_unsubscribe("remote/#");
    core.engine.replicate_retained_del("retained".into());
    core.engine.replicate_user_del("alice".into());
    core.engine.replicate_acl_set(Vec::new());
    core.engine.replicate_banned_del("clientid:x".into());
    assert!(core.engine.mq.delete_queue("q").unwrap());
    assert!(core.engine.streams.delete_stream("s").unwrap());
    core.engine.replicate_rule_del("rule".into());
    wait_for("core rules cleared", || {
        core.engine.list_replicated_rules().is_empty()
    })
    .await;
    // Serialize the unsubscribe behind the route syncer's own commit.
    core.engine.on_local_subscribe("barrier");
    rep.engine.try_join(&core.addr.to_string()).await.unwrap();
    wait_for("rep barrier route", || {
        rep.engine.routes.match_remote("barrier").is_some()
    })
    .await;
    assert!(rep.engine.routes.match_remote("remote/x").is_none());
    assert!(rep.engine.routes.has_local_shared_member("local", "jobs"));
    assert!(rep.engine.list_replicated_acl_rules().is_empty());
    assert!(rep.engine.list_replicated_banned().is_empty());
    assert!(rep.engine.list_replicated_users().is_empty());
    assert!(rep.engine.list_replicated_rules().is_empty());
    assert!(!rep.engine.mq.has_queues() && !rep.engine.streams.has_streams());
    let mut deleted = cb.0.lock().clone();
    deleted.sort();
    assert_eq!(deleted, ["acl", "alice", "clientid:x", "retained", "rule"]);
}
