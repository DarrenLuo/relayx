use super::*;
use crate::protocol::{
    ReplicatedAclRule, ReplicatedRule, ReplicatedUser, RlogEntry, SharedDispatchStrategy,
};
use crate::raft_storage::RaftStorage;
use openraft::error::{InstallSnapshotError, NetworkError, RPCError, RaftError, Unreachable};
use openraft::network::{Backoff, RPCOption};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::RaftLogStorage;
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftNetwork, Vote};
use parking_lot::RwLock;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn cluster_config_unset_advances_rlog_only_for_actual_deletions() {
    let mut sm = CoreStateMachine::default();
    sm.cluster_config.insert("a".into(), "1".into());
    sm.cluster_config.insert("b".into(), "2".into());
    let cmd = RaftCommand::DeleteClusterConfigKeys {
        keys: vec!["a".into(), "missing".into(), "a".into()],
    };
    assert_eq!(
        sm.apply(&cmd),
        ApplyOutcome::ClusterConfigKeysDeleted {
            keys: vec!["a".into()]
        }
    );
    assert_eq!(sm.rlog_seq, 1);
    assert_eq!(
        sm.cluster_config,
        BTreeMap::from([("b".into(), "2".into())])
    );
    assert_eq!(
        sm.apply(&cmd),
        ApplyOutcome::ClusterConfigKeysDeleted { keys: vec![] }
    );
    assert_eq!(sm.rlog_seq, 1);
    sm.apply_rlog_entry(&RlogEntry::ClusterConfigDel(vec!["b".into()]));
    assert!(sm.cluster_config.is_empty());
}

/// In-memory OpenRaft RPC router supporting deterministic partition/isolation injection.
#[derive(Default)]
struct InMemRouter {
    nodes: RwLock<BTreeMap<u64, EmqxRaft>>,
    isolated: RwLock<HashSet<u64>>,
}

impl InMemRouter {
    fn register(&self, id: u64, raft: EmqxRaft) {
        self.nodes.write().insert(id, raft);
    }

    fn isolate(&self, id: u64) {
        self.isolated.write().insert(id);
    }

    fn heal(&self, id: u64) {
        self.isolated.write().remove(&id);
    }

    fn lookup(&self, from: u64, target: u64) -> Option<EmqxRaft> {
        let iso = self.isolated.read();
        if iso.contains(&from) || iso.contains(&target) {
            return None;
        }
        self.nodes.read().get(&target).cloned()
    }
}

struct InMemNetFactory {
    from: u64,
    router: Arc<InMemRouter>,
}

impl RaftNetworkFactory<EmqxTypeConfig> for InMemNetFactory {
    type Network = InMemNet;

    async fn new_client(&mut self, target: u64, _node: &EmqxRaftNode) -> Self::Network {
        InMemNet {
            from: self.from,
            target,
            router: Arc::clone(&self.router),
        }
    }
}

struct InMemNet {
    from: u64,
    target: u64,
    router: Arc<InMemRouter>,
}

fn unreachable_err<E: std::error::Error>() -> RPCError<u64, EmqxRaftNode, E> {
    RPCError::Unreachable(Unreachable::new(&io::Error::new(
        io::ErrorKind::NotConnected,
        "peer isolated",
    )))
}

impl RaftNetwork<EmqxTypeConfig> for InMemNet {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<EmqxTypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        let target = self
            .router
            .lookup(self.from, self.target)
            .ok_or_else(unreachable_err)?;
        target
            .append_entries(rpc)
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<EmqxTypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmqxRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        let target = self
            .router
            .lookup(self.from, self.target)
            .ok_or_else(unreachable_err)?;
        target
            .install_snapshot(rpc)
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        let target = self
            .router
            .lookup(self.from, self.target)
            .ok_or_else(unreachable_err)?;
        target
            .vote(rpc)
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))
    }

    fn backoff(&self) -> Backoff {
        Backoff::new(std::iter::repeat(Duration::from_millis(20)))
    }
}

struct OpenRaftHarness {
    router: Arc<InMemRouter>,
    handles: BTreeMap<String, CoreRaftHandle>,
}

fn fast_test_cfg(snapshot_threshold: usize) -> RaftConfig {
    RaftConfig {
        tick_ms: 20,
        heartbeat_ticks: 2,
        election_timeout_min_ticks: 5,
        election_timeout_max_ticks: 10,
        max_entries_per_append: 64,
        snapshot_threshold,
    }
}

impl OpenRaftHarness {
    async fn start(names: &[&str], cfg: &RaftConfig) -> Self {
        let router = Arc::new(InMemRouter::default());
        let mut handles = BTreeMap::new();
        let voter_list: Vec<String> = names.iter().map(|s| s.to_string()).collect();

        for &name in names {
            let h = Self::spawn_node(&router, name, cfg, None).await;
            handles.insert(name.to_string(), h);
        }
        let first = handles.values().next().unwrap();
        first
            .maybe_bootstrap_cluster(&voter_list, "127.0.0.1:5369", false)
            .await
            .unwrap();
        Self { router, handles }
    }

    async fn spawn_node(
        router: &Arc<InMemRouter>,
        name: &str,
        cfg: &RaftConfig,
        storage: Option<Arc<RaftStorage>>,
    ) -> CoreRaftHandle {
        let (log_store, shared) = match &storage {
            Some(st) => {
                let mut rec = st.recover().unwrap();
                let sm = SharedCoreState::from_snapshot(
                    SharedDispatchStrategy::RoundRobin,
                    rec.snapshot.take(),
                )
                .unwrap();
                (EmqxLogStore::from_recovered(Arc::clone(st), rec), sm)
            }
            None => (
                EmqxLogStore::new_in_memory(),
                SharedCoreState::new(SharedDispatchStrategy::RoundRobin),
            ),
        };
        let sm = EmqxStateMachine::new(Arc::clone(&shared), storage.clone(), None, None);
        let net = InMemNetFactory {
            from: raft_node_id(name),
            router: Arc::clone(router),
        };
        let openraft_cfg = cfg.to_openraft_config("test-cluster".into());
        let handle = CoreRaftHandle::start(
            name.to_string(),
            openraft_cfg,
            net,
            log_store,
            sm,
            shared,
            storage,
        )
        .await
        .unwrap();
        router.register(raft_node_id(name), handle.inner().clone());
        handle
    }

    async fn wait_leader(&self, exclude: Option<&str>) -> String {
        for _ in 0..100 {
            for (name, h) in &self.handles {
                if exclude == Some(name.as_str()) {
                    continue;
                }
                if h.is_leader() {
                    return name.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("OpenRaft test harness did not elect a leader");
    }

    async fn shutdown_all(&self) {
        for h in self.handles.values() {
            h.shutdown().await;
        }
    }
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "relayx_openraft_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[tokio::test]
async fn test_openraft_3core_leader_election_and_metadata_replication() {
    let harness = OpenRaftHarness::start(&["core1", "core2", "core3"], &fast_test_cfg(100)).await;
    let leader = harness.wait_leader(None).await;
    let leader_h = &harness.handles[&leader];

    let entries = vec![
        RlogEntry::RouteAdd {
            filter: "sensors/+/temp".into(),
            node_id: "rep1".into(),
        },
        RlogEntry::UserPut(ReplicatedUser {
            username: "admin".into(),
            password_hash: "hash1".into(),
            salt: "salt1".into(),
            is_superuser: true,
        }),
        RlogEntry::AclPut(ReplicatedAclRule {
            id: "acl-1".into(),
            permission: "allow".into(),
            action: "publish".into(),
            username: Some("admin".into()),
            clientid: None,
            ipaddr: None,
            topic: "sensors/#".into(),
        }),
        RlogEntry::RulePut(ReplicatedRule {
            id: "rule-1".into(),
            name: "HighTemp".into(),
            sql: "SELECT * FROM \"sensors/#\"".into(),
            actions_json: vec!["{}".into()],
            enable: true,
            description: "temp alert".into(),
        }),
    ];
    let _ = leader_h
        .propose(
            RaftCommand::ApplyRlog {
                origin_node: Some("rep1".into()),
                entries,
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    let _ = leader_h
        .propose(
            RaftCommand::SetSharedStrategy(SharedDispatchStrategy::HashTopic),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

    for _ in 0..60 {
        if harness.handles.values().all(|h| {
            h.shared_state()
                .with_state(|s| s.shared_strategy == SharedDispatchStrategy::HashTopic)
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for h in harness.handles.values() {
        h.shared_state().with_state(|s| {
            assert!(s.routes.contains_key("sensors/+/temp"));
            assert!(s.users.contains_key("admin"));
            assert_eq!(s.acl_rules.len(), 1);
            assert!(s.rules.contains_key("rule-1"));
            assert_eq!(s.shared_strategy, SharedDispatchStrategy::HashTopic);
        });
    }
    harness.shutdown_all().await;
}

#[tokio::test]
async fn test_openraft_3core_leader_failover_and_recovery() {
    let harness = OpenRaftHarness::start(&["core1", "core2", "core3"], &fast_test_cfg(100)).await;
    let leader1 = harness.wait_leader(None).await;

    let _ = harness.handles[&leader1]
        .propose(
            RaftCommand::ApplyRlog {
                origin_node: None,
                entries: vec![RlogEntry::RouteAdd {
                    filter: "before/crash".into(),
                    node_id: "rep1".into(),
                }],
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();

    // Isolate the Leader -> surviving 2 Cores MUST elect a higher-term Leader
    harness.router.isolate(raft_node_id(&leader1));
    let leader2 = harness.wait_leader(Some(&leader1)).await;
    assert_ne!(leader1, leader2);

    let _ = harness.handles[&leader2]
        .propose(
            RaftCommand::ApplyRlog {
                origin_node: None,
                entries: vec![RlogEntry::RouteAdd {
                    filter: "after/failover".into(),
                    node_id: "rep2".into(),
                }],
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();

    // Heal old Leader -> must step down and replicate post-failover entries
    harness.router.heal(raft_node_id(&leader1));
    for _ in 0..80 {
        if harness.handles[&leader1]
            .shared_state()
            .with_state(|s| s.routes.contains_key("after/failover"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(harness.handles[&leader1]
        .shared_state()
        .with_state(|s| s.routes.contains_key("after/failover")));
    harness.shutdown_all().await;
}

#[tokio::test]
async fn test_openraft_s6_dynamic_membership_add_and_remove_voter() {
    let cfg = fast_test_cfg(100);
    let mut harness = OpenRaftHarness::start(&["core1", "core2", "core3"], &cfg).await;
    let leader = harness.wait_leader(None).await;

    let core4 = OpenRaftHarness::spawn_node(&harness.router, "core4", &cfg, None).await;
    harness.handles.insert("core4".into(), core4);

    // Non-leader rejects add_voter with NotLeader
    let follower = harness
        .handles
        .keys()
        .find(|k| **k != leader && **k != "core4")
        .unwrap()
        .clone();
    let err = harness.handles[&follower]
        .add_voter(
            "core4".into(),
            "10.0.0.4:5369".into(),
            Duration::from_secs(2),
        )
        .await;
    assert!(matches!(err, Err(ClusterError::NotLeader { .. })));

    // Leader adds core4 via add_learner + change_membership
    let add_idx = harness.handles[&leader]
        .add_voter(
            "core4".into(),
            "10.0.0.4:5369".into(),
            Duration::from_secs(4),
        )
        .await
        .unwrap();
    assert!(add_idx > 0);
    assert_eq!(harness.handles[&leader].voters().len(), 4);

    // Leader removes a non-leader voter via change_membership
    let rem_idx = harness.handles[&leader]
        .remove_voter(follower.clone(), Duration::from_secs(4))
        .await
        .unwrap();
    assert!(rem_idx > add_idx);
    let final_voters = harness.handles[&leader].voters();
    assert_eq!(final_voters.len(), 3);
    assert!(!final_voters.contains(&follower));
    assert!(final_voters.contains(&"core4".to_string()));

    harness.shutdown_all().await;
}

#[tokio::test]
async fn test_openraft_snapshot_compaction_and_install_snapshot() {
    let cfg = fast_test_cfg(4);
    let mut harness = OpenRaftHarness::start(&["core1", "core2", "core3"], &cfg).await;
    let leader = harness.wait_leader(None).await;

    for i in 0..8 {
        let _ = harness.handles[&leader]
            .propose(
                RaftCommand::ApplyRlog {
                    origin_node: None,
                    entries: vec![RlogEntry::RouteAdd {
                        filter: format!("snap/topic/{i}"),
                        node_id: "rep1".into(),
                    }],
                },
                Duration::from_secs(3),
            )
            .await
            .unwrap();
    }
    for _ in 0..60 {
        if harness.handles[&leader].status().snapshot_last_index > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(harness.handles[&leader].status().snapshot_last_index > 0);

    // Join a brand-new core4 -> Leader ships snapshot via InstallSnapshot!
    let core4 = OpenRaftHarness::spawn_node(&harness.router, "core4", &cfg, None).await;
    harness.handles.insert("core4".into(), core4);
    let _ = harness.handles[&leader]
        .add_voter(
            "core4".into(),
            "10.0.0.4:5369".into(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    for _ in 0..60 {
        if harness.handles["core4"]
            .shared_state()
            .with_state(|s| s.routes.len() == 8)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        harness.handles["core4"]
            .shared_state()
            .with_state(|s| s.routes.len()),
        8
    );
    harness.shutdown_all().await;
}

#[tokio::test]
async fn test_openraft_wal_crash_recovery_and_storage_io_fault() {
    let dir = fresh_temp_dir("crash-fault");
    let cfg = fast_test_cfg(3);
    let router = Arc::new(InMemRouter::default());
    let storage = Arc::new(RaftStorage::open(&dir, true).unwrap());

    let node = OpenRaftHarness::spawn_node(&router, "c1", &cfg, Some(Arc::clone(&storage))).await;
    node.maybe_bootstrap_cluster(&["c1".into()], "127.0.0.1:5369", false)
        .await
        .unwrap();
    for _ in 0..60 {
        if node.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.is_leader());

    for i in 0..4 {
        let _ = node
            .propose(
                RaftCommand::UpdateClusterConfig {
                    patch: BTreeMap::from([(format!("k{i}"), format!("v{i}"))]),
                },
                Duration::from_secs(3),
            )
            .await
            .unwrap();
    }
    node.propose(
        RaftCommand::DeleteClusterConfigKeys {
            keys: vec!["k0".into()],
        },
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let term_before = node.current_term();
    node.shutdown().await;
    drop(node);
    drop(storage);

    // Reopen from disk -> state survives and rejects double-vote in same persisted term!
    let storage2 = Arc::new(RaftStorage::open(&dir, true).unwrap());
    let reopened =
        OpenRaftHarness::spawn_node(&router, "c1", &cfg, Some(Arc::clone(&storage2))).await;
    reopened.shared_state().with_state(|s| {
        assert!(!s.cluster_config.contains_key("k0"));
        assert_eq!(s.cluster_config.get("k3").map(String::as_str), Some("v3"));
    });
    let other_id = raft_node_id("c-other");
    let vote_resp = reopened
        .inner()
        .vote(VoteRequest::new(
            Vote::new(term_before, other_id),
            Some(LogId::new(
                CommittedLeaderId::new(term_before, other_id),
                999,
            )),
        ))
        .await
        .unwrap();
    assert!(!vote_resp.vote_granted);
    reopened.shutdown().await;

    // Verify storage I/O fault fails closed without mutating in-memory vote/log
    storage2.set_fail_writes(true);
    let mut ls = EmqxLogStore::from_recovered(Arc::clone(&storage2), storage2.recover().unwrap());
    let prev_vote = ls.read_vote().await.unwrap();
    let save_err = ls.save_vote(&Vote::new(term_before + 10, other_id)).await;
    assert!(save_err.is_err());
    assert_eq!(ls.read_vote().await.unwrap(), prev_vote);

    let wal_err = storage2.append_wal(&[Entry {
        log_id: LogId::new(CommittedLeaderId::new(term_before, other_id), 999),
        payload: EntryPayload::Blank,
    }]);
    assert!(wal_err.is_err());

    drop(ls);
    drop(storage2);
    let _ = std::fs::remove_dir_all(&dir);
}
