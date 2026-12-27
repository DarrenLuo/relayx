use super::*;
use crate::engine::{ClusterCallbacks, ClusterConfig, ClusterEngine, ClusterOptions};
use crate::protocol::{ForwardedMessage, NodeRole, NodeStatsSummary, SessionTransfer, SubTransfer};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

fn node_load(id: &str, conns: u64, eligible: bool) -> NodeLoad {
    NodeLoad {
        node_id: id.to_string(),
        role: NodeRole::Replicant,
        connections: conns,
        sessions: conns,
        mqtt_addr: format!("10.0.0.1:18{}", conns % 100),
        eligible,
    }
}

#[test]
fn test_rebalance_plan_thresholds_and_exact_quotas() {
    let cfg = RebalanceConfig {
        conn_evict_rate: 500,
        sess_evict_rate: 500,
        wait_takeover_secs: 0,
        abs_conn_threshold: 100,
        rel_conn_threshold: 1.1,
    };

    // Single node -> empty plan
    let p_single = compute_rebalance_plan(&[node_load("rep-1", 2000, true)], &cfg);
    assert!(p_single.is_empty());

    // Already balanced within thresholds -> empty plan
    let p_balanced = compute_rebalance_plan(
        &[
            node_load("rep-1", 1050, true),
            node_load("rep-2", 950, true),
        ],
        &cfg,
    );
    assert!(p_balanced.is_empty());

    // Exceeds abs threshold (150 >= 100) but NOT rel threshold (10_150 / 10_000 = 1.015 < 1.1)
    let p_rel = compute_rebalance_plan(
        &[
            node_load("rep-1", 10_150, true),
            node_load("rep-2", 9_850, true),
        ],
        &cfg,
    );
    assert!(p_rel.is_empty());

    // New Replicant rep-3 joins [1000, 1000, 0] -> avg=666, total_to_migrate=666
    let plan = compute_rebalance_plan(
        &[
            node_load("rep-1", 1000, true),
            node_load("rep-2", 1000, true),
            node_load("rep-3", 0, true),
        ],
        &cfg,
    );
    assert_eq!(plan.average_connections, 666);
    assert_eq!(plan.total_to_migrate, 666);
    assert_eq!(plan.transfers.len(), 2);
    assert_eq!(plan.transfers[0].donor_node, "rep-1");
    assert_eq!(plan.transfers[0].recipient_node, "rep-3");
    assert_eq!(plan.transfers[0].conn_quota, 334);
    assert_eq!(plan.transfers[1].donor_node, "rep-2");
    assert_eq!(plan.transfers[1].recipient_node, "rep-3");
    assert_eq!(plan.transfers[1].conn_quota, 332);

    // Non-eligible nodes are excluded
    let p_ineligible = compute_rebalance_plan(
        &[node_load("rep-1", 1000, true), node_load("rep-2", 0, false)],
        &cfg,
    );
    assert!(p_ineligible.is_empty());

    // Invalid relative threshold rejected
    let bad = RebalanceConfig {
        rel_conn_threshold: 0.9,
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

struct RebalanceMockCallbacks {
    sessions: Mutex<HashMap<String, SessionTransfer>>,
    redirects: Mutex<Vec<(String, Option<String>)>>,
}

impl RebalanceMockCallbacks {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            redirects: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl ClusterCallbacks for RebalanceMockCallbacks {
    fn on_remote_publish(&self, _msg: ForwardedMessage) {}
    fn on_remote_shared_publish(&self, _g: String, _f: String, _m: ForwardedMessage) {}
    fn on_remote_retained_put(&self, _msg: ForwardedMessage) {}
    fn on_remote_retained_del(&self, _topic: String) {}
    async fn on_remote_takeover(&self, _cid: String, _clean: bool) -> Option<SessionTransfer> {
        None
    }
    async fn on_remote_kick(&self, _cid: String) -> bool {
        false
    }
    fn collect_local_stats(&self) -> NodeStatsSummary {
        let count = self.sessions.lock().len() as u64;
        NodeStatsSummary {
            connections: count,
            sessions: count,
            ..Default::default()
        }
    }
    async fn on_evict_list_clients(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.sessions.lock().keys().cloned().collect();
        keys.sort();
        keys
    }
    async fn on_evict_disconnect_client(
        &self,
        client_id: String,
        redirect_addr: Option<String>,
    ) -> Option<SessionTransfer> {
        self.redirects
            .lock()
            .push((client_id.clone(), redirect_addr));
        self.sessions.lock().remove(&client_id)
    }
    async fn on_evict_receive_session(&self, session: SessionTransfer) -> bool {
        self.sessions
            .lock()
            .insert(session.client_id.clone(), session);
        true
    }
}

async fn spawn_test_node(
    node_id: &str,
    role: NodeRole,
    mqtt_addr: &str,
    seeds: Vec<String>,
) -> (
    Arc<ClusterEngine>,
    Arc<RebalanceMockCallbacks>,
    SocketAddr,
    watch::Sender<bool>,
) {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let cfg = ClusterConfig {
        enabled: true,
        node_id: node_id.to_string(),
        role,
        bind_addr: addr.to_string(),
        advertise_addr: addr.to_string(),
        mqtt_addr: mqtt_addr.to_string(),
        seeds,
        heartbeat_interval_secs: 1,
        peer_timeout_secs: 4,
    };
    let eng = ClusterEngine::with_options(cfg, ClusterOptions::default());
    let cb = RebalanceMockCallbacks::new();
    let cb_trait: Arc<dyn ClusterCallbacks> = cb.clone();
    eng.set_callbacks(Arc::downgrade(&cb_trait));
    let (tx, rx) = watch::channel(false);
    eng.start(rx).await.unwrap();
    (eng, cb, addr, tx)
}

#[tokio::test]
async fn test_live_rebalance_migrates_exact_quota_to_new_replicant() {
    let (core, _cb_core, core_addr, sd_core) =
        spawn_test_node("core-reb", NodeRole::Core, "127.0.0.1:18830", vec![]).await;
    let (rep1, cb_rep1, _a1, sd_r1) = spawn_test_node(
        "rep-donor",
        NodeRole::Replicant,
        "127.0.0.1:18831",
        vec![core_addr.to_string()],
    )
    .await;
    let (rep2, cb_rep2, _a2, sd_r2) = spawn_test_node(
        "rep-fresh",
        NodeRole::Replicant,
        "127.0.0.1:18832",
        vec![core_addr.to_string()],
    )
    .await;

    // Populate 6 active clients/sessions on rep-donor while rep-fresh starts empty
    for i in 0..6 {
        let cid = format!("dev-{i:02}");
        cb_rep1.sessions.lock().insert(
            cid.clone(),
            SessionTransfer {
                client_id: cid,
                subscriptions: vec![SubTransfer {
                    filter: format!("devices/{i}/#"),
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

    // Wait for full mesh + heartbeat stats exchange
    for _ in 0..50 {
        if rep1.connected_peer_count() == 2 && rep2.connected_peer_count() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(rep1.connected_peer_count(), 2);

    // Execute explicit plan shifting 3 of 6 clients from rep-donor -> rep-fresh
    let loads = vec![
        NodeLoad {
            node_id: "rep-donor".into(),
            role: NodeRole::Replicant,
            connections: 6,
            sessions: 6,
            mqtt_addr: "127.0.0.1:18831".into(),
            eligible: true,
        },
        NodeLoad {
            node_id: "rep-fresh".into(),
            role: NodeRole::Replicant,
            connections: 0,
            sessions: 0,
            mqtt_addr: "127.0.0.1:18832".into(),
            eligible: true,
        },
    ];
    let cfg = RebalanceConfig {
        conn_evict_rate: 1000,
        sess_evict_rate: 1000,
        wait_takeover_secs: 0,
        abs_conn_threshold: 2,
        rel_conn_threshold: 1.1,
    };
    let plan = compute_rebalance_plan(&loads, &cfg);
    assert_eq!(plan.total_to_migrate, 3);

    let status = rep1
        .rebalance
        .execute_local_donor_plan(plan, "rep-donor", &cfg, &rep1)
        .await
        .unwrap();

    assert_eq!(status.phase, RebalancePhase::Completed);
    assert_eq!(status.migrated_connections, 3);
    assert_eq!(status.migrated_sessions, 3);
    assert_eq!(status.failed_migrations, 0);
    assert_eq!(cb_rep1.sessions.lock().len(), 3);
    assert_eq!(cb_rep2.sessions.lock().len(), 3);
    assert!(cb_rep1
        .redirects
        .lock()
        .iter()
        .all(|(_, addr)| addr.as_deref() == Some("127.0.0.1:18832")));

    let _ = sd_r1.send(true);
    let _ = sd_r2.send(true);
    let _ = sd_core.send(true);
    drop(core);
}

#[tokio::test]
async fn test_rebalance_cancelled_future_releases_busy_lock() {
    let (core, cb_core, _addr, sd_core) =
        spawn_test_node("core-cancel", NodeRole::Core, "127.0.0.1:18839", vec![]).await;
    cb_core.sessions.lock().insert(
        "slow-cli".into(),
        SessionTransfer {
            client_id: "slow-cli".into(),
            subscriptions: Vec::new(),
            queued_messages: Vec::new(),
            ..SessionTransfer::default()
        },
    );

    // Trigger a rebalance with a long wait_takeover_secs and abort it via timeout mid-flight
    let plan = RebalancePlan {
        average_connections: 1,
        total_to_migrate: 1,
        transfers: vec![RebalanceTransfer {
            donor_node: "core-cancel".into(),
            recipient_node: "rep-none".into(),
            recipient_mqtt_addr: "127.0.0.1:18840".into(),
            conn_quota: 1,
        }],
    };
    let slow_cfg = RebalanceConfig {
        conn_evict_rate: 1000,
        sess_evict_rate: 1000,
        wait_takeover_secs: 30,
        abs_conn_threshold: 1,
        rel_conn_threshold: 1.0,
    };

    let timed = tokio::time::timeout(
        Duration::from_millis(80),
        core.rebalance
            .execute_local_donor_plan(plan, "core-cancel", &slow_cfg, &core),
    )
    .await;
    assert!(timed.is_err(), "future should have been dropped by timeout");

    // RAII drop guard MUST have released `running` and transitioned phase to Stopped
    assert!(!core.rebalance.is_running());
    assert_eq!(core.rebalance.status().phase, RebalancePhase::Stopped);
    core.rebalance
        .reset()
        .expect("reset must succeed after dropped rebalance");
    assert_eq!(core.rebalance.status().phase, RebalancePhase::Idle);

    // Subsequent rebalance run succeeds cleanly
    let fast_cfg = RebalanceConfig {
        wait_takeover_secs: 0,
        ..slow_cfg
    };
    let st = core.start_rebalance(fast_cfg).await.unwrap();
    assert_eq!(st.phase, RebalancePhase::Completed);

    let _ = sd_core.send(true);
}
