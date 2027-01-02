//! Regression coverage for the management write boundary.

use bytes::Bytes;
use relayx_cluster::ClusterError;
use relayx_core::{
    BackupRetainedItem, Broker, BrokerBackupBundle, BrokerConfig, BACKUP_BUNDLE_FORMAT,
};
use relayx_gateway::{
    a2a_presence_topic, AgentCard, GatewayBridge, GatewayClientInfo, GatewayType, StompConfig,
};
use relayx_proto::{QoS, SubOptions, MAX_DELAY_INTERVAL_SECS};
use relayx_storage::{StorageBackend, StorageSnapshot, StoredRule, WalOp};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

#[test]
fn library_toml_stats_default_is_disabled() {
    let path = std::env::temp_dir().join(format!("relayx-stats-lib-{}.toml", std::process::id()));
    std::fs::write(&path, "").unwrap();
    let cfg = BrokerConfig::from_toml_file(path.to_str().unwrap()).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(cfg.stats_addr, None);
}

#[test]
fn startup_rejects_invalid_limits_before_opening_storage() {
    let path =
        std::env::temp_dir().join(format!("relayx-invalid-limits-{}.toml", std::process::id()));
    for option in [
        "keepalive_multiplier = 0.0",
        "keepalive_multiplier = nan",
        "keepalive_multiplier = inf",
        "max_packet_size = 255",
        "receive_maximum = 0",
        "max_inflight = 0",
        "max_mqueue_len = 0",
        "retry_interval_secs = 0",
        "handshake_timeout_secs = 0",
        "channel_capacity = 0",
    ] {
        std::fs::write(&path, option).unwrap();
        let key = option.split_whitespace().next().unwrap();
        assert!(BrokerConfig::from_toml_file(path.to_str().unwrap())
            .unwrap_err()
            .to_string()
            .contains(key));
        let cfg: BrokerConfig = toml::from_str(option).unwrap();
        let Err(err) = Broker::try_new(cfg) else {
            panic!("accepted {option}")
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains(key));
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn invalid_cluster_patches_never_reach_the_log() {
    let broker = Broker::new(BrokerConfig::default());
    for (key, raw) in [
        ("tls_cert_path", "\"secret\""),
        ("storage", "{}"),
        ("security.jwt_secret", "private"),
        ("otel.headers", "private"),
        ("gateways.stomp", "{}"),
        ("sys_interval_secs", "0"),
        ("keepalive_multiplier", "nan"),
        ("max_inflight", "0"),
    ] {
        let patch = [
            (key.to_owned(), raw.to_owned()),
            ("max_packet_size".into(), "512".into()),
        ]
        .into();
        assert!(matches!(
            broker.update_cluster_config(patch).await,
            Err(ClusterError::InvalidConfig(_))
        ));
        assert!(broker.cluster_config().is_empty());
    }
    broker
        .update_cluster_config(
            [
                ("feature.flag".into(), "value".into()),
                ("max_packet_size".into(), "512".into()),
            ]
            .into(),
        )
        .await
        .unwrap();
    assert_eq!(broker.cluster_config()["feature.flag"], "value");
    assert_eq!(broker.config_snapshot().max_packet_size, 512);
    let original = broker.config_snapshot();
    let mut slow = original.security.slow_subs.clone();
    slow.enabled = true;
    slow.threshold_ms = 95;
    broker.sync_slow_subs_config(&slow);
    assert!(!original.security.slow_subs.enabled);
    assert_eq!(
        json!(broker.get_config().security.slow_subs),
        json!(broker.security.slow_subs.config_snapshot())
    );
    let started = broker.cluster.eviction.begin(Vec::new(), None, 0).unwrap();
    assert!(!broker.is_ready());
    broker.cluster.eviction.finish(started);
    assert!(!broker.is_ready());
    broker.cluster.eviction.reset();
    assert!(broker.is_ready());
}

#[test]
fn failed_portable_retained_wal_write_does_not_publish_memory_or_metrics() {
    struct FailedStorage;
    impl StorageBackend for FailedStorage {
        fn load_snapshot(&self) -> std::io::Result<StorageSnapshot> {
            unreachable!()
        }
        fn compact(&self, _: &StorageSnapshot) -> std::io::Result<()> {
            unreachable!()
        }
        fn append(&self, op: &WalOp) -> std::io::Result<()> {
            assert!(matches!(op, WalOp::PutRetained(_)));
            Err(std::io::Error::other("injected WAL failure"))
        }
    }
    let mut broker = Arc::into_inner(Broker::new(Default::default())).unwrap();
    broker.storage = Some(Arc::new(FailedStorage));
    let err = broker
        .import_backup_value(json!({
            "retained": [{"topic": "restore/failure", "payload": "test"}]
        }))
        .unwrap_err();
    assert_eq!(err.to_string(), "injected WAL failure");
    assert!(broker.retainer.is_empty());
    assert!(broker.retainer.get("restore/failure").is_none());
    assert_eq!(broker.metrics.snapshot().retained_count, 0);
}

#[test]
fn portable_restore_hydrates_wal_without_publishing_to_subscribers_or_rules() {
    let dir = std::env::temp_dir().join(format!(
        "relayx-portable-{}-{}",
        std::process::id(),
        relayx_core::cm::now_epoch_ms()
    ));
    let config = BrokerConfig {
        data_dir: Some(dir.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let broker = Broker::try_new(config.clone()).unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    broker
        .subscribe_client(
            &"live".into(),
            &"restore/#".into(),
            1,
            SubOptions::default(),
            tx,
        )
        .unwrap();
    broker
        .upsert_rule_replicated(StoredRule {
            id: "watch".into(),
            name: "watch".into(),
            sql: "SELECT * FROM \"restore/#\"".into(),
            actions: vec![],
            enable: true,
            description: String::new(),
        })
        .unwrap();
    broker
        .publish_http("other", Bytes::from_static(b"keep"), 1, true, "http")
        .unwrap();
    let before = broker.metrics.snapshot().messages_received;
    let counts = broker
        .import_backup_bundle(BrokerBackupBundle {
            format: BACKUP_BUNDLE_FORMAT.into(),
            retained: vec![BackupRetainedItem {
                topic: "restore/data".into(),
                payload: "restored".into(),
                qos: 1,
            }],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(counts.status(), "ok");
    assert_eq!(counts.retained, 1);
    assert_eq!(
        broker.retainer.match_filter("restore/data")[0].payload,
        "restored"
    );
    assert_eq!(broker.metrics.snapshot().messages_received, before);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(broker.rules.get_rule("watch").unwrap().metrics.matched, 0);
    assert_eq!(
        broker
            .storage
            .as_ref()
            .unwrap()
            .load_snapshot()
            .unwrap()
            .retained
            .len(),
        2
    );
    broker
        .publish_http(
            "restore/data",
            Bytes::from_static(b"live"),
            1,
            false,
            "http",
        )
        .unwrap();
    assert_eq!(rx.try_recv().unwrap().msg.payload, "live");
    assert_eq!(broker.rules.get_rule("watch").unwrap().metrics.matched, 1);
    drop(broker);
    let reopened = Broker::try_new(config).unwrap();
    assert_eq!(
        reopened.retainer.match_filter("restore/data")[0].payload,
        "restored"
    );
    assert_eq!(reopened.export_backup_bundle(123).retained.len(), 2);
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_envelope_and_independent_row_diagnostics() {
    let broker = Broker::new(Default::default());
    for raw in [
        json!({}),
        json!({"unknown":[]}),
        json!({"format":"v2"}),
        json!({"users":{}}),
    ] {
        assert!(broker.import_backup_value(raw).is_err());
    }
    let counts = broker.import_backup_value(json!({
        "users":[null,{"username":" ","password_hash":"unused","salt":"","is_superuser":false}],
        "banned":[{"who":"10.0.0.1/8","as_type":"peerhost_net","reason":""}],
        "retained":[{"topic":"valid","payload":"v"},{"topic":"bad/#","payload":"v"},{"topic":"also","qos":3,"payload":"v"}]
    })).unwrap();
    assert_eq!(counts.status(), "partial");
    assert_eq!(counts.errors.len(), 4);
    assert!(counts.errors[1].starts_with("users[1]"));
    assert_eq!(broker.security.list_banned()[0].who, "10.0.0.0/8");
    assert_eq!(
        json!(counts),
        json!({"users":0,"acl_rules":0,"banned":1,"rules":0,"auto_subscribe":0,"topic_rewrite":0,"schemas":0,"retained":1})
    );
}

#[tokio::test]
async fn scheduled_ids_identify_the_exact_message_on_a_shared_topic() {
    let broker = Broker::new(Default::default());
    for (topic, qos) in [("a/#", 1), ("ok", 3)] {
        assert!(broker
            .publish_http(topic, Bytes::new(), qos, false, "api")
            .is_err());
        assert!(broker
            .schedule_delayed(topic, Bytes::new(), qos, false, 1, "api")
            .is_err());
    }
    for delay in [0, MAX_DELAY_INTERVAL_SECS + 1] {
        assert!(broker
            .schedule_delayed("valid", Bytes::new(), 0, false, delay, "api")
            .is_err());
    }
    let mut writers = tokio::task::JoinSet::new();
    for n in 0..16 {
        let broker = broker.clone();
        writers.spawn(async move {
            let payload = n.to_string();
            let id = broker
                .schedule_delayed("shared", payload.clone().into(), 2, true, 60, "api")
                .unwrap();
            (id, payload)
        });
    }
    while let Some(result) = writers.join_next().await {
        let (id, payload) = result.unwrap();
        let saved = broker.delayed.get_delayed(id).unwrap();
        assert_eq!(saved.payload, payload);
        assert_eq!(saved.from_clientid, "api");
    }
    assert_eq!(broker.delayed.len(), 16);
    broker.delayed.clear_all();
}

#[tokio::test]
async fn gateway_stop_detaches_a_client_subscribed_before_manager_registration() {
    let broker = Broker::new(Default::default());
    let addr = broker
        .gateways
        .start_stomp(StompConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    // A subscription created first has no session info, even after the STOMP handshake.
    let (tx, _rx) = mpsc::channel(1);
    GatewayBridge::subscribe(&*broker, "early/topic", QoS::AtMostOnce, "early", tx).unwrap();
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"CONNECT\naccept-version:1.2\nclient-id:early\n\n\0")
        .await
        .unwrap();
    let mut response = [0; 9];
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.read_exact(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&response, b"CONNECTED");
    assert_eq!(
        broker.gateways.list_clients(Some("stomp"))[0].client_id,
        "early"
    );
    assert_eq!(broker.list_client_subscriptions("early").len(), 1);
    broker.stop_gateway(GatewayType::Stomp).unwrap();
    assert!(broker.list_client_subscriptions("early").is_empty());
}

#[tokio::test]
async fn gateway_stop_detaches_only_matching_sessions_and_presence_is_retained() {
    let mut cfg = BrokerConfig::default();
    cfg.gateways.stomp = Some(StompConfig {
        listen_addr: "127.0.0.1:0".into(),
        ..Default::default()
    });
    let broker = Broker::new(cfg);
    broker
        .start_gateway_from_config(GatewayType::Stomp, json!({"max_connections":10}))
        .await
        .unwrap();
    let addr = broker
        .gateways
        .get_gateway("stomp")
        .unwrap()
        .listen_addr
        .unwrap();
    assert!(addr.starts_with("127.0.0.1:"));
    for protocol in ["stomp", "nats"] {
        broker
            .register_client(GatewayClientInfo {
                client_id: protocol.into(),
                protocol: protocol.into(),
                peer_addr: "127.0.0.1:2".parse().unwrap(),
                username: None,
                keepalive: 1,
                connected_at_ms: 1,
            })
            .unwrap();
        let (tx, _rx) = mpsc::channel(1);
        GatewayBridge::subscribe(&*broker, "some/topic", QoS::AtMostOnce, protocol, tx).unwrap();
    }
    broker.stop_gateway(GatewayType::Stomp).unwrap();
    assert!(broker.list_client_subscriptions("stomp").is_empty());
    assert_eq!(broker.list_client_subscriptions("nats").len(), 1);
    broker.unregister_client("nats");
    let card = broker
        .register_a2a_agent(AgentCard {
            agent_id: "one".into(),
            ..Default::default()
        })
        .unwrap();
    let topic = a2a_presence_topic(&card.namespace, &card.agent_id);
    let presence = || {
        serde_json::from_slice::<Value>(&broker.retainer.match_filter(&topic)[0].payload).unwrap()
    };
    assert_eq!(presence()["status"], "online");
    assert_eq!(presence()["last_heartbeat_ms"], card.last_heartbeat_ms);
    assert!(broker.unregister_a2a_agent(&card.namespace, "one"));
    assert_eq!(presence()["status"], "offline");
    assert!(!broker.unregister_a2a_agent(&card.namespace, "one"));
}

#[test]
fn compiled_capabilities_are_sorted_unique_and_include_storage() {
    let features = relayx_core::compiled_features();
    if cfg!(feature = "bridges-full") {
        assert!(features.contains(&"bridges"));
    }
    assert!(features.windows(2).all(|pair| pair[0] < pair[1]));
    for leaf in [
        relayx_storage::compiled_features(),
        relayx_cluster::compiled_features(),
    ] {
        assert!(leaf.iter().all(|name| features.contains(name)));
    }
    for (name, enabled) in [
        ("otel", cfg!(feature = "otel")),
        ("ocpp", cfg!(any(feature = "full", feature = "ocpp"))),
        (
            "security-backends",
            cfg!(any(feature = "full", feature = "security-full")),
        ),
        ("grpc", cfg!(any(feature = "full", feature = "grpc"))),
        (
            "bridges",
            relayx_bridges::compiled_features().contains(&"bridges"),
        ),
        (
            "multi-raft-ds",
            relayx_cluster::compiled_features().contains(&"multi-raft-ds"),
        ),
        ("lsm", relayx_storage::compiled_features().contains(&"lsm")),
        ("schemas", cfg!(any(feature = "full", feature = "schemas"))),
        ("wasm", cfg!(any(feature = "full", feature = "wasm"))),
        ("quic", cfg!(any(feature = "full", feature = "quic"))),
    ] {
        assert_eq!(features.contains(&name), enabled);
    }
}

#[tokio::test]
async fn security_admin_writes_normalize_rows_and_preserve_error_results() {
    let broker = Broker::new(Default::default());
    assert!(matches!(
        broker.upsert_user_replicated("", "pass", false),
        Err(relayx_security::SecurityAdminError::InvalidInput(_))
    ));
    broker
        .upsert_user_replicated("alice", "pass", false)
        .unwrap();
    let report = broker
        .import_users_csv_replicated("username,password\nbob,secret\n,missing\n".into())
        .await
        .unwrap();
    assert_eq!((report.imported, report.failed), (1, 1));
    assert!(broker.remove_user_replicated("bob").unwrap());
    assert!(!broker.remove_user_replicated("bob").unwrap());
    let acl = serde_json::from_value(
        json!({"id":"one","permission":"ALLOW","action":"PUB","topic":"data/#"}),
    )
    .unwrap();
    let installed = broker.add_acl_rule_replicated(acl).unwrap();
    assert_eq!(installed.action, "pub");
    let mut second = installed.clone();
    second.id = "two".into();
    broker
        .replace_acl_rules_replicated(vec![second, installed])
        .unwrap();
    assert_eq!(broker.security.list_acl_rules()[0].id, "two");
    assert!(broker.remove_acl_rule_replicated("one").unwrap());
    assert!(!broker.remove_acl_rule_replicated("one").unwrap());
    let target = broker
        .ban_replicated("PEERHOST_NET", "10.0.0.1/8", "test".into(), None)
        .unwrap();
    assert_eq!(target, ("peerhost_net".into(), "10.0.0.0/8".into()));
    assert!(broker
        .unban_replicated("peerhost_net", "10.0.0.2/8")
        .unwrap());
    assert!(!broker
        .unban_replicated("peerhost_net", "10.0.0.0/8")
        .unwrap());
    let restored = Broker::new(Default::default());
    let counts = restored
        .import_backup_bundle(broker.export_backup_bundle(10))
        .unwrap();
    assert_eq!(counts.status(), "ok");
    assert_eq!((counts.users, counts.acl_rules), (1, 1));
    assert_eq!(
        json!(restored.security.get_stored_user("alice").unwrap()),
        json!(broker.security.get_stored_user("alice").unwrap())
    );
    assert!(broker
        .upsert_rule_replicated(StoredRule {
            id: "broken".into(),
            name: "broken".into(),
            sql: "invalid".into(),
            actions: vec![],
            enable: true,
            description: String::new(),
        })
        .is_err());
    assert!(!broker.delete_rule_replicated("broken"));
}
