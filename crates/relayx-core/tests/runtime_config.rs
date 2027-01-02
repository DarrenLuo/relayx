//! Runtime overrides cross the disk boundary only on standalone brokers.

use relayx_cluster::ClusterError;
use relayx_core::{Broker, BrokerConfig};
use serde_json::{json, Value};
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;

fn standalone(name: &str) -> (PathBuf, BrokerConfig) {
    let dir = std::env::temp_dir().join(format!(
        "relayx-runtime-{name}-{}-{}",
        std::process::id(),
        relayx_core::cm::now_epoch_ms()
    ));
    fs::create_dir(&dir).unwrap();
    let cfg = BrokerConfig {
        data_dir: Some(dir.to_string_lossy().into_owned()),
        max_packet_size: 12345,
        ..Default::default()
    };
    (dir, cfg)
}

#[tokio::test]
async fn standalone_persists_only_hot_deltas_and_unsets_to_current_startup_values() {
    let (dir, mut cfg) = standalone("restart");
    cfg.security.jwt_secret = Some("startup-only-secret".into());
    cfg.otel.endpoint = "http://secret-endpoint".into();
    let file = dir.join("runtime_config.json");
    let read = || serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap();
    let broker = Broker::try_new(cfg.clone()).unwrap();
    broker
        .update_config(json!({"max_inflight": 13, "max_packet_size": 12345}))
        .unwrap();
    broker
        .update_cluster_config([("max_packet_size".into(), "54321".into())].into())
        .await
        .unwrap();
    broker
        .update_cluster_config([("feature.flag".into(), "enabled".into())].into())
        .await
        .unwrap();
    assert_eq!(
        read(),
        json!({
            "version": 1,
            "hot_overrides": {"max_inflight": 13, "max_packet_size": 54321},
            "cluster_config": {"max_packet_size": "54321", "feature.flag": "enabled"}
        })
    );
    drop(broker);

    cfg.listen_addr = "127.0.0.1:9999".into();
    cfg.max_packet_size = 22222;
    cfg.security.jwt_secret = Some("changed".into());
    let broker = Broker::try_new(cfg.clone()).unwrap();
    let snapshot = broker.config_snapshot();
    assert_eq!(snapshot.listen_addr, cfg.listen_addr);
    assert_eq!(snapshot.security.jwt_secret, cfg.security.jwt_secret);
    assert_eq!(snapshot.max_packet_size, 54321);
    assert_eq!(snapshot.max_inflight, 13);
    assert_eq!(broker.cluster_config()["feature.flag"], "enabled");
    assert_eq!(broker.cluster_config()["max_packet_size"], "54321");
    assert!(
        matches!(broker.unset_cluster_config(vec!["max_packet_size".into(), " stats_addr ".into()]).await,
        Err(ClusterError::InvalidConfig(msg)) if msg == "stats_addr is node-local")
    );
    assert_eq!(broker.config_snapshot().max_packet_size, 54321);
    assert_eq!(
        broker.unset_cluster_config(vec![" ".into()]).await.unwrap(),
        0
    );
    broker
        .unset_cluster_config(vec![
            " max_packet_size ".into(),
            "".into(),
            "feature.flag".into(),
            "max_packet_size".into(),
        ])
        .await
        .unwrap();
    assert_eq!(broker.config_snapshot().max_packet_size, 22222);
    assert_eq!(
        read(),
        json!({"version":1,"hot_overrides":{"max_inflight":13},"cluster_config":{}})
    );
    drop(broker);

    let broker = Broker::try_new(cfg.clone()).unwrap();
    assert!(broker.cluster_config().is_empty());
    assert_eq!(broker.config_snapshot().max_packet_size, 22222);
    assert_eq!(broker.config_snapshot().max_inflight, 13);
    broker
        .update_config(json!({"max_inflight": cfg.max_inflight}))
        .unwrap();
    assert_eq!(read()["hot_overrides"], json!({}));
    drop(broker);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn failed_rename_leaves_both_runtime_and_cluster_maps_unchanged() {
    let (dir, cfg) = standalone("write-failure");
    let broker = Broker::try_new(cfg).unwrap();
    broker
        .update_cluster_config([("max_packet_size".into(), "2048".into())].into())
        .await
        .unwrap();
    let snapshot = broker.config_snapshot();
    let entries = broker.cluster_config();
    let path = dir.join("runtime_config.json");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(broker.update_config(json!({"max_inflight": 5})).is_err());
    for key in ["feature.flag", "max_packet_size"] {
        assert!(matches!(
            broker
                .update_cluster_config([(key.into(), "512".into())].into())
                .await,
            Err(ClusterError::Io(_))
        ));
    }
    assert!(matches!(
        broker
            .unset_cluster_config(vec!["max_packet_size".into()])
            .await,
        Err(ClusterError::Io(_))
    ));
    assert!(Arc::ptr_eq(&broker.config_snapshot(), &snapshot));
    assert_eq!(broker.cluster_config(), entries);
    assert!(!dir.join("runtime_config.json.tmp").exists());
    drop(broker);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hydration_checks_format_filters_fields_and_skips_clustered_nodes() {
    let (dir, mut cfg) = standalone("load");
    let file = dir.join("runtime_config.json");
    for raw in [
        "{",
        r#"{"version":2}"#,
        r#"{"version":1,"hot_overrides":{"max_inflight":0}}"#,
    ] {
        fs::write(&file, raw).unwrap();
        let Err(err) = Broker::try_new(cfg.clone()) else {
            panic!("accepted {raw}")
        };
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let broker = Broker::new(cfg.clone());
        assert_eq!(broker.config_snapshot().max_inflight, cfg.max_inflight);
        assert_eq!(fs::read_to_string(&file).unwrap(), raw);
    }
    let raw = r#"{"version":1,"hot_overrides":{"max_inflight":77,"listen_addr":"other","security":null,"unknown":false}}"#;
    fs::write(&file, raw).unwrap();
    let broker = Broker::try_new(cfg.clone()).unwrap();
    assert_eq!(broker.config_snapshot().max_inflight, 77);
    assert_eq!(broker.config_snapshot().listen_addr, cfg.listen_addr);
    assert_eq!(fs::read_to_string(&file).unwrap(), raw);
    drop(broker);
    fs::write(&file, "{").unwrap();
    cfg.cluster.enabled = true;
    let broker = Broker::try_new(cfg).unwrap();
    broker.update_config(json!({"max_inflight": 20})).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "{");
    drop(broker);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_config_updates_compose_on_disk() {
    let (dir, cfg) = standalone("concurrent");
    let broker = Broker::try_new(cfg.clone()).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for i in 1..=8 {
        let broker = broker.clone();
        tasks.spawn(async move {
            broker
                .update_cluster_config([(format!("flag.{i}"), i.to_string())].into())
                .await
                .unwrap();
            broker.update_config(json!({"max_inflight":i})).unwrap();
            if i % 2 == 0 {
                broker
                    .unset_cluster_config(vec![format!("flag.{i}")])
                    .await
                    .unwrap();
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    let settings = broker.cluster_config();
    assert_eq!(settings.len(), 4);
    for invalid_key in ["", " ", " flag.1 ", " security.jwt_secret", ".flag"] {
        assert!(broker
            .update_cluster_config([(invalid_key.to_owned(), "bad".into())].into())
            .await
            .is_err());
    }
    let inflight = broker.config_snapshot().max_inflight;
    drop(broker);
    let broker = Broker::try_new(cfg).unwrap();
    assert_eq!(broker.cluster_config(), settings);
    assert_eq!(broker.config_snapshot().max_inflight, inflight);
    drop(broker);
    fs::remove_dir_all(dir).unwrap();
}
