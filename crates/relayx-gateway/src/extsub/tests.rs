use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use relayx_proto::QoS;
use tokio::sync::mpsc;

fn sample_spec(name: &str, src: ExtSubSourceType, remote_topic: &str, prefix: &str) -> ExtSubSpec {
    ExtSubSpec {
        name: name.into(),
        source_type: src,
        remote_endpoint: "127.0.0.1:9092".into(),
        remote_topic: remote_topic.into(),
        local_topic_prefix: prefix.into(),
        qos: 1,
        enabled: true,
        config: HashMap::new(),
    }
}

#[test]
fn test_extsub_crud_validation_dedup_route_and_lifecycle() {
    let mgr = ExtSubManager::new();

    // Create auto-starts when enabled=true
    let v1 = mgr
        .create(sample_spec(
            "kafka-orders",
            ExtSubSourceType::Kafka,
            "orders.v1",
            "ext/kafka",
        ))
        .unwrap();
    assert_eq!(v1.status, ExtSubStatus::Running);
    assert!(v1.metrics.started_at_ms.is_some());

    // Duplicate name rejected
    assert!(mgr
        .create(sample_spec(
            "kafka-orders",
            ExtSubSourceType::Kafka,
            "other",
            "ext/other",
        ))
        .is_err());

    // Duplicate route under a different name rejected
    assert!(mgr
        .create(sample_spec(
            "kafka-orders-dup",
            ExtSubSourceType::Kafka,
            "orders.v1",
            "ext/kafka",
        ))
        .is_err());

    // Invalid QoS & wildcard prefix rejected
    let mut bad_qos = sample_spec("bad-qos", ExtSubSourceType::Mqtt, "t/1", "ext/");
    bad_qos.qos = 3;
    assert!(mgr.create(bad_qos).is_err());
    assert!(mgr
        .create(sample_spec(
            "bad-pfx",
            ExtSubSourceType::Mqtt,
            "t/1",
            "ext/#"
        ))
        .is_err());

    // Stop -> Start lifecycle
    let stopped = mgr.stop("kafka-orders").unwrap();
    assert_eq!(stopped.status, ExtSubStatus::Stopped);
    assert!(mgr.stop("kafka-orders").is_err());
    let restarted = mgr.start("kafka-orders").unwrap();
    assert_eq!(restarted.status, ExtSubStatus::Running);
    assert!(mgr.start("kafka-orders").is_err());

    // Update disables cleanly
    let mut upd = sample_spec(
        "kafka-orders",
        ExtSubSourceType::Kafka,
        "orders.v2",
        "ext/kafka/",
    );
    upd.enabled = false;
    let updated = mgr.update("kafka-orders", upd).unwrap();
    assert_eq!(updated.status, ExtSubStatus::Stopped);
    assert_eq!(updated.spec.remote_topic, "orders.v2");

    // Delete removes cleanly
    let deleted = mgr.delete("kafka-orders").unwrap();
    assert_eq!(deleted.spec.name, "kafka-orders");
    assert!(mgr.get("kafka-orders").is_none());
}

#[test]
fn test_extsub_message_dedup_topic_mapping_and_bridge_forwarding() {
    let bridge = InMemoryBridge::new();
    let (tx, mut rx) = mpsc::channel(8);
    bridge
        .subscribe("ext/nats/telemetry/temp", QoS::AtLeastOnce, "sub-1", tx)
        .unwrap();

    let mgr = ExtSubManager::with_bridge(bridge);
    let mut spec = sample_spec(
        "nats-telemetry",
        ExtSubSourceType::Nats,
        "telemetry.*",
        "ext/nats",
    );
    spec.config
        .insert("dedup_window_secs".into(), serde_json::json!(10));
    mgr.create(spec).unwrap();

    // First message forwards and converts NATS dot subject -> MQTT slash topic
    let r1 = mgr
        .ingest_message_at(
            "nats-telemetry",
            "telemetry.temp",
            Bytes::from_static(b"24.1"),
            None,
            1_000,
        )
        .unwrap();
    assert_eq!(
        r1,
        ExtSubIngestResult::Forwarded {
            local_topic: "ext/nats/telemetry/temp".into()
        }
    );
    let delivered = rx.try_recv().unwrap();
    assert_eq!(delivered.topic, "ext/nats/telemetry/temp");
    assert_eq!(&delivered.payload[..], b"24.1");
    assert_eq!(delivered.qos, QoS::AtLeastOnce);

    // Identical message inside 10s window is deduplicated
    let r2 = mgr
        .ingest_message_at(
            "nats-telemetry",
            "telemetry.temp",
            Bytes::from_static(b"24.1"),
            None,
            5_000,
        )
        .unwrap();
    assert_eq!(r2, ExtSubIngestResult::Deduplicated);
    assert!(rx.try_recv().is_err());

    // After window elapses (12_000ms > 11_000ms), same payload is accepted again
    let r3 = mgr
        .ingest_message_at(
            "nats-telemetry",
            "telemetry.temp",
            Bytes::from_static(b"24.1"),
            None,
            12_000,
        )
        .unwrap();
    assert!(matches!(r3, ExtSubIngestResult::Forwarded { .. }));
    assert!(rx.try_recv().is_ok());

    // Explicit dedup_key suppresses duplicate even with different payloads
    let r4 = mgr
        .ingest_message_at(
            "nats-telemetry",
            "telemetry.temp",
            Bytes::from_static(b"v1"),
            Some("msg-id-77"),
            13_000,
        )
        .unwrap();
    assert!(matches!(r4, ExtSubIngestResult::Forwarded { .. }));
    let r5 = mgr
        .ingest_message_at(
            "nats-telemetry",
            "telemetry.temp",
            Bytes::from_static(b"v2"),
            Some("msg-id-77"),
            14_000,
        )
        .unwrap();
    assert_eq!(r5, ExtSubIngestResult::Deduplicated);

    let m = mgr.metrics();
    assert_eq!(m.total, 1);
    assert_eq!(m.running, 1);
    assert_eq!(m.messages_forwarded, 3);
    assert_eq!(m.messages_deduplicated, 2);

    // Stopped subscription rejects ingestion
    mgr.stop("nats-telemetry").unwrap();
    assert!(mgr
        .ingest_message(
            "nats-telemetry",
            "telemetry.temp",
            Bytes::from_static(b"x"),
            None
        )
        .is_err());
}

struct RacingBridge {
    attempts: AtomicU64,
    fail_first: bool,
}

impl GatewayBridge for RacingBridge {
    fn publish(&self, _: &str, _: Bytes, _: QoS, _: bool, _: &str) -> Result<(), GatewayError> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        if attempt == 0 {
            // Keep the first call in flight while the other barrier participants arrive.
            std::thread::sleep(std::time::Duration::from_millis(50));
            if self.fail_first {
                return Err(GatewayError::BridgeUnavailable);
            }
        }
        Ok(())
    }

    fn subscribe(
        &self,
        _: &str,
        _: QoS,
        _: &str,
        _: mpsc::Sender<crate::GatewayMessage>,
    ) -> Result<(), GatewayError> {
        unreachable!()
    }
    fn unsubscribe(&self, _: &str, _: &str) -> Result<(), GatewayError> {
        unreachable!()
    }
    fn register_client(&self, _: crate::GatewayClientInfo) -> Result<(), GatewayError> {
        unreachable!()
    }
    fn unregister_client(&self, _: &str) {
        unreachable!()
    }
}

#[test]
fn concurrent_ingest_reserves_one_publish_and_retries_after_failure() {
    for fail_first in [false, true] {
        let bridge = Arc::new(RacingBridge {
            attempts: AtomicU64::new(0),
            fail_first,
        });
        let mgr = ExtSubManager::with_bridge(bridge.clone());
        mgr.create(sample_spec(
            "events",
            ExtSubSourceType::Kafka,
            "events",
            "local",
        ))
        .unwrap();
        let barrier = std::sync::Barrier::new(8);
        let results = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        mgr.ingest_message_at("events", "events", Bytes::new(), Some("id"), 100)
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        let failures = usize::from(fail_first);
        assert_eq!(
            bridge.attempts.load(Ordering::SeqCst),
            1 + u64::from(fail_first)
        );
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), failures);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Ok(ExtSubIngestResult::Forwarded { .. })))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Ok(ExtSubIngestResult::Deduplicated)))
                .count(),
            7 - failures
        );
        assert!(mgr
            .subs
            .get("events")
            .unwrap()
            .dedup
            .lock()
            .in_flight
            .is_empty());
    }
}
