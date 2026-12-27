//! Phase 4 tests for NDJSON / CSV Batch Object Aggregator and BridgeManager wiring.

use async_trait::async_trait;
use parking_lot::Mutex;
use relayx_bridges::{
    AggregateFormat, BatchAggregatorConfig, BatchAggregatorSink, BridgeConfig, BridgeError,
    BridgeHealth, BridgeManager, BridgeMessage, BridgeSpec, BufferConfig, CircuitBreakerConfig,
    Connector, ElasticsearchSinkConfig, EsAuth, EsBulkAction, Sink,
};
use std::sync::Arc;

struct CaptureSink {
    flushed: Mutex<Vec<BridgeMessage>>,
    fail_next: Mutex<bool>,
}

#[async_trait]
impl Connector for CaptureSink {
    fn name(&self) -> &str {
        "capture"
    }
    fn connector_type(&self) -> &'static str {
        "capture"
    }
    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }
    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }
    async fn health_check(&self) -> BridgeHealth {
        BridgeHealth::Connected
    }
}

#[async_trait]
impl Sink for CaptureSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        let mut fail = self.fail_next.lock();
        if *fail {
            *fail = false;
            return Err(BridgeError::Connection("transient s3 outage".into()));
        }
        self.flushed.lock().extend_from_slice(batch);
        Ok(())
    }
}

fn make_sample_messages() -> (BridgeMessage, BridgeMessage) {
    let mut m1 = BridgeMessage::new("iot/a", br#"{"note":"ok,fine"}"#.to_vec());
    m1.client_id = "d1".into();
    let mut m2 = BridgeMessage::new("iot/a", br#"{"note":"say \"hi\""}"#.to_vec());
    m2.client_id = "d2".into();
    (m1, m2)
}

async fn assert_csv_and_ndjson_flushing(inner: &Arc<CaptureSink>) {
    let (m1, m2) = make_sample_messages();
    let csv_agg = BatchAggregatorSink::new(
        "csv-agg",
        BatchAggregatorConfig {
            format: AggregateFormat::Csv {
                columns: vec![
                    ("device".into(), "${clientid}".into()),
                    ("note".into(), "${payload.note}".into()),
                ],
                include_header: true,
            },
            max_records: 2,
            max_bytes: 1024 * 1024,
            flush_interval_ms: 60_000,
            topic_template: "archive/${topic}".into(),
            max_buffer_records: None,
            max_buffer_bytes: None,
        },
        Arc::clone(inner) as Arc<dyn Sink>,
    )
    .unwrap();

    csv_agg.send_one(&m1).await.unwrap();
    assert_eq!(csv_agg.buffered_count(), 1);
    assert_eq!(inner.flushed.lock().len(), 0);

    *inner.fail_next.lock() = true;
    assert!(csv_agg.send_one(&m2).await.is_err());
    assert_eq!(csv_agg.buffered_count(), 2);

    assert_eq!(csv_agg.flush().await.unwrap(), 2);
    assert_eq!(csv_agg.buffered_count(), 0);
    let csv_text = String::from_utf8(inner.flushed.lock()[0].payload.clone()).unwrap();
    assert_eq!(
        csv_text,
        "device,note\nd1,\"ok,fine\"\nd2,\"say \"\"hi\"\"\"\n"
    );

    let ndjson_agg = BatchAggregatorSink::new(
        "ndjson-agg",
        BatchAggregatorConfig {
            format: AggregateFormat::Ndjson,
            max_records: 2,
            max_bytes: 1024 * 1024,
            flush_interval_ms: 60_000,
            topic_template: "archive/${topic}".into(),
            max_buffer_records: None,
            max_buffer_bytes: None,
        },
        Arc::clone(inner) as Arc<dyn Sink>,
    )
    .unwrap();
    ndjson_agg.send_batch(&[m1, m2]).await.unwrap();
    assert_eq!(inner.flushed.lock().len(), 2);
    let ndjson_text = String::from_utf8(inner.flushed.lock()[1].payload.clone()).unwrap();
    let lines: Vec<&str> = ndjson_text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"clientid\":\"d1\""));
    assert!(lines[1].contains("\"clientid\":\"d2\""));
}

#[tokio::test]
async fn test_batch_aggregator_csv_ndjson_and_bridge_manager_registration() {
    let inner = Arc::new(CaptureSink {
        flushed: Mutex::new(Vec::new()),
        fail_next: Mutex::new(false),
    });
    assert_csv_and_ndjson_flushing(&inner).await;

    let capped = BatchAggregatorSink::new(
        "capped-agg",
        BatchAggregatorConfig {
            format: AggregateFormat::Ndjson,
            max_records: 2,
            max_bytes: 1024 * 1024,
            flush_interval_ms: 60_000,
            topic_template: "archive/${topic}".into(),
            max_buffer_records: Some(3),
            max_buffer_bytes: Some(1024 * 1024),
        },
        Arc::clone(&inner) as Arc<dyn Sink>,
    )
    .unwrap();
    for i in 0..6 {
        *inner.fail_next.lock() = true;
        let _ = capped
            .send_one(&BridgeMessage::new(
                "iot/x",
                format!("msg-{i}").into_bytes(),
            ))
            .await;
    }
    assert!(capped.buffered_count() <= 3);
    assert!(capped.dropped_count() >= 3);

    let mgr = BridgeManager::new();
    let view = mgr
        .create_or_update(BridgeSpec {
            id: "es-bridge".into(),
            name: "es-bridge".into(),
            enable: false,
            topics: vec!["telemetry/#".into()],
            buffer: BufferConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            config: BridgeConfig::Elasticsearch(ElasticsearchSinkConfig {
                endpoint: "http://127.0.0.1:9200".into(),
                index: "iot".into(),
                id_template: None,
                doc_template: None,
                action: EsBulkAction::Index,
                auth: EsAuth::None,
                pipeline: None,
                timeout_ms: 2_000,
            }),
        })
        .unwrap();
    assert_eq!(view.bridge_type, "elasticsearch");
}
