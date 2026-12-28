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

#[tokio::test]
async fn failed_threshold_upload_retried_by_worker_contains_one_jsonl_record() {
    use relayx_bridges::{run_sink_worker, BridgeMetrics, CircuitBreaker, HybridBuffer};
    use std::time::Duration;
    let inner = Arc::new(CaptureSink {
        flushed: Mutex::new(Vec::new()),
        fail_next: Mutex::new(true),
    });
    let agg = Arc::new(
        BatchAggregatorSink::new(
            "retry",
            BatchAggregatorConfig {
                max_records: 1,
                ..Default::default()
            },
            inner.clone(),
        )
        .unwrap(),
    );
    let cfg = BufferConfig {
        batch_size: 1,
        max_retries: 1,
        retry_backoff_ms: 5,
        ..Default::default()
    };
    let buffer = Arc::new(HybridBuffer::new(cfg.clone()).unwrap());
    let msg = make_sample_messages().0;
    buffer.push(msg.clone());
    let metrics = Arc::new(BridgeMetrics::default());
    let (tx, rx) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(run_sink_worker(
        agg,
        buffer,
        Arc::new(CircuitBreaker::new(Default::default())),
        metrics.clone(),
        Arc::new(parking_lot::RwLock::new(BridgeHealth::Stopped)),
        cfg,
        rx,
    ));
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.snapshot().sent != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    tx.send(true).unwrap();
    worker.await.unwrap();
    assert_eq!(metrics.snapshot().retried, 1);
    let uploaded = inner.flushed.lock();
    assert_eq!(uploaded.len(), 1);
    assert_eq!(
        uploaded[0].payload,
        relayx_bridges::encode_ndjson_batch(&[msg])
    );
}

#[tokio::test]
async fn intervening_flush_does_not_duplicate_failed_threshold_on_retry() {
    let inner = Arc::new(CaptureSink {
        flushed: Mutex::new(vec![]),
        fail_next: Mutex::new(true),
    });
    let agg = BatchAggregatorSink::new(
        "retry",
        BatchAggregatorConfig {
            max_records: 1,
            ..Default::default()
        },
        inner.clone(),
    )
    .unwrap();
    let msg = make_sample_messages().0;
    assert!(agg.send_one(&msg).await.is_err());
    let (flushed, retry) = tokio::join!(agg.flush(), agg.send_one(&msg));
    assert_eq!(flushed.unwrap(), 1);
    retry.unwrap();
    assert_eq!(inner.flushed.lock().len(), 1);
}

#[tokio::test]
async fn timer_allows_staging_and_disconnect_owns_the_only_final_upload() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::{watch, Notify};
    use tokio::time::timeout;
    #[derive(Default)]
    struct Blocked {
        calls: AtomicUsize,
        started: Notify,
        received: Mutex<Vec<u8>>,
    }
    #[async_trait]
    impl Connector for Blocked {
        fn name(&self) -> &str {
            "blocked"
        }
        fn connector_type(&self) -> &'static str {
            "blocked"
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
    impl Sink for Blocked {
        async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
            if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                self.started.notify_one();
                std::future::pending::<()>().await;
            }
            *self.received.lock() = batch[0].payload.clone();
            Err(BridgeError::Timeout)
        }
    }
    let sink = Arc::new(Blocked::default());
    let agg = Arc::new(
        BatchAggregatorSink::new(
            "timer",
            BatchAggregatorConfig {
                flush_interval_ms: 10,
                ..Default::default()
            },
            sink.clone(),
        )
        .unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let (first, second) = make_sample_messages();
    agg.send_one(&first).await.unwrap();
    let timer = agg.spawn_flush_timer(rx);
    let limit = Duration::from_secs(2);
    timeout(limit, sink.started.notified()).await.unwrap();
    timeout(limit, agg.send_one(&second))
        .await
        .unwrap()
        .unwrap();
    tx.send(true).unwrap();
    timeout(limit, timer).await.unwrap().unwrap();
    assert_eq!(sink.calls.load(Ordering::Relaxed), 1);
    assert!(matches!(agg.disconnect().await, Err(BridgeError::Timeout)));
    assert_eq!(sink.calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        *sink.received.lock(),
        relayx_bridges::encode_ndjson_batch(&[first, second])
    );
    assert_eq!(agg.buffered_count(), 2);
}
