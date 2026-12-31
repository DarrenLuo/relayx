//! Time-window, max-bytes, and max-records NDJSON / CSV Batch Object Aggregator Sink.
//!
//! Wraps any downstream [`Sink`] (such as [`crate::s3::S3Sink`]) to coalesce high-frequency
//! MQTT messages into large archival objects, slashing S3 PUT request overhead.
//!
//! Locking invariant: the internal `parking_lot::Mutex<PendingBatch>` is strictly held only
//! to append/swap buffers and is NEVER held across `.await`.

use crate::s3::{S3Sink, S3SinkConfig};
use crate::template::MessageRenderCtx;
use crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, Sink};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Output serialization format for aggregated object batches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AggregateFormat {
    /// Newline-delimited JSON (`application/x-ndjson`).
    #[default]
    Ndjson,
    /// RFC 4180 CSV with configurable column headers & `${field}` value templates.
    Csv {
        /// Ordered `(column_header, "${template}")` definitions.
        columns: Vec<(String, String)>,
        /// Include the CSV column header line at the top of each object.
        #[serde(default = "default_true")]
        include_header: bool,
    },
}

/// Configuration for [`BatchAggregatorSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchAggregatorConfig {
    /// Serialization format (`ndjson` or `csv`).
    #[serde(default)]
    pub format: AggregateFormat,
    /// Flush once this many records have accumulated.
    #[serde(default = "default_max_records")]
    pub max_records: usize,
    /// Flush once accumulated raw payload bytes reach this threshold.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    /// Flush once the oldest buffered record exceeds this age (ms).
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    /// Synthetic topic/key template stamped onto the flushed aggregate [`BridgeMessage`].
    #[serde(default = "default_topic_template")]
    pub topic_template: String,
    /// Hard cap on buffered records (prevents OOM on sustained downstream failure; default 4x `max_records`).
    #[serde(default)]
    pub max_buffer_records: Option<usize>,
    /// Hard cap on buffered bytes (prevents OOM on sustained downstream failure; default 4x `max_bytes`).
    #[serde(default)]
    pub max_buffer_bytes: Option<usize>,
}

impl Default for BatchAggregatorConfig {
    fn default() -> Self {
        Self {
            format: AggregateFormat::Ndjson,
            max_records: default_max_records(),
            max_bytes: default_max_bytes(),
            flush_interval_ms: default_flush_interval_ms(),
            topic_template: default_topic_template(),
            max_buffer_records: None,
            max_buffer_bytes: None,
        }
    }
}

impl BatchAggregatorConfig {
    fn effective_max_buffer_records(&self) -> usize {
        self.max_buffer_records
            .unwrap_or_else(|| self.max_records.saturating_mul(4))
            .max(self.max_records.max(1))
    }

    fn effective_max_buffer_bytes(&self) -> usize {
        self.max_buffer_bytes
            .unwrap_or_else(|| self.max_bytes.saturating_mul(4))
            .max(self.max_bytes.max(64))
    }
}

/// Combined S3 + Batch Object Aggregator bridge specification for [`crate::BridgeConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3AggregatorBridgeConfig {
    /// Downstream S3 sink configuration.
    pub s3: S3SinkConfig,
    /// Batch aggregation threshold and serialization settings.
    #[serde(default)]
    pub aggregator: BatchAggregatorConfig,
}

fn default_true() -> bool {
    true
}
fn default_max_records() -> usize {
    1_000
}
fn default_max_bytes() -> usize {
    4 * 1024 * 1024
}
fn default_flush_interval_ms() -> u64 {
    5_000
}
fn default_topic_template() -> String {
    "${topic}".into()
}

/// Encode a slice of [`BridgeMessage`]s into newline-delimited JSON bytes.
pub fn encode_ndjson_batch(messages: &[BridgeMessage]) -> Vec<u8> {
    encode_ndjson(messages.iter().map(MessageRenderCtx::new))
}

fn encode_ndjson<'a>(rows: impl ExactSizeIterator<Item = MessageRenderCtx<'a>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows.len() * 128);
    for ctx in rows {
        serde_json::to_writer(&mut out, &ctx.into_value())
            .expect("serializing a JSON value to memory");
        out.push(b'\n');
    }
    out
}

/// Encode a slice of [`BridgeMessage`]s into RFC 4180 CSV bytes.
pub fn encode_csv_batch(
    messages: &[BridgeMessage],
    columns: &[(String, String)],
    include_header: bool,
) -> Vec<u8> {
    encode_csv(
        messages.iter().map(MessageRenderCtx::new),
        columns,
        include_header,
    )
}

fn encode_csv<'a>(
    rows: impl ExactSizeIterator<Item = MessageRenderCtx<'a>>,
    columns: &[(String, String)],
    include_header: bool,
) -> Vec<u8> {
    let mut out = String::with_capacity(rows.len() * 96);
    if include_header {
        let hdrs: Vec<String> = if columns.is_empty() {
            vec![
                "timestamp".into(),
                "topic".into(),
                "clientid".into(),
                "qos".into(),
                "payload".into(),
            ]
        } else {
            columns.iter().map(|(h, _)| csv_escape_field(h)).collect()
        };
        out.push_str(&hdrs.join(","));
        out.push('\n');
    }

    for ctx in rows {
        let msg = ctx.msg;
        let row: Vec<String> = if columns.is_empty() {
            vec![
                msg.timestamp_ms.to_string(),
                csv_escape_field(&msg.topic),
                csv_escape_field(&msg.client_id),
                msg.qos.to_string(),
                csv_escape_field(ctx.raw()),
            ]
        } else {
            columns
                .iter()
                .map(|(_, tpl)| csv_escape_field(&ctx.render(tpl)))
                .collect()
        };
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out.into_bytes()
}

fn csv_escape_field(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

#[derive(Default)]
struct PendingBatch {
    messages: Vec<BridgeMessage>,
    ids: HashSet<String>,
    // A timer may deliver a failed worker submission before its next retry.
    retry_ids: HashSet<String>,
    approx_bytes: usize,
    opened_at: Option<Instant>,
}

#[inline]
fn record_approx_bytes(msg: &BridgeMessage) -> usize {
    msg.payload.len().saturating_add(64)
}

impl PendingBatch {
    fn stage(&mut self, batch: &[BridgeMessage]) {
        for msg in batch {
            if !msg.id.is_empty()
                && (self.retry_ids.contains(&msg.id) || !self.ids.insert(msg.id.clone()))
            {
                continue;
            }
            self.opened_at.get_or_insert_with(Instant::now);
            self.approx_bytes = self.approx_bytes.saturating_add(record_approx_bytes(msg));
            self.messages.push(msg.clone());
        }
    }

    fn remove_prefix(&mut self, count: usize) {
        for msg in self.messages.drain(..count) {
            self.ids.remove(&msg.id);
            self.approx_bytes = self.approx_bytes.saturating_sub(record_approx_bytes(&msg));
        }
    }
}

/// Aggregating wrapper [`Sink`] coalescing messages by record count, byte size, or time window.
pub struct BatchAggregatorSink {
    name: String,
    config: BatchAggregatorConfig,
    inner: Arc<dyn Sink>,
    pending: Mutex<PendingBatch>,
    // Serialize uploads and cap evictions, but allow staging behind an upload.
    dispatch: tokio::sync::Mutex<()>,
    dropped: AtomicU64,
}

impl BatchAggregatorSink {
    /// Wrap any downstream [`Sink`] with NDJSON / CSV batch object aggregation.
    pub fn new(
        name: impl Into<String>,
        config: BatchAggregatorConfig,
        inner: Arc<dyn Sink>,
    ) -> Result<Self, BridgeError> {
        if config.max_records == 0 || config.max_bytes == 0 {
            return Err(BridgeError::Config(
                "aggregator max_records and max_bytes must be > 0".into(),
            ));
        }
        Ok(Self {
            name: name.into(),
            config,
            inner,
            pending: Mutex::new(PendingBatch::default()),
            dispatch: tokio::sync::Mutex::default(),
            dropped: AtomicU64::new(0),
        })
    }

    /// Number of oldest records dropped due to hard memory cap overflow during outages.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Convenience constructor wrapping an [`S3Sink`] directly for object archival.
    pub fn with_s3(
        name: impl Into<String>,
        mut cfg: S3AggregatorBridgeConfig,
    ) -> Result<Self, BridgeError> {
        let name = name.into();
        // Aggregator produces a single pre-encoded object per flush; disable inner re-aggregation.
        cfg.s3.aggregate_batch = false;
        cfg.s3.content_type = match cfg.aggregator.format {
            AggregateFormat::Ndjson => "application/x-ndjson".into(),
            AggregateFormat::Csv { .. } => "text/csv; charset=utf-8".into(),
        };
        let s3 = Arc::new(S3Sink::new(&name, cfg.s3)?);
        Self::new(name, cfg.aggregator, s3)
    }

    /// Number of messages currently buffered awaiting flush.
    pub fn buffered_count(&self) -> usize {
        self.pending.lock().messages.len()
    }

    /// Force-flush all currently buffered messages to the downstream sink.
    pub async fn flush(&self) -> Result<usize, BridgeError> {
        let _guard = self.dispatch.lock().await;
        self.flush_locked().await
    }

    /// Spawn a background timer task flushing elapsed time windows cleanly until `shutdown`.
    pub fn spawn_flush_timer(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        let interval = Duration::from_millis((this.config.flush_interval_ms / 2).clamp(25, 1_000));
        tokio::spawn(async move {
            while !*shutdown.borrow() {
                tokio::select! {
                    biased;
                    // Disconnect owns the final flush. Cancelling a timer upload
                    // leaves its records staged for that single attempt.
                    _ = shutdown.changed() => break,
                    _ = async {
                        tokio::time::sleep(interval).await;
                        if this.is_window_expired() {
                            let _ = this.flush().await;
                        }
                    } => {}
                }
            }
        })
    }

    fn is_window_expired(&self) -> bool {
        let guard = self.pending.lock();
        if guard.messages.is_empty() {
            return false;
        }
        guard
            .opened_at
            .map(|t| t.elapsed() >= Duration::from_millis(self.config.flush_interval_ms.max(10)))
            .unwrap_or(false)
    }

    fn should_flush(pending: &PendingBatch, cfg: &BatchAggregatorConfig) -> bool {
        if pending.messages.is_empty() {
            return false;
        }
        if pending.messages.len() >= cfg.max_records || pending.approx_bytes >= cfg.max_bytes {
            return true;
        }
        pending
            .opened_at
            .map(|t| t.elapsed() >= Duration::from_millis(cfg.flush_interval_ms.max(10)))
            .unwrap_or(false)
    }

    async fn flush_locked(&self) -> Result<usize, BridgeError> {
        // Keep records staged until success, including if the future is cancelled.
        let (count, topic, client_id, payload) = {
            let pending = self.pending.lock();
            let mut rows = pending
                .messages
                .iter()
                .map(MessageRenderCtx::new)
                .peekable();
            let Some(first) = rows.peek() else {
                return Ok(0);
            };
            let topic = first.render(&self.config.topic_template);
            let client_id = first.msg.client_id.clone();
            let payload = match &self.config.format {
                AggregateFormat::Ndjson => encode_ndjson(rows),
                AggregateFormat::Csv {
                    columns,
                    include_header,
                } => encode_csv(rows, columns, *include_header),
            };
            (pending.messages.len(), topic, client_id, payload)
        };
        let mut agg = BridgeMessage::new(topic, payload);
        agg.client_id = client_id;
        agg.metadata = serde_json::json!({
            "aggregated_count": count,
            "format": match self.config.format {
                AggregateFormat::Ndjson => "ndjson",
                AggregateFormat::Csv { .. } => "csv",
            },
        });

        self.inner.send_one(&agg).await?;
        // Admission may have appended more records during the upload.
        let mut pending = self.pending.lock();
        pending.remove_prefix(count);
        pending.opened_at = (!pending.messages.is_empty()).then(Instant::now);
        Ok(count)
    }

    // Only the uploader may evict or flush. Keep threshold-crossing batches
    // and retries on the serialized path, preserving their delivery result.
    fn stage_behind_upload(&self, batch: &[BridgeMessage]) -> bool {
        let mut pending = self.pending.lock();
        if pending.messages.is_empty()
            || !pending.retry_ids.is_empty()
            || pending.messages.len().saturating_add(batch.len()) >= self.config.max_records
            || batch.iter().fold(pending.approx_bytes, |bytes, msg| {
                bytes.saturating_add(record_approx_bytes(msg))
            }) >= self.config.max_bytes
        {
            return false;
        }
        pending.stage(batch);
        true
    }

    fn enforce_buffer_cap(&self, pending: &mut PendingBatch) {
        let cap_recs = self.config.effective_max_buffer_records();
        let cap_bytes = self.config.effective_max_buffer_bytes();
        let mut drop_n = 0usize;
        let mut bytes = pending.approx_bytes;
        let total = pending.messages.len();
        while total.saturating_sub(drop_n) > cap_recs || (bytes > cap_bytes && drop_n + 1 < total) {
            bytes = bytes.saturating_sub(record_approx_bytes(&pending.messages[drop_n]));
            drop_n += 1;
        }
        if drop_n > 0 {
            pending.remove_prefix(drop_n);
            self.dropped.fetch_add(drop_n as u64, Ordering::Relaxed);
            if pending.messages.is_empty() {
                pending.opened_at = None;
            }
        }
    }
}

#[async_trait]
impl Connector for BatchAggregatorSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "s3_aggregator"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        self.inner.connect().await
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        let _guard = self.dispatch.lock().await;
        let flushed = self.flush_locked().await;
        self.inner.disconnect().await?;
        flushed.map(|_| ())
    }

    async fn health_check(&self) -> BridgeHealth {
        self.inner.health_check().await
    }
}

#[async_trait]
impl Sink for BatchAggregatorSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let _upload = match self.dispatch.try_lock() {
            Ok(guard) => guard,
            Err(_) if self.stage_behind_upload(batch) => return Ok(()),
            Err(_) => self.dispatch.lock().await,
        };
        {
            let mut pending = self.pending.lock();
            pending.stage(batch);
            pending.retry_ids.clear();
            self.enforce_buffer_cap(&mut pending);
            if !Self::should_flush(&pending, &self.config) {
                return Ok(());
            }
            for msg in batch {
                if pending.ids.contains(&msg.id) {
                    pending.retry_ids.insert(msg.id.clone());
                }
            }
        }
        self.flush_locked().await?;
        self.pending.lock().retry_ids.clear();
        Ok(())
    }
}
