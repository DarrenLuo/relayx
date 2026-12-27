//! Crash-safe persistent session spill, inflight checkpointing, and restart hydration
//! backed by [`relayx_storage::DurableSessionStore`].

use super::{now_epoch_ms, ConnectionManager, ParkedSession};
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use relayx_proto::MqttStr;
use relayx_storage::DurableSessionStore;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

impl ConnectionManager {
    /// Hydrate persistent offline sessions (`session_expiry_interval > 0`) from
    /// [`DurableSessionStore`] on broker startup, purging expired records first.
    pub fn hydrate_durable_sessions(&self, store: &DurableSessionStore, broker: &Arc<Broker>) {
        let now_ms = now_epoch_ms();
        let _ = store.purge_expired(now_ms);

        for cid in store.list_client_ids() {
            let Some(meta) = store.get_session_meta(&cid) else {
                continue;
            };
            if let Some(exp_ms) = meta.expires_at_ms {
                if now_ms >= exp_ms {
                    let _ = store.remove_client(&cid);
                    continue;
                }
            }
            if self.parked.contains_key(cid.as_str()) {
                continue;
            }
            let client_id = MqttStr::from(cid.clone());
            let mut sess = Session::new(
                self.gen_session_id(),
                client_id.clone(),
                broker.config.channel_capacity,
                broker.config.max_inflight,
                broker.config.max_mqueue_len,
                meta.session_expiry_interval,
                None,
            );
            sess.mqueue_store_qos0 = broker.config.mqueue_store_qos0;
            sess.import_stored_subs(meta.subscriptions);
            let inflight = store.load_inflight(&cid);
            if !inflight.is_empty() {
                sess.import_inflight_packets(inflight);
            }
            for (filter, opts) in &sess.subscriptions {
                let _ =
                    broker.subscribe_client(&client_id, filter, sess.id, *opts, sess.tx.clone());
            }

            let session_id = sess.id;
            let expiry_cancel = meta.expires_at_ms.and_then(|exp_ms| {
                let rem_ms = exp_ms.saturating_sub(now_ms);
                let handle = tokio::runtime::Handle::try_current().ok()?;
                let (exp_tx, exp_rx) = oneshot::channel();
                let b = Arc::clone(broker);
                let cid_clone = client_id.clone();
                handle.spawn(async move {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(rem_ms)) => {
                            b.cm.expire_parked_session(&cid_clone, session_id, &b).await;
                        }
                        _ = exp_rx => {}
                    }
                });
                Some(exp_tx)
            });

            self.parked.insert(
                client_id,
                ParkedSession {
                    session: sess,
                    expiry_cancel,
                    will_cancel: None,
                },
            );
            broker
                .metrics
                .sessions_active
                .fetch_add(1, Ordering::Relaxed);
            broker
                .metrics
                .sessions_persistent
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Persist a disconnecting persistent session's metadata, QoS 1/2 inflight packets,
    /// and queued offline messages into [`DurableSessionStore`].
    pub(super) fn persist_parked_to_durable(
        &self,
        session: &mut Session,
        expiry: u32,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) {
        let cid = session.client_id.clone();
        let now_ms = now_epoch_ms();
        let expires_at_ms = if expiry == u32::MAX {
            None
        } else {
            Some(now_ms.saturating_add((expiry as u64).saturating_mul(1000)))
        };
        let subs = session.export_stored_subs();
        if let Err(err) = store.upsert_session_meta(cid.as_str(), expiry, expires_at_ms, subs) {
            tracing::warn!(
                client_id = cid.as_str(),
                "Failed to persist durable session meta: {}",
                err
            );
        }

        let _ = store.clear_all_inflight(cid.as_str());
        for pkt in session.export_inflight_packets() {
            if let Err(err) = store.save_inflight(cid.as_str(), pkt) {
                tracing::warn!(
                    client_id = cid.as_str(),
                    "Failed to persist inflight packet: {}",
                    err
                );
            }
        }

        for msg in session.drain_for_durable_spill(metrics) {
            if let Err(err) = store.enqueue(cid.as_str(), msg) {
                tracing::warn!(
                    client_id = cid.as_str(),
                    "Failed to spill offline message: {}",
                    err
                );
            }
        }
    }

    /// Restore spilled offline messages from [`DurableSessionStore`] into `session.mqueue`
    /// in strict FIFO order on reconnect (`clean_start == false`) and advance the cursor.
    pub(super) fn restore_durable_spill_on_resume(
        &self,
        session: &mut Session,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) {
        let cid = session.client_id.clone();
        let cursor = store.cursor(cid.as_str());
        let limit = session.max_mqueue_len.max(1);
        let spilled = store.drain_since(cid.as_str(), cursor, limit);
        if let Some(last_seq) = spilled.last().map(|m| m.seq) {
            session.import_spilled_messages(spilled, metrics);
            let _ = store.ack_cursor(cid.as_str(), last_seq);
        }
        let _ = store.clear_all_inflight(cid.as_str());
    }

    /// Spill newly arrived deliveries waiting in parked offline session mailboxes straight to
    /// [`DurableSessionStore`] so they survive abrupt broker crashes.
    pub fn spill_parked_deliveries(&self, store: &DurableSessionStore, metrics: &BrokerMetrics) {
        for mut entry in self.parked.iter_mut() {
            let cid = entry.key().as_str().to_string();
            let msgs = entry
                .value_mut()
                .session
                .drain_rx_for_durable_spill(metrics);
            for msg in msgs {
                if let Err(err) = store.enqueue(&cid, msg) {
                    tracing::warn!(client_id = %cid, "Failed to spill parked delivery: {}", err);
                }
            }
        }
    }

    /// Flush all parked offline sessions' remaining mailboxes & inflight state before shutdown.
    pub fn flush_all_parked_to_durable(
        &self,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) {
        for mut entry in self.parked.iter_mut() {
            let expiry = entry.value().session.session_expiry_interval;
            self.persist_parked_to_durable(&mut entry.value_mut().session, expiry, store, metrics);
        }
    }
}
