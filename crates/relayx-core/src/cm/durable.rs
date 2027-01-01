//! Crash-safe persistent session spill, inflight checkpointing, and restart hydration
//! backed by [`relayx_storage::DurableSessionStore`].

use super::{now_epoch_ms, ConnectionManager};
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::router::SessionId;
use crate::session::Session;
use relayx_proto::MqttStr;
use relayx_storage::DurableSessionStore;
use std::sync::atomic::Ordering;
use std::sync::Arc;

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
            let cfg = broker.config_snapshot();
            let mut sess = Session::new(
                self.gen_session_id(),
                client_id.clone(),
                cfg.channel_capacity,
                cfg.max_inflight,
                cfg.max_mqueue_len,
                meta.session_expiry_interval,
                None,
            );
            sess.mqueue_store_qos0 = cfg.mqueue_store_qos0;
            sess.owner_username = meta.owner_username;
            sess.import_stored_subs(meta.subscriptions);
            sess.import_inflight_packets(store.load_inflight(&cid));
            sess.restore_awaiting_rel(store.load_inbound_qos2(&cid));
            self.park_checkpoint(sess, meta.expires_at_ms, broker);
        }
    }

    pub(super) fn persist_parked_to_durable(
        &self,
        session: &mut Session,
        expires_at_ms: Option<u64>,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) -> std::io::Result<()> {
        let cid = session.client_id.as_str();
        store.upsert_session_meta_with_owner(
            cid,
            session.session_expiry_interval,
            expires_at_ms,
            session.export_stored_subs(),
            session.owner_username.clone(),
        )?;
        store.replace_inflight(cid, session.export_inflight_packets())?;
        for id in session.awaiting_rel_ids() {
            store.save_inbound_qos2(cid, id)?;
        }
        session.spill_pending(store, metrics)
    }

    /// Resume without consuming the spill or overwriting an unacknowledged packet.
    pub(super) fn activate_durable(
        &self,
        session: &mut Session,
        store: &Arc<DurableSessionStore>,
        imported: bool,
        metrics: &BrokerMetrics,
    ) {
        let cid = session.client_id.clone();
        let key = cid.as_str();
        if imported {
            if let Err(err) = self.persist_parked_to_durable(session, None, store, metrics) {
                tracing::warn!(key, %err, "Failed to persist transferred session");
            }
        } else {
            session.import_inflight_packets(store.load_inflight(key));
            session.restore_awaiting_rel(store.load_inbound_qos2(key));
            // An active session no longer has the previous disconnect deadline.
            if let Err(err) = store.upsert_session_meta_with_owner(
                key,
                session.session_expiry_interval,
                None,
                session.export_stored_subs(),
                session.owner_username.clone(),
            ) {
                tracing::warn!(key, %err, "Failed to activate durable session");
            }
        }
        session.attach_store(store);
    }

    pub(crate) fn mark_parked_dirty_if_present(&self, session_id: SessionId) {
        if let Some(cid) = self.parked_by_id.get(&session_id) {
            // Reserve the count first so a concurrent drain cannot underflow it.
            self.dirty_parked_count.fetch_add(1, Ordering::Release);
            if !self.dirty_parked.insert(cid.clone()) {
                self.dirty_parked_count.fetch_sub(1, Ordering::Release);
            }
        }
    }

    pub(super) fn clear_dirty_if(&self, cid: &MqttStr, drained: impl FnOnce() -> bool) {
        if self.dirty_parked.remove_if(cid, |_| drained()).is_some() {
            self.dirty_parked_count.fetch_sub(1, Ordering::Release);
        }
    }

    /// Spill only parked mailboxes that received a delivery. Snapshot once so a
    /// failing WAL cannot cause an infinite retry loop on the publisher thread.
    pub fn spill_dirty_parked_deliveries(
        &self,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) {
        if self.dirty_parked_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let dirty: Vec<_> = self.dirty_parked.iter().map(|cid| cid.clone()).collect();
        for cid in dirty {
            let _stripe = self.spill_stripe_for(&cid).lock();
            // Stay visible until I/O completes. A concurrent publisher that sent
            // into this batch must also wait for its bytes to reach the store.
            if self.dirty_parked.contains(&cid) {
                self.spill_mailbox(&cid, store, metrics);
            }
        }
    }

    // The spill stripe keeps this session installed across I/O and rollback.
    fn spill_mailbox(&self, cid: &MqttStr, store: &DurableSessionStore, metrics: &BrokerMetrics) {
        let (mut batch, receipts, id) = {
            let mut parked = self.parked.get_mut(cid).unwrap();
            let session = &mut parked.session;
            (
                session.take_spill_batch(metrics),
                session.stream_receipts.clone(),
                session.id,
            )
        };
        while let Some(item) = batch.front() {
            if let Err(err) = receipts.spill_one(store, cid, item) {
                self.parked
                    .get_mut(cid)
                    .unwrap()
                    .session
                    .restore_spill_batch(batch);
                self.mark_parked_dirty_if_present(id);
                tracing::warn!(client_id = %cid, %err, "Failed to spill parked delivery");
                return;
            }
            batch.pop_front();
        }
        // Check under the dirty-set lock: a concurrent send is either visible
        // in rx or will mark this client again after removal.
        let parked = self.parked.get(cid).unwrap();
        self.clear_dirty_if(cid, || parked.session.rx.is_empty());
    }

    /// Flush parked mailboxes and inflight state without extending offline leases.
    pub fn flush_all_parked_to_durable(
        &self,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) {
        let keys: Vec<_> = self.parked.iter().map(|e| e.key().clone()).collect();
        for cid in keys {
            let _stripe = self.spill_stripe_for(&cid).lock();
            let Some(entry) = self.parked.get(&cid) else {
                continue;
            };
            let session = &entry.session;
            let expiry = session.session_expiry_interval;
            let deadline = entry.expires_at_ms;
            let owner = session.owner_username.clone();
            let subs = session.export_stored_subs();
            let inflight = session.export_inflight_packets();
            let awaiting = session.awaiting_rel_ids();
            drop(entry);
            let checkpoint = || -> std::io::Result<()> {
                store.upsert_session_meta_with_owner(&cid, expiry, deadline, subs, owner)?;
                store.replace_inflight(&cid, inflight)?;
                for id in awaiting {
                    store.save_inbound_qos2(&cid, id)?;
                }
                Ok(())
            };
            if let Err(err) = checkpoint() {
                tracing::warn!(client_id = %cid, %err, "Failed to checkpoint parked session");
                continue;
            }
            self.spill_mailbox(&cid, store, metrics);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{Delivery, DeliverySubIds, Message};
    use relayx_proto::QoS;

    fn delivery(payload: &'static [u8]) -> Delivery {
        Delivery {
            msg: Arc::new(Message {
                topic: "events".into(),
                payload: bytes::Bytes::from_static(payload),
                qos: QoS::AtLeastOnce,
                retain: false,
                sender_session_id: 0,
                properties: None,
                created_at: std::time::Instant::now(),
            }),
            qos: QoS::AtLeastOnce,
            retain: false,
            queue_lease: None,
            sub_ids: DeliverySubIds::None,
        }
    }

    #[test]
    fn spilled_payload_is_released_outside_parked_shard_under_spill_stripe() {
        // The last reference is dropped as the successful enqueue consumes the batch item.
        struct Probe(Arc<Broker>);
        impl AsRef<[u8]> for Probe {
            fn as_ref(&self) -> &[u8] {
                b"probe"
            }
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                let cm = &self.0.cm;
                assert!(cm.spill_stripe_for("probe").try_lock().is_none());
                assert!(cm.parked.try_get_mut("probe").is_present());
                assert!(cm.dirty_parked.contains("probe"));
            }
        }
        let root = std::env::temp_dir().join(format!(
            "relayx-probe-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let store = DurableSessionStore::open(&root).unwrap();
        store
            .upsert_session_meta("probe", 60, None, vec![])
            .unwrap();
        let broker = Broker::new(Default::default());
        let cm = &broker.cm;
        let session = Session::new(1, "probe".into(), 64, 1, 10, 60, None);
        let mut item = delivery(b"");
        Arc::get_mut(&mut item.msg).unwrap().payload =
            bytes::Bytes::from_owner(Probe(broker.clone()));
        session.tx.try_send(item).unwrap();
        cm.park(session, None, None, &broker);
        cm.mark_parked_dirty_if_present(1);
        cm.spill_dirty_parked_deliveries(&store, &broker.metrics);
        assert_eq!(store.drain_since("probe", 0, 1)[0].payload, b"probe");
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_dirty_parked_mailboxes_spill_and_failures_retry_in_order() {
        let root = std::env::temp_dir().join(format!(
            "relayx-dirty-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let store = DurableSessionStore::open_with_config(
            &root,
            relayx_storage::DurableSessionConfig {
                segment_max_bytes: 1024,
                ..Default::default()
            },
        )
        .unwrap();
        let broker = Broker::new(Default::default());
        let cm = &broker.cm;
        for (id, key) in [(1, "dirty"), (2, "clean")] {
            store.upsert_session_meta(key, 60, None, vec![]).unwrap();
            let session = Session::new(id, key.into(), 64, 1, 10, 60, None);
            let tx = session.tx.clone();
            cm.park(session, None, None, &broker);
            tx.try_send(delivery(&[1; 1024])).unwrap();
            tx.try_send(delivery(b"second")).unwrap();
        }
        let obstacle = root.join("sess-00000002.seg");
        std::fs::create_dir(&obstacle).unwrap();
        for id in [1, 1, 42] {
            cm.mark_parked_dirty_if_present(id);
        }
        assert_eq!(cm.dirty_parked_count.load(Ordering::Relaxed), 1);
        cm.spill_dirty_parked_deliveries(&store, &broker.metrics);
        assert_eq!(cm.parked.get("dirty").unwrap().session.mqueue_len(), 2);
        assert_eq!(cm.dirty_parked_count.load(Ordering::Relaxed), 1);
        std::fs::remove_dir(&obstacle).unwrap();
        cm.spill_dirty_parked_deliveries(&store, &broker.metrics);
        assert_eq!(cm.parked.get("clean").unwrap().session.mailbox_len(), 2);
        assert_eq!(cm.dirty_parked_count.load(Ordering::Relaxed), 0);
        let records = store.drain_since("dirty", 0, 10);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].payload, [1; 1024]);
        assert_eq!(records[1].payload, b"second");
        cm.remove_parked(&"dirty".into()).unwrap();
        cm.mark_parked_dirty_if_present(1);
        assert_eq!(cm.dirty_parked_count.load(Ordering::Relaxed), 0);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
