//! Crash-safe persistent session spill, inflight checkpointing, and restart hydration
//! backed by [`relayx_storage::DurableSessionStore`].

use super::{now_epoch_ms, ConnectionManager};
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use relayx_proto::MqttStr;
use relayx_storage::DurableSessionStore;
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

    /// Retry any failed spill prefix before reading newer mailbox deliveries.
    pub fn spill_parked_deliveries(&self, store: &DurableSessionStore, metrics: &BrokerMetrics) {
        for mut entry in self.parked.iter_mut() {
            if let Err(err) = entry.session.spill_pending(store, metrics) {
                tracing::warn!(client_id = %entry.key(), %err, "Failed to spill parked delivery");
            }
        }
    }

    /// Flush parked mailboxes and inflight state without extending offline leases.
    pub fn flush_all_parked_to_durable(
        &self,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) {
        for mut entry in self.parked.iter_mut() {
            let deadline = entry.expires_at_ms;
            if let Err(err) =
                self.persist_parked_to_durable(&mut entry.session, deadline, store, metrics)
            {
                tracing::warn!(client_id = %entry.key(), %err, "Failed to checkpoint parked session");
            }
        }
    }
}
