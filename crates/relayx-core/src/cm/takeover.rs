//! Cross-node session takeover, graceful eviction migration, route teardown, and Will publishing.

use super::{ConnectionManager, ControlSignal, ParkedSession};
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::router::{Message, Router, SessionId};
use crate::session::Session;
use relayx_cluster::SessionTransfer;
use relayx_proto::{MqttStr, PublishProperties, WillMessage};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

impl ConnectionManager {
    /// Remove an active connection (via Takeover or Evict) or parked persistent session under the
    /// caller's already-held stripe lock.
    pub(super) async fn take_local_or_parked(
        &self,
        client_id: &MqttStr,
        clean_start: bool,
        evict_redirect: Option<Option<String>>,
        broker: &Broker,
    ) -> Option<Session> {
        if let Some((_, old_conn)) = self.active.remove(client_id) {
            let (reply_tx, reply_rx) = oneshot::channel();
            let sig = match evict_redirect {
                Some(redirect_addr) => ControlSignal::Evict {
                    redirect_addr,
                    reply: reply_tx,
                },
                None => ControlSignal::Takeover {
                    clean_start,
                    reply: reply_tx,
                },
            };
            if old_conn.control_tx.send(sig).await.is_ok() {
                if let Ok(Ok(sess)) = tokio::time::timeout(Duration::from_secs(2), reply_rx).await {
                    return sess;
                }
            }
            return None;
        }

        if let Some((_, mut parked)) = self.parked.remove(client_id) {
            broker
                .metrics
                .sessions_persistent
                .fetch_sub(1, Ordering::Relaxed);
            if let Some(c) = parked.expiry_cancel.take() {
                let _ = c.send(());
            }
            if let Some(c) = parked.will_cancel.take() {
                let _ = c.send(());
            }
            return Some(parked.session);
        }
        None
    }

    /// Execute remote takeover requested by another cluster node: disconnect old socket (`0x8E`),
    /// clean local routes, and return serialized `SessionTransfer`.
    pub async fn takeover_local_for_remote_ref(
        &self,
        client_id: &str,
        clean_start: bool,
        broker: &Broker,
    ) -> Option<SessionTransfer> {
        let key = MqttStr::from(client_id);
        let _guard = self.stripe_for(client_id).lock().await;

        let mut sess = self
            .take_local_or_parked(&key, clean_start, None, broker)
            .await?;
        destroy_session_routes(&sess, broker);
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
        if clean_start {
            if let Some(ds) = &broker.durable_sessions {
                let _ = ds.remove_client(client_id);
            }
            None
        } else {
            if let Some(ds) = &broker.durable_sessions {
                self.restore_durable_spill_on_resume(&mut sess, ds, &broker.metrics);
                let _ = ds.remove_client(client_id);
            }
            Some(sess.export_transfer(&broker.cluster.config.node_id))
        }
    }

    /// Evict a single client (active or parked), optionally redirecting via MQTT 5.0 `ServerReference`,
    /// and export its `SessionTransfer` for migration to a peer Replicant.
    pub async fn evict_local_client(
        &self,
        client_id: &str,
        redirect_addr: Option<String>,
        broker: &Broker,
    ) -> Option<SessionTransfer> {
        let key = MqttStr::from(client_id);
        let _guard = self.stripe_for(client_id).lock().await;

        let mut sess = self
            .take_local_or_parked(&key, false, Some(redirect_addr), broker)
            .await?;
        destroy_session_routes(&sess, broker);
        broker
            .metrics
            .sessions_active
            .fetch_sub(1, Ordering::Relaxed);
        if let Some(ds) = &broker.durable_sessions {
            self.restore_durable_spill_on_resume(&mut sess, ds, &broker.metrics);
            let _ = ds.remove_client(client_id);
        }
        Some(sess.export_transfer(&broker.cluster.config.node_id))
    }

    /// Receive an evicted session migrated from a draining peer node and park it ready for reconnect.
    /// Cleans up any previously parked session for the same `client_id` before installing new routes.
    pub async fn receive_evicted_session(
        &self,
        transfer: SessionTransfer,
        broker: &Broker,
    ) -> bool {
        let client_id = MqttStr::from(transfer.client_id.clone());
        let _guard = self.stripe_for(client_id.as_str()).lock().await;

        if let Some((_, mut old_parked)) = self.parked.remove(&client_id) {
            broker
                .metrics
                .sessions_persistent
                .fetch_sub(1, Ordering::Relaxed);
            if let Some(c) = old_parked.expiry_cancel.take() {
                let _ = c.send(());
            }
            if let Some(c) = old_parked.will_cancel.take() {
                let _ = c.send(());
            }
            destroy_session_routes(&old_parked.session, broker);
            broker
                .metrics
                .sessions_active
                .fetch_sub(1, Ordering::Relaxed);
        }

        let mut sess = Session::new(
            self.gen_session_id(),
            client_id.clone(),
            broker.config.channel_capacity,
            broker.config.max_inflight,
            broker.config.max_mqueue_len,
            300,
            None,
        );
        sess.mqueue_store_qos0 = broker.config.mqueue_store_qos0;
        sess.import_transfer(transfer);
        for (filter, opts) in &sess.subscriptions {
            let _ = broker.subscribe_client(&client_id, filter, sess.id, *opts, sess.tx.clone());
        }
        self.parked.insert(
            client_id,
            ParkedSession {
                session: sess,
                expiry_cancel: None,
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
        true
    }
}

/// Remove all router entries, subscription metadata, ExHook notifications, and cluster route
/// registrations belonging to `session`.
pub fn destroy_session_routes(session: &Session, broker: &Broker) {
    let filters: Vec<MqttStr> = session.subscriptions.keys().cloned().collect();
    destroy_session_routes_raw(session, &broker.router, &broker.metrics);
    broker.remove_client_subscription_records(&session.client_id, &filters);
    if broker
        .exhook
        .has_hook(relayx_exhook::HookPoint::SessionTerminated)
    {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let exhook = Arc::clone(&broker.exhook);
            let ci = relayx_exhook::HookClientInfo {
                node: broker.cluster.config.node_id.clone(),
                clientid: session.client_id.as_str().to_string(),
                ..Default::default()
            };
            handle.spawn(async move {
                exhook.on_session_terminated(ci, "terminated").await;
            });
        }
    }
    if broker.cluster.config.enabled {
        for filter in &filters {
            let eff =
                relayx_proto::parse_exclusive_filter(filter.as_str()).unwrap_or(filter.as_str());
            broker.cluster.on_local_unsubscribe(eff);
        }
    }
}

/// Unsubscribe every topic filter in `session` directly from `router` and decrement `metrics`.
pub fn destroy_session_routes_raw(session: &Session, router: &Router, metrics: &BrokerMetrics) {
    let mut removed = 0u64;
    for filter in session.subscriptions.keys() {
        if router.unsubscribe(filter.as_str(), session.id) {
            removed += 1;
        }
    }
    if removed > 0 {
        metrics
            .subscriptions_active
            .fetch_sub(removed, Ordering::Relaxed);
    }
}

pub(super) fn publish_will_msg(broker: &Arc<Broker>, session_id: SessionId, will: WillMessage) {
    let props = will.properties.map(|wp| {
        Box::new(PublishProperties {
            payload_format_indicator: wp.payload_format_indicator,
            message_expiry_interval: wp.message_expiry_interval,
            topic_alias: None,
            response_topic: wp.response_topic,
            correlation_data: wp.correlation_data,
            user_properties: wp.user_properties,
            subscription_identifiers: Vec::new(),
            content_type: wp.content_type,
        })
    });
    let msg = Arc::new(Message {
        topic: will.topic,
        payload: will.payload,
        qos: will.qos,
        retain: will.retain,
        sender_session_id: session_id,
        properties: props,
        created_at: Instant::now(),
    });
    broker.publish(msg);
}
