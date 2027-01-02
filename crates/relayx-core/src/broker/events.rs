//! `$SYS` system topic publisher, client lifecycle event fan-out, and fallback HTTP `/stats` server.

use super::Broker;
use crate::cm::{now_epoch_ms, ClientInfoView};
use crate::router::Message;
use crate::trace::TraceRecord;
use bytes::Bytes;
use relayx_exhook::{HookClientInfo, HookPoint};
use relayx_proto::{MqttStr, QoS};
use relayx_rule_engine::EmqxEvent;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

struct LifecycleListeners {
    sys: bool,
    rules: bool,
    trace: bool,
    exhook: bool,
    otel: bool,
}

impl LifecycleListeners {
    #[inline]
    fn any(&self) -> bool {
        self.sys || self.rules || self.trace || self.exhook || self.otel
    }
}

impl Broker {
    /// Emit `$SYS/brokers/{node}/clients/{clientid}/connected` + trace + `$events/client_connected`
    /// + ExHook + OTel. Guarded by zero-overhead atomic checks (~1ns when none are active).
    #[inline]
    pub fn emit_client_connected(&self, info: &ClientInfoView) {
        self.emit_client_connected_with_duration(info, Duration::ZERO);
    }

    /// Emit client-connected lifecycle events with a measured handshake duration for OTel tracing.
    #[inline]
    pub fn emit_client_connected_with_duration(
        &self,
        info: &ClientInfoView,
        connect_duration: Duration,
    ) {
        let listeners = LifecycleListeners {
            sys: self.router.has_sys_subscribers(),
            rules: self.rules.has_enabled_rules(),
            trace: self.trace.is_active(),
            exhook: self.exhook.has_hook(HookPoint::ClientConnected),
            otel: self.otel.is_enabled(),
        };
        if !listeners.any() {
            return;
        }
        self.emit_client_connected_slow(info, listeners, connect_duration);
    }

    #[cold]
    fn emit_client_connected_slow(
        &self,
        info: &ClientInfoView,
        listeners: LifecycleListeners,
        connect_duration: Duration,
    ) {
        if listeners.otel {
            self.otel.record_connect_with_duration(
                &info.clientid,
                &info.ip_address,
                info.proto_ver,
                info.transport,
                connect_duration,
            );
        }
        if listeners.exhook {
            self.spawn_exhook_notification(|exhook| {
                let ci = HookClientInfo {
                    node: info.node.clone(),
                    clientid: info.clientid.clone(),
                    username: info.username.clone().unwrap_or_default(),
                    peerhost: info.ip_address.clone(),
                    protocol: info.transport.to_string(),
                    anonymous: info.username.is_none(),
                    ..Default::default()
                };
                async move {
                    exhook.on_client_connected(ci).await;
                }
            });
        }
        if listeners.trace {
            let detail = format!(
                "transport={} proto_ver={} clean_start={}",
                info.transport, info.proto_ver, info.clean_start
            );
            self.trace.record(TraceRecord {
                clientid: &info.clientid,
                peer_ip: Some(&info.ip_address),
                topic: None,
                event: "client.connected",
                qos: None,
                payload: None,
                detail: Some(&detail),
            });
        }
        if listeners.sys {
            let payload = serde_json::to_vec(&serde_json::json!({
                "clientid": info.clientid,
                "username": info.username,
                "ipaddress": info.ip_address,
                "proto_ver": info.proto_ver,
                "clean_start": info.clean_start,
                "keepalive": info.keepalive,
                "transport": info.transport,
                "connected_at": info.connected_at,
                "node": info.node,
            }))
            .unwrap_or_default();
            let topic = format!(
                "$SYS/brokers/{}/clients/{}/connected",
                self.cluster.config.node_id, info.clientid
            );
            self.dispatch_sys_json(topic, payload);
        }
        if listeners.rules && self.rules.has_event_rules() {
            self.rules.evaluate_event(&EmqxEvent::ClientConnected {
                client_id: info.clientid.clone(),
                username: info.username.clone(),
                peername: info.ip_address.clone(),
                proto_name: "MQTT".to_string(),
                proto_ver: info.proto_ver,
                keepalive: info.keepalive,
                clean_start: info.clean_start,
                node: info.node.clone(),
            });
        }
    }

    /// Emit `$SYS/brokers/{node}/clients/{clientid}/disconnected` + trace + `$events/client_disconnected`
    /// + ExHook, and update Overload Protection & Flapping Detection / AuthZ cache cleanup.
    #[inline]
    pub fn emit_client_disconnected(
        &self,
        conn_id: u64,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        reason: &str,
    ) {
        if reason == "server_shutting_down" {
            self.security
                .discard_client_security_state(client_id, conn_id);
        } else if let Some(ev) = self.security.on_client_disconnected_gen(client_id, conn_id) {
            if self.cluster.config.enabled {
                self.cluster.replicate_banned_put(
                    format!("clientid:{}", ev.client_id),
                    relayx_cluster::ReplicatedBanned {
                        as_type: "clientid".into(),
                        who: ev.client_id,
                        reason: ev.reason,
                        until_ms: Some(ev.ban_until_ms),
                    },
                );
            }
        }
        self.emit_disconnect_events(client_id, username, peer_ip, reason);
    }

    pub(crate) fn emit_disconnect_events(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        reason: &str,
    ) {
        self.security.overload.dec_connections();
        let listeners = LifecycleListeners {
            sys: self.router.has_sys_subscribers(),
            rules: self.rules.has_enabled_rules(),
            trace: self.trace.is_active(),
            exhook: self.exhook.has_hook(HookPoint::ClientDisconnected),
            otel: false,
        };
        if !listeners.any() {
            return;
        }
        self.emit_client_disconnected_slow(client_id, username, peer_ip, reason, listeners);
    }

    #[cold]
    fn emit_client_disconnected_slow(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        reason: &str,
        listeners: LifecycleListeners,
    ) {
        if listeners.exhook {
            self.spawn_exhook_notification(|exhook| {
                let ci = HookClientInfo {
                    node: self.cluster.config.node_id.clone(),
                    clientid: client_id.to_string(),
                    username: username.unwrap_or("").to_string(),
                    peerhost: peer_ip.to_string(),
                    anonymous: username.is_none(),
                    ..Default::default()
                };
                let rsn = reason.to_string();
                async move {
                    exhook.on_client_disconnected(ci, rsn).await;
                }
            });
        }
        if listeners.trace {
            let detail = format!("reason={}", reason);
            self.trace.record(TraceRecord {
                clientid: client_id,
                peer_ip: Some(peer_ip),
                topic: None,
                event: "client.disconnected",
                qos: None,
                payload: None,
                detail: Some(&detail),
            });
        }
        if listeners.sys {
            let payload = serde_json::to_vec(&serde_json::json!({
                "clientid": client_id,
                "username": username,
                "ipaddress": peer_ip,
                "reason": reason,
                "disconnected_at": now_epoch_ms(),
                "node": self.cluster.config.node_id,
            }))
            .unwrap_or_default();
            let topic = format!(
                "$SYS/brokers/{}/clients/{}/disconnected",
                self.cluster.config.node_id, client_id
            );
            self.dispatch_sys_json(topic, payload);
        }
        if listeners.rules && self.rules.has_event_rules() {
            self.rules.evaluate_event(&EmqxEvent::ClientDisconnected {
                client_id: client_id.to_string(),
                username: username.map(str::to_string),
                peername: peer_ip.to_string(),
                reason: reason.to_string(),
                node: self.cluster.config.node_id.clone(),
            });
        }
    }

    fn dispatch_sys_json(&self, topic: String, payload: Vec<u8>) {
        let msg = Arc::new(Message {
            topic: MqttStr::from(topic),
            payload: Bytes::from(payload),
            qos: QoS::AtMostOnce,
            retain: false,
            sender_session_id: 0,
            properties: None,
            created_at: Instant::now(),
        });
        self.with_parked_spill(|notify| self.router.dispatch_with(&msg, notify));
    }

    pub(super) fn spawn_retainer_sweeper(self: &Arc<Self>) {
        let secs = self.config_snapshot().retainer_expiry_sweep_interval_secs;
        let interval = match secs {
            0 if !self.security.flapping.is_enabled() => return,
            0 => Duration::from_secs(30),
            secs => Duration::from_secs(secs),
        };
        let weak = Arc::downgrade(self);
        let mut stop = self.sweepers_stop.subscribe();
        let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    _ = timer.tick() => {
                        let Some(broker) = weak.upgrade() else { break };
                        broker.security.flapping.prune_expired();
                        if secs != 0 {
                            broker.retainer.purge_expired();
                            broker.metrics.retained_count.store(broker.retainer.len() as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }

    /// Periodically publish `$SYS/brokers/{node}/...` system topics (mirrors `emqx_sys`).
    pub fn spawn_sys_publisher(self: &Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let secs = self.config_snapshot().sys_interval_secs;
        if secs == 0 {
            return;
        }
        let broker = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(secs));
            let node = broker.cluster.config.node_id.clone();
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        broker.security.flapping.prune_expired();
                        broker.retainer.purge_expired();
                        broker.metrics.retained_count
                            .store(broker.retainer.len() as u64, Ordering::Relaxed);
                        let snap = broker.metrics.snapshot();
                        let entries = [
                            (format!("$SYS/brokers/{}/uptime", node), format!("{} seconds", broker.uptime_secs())),
                            (format!("$SYS/brokers/{}/version", node), env!("CARGO_PKG_VERSION").to_string()),
                            (format!("$SYS/brokers/{}/stats/connections/count", node), snap.connections_active.to_string()),
                            (format!("$SYS/brokers/{}/stats/subscriptions/count", node), snap.subscriptions_active.to_string()),
                            (format!("$SYS/brokers/{}/metrics/messages/received", node), snap.messages_received.to_string()),
                            (format!("$SYS/brokers/{}/metrics/messages/sent", node), snap.messages_sent.to_string()),
                        ];
                        for (topic, val) in entries {
                            broker.dispatch_sys_json(topic, val.into_bytes());
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    /// Lightweight fallback HTTP `/stats` JSON server (superseded when `relayx-mgmt` serves `:18083`).
    pub fn spawn_stats_server(self: &Arc<Self>, addr: String) {
        let broker = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(listener) = TcpListener::bind(&addr).await else {
                tracing::warn!("Failed to bind stats HTTP server on {}", addr);
                return;
            };
            tracing::info!("Stats HTTP endpoint listening on http://{}/stats", addr);
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    continue;
                };
                let broker_c = Arc::clone(&broker);
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 512];
                    let _ = sock.read(&mut req_buf).await;
                    let body = serde_json::to_string_pretty(&broker_c.metrics.snapshot())
                        .unwrap_or_else(|_| "{}".to_string());
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relayx_proto::SubOptions;
    use tokio::sync::mpsc;

    #[test]
    fn shared_sys_subscribers_alternate_connected_events() {
        for filter in [
            "$share/g/$SYS/brokers/+/clients/+/connected",
            "$share/g/$SYS/#",
        ] {
            let broker = Broker::new(Default::default());
            let subscribe = |id, filter: &str| {
                let (tx, rx) = mpsc::channel(4);
                assert!(broker.subscribe(&filter.into(), id, SubOptions::default(), tx));
                rx
            };
            let mut members = [subscribe(1, filter), subscribe(2, filter)];
            let mut wildcard = subscribe(3, "$share/g/#");
            for i in 0..4 {
                let client = ClientInfoView {
                    clientid: format!("client-{i}"),
                    username: None,
                    node: broker.cluster.config.node_id.clone(),
                    ip_address: "127.0.0.1".into(),
                    proto_ver: 5,
                    clean_start: true,
                    keepalive: 60,
                    transport: "tcp",
                    connected: true,
                    connected_at: now_epoch_ms(),
                };
                broker.emit_client_connected(&client);
                let msg = members[i % 2].try_recv().unwrap().msg;
                assert_eq!(
                    msg.topic.as_str(),
                    format!("$SYS/brokers/{}/clients/client-{i}/connected", client.node)
                );
                assert!(members.iter().all(mpsc::Receiver::is_empty));
            }
            assert!(wildcard.try_recv().is_err());
        }
    }
}
