//! MQTT-SN v1.2 datagram dispatch and session command handlers.

use super::{
    send_packet, MqttSnFlags, MqttSnGatewayCtx, MqttSnPacket, MqttSnQoS, MqttSnSession,
    OutboundQos2Phase, ReturnCode, TopicIdType, TopicSelector, MQTTSN_PROTOCOL_ID,
};
use crate::bridge::{now_epoch_ms, GatewayClientInfo, GatewayError, GatewayMessage};
use bytes::Bytes;
use relayx_proto::QoS;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

impl MqttSnGatewayCtx {
    pub(super) async fn handle_datagram(
        &self,
        pkt: MqttSnPacket,
        peer: SocketAddr,
    ) -> Result<(), GatewayError> {
        match pkt {
            MqttSnPacket::SearchGw { .. } => {
                self.send_packet(
                    peer,
                    &MqttSnPacket::GwInfo {
                        gw_id: self.config.gateway_id,
                        gw_addr: None,
                    },
                )
                .await
            }
            MqttSnPacket::Advertise { .. } | MqttSnPacket::GwInfo { .. } => Ok(()),
            MqttSnPacket::Connect {
                protocol_id,
                duration,
                client_id,
                ..
            } => {
                self.handle_connect(peer, protocol_id, duration, client_id)
                    .await
            }
            MqttSnPacket::Register {
                msg_id, topic_name, ..
            } => self.handle_register(peer, msg_id, &topic_name).await,
            MqttSnPacket::RegAck { .. } | MqttSnPacket::PubAck { .. } => {
                self.touch_session(peer);
                Ok(())
            }
            MqttSnPacket::PubRec { msg_id } => {
                if self.release_outbound(peer, msg_id) {
                    self.send_packet(peer, &MqttSnPacket::PubRel { msg_id })
                        .await?;
                }
                Ok(())
            }
            MqttSnPacket::PubComp { msg_id } => {
                if let Some(mut s) = self.sessions.get_mut(&peer) {
                    s.last_seen = Instant::now();
                    s.outbound_qos2.remove(&msg_id);
                }
                Ok(())
            }
            MqttSnPacket::Publish {
                flags,
                topic_id,
                msg_id,
                data,
            } => {
                self.handle_publish(peer, flags, topic_id, msg_id, data)
                    .await
            }
            MqttSnPacket::PubRel { msg_id } => {
                if let Some(mut s) = self.sessions.get_mut(&peer) {
                    s.last_seen = Instant::now();
                    s.inbound_qos2.remove(&msg_id);
                }
                self.send_packet(peer, &MqttSnPacket::PubComp { msg_id })
                    .await
            }
            MqttSnPacket::Subscribe {
                flags,
                msg_id,
                topic,
            } => self.handle_subscribe(peer, flags, msg_id, &topic).await,
            MqttSnPacket::Unsubscribe { msg_id, topic, .. } => {
                self.handle_unsubscribe(peer, msg_id, &topic).await
            }
            MqttSnPacket::PingReq { .. } => {
                self.touch_session(peer);
                self.send_packet(peer, &MqttSnPacket::PingResp).await
            }
            MqttSnPacket::Disconnect { .. } => {
                self.cleanup_session(peer);
                self.send_packet(peer, &MqttSnPacket::Disconnect { duration: None })
                    .await
            }
            MqttSnPacket::ConnAck { .. }
            | MqttSnPacket::SubAck { .. }
            | MqttSnPacket::UnsubAck { .. }
            | MqttSnPacket::PingResp => Ok(()),
        }
    }

    fn release_outbound(&self, peer: SocketAddr, msg_id: u16) -> bool {
        let Some(mut s) = self.sessions.get_mut(&peer) else {
            return false;
        };
        s.last_seen = Instant::now();
        let Some(phase) = s.outbound_qos2.get_mut(&msg_id) else {
            return false;
        };
        // A duplicate PUBREC retransmits PUBREL.
        *phase = OutboundQos2Phase::AwaitingPubComp;
        true
    }

    async fn handle_connect(
        &self,
        peer: SocketAddr,
        protocol_id: u8,
        duration: u16,
        client_id: String,
    ) -> Result<(), GatewayError> {
        if protocol_id != MQTTSN_PROTOCOL_ID || client_id.is_empty() {
            return self
                .send_packet(
                    peer,
                    &MqttSnPacket::ConnAck {
                        return_code: ReturnCode::RejectedNotSupported,
                    },
                )
                .await;
        }

        let br = self.bridge.upgrade()?;
        if !br.authenticate(&client_id, None, None, peer) {
            return self
                .send_packet(
                    peer,
                    &MqttSnPacket::ConnAck {
                        return_code: ReturnCode::RejectedNotSupported,
                    },
                )
                .await;
        }

        if let Some((_, old_peer)) = self.peer_by_client.remove(&client_id) {
            self.cleanup_session(old_peer);
        }
        if self.sessions.contains_key(&peer) {
            self.cleanup_session(peer);
        }

        if !self.guard.can_accept_session(self.sessions.len()) {
            return self
                .send_packet(
                    peer,
                    &MqttSnPacket::ConnAck {
                        return_code: ReturnCode::RejectedCongestion,
                    },
                )
                .await;
        }

        let info = GatewayClientInfo {
            client_id: client_id.clone(),
            protocol: "mqttsn".to_string(),
            peer_addr: peer,
            username: None,
            keepalive: duration,
            connected_at_ms: now_epoch_ms(),
        };
        br.register_client(info.clone())?;
        self.clients_registry.insert(client_id.clone(), info);

        let (tx, rx) = mpsc::channel::<GatewayMessage>(self.config.channel_capacity);
        let delivery_task = self.spawn_delivery_task(peer, rx);

        self.sessions.insert(
            peer,
            MqttSnSession {
                client_id: client_id.clone(),
                peer_addr: peer,
                keepalive_secs: duration,
                last_seen: Instant::now(),
                id_to_topic: HashMap::new(),
                topic_to_id: HashMap::new(),
                next_topic_id: 1,
                next_msg_id: 1,
                inbound_qos2: Default::default(),
                outbound_qos2: HashMap::new(),
                tx,
                delivery_task,
            },
        );
        self.peer_by_client.insert(client_id, peer);
        self.stats.on_connect();

        self.send_packet(
            peer,
            &MqttSnPacket::ConnAck {
                return_code: ReturnCode::Accepted,
            },
        )
        .await
    }

    fn spawn_delivery_task(
        &self,
        peer: SocketAddr,
        mut rx: mpsc::Receiver<GatewayMessage>,
    ) -> JoinHandle<()> {
        let sock_c = Arc::clone(&self.socket);
        let sessions_weak = Arc::downgrade(&self.sessions);
        let stats_c = Arc::clone(&self.stats);
        let predefined = self.config.predefined_topics.clone();

        tokio::spawn(async move {
            let pre_rev: HashMap<String, u16> = predefined
                .into_iter()
                .map(|(id, name)| (name, id))
                .collect();

            while let Some(msg) = rx.recv().await {
                let Some(sessions) = sessions_weak.upgrade() else {
                    break;
                };
                let prepared = sessions
                    .get_mut(&peer)
                    .and_then(|mut s| s.prepare_delivery(&msg, &pre_rev));
                let Some((topic_id_type, topic_id, register, pub_msg_id)) = prepared else {
                    stats_c.errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if let Some(msg_id) = register {
                    let reg = MqttSnPacket::Register {
                        topic_id,
                        msg_id,
                        topic_name: msg.topic.clone(),
                    };
                    let _ = send_packet(&sock_c, peer, &reg, &stats_c).await;
                }
                let pub_pkt = MqttSnPacket::Publish {
                    flags: MqttSnFlags {
                        dup: false,
                        qos: MqttSnQoS::from_mqtt_qos(msg.qos),
                        retain: msg.retain,
                        will: false,
                        clean_session: false,
                        topic_id_type,
                    },
                    topic_id,
                    msg_id: pub_msg_id,
                    data: msg.payload,
                };
                if send_packet(&sock_c, peer, &pub_pkt, &stats_c).await.is_ok() {
                    stats_c.messages_out.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats_c.errors.fetch_add(1, Ordering::Relaxed);
                    if let Some(mut s) = sessions.get_mut(&peer) {
                        s.outbound_qos2.remove(&pub_msg_id);
                    }
                }
            }
        })
    }

    async fn handle_register(
        &self,
        peer: SocketAddr,
        msg_id: u16,
        topic_name: &str,
    ) -> Result<(), GatewayError> {
        let assigned = self.sessions.get_mut(&peer).map(|mut s| {
            s.last_seen = Instant::now();
            s.register_topic(topic_name)
        });
        let (tid, rc) = match assigned {
            Some(Some(id)) => (id, ReturnCode::Accepted),
            Some(None) if relayx_proto::is_valid_topic_name(topic_name) => {
                (0, ReturnCode::RejectedCongestion)
            }
            Some(None) | None => (0, ReturnCode::RejectedInvalidTopicId),
        };
        self.send_packet(
            peer,
            &MqttSnPacket::RegAck {
                topic_id: tid,
                msg_id,
                return_code: rc,
            },
        )
        .await
    }

    async fn handle_publish(
        &self,
        peer: SocketAddr,
        flags: MqttSnFlags,
        topic_id: u16,
        msg_id: u16,
        data: Bytes,
    ) -> Result<(), GatewayError> {
        if flags.qos == MqttSnQoS::QoS2 {
            if msg_id == 0 {
                return Err(GatewayError::Protocol("zero QoS 2 message id".into()));
            }
            let duplicate = self
                .sessions
                .get(&peer)
                .is_some_and(|s| s.inbound_qos2.contains(&msg_id));
            if duplicate {
                self.touch_session(peer);
                return self
                    .send_packet(peer, &MqttSnPacket::PubRec { msg_id })
                    .await;
            }
        }
        let resolved: Option<(String, String)> = match flags.topic_id_type {
            TopicIdType::Short => {
                let bytes = topic_id.to_be_bytes();
                let topic = std::str::from_utf8(&bytes).ok().map(str::to_string);
                topic.zip(self.resolve_publish_client_id(peer, flags.qos))
            }
            TopicIdType::Predefined => {
                let topic = self.config.predefined_topics.get(&topic_id).cloned();
                topic.zip(self.resolve_publish_client_id(peer, flags.qos))
            }
            TopicIdType::Normal => self.sessions.get_mut(&peer).and_then(|mut s| {
                s.last_seen = Instant::now();
                s.id_to_topic
                    .get(&topic_id)
                    .cloned()
                    .map(|t| (t, s.client_id.clone()))
            }),
        };

        let rc = match resolved {
            Some((topic, client_id)) if relayx_proto::is_valid_topic_name(&topic) => {
                let br = self.bridge.upgrade()?;
                match br.publish(
                    &topic,
                    data,
                    flags.qos.to_mqtt_qos(),
                    flags.retain,
                    &client_id,
                ) {
                    Ok(()) => {
                        self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
                        ReturnCode::Accepted
                    }
                    Err(_) => ReturnCode::RejectedInvalidTopicId,
                }
            }
            _ => ReturnCode::RejectedInvalidTopicId,
        };

        match flags.qos {
            MqttSnQoS::QoS1 => {
                self.send_packet(
                    peer,
                    &MqttSnPacket::PubAck {
                        topic_id,
                        msg_id,
                        return_code: rc,
                    },
                )
                .await
            }
            MqttSnQoS::QoS2 => {
                // The datagram loop accounts errors, and serializes all inbound publishes.
                if rc != ReturnCode::Accepted {
                    return Err(GatewayError::Protocol("QoS 2 publish rejected".into()));
                }
                let Some(mut s) = self.sessions.get_mut(&peer) else {
                    return Err(GatewayError::Protocol("missing QoS 2 session".into()));
                };
                s.inbound_qos2.insert(msg_id);
                drop(s);
                self.send_packet(peer, &MqttSnPacket::PubRec { msg_id })
                    .await
            }
            MqttSnQoS::QoS0 | MqttSnQoS::QoSNeg1 => Ok(()),
        }
    }

    fn resolve_publish_client_id(&self, peer: SocketAddr, qos: MqttSnQoS) -> Option<String> {
        if let Some(mut s) = self.sessions.get_mut(&peer) {
            s.last_seen = Instant::now();
            Some(s.client_id.clone())
        } else if qos == MqttSnQoS::QoSNeg1 && self.config.enable_qos3 {
            Some(format!("mqttsn_qos3_{}", peer))
        } else {
            None
        }
    }

    async fn handle_subscribe(
        &self,
        peer: SocketAddr,
        flags: MqttSnFlags,
        msg_id: u16,
        topic: &TopicSelector,
    ) -> Result<(), GatewayError> {
        let sub_info = self.sessions.get_mut(&peer).and_then(|mut s| {
            s.last_seen = Instant::now();
            let resolved_topic = match topic {
                TopicSelector::Name(name) => Some((
                    name.clone(),
                    if name.contains('#') || name.contains('+') {
                        0
                    } else {
                        s.register_topic(name)?
                    },
                )),
                TopicSelector::Predefined(id) => self
                    .config
                    .predefined_topics
                    .get(id)
                    .cloned()
                    .map(|name| (name, *id)),
                TopicSelector::Short(b) => std::str::from_utf8(b)
                    .ok()
                    .map(|name| (name.to_string(), u16::from_be_bytes(*b))),
            };
            resolved_topic.map(|(filter, tid)| (s.client_id.clone(), s.tx.clone(), filter, tid))
        });

        let (tid, rc) = match sub_info {
            Some((client_id, tx, filter, tid)) => {
                let br = self.bridge.upgrade()?;
                let mqtt_qos = flags.qos.to_mqtt_qos();
                match br.subscribe(&filter, mqtt_qos, &client_id, tx.clone()) {
                    Ok(()) => {
                        for ret in br.match_retained(&filter) {
                            let _ = tx.try_send(ret);
                        }
                        (tid, ReturnCode::Accepted)
                    }
                    Err(_) => (0, ReturnCode::RejectedInvalidTopicId),
                }
            }
            None => (0, ReturnCode::RejectedInvalidTopicId),
        };

        self.send_packet(
            peer,
            &MqttSnPacket::SubAck {
                flags: MqttSnFlags {
                    qos: flags.qos,
                    ..Default::default()
                },
                topic_id: tid,
                msg_id,
                return_code: rc,
            },
        )
        .await
    }

    async fn handle_unsubscribe(
        &self,
        peer: SocketAddr,
        msg_id: u16,
        topic: &TopicSelector,
    ) -> Result<(), GatewayError> {
        let unsub_info = self.sessions.get_mut(&peer).and_then(|mut s| {
            s.last_seen = Instant::now();
            let filter = match topic {
                TopicSelector::Name(name) => Some(name.clone()),
                TopicSelector::Predefined(id) => self.config.predefined_topics.get(id).cloned(),
                TopicSelector::Short(b) => std::str::from_utf8(b).ok().map(str::to_string),
            };
            filter.map(|f| (s.client_id.clone(), f))
        });

        if let Some((client_id, filter)) = unsub_info {
            if let Ok(br) = self.bridge.upgrade() {
                let _ = br.unsubscribe(&filter, &client_id);
            }
        }

        self.send_packet(peer, &MqttSnPacket::UnsubAck { msg_id })
            .await
    }
}

impl MqttSnSession {
    fn prepare_delivery(
        &mut self,
        msg: &GatewayMessage,
        predefined: &HashMap<String, u16>,
    ) -> Option<(TopicIdType, u16, Option<u16>, u16)> {
        let (kind, tid, register) = if let Some(&id) = predefined.get(&msg.topic) {
            (TopicIdType::Predefined, id, None)
        } else if msg.topic.len() == 2 {
            let b = msg.topic.as_bytes();
            (TopicIdType::Short, u16::from_be_bytes([b[0], b[1]]), None)
        } else if let Some(&id) = self.topic_to_id.get(&msg.topic) {
            (TopicIdType::Normal, id, None)
        } else {
            let reg = self.allocate_id()?;
            (
                TopicIdType::Normal,
                self.register_topic(&msg.topic)?,
                Some(reg),
            )
        };
        let id = if msg.qos == QoS::AtMostOnce {
            0
        } else {
            self.allocate_id()?
        };
        if msg.qos == QoS::ExactlyOnce {
            self.outbound_qos2
                .insert(id, OutboundQos2Phase::AwaitingPubRec);
        }
        Some((kind, tid, register, id))
    }
}
