//! OMA LwM2M 1.0 / 1.1 registration, downlink command translation, and uplink MQTT publication.

use super::{
    format_coap_code, is_valid_endpoint_name, parse_core_links, send_lwm2m, LwM2mGatewayCtx,
    LwM2mSession, PendingCommand,
};
use crate::bridge::{now_epoch_ms, GatewayClientInfo, GatewayError, GatewayMessage};
use crate::coap::{code, encode_uint, opt, CoapOption, CoapPacket, CoapType};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use relayx_proto::QoS;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

struct RegisterParams {
    ep: String,
    lifetime: u64,
    lwm2m_ver: String,
    binding: String,
}

fn parse_register_params(
    pkt: &CoapPacket,
    default_lifetime: u64,
    min_lt: u64,
    max_lt: u64,
) -> Result<RegisterParams, &'static [u8]> {
    let mut ep: Option<String> = None;
    let mut lt: u64 = default_lifetime;
    let mut lwm2m_ver = "1.1".to_string();
    let mut binding = "U".to_string();

    for (k, v) in pkt.uri_queries() {
        match k.as_str() {
            "ep" if !v.is_empty() => ep = Some(v),
            "lt" => {
                if let Ok(parsed) = v.parse::<u64>() {
                    lt = parsed;
                }
            }
            "lwm2m" if !v.is_empty() => lwm2m_ver = v,
            "b" if !v.is_empty() => binding = v,
            _ => {}
        }
    }

    let Some(ep) = ep else {
        return Err(b"missing ep");
    };
    if !is_valid_endpoint_name(&ep) {
        return Err(b"invalid ep");
    }
    Ok(RegisterParams {
        ep,
        lifetime: lt.clamp(min_lt.max(1), max_lt.max(1)),
        lwm2m_ver,
        binding,
    })
}

impl LwM2mGatewayCtx {
    pub(super) async fn handle_register(
        &self,
        pkt: &CoapPacket,
        peer: SocketAddr,
        reply_type: CoapType,
    ) -> Result<(), GatewayError> {
        let params = match parse_register_params(
            pkt,
            self.config.default_lifetime_secs,
            self.config.lifetime_min_secs,
            self.config.lifetime_max_secs,
        ) {
            Ok(p) => p,
            Err(reason) => {
                let resp = pkt.reply(reply_type, code::BAD_REQUEST, Bytes::from_static(reason));
                return self.send(peer, &resp).await;
            }
        };

        let br = self.bridge.upgrade()?;
        if !br.authenticate(&params.ep, None, None, peer) {
            let resp = pkt.reply(reply_type, code::UNAUTHORIZED, Bytes::new());
            return self.send(peer, &resp).await;
        }

        // Registration requests are serialized by the UDP receive loop.
        let loc_id = loop {
            let mut buf = [0u8; 16];
            if let Err(err) = getrandom::getrandom(&mut buf) {
                tracing::error!(%err, "LwM2M location generation failed");
                let resp = pkt.reply(reply_type, code::INTERNAL_SERVER_ERROR, Bytes::new());
                return self.send(peer, &resp).await;
            }
            let id = hex::encode(buf);
            if !self.ep_by_loc.contains_key(&id) {
                break id;
            }
        };
        if self.sessions_by_ep.contains_key(&params.ep) {
            self.cleanup_endpoint(&params.ep);
        } else if !self.guard.can_accept_session(self.sessions_by_ep.len()) {
            let resp = pkt.reply(
                reply_type,
                code::INTERNAL_SERVER_ERROR,
                Bytes::from_static(b"session limit reached"),
            );
            return self.send(peer, &resp).await;
        }

        let objects = parse_core_links(&pkt.payload);
        self.install_endpoint_session(&br, peer, &params, &loc_id, &objects)?;

        let mut resp = pkt.reply(reply_type, code::CREATED, Bytes::new());
        resp.options.push(CoapOption {
            number: opt::LOCATION_PATH,
            value: Bytes::from_static(b"rd"),
        });
        resp.options.push(CoapOption {
            number: opt::LOCATION_PATH,
            value: Bytes::from(loc_id.clone().into_bytes()),
        });
        self.send(peer, &resp).await?;

        self.publish_register_event(&br, &params, &loc_id, &objects);
        Ok(())
    }

    fn install_endpoint_session(
        &self,
        br: &Arc<dyn crate::bridge::GatewayBridge>,
        peer: SocketAddr,
        params: &RegisterParams,
        loc_id: &str,
        objects: &[String],
    ) -> Result<(), GatewayError> {
        let info = GatewayClientInfo {
            client_id: params.ep.clone(),
            protocol: "lwm2m".to_string(),
            peer_addr: peer,
            username: None,
            keepalive: params.lifetime.min(u16::MAX as u64) as u16,
            connected_at_ms: now_epoch_ms(),
        };
        br.register_client(info.clone())?;
        self.clients_registry.insert(params.ep.clone(), info);

        let (tx, rx) = mpsc::channel::<GatewayMessage>(self.config.channel_capacity);
        let dn_filter = format!("{}{}/dn/#", self.config.mountpoint, params.ep);
        br.subscribe(&dn_filter, QoS::AtMostOnce, &params.ep, tx)?;

        let downlink_task = self.spawn_downlink_task(params.ep.clone(), rx);
        self.sessions_by_ep.insert(
            params.ep.clone(),
            LwM2mSession {
                location: loc_id.to_string(),
                peer_addr: peer,
                lifetime_secs: params.lifetime,
                lwm2m_version: params.lwm2m_ver.clone(),
                binding: params.binding.clone(),
                objects: objects.to_vec(),
                last_seen: Instant::now(),
                downlink_task,
            },
        );
        self.ep_by_loc.insert(loc_id.to_string(), params.ep.clone());
        self.ep_by_peer.insert(peer, params.ep.clone());
        self.stats.on_connect();
        Ok(())
    }

    fn publish_register_event(
        &self,
        br: &Arc<dyn crate::bridge::GatewayBridge>,
        params: &RegisterParams,
        loc_id: &str,
        objects: &[String],
    ) {
        let reg_topic = format!("{}{}/up/register", self.config.mountpoint, params.ep);
        let reg_payload = json!({
            "event": "register",
            "ep": params.ep,
            "location": format!("/rd/{}", loc_id),
            "lifetime": params.lifetime,
            "lwm2m": params.lwm2m_ver,
            "binding": params.binding,
            "objects": objects,
        });
        if br
            .publish(
                &reg_topic,
                Bytes::from(reg_payload.to_string().into_bytes()),
                QoS::AtMostOnce,
                false,
                &params.ep,
            )
            .is_ok()
        {
            self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn spawn_downlink_task(
        &self,
        ep: String,
        mut rx: mpsc::Receiver<GatewayMessage>,
    ) -> JoinHandle<()> {
        let sock_c = Arc::clone(&self.socket);
        let stats_c = Arc::clone(&self.stats);
        let sessions_weak = Arc::downgrade(&self.sessions_by_ep);
        let pending_mid_c = Arc::clone(&self.pending_by_mid);
        let pending_tok_c = Arc::clone(&self.pending_by_tok);
        let active_observes = Arc::clone(&self.active_observes);
        let mid_gen = Arc::clone(&self.next_mid);
        let tok_gen = Arc::clone(&self.next_tok);

        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                let Some((mut coap_req, mut pending)) =
                    build_downlink_coap_request(&ep, &msg, &mid_gen, &tok_gen)
                else {
                    continue;
                };
                let Some(sessions) = sessions_weak.upgrade() else {
                    break;
                };
                let current_peer = {
                    // Keep the session pinned until both indexes are installed, so
                    // endpoint cleanup cannot race a late insertion.
                    let Some(session) = sessions.get(&ep) else {
                        break;
                    };
                    let peer = session.peer_addr;
                    let retired = match pending.msg_type.as_str() {
                        "observe" => {
                            active_observes.insert(pending.observe_key(), pending.token.clone())
                        }
                        "cancel-observe" | "cancel_observe" => active_observes
                            .remove(&pending.observe_key())
                            .map(|(_, token)| token),
                        _ => None,
                    };
                    if let Some(token) = retired {
                        if let Some((_, old)) = pending_tok_c.remove(&(peer, token.clone())) {
                            pending_mid_c
                                .remove_if(&(peer, old.message_id), |_, cmd| cmd.token == token);
                        }
                        if !pending.is_observe {
                            coap_req.token = token.clone();
                            pending.token = token;
                        }
                    }
                    pending_mid_c.insert((peer, coap_req.message_id), pending.clone());
                    pending_tok_c.insert((peer, pending.token.clone()), pending);
                    peer
                };
                if send_lwm2m(&sock_c, current_peer, &coap_req, &stats_c)
                    .await
                    .is_ok()
                {
                    stats_c.messages_out.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
    }

    pub(super) async fn handle_update(
        &self,
        pkt: &CoapPacket,
        peer: SocketAddr,
        reply_type: CoapType,
        loc_id: &str,
    ) -> Result<(), GatewayError> {
        let Some(ep) = self.ep_by_loc.get(loc_id).map(|e| e.value().clone()) else {
            let resp = pkt.reply(reply_type, code::NOT_FOUND, Bytes::new());
            return self.send(peer, &resp).await;
        };

        let migrating = self
            .sessions_by_ep
            .get(&ep)
            .is_some_and(|session| session.peer_addr != peer);
        if migrating && !self.bridge.upgrade()?.authenticate(&ep, None, None, peer) {
            let resp = pkt.reply(reply_type, code::UNAUTHORIZED, Bytes::new());
            return self.send(peer, &resp).await;
        }
        let new_lt = pkt
            .uri_queries()
            .into_iter()
            .find(|(k, _)| k == "lt")
            .and_then(|(_, v)| v.parse::<u64>().ok())
            .map(|v| {
                v.clamp(
                    self.config.lifetime_min_secs.max(1),
                    self.config.lifetime_max_secs.max(1),
                )
            });
        let new_objects = (!pkt.payload.is_empty()).then(|| parse_core_links(&pkt.payload));

        let updated_info = self.sessions_by_ep.get_mut(&ep).map(|mut sess| {
            self.refresh_session(&mut sess, &ep, peer);
            if let Some(lt) = new_lt {
                sess.lifetime_secs = lt;
            }
            if let Some(objs) = new_objects {
                sess.objects = objs;
            }
            (
                sess.lifetime_secs,
                sess.lwm2m_version.clone(),
                sess.binding.clone(),
                sess.objects.clone(),
            )
        });

        let Some((lt, ver, binding, objs)) = updated_info else {
            let resp = pkt.reply(reply_type, code::NOT_FOUND, Bytes::new());
            return self.send(peer, &resp).await;
        };

        let resp = pkt.reply(reply_type, code::CHANGED, Bytes::new());
        self.send(peer, &resp).await?;

        if let Ok(br) = self.bridge.upgrade() {
            let upd_topic = format!("{}{}/up/update", self.config.mountpoint, ep);
            let upd_payload = json!({
                "event": "update",
                "ep": ep,
                "location": format!("/rd/{}", loc_id),
                "lifetime": lt,
                "lwm2m": ver,
                "binding": binding,
                "objects": objs,
            });
            if br
                .publish(
                    &upd_topic,
                    Bytes::from(upd_payload.to_string().into_bytes()),
                    QoS::AtMostOnce,
                    false,
                    &ep,
                )
                .is_ok()
            {
                self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    pub(super) async fn handle_deregister(
        &self,
        pkt: &CoapPacket,
        peer: SocketAddr,
        reply_type: CoapType,
        loc_id: &str,
    ) -> Result<(), GatewayError> {
        let Some(ep) = self.ep_by_loc.get(loc_id).map(|e| e.value().clone()) else {
            let resp = pkt.reply(reply_type, code::NOT_FOUND, Bytes::new());
            return self.send(peer, &resp).await;
        };

        if !self
            .sessions_by_ep
            .get(&ep)
            .is_some_and(|session| session.peer_addr == peer)
        {
            let resp = pkt.reply(reply_type, code::UNAUTHORIZED, Bytes::new());
            return self.send(peer, &resp).await;
        }

        if let Ok(br) = self.bridge.upgrade() {
            let dereg_topic = format!("{}{}/up/deregister", self.config.mountpoint, ep);
            let payload =
                json!({ "event": "deregister", "ep": ep, "location": format!("/rd/{}", loc_id) });
            let _ = br.publish(
                &dereg_topic,
                Bytes::from(payload.to_string().into_bytes()),
                QoS::AtMostOnce,
                false,
                &ep,
            );
        }

        self.cleanup_endpoint(&ep);
        let resp = pkt.reply(reply_type, code::DELETED, Bytes::new());
        self.send(peer, &resp).await
    }

    pub(super) fn publish_uplink_response(
        &self,
        cmd: &PendingCommand,
        pkt: &CoapPacket,
    ) -> Result<(), GatewayError> {
        let br = self.bridge.upgrade()?;
        let obs_seq = pkt.observe_value();
        let is_notify =
            obs_seq.is_some() && (obs_seq != Some(0) || pkt.msg_type != CoapType::Acknowledgement);

        let topic = if is_notify {
            format!("{}{}/up/notify", self.config.mountpoint, cmd.ep)
        } else {
            format!("{}{}/up/resp", self.config.mountpoint, cmd.ep)
        };

        let text_val = std::str::from_utf8(&pkt.payload).ok();
        let mut data_map = serde_json::Map::new();
        data_map.insert("path".into(), json!(cmd.path));
        data_map.insert("code".into(), json!(format_coap_code(pkt.code)));
        data_map.insert("code_raw".into(), json!(pkt.code));
        if let Some(seq) = obs_seq {
            data_map.insert("observe".into(), json!(seq));
        }
        if let Some(s) = text_val {
            data_map.insert("value".into(), json!(s));
        }
        data_map.insert("payload_b64".into(), json!(BASE64.encode(&pkt.payload)));

        let body = json!({
            "reqID": cmd.req_id,
            "msgType": if is_notify { "notify" } else { cmd.msg_type.as_str() },
            "ep": cmd.ep,
            "data": Value::Object(data_map),
        });

        br.publish(
            &topic,
            Bytes::from(body.to_string().into_bytes()),
            QoS::AtMostOnce,
            false,
            &cmd.ep,
        )?;
        self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn publish_unsolicited_notify(
        &self,
        ep: &str,
        pkt: &CoapPacket,
    ) -> Result<(), GatewayError> {
        let br = self.bridge.upgrade()?;
        let topic = format!("{}{}/up/notify", self.config.mountpoint, ep);
        let path = format!("/{}", pkt.uri_path_segments().join("/"));
        let text_val = std::str::from_utf8(&pkt.payload).ok();
        let body = json!({
            "msgType": "notify",
            "ep": ep,
            "data": {
                "path": path,
                "code": format_coap_code(pkt.code),
                "observe": pkt.observe_value(),
                "value": text_val,
                "payload_b64": BASE64.encode(&pkt.payload),
            }
        });
        br.publish(
            &topic,
            Bytes::from(body.to_string().into_bytes()),
            QoS::AtMostOnce,
            false,
            ep,
        )?;
        self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn refresh_ep_liveness(&self, ep: &str, peer: SocketAddr) {
        if let Some(mut sess) = self.sessions_by_ep.get_mut(ep) {
            if sess.peer_addr == peer {
                sess.last_seen = Instant::now();
            }
        }
    }

    fn refresh_session(&self, session: &mut LwM2mSession, ep: &str, peer: SocketAddr) {
        session.last_seen = Instant::now();
        let old = session.peer_addr;
        if old == peer {
            return;
        }
        session.peer_addr = peer;
        if let Some(mut info) = self.clients_registry.get_mut(ep) {
            info.peer_addr = peer;
        }
        self.ep_by_peer.remove(&old);
        self.ep_by_peer.insert(peer, ep.to_owned());
        // A registration update can rebind the UDP address without ending
        // observations. Move their correlations before the next downlink.
        for active in self.active_observes.iter().filter(|e| e.key().0 == ep) {
            let token = active.value();
            if let Some((_, cmd)) = self.pending_by_tok.remove(&(old, token.clone())) {
                let mid = cmd.message_id;
                if let Some((_, pending)) = self
                    .pending_by_mid
                    .remove_if(&(old, mid), |_, p| p.token == token)
                {
                    self.pending_by_mid.insert((peer, mid), pending);
                }
                self.pending_by_tok.insert((peer, token.clone()), cmd);
            }
        }
    }
}

fn build_downlink_coap_request(
    ep: &str,
    msg: &GatewayMessage,
    next_mid: &AtomicU16,
    next_tok: &AtomicU64,
) -> Option<(CoapPacket, PendingCommand)> {
    let val: Value = serde_json::from_slice(&msg.payload).ok()?;

    let msg_type = val
        .get("msgType")
        .or_else(|| val.get("msg_type"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| msg.topic.rsplit('/').next().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_else(|| "read".to_string());

    let req_id = val
        .get("reqID")
        .or_else(|| val.get("req_id"))
        .cloned()
        .unwrap_or_else(|| json!(0));

    let data_obj = val.get("data").unwrap_or(&val);
    let path = data_obj
        .get("path")
        .or_else(|| val.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("/")
        .to_string();

    let payload_bytes = match data_obj.get("value").or_else(|| val.get("value")) {
        Some(Value::String(s)) => Bytes::from(s.clone().into_bytes()),
        Some(Value::Null) | None => Bytes::new(),
        Some(other) => Bytes::from(other.to_string().into_bytes()),
    };

    let (coap_code, observe_opt, is_observe) = match msg_type.as_str() {
        "read" | "discover" => (code::GET, None, false),
        "write" => (code::PUT, None, false),
        "execute" => (code::POST, None, false),
        "delete" => (code::DELETE, None, false),
        "observe" => (code::GET, Some(0u32), true),
        "cancel-observe" | "cancel_observe" => (code::GET, Some(1u32), false),
        _ => return None,
    };

    let mut options = Vec::new();
    if let Some(obs_val) = observe_opt {
        options.push(CoapOption {
            number: opt::OBSERVE,
            value: encode_uint(obs_val),
        });
    }
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        options.push(CoapOption {
            number: opt::URI_PATH,
            value: Bytes::from(seg.as_bytes().to_vec()),
        });
    }

    let mid = next_mid.fetch_add(1, Ordering::Relaxed);
    let tok_num = next_tok.fetch_add(1, Ordering::Relaxed);
    let tok_bytes = Bytes::copy_from_slice(&(tok_num as u32).to_be_bytes());

    let pkt = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: coap_code,
        message_id: mid,
        token: tok_bytes.clone(),
        options,
        payload: payload_bytes,
    };

    let pending = PendingCommand {
        ep: ep.to_string(),
        req_id,
        msg_type,
        path,
        token: tok_bytes,
        is_observe,
        message_id: mid,
        created_at: Instant::now(),
    };

    Some((pkt, pending))
}
