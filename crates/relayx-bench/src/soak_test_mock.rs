//! Minimal in-process MQTT 5.0 broker and `/api/v5/status` HTTP mock server for soak tests.

use bytes::BytesMut;
use parking_lot::Mutex;
use relayx_proto::{
    decode_packet, encode_packet, encode_publish_frame, ConnAckPacket, DecodeOptions, Packet,
    ProtocolVersion, PubAckPacket, PublishFrame, PublishPacket, QoS, ReasonCode, SubAckPacket,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

struct MockSubEntry {
    filter: String,
    qos: QoS,
    tx: mpsc::UnboundedSender<(String, Vec<u8>, QoS)>,
}

struct MockBrokerState {
    next_id: AtomicU64,
    subs: Mutex<HashMap<u64, Vec<MockSubEntry>>>,
}

/// Spawn a loopback mock MQTT 5.0 broker supporting exact, `+`, and `#` subscriptions + QoS 0/1.
pub(crate) async fn spawn_mock_mqtt5_broker() -> (SocketAddr, watch::Sender<bool>) {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("failed to bind mock mqtt broker: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("mock broker local_addr failed: {e}"),
    };
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let broker = Arc::new(MockBrokerState {
        next_id: AtomicU64::new(1),
        subs: Mutex::new(HashMap::new()),
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let b = Arc::clone(&broker);
                        tokio::spawn(handle_mock_client(stream, b));
                    }
                }
            }
        }
    });
    (addr, stop_tx)
}

async fn handle_mock_client(mut stream: TcpStream, broker: Arc<MockBrokerState>) {
    let _ = stream.set_nodelay(true);
    let client_id = broker.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<(String, Vec<u8>, QoS)>();
    let mut rbuf = BytesMut::with_capacity(4096);
    let mut wbuf = BytesMut::with_capacity(4096);
    let mut opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    let mut next_pid: u16 = 1;

    loop {
        tokio::select! {
            biased;
            res = stream.read_buf(&mut rbuf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if !process_mock_inbound(&mut rbuf, &mut wbuf, &mut opts, client_id, &tx, &broker) {
                            break;
                        }
                        if !wbuf.is_empty() && stream.write_all(&wbuf).await.is_err() {
                            break;
                        }
                        wbuf.clear();
                    }
                }
            }
            Some((topic, payload, qos)) = rx.recv() => {
                let pid = if qos == QoS::AtLeastOnce {
                    let id = next_pid;
                    next_pid = if id == u16::MAX { 1 } else { id + 1 };
                    Some(id)
                } else {
                    None
                };
                encode_publish_frame(
                    PublishFrame {
                        dup: false,
                        qos,
                        retain: false,
                        topic: &topic,
                        packet_id: pid,
                        payload: &payload,
                        properties: None,
                    },
                    opts.protocol_version,
                    &mut wbuf,
                );
                if stream.write_all(&wbuf).await.is_err() {
                    break;
                }
                wbuf.clear();
            }
        }
    }
    broker.subs.lock().remove(&client_id);
}

fn process_mock_inbound(
    rbuf: &mut BytesMut,
    wbuf: &mut BytesMut,
    opts: &mut DecodeOptions,
    client_id: u64,
    tx: &mpsc::UnboundedSender<(String, Vec<u8>, QoS)>,
    broker: &MockBrokerState,
) -> bool {
    while let Ok(Some(pkt)) = decode_packet(rbuf, *opts) {
        match pkt {
            Packet::Connect(c) => {
                opts.protocol_version = c.protocol_version;
                encode_packet(
                    &Packet::ConnAck(ConnAckPacket {
                        session_present: false,
                        reason_code: ReasonCode::Success,
                        properties: None,
                    }),
                    opts.protocol_version,
                    wbuf,
                );
            }
            Packet::Subscribe(sub) => {
                let mut codes = Vec::with_capacity(sub.filters.len());
                let mut guard = broker.subs.lock();
                let list = guard.entry(client_id).or_default();
                for (filter, sub_opts) in sub.filters {
                    list.push(MockSubEntry {
                        filter: filter.to_string(),
                        qos: sub_opts.qos,
                        tx: tx.clone(),
                    });
                    codes.push(if sub_opts.qos == QoS::AtLeastOnce {
                        ReasonCode::GrantedQoS1
                    } else {
                        ReasonCode::Success
                    });
                }
                drop(guard);
                encode_packet(
                    &Packet::SubAck(SubAckPacket {
                        packet_id: sub.packet_id,
                        return_codes: codes,
                        properties: None,
                    }),
                    opts.protocol_version,
                    wbuf,
                );
            }
            Packet::Publish(p) => {
                route_mock_publish(&p, broker);
                if p.qos == QoS::AtLeastOnce {
                    if let Some(pid) = p.packet_id {
                        encode_packet(
                            &Packet::PubAck(PubAckPacket {
                                packet_id: pid,
                                reason_code: ReasonCode::Success,
                                properties: None,
                            }),
                            opts.protocol_version,
                            wbuf,
                        );
                    }
                }
            }
            Packet::PingReq => encode_packet(&Packet::PingResp, opts.protocol_version, wbuf),
            Packet::Disconnect(_) => return false,
            _ => {}
        }
    }
    true
}

fn route_mock_publish(p: &PublishPacket, broker: &MockBrokerState) {
    let topic = p.topic.as_ref();
    let payload = p.payload.to_vec();
    let guard = broker.subs.lock();
    for entries in guard.values() {
        for sub in entries {
            if topic_matches(&sub.filter, topic) {
                let deliver_qos = if p.qos == QoS::AtLeastOnce && sub.qos == QoS::AtLeastOnce {
                    QoS::AtLeastOnce
                } else {
                    QoS::AtMostOnce
                };
                let _ = sub
                    .tx
                    .send((topic.to_string(), payload.clone(), deliver_qos));
            }
        }
    }
}

fn topic_matches(filter: &str, topic: &str) -> bool {
    let f_parts: Vec<&str> = filter.split('/').collect();
    let t_parts: Vec<&str> = topic.split('/').collect();
    for (idx, f_seg) in f_parts.iter().enumerate() {
        if *f_seg == "#" {
            return true;
        }
        let Some(t_seg) = t_parts.get(idx) else {
            return false;
        };
        if *f_seg != "+" && *f_seg != *t_seg {
            return false;
        }
    }
    f_parts.len() == t_parts.len()
}

/// Spawn a loopback HTTP `/api/v5/status` mock server returning each RSS value in `rss_series`.
pub(crate) async fn spawn_mock_status_server(
    rss_series: Vec<f64>,
) -> (String, watch::Sender<bool>) {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("failed to bind mock status server: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("mock status local_addr failed: {e}"),
    };
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let idx = Arc::new(AtomicUsize::new(0));
    let series = Arc::new(rss_series);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    if let Ok((mut sock, _)) = accepted {
                        let i = idx.fetch_add(1, Ordering::Relaxed);
                        let rss = series[i.min(series.len().saturating_sub(1))];
                        let mut buf = [0u8; 512];
                        let _ = sock.read(&mut buf).await;
                        let body = format!("{{\"ready\":true,\"status\":\"running\",\"rss_mb\":{rss:.2}}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                }
            }
        }
    });
    (format!("http://{addr}/api/v5/status"), stop_tx)
}
