#![cfg(feature = "otel")]

//! Integration Test: OpenTelemetry OTLP/HTTP trace + metrics export, real span durations,
//! and bidirectional W3C `traceparent` + `tracestate` propagation over MQTT 5.0 `User-Property`.

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use relayx_core::connection::{bind_addr, serve};
use relayx_core::otel::{extract_from_user_properties, extract_tracestate};
use relayx_core::{Broker, BrokerConfig, OtelConfig};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    PublishPacket, PublishProperties, QoS, SubOptions, SubscribePacket,
};
use relayx_storage::StoredRule;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct CapturedRequest {
    path: String,
    headers: HashMap<String, String>,
    body: serde_json::Value,
}

async fn spawn_mock_otlp_collector() -> (SocketAddr, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock OTLP");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_c = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let captured_req = Arc::clone(&captured_c);
            tokio::spawn(async move {
                if let Some(req) = read_http_json_request(&mut stream).await {
                    captured_req.lock().push(req);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    (addr, captured)
}

async fn read_http_json_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
    let mut raw = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let path = req_line.split_whitespace().nth(1)?.to_string();
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while raw.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let body_slice = &raw[header_end..raw.len().min(header_end + content_length)];
    let body: serde_json::Value = serde_json::from_slice(body_slice).ok()?;
    Some(CapturedRequest {
        path,
        headers,
        body,
    })
}

struct MqttV5Client {
    stream: TcpStream,
    rbuf: BytesMut,
}

impl MqttV5Client {
    async fn connect(addr: SocketAddr, client_id: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let mut wbuf = BytesMut::new();
        encode_packet(
            &Packet::Connect(ConnectPacket {
                protocol_version: ProtocolVersion::V5,
                clean_start: true,
                keep_alive: 60,
                client_id: MqttStr::from(client_id),
                username: None,
                password: None,
                will: None,
                properties: None,
            }),
            ProtocolVersion::V5,
            &mut wbuf,
        );
        stream.write_all(&wbuf).await.expect("write CONNECT");
        let mut cli = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
        };
        assert!(matches!(
            cli.recv(Duration::from_secs(2)).await,
            Some(Packet::ConnAck(_))
        ));
        cli
    }

    async fn send(&mut self, pkt: Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(&pkt, ProtocolVersion::V5, &mut wbuf);
        self.stream.write_all(&wbuf).await.expect("write packet");
    }

    async fn recv(&mut self, dur: Duration) -> Option<Packet> {
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 1024 * 1024,
        };
        tokio::time::timeout(dur, async {
            loop {
                if let Some(pkt) = decode_packet(&mut self.rbuf, opts).expect("decode") {
                    return Some(pkt);
                }
                let n = self.stream.read_buf(&mut self.rbuf).await.unwrap_or(0);
                if n == 0 {
                    return None;
                }
            }
        })
        .await
        .unwrap_or(None)
    }
}

#[tokio::test]
async fn test_otel_otlp_mqtt5_traceparent_propagation_and_metrics_end_to_end() {
    let (collector_addr, captured) = spawn_mock_otlp_collector().await;
    let listener = bind_addr("127.0.0.1:0", 128).expect("bind mqtt");
    let mqtt_addr = listener.local_addr().expect("mqtt addr");

    let broker = start_otel_test_broker(collector_addr, mqtt_addr);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });

    let mut sub = MqttV5Client::connect(mqtt_addr, "otel-sub").await;
    sub.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(
            MqttStr::from("otel/telemetry"),
            SubOptions {
                qos: QoS::AtLeastOnce,
                ..Default::default()
            },
        )],
        properties: None,
    }))
    .await;
    assert!(matches!(
        sub.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));

    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent_span_id = "00f067aa0ba902b7";
    let traceparent = format!("00-{}-{}-01", trace_id, parent_span_id);
    let tracestate = "congo=t61rcWkgMzE";

    let mut pubc = MqttV5Client::connect(mqtt_addr, "otel-pub").await;
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("otel/telemetry"),
        packet_id: Some(7),
        payload: Bytes::from_static(br#"{"temp":22.5}"#),
        properties: Some(Box::new(PublishProperties {
            user_properties: vec![
                (MqttStr::from("traceparent"), MqttStr::from(traceparent)),
                (MqttStr::from("tracestate"), MqttStr::from(tracestate)),
            ],
            ..Default::default()
        })),
    }))
    .await;
    assert!(matches!(
        pubc.recv(Duration::from_secs(2)).await,
        Some(Packet::PubAck(_))
    ));
    let delivered = match sub.recv(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => p,
        other => panic!("expected delivered PUBLISH, got {:?}", other),
    };
    let out_props = &delivered
        .properties
        .as_deref()
        .expect("outbound MQTT 5.0 properties")
        .user_properties;
    let out_tp = extract_from_user_properties(out_props)
        .expect("outbound PUBLISH must propagate W3C traceparent");
    assert_eq!(out_tp.trace_id_hex(), trace_id);
    assert_ne!(out_tp.parent_id_hex(), parent_span_id);
    assert_eq!(
        extract_tracestate(out_props).as_deref(),
        Some(tracestate),
        "outbound PUBLISH must preserve W3C tracestate"
    );

    let (exported_spans, exported_metrics, saw_custom_header) =
        wait_for_otlp_exports(&captured).await;
    assert!(saw_custom_header, "custom OTLP header must be transmitted");
    verify_otlp_exports(
        &broker,
        &exported_spans,
        &exported_metrics,
        trace_id,
        parent_span_id,
        &out_tp.parent_id_hex(),
    );

    let _ = shutdown_tx.send(true);
}

fn start_otel_test_broker(collector_addr: SocketAddr, mqtt_addr: SocketAddr) -> Arc<Broker> {
    let mut headers = HashMap::new();
    headers.insert("x-otlp-token".to_string(), "phase5-secret".to_string());
    let cfg = BrokerConfig {
        listen_addr: mqtt_addr.to_string(),
        otel: OtelConfig {
            enabled: true,
            service_name: "relayx-e2e".to_string(),
            endpoint: format!("http://{}/v1/traces", collector_addr),
            headers,
            sample_ratio: 1.0,
            batch_size: 2,
            flush_interval_ms: 40,
            max_queue_size: 256,
            export_timeout_secs: 3,
            metrics_enabled: true,
            metrics_endpoint: None,
            metrics_interval_ms: 60,
        },
        ..BrokerConfig::default()
    };
    let broker = Broker::try_new(cfg).expect("broker init");
    broker
        .rules
        .create_or_update_rule(StoredRule {
            id: "otel-rule".to_string(),
            name: "otel-rule".to_string(),
            sql: "SELECT payload FROM \"otel/#\"".to_string(),
            actions: vec![],
            enable: true,
            description: "otel rule eval span test".to_string(),
        })
        .expect("create rule");
    broker
}

async fn wait_for_otlp_exports(
    captured: &Arc<Mutex<Vec<CapturedRequest>>>,
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>, bool) {
    let mut exported_spans = Vec::new();
    let mut exported_metrics = Vec::new();
    let mut saw_custom_header = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let guard = captured.lock();
        exported_spans.clear();
        exported_metrics.clear();
        for req in guard.iter() {
            if req.headers.get("x-otlp-token").map(String::as_str) == Some("phase5-secret") {
                saw_custom_header = true;
            }
            if req.path == "/v1/traces" {
                if let Some(spans) =
                    req.body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array()
                {
                    exported_spans.extend(spans.iter().cloned());
                }
            } else if req.path == "/v1/metrics" {
                if let Some(ms) =
                    req.body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array()
                {
                    exported_metrics.extend(ms.iter().cloned());
                }
            }
        }
        let has_all = [
            "mqtt.connect",
            "mqtt.publish",
            "mqtt.rule_eval",
            "mqtt.deliver",
        ]
        .iter()
        .all(|name| exported_spans.iter().any(|s| s["name"] == *name));
        if has_all && !exported_metrics.is_empty() {
            break;
        }
    }
    (exported_spans, exported_metrics, saw_custom_header)
}

fn verify_otlp_exports(
    broker: &Broker,
    exported_spans: &[serde_json::Value],
    exported_metrics: &[serde_json::Value],
    trace_id: &str,
    parent_span_id: &str,
    outbound_parent_id: &str,
) {
    let connect_span = exported_spans
        .iter()
        .find(|s| s["name"] == "mqtt.connect")
        .expect("mqtt.connect span exported");
    let connect_start: u64 = connect_span["startTimeUnixNano"]
        .as_str()
        .expect("connect startTimeUnixNano")
        .parse()
        .expect("u64");
    let connect_end: u64 = connect_span["endTimeUnixNano"]
        .as_str()
        .expect("connect endTimeUnixNano")
        .parse()
        .expect("u64");
    assert!(
        connect_end > connect_start,
        "mqtt.connect span must record real positive duration"
    );

    let pub_span = exported_spans
        .iter()
        .find(|s| s["name"] == "mqtt.publish")
        .expect("mqtt.publish span exported");
    assert_eq!(pub_span["traceId"], trace_id);
    assert_eq!(pub_span["parentSpanId"], parent_span_id);
    let pub_span_id = pub_span["spanId"].as_str().expect("publish spanId");
    assert_eq!(outbound_parent_id, pub_span_id);

    let pub_start: u64 = pub_span["startTimeUnixNano"]
        .as_str()
        .expect("startTimeUnixNano")
        .parse()
        .expect("u64");
    let pub_end: u64 = pub_span["endTimeUnixNano"]
        .as_str()
        .expect("endTimeUnixNano")
        .parse()
        .expect("u64");
    assert!(
        pub_end > pub_start,
        "mqtt.publish span must record real positive duration"
    );

    let rule_span = exported_spans
        .iter()
        .find(|s| s["name"] == "mqtt.rule_eval")
        .expect("mqtt.rule_eval span exported");
    assert_eq!(rule_span["traceId"], trace_id);
    assert_eq!(rule_span["parentSpanId"], pub_span_id);

    let deliver_span = exported_spans
        .iter()
        .find(|s| s["name"] == "mqtt.deliver")
        .expect("mqtt.deliver span exported");
    assert_eq!(deliver_span["traceId"], trace_id);
    assert_eq!(deliver_span["parentSpanId"], pub_span_id);

    assert!(
        exported_metrics
            .iter()
            .any(|m| m["name"] == "mqtt.messages.received"),
        "OTLP /v1/metrics must export mqtt.messages.received"
    );

    let stats = broker.otel.stats();
    assert!(stats.enabled);
    assert!(stats.metrics_enabled);
    assert_eq!(stats.export_errors, 0);
    assert_eq!(stats.metrics_export_errors, 0);
    assert!(stats.spans_exported >= 4, "got {:?}", stats);
    assert!(stats.metrics_exported >= 1, "got {:?}", stats);
}
