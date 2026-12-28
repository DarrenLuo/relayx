//! Lightweight async MQTT client handshake and framing helpers for benchmark tasks.

use bytes::BytesMut;
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, DisconnectPacket, MqttStr, Packet,
    ProtocolVersion, QoS, ReasonCode, SubOptions, SubscribePacket,
};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Record a failed data-plane write even if the worker exits before measurement.
pub(crate) async fn write_counted(
    stream: &mut TcpStream,
    bytes: &[u8],
    failed_writes: &AtomicU64,
) -> io::Result<()> {
    stream.write_all(bytes).await.inspect_err(|_| {
        failed_writes.fetch_add(1, Ordering::Relaxed);
    })
}

pub(crate) fn check_read(bytes: usize) -> io::Result<()> {
    if bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "broker closed connection",
        ));
    }
    Ok(())
}

/// Parse a comma-separated host list into trimmed non-empty endpoint strings.
pub(crate) fn parse_host_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Establish a TCP connection and complete an MQTT `CONNECT`/`CONNACK` handshake.
pub(crate) async fn mqtt_connect(
    host: &str,
    version: ProtocolVersion,
    client_id: &str,
    keep_alive: u16,
) -> io::Result<(TcpStream, BytesMut)> {
    timeout(
        HANDSHAKE_TIMEOUT,
        mqtt_connect_inner(host, version, client_id, keep_alive),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT/CONNACK timed out"))?
}

async fn mqtt_connect_inner(
    host: &str,
    version: ProtocolVersion,
    client_id: &str,
    keep_alive: u16,
) -> io::Result<(TcpStream, BytesMut)> {
    let mut stream = TcpStream::connect(host).await?;
    let _ = stream.set_nodelay(true);

    let mut wbuf = BytesMut::with_capacity(128);
    encode_packet(
        &Packet::Connect(ConnectPacket {
            protocol_version: version,
            clean_start: true,
            keep_alive,
            client_id: MqttStr::from(client_id),
            username: None,
            password: None,
            will: None,
            properties: None,
        }),
        version,
        &mut wbuf,
    );
    stream.write_all(&wbuf).await?;

    let mut rbuf = BytesMut::with_capacity(256);
    let opts = DecodeOptions {
        protocol_version: version,
        max_packet_size: 1024 * 1024,
    };
    loop {
        if let Some(pkt) = decode_packet(&mut rbuf, opts)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        {
            match pkt {
                Packet::ConnAck(ack) if ack.reason_code == ReasonCode::Success => {
                    return Ok((stream, rbuf));
                }
                Packet::ConnAck(ack) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("CONNACK rejected: {:?}", ack.reason_code),
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected CONNACK",
                    ));
                }
            }
        }
        if stream.read_buf(&mut rbuf).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF on CONNACK",
            ));
        }
    }
}

/// Send an MQTT `SUBSCRIBE` packet for `filter` and wait for `SUBACK`.
pub(crate) async fn mqtt_subscribe(
    stream: &mut TcpStream,
    rbuf: &mut BytesMut,
    version: ProtocolVersion,
    filter: &str,
    qos: QoS,
) -> io::Result<()> {
    timeout(
        HANDSHAKE_TIMEOUT,
        mqtt_subscribe_inner(stream, rbuf, version, filter, qos),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SUBSCRIBE/SUBACK timed out"))?
}

async fn mqtt_subscribe_inner(
    stream: &mut TcpStream,
    rbuf: &mut BytesMut,
    version: ProtocolVersion,
    filter: &str,
    qos: QoS,
) -> io::Result<()> {
    let mut wbuf = BytesMut::with_capacity(64);
    encode_packet(
        &Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(
                MqttStr::from(filter),
                SubOptions {
                    qos,
                    ..Default::default()
                },
            )],
            properties: None,
        }),
        version,
        &mut wbuf,
    );
    stream.write_all(&wbuf).await?;

    let opts = DecodeOptions {
        protocol_version: version,
        max_packet_size: 1024 * 1024,
    };
    loop {
        if let Some(packet) = decode_packet(rbuf, opts)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        {
            let Packet::SubAck(ack) = packet else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected SUBACK",
                ));
            };
            if ack.return_codes.is_empty()
                || ack.return_codes.iter().any(|code| code.as_u8() >= 0x80)
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SUBACK rejected: {:?}", ack.return_codes),
                ));
            }
            if ack.packet_id != 1 || ack.return_codes.len() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mismatched SUBACK",
                ));
            }
            return Ok(());
        }
        if stream.read_buf(rbuf).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF on SUBACK",
            ));
        }
    }
}

/// Give concurrent workers time to close sockets and merge their results.
pub(crate) fn shutdown_timeout(workers: usize) -> Duration {
    Duration::from_secs(5 + (workers as u64 / 1_000).min(55))
}

/// Best effort only: a peer that stopped reading must not hold up shutdown.
pub(crate) async fn disconnect(
    stream: &mut TcpStream,
    version: ProtocolVersion,
    buf: &mut BytesMut,
) {
    buf.clear();
    encode_packet(
        &Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }),
        version,
        buf,
    );
    let _ = timeout(Duration::from_secs(1), stream.write_all(buf)).await;
}

pub(crate) async fn pace_next_send(next_send_at: Instant) {
    if next_send_at > Instant::now() {
        tokio::time::sleep_until(next_send_at.into()).await;
    }
}
