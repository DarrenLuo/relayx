//! Disconnect/reconnect churn wave worker for MQTT 5.0 soak memory-leak testing.

use crate::client::{encode_clean_disconnect, mqtt_connect, mqtt_subscribe};
use crate::soak_worker::{
    encode_qos1_puback, send_pingreq, ConnGuard, SoakSharedState, KEEP_ALIVE_SECS, PING_INTERVAL,
    SUB_RBUF_CAP,
};
use bytes::BytesMut;
use relayx_proto::{
    decode_packet, encode_publish_frame, DecodeOptions, Packet, ProtocolVersion, PublishFrame, QoS,
};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};

/// Configuration for a churn worker that disconnects and reconnects on each wave.
pub(crate) struct SoakChurnSpec {
    pub host: String,
    pub idx: usize,
    pub pid_tag: u32,
    pub topic_prefix: String,
    pub version: ProtocolVersion,
}

/// Run a churn client that holds an active session and performs disconnect/reconnect waves.
pub(crate) async fn run_soak_churner(
    spec: SoakChurnSpec,
    ramp_sem: Arc<Semaphore>,
    mut churn_rx: watch::Receiver<u64>,
    mut stop: watch::Receiver<bool>,
    state: Arc<SoakSharedState>,
) -> io::Result<()> {
    let mut wave: u64 = 0;
    let mut first_attempt = true;
    let opts = DecodeOptions {
        protocol_version: spec.version,
        max_packet_size: 1024 * 1024,
    };

    while !*stop.borrow() {
        let cid = churn_client_id(&spec, wave);
        let filter = format!("{}/churn/{}/#", spec.topic_prefix, spec.idx);
        let conn = connect_churn_session(&spec, &cid, &filter, &ramp_sem).await;
        let (mut stream, mut rbuf) = match conn {
            Ok(pair) => {
                if first_attempt {
                    first_attempt = false;
                    state.mark_settled();
                } else {
                    state.churn_reconnects.fetch_add(1, Ordering::Relaxed);
                }
                pair
            }
            Err(_) => {
                state.connect_failures.fetch_add(1, Ordering::Relaxed);
                if first_attempt {
                    first_attempt = false;
                    state.mark_settled();
                }
                if !sleep_or_stop(Duration::from_millis(200), &mut stop).await {
                    break;
                }
                continue;
            }
        };

        let _guard = ConnGuard::enter(&state);
        let mut wbuf = BytesMut::with_capacity(256);
        let _ = send_churn_probe(&mut stream, &spec, &mut wbuf).await;
        let next_wave = hold_churn_until_wave(
            &mut stream,
            &mut rbuf,
            &mut wbuf,
            opts,
            spec.version,
            &mut churn_rx,
            &mut stop,
        )
        .await;
        encode_clean_disconnect(spec.version, &mut wbuf);
        let _ = stream.write_all(&wbuf).await;
        drop(stream);
        drop(_guard);

        match next_wave {
            Some(w) => wave = w,
            None => break,
        }
    }
    Ok(())
}

fn churn_client_id(spec: &SoakChurnSpec, wave: u64) -> String {
    if wave.is_multiple_of(2) {
        format!("soak-churn-{}-{}", spec.idx, spec.pid_tag)
    } else {
        format!("soak-churn-{}-{}-w{wave}", spec.idx, spec.pid_tag)
    }
}

async fn connect_churn_session(
    spec: &SoakChurnSpec,
    cid: &str,
    filter: &str,
    ramp_sem: &Semaphore,
) -> io::Result<(TcpStream, BytesMut)> {
    let _permit = ramp_sem
        .acquire()
        .await
        .map_err(|_| io::Error::other("ramp semaphore closed"))?;
    let (mut stream, mut rbuf) =
        mqtt_connect(&spec.host, spec.version, cid, KEEP_ALIVE_SECS).await?;
    rbuf.reserve(SUB_RBUF_CAP);
    mqtt_subscribe(
        &mut stream,
        &mut rbuf,
        spec.version,
        filter,
        QoS::AtLeastOnce,
    )
    .await?;
    Ok((stream, rbuf))
}

async fn send_churn_probe(
    stream: &mut TcpStream,
    spec: &SoakChurnSpec,
    wbuf: &mut BytesMut,
) -> io::Result<()> {
    let topic = format!("{}/churn/{}/probe", spec.topic_prefix, spec.idx);
    wbuf.clear();
    encode_publish_frame(
        PublishFrame {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: &topic,
            packet_id: Some(1),
            payload: b"churn-probe",
            properties: None,
        },
        spec.version,
        wbuf,
    );
    stream.write_all(wbuf).await?;
    wbuf.clear();
    Ok(())
}

async fn hold_churn_until_wave(
    stream: &mut TcpStream,
    rbuf: &mut BytesMut,
    wbuf: &mut BytesMut,
    opts: DecodeOptions,
    version: ProtocolVersion,
    churn_rx: &mut watch::Receiver<u64>,
    stop: &mut watch::Receiver<bool>,
) -> Option<u64> {
    let mut ping_tick = tokio::time::interval(PING_INTERVAL);
    ping_tick.tick().await;
    loop {
        if *stop.borrow() {
            return None;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    return None;
                }
            }
            changed = churn_rx.changed() => {
                if changed.is_err() {
                    return None;
                }
                return Some(*churn_rx.borrow());
            }
            res = stream.read_buf(rbuf) => {
                match res {
                    Ok(0) | Err(_) => return Some(*churn_rx.borrow() + 1),
                    Ok(_) => {
                        if ack_churn_packets(rbuf, wbuf, opts, version).is_err() {
                            return Some(*churn_rx.borrow() + 1);
                        }
                        if !wbuf.is_empty() {
                            if stream.write_all(wbuf).await.is_err() {
                                return Some(*churn_rx.borrow() + 1);
                            }
                            wbuf.clear();
                        }
                    }
                }
            }
            _ = ping_tick.tick() => {
                if send_pingreq(stream, version, wbuf).await.is_err() {
                    return Some(*churn_rx.borrow() + 1);
                }
            }
        }
    }
}

fn ack_churn_packets(
    rbuf: &mut BytesMut,
    wbuf: &mut BytesMut,
    opts: DecodeOptions,
    version: ProtocolVersion,
) -> io::Result<()> {
    while let Some(pkt) = decode_packet(rbuf, opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
    {
        if let Packet::Publish(p) = pkt {
            encode_qos1_puback(&p, version, wbuf);
        }
    }
    Ok(())
}

async fn sleep_or_stop(dur: Duration, stop: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        _ = stop.changed() => !*stop.borrow(),
        () = tokio::time::sleep(dur) => !*stop.borrow(),
    }
}
