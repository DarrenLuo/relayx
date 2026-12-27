//! Kafka TCP/TLS transport stream and SASL (PLAIN / SCRAM-SHA-256) handshake helpers.

use super::wire::{
    decode_sasl_authenticate_response_v1, decode_sasl_handshake_response_v1,
    encode_sasl_authenticate_request_v1, encode_sasl_handshake_request_v1,
};
use super::{KafkaSaslConfig, KafkaSaslMechanism, MAX_KAFKA_FRAME_BYTES};
use crate::auth_tls::{upgrade_to_tls, ScramSha256Client};
use crate::types::BridgeError;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub(super) enum KafkaStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl KafkaStream {
    pub(super) async fn write_all_flush(&mut self, data: &[u8]) -> Result<(), BridgeError> {
        match self {
            KafkaStream::Plain(s) => {
                s.write_all(data).await?;
                s.flush().await?;
            }
            KafkaStream::Tls(s) => {
                s.write_all(data).await?;
                s.flush().await?;
            }
        }
        Ok(())
    }

    pub(super) async fn read_frame(&mut self) -> Result<Vec<u8>, BridgeError> {
        let mut len_buf = [0u8; 4];
        match self {
            KafkaStream::Plain(s) => s.read_exact(&mut len_buf).await?,
            KafkaStream::Tls(s) => s.read_exact(&mut len_buf).await?,
        };
        let len = i32::from_be_bytes(len_buf);
        if len <= 0 || (len as usize) > MAX_KAFKA_FRAME_BYTES {
            return Err(BridgeError::Protocol(format!(
                "invalid Kafka response frame length {}",
                len
            )));
        }
        let mut body = vec![0u8; len as usize];
        match self {
            KafkaStream::Plain(s) => s.read_exact(&mut body).await?,
            KafkaStream::Tls(s) => s.read_exact(&mut body).await?,
        };
        Ok(body)
    }

    pub(super) async fn roundtrip_timed(
        &mut self,
        req: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, BridgeError> {
        tokio::time::timeout(timeout, async {
            self.write_all_flush(req).await?;
            self.read_frame().await
        })
        .await
        .map_err(|_| BridgeError::Timeout)?
    }
}

pub(super) struct KafkaConnParams<'a> {
    pub tls_connector: Option<&'a TlsConnector>,
    pub sni_override: Option<&'a str>,
    pub sasl: Option<&'a KafkaSaslConfig>,
    pub client_id: &'a str,
    pub timeout: Duration,
    pub corr_id: &'a AtomicI32,
}

pub(super) async fn open_kafka_stream(
    addr: &str,
    params: &KafkaConnParams<'_>,
) -> Result<KafkaStream, BridgeError> {
    let tcp = tokio::time::timeout(params.timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| BridgeError::Timeout)?
        .map_err(|e| BridgeError::Connection(format!("kafka connect {} failed: {}", addr, e)))?;
    let _ = tcp.set_nodelay(true);

    let mut stream = if let Some(connector) = params.tls_connector {
        let tls_stream = tokio::time::timeout(
            params.timeout,
            upgrade_to_tls(tcp, connector, addr, params.sni_override),
        )
        .await
        .map_err(|_| BridgeError::Timeout)??;
        KafkaStream::Tls(Box::new(tls_stream))
    } else {
        KafkaStream::Plain(tcp)
    };

    if let Some(sasl) = params.sasl {
        tokio::time::timeout(
            params.timeout,
            perform_kafka_sasl_auth(&mut stream, sasl, params.client_id, params.corr_id),
        )
        .await
        .map_err(|_| BridgeError::Timeout)??;
    }

    Ok(stream)
}

async fn perform_kafka_sasl_auth(
    stream: &mut KafkaStream,
    sasl: &KafkaSaslConfig,
    client_id: &str,
    corr_id: &AtomicI32,
) -> Result<(), BridgeError> {
    let mech_name = sasl.mechanism.wire_name();
    let hs_cid = corr_id.fetch_add(1, Ordering::Relaxed);
    let hs_req = encode_sasl_handshake_request_v1(hs_cid, client_id, mech_name);
    stream.write_all_flush(&hs_req).await?;
    let hs_resp = stream.read_frame().await?;
    let (resp_cid, err_code, _enabled_mechs) = decode_sasl_handshake_response_v1(&hs_resp)?;
    if resp_cid != hs_cid {
        return Err(BridgeError::Protocol(
            "Kafka SaslHandshake correlation_id mismatch".into(),
        ));
    }
    if err_code != 0 {
        return Err(BridgeError::Protocol(format!(
            "Kafka SaslHandshake rejected mechanism '{}' with error code {}",
            mech_name, err_code
        )));
    }

    match sasl.mechanism {
        KafkaSaslMechanism::Plain => sasl_plain_auth(stream, sasl, client_id, corr_id).await,
        KafkaSaslMechanism::ScramSha256 => sasl_scram_auth(stream, sasl, client_id, corr_id).await,
    }
}

async fn sasl_plain_auth(
    stream: &mut KafkaStream,
    sasl: &KafkaSaslConfig,
    client_id: &str,
    corr_id: &AtomicI32,
) -> Result<(), BridgeError> {
    let mut auth_bytes = Vec::with_capacity(2 + sasl.username.len() + sasl.password.len());
    auth_bytes.push(0);
    auth_bytes.extend_from_slice(sasl.username.as_bytes());
    auth_bytes.push(0);
    auth_bytes.extend_from_slice(sasl.password.as_bytes());

    let cid = corr_id.fetch_add(1, Ordering::Relaxed);
    let req = encode_sasl_authenticate_request_v1(cid, client_id, &auth_bytes);
    stream.write_all_flush(&req).await?;
    let resp = stream.read_frame().await?;
    let (rcid, code, msg, _) = decode_sasl_authenticate_response_v1(&resp)?;
    if rcid != cid {
        return Err(BridgeError::Protocol(
            "Kafka SaslAuthenticate correlation_id mismatch".into(),
        ));
    }
    if code != 0 {
        return Err(BridgeError::Protocol(format!(
            "Kafka SASL PLAIN auth failed (code {}): {}",
            code,
            msg.unwrap_or_default()
        )));
    }
    Ok(())
}

async fn sasl_scram_auth(
    stream: &mut KafkaStream,
    sasl: &KafkaSaslConfig,
    client_id: &str,
    corr_id: &AtomicI32,
) -> Result<(), BridgeError> {
    let mut scram = ScramSha256Client::new(&sasl.username, &sasl.password);
    let cid1 = corr_id.fetch_add(1, Ordering::Relaxed);
    let req1 = encode_sasl_authenticate_request_v1(
        cid1,
        client_id,
        scram.client_first_message().as_bytes(),
    );
    stream.write_all_flush(&req1).await?;
    let resp1 = stream.read_frame().await?;
    let (rcid1, code1, msg1, server_first_bytes) = decode_sasl_authenticate_response_v1(&resp1)?;
    if rcid1 != cid1 || code1 != 0 {
        return Err(BridgeError::Protocol(format!(
            "Kafka SCRAM step 1 failed (code {}): {}",
            code1,
            msg1.unwrap_or_default()
        )));
    }
    let server_first = std::str::from_utf8(&server_first_bytes)
        .map_err(|_| BridgeError::Protocol("Kafka SCRAM server-first not UTF-8".into()))?;
    let client_final = scram.process_server_first(server_first)?;

    let cid2 = corr_id.fetch_add(1, Ordering::Relaxed);
    let req2 = encode_sasl_authenticate_request_v1(cid2, client_id, client_final.as_bytes());
    stream.write_all_flush(&req2).await?;
    let resp2 = stream.read_frame().await?;
    let (rcid2, code2, msg2, server_final_bytes) = decode_sasl_authenticate_response_v1(&resp2)?;
    if rcid2 != cid2 || code2 != 0 {
        return Err(BridgeError::Protocol(format!(
            "Kafka SCRAM step 2 failed (code {}): {}",
            code2,
            msg2.unwrap_or_default()
        )));
    }
    let server_final = std::str::from_utf8(&server_final_bytes)
        .map_err(|_| BridgeError::Protocol("Kafka SCRAM server-final not UTF-8".into()))?;
    scram.verify_server_final(server_final)?;
    Ok(())
}
