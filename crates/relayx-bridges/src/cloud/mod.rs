//! Enterprise Cloud, OLAP & MQ Connectors (`emqx_bridge_*` parity in pure Rust).
//!
//! Includes:
//! - [`olap`]: Apache Doris Stream Load, GreptimeDB (Influx Line / SQL), Apache IoTDB REST v2
//! - [`aws`]: AWS Kinesis (`PutRecords`) & AWS DynamoDB (`PutItem` / `BatchWriteItem`) with real SigV4 (`ring`)
//! - [`gcp_azure`]: GCP Pub/Sub (`OAuth2TokenProvider`) & Azure Event Hubs (SAS HMAC-SHA256 / OAuth2)
//! - [`mq_enterprise`]: Apache Pulsar (WebSocket/HTTP producer) & Apache RocketMQ 5.x (`tonic`/`prost` gRPC + HTTP fallback)

pub mod aws;
pub mod gcp_azure;
pub mod iotdb;
pub mod mq_enterprise;
pub mod olap;
pub mod rocketmq;

pub use aws::{
    json_to_dynamodb_attr, DynamoDbSink, DynamoDbSinkConfig, DynamoDbWriteMode, KinesisSink,
    KinesisSinkConfig,
};
pub use gcp_azure::{
    AzureEventHubsSink, AzureEventHubsSinkConfig, GcpPubSubSink, GcpPubSubSinkConfig,
};
pub use mq_enterprise::{
    PulsarMode, PulsarSink, PulsarSinkConfig, RocketMqProtocol, RocketMqSink, RocketMqSinkConfig,
};
#[cfg(feature = "grpc")]
pub use mq_enterprise::{
    RocketMqMessage, RocketMqResource, RocketMqSendEntry, RocketMqSendRequest,
    RocketMqSendResponse, RocketMqStatus, RocketMqSystemProps, ROCKETMQ_GRPC_SEND_PATH,
    ROCKETMQ_STATUS_MULTIPLE_RESULTS, ROCKETMQ_STATUS_OK,
};
pub use olap::{
    DorisSink, DorisSinkConfig, GreptimeDbSink, GreptimeDbSinkConfig, GreptimeMode, IoTdbSink,
    IoTdbSinkConfig,
};

use crate::auth_tls::{hmac_sha256_32, install_rustls_ring_provider};
use crate::s3::{aws_uri_encode, derive_sigv4_signing_key, sha256_hex, unix_secs_to_amz_dates};
use crate::types::BridgeError;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::time::Duration;

/// Build a pure-Rust `reqwest::Client` using `rustls` + `ring` with proxy bypass and timeout.
pub(crate) fn build_http_client(timeout_ms: u64) -> Result<reqwest::Client, BridgeError> {
    install_rustls_ring_provider();
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(timeout_ms.max(200)))
        .build()
        .map_err(|e| BridgeError::Config(format!("HTTP client build failed: {e}")))
}

/// Validate that a configured endpoint starts with `http://` or `https://`.
pub(crate) fn validate_http_endpoint(endpoint: &str, label: &str) -> Result<String, BridgeError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(BridgeError::Config(format!(
            "{label} endpoint must start with http:// or https://"
        )));
    }
    Ok(trimmed.to_string())
}

/// Parameters required to sign a generic AWS SigV4 HTTP request (Kinesis, DynamoDB, etc.).
#[derive(Debug, Clone, Copy)]
pub struct SigV4ApiRequest<'a> {
    /// HTTP method (`"POST"`, `"GET"`, etc.).
    pub method: &'a str,
    /// Full base endpoint URL (e.g. `https://kinesis.us-east-1.amazonaws.com`).
    pub endpoint: &'a str,
    /// Canonical URI path (e.g. `"/"`).
    pub path: &'a str,
    /// AWS service name (`"kinesis"`, `"dynamodb"`).
    pub service: &'a str,
    /// AWS region identifier (`"us-east-1"`).
    pub region: &'a str,
    /// AWS access key ID.
    pub access_key_id: &'a str,
    /// AWS secret access key.
    pub secret_access_key: &'a str,
    /// Optional temporary STS session token.
    pub session_token: Option<&'a str>,
    /// HTTP `Content-Type` header value.
    pub content_type: &'a str,
    /// AWS RPC target header (`X-Amz-Target`).
    pub amz_target: &'a str,
    /// Raw request body bytes.
    pub payload: &'a [u8],
    /// Signing timestamp in Unix epoch seconds.
    pub unix_secs: u64,
}

/// Computed AWS SigV4 headers for an AWS JSON-RPC request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4ApiSigned {
    /// Fully qualified target request URL.
    pub url: String,
    /// Signed `Host` header value.
    pub host: String,
    /// Formatted `X-Amz-Date` timestamp (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: String,
    /// Lowercase hex SHA-256 hash of the request body.
    pub content_sha256: String,
    /// Complete `Authorization: AWS4-HMAC-SHA256 ...` header value.
    pub authorization: String,
}

/// Sign a generic AWS JSON-RPC HTTP request using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
pub fn sigv4_sign_api_request(req: &SigV4ApiRequest<'_>) -> Result<SigV4ApiSigned, BridgeError> {
    let trimmed = req.endpoint.trim().trim_end_matches('/');
    let (scheme, host_and_prefix) = trimmed
        .split_once("://")
        .ok_or_else(|| BridgeError::Config(format!("invalid AWS endpoint '{}'", req.endpoint)))?;
    let host = host_and_prefix
        .split('/')
        .next()
        .unwrap_or(host_and_prefix)
        .to_string();
    let canonical_uri = if req.path.is_empty() {
        "/".to_string()
    } else if req.path.starts_with('/') {
        aws_uri_encode(req.path, false)
    } else {
        aws_uri_encode(&format!("/{}", req.path), false)
    };
    let url = format!("{scheme}://{host}{canonical_uri}");

    let (date_stamp, amz_date) = unix_secs_to_amz_dates(req.unix_secs);
    let payload_hash = sha256_hex(req.payload);

    let mut header_pairs: Vec<(&str, String)> = vec![
        ("content-type", req.content_type.trim().to_string()),
        ("host", host.clone()),
        ("x-amz-date", amz_date.clone()),
        ("x-amz-target", req.amz_target.trim().to_string()),
    ];
    if let Some(tok) = req.session_token {
        header_pairs.push(("x-amz-security-token", tok.trim().to_string()));
    }
    header_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(header_pairs.len());
    for (k, v) in &header_pairs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(*k);
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        req.method, canonical_uri, canonical_headers, signed_headers, payload_hash
    );
    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, req.region, req.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key =
        derive_sigv4_signing_key(req.secret_access_key, &date_stamp, req.region, req.service);
    let signature = hex::encode(hmac_sha256_32(&signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        req.access_key_id, credential_scope, signed_headers, signature
    );

    Ok(SigV4ApiSigned {
        url,
        host,
        amz_date,
        content_sha256: payload_hash,
        authorization,
    })
}

/// Compute an Azure Event Hubs `SharedAccessSignature` token using HMAC-SHA256 (`ring`).
pub fn azure_sas_token(
    resource_uri: &str,
    key_name: &str,
    key: &str,
    expiry_unix_secs: u64,
) -> String {
    let encoded_uri = aws_uri_encode(resource_uri, true);
    let to_sign = format!("{encoded_uri}\n{expiry_unix_secs}");
    let mac = hmac_sha256_32(key.as_bytes(), to_sign.as_bytes());
    let sig = aws_uri_encode(&BASE64.encode(mac), true);
    let encoded_skn = aws_uri_encode(key_name, true);
    format!(
        "SharedAccessSignature sr={encoded_uri}&sig={sig}&se={expiry_unix_secs}&skn={encoded_skn}"
    )
}
