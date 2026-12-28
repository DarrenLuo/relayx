//! Pure-Rust AWS S3 / MinIO SigV4 `PutObject` Sink (`emqx_bridge_s3`) using `sha2` + `ring::hmac` + `reqwest`.
//!
//! Zero AWS SDK or C dependencies — implements full AWS Signature Version 4 (`AWS4-HMAC-SHA256`),
//! canonical request hashing, RFC 3986 URI encoding, path-style and virtual-hosted-style addressing,
//! and single-object or aggregated JSONL batching.

use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Configuration for [`S3Sink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct S3SinkConfig {
    /// Endpoint URL, e.g. `https://s3.us-east-1.amazonaws.com` or `http://127.0.0.1:9000` (MinIO).
    pub endpoint: String,
    /// AWS region identifier (e.g. `us-east-1`).
    pub region: String,
    /// Destination S3 bucket name.
    pub bucket: String,
    /// AWS access key ID.
    pub access_key_id: String,
    /// AWS secret access key.
    pub secret_access_key: String,
    /// Optional temporary STS session token.
    #[serde(default)]
    pub session_token: Option<String>,
    /// Object key template (e.g. `mqtt/${topic}/${timestamp}_${id}.jsonl`).
    #[serde(default = "default_key_template")]
    pub key_template: String,
    /// Use path-style URLs (`endpoint/bucket/key`) vs virtual-hosted (`https://bucket.host/key`).
    #[serde(default = "default_true")]
    pub path_style: bool,
    /// Aggregate an entire batch into one JSONL object per `send_batch`.
    #[serde(default = "default_true")]
    pub aggregate_batch: bool,
    /// HTTP `Content-Type` header for uploaded objects.
    #[serde(default = "default_content_type")]
    pub content_type: String,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl std::fmt::Debug for S3SinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3SinkConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_template", &self.key_template)
            .field("path_style", &self.path_style)
            .field("aggregate_batch", &self.aggregate_batch)
            .field("content_type", &self.content_type)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

fn default_key_template() -> String {
    "mqtt/${timestamp}_${id}.jsonl".into()
}
fn default_true() -> bool {
    true
}
fn default_content_type() -> String {
    "application/x-ndjson".into()
}
fn default_timeout_ms() -> u64 {
    10_000
}

/// Parameters required to sign an S3 `PUT` PutObject request with AWS Signature Version 4.
#[derive(Debug, Clone, Copy)]
pub struct SigV4PutObjectRequest<'a> {
    /// S3 endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com`).
    pub endpoint: &'a str,
    /// Target AWS region.
    pub region: &'a str,
    /// Destination bucket name.
    pub bucket: &'a str,
    /// Destination object key path.
    pub object_key: &'a str,
    /// Whether to use path-style (`endpoint/bucket/key`) vs virtual-hosted addressing.
    pub path_style: bool,
    /// AWS access key ID.
    pub access_key_id: &'a str,
    /// AWS secret access key.
    pub secret_access_key: &'a str,
    /// Optional temporary STS session token.
    pub session_token: Option<&'a str>,
    /// Raw object payload bytes to hash and sign.
    pub payload: &'a [u8],
    /// Signing timestamp in Unix epoch seconds.
    pub unix_secs: u64,
}

/// Computed AWS SigV4 signed request components for an S3 `PutObject` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4SignedRequest {
    /// Fully qualified target request URL.
    pub url: String,
    /// Signed `Host` header value.
    pub host: String,
    /// Formatted `X-Amz-Date` timestamp (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: String,
    /// Lowercase hex SHA-256 hash of the request payload.
    pub content_sha256: String,
    /// Complete `Authorization: AWS4-HMAC-SHA256 ...` header value.
    pub authorization: String,
    /// Canonical request text hashed into `string_to_sign`.
    pub canonical_request: String,
    /// String-to-sign input to HMAC-SHA256 signing.
    pub string_to_sign: String,
}

/// Convert Unix epoch seconds to UTC `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` using Howard Hinnant's civil calendar algorithm.
pub fn unix_secs_to_amz_dates(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{:04}{:02}{:02}", year, m, d);
    let amz_date = format!("{}T{:02}{:02}{:02}Z", date_stamp, hour, minute, second);
    (date_stamp, amz_date)
}

/// RFC 3986 URI encoding for AWS SigV4 paths (leaves `/` unencoded when `encode_slash == false`).
pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    crate::auth_tls::hmac_sha256_32(key, data).to_vec()
}

/// Compute lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(crate::auth_tls::sha256_32(data))
}

/// Derive the AWS SigV4 signing key (`kSigning`).
pub fn derive_sigv4_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Vec<u8> {
    let k_secret = format!("AWS4{}", secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// Sign an S3 `PUT` PutObject request using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
pub fn sigv4_sign_put_object(
    req: &SigV4PutObjectRequest<'_>,
) -> Result<SigV4SignedRequest, BridgeError> {
    let trimmed_ep = req.endpoint.trim_end_matches('/');
    let (scheme, host_and_prefix) = trimmed_ep
        .split_once("://")
        .ok_or_else(|| BridgeError::Config(format!("invalid S3 endpoint '{}'", req.endpoint)))?;
    let host_part = host_and_prefix.split('/').next().unwrap_or(host_and_prefix);
    let clean_key = req.object_key.trim_start_matches('/');

    let (host, raw_path) = if req.path_style {
        (
            host_part.to_string(),
            format!("/{}/{}", req.bucket, clean_key),
        )
    } else {
        (
            format!("{}.{}", req.bucket, host_part),
            format!("/{}", clean_key),
        )
    };

    let canonical_uri = aws_uri_encode(&raw_path, false);
    let url = format!("{}://{}{}", scheme, host, canonical_uri);

    let (date_stamp, amz_date) = unix_secs_to_amz_dates(req.unix_secs);
    let payload_hash = sha256_hex(req.payload);

    let mut header_pairs: Vec<(&str, String)> = vec![
        ("host", host.clone()),
        ("x-amz-content-sha256", payload_hash.clone()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(tok) = req.session_token {
        header_pairs.push(("x-amz-security-token", tok.trim().to_string()));
    }
    header_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(header_pairs.len());
    for (k, v) in &header_pairs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(*k);
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "PUT\n{}\n\n{}\n{}\n{}",
        canonical_uri, canonical_headers, signed_headers, payload_hash
    );

    let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let signing_key =
        derive_sigv4_signing_key(req.secret_access_key, &date_stamp, req.region, "s3");
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        req.access_key_id, credential_scope, signed_headers, signature
    );

    Ok(SigV4SignedRequest {
        url,
        host,
        amz_date,
        content_sha256: payload_hash,
        authorization,
        canonical_request,
        string_to_sign,
    })
}

/// Pure-Rust AWS S3 / MinIO SigV4 `PutObject` Sink implementing [`Connector`] and [`Sink`].
pub struct S3Sink {
    name: String,
    config: S3SinkConfig,
    client: reqwest::Client,
}

impl S3Sink {
    /// Validate configuration and build an [`S3Sink`].
    pub fn new(name: impl Into<String>, config: S3SinkConfig) -> Result<Self, BridgeError> {
        if config.endpoint.trim().is_empty()
            || config.bucket.trim().is_empty()
            || config.region.trim().is_empty()
        {
            return Err(BridgeError::Config(
                "S3 endpoint, bucket, and region cannot be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(500)))
            .build()
            .map_err(|e| BridgeError::Config(e.to_string()))?;
        Ok(Self {
            name: name.into(),
            config,
            client,
        })
    }

    async fn put_object(&self, object_key: &str, body: Vec<u8>) -> Result<(), BridgeError> {
        let unix_secs = relayx_common::time::now_epoch_secs();

        let signed = sigv4_sign_put_object(&SigV4PutObjectRequest {
            endpoint: &self.config.endpoint,
            region: &self.config.region,
            bucket: &self.config.bucket,
            object_key,
            path_style: self.config.path_style,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            session_token: self.config.session_token.as_deref(),
            payload: &body,
            unix_secs,
        })?;

        let mut req = self
            .client
            .put(&signed.url)
            .header("host", &signed.host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.content_sha256)
            .header("authorization", &signed.authorization)
            .header("content-type", &self.config.content_type)
            .body(body);
        if let Some(tok) = &self.config.session_token {
            req = req.header("x-amz-security-token", tok.as_str());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_http_error_body(resp).await;
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(())
    }
}

#[async_trait]
impl Connector for S3Sink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "s3"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        match self.client.head(&self.config.endpoint).send().await {
            Ok(_) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for S3Sink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }

        if self.config.aggregate_batch {
            let key = render_message_template(&self.config.key_template, &batch[0]);
            let body = crate::aggregator::encode_ndjson_batch(batch);
            return self.put_object(&key, body).await;
        }

        for msg in batch {
            let key = render_message_template(&self.config.key_template, msg);
            let body = msg.payload.clone();
            self.put_object(&key, body).await?;
        }
        Ok(())
    }
}
