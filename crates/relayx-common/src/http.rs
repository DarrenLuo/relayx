//! Bounded streaming HTTP response body reader preventing OOM on oversized/chunked payloads.

use thiserror::Error;

/// Error returned by [`read_bounded_body`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BoundedBodyError {
    /// Response exceeded `max_bytes` either via `Content-Length` or streamed chunks.
    #[error("HTTP response body exceeded max allowed size ({max_bytes} bytes)")]
    TooLarge {
        /// Hard upper bound enforced in bytes.
        max_bytes: usize,
        /// Optional `Content-Length` header advertised by the peer.
        claimed_content_length: Option<u64>,
    },
    /// Underlying HTTP body stream timed out.
    #[error("HTTP response body read timed out: {0}")]
    Timeout(String),
    /// Underlying HTTP body stream failed with a transport error.
    #[error("HTTP response body read failed: {0}")]
    Transport(String),
}

impl BoundedBodyError {
    /// Returns `true` if reading the response body failed due to a timeout.
    #[inline]
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }
}

/// Stream a `reqwest::Response` body into memory while enforcing a hard `max_bytes` cap.
///
/// Checks `Content-Length` upfront and aborts incrementally during `resp.chunk().await` so
/// malicious or misconfigured chunked servers cannot OOM the broker, while preserving
/// `reqwest::Error::is_timeout()` classification.
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(BoundedBodyError::TooLarge {
                max_bytes,
                claimed_content_length: Some(cl),
            });
        }
    }

    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        if e.is_timeout() {
            BoundedBodyError::Timeout(e.to_string())
        } else {
            BoundedBodyError::Transport(e.to_string())
        }
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedBodyError::TooLarge {
                max_bytes,
                claimed_content_length: resp.content_length(),
            });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}
