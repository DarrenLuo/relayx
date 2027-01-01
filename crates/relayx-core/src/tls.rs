//! TLS / mTLS acceptor configuration powered by `tokio-rustls` (zero OpenSSL C dependency)
//! with lock-free-fast hot certificate reload (`ReloadableTlsAcceptor`).

use parking_lot::RwLock;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Hot-reloadable TLS / mTLS acceptor supporting zero-downtime certificate rotation
/// (via `SIGHUP` or management API).
///
/// Each incoming TLS accept clones the inner `Arc<TlsAcceptor>` under a brief read lock
/// that is dropped immediately before any `.await`, so active connections and handshakes
/// never contend on reloads and invalid new files keep the previous certificate active.
#[derive(Clone)]
pub struct ReloadableTlsAcceptor {
    inner: Arc<RwLock<Arc<TlsAcceptor>>>,
    paths: Option<Arc<TlsCertPaths>>,
    reload_count: Arc<AtomicU64>,
}

struct TlsCertPaths {
    cert_path: String,
    key_path: String,
    ca_cert_path: Option<String>,
}

impl ReloadableTlsAcceptor {
    /// Load a reloadable TLS / mTLS acceptor from PEM files on disk.
    pub fn from_paths(
        cert_path: &str,
        key_path: &str,
        ca_cert_path: Option<&str>,
    ) -> io::Result<Self> {
        let acceptor = load_tls_acceptor(cert_path, key_path, ca_cert_path)?;
        Ok(Self {
            inner: Arc::new(RwLock::new(Arc::new(acceptor))),
            paths: Some(Arc::new(TlsCertPaths {
                cert_path: cert_path.to_string(),
                key_path: key_path.to_string(),
                ca_cert_path: ca_cert_path.map(|s| s.to_string()),
            })),
            reload_count: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Wrap an already-built `TlsAcceptor` (static, without reload paths).
    pub fn from_acceptor(acceptor: TlsAcceptor) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(acceptor))),
            paths: None,
            reload_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Snapshot the currently active `TlsAcceptor` without holding any lock across `.await`.
    #[inline]
    pub fn current(&self) -> Arc<TlsAcceptor> {
        Arc::clone(&self.inner.read())
    }

    /// Reload certificate chain, private key, and optional client CA from disk and atomically swap.
    ///
    /// If reading or validating the new PEM files fails, the previously active certificate stays
    /// in service and the error is returned.
    pub fn reload(&self) -> io::Result<u64> {
        Ok(self.apply_reloaded(self.prepare_reload()?))
    }

    /// Load and validate the next certificate set without changing active connections.
    pub fn prepare_reload(&self) -> io::Result<Arc<TlsAcceptor>> {
        let paths = self.paths.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS acceptor has no configured file paths for hot reload",
            )
        })?;
        let new_acceptor = load_tls_acceptor(
            &paths.cert_path,
            &paths.key_path,
            paths.ca_cert_path.as_deref(),
        )?;
        Ok(Arc::new(new_acceptor))
    }

    /// Install a previously validated acceptor and return its new generation.
    pub fn apply_reloaded(&self, next: Arc<TlsAcceptor>) -> u64 {
        *self.inner.write() = next;
        self.reload_count.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Number of successful hot reloads performed since startup.
    pub fn reload_count(&self) -> u64 {
        self.reload_count.load(Ordering::Acquire)
    }

    /// Configured server certificate PEM path, if created via `from_paths`.
    pub fn cert_path(&self) -> Option<&str> {
        self.paths.as_deref().map(|p| p.cert_path.as_str())
    }
}

/// Prepare the complete batch before committing any certificate changes.
pub(crate) fn reload_tls_batch(
    acceptors: impl IntoIterator<Item = ReloadableTlsAcceptor>,
) -> io::Result<Option<u64>> {
    let prepared = acceptors
        .into_iter()
        .map(|acceptor| {
            let next = acceptor.prepare_reload()?;
            Ok((acceptor, next))
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(prepared
        .into_iter()
        .map(|(acc, next)| acc.apply_reloaded(next))
        .max())
}

/// Build a `TlsAcceptor` from PEM cert chain, private key, and optional client CA (for mTLS).
pub fn load_tls_acceptor(
    cert_path: &str,
    key_path: &str,
    ca_cert_path: Option<&str>,
) -> io::Result<TlsAcceptor> {
    relayx_common::tls::build_tls_acceptor(cert_path, key_path, ca_cert_path)
}
