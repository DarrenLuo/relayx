//! Bounded async LDAP v3 service-connection pool backed by `ldap3`.
//!
//! Avoids opening a fresh TCP/TLS/StartTLS handshake per MQTT client on high-CPS workloads
//! while holding zero locks across `.await` points, aborting driver tasks on discard, and
//! transparently evicting idle or cancelled connections.

use serde::{Deserialize, Serialize};
#[cfg(feature = "external-db")]
use {
    super::{
        LdapAuthConfig, LdapError, LdapSearchEntry, LDAP_RESULT_NO_SUCH_OBJECT, LDAP_RESULT_SUCCESS,
    },
    crate::pg_auth::build_rustls_client_config,
    ldap3::adapters::{Adapter, EntriesOnly, PagedResults},
    ldap3::asn1::PL,
    ldap3::{Ldap, LdapConnAsync, LdapConnSettings, ResultEntry, Scope, SearchStream, StdStream},
    parking_lot::Mutex,
    std::collections::{HashMap, VecDeque},
    std::sync::atomic::{AtomicU64, Ordering},
    std::sync::Arc,
    std::time::{Duration, Instant},
    tokio::net::TcpStream,
    tokio::sync::{OwnedSemaphorePermit, Semaphore},
    tokio::task::JoinHandle,
};

/// Point-in-time pool telemetry for `LdapPool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapPoolStats {
    /// Configured maximum concurrent pooled connections.
    pub pool_size: usize,
    /// Connections currently idle in the pool queue.
    pub idle_connections: usize,
    /// Total checkouts satisfied by reusing an idle connection.
    pub hits: u64,
    /// Total checkouts that dialed a new TCP/TLS/StartTLS connection.
    pub misses: u64,
    /// Total idle or broken connections discarded.
    pub discarded: u64,
}

/// Owned `ldap3` handle paired with its spawned Tokio connection driver task.
#[cfg(feature = "external-db")]
pub(crate) struct LdapHandle {
    ldap: Ldap,
    driver: JoinHandle<()>,
    timeout: Duration,
}

#[cfg(feature = "external-db")]
impl Drop for LdapHandle {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[cfg(feature = "external-db")]
impl LdapHandle {
    pub(crate) fn is_closed(&self) -> bool {
        self.driver.is_finished()
    }

    pub(crate) async fn connect(config: &LdapAuthConfig) -> Result<Self, LdapError> {
        crate::pg_auth::ensure_rustls_ring_provider();
        let timeout = Duration::from_millis(config.timeout_ms.max(100));
        let default_port = if config.use_tls { 636 } else { 389 };
        let (connect_addr, host, port) = split_ldap_server(&config.server, default_port);

        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&connect_addr))
            .await
            .map_err(|_| LdapError::Timeout)??;
        let std_stream = tcp.into_std()?;

        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(timeout)
            .set_std_stream(StdStream::Tcp(std_stream));
        if !config.use_tls && config.use_starttls {
            settings = settings.set_starttls(true);
        }
        if config.use_tls || config.use_starttls {
            if let Some(tls_cfg) = &config.tls {
                let rustls_cfg = build_rustls_client_config(tls_cfg)
                    .map_err(|e| LdapError::Tls(e.to_string()))?;
                settings = settings.set_config(Arc::new(rustls_cfg));
                if tls_cfg.insecure_skip_verify {
                    settings = settings.set_no_tls_verify(true);
                }
            }
        }

        let sni_host = config
            .tls
            .as_ref()
            .and_then(|t| t.server_name.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or(&host);
        let url_host = if sni_host.contains(':') && !sni_host.starts_with('[') {
            format!("[{sni_host}]")
        } else {
            sni_host.to_string()
        };
        let scheme = if config.use_tls { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://{url_host}:{port}");

        let (conn, ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(map_ldap_err)?;
        let driver = tokio::spawn(async move {
            let _ = conn.drive().await;
        });

        Ok(Self {
            ldap,
            driver,
            timeout,
        })
    }

    pub(crate) async fn simple_bind(&mut self, dn: &str, pw: &str) -> Result<u32, LdapError> {
        let res = self
            .ldap
            .with_timeout(self.timeout)
            .simple_bind(dn, pw)
            .await
            .map_err(map_ldap_err)?;
        Ok(res.rc)
    }

    pub(crate) async fn search_paged(
        &mut self,
        base_dn: &str,
        filter: &str,
        attrs: &[&str],
        max_entries: usize,
        page_size: u32,
    ) -> Result<Vec<LdapSearchEntry>, LdapError> {
        let attr_list: Vec<String> = attrs.iter().map(|a| (*a).to_string()).collect();
        let timeout = self.timeout;
        let run = async {
            if page_size > 0 {
                let ps = i32::try_from(page_size).unwrap_or(i32::MAX).max(1);
                let adapters: Vec<Box<dyn Adapter<'_, String, Vec<String>>>> = vec![
                    Box::new(EntriesOnly::new()),
                    Box::new(PagedResults::new(ps)),
                ];
                let mut stream = self
                    .ldap
                    .with_timeout(timeout)
                    .streaming_search_with(adapters, base_dn, Scope::Subtree, filter, attr_list)
                    .await
                    .map_err(map_ldap_err)?;
                collect_search_entries(&mut stream, max_entries).await
            } else {
                let mut stream = self
                    .ldap
                    .with_timeout(timeout)
                    .streaming_search_with(
                        EntriesOnly::new(),
                        base_dn,
                        Scope::Subtree,
                        filter,
                        attr_list,
                    )
                    .await
                    .map_err(map_ldap_err)?;
                collect_search_entries(&mut stream, max_entries).await
            }
        };
        tokio::time::timeout(timeout, run)
            .await
            .map_err(|_| LdapError::Timeout)?
    }

    pub(crate) async fn unbind(&mut self) {
        let _ = self.ldap.with_timeout(self.timeout).unbind().await;
    }
}

#[cfg(feature = "external-db")]
async fn collect_search_entries<'a, S, A>(
    stream: &mut SearchStream<'a, S, A>,
    max_entries: usize,
) -> Result<Vec<LdapSearchEntry>, LdapError>
where
    S: AsRef<str> + Send + Sync + 'a,
    A: AsRef<[S]> + Send + Sync + 'a,
{
    let mut entries = Vec::new();
    while let Some(re) = stream.next().await.map_err(map_ldap_err)? {
        if entries.len() >= max_entries {
            let _ = stream.finish().await;
            return Err(LdapError::TooManyEntries { max: max_entries });
        }
        entries.push(parse_result_entry(re)?);
    }
    let done = stream.finish().await;
    if done.rc == LDAP_RESULT_SUCCESS || done.rc == LDAP_RESULT_NO_SUCH_OBJECT {
        Ok(entries)
    } else {
        Err(LdapError::Protocol(format!(
            "LDAP search failed with code {}: {}",
            done.rc, done.text
        )))
    }
}

#[cfg(feature = "external-db")]
fn parse_result_entry(re: ResultEntry) -> Result<LdapSearchEntry, LdapError> {
    let PL::C(mut children) = re.0.payload else {
        return Err(LdapError::Protocol(
            "LDAP SearchResultEntry missing constructed payload".to_string(),
        ));
    };
    if children.len() < 2 {
        return Err(LdapError::Protocol(
            "LDAP SearchResultEntry truncated".to_string(),
        ));
    }
    let attrs_tag = children.remove(1);
    let dn_tag = children.remove(0);
    let PL::P(dn_bytes) = dn_tag.payload else {
        return Err(LdapError::Protocol(
            "LDAP SearchResultEntry DN not primitive".to_string(),
        ));
    };
    let dn = String::from_utf8_lossy(&dn_bytes).into_owned();
    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();
    if let PL::C(attr_seq) = attrs_tag.payload {
        for partial in attr_seq {
            let PL::C(mut kv) = partial.payload else {
                continue;
            };
            if kv.len() < 2 {
                continue;
            }
            let vals_tag = kv.remove(1);
            let key_tag = kv.remove(0);
            let PL::P(key_bytes) = key_tag.payload else {
                continue;
            };
            let key = String::from_utf8_lossy(&key_bytes).to_ascii_lowercase();
            let mut vals = Vec::new();
            if let PL::C(val_items) = vals_tag.payload {
                for item in val_items {
                    if let PL::P(v) = item.payload {
                        vals.push(String::from_utf8_lossy(&v).into_owned());
                    }
                }
            }
            attributes.entry(key).or_default().extend(vals);
        }
    }
    Ok(LdapSearchEntry { dn, attributes })
}

#[cfg(feature = "external-db")]
fn split_ldap_server(server: &str, default_port: u16) -> (String, String, u16) {
    let trimmed = server
        .trim()
        .strip_prefix("ldaps://")
        .or_else(|| server.trim().strip_prefix("ldap://"))
        .unwrap_or(server.trim());
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (format!("[{host}]:{port}"), host.to_string(), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (format!("{host}:{port}"), host.to_string(), port);
        }
    }
    (
        format!("{trimmed}:{default_port}"),
        trimmed.to_string(),
        default_port,
    )
}

#[cfg(feature = "external-db")]
fn map_ldap_err(err: ldap3::LdapError) -> LdapError {
    match err {
        ldap3::LdapError::Io { source } => LdapError::Io(source),
        ldap3::LdapError::Timeout { .. } => LdapError::Timeout,
        ldap3::LdapError::Rustls { source } => LdapError::Tls(source.to_string()),
        ldap3::LdapError::DNSName { source } => LdapError::Tls(source.to_string()),
        other => LdapError::Protocol(other.to_string()),
    }
}

#[cfg(feature = "external-db")]
struct IdleConn {
    handle: LdapHandle,
    returned_at: Instant,
}

/// Bounded async pool of service-bound `ldap3` connections.
#[cfg(feature = "external-db")]
pub struct LdapPool {
    config: LdapAuthConfig,
    pool_size: usize,
    idle_ttl: Duration,
    permits: Arc<Semaphore>,
    idle: Mutex<VecDeque<IdleConn>>,
    hits: AtomicU64,
    misses: AtomicU64,
    discarded: AtomicU64,
}

#[cfg(feature = "external-db")]
impl std::fmt::Debug for LdapPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapPool")
            .field("server", &self.config.server)
            .field("pool_size", &self.pool_size)
            .field("stats", &self.stats())
            .finish()
    }
}

#[cfg(feature = "external-db")]
impl LdapPool {
    /// Create a bounded LDAP connection pool from `config`.
    pub fn new(config: LdapAuthConfig) -> Self {
        let pool_size = config.pool_size.max(1);
        let idle_ttl = Duration::from_secs(config.pool_idle_timeout_secs.max(5));
        Self {
            config,
            pool_size,
            idle_ttl,
            permits: Arc::new(Semaphore::new(pool_size)),
            idle: Mutex::new(VecDeque::with_capacity(pool_size)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
        }
    }

    /// Acquire a service-bound LDAP connection (reusing a healthy idle socket if available).
    pub async fn acquire(self: &Arc<Self>) -> Result<PooledLdapConn, LdapError> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        let permit = tokio::time::timeout(timeout, Arc::clone(&self.permits).acquire_owned())
            .await
            .map_err(|_| LdapError::Timeout)?
            .map_err(|_| LdapError::Protocol("LDAP pool closed".to_string()))?;

        if let Some(handle) = self.pop_fresh_idle() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(PooledLdapConn {
                pool: Arc::clone(self),
                _permit: permit,
                handle: Some(handle),
                reused: true,
                healthy: false,
            });
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let handle = self.dial_and_service_bind().await?;
        Ok(PooledLdapConn {
            pool: Arc::clone(self),
            _permit: permit,
            handle: Some(handle),
            reused: false,
            healthy: false,
        })
    }

    /// Return current pool reuse and sizing statistics.
    pub fn stats(&self) -> LdapPoolStats {
        LdapPoolStats {
            pool_size: self.pool_size,
            idle_connections: self.idle.lock().len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            discarded: self.discarded.load(Ordering::Relaxed),
        }
    }

    fn pop_fresh_idle(&self) -> Option<LdapHandle> {
        let now = Instant::now();
        let mut queue = self.idle.lock();
        while let Some(entry) = queue.pop_back() {
            if !entry.handle.is_closed() && now.duration_since(entry.returned_at) <= self.idle_ttl {
                return Some(entry.handle);
            }
            self.discarded.fetch_add(1, Ordering::Relaxed);
        }
        None
    }

    async fn dial_and_service_bind(&self) -> Result<LdapHandle, LdapError> {
        let mut handle = LdapHandle::connect(&self.config).await?;
        if let Some(bind_dn) = self.config.bind_dn.as_deref() {
            let bind_pw = self.config.bind_password.as_deref().unwrap_or("");
            let code = handle.simple_bind(bind_dn, bind_pw).await?;
            if code != LDAP_RESULT_SUCCESS {
                handle.unbind().await;
                return Err(LdapError::Protocol(format!(
                    "LDAP service bind failed with code {code}"
                )));
            }
        }
        Ok(handle)
    }

    fn return_idle(&self, handle: LdapHandle) {
        if handle.is_closed() {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut queue = self.idle.lock();
        if queue.len() < self.pool_size {
            queue.push_back(IdleConn {
                handle,
                returned_at: Instant::now(),
            });
        } else {
            self.discarded.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Cancel-safe RAII handle to a checked-out pooled LDAP connection.
///
/// Discards the connection (and aborts its `ldap3` driver task) on drop unless
/// [`Self::mark_healthy`] is called after the in-flight LDAP exchange finishes cleanly,
/// preventing dropped or cancelled futures from returning mid-flight sockets to the idle pool.
#[cfg(feature = "external-db")]
pub struct PooledLdapConn {
    pool: Arc<LdapPool>,
    _permit: OwnedSemaphorePermit,
    handle: Option<LdapHandle>,
    reused: bool,
    healthy: bool,
}

#[cfg(feature = "external-db")]
impl PooledLdapConn {
    /// Return `true` if this connection was reused from the idle pool.
    #[inline]
    pub fn is_reused(&self) -> bool {
        self.reused
    }

    /// Borrow the underlying [`ldap3::Ldap`] handle mutably.
    pub fn ldap_mut(&mut self) -> Option<&mut Ldap> {
        self.handle.as_mut().map(|h| &mut h.ldap)
    }

    pub(crate) fn handle_mut(&mut self) -> Option<&mut LdapHandle> {
        self.handle.as_mut()
    }

    /// Mark this connection healthy so it is returned to `LdapPool` when dropped.
    pub fn mark_healthy(&mut self) {
        self.healthy = true;
    }

    /// Mark this connection broken so it is dropped rather than returned to the pool.
    pub fn mark_broken(&mut self) {
        self.healthy = false;
    }
}

#[cfg(feature = "external-db")]
impl Drop for PooledLdapConn {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        if self.healthy {
            self.pool.return_idle(handle);
        } else {
            self.pool.discarded.fetch_add(1, Ordering::Relaxed);
        }
    }
}
