//! Broker readiness, hot TLS certificate reload, and graceful cluster/storage shutdown.

use super::Broker;
use crate::tls::ReloadableTlsAcceptor;
use relayx_cluster::EvictionConfig;
use relayx_security::AuditExportConfig;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl Broker {
    /// Returns `true` when the broker is accepting new traffic, not shutting down,
    /// and not currently in overload protection state (used by Kubernetes `/readyz`).
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
            && !self.shutting_down.load(Ordering::Acquire)
            && !self.security.overload.is_overloaded()
    }

    /// Returns `true` if listeners should accept new inbound connections.
    #[inline]
    pub fn is_accepting(&self) -> bool {
        self.accepting.load(Ordering::Acquire)
    }

    /// Returns `true` once graceful shutdown has been initiated.
    #[inline]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Explicitly toggle whether listeners accept new connections (e.g. during drain).
    pub fn set_accepting(&self, accepting: bool) {
        self.accepting.store(accepting, Ordering::Release);
    }

    /// Register a hot-reloadable TLS/mTLS acceptor on the broker so `SIGHUP` and the
    /// management API can rotate certificates via [`Broker::reload_tls_certs`].
    pub fn set_tls_acceptor(&self, acceptor: ReloadableTlsAcceptor) {
        *self.tls_acceptor.write() = Some(acceptor);
    }

    /// Retrieve the registered reloadable TLS/mTLS acceptor, if TLS is enabled.
    pub fn get_tls_acceptor(&self) -> Option<ReloadableTlsAcceptor> {
        self.tls_acceptor.read().clone()
    }

    /// Hot-reload TLS/mTLS certificates from disk without dropping existing connections.
    ///
    /// Returns the new certificate generation counter on success. If loading fails, the
    /// previously active certificate remains in service.
    pub fn reload_tls_certs(&self) -> std::io::Result<u64> {
        let mut reloaded_gen: Option<u64> = None;
        if let Some(acc) = self.tls_acceptor.read().clone() {
            let generation = acc.reload()?;
            reloaded_gen = Some(generation);
        }
        if let Some(dyn_gen) = self.listeners.reload_all_tls()? {
            reloaded_gen = Some(reloaded_gen.map_or(dyn_gen, |prev| prev.max(dyn_gen)));
        }
        if let Some(generation) = reloaded_gen {
            tracing::info!(generation, "Hot-reloaded TLS/mTLS certificates");
            return Ok(generation);
        }
        let (cert_path, key_path, ca_path) = {
            let cfg = self.runtime_config.read();
            (
                cfg.tls_cert_path.clone(),
                cfg.tls_key_path.clone(),
                cfg.tls_ca_cert_path.clone(),
            )
        };
        let cert = cert_path.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "TLS certificate path not configured",
            )
        })?;
        let key = key_path.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "TLS private key path not configured",
            )
        })?;
        let acc = ReloadableTlsAcceptor::from_paths(&cert, &key, ca_path.as_deref())?;
        *self.tls_acceptor.write() = Some(acc);
        tracing::info!(
            generation = 1,
            "Loaded TLS/mTLS certificates via hot reload"
        );
        Ok(1)
    }

    /// Execute production graceful shutdown:
    /// 1. Mark node unready (`/readyz` -> 503) and stop accepting new connections.
    /// 2. If clustered with healthy peers, trigger `EvictionAgent` session drain & leave cluster.
    /// 3. Notify active MQTT clients (`0x8B ServerShuttingDown`).
    /// 4. Drain connection tasks before finalizing subsystems and offline sessions.
    /// 5. Flush and compact durable storage segments to an atomic CRC32-verified snapshot.
    pub async fn begin_graceful_shutdown(&self, timeout: Duration) {
        self.accepting.store(false, Ordering::Release);
        if self.shutting_down.swap(true, Ordering::AcqRel) {
            return;
        }
        let deadline = Instant::now() + timeout;
        tracing::info!(
            timeout_ms = timeout.as_millis() as u64,
            "Beginning graceful broker shutdown..."
        );

        self.evict_cluster_on_shutdown(deadline).await;
        self.cm.shutdown_all();
        let unfinished = self.cm.wait_connection_tasks_drain(deadline).await;
        if unfinished > 0 {
            tracing::warn!(
                unfinished,
                "Connection tasks still running at graceful shutdown deadline"
            );
        }
        self.finalize_subsystems();
        self.compact_storage_on_shutdown(deadline).await;
    }

    async fn evict_cluster_on_shutdown(&self, deadline: Instant) {
        if !self.cluster.config.enabled || self.cluster.connected_peer_count() == 0 {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            let evict_budget = remaining.mul_f64(0.6).max(Duration::from_millis(200));
            let evict_cfg = EvictionConfig {
                conn_evict_rate: 10_000,
                sess_evict_rate: 10_000,
                wait_takeover_ms: 0,
                ..EvictionConfig::default()
            };
            match tokio::time::timeout(evict_budget, self.cluster.evict_all(evict_cfg)).await {
                Ok(Ok(report)) => tracing::info!(
                    evicted = report.evicted_connections,
                    migrated = report.migrated_sessions,
                    failed = report.failed_migrations,
                    "Graceful cluster session eviction complete"
                ),
                Ok(Err(e)) => tracing::warn!("Cluster session eviction skipped/failed: {}", e),
                Err(_) => tracing::warn!("Cluster session eviction hit shutdown timeout"),
            }
        }
        let leave_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(2));
        if !leave_budget.is_zero() {
            let _ = tokio::time::timeout(leave_budget, self.cluster.leave()).await;
        }
    }

    async fn compact_storage_on_shutdown(&self, deadline: Instant) {
        if self.durable_storage.is_none()
            && self.durable_timers.is_none()
            && self.durable_sessions.is_none()
            && self.lsm_store.is_none()
        {
            return;
        }
        let ds_opt = self.durable_storage.clone();
        let dt_opt = self.durable_timers.clone();
        let dss_opt = self.durable_sessions.clone();
        let lsm_opt = self.lsm_store.clone();
        let flush_budget = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(250));
        match tokio::time::timeout(
            flush_budget,
            tokio::task::spawn_blocking(move || {
                if let Some(ds) = ds_opt {
                    ds.compact_now()?;
                }
                if let Some(dt) = dt_opt {
                    dt.compact()?;
                }
                if let Some(dss) = dss_opt {
                    dss.compact()?;
                }
                if let Some(lsm) = lsm_opt {
                    lsm.flush()?;
                }
                Ok::<(), std::io::Error>(())
            }),
        )
        .await
        {
            Ok(Ok(Ok(()))) => tracing::info!("Durable storage flushed and compacted cleanly"),
            Ok(Ok(Err(e))) => tracing::warn!("Durable storage flush error during shutdown: {}", e),
            Ok(Err(e)) => tracing::warn!("Durable storage flush task join error: {}", e),
            Err(_) => tracing::warn!("Durable storage flush timed out during shutdown"),
        }
    }

    /// Cleanly shut down all broker subsystems (listeners, OTel, links, delayed timers, bridges, gateways, connections).
    pub fn shutdown_subsystems(&self) {
        // A listener can receive its stop signal during the graceful drain.
        // In that case the owner of the barrier also owns finalization.
        if !self.is_shutting_down() {
            self.finalize_subsystems();
        }
    }

    fn finalize_subsystems(&self) {
        if self.cm.subsystems_stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.accepting.store(false, Ordering::Release);
        if !self.is_shutting_down() {
            self.cm.shutdown_all();
        }
        self.listeners.shutdown_all();
        self.otel.shutdown();
        self.cluster.cluster_links.stop_all();
        self.delayed.stop_timers();
        self.bridges.shutdown_all();
        self.gateways.shutdown_all();
        self.extsub.stop_all();
        let _ = self.a2a_sweeper_stop.send(true);
        let audit_status = self.security.audit.export_status();
        if audit_status.enabled {
            let _ = self.security.audit.configure_export(AuditExportConfig {
                enabled: false,
                syslog_udp_addr: audit_status.syslog_udp_addr,
                syslog_tcp_addr: audit_status.syslog_tcp_addr,
                syslog_facility: audit_status.syslog_facility,
                syslog_app_name: audit_status.syslog_app_name,
                webhook_url: audit_status.webhook_url,
                webhook_auth_header: None,
                batch_size: audit_status.batch_size,
                flush_interval_ms: audit_status.flush_interval_ms,
            });
        }
        if let Some(ds) = &self.durable_sessions {
            self.cm.flush_all_parked_to_durable(ds, &self.metrics);
        }
        if let Some(lsm) = &self.lsm_store {
            if let Err(e) = lsm.flush() {
                tracing::warn!("LSM durable store flush error during shutdown: {}", e);
            }
        }
        if let Some(mr) = self.cluster.multi_raft_ds() {
            if let Err(e) = mr.flush() {
                tracing::warn!("Multi-Raft DS flush error during shutdown: {}", e);
            }
        }
        for entry in self.gateway_sessions.iter() {
            for sub in entry.value().subs.iter() {
                sub.value().abort();
            }
        }
        self.gateway_sessions.clear();
    }
}
