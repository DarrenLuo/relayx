//! Query, metrics, circuit-breaker reset, and view projection methods for [`ExHookManager`].

use super::breaker::AtomicMetrics;
use super::{ExHookError, ExHookManager, ParsedRemoteHook, RemoteServerEntry};
use crate::types::{
    ExHookMetricsView, ExHookServerConfig, ExHookServerView, HookPoint, HookSpec,
    RegisteredHookView,
};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

impl ExHookManager {
    /// List all registered external ExHook servers in descending priority order.
    pub fn list_servers(&self) -> Vec<ExHookServerView> {
        let mut entries: Vec<_> = self
            .servers
            .iter()
            .map(|e| (e.seq, server_to_view(&e)))
            .collect();
        entries.sort_by_key(|(seq, view)| (std::cmp::Reverse(view.priority), *seq));
        entries.into_iter().map(|(_, view)| view).collect()
    }

    /// Look up a single external ExHook server view by name.
    pub fn get_server(&self, name: &str) -> Option<ExHookServerView> {
        self.servers.get(name).map(|e| server_to_view(e.value()))
    }

    /// Return a cloned copy of the server's full `ExHookServerConfig`.
    pub fn get_server_config(&self, name: &str) -> Option<ExHookServerConfig> {
        self.servers
            .get(name)
            .map(|e| e.generation.read().config.clone())
    }

    /// Return detailed resilience, latency, error, and circuit-breaker metrics for a server.
    pub fn get_server_metrics(&self, name: &str) -> Option<ExHookMetricsView> {
        self.servers.get(name).map(|e| {
            let (st, fails) = e.value().breaker.snapshot_state();
            e.value().metrics.server_snapshot(st, fails)
        })
    }

    /// List detailed metrics for all registered external ExHook servers.
    pub fn list_server_metrics(&self) -> Vec<(String, ExHookMetricsView)> {
        self.servers
            .iter()
            .map(|e| {
                let (st, fails) = e.value().breaker.snapshot_state();
                (
                    e.key().clone(),
                    e.value().metrics.server_snapshot(st, fails),
                )
            })
            .collect()
    }

    /// Manually reset a server's circuit breaker back to `Closed`.
    pub fn reset_circuit_breaker(&self, name: &str) -> Result<(), ExHookError> {
        let entry = self.server(name)?;
        let generation = entry.generation.read();
        entry.breaker.reset();
        if generation.config.enable {
            entry.set_status("connected".into());
        }
        Ok(())
    }

    /// List hooks registered under external ExHook server `name`.
    pub fn list_server_hooks(&self, name: &str) -> Option<Vec<RegisteredHookView>> {
        let entry = self.servers.get(name)?;
        Some(server_hooks(&entry))
    }

    /// List all local, plugin, and external hooks sorted by descending priority.
    pub fn list_all_hooks(&self) -> Vec<RegisteredHookView> {
        let mut out = Vec::new();
        {
            let locals = self.local_hooks.read();
            for h in locals.iter() {
                out.push(RegisteredHookView {
                    name: h.hook.as_str().to_string(),
                    owner: h.owner.clone(),
                    kind: "local".to_string(),
                    priority: h.priority.load(Ordering::Acquire),
                    enable: h.enable.load(Ordering::Acquire),
                    topics: h.topics.clone(),
                    metrics: h.metrics.snapshot(),
                });
            }
        }
        for srv in self.servers.iter() {
            out.extend(server_hooks(&srv));
        }
        out.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }
}

fn server_hooks(entry: &RemoteServerEntry) -> Vec<RegisteredHookView> {
    let generation = entry.generation.read();
    let cfg = &generation.config;
    generation
        .hooks
        .iter()
        .map(|h| RegisteredHookView {
            name: h.hook.as_str().to_owned(),
            owner: cfg.name.clone(),
            kind: "exhook".into(),
            priority: cfg.priority,
            enable: cfg.enable,
            topics: h.topics.clone(),
            metrics: h.metrics.snapshot(),
        })
        .collect()
}

pub(super) fn parse_hook_specs(specs: &[HookSpec]) -> Result<Vec<ParsedRemoteHook>, ExHookError> {
    let mut parsed = Vec::with_capacity(specs.len());
    for s in specs {
        let hp = HookPoint::from_str(&s.name).map_err(ExHookError::InvalidHook)?;
        parsed.push(ParsedRemoteHook {
            hook: hp,
            topics: s.topics.clone(),
            request_timeout_ms: s.request_timeout_ms,
            metrics: Arc::new(AtomicMetrics::default()),
        });
    }
    Ok(parsed)
}

pub(super) fn server_to_view(entry: &RemoteServerEntry) -> ExHookServerView {
    let generation = entry.generation.read();
    let cfg = &generation.config;
    let status = entry.status.read().clone();
    let (circuit_state, consecutive_failures) = entry.breaker.snapshot_state();
    let server_metrics = entry
        .metrics
        .server_snapshot(circuit_state, consecutive_failures);
    ExHookServerView {
        name: cfg.name.clone(),
        url: cfg.url.clone(),
        protocol: cfg.protocol,
        enable: cfg.enable,
        priority: cfg.priority,
        status,
        failed_action: cfg.failed_action,
        request_timeout_ms: cfg.request_timeout_ms,
        failure_threshold: cfg.failure_threshold,
        reset_timeout_ms: cfg.reset_timeout_ms,
        circuit_state,
        hooks: cfg.hooks.clone(),
        metrics: entry.metrics.snapshot(),
        server_metrics,
    }
}
