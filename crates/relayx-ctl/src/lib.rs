//! `relayx-ctl`: EMQX v5 compatible management CLI library & command dispatcher.

pub mod cli;
pub mod client;
pub mod commands;
pub mod format;
pub mod migrate;

#[cfg(test)]
mod tests;

pub use client::CtlError;
pub use commands::dispatch;

use crate::cli::{Cli, Commands, OperatorArgs};
use crate::client::CtlClient;
use relayx_cluster::k8s_operator::{run_operator_loop, K8sClientConfig, OperatorReconciler};
use std::time::Duration;
use tokio::sync::watch;

/// Execute a parsed `Cli` command against the management API (or locally for `migrate-config` / `operator`)
/// and return formatted output text. An unsuccessful operation with a valid
/// response returns [CtlError::CommandFailed] with both output formats.
pub async fn execute(cli: Cli) -> Result<String, CtlError> {
    if let Commands::MigrateConfig {
        input,
        output,
        dry_run,
    } = cli.command
    {
        return commands::run_migrate_config(commands::MigrateConfigOpts {
            input,
            output,
            dry_run,
            as_json: cli.json,
        });
    }
    if let Commands::Operator(args) = cli.command {
        return run_operator_command(args, cli.token, cli.timeout, cli.json).await;
    }

    let base_url = cli
        .url
        .or_else(|| env_with_fallback("RELAYX_API_URL", "RUST_EMQX_API_URL"))
        .unwrap_or_else(|| "http://127.0.0.1:18083".to_string());
    let token = cli
        .token
        .or_else(|| env_with_fallback("RELAYX_TOKEN", "RUST_EMQX_TOKEN"));
    let api_key_val = cli
        .api_key
        .or_else(|| env_with_fallback("RELAYX_API_KEY", "RUST_EMQX_API_KEY"));
    let api_secret_val = cli
        .api_secret
        .or_else(|| env_with_fallback("RELAYX_API_SECRET", "RUST_EMQX_API_SECRET"));
    let api_key = api_key_val.map(|k| (k, api_secret_val.unwrap_or_default()));

    let client = CtlClient::new(base_url, token, api_key, cli.timeout)?;
    let raw_json = cli.json;

    let (val, rendered) = dispatch(&client, cli.command).await?;
    if raw_json {
        Ok(serde_json::to_string_pretty(&val).unwrap_or_default())
    } else {
        Ok(rendered)
    }
}

fn env_with_fallback(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var(legacy).ok().filter(|v| !v.is_empty()))
}

async fn run_operator_command(
    args: OperatorArgs,
    cli_token: Option<String>,
    timeout_secs: u64,
    as_json: bool,
) -> Result<String, CtlError> {
    let once = args.once;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let operator = run_operator_with_shutdown(args, cli_token, timeout_secs, as_json, shutdown_rx);
    tokio::pin!(operator);
    tokio::select! {
        result = &mut operator => result,
        signal = tokio::signal::ctrl_c(), if !once => {
            signal.map_err(|e| CtlError::InvalidArg(format!("operator signal error: {e}")))?;
            shutdown_tx.send_replace(true);
            operator.await
        }
    }
}

async fn run_operator_with_shutdown(
    args: OperatorArgs,
    cli_token: Option<String>,
    timeout_secs: u64,
    as_json: bool,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<String, CtlError> {
    let mgmt_token = cli_token.or_else(|| env_with_fallback("RELAYX_TOKEN", "RUST_EMQX_TOKEN"));
    let kube_token = args.kube_token;
    let cfg = if let Some(api_url) = args.api_server {
        K8sClientConfig {
            api_server_url: api_url,
            bearer_token: kube_token,
            ca_cert_pem: None,
            management_api_base: args.mgmt_url,
            management_bearer_token: mgmt_token,
            timeout_secs: timeout_secs.max(1),
        }
    } else {
        let mut in_cluster = K8sClientConfig::in_cluster()
            .map_err(|e| CtlError::InvalidArg(format!("Kubernetes operator config error: {e}")))?;
        in_cluster.timeout_secs = timeout_secs.max(1);
        if let Some(mgmt) = args.mgmt_url {
            in_cluster.management_api_base = Some(mgmt);
        }
        if let Some(tok) = mgmt_token {
            in_cluster.management_bearer_token = Some(tok);
        }
        if let Some(tok) = kube_token.filter(|_| in_cluster.bearer_token.is_none()) {
            in_cluster.bearer_token = Some(tok);
        }
        in_cluster
    };

    if args.once {
        let reconciler = OperatorReconciler::new(cfg)
            .map_err(|e| CtlError::InvalidArg(format!("failed to init K8s operator: {e}")))?;
        let reports = reconciler
            .reconcile_all(args.namespace.as_deref())
            .await
            .map_err(|e| CtlError::InvalidArg(format!("operator reconcile failed: {e}")))?;
        return if as_json {
            Ok(serde_json::to_string_pretty(&reports).unwrap_or_default())
        } else {
            Ok(format!(
                "Reconciled {} RelayXCluster resource(s).",
                reports.len()
            ))
        };
    }

    run_operator_loop(
        cfg,
        args.namespace,
        Duration::from_secs(args.poll_interval_secs.max(1)),
        shutdown_rx,
    )
    .await
    .map_err(|e| CtlError::InvalidArg(format!("operator loop exited with error: {e}")))?;
    let message = "RelayX Kubernetes operator stopped cleanly.";
    if as_json {
        Ok(serde_json::to_string_pretty(&serde_json::json!({
            "status": "stopped",
            "message": message,
        }))
        .unwrap_or_default())
    } else {
        Ok(message.to_string())
    }
}
