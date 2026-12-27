//! Observability, governance, extensions, configs, backup/restore, and local config migration.

use crate::cli::{AlarmsCmd, BackupCmd, BridgesCmd, ConfigsCmd, ExhookCmd, GatewaysCmd, TraceCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use crate::migrate;
use serde_json::{json, Value};

pub(crate) struct MigrateConfigOpts {
    pub(crate) input: String,
    pub(crate) output: Option<String>,
    pub(crate) dry_run: bool,
    pub(crate) as_json: bool,
}

pub(crate) fn run_migrate_config(opts: MigrateConfigOpts) -> Result<String, CtlError> {
    let MigrateConfigOpts {
        input,
        output,
        dry_run,
        as_json,
    } = opts;
    let raw = std::fs::read_to_string(&input)
        .map_err(|e| CtlError::InvalidArg(format!("failed to read '{}': {}", input, e)))?;
    let report = migrate::migrate_hocon_to_toml(&raw).map_err(CtlError::InvalidArg)?;
    if !dry_run {
        if let Some(out_path) = &output {
            std::fs::write(out_path, &report.toml).map_err(|e| {
                CtlError::InvalidArg(format!("failed to write '{}': {}", out_path, e))
            })?;
        }
    }
    if as_json {
        return Ok(serde_json::to_string_pretty(&json!({
            "mapped_keys": report.mapped_keys,
            "warnings": report.warnings,
            "written_to": if dry_run { None } else { output },
            "toml": report.toml,
        }))
        .unwrap_or_default());
    }
    let mut msg = String::new();
    if let Some(out_path) = &output {
        if dry_run {
            msg.push_str(&format!("# Dry-run only (not written to {})\n", out_path));
        } else {
            msg.push_str(&format!(
                "# Migrated {} keys to {}\n",
                report.mapped_keys, out_path
            ));
        }
    }
    if !report.warnings.is_empty() {
        msg.push_str("# Migration warnings:\n");
        for w in &report.warnings {
            msg.push_str(&format!("#   - {}\n", w));
        }
        msg.push('\n');
    }
    if dry_run || output.is_none() {
        msg.push_str(&report.toml);
    }
    Ok(msg.trim_end().to_string())
}

pub(super) async fn alarms(
    client: &CtlClient,
    action: AlarmsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        AlarmsCmd::List { history } => {
            let path = if history {
                "/api/v5/alarms?activated=false"
            } else {
                "/api/v5/alarms"
            };
            let v = client.get(path).await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("NODE", "node"),
                    ("ACTIVE", "activated"),
                    ("MESSAGE", "message"),
                ],
            );
            Ok((v, out))
        }
    }
}

pub(super) async fn metrics(client: &CtlClient) -> Result<(Value, String), CtlError> {
    let v = client.get("/api/v5/metrics").await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn stats(client: &CtlClient) -> Result<(Value, String), CtlError> {
    let v = client.get("/api/v5/stats").await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn trace(
    client: &CtlClient,
    action: TraceCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        TraceCmd::List => {
            let v = client.get("/api/v5/trace").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("TYPE", "type"),
                    ("FILTER", "filter"),
                    ("STATUS", "status"),
                    ("EVENTS", "event_count"),
                ],
            );
            Ok((v, out))
        }
        TraceCmd::Start {
            name,
            filter_type,
            value,
            duration_secs,
        } => {
            let mut body = json!({
                "name": name,
                "type": filter_type,
                "duration_secs": duration_secs,
            });
            if let Some(map) = body.as_object_mut() {
                map.insert(filter_type.clone(), Value::String(value));
            }
            let v = client.post("/api/v5/trace", body).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        TraceCmd::Stop { name } => {
            let path = format!("/api/v5/trace/{}/stop", encode_segment(&name));
            let v = client.put(&path, None).await?;
            Ok((v, format!("Trace '{}' stopped.", name)))
        }
        TraceCmd::Log { name } => {
            let path = format!("/api/v5/trace/{}/log", encode_segment(&name));
            let v = client.get(&path).await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("TS_MS", "timestamp_ms"),
                    ("EVENT", "event"),
                    ("CLIENTID", "clientid"),
                    ("TOPIC", "topic"),
                    ("DETAIL", "detail"),
                ],
            );
            Ok((v, out))
        }
        TraceCmd::Delete { name } => {
            let path = format!("/api/v5/trace/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Trace '{}' deleted.", name)))
        }
    }
}

pub(super) async fn gateways(
    client: &CtlClient,
    action: GatewaysCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        GatewaysCmd::List => {
            let v = client.get("/api/v5/gateways").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("STATUS", "status"),
                    ("LISTEN", "listen_addr"),
                    ("CONNECTIONS", "current_connections"),
                ],
            );
            Ok((v, out))
        }
        GatewaysCmd::Show { name } => {
            let path = format!("/api/v5/gateways/{}", encode_segment(&name));
            let v = client.get(&path).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
    }
}

pub(super) async fn bridges(
    client: &CtlClient,
    action: BridgesCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        BridgesCmd::List => {
            let v = client.get("/api/v5/bridges").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("ID", "id"),
                    ("TYPE", "type"),
                    ("STATUS", "status"),
                    ("ENABLE", "enable"),
                    ("MATCHED", "metrics.matched"),
                    ("SUCCESS", "metrics.success"),
                ],
            );
            Ok((v, out))
        }
        BridgesCmd::Show { id } => {
            let path = format!("/api/v5/bridges/{}", encode_segment(&id));
            let v = client.get(&path).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        BridgesCmd::Delete { id } => {
            let path = format!("/api/v5/bridges/{}", encode_segment(&id));
            let v = client.delete(&path).await?;
            Ok((v, format!("Bridge '{}' deleted.", id)))
        }
    }
}

pub(super) async fn exhook(
    client: &CtlClient,
    action: ExhookCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ExhookCmd::List => {
            let v = client.get("/api/v5/exhook").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("URL", "url"),
                    ("PROTOCOL", "protocol"),
                    ("STATUS", "status"),
                    ("PRIO", "priority"),
                    ("ENABLE", "enable"),
                ],
            );
            Ok((v, out))
        }
        ExhookCmd::Enable { name } => {
            let path = format!("/api/v5/exhook/{}", encode_segment(&name));
            let v = client.put(&path, Some(json!({ "enable": true }))).await?;
            Ok((v, format!("ExHook '{}' enabled.", name)))
        }
        ExhookCmd::Disable { name } => {
            let path = format!("/api/v5/exhook/{}", encode_segment(&name));
            let v = client.put(&path, Some(json!({ "enable": false }))).await?;
            Ok((v, format!("ExHook '{}' disabled.", name)))
        }
        ExhookCmd::Delete { name } => {
            let path = format!("/api/v5/exhook/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("ExHook '{}' deleted.", name)))
        }
    }
}

pub(super) async fn configs(
    client: &CtlClient,
    action: ConfigsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ConfigsCmd::Get => {
            let v = client.get("/api/v5/configs").await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        ConfigsCmd::Set { patch_json } => {
            let patch: Value = serde_json::from_str(&patch_json)
                .map_err(|e| CtlError::InvalidArg(format!("invalid JSON patch: {}", e)))?;
            let v = client.put("/api/v5/configs", Some(patch)).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
    }
}

pub(super) async fn backup(
    client: &CtlClient,
    action: BackupCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        BackupCmd::Export { output } => {
            let v = client.post("/api/v5/data/export", json!({})).await?;
            let pretty = serde_json::to_string_pretty(&v).unwrap_or_default();
            if let Some(path) = output {
                std::fs::write(&path, &pretty).map_err(|e| {
                    CtlError::InvalidArg(format!("failed to write backup '{}': {}", path, e))
                })?;
                Ok((v, format!("Backup exported to '{}'.", path)))
            } else {
                Ok((v, pretty))
            }
        }
        BackupCmd::Import { input } => {
            let raw = std::fs::read_to_string(&input).map_err(|e| {
                CtlError::InvalidArg(format!("failed to read backup '{}': {}", input, e))
            })?;
            let payload: Value = serde_json::from_str(&raw).map_err(|e| {
                CtlError::InvalidArg(format!("invalid backup JSON '{}': {}", input, e))
            })?;
            let v = client.post("/api/v5/data/import", payload).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
    }
}
