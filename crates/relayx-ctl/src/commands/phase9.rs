//! Phase 9 CLI command handlers: External gRPC Connector Plugins (`connector-plugins`)
//! and Enterprise SIEM Audit Export (`audit-export`).

use crate::cli::{AuditExportCmd, ConnectorPluginsCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Map, Value};

pub(super) async fn connector_plugins(
    client: &CtlClient,
    action: ConnectorPluginsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ConnectorPluginsCmd::List => {
            let v = client.get("/api/v5/connector_plugins").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("PLUGIN_ID", "plugin_id"),
                    ("DISPLAY_NAME", "display_name"),
                    ("VERSION", "version"),
                    ("ENDPOINT", "endpoint"),
                    ("HEALTHY", "healthy"),
                ],
            );
            Ok((v, out))
        }
        ConnectorPluginsCmd::Show { id } => {
            let path = format!("/api/v5/connector_plugins/{}", encode_segment(&id));
            let v = client.get(&path).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        ConnectorPluginsCmd::Register {
            endpoint,
            timeout_ms,
            tls_ca_pem,
        } => {
            let mut body = Map::new();
            body.insert("endpoint".to_string(), json!(endpoint));
            body.insert("timeout_ms".to_string(), json!(timeout_ms));
            if let Some(ca) = tls_ca_pem {
                body.insert("tls_ca_pem".to_string(), json!(ca));
            }
            let v = client
                .post("/api/v5/connector_plugins", Value::Object(body))
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ConnectorPluginsCmd::Refresh { id } => {
            let path = format!("/api/v5/connector_plugins/{}/refresh", encode_segment(&id));
            let v = client.post(&path, json!({})).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ConnectorPluginsCmd::Delete { id } => {
            let path = format!("/api/v5/connector_plugins/{}", encode_segment(&id));
            let v = client.delete(&path).await?;
            Ok((v, format!("Connector plugin '{id}' unregistered.")))
        }
    }
}

pub(super) async fn audit_export(
    client: &CtlClient,
    action: AuditExportCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        AuditExportCmd::Status => {
            let v = client.get("/api/v5/audit/export").await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        AuditExportCmd::Configure(cfg) => {
            let mut body = Map::new();
            body.insert("enabled".to_string(), json!(cfg.enabled && !cfg.disabled));
            body.insert("syslog_facility".to_string(), json!(cfg.syslog_facility));
            body.insert("syslog_app_name".to_string(), json!(cfg.syslog_app_name));
            body.insert("batch_size".to_string(), json!(cfg.batch_size));
            body.insert(
                "flush_interval_ms".to_string(),
                json!(cfg.flush_interval_ms),
            );
            if let Some(udp) = cfg.syslog_udp_addr {
                body.insert("syslog_udp_addr".to_string(), json!(udp));
            }
            if let Some(tcp) = cfg.syslog_tcp_addr {
                body.insert("syslog_tcp_addr".to_string(), json!(tcp));
            }
            if let Some(url) = cfg.webhook_url {
                body.insert("webhook_url".to_string(), json!(url));
            }
            if let Some(hdr) = cfg.webhook_auth_header {
                body.insert("webhook_auth_header".to_string(), json!(hdr));
            }
            let v = client
                .put("/api/v5/audit/export", Some(Value::Object(body)))
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        AuditExportCmd::Test => {
            let v = client
                .post_json_strict("/api/v5/audit/export/test", json!({}))
                .await?;
            let out = format_kv(&v);
            if v["ok"] == false || v["passed"] == false {
                return Err(CtlError::CommandFailed {
                    message: "audit export test failed",
                    json: v,
                    text: out,
                });
            }
            Ok((v, out))
        }
    }
}
