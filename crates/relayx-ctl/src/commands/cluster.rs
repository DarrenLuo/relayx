//! Cluster, node status, listeners, live monitor, and health/readiness probe commands.

use crate::cli::ClusterCmd;
use crate::client::{CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Value};

pub(super) async fn status(client: &CtlClient) -> Result<(Value, String), CtlError> {
    let v = client.get("/api/v5/status").await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn nodes(client: &CtlClient) -> Result<(Value, String), CtlError> {
    let v = client.get("/api/v5/nodes").await?;
    let rows = extract_array(&v);
    let out = format_table(
        &rows,
        &[
            ("NODE", "node"),
            ("ROLE", "role"),
            ("STATUS", "node_status"),
            ("CONNS", "connections"),
            ("SUBS", "subscriptions"),
            ("MSG_IN", "messages_received"),
            ("MSG_OUT", "messages_sent"),
            ("UPTIME(s)", "uptime"),
        ],
    );
    Ok((v, out))
}

pub(super) async fn cluster(
    client: &CtlClient,
    action: ClusterCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ClusterCmd::Status => {
            let v = client.get("/api/v5/cluster").await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ClusterCmd::Raft => {
            let v = client.get("/api/v5/cluster/raft").await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        ClusterCmd::Join { addr } => {
            let v = client
                .post("/api/v5/cluster/join", json!({ "addr": addr }))
                .await?;
            Ok((
                v.clone(),
                format!("Cluster join requested: {}", format_kv(&v)),
            ))
        }
        ClusterCmd::Leave => {
            let v = client.post("/api/v5/cluster/leave", json!({})).await?;
            Ok((
                v.clone(),
                format!("Cluster leave executed: {}", format_kv(&v)),
            ))
        }
        ClusterCmd::Link { action } => super::enterprise::cluster_link(client, action).await,
    }
}

pub(super) async fn monitor(client: &CtlClient) -> Result<(Value, String), CtlError> {
    let v = client.get("/api/v5/monitor_current").await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn health(client: &CtlClient) -> Result<(Value, String), CtlError> {
    let live = client.get("/healthz").await?;
    let ready = match client.get("/readyz").await {
        Ok(v) => v,
        Err(CtlError::Api { status, body }) => {
            json!({ "status": "not_ready", "http_status": status, "detail": body })
        }
        Err(e) => return Err(e),
    };
    let combined = json!({ "healthz": live, "readyz": ready });
    let out = serde_json::to_string_pretty(&combined).unwrap_or_default();
    Ok((combined, out))
}
