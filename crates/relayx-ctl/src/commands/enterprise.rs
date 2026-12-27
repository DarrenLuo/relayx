//! Enterprise management CLI handlers: Cluster Links, Rebalance, Namespaces,
//! Plugins, OpenTelemetry OTLP, and OIDC SSO.

use crate::cli::{ClusterLinkCmd, NamespacesCmd, OtelCmd, PluginsCmd, RebalanceCmd, SsoCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Value};

pub(super) async fn cluster_link(
    client: &CtlClient,
    action: ClusterLinkCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ClusterLinkCmd::List => {
            let v = client.get("/api/v5/cluster/links").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("REMOTE", "remote_addr"),
                    ("CONNECTED", "connected"),
                    ("SENT", "sent"),
                    ("RECEIVED", "received"),
                    ("DROPPED", "dropped"),
                ],
            );
            Ok((v, out))
        }
        ClusterLinkCmd::Add {
            name,
            remote_addr,
            topics,
            client_id,
            username,
            password,
        } => {
            let v = client
                .post(
                    "/api/v5/cluster/links",
                    json!({
                        "name": name,
                        "remote_addr": remote_addr,
                        "topics": topics,
                        "client_id": client_id,
                        "username": username,
                        "password": password,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ClusterLinkCmd::Delete { name } => {
            let path = format!("/api/v5/cluster/links/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Cluster link '{}' deleted.", name)))
        }
    }
}

pub(super) async fn rebalance(
    client: &CtlClient,
    action: RebalanceCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        RebalanceCmd::Status => {
            let v = client.get("/api/v5/rebalance").await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        RebalanceCmd::Start {
            conn_evict_rate,
            sess_evict_rate,
        } => {
            let v = client
                .post(
                    "/api/v5/rebalance/start",
                    json!({
                        "conn_evict_rate": conn_evict_rate,
                        "sess_evict_rate": sess_evict_rate,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        RebalanceCmd::Stop => {
            let v = client.post("/api/v5/rebalance/stop", json!({})).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
    }
}

pub(super) async fn namespaces(
    client: &CtlClient,
    action: NamespacesCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        NamespacesCmd::List => {
            let v = client.get("/api/v5/namespaces").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("ENABLED", "enabled"),
                    ("MOUNTPOINT", "mountpoint_prefix"),
                    ("SESSIONS", "active_sessions"),
                    ("MAX_SESS", "max_sessions"),
                    ("RATE_LIM", "rate_limited"),
                ],
            );
            Ok((v, out))
        }
        NamespacesCmd::Create {
            name,
            mountpoint_prefix,
            max_sessions,
            max_messages_per_sec,
            max_bytes_per_sec,
        } => {
            let prefix = mountpoint_prefix.unwrap_or_else(|| format!("{}/", name));
            let v = client
                .post(
                    "/api/v5/namespaces",
                    json!({
                        "name": name,
                        "enabled": true,
                        "mountpoint_prefix": prefix,
                        "max_sessions": max_sessions,
                        "max_messages_per_sec": max_messages_per_sec,
                        "max_bytes_per_sec": max_bytes_per_sec,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        NamespacesCmd::Delete { name } => {
            let path = format!("/api/v5/namespaces/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Namespace '{}' deleted.", name)))
        }
    }
}

pub(super) async fn plugins(
    client: &CtlClient,
    action: PluginsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        PluginsCmd::List => {
            let v = client.get("/api/v5/plugins").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("VERSION", "version"),
                    ("STATUS", "status"),
                    ("DESCRIPTION", "description"),
                ],
            );
            Ok((v, out))
        }
        PluginsCmd::Start { name } => {
            let path = format!("/api/v5/plugins/{}/start", encode_segment(&name));
            let v = client.put(&path, None).await?;
            Ok((v, format!("Plugin '{}' started.", name)))
        }
        PluginsCmd::Stop { name } => {
            let path = format!("/api/v5/plugins/{}/stop", encode_segment(&name));
            let v = client.put(&path, None).await?;
            Ok((v, format!("Plugin '{}' stopped.", name)))
        }
        PluginsCmd::Uninstall { name } => {
            let path = format!("/api/v5/plugins/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Plugin '{}' uninstalled.", name)))
        }
    }
}

pub(super) async fn otel(client: &CtlClient, action: OtelCmd) -> Result<(Value, String), CtlError> {
    match action {
        OtelCmd::Status => {
            let v = client.get("/api/v5/otel").await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
    }
}

pub(super) async fn sso(client: &CtlClient, action: SsoCmd) -> Result<(Value, String), CtlError> {
    match action {
        SsoCmd::Status => {
            let v = client.get("/api/v5/sso").await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
    }
}
