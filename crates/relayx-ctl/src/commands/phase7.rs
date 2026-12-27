//! Phase 7A CLI command handlers: Listeners CRUD, Connectors, MQTT Queues, and MQTT Streams.

use crate::cli::{ConnectorsCmd, ListenersCmd, QueuesCmd, StreamsCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Value};

pub(super) async fn listeners(
    client: &CtlClient,
    action: Option<ListenersCmd>,
) -> Result<(Value, String), CtlError> {
    match action.unwrap_or(ListenersCmd::List) {
        ListenersCmd::List => {
            let v = client.get("/api/v5/listeners").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("ID", "id"),
                    ("TYPE", "type"),
                    ("BIND", "bind"),
                    ("RUNNING", "running"),
                    ("CONNS", "current_connections"),
                    ("MAX_CONNS", "max_connections"),
                ],
            );
            Ok((v, out))
        }
        ListenersCmd::Show { id } => {
            let path = format!("/api/v5/listeners/{}", encode_segment(&id));
            let v = client.get(&path).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ListenersCmd::Create {
            id,
            kind,
            bind,
            max_connections,
            max_conn_rate,
            ws_path,
            disabled,
        } => {
            let v = client
                .post(
                    "/api/v5/listeners",
                    json!({
                        "id": id,
                        "kind": kind,
                        "bind_addr": bind,
                        "enabled": !disabled,
                        "max_connections": max_connections,
                        "max_conn_rate": max_conn_rate,
                        "ws_path": ws_path,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ListenersCmd::Start { id } => listener_lifecycle(client, &id, "start").await,
        ListenersCmd::Stop { id } => listener_lifecycle(client, &id, "stop").await,
        ListenersCmd::Restart { id } => listener_lifecycle(client, &id, "restart").await,
        ListenersCmd::Delete { id } => {
            let path = format!("/api/v5/listeners/{}", encode_segment(&id));
            let v = client.delete(&path).await?;
            Ok((v, format!("Listener '{}' deleted.", id)))
        }
    }
}

async fn listener_lifecycle(
    client: &CtlClient,
    id: &str,
    op: &str,
) -> Result<(Value, String), CtlError> {
    let path = format!("/api/v5/listeners/{}/{}", encode_segment(id), op);
    let v = client.post(&path, json!({})).await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn connectors(
    client: &CtlClient,
    action: ConnectorsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ConnectorsCmd::List => {
            let v = client.get("/api/v5/connectors").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("KIND", "kind"),
                    ("ENABLED", "enabled"),
                    ("STATUS", "status"),
                    ("DESCRIPTION", "description"),
                ],
            );
            Ok((v, out))
        }
        ConnectorsCmd::Show { name } => {
            let path = format!("/api/v5/connectors/{}", encode_segment(&name));
            let v = client.get(&path).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        ConnectorsCmd::Create {
            name,
            kind,
            config,
            description,
            disabled,
        } => {
            let cfg_val: Value = serde_json::from_str(&config).map_err(|e| {
                CtlError::InvalidArg(format!("invalid JSON for --config '{}': {}", config, e))
            })?;
            let v = client
                .post(
                    "/api/v5/connectors",
                    json!({
                        "name": name,
                        "kind": kind,
                        "enabled": !disabled,
                        "config": cfg_val,
                        "description": description,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ConnectorsCmd::Probe { name } => {
            let path = format!("/api/v5/connectors/{}/probe", encode_segment(&name));
            let v = client.post(&path, json!({})).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ConnectorsCmd::Delete { name, force } => {
            let suffix = if force { "?force=true" } else { "" };
            let path = format!("/api/v5/connectors/{}{}", encode_segment(&name), suffix);
            let v = client.delete(&path).await?;
            Ok((v, format!("Connector '{}' deleted.", name)))
        }
    }
}

pub(super) async fn queues(
    client: &CtlClient,
    action: QueuesCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        QueuesCmd::List => {
            let v = client.get("/api/v5/queues").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("TOPIC_FILTER", "topic_filter"),
                    ("STRATEGY", "dispatch_strategy"),
                    ("MAX_LEN", "max_len"),
                    ("TTL_SECS", "ttl_secs"),
                    ("DLQ_TOPIC", "dlq_topic"),
                ],
            );
            Ok((v, out))
        }
        QueuesCmd::Show { name } => {
            let path = format!("/api/v5/queues/{}", encode_segment(&name));
            let v = client.get(&path).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        QueuesCmd::Create {
            name,
            topic_filter,
            strategy,
            max_len,
            ttl_secs,
            max_retries,
            dlq_topic,
        } => {
            let v = client
                .post(
                    "/api/v5/queues",
                    json!({
                        "name": name,
                        "topic_filter": topic_filter,
                        "dispatch_strategy": strategy,
                        "max_len": max_len,
                        "ttl_secs": ttl_secs,
                        "max_retries": max_retries,
                        "dlq_topic": dlq_topic,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        QueuesCmd::Delete { name } => {
            let path = format!("/api/v5/queues/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Queue '{}' deleted.", name)))
        }
        QueuesCmd::Dlq { name, limit } => {
            let path = format!(
                "/api/v5/queues/{}/dlq?limit={}",
                encode_segment(&name),
                limit
            );
            let v = client.get(&path).await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("MSG_ID", "msg_id"),
                    ("TOPIC", "topic"),
                    ("QOS", "qos"),
                    ("RETRIES", "retries"),
                    ("PAYLOAD", "payload"),
                ],
            );
            Ok((v, out))
        }
    }
}

pub(super) async fn streams(
    client: &CtlClient,
    action: StreamsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        StreamsCmd::List => {
            let v = client.get("/api/v5/streams").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("TOPIC_FILTER", "topic_filter"),
                    ("RETENTION_SECS", "retention_secs"),
                    ("MAX_BYTES", "max_bytes"),
                    ("MAX_RECORDS", "max_records"),
                ],
            );
            Ok((v, out))
        }
        StreamsCmd::Show { name } => {
            let path = format!("/api/v5/streams/{}", encode_segment(&name));
            let v = client.get(&path).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        StreamsCmd::Create {
            name,
            topic_filter,
            retention_secs,
            max_bytes,
            max_records,
        } => {
            let v = client
                .post(
                    "/api/v5/streams",
                    json!({
                        "name": name,
                        "topic_filter": topic_filter,
                        "retention_secs": retention_secs,
                        "max_bytes": max_bytes,
                        "max_records": max_records,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        StreamsCmd::Delete { name } => {
            let path = format!("/api/v5/streams/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Stream '{}' deleted.", name)))
        }
        StreamsCmd::Replay {
            name,
            cursor,
            offset,
            timestamp_ms,
            limit,
        } => {
            let mut qs = format!("limit={}", limit.max(1));
            if let Some(off) = offset {
                qs.push_str(&format!("&offset={off}"));
            } else if let Some(ts) = timestamp_ms {
                qs.push_str(&format!("&timestamp_ms={ts}"));
            } else {
                qs.push_str(&format!("&cursor={}", encode_segment(&cursor)));
            }
            let path = format!("/api/v5/streams/{}/replay?{}", encode_segment(&name), qs);
            let v = client.get(&path).await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("OFFSET", "offset"),
                    ("TIMESTAMP_MS", "timestamp_ms"),
                    ("TOPIC", "topic"),
                    ("QOS", "qos"),
                    ("PAYLOAD", "payload"),
                ],
            );
            Ok((v, out))
        }
    }
}
