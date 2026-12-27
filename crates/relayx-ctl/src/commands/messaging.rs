//! MQTT clients, subscriptions, routes, HTTP publish, retained, delayed, and SQL rules commands.

use crate::cli::{ClientsCmd, DelayedCmd, RetainerCmd, RoutesCmd, RulesCmd, SubscriptionsCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Value};

pub(super) async fn clients(
    client: &CtlClient,
    action: ClientsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ClientsCmd::List { search } => {
            let path = match search {
                Some(q) => format!("/api/v5/clients?like_clientid={}", encode_segment(&q)),
                None => "/api/v5/clients".to_string(),
            };
            let v = client.get(&path).await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("CLIENTID", "clientid"),
                    ("USERNAME", "username"),
                    ("IP", "ip_address"),
                    ("VER", "proto_ver"),
                    ("TRANSPORT", "transport"),
                    ("KEEPALIVE", "keepalive"),
                    ("NODE", "node"),
                ],
            );
            Ok((v, out))
        }
        ClientsCmd::Show { clientid } => {
            let path = format!("/api/v5/clients/{}", encode_segment(&clientid));
            let v = client.get(&path).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ClientsCmd::Kick { clientid } => {
            let path = format!("/api/v5/clients/{}", encode_segment(&clientid));
            let v = client.delete(&path).await?;
            Ok((v, format!("Client '{}' kicked.", clientid)))
        }
    }
}

pub(super) async fn subscriptions(
    client: &CtlClient,
    action: SubscriptionsCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        SubscriptionsCmd::List { topic, clientid } => {
            let mut params = Vec::new();
            if let Some(t) = topic {
                params.push(format!("topic={}", encode_segment(&t)));
            }
            if let Some(c) = clientid {
                params.push(format!("clientid={}", encode_segment(&c)));
            }
            let path = if params.is_empty() {
                "/api/v5/subscriptions".to_string()
            } else {
                format!("/api/v5/subscriptions?{}", params.join("&"))
            };
            let v = client.get(&path).await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("CLIENTID", "clientid"),
                    ("TOPIC", "topic"),
                    ("QOS", "qos"),
                    ("NODE", "node"),
                ],
            );
            Ok((v, out))
        }
    }
}

pub(super) async fn routes(
    client: &CtlClient,
    action: RoutesCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        RoutesCmd::List => {
            let v = client.get("/api/v5/routes").await?;
            let rows = extract_array(&v);
            let out = format_table(&rows, &[("TOPIC", "topic"), ("NODE", "node")]);
            Ok((v, out))
        }
    }
}

pub(super) async fn publish(
    client: &CtlClient,
    topic: String,
    payload: String,
    qos: u8,
    retain: bool,
) -> Result<(Value, String), CtlError> {
    if qos > 2 {
        return Err(CtlError::InvalidArg("qos must be 0, 1, or 2".into()));
    }
    let v = client
        .post(
            "/api/v5/publish",
            json!({
                "topic": topic,
                "payload": payload,
                "qos": qos,
                "retain": retain
            }),
        )
        .await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn retainer(
    client: &CtlClient,
    action: RetainerCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        RetainerCmd::List => {
            let v = client.get("/api/v5/retainer/messages").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[("TOPIC", "topic"), ("QOS", "qos"), ("PAYLOAD", "payload")],
            );
            Ok((v, out))
        }
        RetainerCmd::Delete { topic } => {
            let path = format!("/api/v5/retainer/messages/{}", encode_segment(&topic));
            let v = client.delete(&path).await?;
            Ok((v, format!("Retained message '{}' deleted.", topic)))
        }
    }
}

pub(super) async fn delayed(
    client: &CtlClient,
    action: DelayedCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        DelayedCmd::List => {
            let v = client.get("/api/v5/delayed/messages").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("ID", "id"),
                    ("TOPIC", "topic"),
                    ("QOS", "qos"),
                    ("DELAY_S", "delay_interval"),
                ],
            );
            Ok((v, out))
        }
        DelayedCmd::Delete { topic } => {
            let path = format!("/api/v5/delayed/messages/{}", encode_segment(&topic));
            let v = client.delete(&path).await?;
            Ok((v, format!("Delayed message '{}' cancelled.", topic)))
        }
    }
}

pub(super) async fn rules(
    client: &CtlClient,
    action: RulesCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        RulesCmd::List => {
            let v = client.get("/api/v5/rules").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("ID", "id"),
                    ("NAME", "name"),
                    ("ENABLE", "enable"),
                    ("MATCHED", "metrics.matched"),
                    ("PASSED", "metrics.passed"),
                    ("SQL", "sql"),
                ],
            );
            Ok((v, out))
        }
        RulesCmd::Create {
            id,
            name,
            sql,
            actions,
            description,
            disabled,
        } => {
            let mut parsed_actions = Vec::new();
            if actions.is_empty() {
                parsed_actions.push(json!({ "type": "console" }));
            } else {
                for a in actions {
                    let val: Value = serde_json::from_str(&a).map_err(|e| {
                        CtlError::InvalidArg(format!("invalid --action JSON '{}': {}", a, e))
                    })?;
                    parsed_actions.push(val);
                }
            }
            let v = client
                .post(
                    "/api/v5/rules",
                    json!({
                        "id": id,
                        "name": name,
                        "sql": sql,
                        "actions": parsed_actions,
                        "enable": !disabled,
                        "description": description,
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        RulesCmd::Delete { id } => {
            let path = format!("/api/v5/rules/{}", encode_segment(&id));
            let v = client.delete(&path).await?;
            Ok((v, format!("Rule '{}' deleted.", id)))
        }
    }
}
