//! Phase 8 CLI command handlers: External KMS Vault (`kms`) and
//! Schema Validation / Message Transformation Pipelines (`pipelines`).

use crate::cli::{KmsCmd, PipelinesCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Map, Value};

pub(super) async fn kms(client: &CtlClient, action: KmsCmd) -> Result<(Value, String), CtlError> {
    match action {
        KmsCmd::Status => {
            let v = client.get("/api/v5/vault/kms").await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        KmsCmd::Configure(cfg) => {
            let mut body = Map::new();
            body.insert("provider".to_string(), json!(cfg.provider));
            body.insert("backend".to_string(), json!(cfg.provider));
            insert_opt_str(&mut body, "active_key_id", cfg.active_key_id);
            insert_opt_str(&mut body, "master_key", cfg.master_key);
            insert_opt_str(&mut body, "vault_addr", cfg.vault_addr);
            insert_opt_str(&mut body, "vault_mount", cfg.vault_mount);
            insert_opt_str(&mut body, "vault_key_name", cfg.vault_key_name);
            insert_opt_str(&mut body, "vault_namespace", cfg.vault_namespace);
            insert_opt_str(&mut body, "vault_token", cfg.vault_token);
            insert_opt_str(&mut body, "aws_region", cfg.aws_region);
            insert_opt_str(&mut body, "aws_key_id", cfg.aws_key_id);
            insert_opt_str(&mut body, "aws_endpoint", cfg.aws_endpoint);
            insert_opt_str(&mut body, "access_key_id", cfg.access_key_id);
            insert_opt_str(&mut body, "secret_access_key", cfg.secret_access_key);
            if let Some(ttl) = cfg.cache_ttl_secs {
                body.insert("cache_ttl_secs".to_string(), json!(ttl));
            }
            let v = client
                .put("/api/v5/vault/kms", Some(Value::Object(body)))
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        KmsCmd::Test => {
            let v = client.post("/api/v5/vault/kms/test", json!({})).await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
    }
}

pub(super) async fn pipelines(
    client: &CtlClient,
    action: PipelinesCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        PipelinesCmd::ListValidations => {
            let v = client.get("/api/v5/schema_validation").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("ENABLE", "enable"),
                    ("STRATEGY", "strategy"),
                    ("ACTION", "failure_action"),
                    ("DESCRIPTION", "description"),
                ],
            );
            Ok((v, out))
        }
        PipelinesCmd::ShowValidation { name } => {
            let path = format!("/api/v5/schema_validation/{}", encode_segment(&name));
            let v = client.get(&path).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        PipelinesCmd::DeleteValidation { name } => {
            let path = format!("/api/v5/schema_validation/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Schema validation rule '{name}' deleted.")))
        }
        PipelinesCmd::TestValidation {
            rule,
            topic,
            payload,
        } => {
            let v = client
                .post(
                    "/api/v5/schema_validation/test",
                    json!({ "rule_name": rule, "topic": topic, "payload": payload }),
                )
                .await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        PipelinesCmd::ListTransforms => {
            let v = client.get("/api/v5/message_transformation").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("ENABLE", "enable"),
                    ("ACTION", "failure_action"),
                    ("DESCRIPTION", "description"),
                ],
            );
            Ok((v, out))
        }
        PipelinesCmd::ShowTransform { name } => {
            let path = format!("/api/v5/message_transformation/{}", encode_segment(&name));
            let v = client.get(&path).await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
        PipelinesCmd::DeleteTransform { name } => {
            let path = format!("/api/v5/message_transformation/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("Message transformation rule '{name}' deleted.")))
        }
        PipelinesCmd::TestTransform {
            rule,
            topic,
            payload,
            qos,
            retain,
        } => {
            let v = client
                .post(
                    "/api/v5/message_transformation/test",
                    json!({
                        "rule_name": rule,
                        "message": {
                            "topic": topic,
                            "payload": payload,
                            "qos": qos,
                            "retain": retain,
                        }
                    }),
                )
                .await?;
            let out = serde_json::to_string_pretty(&v).unwrap_or_default();
            Ok((v, out))
        }
    }
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, val: Option<String>) {
    if let Some(s) = val {
        map.insert(key.to_string(), json!(s));
    }
}
