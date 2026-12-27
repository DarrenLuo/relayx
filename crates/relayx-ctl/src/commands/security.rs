//! AuthN users, AuthZ ACLs, banned entries, dashboard login, and scoped API keys commands.

use crate::cli::{AclCmd, ApiKeysCmd, BannedCmd, UsersCmd};
use crate::client::{encode_segment, CtlClient, CtlError};
use crate::format::{extract_array, format_kv, format_table};
use serde_json::{json, Value};

pub(super) async fn users(
    client: &CtlClient,
    action: UsersCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        UsersCmd::List => {
            let v = client.get("/api/v5/authentication/users").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[("USER_ID", "user_id"), ("SUPERUSER", "is_superuser")],
            );
            Ok((v, out))
        }
        UsersCmd::Add {
            username,
            password,
            superuser,
        } => {
            let v = client
                .post(
                    "/api/v5/authentication/users",
                    json!({
                        "user_id": username,
                        "password": password,
                        "is_superuser": superuser
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        UsersCmd::Delete { username } => {
            let path = format!("/api/v5/authentication/users/{}", encode_segment(&username));
            let v = client.delete(&path).await?;
            Ok((v, format!("User '{}' deleted.", username)))
        }
    }
}

pub(super) async fn acl(client: &CtlClient, action: AclCmd) -> Result<(Value, String), CtlError> {
    match action {
        AclCmd::List => {
            let v = client.get("/api/v5/authorization/rules").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("ID", "id"),
                    ("PERM", "permission"),
                    ("ACTION", "action"),
                    ("USER", "username"),
                    ("CLIENTID", "clientid"),
                    ("TOPIC", "topic"),
                ],
            );
            Ok((v, out))
        }
        AclCmd::Add {
            id,
            permission,
            action,
            topic,
            username,
            clientid,
            ipaddr,
        } => {
            let v = client
                .post(
                    "/api/v5/authorization/rules",
                    json!({
                        "id": id,
                        "permission": permission,
                        "action": action,
                        "topic": topic,
                        "username": username,
                        "clientid": clientid,
                        "ipaddr": ipaddr
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        AclCmd::Delete { id } => {
            let path = format!("/api/v5/authorization/rules/{}", encode_segment(&id));
            let v = client.delete(&path).await?;
            Ok((v, format!("ACL rule '{}' deleted.", id)))
        }
    }
}

pub(super) async fn banned(
    client: &CtlClient,
    action: BannedCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        BannedCmd::List => {
            let v = client.get("/api/v5/banned").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("AS", "as_type"),
                    ("WHO", "who"),
                    ("REASON", "reason"),
                    ("UNTIL_MS", "until_ms"),
                ],
            );
            Ok((v, out))
        }
        BannedCmd::Add {
            as_type,
            who,
            reason,
            until_ms,
        } => {
            let v = client
                .post(
                    "/api/v5/banned",
                    json!({
                        "as": as_type,
                        "who": who,
                        "reason": reason,
                        "until_ms": until_ms
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        BannedCmd::Delete { as_type, who } => {
            let path = format!(
                "/api/v5/banned/{}/{}",
                encode_segment(&as_type),
                encode_segment(&who)
            );
            let v = client.delete(&path).await?;
            Ok((v, format!("Unbanned {}:{}", as_type, who)))
        }
    }
}

pub(super) async fn login(
    client: &CtlClient,
    username: String,
    password: String,
) -> Result<(Value, String), CtlError> {
    let v = client
        .post(
            "/api/v5/login",
            json!({ "username": username, "password": password }),
        )
        .await?;
    let out = format_kv(&v);
    Ok((v, out))
}

pub(super) async fn api_keys(
    client: &CtlClient,
    action: ApiKeysCmd,
) -> Result<(Value, String), CtlError> {
    match action {
        ApiKeysCmd::List => {
            let v = client.get("/api/v5/api_keys").await?;
            let rows = extract_array(&v);
            let out = format_table(
                &rows,
                &[
                    ("NAME", "name"),
                    ("APP_ID", "app_id"),
                    ("ROLE", "role"),
                    ("ENABLE", "enable"),
                    ("DESC", "desc"),
                ],
            );
            Ok((v, out))
        }
        ApiKeysCmd::Create {
            name,
            role,
            desc,
            expired_at,
        } => {
            let v = client
                .post(
                    "/api/v5/api_keys",
                    json!({
                        "name": name,
                        "role": role,
                        "desc": desc,
                        "expired_at": expired_at
                    }),
                )
                .await?;
            let out = format_kv(&v);
            Ok((v, out))
        }
        ApiKeysCmd::Delete { name } => {
            let path = format!("/api/v5/api_keys/{}", encode_segment(&name));
            let v = client.delete(&path).await?;
            Ok((v, format!("API key '{}' deleted.", name)))
        }
    }
}
