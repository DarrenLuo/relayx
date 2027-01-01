use super::*;
use crate::hash_password_with_algo;
use crate::{
    AuthRequest, AuthResult, SecurityConfig, SecurityEngine, AUTHN_SRC_MONGODB, AUTHZ_SRC_MONGODB,
};
use std::io::Cursor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;

fn encode_op_msg_reply(req_id: i32, resp_to: i32, body: &Document) -> Vec<u8> {
    let mut bson_bytes = Vec::new();
    body.to_writer(&mut bson_bytes).expect("encode bson");
    let total_len = (16 + 4 + 1 + bson_bytes.len()) as i32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(&resp_to.to_le_bytes());
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flagBits
    out.push(0u8); // section kind 0 (Body)
    out.extend_from_slice(&bson_bytes);
    out
}

fn encode_op_reply(req_id: i32, resp_to: i32, body: &Document) -> Vec<u8> {
    let mut bson_bytes = Vec::new();
    body.to_writer(&mut bson_bytes).expect("encode bson");
    let total_len = (16 + 20 + bson_bytes.len()) as i32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(&resp_to.to_le_bytes());
    out.extend_from_slice(&OP_REPLY.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // responseFlags
    out.extend_from_slice(&0i64.to_le_bytes()); // cursorID
    out.extend_from_slice(&0i32.to_le_bytes()); // startingFrom
    out.extend_from_slice(&1i32.to_le_bytes()); // numberReturned
    out.extend_from_slice(&bson_bytes);
    out
}

fn decode_mongo_cmd(op_code: i32, payload: &[u8]) -> Option<Document> {
    match op_code {
        OP_MSG => {
            if payload.len() < 5 || payload[4] != 0 {
                return None;
            }
            Document::from_reader(&mut Cursor::new(&payload[5..])).ok()
        }
        OP_QUERY => {
            // flags(4) + cstring(fullCollectionName) + numberToSkip(4) + numberToReturn(4) + doc
            let nul = payload.get(4..)?.iter().position(|&b| b == 0)?;
            let doc_start = 4 + nul + 1 + 8;
            Document::from_reader(&mut Cursor::new(payload.get(doc_start..)?)).ok()
        }
        _ => None,
    }
}

fn mock_hello_response() -> Document {
    doc! {
        "isWritablePrimary": true,
        "ismaster": true,
        "maxBsonObjectSize": 16_777_216_i32,
        "maxMessageSizeBytes": 48_000_000_i32,
        "maxWriteBatchSize": 100_000_i32,
        "minWireVersion": 0_i32,
        "maxWireVersion": 21_i32,
        "logicalSessionTimeoutMinutes": 30_i32,
        "ok": 1.0_f64,
    }
}

fn handle_mock_mongo_command(cmd: &Document, alice_hash: &str) -> Document {
    if cmd.contains_key("hello") || cmd.contains_key("ismaster") || cmd.contains_key("isMaster") {
        return mock_hello_response();
    }
    if cmd.contains_key("ping") {
        return doc! { "ok": 1.0_f64 };
    }
    if let Ok(coll) = cmd.get_str("find") {
        let filter = cmd.get_document("filter").ok();
        let batch = match coll {
            "mqtt_user" => {
                let wants_alice = filter
                    .and_then(|f| f.get_str("username").ok())
                    .is_some_and(|u| u == "alice");
                if wants_alice {
                    vec![Bson::Document(doc! {
                        "username": "alice",
                        "password_hash": alice_hash,
                        "salt": "mgsalt",
                        "is_superuser": false,
                    })]
                } else {
                    Vec::new()
                }
            }
            "mqtt_acl" => vec![Bson::Document(doc! {
                "username": "alice",
                "rules": [
                    {
                        "permission": "deny",
                        "action": "publish",
                        "topic": "sensors/${clientid}/secret"
                    }
                ],
                "publish": ["sensors/${clientid}/#"],
                "subscribe": ["eq commands/${username}/ota"],
            })],
            _ => Vec::new(),
        };
        return doc! {
            "cursor": {
                "id": 0_i64,
                "ns": format!("mqtt.{coll}"),
                "firstBatch": batch,
            },
            "ok": 1.0_f64,
        };
    }
    doc! { "ok": 1.0_f64 }
}

async fn spawn_mock_mongo_server(
    alice_hash: String,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mongo");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let mut next_id = 1_i32;
        while let Ok((mut sock, _)) = listener.accept().await {
            let ah = alice_hash.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 16];
                while sock.read_exact(&mut hdr).await.is_ok() {
                    let msg_len = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                    let req_id = i32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                    let op_code = i32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
                    if msg_len < 16 {
                        break;
                    }
                    let mut body = vec![0u8; msg_len - 16];
                    if sock.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let Some(cmd) = decode_mongo_cmd(op_code, &body) else {
                        break;
                    };
                    let resp_doc = handle_mock_mongo_command(&cmd, &ah);
                    let reply = if op_code == OP_QUERY {
                        encode_op_reply(next_id, req_id, &resp_doc)
                    } else {
                        encode_op_msg_reply(next_id, req_id, &resp_doc)
                    };
                    next_id = next_id.wrapping_add(1);
                    if sock.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, srv)
}

#[test]
fn test_mongo_password_algorithms_and_acl_document_evaluation() {
    let sha256_hash = hash_password_with_algo(b"secret1", "s1", PasswordHashAlgo::Sha256);
    assert!(verify_mongo_password(
        b"secret1",
        "s1",
        &sha256_hash,
        PasswordHashAlgo::Sha256
    ));
    assert!(!verify_mongo_password(
        b"wrong",
        "s1",
        &sha256_hash,
        PasswordHashAlgo::Sha256
    ));

    let sha512_full = hash_password_with_algo(b"secret2", "s2", PasswordHashAlgo::Sha512);
    let sha512_bare = sha512_full.strip_prefix("$sha512$").expect("sha512");
    assert!(verify_mongo_password(
        b"secret2",
        "s2",
        &sha512_full,
        PasswordHashAlgo::Sha256
    ));
    assert!(verify_mongo_password(
        b"secret2",
        "s2",
        sha512_bare,
        PasswordHashAlgo::Sha512
    ));

    let pbkdf2 = hash_password_with_algo(
        b"secret3",
        "s3",
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 1_000 },
    );
    assert!(verify_mongo_password(
        b"secret3",
        "s3",
        &pbkdf2,
        PasswordHashAlgo::Sha256
    ));

    let ctx = ClientSecurityCtx {
        client_id: "dev-9".to_string(),
        username: Some("alice".to_string()),
        peer_ip: "10.0.0.5".to_string(),
        is_superuser: false,
    };
    let docs = vec![
        doc! {
            "permission": "deny",
            "action": "publish",
            "topic": "fleet/${clientid}/admin",
        },
        doc! {
            "publish": ["fleet/${clientid}/#"],
            "subscribe": ["eq cmd/${username}/reboot"],
            "all": ["cert/${cert_cn}/#"],
        },
    ];
    assert_eq!(
        evaluate_mongo_acl_docs(
            &docs,
            &ctx,
            Some("gw-1"),
            AclAction::Publish,
            "fleet/dev-9/admin"
        ),
        Some(false)
    );
    assert_eq!(
        evaluate_mongo_acl_docs(
            &docs,
            &ctx,
            Some("gw-1"),
            AclAction::Publish,
            "fleet/dev-9/temp"
        ),
        Some(true)
    );
    assert_eq!(
        evaluate_mongo_acl_docs(
            &docs,
            &ctx,
            Some("gw-1"),
            AclAction::Subscribe,
            "cmd/alice/reboot"
        ),
        Some(true)
    );
    assert_eq!(
        evaluate_mongo_acl_docs(
            &docs,
            &ctx,
            Some("gw-1"),
            AclAction::Subscribe,
            "cert/gw-1/ping"
        ),
        Some(true)
    );
    assert_eq!(
        evaluate_mongo_acl_docs(&docs, &ctx, Some("gw-1"), AclAction::Publish, "other/topic"),
        None
    );
}

#[tokio::test]
async fn test_mongodb_driver_end_to_end_authn_authz_and_security_engine_chains() {
    let alice_hash = hash_password_with_algo(
        b"mongo-pass",
        "mgsalt",
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 1_000 },
    );
    let (addr, srv) = spawn_mock_mongo_server(alice_hash).await;

    let mongo_cfg = MongoAuthConfig {
        enabled: true,
        uri: format!("mongodb://{addr}/?directConnection=true"),
        database: "mqtt".to_string(),
        collection: "mqtt_user".to_string(),
        authz_collection: Some("mqtt_acl".to_string()),
        timeout_ms: 3000,
        ..Default::default()
    };

    let cfg = SecurityConfig {
        allow_anonymous: false,
        acl_nomatch_allow: false,
        mongo_auth: Some(mongo_cfg),
        ..Default::default()
    };
    let engine = SecurityEngine::new(cfg, None);
    assert!(engine.has_async_authz());
    assert!(engine.authn_chain.get(AUTHN_SRC_MONGODB).is_some());
    assert!(engine.authz_chain.get(AUTHZ_SRC_MONGODB).is_some());

    // Live ping through official mongodb 3.10.2 Client
    engine
        .mongo_auth
        .as_ref()
        .expect("mongo_auth")
        .ping()
        .await
        .expect("mongo ping");

    let ok_req = AuthRequest {
        client_id: "c-mg1",
        username: Some("alice"),
        password: Some(b"mongo-pass"),
        peer_ip: "127.0.0.1",
    };
    assert_eq!(
        engine.authenticate(&ok_req).await,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    let bad_req = AuthRequest {
        client_id: "c-mg1",
        username: Some("alice"),
        password: Some(b"wrong-pass"),
        peer_ip: "127.0.0.1",
    };
    assert_eq!(engine.authenticate(&bad_req).await, AuthResult::Deny);

    let m = engine
        .authn_chain
        .metrics(AUTHN_SRC_MONGODB)
        .expect("authn metrics");
    assert_eq!(m.allow, 1);
    assert_eq!(m.deny, 1);

    let ctx = ClientSecurityCtx {
        client_id: "c-mg1".to_string(),
        username: Some("alice".to_string()),
        peer_ip: "127.0.0.1".to_string(),
        is_superuser: false,
    };
    assert!(
        engine
            .authorize_async(&ctx, AclAction::Publish, "sensors/c-mg1/temp")
            .await
    );
    assert!(
        !engine
            .authorize_async(&ctx, AclAction::Publish, "sensors/c-mg1/secret")
            .await
    );
    assert!(
        engine
            .authorize_async(&ctx, AclAction::Subscribe, "commands/alice/ota")
            .await
    );
    assert!(
        !engine
            .authorize_async(&ctx, AclAction::Publish, "unrelated/topic")
            .await
    );

    let zm = engine
        .authz_chain
        .metrics(AUTHZ_SRC_MONGODB)
        .expect("authz metrics");
    assert_eq!(zm.allow, 2);
    assert_eq!(zm.deny, 1);
    assert_eq!(zm.nomatch, 1);

    srv.abort();
}
