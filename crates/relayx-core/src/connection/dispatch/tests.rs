use super::*;
use crate::connection::handshake::{setup_handshake, EnhancedAuthResult, HandshakeInput};
use crate::BrokerConfig;
use bytes::Bytes;
use relayx_proto::{AuthProperties, ConnectPacket, DecodeOptions, PublishProperties, SubOptions};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::Arc;

fn input(id: &str) -> HandshakeInput {
    HandshakeInput {
        connect_pkt: ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            clean_start: true,
            keep_alive: 60,
            client_id: id.into(),
            username: None,
            password: None,
            will: None,
            properties: None,
        },
        client_id: id.into(),
        assigned_client_id: None,
        enhanced_auth: None,
        peer_cert_der: None,
        peer: "127.0.0.1:1883".parse().unwrap(),
        transport: "tcp",
    }
}

async fn connect(broker: &Arc<Broker>, id: &str) -> HandshakeSession {
    setup_handshake(broker, input(id), &mut BytesMut::new())
        .await
        .unwrap()
}

fn decode(buf: &mut BytesMut) -> Packet {
    decode_packet(
        buf,
        DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 65536,
        },
    )
    .unwrap()
    .unwrap()
}

fn reauth(method: &str, data: Bytes) -> AuthPacket {
    AuthPacket {
        reason_code: ReasonCode::ReAuthenticate,
        properties: Some(Box::new(AuthProperties {
            authentication_method: Some(method.into()),
            authentication_data: Some(data),
            ..Default::default()
        })),
    }
}

#[tokio::test]
async fn jwt_refresh_downgrades_will_and_replaces_cached_policy() {
    use relayx_security::{sign_hs256_jwt, ClientJwtPolicy, JwtAclRule};
    let mut cfg = BrokerConfig::default();
    cfg.security.jwt_secret = Some("secret".into());
    let broker = Broker::new(cfg);
    let mut req = input("device");
    req.enhanced_auth = Some(EnhancedAuthResult {
        method: "JWT".into(),
        username: None,
        is_superuser: true,
        final_data: None,
        jwt_policy: Some(ClientJwtPolicy {
            rules: vec![JwtAclRule {
                permission: "allow".into(),
                action: "publish".into(),
                topic: "old".into(),
            }],
            nomatch: Some(false),
        }),
    });
    let mut hs = setup_handshake(&broker, req, &mut BytesMut::new())
        .await
        .unwrap();
    assert!(hs.session.will_superuser);
    let cache = &broker.security.authz_cache;
    cache.put("device", AclAction::Publish, "old", true);
    assert_eq!(cache.get("device", AclAction::Publish, "old"), Some(true));
    let token = sign_hs256_jwt(
        &json!({
            "clientid":"device", "exp":9999999999_u64, "is_superuser":false,
            "acl":{"pub":["new"]}, "acl_nomatch":"deny"
        }),
        "secret",
    );
    let mut buf = BytesMut::new();
    assert!(handle_auth_step_to_buf(&broker, &mut hs, reauth("JWT", token.into()), &mut buf).await);
    assert!(matches!(decode(&mut buf), Packet::Auth(a) if a.reason_code == ReasonCode::Success));
    assert!(!hs.session.will_superuser);
    assert!(!hs.sec_ctx.is_superuser);
    assert_eq!(cache.get("device", AclAction::Publish, "old"), None);
    assert!(!broker
        .security
        .authorize(&hs.sec_ctx, AclAction::Publish, "old"));
    assert!(broker
        .security
        .authorize(&hs.sec_ctx, AclAction::Publish, "new"));
}

#[tokio::test]
async fn reauth_rejects_a_different_authenticated_identity() {
    let broker = Broker::new(Default::default());
    broker.security.add_user("bob".into(), "pass", false);
    let mut req = input("device");
    req.enhanced_auth = Some(EnhancedAuthResult {
        method: "PLAIN".into(),
        username: Some("alice".into()),
        is_superuser: false,
        jwt_policy: None,
        final_data: None,
    });
    let mut hs = setup_handshake(&broker, req, &mut BytesMut::new())
        .await
        .unwrap();
    let mut buf = BytesMut::new();
    let auth = reauth("PLAIN", Bytes::from_static(b"bob:pass"));
    assert!(!handle_auth_step_to_buf(&broker, &mut hs, auth, &mut buf).await);
    assert!(
        matches!(decode(&mut buf), Packet::Disconnect(d) if d.reason_code == ReasonCode::NotAuthorized)
    );
    assert_eq!(hs.sec_ctx.username.as_deref(), Some("alice"));
}

#[tokio::test]
async fn auto_subscriptions_check_expansion_local_acl_hook_and_session_limit() {
    use relayx_exhook::{priority, HookCallback, HookOutcome, HookRequest, HookValue};
    struct Authorize;
    #[async_trait::async_trait]
    impl HookCallback for Authorize {
        async fn on_hook(&self, _: HookPoint, req: &HookRequest) -> HookOutcome {
            HookOutcome::StopAndReturn {
                value: HookValue::Bool(req.topic.as_deref() != Some("hook-denied")),
            }
        }
    }

    let broker = Broker::new(Default::default());
    for topic in [
        "cmd/${clientid}",
        "local-denied",
        "$share/g/hook-denied",
        "allowed/+",
        "extra",
    ] {
        broker
            .security
            .auto_subscribe
            .add_rule(relayx_storage::StoredAutoSubscribeRule {
                topic: topic.into(),
                qos: 0,
                rh: 0,
                rap: false,
                nl: false,
            });
    }
    broker.security.add_acl_rule(relayx_storage::StoredAclRule {
        id: "deny".into(),
        permission: "deny".into(),
        action: "subscribe".into(),
        username: None,
        clientid: None,
        ipaddr: None,
        topic: "local-denied".into(),
    });
    broker.exhook.add_local_hook(
        "sub",
        HookPoint::ClientAuthorize,
        priority::HIGH,
        vec![],
        Arc::new(Authorize),
    );
    let first = connect(&broker, "trusted").await;
    assert_eq!(first.session.subscriptions.len(), 5);
    broker
        .update_config(json!({"max_subscriptions":1,"auto_subscribe_check_acl":true}))
        .unwrap();
    let checked = connect(&broker, "+").await;
    assert_eq!(checked.session.subscriptions.len(), 1);
    assert!(checked.session.subscriptions.contains_key("allowed/+"));
}

fn subscribe(topics: &[&str]) -> SubscribePacket {
    SubscribePacket {
        packet_id: 42,
        filters: topics
            .iter()
            .map(|t| ((*t).into(), SubOptions::default()))
            .collect(),
        properties: None,
    }
}

#[tokio::test]
async fn subscription_caps_allow_replacement_and_reject_oversized_packets() {
    let broker = Broker::new(Default::default());
    let mut hs = connect(&broker, "client").await;
    let mut buf = BytesMut::new();
    let mut pending = VecDeque::new();
    broker
        .update_config(json!({"max_subscriptions":1, "max_subscriptions_per_packet":2}))
        .unwrap();
    for asynchronous in [false, true] {
        let sub = subscribe(&["first", "second"]);
        let accepted = if asynchronous {
            handle_subscribe_async_to_buf(&broker, &mut hs, sub, &mut buf, &mut pending).await
        } else {
            handle_subscribe_sync(&broker, &mut hs, sub, &mut buf, &mut pending)
        };
        assert!(accepted);
        assert!(
            matches!(decode(&mut buf), Packet::SubAck(a) if a.return_codes == [ReasonCode::Success, ReasonCode::QuotaExceeded])
        );
        assert_eq!(hs.session.subscriptions.len(), 1);
        let oversized = subscribe(&["x", "y", "z"]);
        let accepted = if asynchronous {
            handle_subscribe_async_to_buf(&broker, &mut hs, oversized, &mut buf, &mut pending).await
        } else {
            handle_subscribe_sync(&broker, &mut hs, oversized, &mut buf, &mut pending)
        };
        assert!(!accepted);
        assert!(
            matches!(decode(&mut buf), Packet::Disconnect(d) if d.reason_code == ReasonCode::QuotaExceeded)
        );
        assert!(buf.is_empty());
    }
    hs.version = ProtocolVersion::V311;
    assert!(handle_subscribe_sync(
        &broker,
        &mut hs,
        subscribe(&["second"]),
        &mut buf,
        &mut pending
    ));
    assert_eq!(buf.split().last(), Some(&0x80));
    assert!(!handle_subscribe_sync(
        &broker,
        &mut hs,
        subscribe(&["x", "y", "z"]),
        &mut buf,
        &mut pending
    ));
    assert!(buf.is_empty());
    broker
        .update_config(json!({"max_subscriptions":0, "max_subscriptions_per_packet":0}))
        .unwrap();
    assert!(handle_subscribe_sync(
        &broker,
        &mut hs,
        subscribe(&["x", "y", "z"]),
        &mut buf,
        &mut pending
    ));
    assert_eq!(hs.session.subscriptions.len(), 4);
}

fn publish(topic: &str, qos: QoS) -> PublishPacket {
    PublishPacket {
        dup: false,
        qos,
        retain: false,
        topic: topic.into(),
        packet_id: (qos != QoS::AtMostOnce).then_some(17),
        payload: Bytes::new(),
        properties: None,
    }
}

#[tokio::test]
async fn rate_limited_publish_updates_alias_with_negotiated_connect_limit() {
    let mut cfg = BrokerConfig::default();
    cfg.security.max_client_msg_rate = 1;
    let broker = Broker::new(cfg);
    broker
        .update_config(json!({"topic_alias_maximum":7,"max_packet_size":4096}))
        .unwrap();
    let mut buf = BytesMut::new();
    let mut hs = setup_handshake(&broker, input("device"), &mut buf)
        .await
        .unwrap();
    let Packet::ConnAck(ack) = decode(&mut buf) else {
        panic!("expected CONNACK")
    };
    assert_eq!(ack.properties.unwrap().topic_alias_maximum, Some(7));
    assert_eq!(hs.decode_opts.max_packet_size, 4096);
    broker
        .update_config(json!({"topic_alias_maximum":0}))
        .unwrap();
    let mut aliases = AHashMap::new();
    let mut pkt = publish("topic", QoS::AtLeastOnce);
    pkt.properties = Some(Box::new(PublishProperties {
        topic_alias: Some(7),
        ..Default::default()
    }));
    assert!(hs.msg_limiter.as_mut().unwrap().allow());
    assert!(matches!(
        dispatch_publish_packet(&broker, &mut hs, pkt.clone(), &mut aliases, &mut buf),
        LoopControl::Continue
    ));
    assert!(
        matches!(decode(&mut buf), Packet::PubAck(a) if a.reason_code == ReasonCode::QuotaExceeded)
    );
    pkt.topic = "".into();
    assert_eq!(
        resolve_publish_topic(hs.topic_alias_maximum, &mut pkt.clone(), &mut aliases)
            .unwrap()
            .as_str(),
        "topic"
    );
    let new = connect(&broker, "other").await;
    assert_eq!(
        resolve_publish_topic(new.topic_alias_maximum, &mut pkt, &mut aliases),
        Err(ReasonCode::TopicAliasInvalid)
    );
}

#[test]
fn delayed_runtime_failure_rolls_back_qos2_and_acknowledges_only_on_v5() {
    let broker = Broker::new(Default::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut hs = runtime.block_on(connect(&broker, "device"));
    // Outside a runtime the timer cannot be admitted.
    for version in [ProtocolVersion::V5, ProtocolVersion::V311] {
        hs.version = version;
        for qos in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce] {
            let mut buf = BytesMut::new();
            let pkt = publish("$delayed/60/test", qos);
            let result = handle_publish(&broker, &mut hs, pkt, &mut buf);
            assert!(!hs.session.is_awaiting_pubrel(17));
            if qos == QoS::AtMostOnce {
                assert!(result.is_ok() && buf.is_empty());
            } else if version.is_v5() {
                assert!(result.is_ok());
                let code = match (qos, decode(&mut buf)) {
                    (QoS::AtLeastOnce, Packet::PubAck(a)) => a.reason_code,
                    (QoS::ExactlyOnce, Packet::PubRec(a)) => a.reason_code,
                    _ => panic!("wrong negative acknowledgement"),
                };
                assert_eq!(code, ReasonCode::ImplementationSpecificError);
            } else {
                assert_eq!(result, Err(ReasonCode::ImplementationSpecificError));
                assert!(buf.is_empty());
            }
        }
    }
    assert!(broker.delayed.is_empty());
}

#[tokio::test]
async fn file_commands_wait_for_io_permits_and_roll_back_failed_qos2() {
    let dir = std::env::temp_dir().join(format!(
        "relayx-async-file-{}-{}",
        std::process::id(),
        now_epoch_ms()
    ));
    let mut cfg = BrokerConfig::default();
    cfg.file_transfer.root_dir = dir.clone();
    cfg.file_transfer.enabled = true;
    cfg.file_transfer.max_concurrent_transfers = 1;
    let broker = Broker::new(cfg);
    let mut hs = connect(&broker, "device").await;
    let mut buf = BytesMut::new();
    let pkt = publish("$file/unknown/0", QoS::ExactlyOnce);
    let LoopControl::PublishAsync(pkt) =
        dispatch_publish_packet(&broker, &mut hs, pkt, &mut AHashMap::new(), &mut buf)
    else {
        panic!("file command bypassed the async handler")
    };
    let permits = broker.file_io_sem.try_acquire_many(8).unwrap();
    {
        let future = handle_publish_async_to_buf(&broker, &mut hs, pkt, &mut buf);
        tokio::pin!(future);
        assert!(futures_util::poll!(&mut future).is_pending());
        drop(permits);
        assert!(future.await);
    }
    assert!(!hs.session.is_awaiting_pubrel(17));
    assert!(
        matches!(decode(&mut buf), Packet::PubRec(r) if r.reason_code == ReasonCode::ImplementationSpecificError)
    );
    assert_eq!(broker.file_io_sem.available_permits(), 8);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn immediate_delayed_publish_preserves_transform_disconnect_and_releases_pid() {
    use relayx_rule_engine::{MessageTransformRule, TransformFailureAction, TransformOperation};
    let broker = Broker::new(Default::default());
    broker
        .rules
        .transforms
        .create_rule(MessageTransformRule {
            name: "strict".into(),
            enable: true,
            description: String::new(),
            topics: vec!["strict/#".into()],
            operations: vec![TransformOperation::DecodeJson],
            failure_action: TransformFailureAction::Disconnect,
            log_failure: false,
        })
        .unwrap();
    let mut hs = connect(&broker, "device").await;
    let mut buf = BytesMut::new();
    let mut pkt = publish("$delayed/0/strict/test", QoS::ExactlyOnce);
    pkt.payload = Bytes::from_static(b"invalid json");
    assert_eq!(
        handle_publish(&broker, &mut hs, pkt, &mut buf),
        Err(ReasonCode::PayloadFormatInvalid)
    );
    assert!(!hs.session.is_awaiting_pubrel(17));
    assert!(buf.is_empty());
}
