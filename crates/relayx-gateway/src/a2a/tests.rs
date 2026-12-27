use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use relayx_proto::QoS;
use tokio::sync::mpsc;

fn sample_card(ns: &str, id: &str, cap: &str, skill_id: &str, tag: &str) -> AgentCard {
    AgentCard {
        agent_id: id.into(),
        namespace: ns.into(),
        name: format!("Agent {}", id),
        version: "1.2.0".into(),
        description: format!("Handles {} tasks", skill_id),
        capabilities: vec![cap.into(), "mqtt-rpc".into()],
        skills: vec![AgentSkill {
            id: skill_id.into(),
            name: format!("Skill {}", skill_id),
            description: "Automated skill".into(),
            tags: vec![tag.into()],
            input_modes: vec!["application/json".into()],
            output_modes: vec!["application/json".into()],
        }],
        ttl_secs: 30,
        ..Default::default()
    }
}

#[test]
fn test_a2a_register_discover_heartbeat_and_validation() {
    let reg = A2aRegistry::new();
    let c1 = reg
        .register_at(
            sample_card(
                "factory",
                "planner-1",
                "streaming",
                "route-opt",
                "logistics",
            ),
            1_000,
        )
        .unwrap();
    assert_eq!(
        c1.mqtt_inbox_topic,
        "$a2a/v1/agents/factory/planner-1/inbox"
    );

    reg.register_at(
        sample_card("factory", "vision-1", "batch", "defect-detect", "qc"),
        1_000,
    )
    .unwrap();
    reg.register_at(
        sample_card("office", "planner-2", "streaming", "route-opt", "logistics"),
        1_000,
    )
    .unwrap();

    // Filter by namespace + capability + skill tag
    let found = reg.discover_at(
        &A2aDiscoveryFilter {
            namespace: Some("factory".into()),
            capability: Some("STREAMING".into()),
            skill: Some("logistics".into()),
            query: None,
        },
        5_000,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].agent_id, "planner-1");

    // Heartbeat extends TTL and updates last_heartbeat_ms
    let hb = reg
        .heartbeat_at("factory", "planner-1", Some(120), 25_000)
        .unwrap();
    assert_eq!(hb.ttl_secs, 120);
    assert_eq!(hb.last_heartbeat_ms, 25_000);

    // Sweep at 35_000ms evicts vision-1 and planner-2 (ttl=30s -> expires at 31_000ms), keeps planner-1
    let evicted = reg.sweep_expired_at(35_000);
    assert_eq!(evicted.len(), 2);
    assert!(reg.get_at("factory", "planner-1", 35_000).is_some());
    assert!(reg.get_at("factory", "vision-1", 35_000).is_none());

    // Reject wildcard / path injection in agent_id, namespace, or inbox topic
    let mut bad_id = sample_card("factory", "bad+agent", "x", "y", "z");
    assert!(reg.register(bad_id.clone()).is_err());
    bad_id.agent_id = "ok-agent".into();
    bad_id.mqtt_inbox_topic = "custom/+/inbox".into();
    assert!(reg.register(bad_id).is_err());

    let m = reg.metrics();
    assert_eq!(m.registrations_total, 3);
    assert_eq!(m.heartbeats_total, 1);
    assert_eq!(m.expired_total, 2);
    assert_eq!(m.discoveries_total, 1);
}

#[test]
fn test_a2a_topic_helpers_and_mqtt_bridge_lifecycle() {
    let inbox = a2a_inbox_topic("prod", "bot-9");
    assert_eq!(
        parse_a2a_topic(&inbox),
        Some(A2aTopicRoute::Inbox {
            namespace: "prod".into(),
            agent_id: "bot-9".into()
        })
    );
    let rpc_req = a2a_rpc_request_topic("prod", "bot-9");
    assert_eq!(
        parse_a2a_topic(&rpc_req),
        Some(A2aTopicRoute::RpcRequest {
            namespace: "prod".into(),
            agent_id: "bot-9".into()
        })
    );
    let rpc_reply = a2a_rpc_reply_topic("prod", "bot-1", "corr-42");
    assert_eq!(
        parse_a2a_topic(&rpc_reply),
        Some(A2aTopicRoute::RpcReply {
            namespace: "prod".into(),
            agent_id: "bot-1".into(),
            correlation_id: "corr-42".into()
        })
    );
    assert!(parse_a2a_topic("$a2a/v1/cards/prod/bad+id").is_none());

    let bridge = InMemoryBridge::new();
    let (tx, mut rx) = mpsc::channel(8);
    bridge
        .subscribe("$a2a/v1/presence/prod/bot-9", QoS::AtMostOnce, "obs", tx)
        .unwrap();

    let reg = A2aRegistry::new();
    let card_topic = a2a_card_topic("prod", "bot-9");
    let card_json =
        serde_json::to_vec(&sample_card("prod", "bot-9", "tools", "summarize", "nlp")).unwrap();
    let act = reg
        .handle_mqtt_message(&card_topic, &card_json, Some(bridge.as_ref()))
        .unwrap();
    assert!(matches!(act, A2aMqttAction::Registered(_)));
    let presence_online = rx.try_recv().unwrap();
    assert!(String::from_utf8_lossy(&presence_online.payload).contains("\"online\""));

    // Heartbeat over $a2a/v1/presence/{ns}/{id}
    let pres_topic = a2a_presence_topic("prod", "bot-9");
    let hb_act = reg
        .handle_mqtt_message(&pres_topic, br#"{"ttl_secs":90}"#, None)
        .unwrap();
    assert!(matches!(hb_act, A2aMqttAction::Heartbeat(c) if c.ttl_secs == 90));

    // Empty payload on card topic unregisters and publishes offline presence
    let unreg = reg
        .handle_mqtt_message(&card_topic, b"", Some(bridge.as_ref()))
        .unwrap();
    assert!(matches!(unreg, A2aMqttAction::Unregistered { .. }));
    assert!(reg.get("prod", "bot-9").is_none());
    let presence_offline = rx.try_recv().unwrap();
    assert!(String::from_utf8_lossy(&presence_offline.payload).contains("\"offline\""));
}

#[tokio::test]
async fn test_a2a_background_expiry_sweeper() {
    let reg = Arc::new(A2aRegistry::new());
    let mut card = sample_card("edge", "ephemeral-1", "tools", "ping", "ops");
    card.ttl_secs = 1;
    // Pre-backdate last_heartbeat_ms by 5 seconds so next sweep evicts immediately
    let now = crate::bridge::now_epoch_ms();
    reg.register_at(card, now.saturating_sub(5_000)).unwrap();

    let (shut_tx, shut_rx) = watch::channel(false);
    let handle = reg.spawn_expiry_sweeper(Duration::from_millis(50), shut_rx);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shut_tx.send(true);
    let _ = handle.await;

    assert!(reg.list(Some("edge")).is_empty());
    assert_eq!(reg.metrics().expired_total, 1);
}
