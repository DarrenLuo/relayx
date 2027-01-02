use super::*;

#[test]
fn test_role_parsing_preserves_backward_compatibility() {
    assert_eq!(RbacRole::parse("admin"), Ok(RbacRole::Administrator));
    assert_eq!(
        RbacRole::parse("administrator"),
        Ok(RbacRole::Administrator)
    );
    assert_eq!(RbacRole::parse("read_only"), Ok(RbacRole::Viewer));
    assert_eq!(RbacRole::parse("viewer"), Ok(RbacRole::Viewer));
    assert_eq!(RbacRole::parse("operator"), Ok(RbacRole::Operator));
    assert_eq!(RbacRole::parse("auditor"), Ok(RbacRole::Auditor));
    assert_eq!(
        RbacRole::parse("custom:telemetry"),
        Ok(RbacRole::Custom("telemetry".to_string()))
    );
    assert!(RbacRole::parse("").is_err());
    assert!(RbacRole::parse("   ").is_err());
    assert!(RbacRole::parse("superhacker").is_err());
    assert!(RbacRole::parse("custom:").is_err());
}

#[test]
fn deleting_cluster_config_requires_administrator() {
    let policy = RbacPolicy::new();
    let path = "/api/v5/configs/cluster/max_packet_size";
    assert_eq!(ResourceDomain::from_api_path(path), ResourceDomain::Configs);
    assert_eq!(
        AccessLevel::required_for_request(&Method::DELETE, ResourceDomain::Configs, path),
        AccessLevel::Admin
    );
    for role in [RbacRole::Operator, RbacRole::Viewer, RbacRole::Auditor] {
        assert!(!policy.allows_request(&role, &[], &Method::DELETE, path));
    }
    assert!(policy.allows_request(&RbacRole::Administrator, &[], &Method::DELETE, path));
}

#[test]
fn test_builtin_role_matrix_enforces_domain_and_level() {
    let policy = RbacPolicy::new();

    // Administrator: full access everywhere
    for (method, path) in [
        (Method::PUT, "/api/v5/configs"),
        (Method::POST, "/api/v5/api_keys"),
        (Method::POST, "/api/v5/cluster/links"),
    ] {
        assert!(policy.allows_request(&RbacRole::Administrator, &[], &method, path));
    }

    // Operator: operational read/write allowed; security/configs/privileged cluster mutations denied
    let op_cases = [
        (Method::POST, "/api/v5/publish", true),
        (Method::DELETE, "/api/v5/clients/dev1", true),
        (Method::POST, "/api/v5/rules", true),
        (Method::POST, "/api/v5/rebalance/start", true),
        (Method::POST, "/api/v5/load_rebalance/start", true),
        (Method::GET, "/api/v5/telemetry/otel", true),
        (Method::GET, "/api/v5/authentication/users", true),
        (Method::GET, "/api/v5/cluster/links", true),
        (Method::PUT, "/api/v5/telemetry/otel", false),
        (Method::POST, "/api/v5/revocation/crl/reload", false),
        (Method::POST, "/api/v5/authentication/users", false),
        (Method::PUT, "/api/v5/configs", false),
        (Method::POST, "/api/v5/listeners/tls/reload", false),
        (Method::POST, "/api/v5/cluster/join", false),
        (Method::POST, "/api/v5/cluster/links", false),
        (Method::DELETE, "/api/v5/cluster/links/eu-west", false),
        (Method::POST, "/api/v5/cluster/evict", false),
        (Method::POST, "/api/v5//users", false),
        (Method::POST, "//api//v5///cluster//links", false),
    ];
    for (method, path, expected) in op_cases {
        assert_eq!(
            policy.allows_request(&RbacRole::Operator, &[], &method, path),
            expected,
            "operator {} {}",
            method,
            path
        );
    }
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5//users"),
        ResourceDomain::Security
    );

    // Viewer: read-only everywhere, zero mutations
    assert!(policy.allows_request(&RbacRole::Viewer, &[], &Method::GET, "/api/v5/clients"));
    assert!(!policy.allows_request(&RbacRole::Viewer, &[], &Method::POST, "/api/v5/publish"));

    // Auditor: read audit/security/system/configs, cannot read messaging payloads or mutate
    assert!(policy.allows_request(&RbacRole::Auditor, &[], &Method::GET, "/api/v5/audit"));
    assert!(policy.allows_request(&RbacRole::Auditor, &[], &Method::GET, "/api/v5/users"));
    assert!(!policy.allows_request(
        &RbacRole::Auditor,
        &[],
        &Method::GET,
        "/api/v5/retainer/messages"
    ));
    assert!(!policy.allows_request(&RbacRole::Auditor, &[], &Method::DELETE, "/api/v5/alarms"));
}

#[test]
fn test_custom_policy_and_inline_rules() {
    let policy = RbacPolicy::new();
    policy
        .register_policy(
            "ci-publisher",
            vec![RbacRule {
                domain: ResourceDomain::Messaging,
                level: AccessLevel::Write,
            }],
        )
        .unwrap();

    let role = RbacRole::Custom("ci-publisher".to_string());
    assert!(policy.allows_request(&role, &[], &Method::POST, "/api/v5/publish"));
    assert!(policy.allows_request(&role, &[], &Method::GET, "/api/v5/retainer/messages"));
    assert!(!policy.allows_request(&role, &[], &Method::GET, "/api/v5/clients"));
    assert!(!policy.allows_request(&role, &[], &Method::POST, "/api/v5/rules"));

    // Inline rules augment custom/viewer roles per-key
    let inline = vec![RbacRule {
        domain: ResourceDomain::Rules,
        level: AccessLevel::Write,
    }];
    assert!(policy.allows_request(&RbacRole::Viewer, &inline, &Method::POST, "/api/v5/rules"));
    assert!(!policy.allows_request(&RbacRole::Viewer, &inline, &Method::POST, "/api/v5/bridges"));
}

#[test]
fn test_phase7a_routes_rbac_domains_and_levels() {
    let policy = RbacPolicy::new();

    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/queues/orders/dlq"),
        ResourceDomain::Messaging
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/streams/telemetry/replay"),
        ResourceDomain::Messaging
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/connectors/pg/probe"),
        ResourceDomain::Bridges
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/actions/sink1"),
        ResourceDomain::Bridges
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/sources/in1"),
        ResourceDomain::Bridges
    );

    // Operator can manage messaging queues/streams and connectors/actions/sources,
    // but cannot mutate listeners or authn/authz chains.
    for (method, path, expected) in [
        (Method::POST, "/api/v5/queues", true),
        (Method::POST, "/api/v5/streams", true),
        (Method::PUT, "/api/v5/streams/s1/groups/g1/offset", true),
        (Method::POST, "/api/v5/connectors", true),
        (Method::POST, "/api/v5/connectors/c1/probe", true),
        (Method::POST, "/api/v5/actions", true),
        (Method::POST, "/api/v5/sources", true),
        (Method::GET, "/api/v5/listeners", true),
        (Method::POST, "/api/v5/listeners", false),
        (Method::DELETE, "/api/v5/listeners/tcp:edge", false),
        (Method::POST, "/api/v5/authentication", false),
        (
            Method::POST,
            "/api/v5/authentication/users/import_csv",
            false,
        ),
        (Method::POST, "/api/v5/authorization/sources", false),
    ] {
        assert_eq!(
            policy.allows_request(&RbacRole::Operator, &[], &method, path),
            expected,
            "operator {} {}",
            method,
            path
        );
    }

    // Auditor cannot read messaging stream payloads or mutate listeners.
    assert!(!policy.allows_request(
        &RbacRole::Auditor,
        &[],
        &Method::GET,
        "/api/v5/streams/telemetry/replay"
    ));
    assert!(policy.allows_request(
        &RbacRole::Auditor,
        &[],
        &Method::GET,
        "/api/v5/authentication"
    ));
    assert!(policy.allows_request(
        &RbacRole::Administrator,
        &[],
        &Method::POST,
        "/api/v5/listeners"
    ));

    // Phase 7C domains: PSK -> Security (Admin), A2A -> Messaging (Operator), ExtSub -> Bridges (Operator)
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/psk/reload"),
        ResourceDomain::Security
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/a2a/discover"),
        ResourceDomain::Messaging
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/extsub/kafka1/start"),
        ResourceDomain::Bridges
    );
    assert!(!policy.allows_request(&RbacRole::Operator, &[], &Method::POST, "/api/v5/psk"));
    assert!(policy.allows_request(&RbacRole::Administrator, &[], &Method::POST, "/api/v5/psk"));
    assert!(policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::POST,
        "/api/v5/a2a/agents"
    ));
    assert!(policy.allows_request(&RbacRole::Operator, &[], &Method::POST, "/api/v5/extsub"));
}

#[test]
fn test_phase8_routes_rbac_domains_and_levels() {
    let policy = RbacPolicy::new();
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/schema_validation/test"),
        ResourceDomain::Rules
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/message_transformation/reorder"),
        ResourceDomain::Rules
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/vault/kms"),
        ResourceDomain::Security
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/metrics/history"),
        ResourceDomain::System
    );
    assert!(policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::POST,
        "/api/v5/schema_validation"
    ));
    assert!(policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::POST,
        "/api/v5/message_transformation"
    ));
    assert!(!policy.allows_request(&RbacRole::Operator, &[], &Method::PUT, "/api/v5/vault/kms"));
    assert!(!policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::POST,
        "/api/v5/vault/kms/test"
    ));
    assert!(policy.allows_request(
        &RbacRole::Administrator,
        &[],
        &Method::PUT,
        "/api/v5/vault/kms"
    ));
    assert!(policy.allows_request(
        &RbacRole::Viewer,
        &[],
        &Method::GET,
        "/api/v5/metrics/history"
    ));
}

#[test]
fn test_phase9_routes_rbac_domains_and_levels() {
    let policy = RbacPolicy::new();
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/connector_plugins"),
        ResourceDomain::Bridges
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/connector_plugins/oracle/refresh"),
        ResourceDomain::Bridges
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/audit/export"),
        ResourceDomain::Security
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/audit/export/test"),
        ResourceDomain::Security
    );
    assert_eq!(
        ResourceDomain::from_api_path("/api/v5/audit"),
        ResourceDomain::System
    );
    assert!(policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::POST,
        "/api/v5/connector_plugins"
    ));
    assert!(!policy.allows_request(
        &RbacRole::Viewer,
        &[],
        &Method::DELETE,
        "/api/v5/connector_plugins/oracle"
    ));
    assert!(policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::GET,
        "/api/v5/audit/export"
    ));
    assert!(!policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::PUT,
        "/api/v5/audit/export"
    ));
    assert!(!policy.allows_request(
        &RbacRole::Operator,
        &[],
        &Method::POST,
        "/api/v5/audit/export/test"
    ));
    assert!(policy.allows_request(
        &RbacRole::Administrator,
        &[],
        &Method::PUT,
        "/api/v5/audit/export"
    ));
    assert!(policy.allows_request(
        &RbacRole::Administrator,
        &[],
        &Method::POST,
        "/api/v5/audit/export/test"
    ));
}

#[test]
fn routing_and_unclassified_mutations_require_explicit_admin_access() {
    let policy = RbacPolicy::new();
    let custom = RbacRole::Custom("routing".into());
    policy
        .register_policy(
            "routing",
            vec![RbacRule {
                domain: ResourceDomain::Configs,
                level: AccessLevel::Admin,
            }],
        )
        .unwrap();
    for (segment, domain) in [
        ("auto_subscribe", ResourceDomain::Configs),
        ("topic_rewrite", ResourceDomain::Configs),
        ("future_route", ResourceDomain::System),
    ] {
        let path = format!("/api/v5/{segment}/rule");
        assert_eq!(ResourceDomain::from_api_path(&path), domain);
        for role in [RbacRole::Viewer, RbacRole::Auditor, RbacRole::Operator] {
            assert!(policy.allows_request(&role, &[], &Method::GET, &path));
            for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
                assert!(!policy.allows_request(&role, &[], &method, &path));
                assert!(policy.allows_request(&RbacRole::Administrator, &[], &method, &path));
                assert_eq!(
                    policy.allows_request(&custom, &[], &method, &path),
                    domain == ResourceDomain::Configs
                );
                let write = RbacRule {
                    domain,
                    level: AccessLevel::Write,
                };
                assert!(!policy.allows_request(
                    &RbacRole::Custom("other".into()),
                    &[write],
                    &method,
                    &path
                ));
            }
        }
    }
    for segment in [
        "alarms",
        "audit",
        "slow_subscriptions",
        "topic_metrics",
        "trace",
        "metrics",
        "stats",
        "monitor_current",
        "status",
        "prometheus",
        "file_transfer",
    ] {
        assert!(policy.allows_request(
            &RbacRole::Operator,
            &[],
            &Method::POST,
            &format!("/api/v5/{segment}")
        ));
    }
}
