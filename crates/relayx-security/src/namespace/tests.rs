use super::*;
use std::sync::Arc;

fn tenant_cfg(name: &str, max_sessions: u64, max_msgs: u64, max_bytes: u64) -> NamespaceConfig {
    NamespaceConfig {
        name: name.to_string(),
        enabled: true,
        mountpoint_prefix: format!("tenants/{name}/"),
        max_sessions,
        max_messages_per_sec: max_msgs,
        max_bytes_per_sec: max_bytes,
        allow_anonymous: false,
    }
}

#[test]
fn test_fast_path_and_crud_validation() {
    let mgr = NamespaceManager::default();
    assert!(!mgr.has_namespaces());
    assert_eq!(mgr.resolve_tenant(Some("acme"), None, "c1", None), None);

    assert!(matches!(
        mgr.upsert(NamespaceConfig {
            name: String::new(),
            ..Default::default()
        }),
        Err(NamespaceError::InvalidName(_))
    ));
    assert!(matches!(
        mgr.upsert(NamespaceConfig {
            name: "bad/tenant".to_string(),
            ..Default::default()
        }),
        Err(NamespaceError::InvalidName(_))
    ));

    mgr.upsert(tenant_cfg("acme", 10, 100, 1024))
        .expect("upsert acme");
    assert!(mgr.has_namespaces());
    assert_eq!(mgr.mountpoint_for("acme").as_deref(), Some("tenants/acme/"));
    assert_eq!(mgr.allow_anonymous("acme"), Some(false));

    assert!(mgr.remove("acme"));
    assert!(!mgr.has_namespaces());
}

#[test]
fn test_tenant_resolution_sources_and_precedence() {
    let mgr = NamespaceManager::new(vec![
        tenant_cfg("alpha", 10, 0, 0),
        tenant_cfg("beta", 10, 0, 0),
        NamespaceConfig {
            name: "disabled-ns".to_string(),
            enabled: false,
            ..Default::default()
        },
    ]);
    assert!(mgr.is_namespace_enabled("alpha"));
    assert!(!mgr.is_namespace_enabled("disabled-ns"));
    assert!(!mgr.is_namespace_enabled("absent"));
    mgr.bind_username("alice", "alpha").expect("bind user");
    mgr.bind_client_id("dev-99", "beta").expect("bind clientid");

    // 1. Explicit prefix (both raw name and mountpoint_prefix)
    assert_eq!(
        mgr.resolve_tenant(Some("tenants/beta/"), Some("alice"), "dev-99", None)
            .as_deref(),
        Some("beta")
    );
    assert_eq!(
        mgr.resolve_tenant(Some("alpha"), None, "c1", None)
            .as_deref(),
        Some("alpha")
    );

    // 2. Explicit bindings
    assert_eq!(
        mgr.resolve_tenant(None, Some("alice"), "dev-99", None)
            .as_deref(),
        Some("alpha")
    );
    assert_eq!(
        mgr.resolve_tenant(None, None, "dev-99", None).as_deref(),
        Some("beta")
    );

    // 3. Prefixed username & client_id
    assert_eq!(
        mgr.resolve_tenant(None, Some("beta/sensor1"), "c1", None)
            .as_deref(),
        Some("beta")
    );
    assert_eq!(
        mgr.resolve_tenant(None, None, "alpha:edge-1", None)
            .as_deref(),
        Some("alpha")
    );

    // 4. X.509 OU takes precedence over CN
    let cert_ou = X509CertIdentity {
        organizational_unit: Some("beta".to_string()),
        common_name: Some("alpha".to_string()),
        ..Default::default()
    };
    assert_eq!(
        mgr.resolve_tenant(None, None, "c1", Some(&cert_ou))
            .as_deref(),
        Some("beta")
    );
    let cert_cn = X509CertIdentity {
        common_name: Some("alpha".to_string()),
        ..Default::default()
    };
    assert_eq!(
        mgr.resolve_tenant(None, None, "c1", Some(&cert_cn))
            .as_deref(),
        Some("alpha")
    );

    // 5. Disabled namespace is never resolved
    assert_eq!(
        mgr.resolve_tenant(Some("disabled-ns"), None, "disabled-ns/c1", None),
        None
    );
}

#[test]
fn test_session_quota_and_rate_limit_isolation() {
    let mgr = Arc::new(NamespaceManager::new(vec![
        tenant_cfg("t1", 2, 2, 100),
        tenant_cfg("t2", 5, 10, 10_000),
    ]));

    // Enforce hard max_sessions = 2 on t1 while t2 stays unaffected
    assert_eq!(mgr.try_acquire_session("t1").expect("s1"), 1);
    assert_eq!(mgr.try_acquire_session("t1").expect("s2"), 2);
    assert!(matches!(
        mgr.try_acquire_session("t1"),
        Err(NamespaceError::SessionQuotaExceeded {
            max_sessions: 2,
            ..
        })
    ));
    assert_eq!(mgr.try_acquire_session("t2").expect("t2 s1"), 1);

    // Saturating release never underflows
    assert_eq!(mgr.release_session("t1"), 1);
    assert_eq!(mgr.release_session("t1"), 0);
    assert_eq!(mgr.release_session("t1"), 0);
    assert_eq!(mgr.try_acquire_session("t1").expect("reacquire"), 1);

    // Byte bucket rejection must not consume a message token
    assert!(matches!(
        mgr.check_publish_rate("t1", 150),
        Err(NamespaceError::RateLimited {
            reason: "max_bytes_per_sec",
            ..
        })
    ));
    // Two 40-byte messages succeed, then 3rd trips max_messages_per_sec
    mgr.check_publish_rate("t1", 40).expect("msg 1");
    mgr.check_publish_rate("t1", 40).expect("msg 2");
    assert!(matches!(
        mgr.check_publish_rate("t1", 10),
        Err(NamespaceError::RateLimited {
            reason: "max_messages_per_sec",
            ..
        })
    ));
    // t2 remains completely isolated
    mgr.check_publish_rate("t2", 500).expect("t2 unaffected");
    mgr.record_message_out("t1");
    mgr.record_message_out("t1");

    let m1 = mgr.metrics("t1").expect("t1 metrics");
    assert_eq!(m1.active_sessions, 1);
    assert_eq!(m1.messages_in, 2);
    assert_eq!(m1.messages_out, 2);
    assert_eq!(m1.quota_rejected, 1);
    assert_eq!(m1.rate_limited, 2);
}

#[test]
fn test_concurrent_session_quota_never_overshoots() {
    let mgr = Arc::new(NamespaceManager::new(vec![tenant_cfg("shared", 5, 0, 0)]));
    let mut handles = Vec::new();
    for _ in 0..32 {
        let m = Arc::clone(&mgr);
        handles.push(std::thread::spawn(move || {
            m.try_acquire_session("shared").is_ok()
        }));
    }
    let admitted = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .filter(|&ok| ok)
        .count();
    assert_eq!(admitted, 5);
    let metrics = mgr.metrics("shared").expect("metrics");
    assert_eq!(metrics.active_sessions, 5);
    assert_eq!(metrics.quota_rejected, 27);
}

#[test]
fn test_upsert_remove_atomic_count_and_prefix_owner_guard() {
    let mgr = NamespaceManager::default();
    mgr.upsert(NamespaceConfig {
        name: "ns-a".to_string(),
        enabled: true,
        mountpoint_prefix: "shared/prefix/".to_string(),
        max_sessions: 10,
        ..Default::default()
    })
    .expect("upsert a");
    mgr.try_acquire_session("ns-a").expect("acquire a");

    // Re-upserting ns-a must preserve active_sessions
    mgr.upsert(NamespaceConfig {
        name: "ns-a".to_string(),
        enabled: true,
        mountpoint_prefix: "shared/prefix/".to_string(),
        max_sessions: 20,
        ..Default::default()
    })
    .expect("re-upsert a");
    assert_eq!(mgr.metrics("ns-a").expect("m").active_sessions, 1);

    // ns-b takes over the same prefix; removing ns-a must NOT erase ns-b's prefix entry
    mgr.upsert(NamespaceConfig {
        name: "ns-b".to_string(),
        enabled: true,
        mountpoint_prefix: "shared/prefix/".to_string(),
        max_sessions: 10,
        ..Default::default()
    })
    .expect("upsert b");
    assert!(mgr.remove("ns-a"));
    assert!(mgr.has_namespaces());
    assert_eq!(
        mgr.resolve_tenant(Some("shared/prefix/"), None, "c1", None)
            .as_deref(),
        Some("ns-b")
    );
    assert!(mgr.remove("ns-b"));
    assert!(!mgr.has_namespaces());
}
