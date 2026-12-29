use super::render::escape_toml_str;
use super::*;

#[test]
fn test_parse_durations_and_sizes() {
    assert_eq!(parse_duration_secs("15s"), Some(15));
    assert_eq!(parse_duration_secs("5m"), Some(300));
    assert_eq!(parse_duration_secs("2h"), Some(7200));
    assert_eq!(parse_duration_secs("1d"), Some(86400));
    assert_eq!(parse_duration_ms("500ms"), Some(500));
    assert_eq!(parse_size_bytes("1MB"), Some(1024 * 1024));
    assert_eq!(parse_size_bytes("64KB"), Some(65536));
    assert_eq!(parse_size_bytes("512B"), Some(512));
}

#[test]
fn test_escape_toml_str_handles_newlines_tabs_and_control_chars() {
    let sample =
        "node { name = \"\"\"core1\nline2\t\x01\"\"\" }\nsecurity { jwt_secret = \"a\rb\\c\\\"d\" }\n";
    let report = migrate_hocon_to_toml(sample).unwrap();
    let parsed: toml::Value = toml::from_str(&report.toml).expect("escaped TOML must parse");
    assert_eq!(
        parsed["cluster"]["node_id"].as_str(),
        Some("core1\nline2\t\x01")
    );
    let esc = escape_toml_str("line1\nline2\r\t\"\\\x07\x7F");
    let check: toml::Value = toml::from_str(&format!("v = \"{}\"\n", esc)).expect("valid TOML");
    assert_eq!(check["v"].as_str(), Some("line1\nline2\r\t\"\\\x07\x7F"));
}

#[test]
fn migrate_quoted_json_escapes_and_raw_triple_quotes() {
    for (input, expected) in [
        (
            r#"node.name = "caf\u00E9\uD83D\uDE80\/\b\f""#,
            "café🚀/\x08\x0c",
        ),
        (r#"node.name = """\u00E9""""#, r"\u00E9"),
    ] {
        let report = migrate_hocon_to_toml(input).unwrap();
        let parsed: toml::Value = toml::from_str(&report.toml).unwrap();
        assert_eq!(parsed["cluster"]["node_id"].as_str(), Some(expected));
    }
}

#[test]
fn reject_invalid_unicode_escapes_on_their_source_line() {
    for escape in [r"\u123G", r"\u12", r"\uD800", r"\uDC00", r"\uD800\u0041"] {
        let input = format!("# heading\nnode.name = \"{escape}\"");
        let err = migrate_hocon_to_toml(&input).unwrap_err();
        assert!(err.contains("line 2:"), "{escape}: {err}");
    }
}

#[test]
fn migrate_wrapped_hocon_and_json_like_unwrapped_hocon() {
    let expected = migrate_hocon_to_toml(r#"node.name = "core1""#).unwrap();
    for input in [
        "# heading\n// comment\n{ node { name = \"core1\" } }\n// end\n# done",
        r#"{"node":{"name":"core1"}}"#,
    ] {
        let report = migrate_hocon_to_toml(input).unwrap();
        assert_eq!(report.toml, expected.toml);
        assert_eq!(report.warnings, expected.warnings);
    }
}

#[test]
fn reject_unclosed_or_followed_root_object() {
    let err = parse_hocon("{\n node.name = core1").unwrap_err();
    assert!(err.contains("line 2: unexpected EOF"), "{err}");
    for trailing in ["extra", ",", ";", "{}"] {
        let err = parse_hocon(&format!("{{ node.name = core1 }} // end\n{trailing}")).unwrap_err();
        assert!(err.contains("line 2: trailing"), "{err}");
    }
}

#[test]
fn test_migrate_utf8_bom_hocon_file() {
    let bom_sample = "\u{FEFF}node {\n  name = \"emqx@bom-core1\"\n  role = core\n}\n\
        listeners.tcp.default.bind = \"0.0.0.0:1883\"\n\
        gateway.lwm2m.enable = true\n\
        gateway.lwm2m.listeners.udp.default.bind = \"0.0.0.0:5684\"\n";
    let report = migrate_hocon_to_toml(bom_sample).expect("BOM-prefixed HOCON must parse");
    let parsed: toml::Value = toml::from_str(&report.toml).expect("valid TOML from BOM input");
    assert_eq!(
        parsed["cluster"]["node_id"].as_str(),
        Some("emqx@bom-core1")
    );
    assert_eq!(parsed["listen_addr"].as_str(), Some("0.0.0.0:1883"));
    assert_eq!(
        parsed["gateways"]["lwm2m"]["listen_addr"].as_str(),
        Some("0.0.0.0:5684")
    );
    assert!(
        report.warnings.is_empty(),
        "BOM must not leak into an unsupported key warning: {:?}",
        report.warnings
    );
}

const FULL_EMQX_V5_HOCON_SAMPLE: &str = r#"
    # EMQX v5 production sample config
    node {
      name = "emqx@core1.internal"
      role = core
      data_dir = "/var/lib/emqx"
      cookie = "emqxsecretcookie"
    }
    cluster {
      name = emqxcl
      discovery_strategy = static
      static {
        seeds = ["emqx@core1.internal", "emqx@core2.internal"]
      }
    }
    listeners.tcp.default {
      bind = "0.0.0.0:1883"
      proxy_protocol = true
      max_conn_rate = 5000
    }
    listeners.ssl.default {
      bind = "8883"
      ssl_options {
        certfile = "/etc/certs/server.pem"
        keyfile = "/etc/certs/server.key"
        cacertfile = "/etc/certs/ca.pem"
      }
    }
    listeners.ws.default.bind = 8083
    listeners.ws.default.websocket.mqtt_path = "/mqtt"
    listeners.quic.default.bind = "0.0.0.0:14567"

    dashboard {
      listeners.http.bind = 18083
      default_username = "admin"
    }

    mqtt {
      max_packet_size = 2MB
      max_inflight = 64
      max_mqueue_len = 2000
      max_topic_alias = 65535
      keepalive_multiplier = 1.5
      retry_interval = 30s
      idle_timeout = 15s
    }

    // Authentication array with HTTP URL containing "//" inside quotes!
    authentication = [
      {
        mechanism = password_based
        backend = http
        url = "http://auth.svc:8080/mqtt/auth"
      },
      {
        mechanism = jwt
        secret = "my-hs256-secret"
      }
    ]

    authorization {
      no_match = deny
      sources = [
        { type = http, url = "http://auth.svc:8080/mqtt/acl" }
      ]
    }

    flapping_detect {
      enable = true
      max_count = 20
      window_time = 1m
      ban_time = 5m
    }

    overload_protection {
      enable = true
      max_connections = 100000
    }

    gateway.mqttsn {
      enable = true
      listeners.udp.default.bind = "0.0.0.0:1884"
    }
    gateway.coap.enable = true
    gateway.coap.listeners.udp.default.bind = "0.0.0.0:5683"

    some_unknown_plugin.knob = "foo"
    "#;

#[test]
fn test_migrate_full_emqx_v5_hocon_to_valid_toml() {
    let report = migrate_hocon_to_toml(FULL_EMQX_V5_HOCON_SAMPLE).unwrap();
    // Output must parse as strictly valid TOML!
    let parsed: toml::Value = toml::from_str(&report.toml).expect("valid TOML output");
    assert_eq!(parsed["listen_addr"].as_str(), Some("0.0.0.0:1883"));
    assert_eq!(parsed["tls_listen_addr"].as_str(), Some("0.0.0.0:8883"));
    assert_eq!(parsed["ws_listen_addr"].as_str(), Some("0.0.0.0:8083"));
    assert_eq!(parsed["stats_addr"].as_str(), Some("0.0.0.0:18083"));
    assert_eq!(
        parsed["max_packet_size"].as_integer(),
        Some(2 * 1024 * 1024)
    );
    assert_eq!(parsed["proxy_protocol"].as_bool(), Some(true));
    assert_eq!(parsed["cluster"]["enabled"].as_bool(), Some(true));
    assert_eq!(
        parsed["cluster"]["node_id"].as_str(),
        Some("emqx@core1.internal")
    );
    assert_eq!(
        parsed["cluster"]["seeds"][0].as_str(),
        Some("core1.internal:5369")
    );
    assert_eq!(parsed["security"]["allow_anonymous"].as_bool(), Some(false));
    assert_eq!(
        parsed["security"]["acl_nomatch_allow"].as_bool(),
        Some(false)
    );
    assert_eq!(
        parsed["security"]["http_auth_url"].as_str(),
        Some("http://auth.svc:8080/mqtt/auth")
    );
    assert_eq!(
        parsed["security"]["jwt_secret"].as_str(),
        Some("my-hs256-secret")
    );
    assert_eq!(
        parsed["security"]["flapping"]["window_time_secs"].as_integer(),
        Some(60)
    );
    assert_eq!(
        parsed["security"]["flapping"]["ban_time_secs"].as_integer(),
        Some(300)
    );
    assert_eq!(
        parsed["gateways"]["quic"]["listen_addr"].as_str(),
        Some("0.0.0.0:14567")
    );
    assert_eq!(
        parsed["gateways"]["mqttsn"]["listen_addr"].as_str(),
        Some("0.0.0.0:1884")
    );
    assert_eq!(
        parsed["gateways"]["coap"]["listen_addr"].as_str(),
        Some("0.0.0.0:5683")
    );

    // Unsupported key warning captured!
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("some_unknown_plugin.knob")));
    assert!(report.warnings.iter().any(|w| w.contains("node.cookie")));
}

#[test]
fn only_active_discovery_settings_are_emitted() {
    for strategy in ["manual", "standalone", "STATIC", "dns"] {
        let source = format!(
            r#"
            cluster.discovery_strategy = {strategy}
            cluster.static.seeds = ["emqx@dormant.internal"]
            cluster.dns.name = "nodes.internal"
            cluster.dns.record_type = srv
        "#
        );
        let report = migrate_hocon_to_toml(&source).unwrap();
        let parsed: toml::Value = toml::from_str(&report.toml).unwrap();
        let cluster = &parsed["cluster"];
        let dns = strategy == "dns";
        let seeds = strategy == "STATIC";
        assert_eq!(cluster["enabled"].as_bool(), Some(dns || seeds));
        assert_eq!(cluster.get("seeds").is_some(), seeds);
        assert_eq!(cluster.get("discovery_dns").is_some(), dns);
        assert_eq!(cluster.get("discovery_dns_type").is_some(), dns);
        let warns = |key: &str| {
            report
                .warnings
                .iter()
                .any(|w| w.contains("dormant") && w.contains(key))
        };
        assert_eq!(warns("cluster.static.seeds"), !seeds);
        assert_eq!(warns("cluster.dns.name"), !dns);
        assert_eq!(warns("cluster.dns.record_type"), !dns);
    }
}

#[test]
fn unhandled_retainer_leaves_are_reported_individually() {
    let report = migrate_hocon_to_toml(
        r#"
        retainer {
            enable = true
            msg_expiry_interval = 15s
            max_retained_messages = 77
            backend { type = built_in_database }
        }
    "#,
    )
    .unwrap();
    for key in [
        "retainer.msg_expiry_interval",
        "retainer.max_retained_messages",
        "retainer.backend.type",
    ] {
        assert!(
            report.warnings.iter().any(|w| w.contains(key)),
            "{report:?}"
        );
    }
    assert!(!report
        .warnings
        .iter()
        .any(|w| w.contains("retainer.enable")));
}
