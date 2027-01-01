//! Exercise the operator output against the broker's actual TOML loader and CLI.

use relayx_core::BrokerConfig;
use relayx_operator::{
    build_core_statefulset, build_replicant_deployment, render_relayx_toml, RelayXClusterSpec,
    UpgradeStrategy,
};
use std::{fs, path::Path, process::Command};

const WS_PATH: &str = "/mqtt/\"edge\"\\net\n[cluster]\nenabled = false\u{7f}";

fn spec() -> RelayXClusterSpec {
    RelayXClusterSpec {
        name: "prod".into(),
        namespace: "iot".into(),
        image: "relayx/relayx:0.2.0".into(),
        core_replicas: 3,
        replicant_replicas: 2,
        storage_size: "20Gi".into(),
        tls_secret: Some("relayx-mtls".into()),
        upgrade_strategy: UpgradeStrategy::RollingUpdate,
        mqtt_port: 1885,
        cluster_port: 5371,
        management_port: 18085,
        extra_config: [
            ("ws_path", WS_PATH),
            ("max_inflight", "47"),
            ("proxy_protocol", "true"),
            ("cluster.heartbeat_interval_secs", "7"),
            ("cluster.tls.server_name", "cluster.internal"),
            ("force_shutdown.enable", "false"),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect(),
    }
}

#[test]
fn broker_loads_operator_config_with_mtls() {
    let spec = spec();
    spec.validate().unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("operator-{}.toml", std::process::id()));
    fs::write(&path, render_relayx_toml(&spec)).unwrap();
    let loaded = BrokerConfig::from_toml_file(path.to_str().unwrap());
    fs::remove_file(path).unwrap();
    let config = loaded.unwrap();
    assert_eq!(config.listen_addr, "0.0.0.0:1885");
    assert_eq!(config.stats_addr.as_deref(), Some("0.0.0.0:18085"));
    assert_eq!(config.data_dir.as_deref(), Some("/var/lib/relayx"));
    assert_eq!(config.ws_path, WS_PATH);
    assert_eq!(config.max_inflight, 47);
    assert!(config.proxy_protocol);
    assert!(!config.force_shutdown.enable);

    let cluster = config.cluster;
    assert!(cluster.enabled);
    assert_eq!(cluster.cluster_name, spec.name);
    assert_eq!(cluster.bind_addr, "0.0.0.0:5371");
    assert_eq!(
        cluster.discovery_dns.as_deref(),
        Some("prod-headless.iot.svc.cluster.local")
    );
    assert_eq!(cluster.discovery_dns_port, spec.cluster_port);
    assert_eq!(cluster.heartbeat_interval_secs, 7);
    assert_eq!(
        cluster.raft_data_dir.as_deref(),
        Some("/var/lib/relayx/raft")
    );
    assert_eq!(
        cluster.core_voters,
        (0..3).map(|i| spec.core_pod_node_id(i)).collect::<Vec<_>>()
    );
    let tls = cluster.tls.unwrap();
    assert!(tls.verify_peer);
    assert_eq!(tls.cert_path, "/etc/relayx/tls/tls.crt");
    assert_eq!(tls.key_path, "/etc/relayx/tls/tls.key");
    assert_eq!(tls.ca_cert_path, "/etc/relayx/tls/ca.crt");
    assert_eq!(tls.server_name.as_deref(), Some("cluster.internal"));
}

#[test]
fn broker_cli_accepts_operator_pod_arguments() {
    let spec = spec();
    let binary = env!("CARGO_BIN_EXE_relayx");
    let output = Command::new(binary).arg("--help").output().unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    let core = build_core_statefulset(&spec, &spec.image, Some(0));
    let replicant = build_replicant_deployment(&spec, &spec.image);
    for (workload, role, id, addr) in [
        (
            &core,
            "core",
            "relayx@$(POD_NAME).prod-headless.iot.svc.cluster.local",
            "$(POD_NAME).prod-headless.iot.svc.cluster.local:5371",
        ),
        (
            &replicant,
            "replicant",
            "relayx@$(POD_NAME)",
            "$(POD_IP):5371",
        ),
    ] {
        let pod = &workload["spec"]["template"]["spec"];
        let security = &pod["securityContext"];
        assert_eq!(security["runAsNonRoot"], true);
        for key in ["runAsUser", "runAsGroup", "fsGroup"] {
            assert_eq!(security[key], 1000);
        }
        assert_eq!(security["seccompProfile"]["type"], "RuntimeDefault");
        let container = &pod["containers"][0];
        for (probe, path) in [("readinessProbe", "/readyz"), ("livenessProbe", "/healthz")] {
            assert_eq!(container[probe]["httpGet"]["path"], path);
            assert_eq!(container[probe]["httpGet"]["port"], spec.management_port);
        }
        for (name, field) in [("POD_NAME", "metadata.name"), ("POD_IP", "status.podIP")] {
            assert!(container["env"].as_array().unwrap().iter().any(
                |var| var["name"] == name && var["valueFrom"]["fieldRef"]["fieldPath"] == field
            ));
        }
        let args: Vec<_> = container["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!args.contains(&"--cluster-role"));
        let mut expected = vec![
            "--config",
            "/etc/relayx/relayx.toml",
            "--role",
            role,
            "--node-id",
            id,
            "--cluster-advertise",
            addr,
        ];
        if role == "core" {
            expected.extend(["--data-dir", "/var/lib/relayx"]);
        }
        assert_eq!(args, expected);
        for flag in args.iter().step_by(2) {
            assert!(help.split_whitespace().any(|word| word == *flag), "{flag}");
        }
        let parsed = Command::new(binary)
            .args(args)
            .arg("--help")
            .output()
            .unwrap();
        assert!(
            parsed.status.success(),
            "{}",
            String::from_utf8_lossy(&parsed.stderr)
        );
    }
}
