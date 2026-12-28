//! EMQX v5 HOCON semantic key mapping into an intermediate [`MigratedConfig`].

use super::hocon::{collect_leaf_paths, lookup, normalize_bind_addr};
use super::{parse_duration_secs, parse_size_bytes, HoconValue};
use std::collections::{BTreeMap, BTreeSet};

/// Intermediate representation of migrated `relayx.toml` fields.
pub(super) struct MigratedConfig {
    pub(super) listen_addr: String,
    pub(super) tls_listen_addr: Option<String>,
    pub(super) tls_cert_path: Option<String>,
    pub(super) tls_key_path: Option<String>,
    pub(super) tls_ca_cert_path: Option<String>,
    pub(super) ws_listen_addr: Option<String>,
    pub(super) wss_listen_addr: Option<String>,
    pub(super) ws_path: String,
    pub(super) stats_addr: Option<String>,
    pub(super) data_dir: Option<String>,
    pub(super) max_packet_size: Option<usize>,
    pub(super) max_inflight: Option<u64>,
    pub(super) max_mqueue_len: Option<u64>,
    pub(super) topic_alias_maximum: Option<u64>,
    pub(super) keepalive_multiplier: Option<f64>,
    pub(super) retry_interval_secs: Option<u64>,
    pub(super) handshake_timeout_secs: Option<u64>,
    pub(super) proxy_protocol: bool,
    pub(super) cluster_enabled: bool,
    pub(super) cluster_name: String,
    pub(super) node_id: String,
    pub(super) role: String,
    pub(super) seeds: Vec<String>,
    pub(super) discovery_dns: Option<String>,
    pub(super) discovery_dns_type: String,
    pub(super) core_voters: Vec<String>,
    pub(super) shared_dispatch_strategy: String,
    pub(super) allow_anonymous: bool,
    pub(super) acl_nomatch_allow: bool,
    pub(super) max_conn_rate: u64,
    pub(super) jwt_secret: Option<String>,
    pub(super) http_auth_url: Option<String>,
    pub(super) http_authz_url: Option<String>,
    pub(super) redis_auth_url: Option<String>,
    pub(super) flap_enabled: bool,
    pub(super) flap_max_count: u64,
    pub(super) flap_window_secs: u64,
    pub(super) flap_ban_secs: u64,
    pub(super) olp_enabled: bool,
    pub(super) olp_max_conns: u64,
    pub(super) olp_high_pct: u64,
    pub(super) olp_low_pct: u64,
    pub(super) gw_quic: Option<String>,
    pub(super) gw_mqttsn: Option<String>,
    pub(super) gw_coap: Option<String>,
    pub(super) gw_stomp: Option<String>,
    pub(super) gw_jt808: Option<String>,
    pub(super) gw_lwm2m: Option<String>,
    pub(super) gw_exproto: Option<String>,
}

impl Default for MigratedConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:1883".to_string(),
            tls_listen_addr: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_ca_cert_path: None,
            ws_listen_addr: None,
            wss_listen_addr: None,
            ws_path: "/mqtt".to_string(),
            stats_addr: Some("0.0.0.0:18083".to_string()),
            data_dir: None,
            max_packet_size: None,
            max_inflight: None,
            max_mqueue_len: None,
            topic_alias_maximum: None,
            keepalive_multiplier: None,
            retry_interval_secs: None,
            handshake_timeout_secs: None,
            proxy_protocol: false,
            cluster_enabled: false,
            cluster_name: "relayxcl".to_string(),
            node_id: "relayx@127.0.0.1".to_string(),
            role: "core".to_string(),
            seeds: Vec::new(),
            discovery_dns: None,
            discovery_dns_type: "a".to_string(),
            core_voters: Vec::new(),
            shared_dispatch_strategy: "round_robin".to_string(),
            allow_anonymous: true,
            acl_nomatch_allow: true,
            max_conn_rate: 0,
            jwt_secret: None,
            http_auth_url: None,
            http_authz_url: None,
            redis_auth_url: None,
            flap_enabled: false,
            flap_max_count: 15,
            flap_window_secs: 60,
            flap_ban_secs: 300,
            olp_enabled: false,
            olp_max_conns: 0,
            olp_high_pct: 85,
            olp_low_pct: 70,
            gw_quic: None,
            gw_mqttsn: None,
            gw_coap: None,
            gw_stomp: None,
            gw_jt808: None,
            gw_lwm2m: None,
            gw_exproto: None,
        }
    }
}

/// Stateful HOCON-to-TOML migration context collecting mapped keys and warnings.
pub(super) struct MigrateContext<'a> {
    root: &'a BTreeMap<String, HoconValue>,
    handled: BTreeSet<String>,
    pub(super) warnings: Vec<String>,
    pub(super) mapped_keys: usize,
    pub(super) cfg: MigratedConfig,
}

impl<'a> MigrateContext<'a> {
    pub(super) fn new(root: &'a BTreeMap<String, HoconValue>) -> Self {
        Self {
            root,
            handled: BTreeSet::new(),
            warnings: Vec::new(),
            mapped_keys: 0,
            cfg: MigratedConfig::default(),
        }
    }

    fn mark(&mut self, path: &str) {
        self.handled.insert(path.to_string());
        self.mapped_keys += 1;
    }

    pub(super) fn map_node_and_cluster(&mut self) {
        if let Some(v) = lookup(self.root, "node.name").and_then(|v| v.as_str()) {
            self.cfg.node_id = v;
            self.mark("node.name");
        }
        if let Some(v) = lookup(self.root, "node.role").and_then(|v| v.as_str()) {
            self.cfg.role = if v.eq_ignore_ascii_case("replicant") {
                "replicant".to_string()
            } else {
                "core".to_string()
            };
            self.mark("node.role");
        }
        if let Some(v) = lookup(self.root, "node.data_dir").and_then(|v| v.as_str()) {
            self.cfg.data_dir = Some(v);
            self.mark("node.data_dir");
        }
        if lookup(self.root, "node.cookie").is_some() {
            self.mark("node.cookie");
            self.warnings.push(
                "node.cookie: Erlang cookie is not used by relayx; configure [cluster.tls] mTLS for inter-node authentication.".to_string(),
            );
        }
        self.map_cluster_discovery();
    }

    fn map_cluster_discovery(&mut self) {
        if let Some(v) = lookup(self.root, "cluster.name").and_then(|v| v.as_str()) {
            self.cfg.cluster_name = v;
            self.mark("cluster.name");
        }
        let strategy = lookup(self.root, "cluster.discovery_strategy")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase());
        if let Some(strategy) = strategy.as_deref() {
            self.cfg.cluster_enabled = !matches!(strategy, "manual" | "standalone");
            self.mark("cluster.discovery_strategy");
        }
        // Preserve implicit discovery for older files that omit the strategy.
        match strategy.as_deref() {
            Some(s) if s != "static" => self.ignore_discovery("cluster.static.seeds", s),
            _ => self.map_static_seeds(),
        }
        match strategy.as_deref() {
            Some(s) if s != "dns" => {
                self.ignore_discovery("cluster.dns.name", s);
                self.ignore_discovery("cluster.dns.record_type", s);
            }
            _ => self.map_dns(),
        }
        self.map_cluster_options();
    }

    fn ignore_discovery(&mut self, key: &str, strategy: &str) {
        if lookup(self.root, key).is_some() {
            self.handled.insert(key.to_owned());
            self.warnings.push(format!(
                "Ignored dormant {key} because cluster.discovery_strategy is {strategy}."
            ));
        }
    }

    fn map_static_seeds(&mut self) {
        if let Some(arr) = lookup(self.root, "cluster.static.seeds").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let host = s.split_once('@').map(|(_, h)| h).unwrap_or(&s);
                    let addr = if host.contains(':') {
                        host.to_string()
                    } else {
                        format!("{}:5369", host)
                    };
                    self.cfg.seeds.push(addr);
                }
            }
            if !self.cfg.seeds.is_empty() {
                self.cfg.cluster_enabled = true;
            }
            self.mark("cluster.static.seeds");
        }
    }

    fn map_dns(&mut self) {
        if let Some(v) = lookup(self.root, "cluster.dns.name").and_then(|v| v.as_str()) {
            self.cfg.discovery_dns = Some(v);
            self.cfg.cluster_enabled = true;
            self.mark("cluster.dns.name");
        }
        if let Some(v) = lookup(self.root, "cluster.dns.record_type").and_then(|v| v.as_str()) {
            self.cfg.discovery_dns_type = v.to_ascii_lowercase();
            self.mark("cluster.dns.record_type");
        }
    }

    fn map_cluster_options(&mut self) {
        if let Some(arr) = lookup(self.root, "cluster.core_nodes").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    self.cfg.core_voters.push(s);
                }
            }
            self.mark("cluster.core_nodes");
        }
        if let Some(v) = lookup(self.root, "cluster.shared_subscription_strategy")
            .or_else(|| lookup(self.root, "broker.shared_subscription_strategy"))
            .and_then(|v| v.as_str())
        {
            self.cfg.shared_dispatch_strategy = v.to_ascii_lowercase();
            self.mark("cluster.shared_subscription_strategy");
            self.mark("broker.shared_subscription_strategy");
        }
    }

    pub(super) fn map_listeners_and_dashboard(&mut self) {
        if let Some(v) = lookup(self.root, "listeners.tcp.default.bind").and_then(|v| v.as_str()) {
            self.cfg.listen_addr = normalize_bind_addr(&v);
            self.mark("listeners.tcp.default.bind");
        }
        if let Some(v) =
            lookup(self.root, "listeners.tcp.default.proxy_protocol").and_then(|v| v.as_bool())
        {
            self.cfg.proxy_protocol = v;
            self.mark("listeners.tcp.default.proxy_protocol");
        }
        if let Some(v) =
            lookup(self.root, "listeners.tcp.default.max_conn_rate").and_then(|v| v.as_u64())
        {
            self.cfg.max_conn_rate = v;
            self.mark("listeners.tcp.default.max_conn_rate");
        }
        self.map_tls_ws_and_dashboard();
    }

    fn map_tls_ws_and_dashboard(&mut self) {
        if let Some(v) = lookup(self.root, "listeners.ssl.default.bind").and_then(|v| v.as_str()) {
            self.cfg.tls_listen_addr = Some(normalize_bind_addr(&v));
            self.mark("listeners.ssl.default.bind");
        }
        if let Some(v) =
            lookup(self.root, "listeners.ssl.default.ssl_options.certfile").and_then(|v| v.as_str())
        {
            self.cfg.tls_cert_path = Some(v);
            self.mark("listeners.ssl.default.ssl_options.certfile");
        }
        if let Some(v) =
            lookup(self.root, "listeners.ssl.default.ssl_options.keyfile").and_then(|v| v.as_str())
        {
            self.cfg.tls_key_path = Some(v);
            self.mark("listeners.ssl.default.ssl_options.keyfile");
        }
        if let Some(v) = lookup(self.root, "listeners.ssl.default.ssl_options.cacertfile")
            .and_then(|v| v.as_str())
        {
            self.cfg.tls_ca_cert_path = Some(v);
            self.mark("listeners.ssl.default.ssl_options.cacertfile");
        }
        if let Some(v) = lookup(self.root, "listeners.ws.default.bind").and_then(|v| v.as_str()) {
            self.cfg.ws_listen_addr = Some(normalize_bind_addr(&v));
            self.mark("listeners.ws.default.bind");
        }
        if let Some(v) =
            lookup(self.root, "listeners.ws.default.websocket.mqtt_path").and_then(|v| v.as_str())
        {
            self.cfg.ws_path = v;
            self.mark("listeners.ws.default.websocket.mqtt_path");
        }
        if let Some(v) = lookup(self.root, "listeners.wss.default.bind").and_then(|v| v.as_str()) {
            self.cfg.wss_listen_addr = Some(normalize_bind_addr(&v));
            self.mark("listeners.wss.default.bind");
        }
        if let Some(v) = lookup(self.root, "listeners.quic.default.bind").and_then(|v| v.as_str()) {
            let enabled = lookup(self.root, "listeners.quic.default.enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if enabled {
                self.cfg.gw_quic = Some(normalize_bind_addr(&v));
            }
            self.mark("listeners.quic.default.bind");
            self.mark("listeners.quic.default.enabled");
        }
        if let Some(v) = lookup(self.root, "dashboard.listeners.http.bind").and_then(|v| v.as_str())
        {
            self.cfg.stats_addr = Some(normalize_bind_addr(&v));
            self.mark("dashboard.listeners.http.bind");
        }
        if lookup(self.root, "dashboard.default_username").is_some()
            || lookup(self.root, "dashboard.default_password").is_some()
        {
            self.mark("dashboard.default_username");
            self.mark("dashboard.default_password");
            self.warnings.push(
                "dashboard.default_username/password: set RELAYX_DASHBOARD_USER, RELAYX_DASHBOARD_PASSWORD, and RELAYX_DASHBOARD_AUTH=true environment variables.".to_string(),
            );
        }
    }

    pub(super) fn map_mqtt(&mut self) {
        if let Some(v) = lookup(self.root, "mqtt.max_packet_size").and_then(|v| v.as_str()) {
            if let Some(bytes) = parse_size_bytes(&v) {
                self.cfg.max_packet_size = Some(bytes);
                self.mark("mqtt.max_packet_size");
            } else {
                self.warnings.push(format!(
                    "mqtt.max_packet_size: could not parse size '{}'",
                    v
                ));
            }
        }
        if let Some(v) = lookup(self.root, "mqtt.max_inflight").and_then(|v| v.as_u64()) {
            self.cfg.max_inflight = Some(v);
            self.mark("mqtt.max_inflight");
        }
        if let Some(v) = lookup(self.root, "mqtt.max_mqueue_len").and_then(|v| v.as_u64()) {
            self.cfg.max_mqueue_len = Some(v);
            self.mark("mqtt.max_mqueue_len");
        }
        if let Some(v) = lookup(self.root, "mqtt.max_topic_alias").and_then(|v| v.as_u64()) {
            self.cfg.topic_alias_maximum = Some(v);
            self.mark("mqtt.max_topic_alias");
        }
        if let Some(v) = lookup(self.root, "mqtt.keepalive_multiplier").and_then(|v| v.as_f64()) {
            self.cfg.keepalive_multiplier = Some(v);
            self.mark("mqtt.keepalive_multiplier");
        }
        if let Some(v) = lookup(self.root, "mqtt.retry_interval").and_then(|v| v.as_str()) {
            if let Some(secs) = parse_duration_secs(&v) {
                self.cfg.retry_interval_secs = Some(secs);
                self.mark("mqtt.retry_interval");
            }
        }
        if let Some(v) = lookup(self.root, "mqtt.idle_timeout").and_then(|v| v.as_str()) {
            if let Some(secs) = parse_duration_secs(&v) {
                self.cfg.handshake_timeout_secs = Some(secs);
                self.mark("mqtt.idle_timeout");
            }
        }
        if let Some(v) = lookup(self.root, "mqtt.allow_anonymous").and_then(|v| v.as_bool()) {
            self.cfg.allow_anonymous = v;
            self.mark("mqtt.allow_anonymous");
        }
    }

    pub(super) fn map_security(&mut self) {
        self.map_authentication();
        self.map_authorization();
        self.map_flapping_and_overload();
        self.map_retainer();
    }

    fn map_authentication(&mut self) {
        let Some(auth_val) = self.root.get("authentication") else {
            return;
        };
        let items: Vec<&BTreeMap<String, HoconValue>> = match auth_val {
            HoconValue::Array(arr) => arr.iter().filter_map(|v| v.as_object()).collect(),
            HoconValue::Object(obj) => vec![obj],
            _ => Vec::new(),
        };
        if !items.is_empty() {
            self.cfg.allow_anonymous = false;
            self.mark("authentication");
        }
        for item in items {
            self.map_authn_item(item);
        }
    }

    fn map_authn_item(&mut self, item: &BTreeMap<String, HoconValue>) {
        let mech = item
            .get("mechanism")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let backend = item
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if mech.eq_ignore_ascii_case("jwt") {
            if let Some(sec) = item.get("secret").and_then(|v| v.as_str()) {
                self.cfg.jwt_secret = Some(sec);
            }
        } else if backend.eq_ignore_ascii_case("http") {
            if let Some(url) = item.get("url").and_then(|v| v.as_str()) {
                self.cfg.http_auth_url = Some(url);
            }
        } else if backend.eq_ignore_ascii_case("redis") {
            if let Some(srv) = item.get("server").and_then(|v| v.as_str()) {
                let url = if srv.starts_with("redis://") {
                    srv
                } else {
                    format!("redis://{}/0", srv)
                };
                self.cfg.redis_auth_url = Some(url);
            }
        } else if backend.eq_ignore_ascii_case("built_in_database") {
            self.warnings.push(
                "authentication(built_in_database): relayx built-in AuthN is enabled automatically; import users via `relayx-ctl users add` or `/api/v5/data/import`.".to_string(),
            );
        } else if !backend.is_empty() {
            self.warnings.push(format!(
                "authentication(mechanism={}, backend={}): verify backend-specific credentials in [security].",
                mech, backend
            ));
        }
    }

    fn map_authorization(&mut self) {
        if let Some(v) = lookup(self.root, "authorization.no_match").and_then(|v| v.as_str()) {
            self.cfg.acl_nomatch_allow = v.eq_ignore_ascii_case("allow");
            self.mark("authorization.no_match");
        }
        if let Some(sources) = lookup(self.root, "authorization.sources").and_then(|v| v.as_array())
        {
            self.mark("authorization.sources");
            for src in sources {
                let Some(obj) = src.as_object() else { continue };
                let is_http = obj
                    .get("type")
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("http"));
                if is_http {
                    if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
                        self.cfg.http_authz_url = Some(url);
                    }
                }
            }
        }
    }

    fn map_flapping_and_overload(&mut self) {
        if let Some(v) = lookup(self.root, "flapping_detect.enable").and_then(|v| v.as_bool()) {
            self.cfg.flap_enabled = v;
            self.mark("flapping_detect.enable");
        }
        if let Some(v) = lookup(self.root, "flapping_detect.max_count").and_then(|v| v.as_u64()) {
            self.cfg.flap_max_count = v;
            self.mark("flapping_detect.max_count");
        }
        if let Some(v) = lookup(self.root, "flapping_detect.window_time").and_then(|v| v.as_str()) {
            if let Some(secs) = parse_duration_secs(&v) {
                self.cfg.flap_window_secs = secs;
                self.mark("flapping_detect.window_time");
            }
        }
        if let Some(v) = lookup(self.root, "flapping_detect.ban_time").and_then(|v| v.as_str()) {
            if let Some(secs) = parse_duration_secs(&v) {
                self.cfg.flap_ban_secs = secs;
                self.mark("flapping_detect.ban_time");
            }
        }
        if let Some(v) = lookup(self.root, "overload_protection.enable").and_then(|v| v.as_bool()) {
            self.cfg.olp_enabled = v;
            self.mark("overload_protection.enable");
        }
        if let Some(v) =
            lookup(self.root, "overload_protection.max_connections").and_then(|v| v.as_u64())
        {
            self.cfg.olp_max_conns = v;
            self.mark("overload_protection.max_connections");
        }
        if let Some(v) =
            lookup(self.root, "overload_protection.high_watermark_pct").and_then(|v| v.as_u64())
        {
            self.cfg.olp_high_pct = v;
            self.mark("overload_protection.high_watermark_pct");
        }
        if let Some(v) =
            lookup(self.root, "overload_protection.low_watermark_pct").and_then(|v| v.as_u64())
        {
            self.cfg.olp_low_pct = v;
            self.mark("overload_protection.low_watermark_pct");
        }
    }

    fn map_retainer(&mut self) {
        if let Some(enabled) = lookup(self.root, "retainer.enable").and_then(|v| v.as_bool()) {
            self.mark("retainer.enable");
            if !enabled {
                self.warnings.push(
                    "retainer.enable = false cannot be migrated because RelayX always enables the retainer. Use ACL rules to restrict retained publishes.".to_string(),
                );
            }
        }
    }

    fn extract_gw(&mut self, gw_key: &str, proto_sub: &str, default_bind: &str) -> Option<String> {
        let base = format!("gateway.{}", gw_key);
        let enable_k = format!("{}.enable", base);
        let bind_k = format!("{}.listeners.{}.default.bind", base, proto_sub);
        let enabled = lookup(self.root, &enable_k).and_then(|v| v.as_bool());
        let bind = lookup(self.root, &bind_k).and_then(|v| v.as_str());
        if enabled.is_some() || bind.is_some() {
            self.handled.insert(enable_k);
            self.handled.insert(bind_k);
            if enabled.unwrap_or(true) {
                self.mapped_keys += 1;
                return Some(
                    bind.map(|b| normalize_bind_addr(&b))
                        .unwrap_or_else(|| default_bind.to_string()),
                );
            }
        }
        None
    }

    pub(super) fn map_gateways(&mut self) {
        self.cfg.gw_mqttsn = self.extract_gw("mqttsn", "udp", "0.0.0.0:1884");
        self.cfg.gw_coap = self.extract_gw("coap", "udp", "0.0.0.0:5683");
        self.cfg.gw_stomp = self.extract_gw("stomp", "tcp", "0.0.0.0:61613");
        self.cfg.gw_jt808 = self.extract_gw("jt808", "tcp", "0.0.0.0:6207");
        self.cfg.gw_lwm2m = self.extract_gw("lwm2m", "udp", "0.0.0.0:5684");
        self.cfg.gw_exproto = self.extract_gw("exproto", "tcp", "0.0.0.0:7993");
    }

    pub(super) fn collect_unhandled_warnings(&mut self) {
        let mut all_leaves = Vec::new();
        collect_leaf_paths(self.root, "", &mut all_leaves);
        for leaf in all_leaves {
            let is_handled = self.handled.contains(&leaf)
                || self
                    .handled
                    .iter()
                    .any(|h| leaf.starts_with(&format!("{}.", h)));
            if !is_handled {
                self.warnings.push(format!(
                    "Unsupported EMQX key '{}' was not migrated automatically.",
                    leaf
                ));
            }
        }
    }
}
