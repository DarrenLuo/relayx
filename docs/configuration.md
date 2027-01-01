# Configuration & Production Operations Guide

> **Language**: **English** | [简体中文](zh-CN/configuration.md) · [Documentation Hub](README.md)

This guide documents `relayx.toml`, all `relayx` CLI flags, component environment variables, offline EMQX `emqx.conf` (HOCON) migration, hot TLS reload, graceful shutdown, slow-consumer protection, and online backup/restore.

---

## 1. Configuration Precedence

1. **Defaults**: Built-in `BrokerConfig::default()` values (`crates/relayx-core/src/config.rs`).
2. **TOML File**: Loaded when `--config <path>` (or `-c`) is passed. See [`relayx.toml.example`](../relayx.toml.example) for a complete production template.
3. **CLI Flags**: Any explicitly provided `relayx` CLI flag overrides the TOML file.
   - *Note*: Without `--config`, `relayx` defaults `stats_addr` to `Some("0.0.0.0:18083")`; inside a TOML file, `stats_addr` defaults to `None` unless specified (pass `--stats-addr none` or `""` to disable HTTP management).
   - *Note*: The `relayx` broker binary does **not** read environment variables for broker settings or `RUST_LOG`—use `--log-level` (default `"info"`) or TOML/CLI flags. Environment variables apply to `relayx-mgmt`, `relayx-ctl`, `relayx-security` KMS, and the Kubernetes Operator (Section 3).

---

## 2. `relayx.toml` Section-by-Section Reference

### 2.1 Top-Level Broker & Listener Settings

| Key | Default | Description |
|---|---|---|
| `listen_addr` | `"0.0.0.0:1883"` | Primary MQTT TCP listener bind address. |
| `tls_listen_addr` | `None` | Optional MQTT over TLS / mTLS bind address (e.g. `"0.0.0.0:8883"`). |
| `tls_cert_path` / `tls_key_path` | `None` | Server PEM certificate chain and private key for TLS/WSS (also inherited by QUIC if unset). |
| `tls_ca_cert_path` | `None` | Optional client CA PEM to enable mutual TLS (mTLS) peer verification. |
| `ws_listen_addr` / `wss_listen_addr` | `None` | Optional MQTT over WebSocket (`8083`) and WSS (`8084`) bind addresses. |
| `ws_path` | `"/mqtt"` | WebSocket upgrade HTTP path. |
| `stats_addr` | `None` (CLI default `"0.0.0.0:18083"`) | EMQX v5 REST API, embedded Dashboard, `/healthz`, `/readyz`, and `/metrics` address. |
| `data_dir` | `None` | Root directory for segmented logs, snapshots, `timers/` and `sessions/`. |
| `sys_interval_secs` | `0` | `$SYS/brokers/{node}/...` periodic publish interval in seconds (`0` disables periodic `$SYS`). |
| `max_packet_size` | `1048576` (1 MiB) | Maximum decoded MQTT packet size (protocol cap `268,435,455` B). |
| `receive_maximum` | `65535` | Advertised MQTT 5.0 server receive maximum. |
| `max_inflight` | `128` | Max unacknowledged QoS 1/2 outbound packets per session. |
| `max_mqueue_len` | `1000` | Max queued outbound messages per session (drops oldest on overflow). |
| `mqueue_store_qos0` | `true` | Whether to buffer QoS 0 messages in the session mqueue when inflight/backpressured. |
| `topic_alias_maximum` | `65535` | Maximum MQTT 5.0 topic alias ID. |
| `keepalive_multiplier` | `1.5` | Server keepalive timeout multiplier (`keepalive * 1.5`). |
| `retry_interval_secs` | `30` | QoS 1/2 retransmission interval for unacknowledged inflight packets. |
| `handshake_timeout_secs` | `15` | Timeout for initial TCP/TLS/MQTT `CONNECT` handshake. |
| `channel_capacity` | `4096` | Bounded per-connection outbound MPSC channel capacity. |
| `graceful_shutdown_timeout_secs` | `30` | Hot-reloadable drain timeout. The broker reads the current value when it receives `SIGTERM` or `SIGINT`. |
| `proxy_protocol` | `false` | Enable HAProxy Proxy Protocol v1 & v2 parsing on TCP/TLS/WS/WSS listeners. |
| `tcp_nodelay` / `tcp_backlog` | `true` / `4096` | Socket `TCP_NODELAY` and listen backlog. |

### 2.2 `[force_shutdown]` (Slow-Consumer Protection)

| Key | Default | Description |
|---|---|---|
| `enable` | `true` | Disconnect stalled subscribers before mailbox/memory growth impacts healthy peers. |
| `max_mailbox_size` | `4096` | Maximum pending outbound messages in a connection mailbox before forced disconnect. |
| `max_heap_size` | `33554432` (32 MiB) | Maximum queued outbound payload bytes before forced disconnect (sends MQTT 5.0 `0x97 QuotaExceeded` on TCP when writable). |

### 2.3 `[storage]` (`DurableStorageConfig`)

| Key | Default | Description |
|---|---|---|
| `segment_max_bytes` | `16777216` (16 MiB) | WAL & stream segment rotation size. |
| `compact_ops_threshold` | `10000` | Trigger WAL compaction after N write operations. |
| `compact_interval_ms` | `30000` | Periodic background compaction interval in milliseconds. |
| `group_commit_interval_ms` | `2` | Batching window for the background group-commit thread (`0` = inline synchronous commit). |
| `group_commit_max_batch` | `256` | Maximum records coalesced per group-commit flush. |
| `sync_mode` | `"always"` | `"always"` (`sync_data()` every batch), `"os_buffered"` (page cache only), or `{ periodic_ms = 100 }`. |
| `max_disk_bytes` | `1073741824` (1 GiB) | Storage directory quota (`0` = unlimited); evicts oldest sealed stream segments. |
| `stream_retention_ms` | `0` | Stream segment TTL in milliseconds (`0` = unlimited). |
| `stream_retention_max_segments` | `64` | Maximum retained sealed `stream-*.seg` files. |
| `enable_background_compaction` | `true` | Enable/disable background `"relayx-compactor"` thread. |

### 2.4 `[cluster]`, `[cluster.tls]` & `[[cluster.links]]`

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Enable Core + Replicant clustering. |
| `cluster_name` | `"relayxcl"` | Logical cluster name (also used for WAN Cluster Link loop detection). |
| `node_id` | `"relayx@127.0.0.1"` | Unique cluster node identifier. |
| `role` | `"core"` | `"core"` (OpenRaft voter) or `"replicant"` (stateless edge node). |
| `bind_addr` / `advertise_addr` | `"0.0.0.0:5369"` / `"127.0.0.1:5369"` | Inter-node cluster TCP/mTLS bind and advertised peer address. |
| `seeds` | `[]` | Static peer addresses (`["core1:5369", "core2:5369", "core3:5369"]`). |
| `discovery_dns` / `discovery_dns_port` / `discovery_dns_type` | `None` / `5369` / `"a"` | Kubernetes/headless DNS discovery (`"a"` or RFC 2782 `"srv"`). |
| `core_voters` | `[]` | Initial Core OpenRaft voter node IDs (odd count: 3 or 5). |
| `raft_data_dir` / `raft_fsync` | `None` / `true` | Crash-safe Raft WAL/HardState/Snapshot directory and fsync durability. |
| `multi_raft_ds_dir` / `multi_raft_ds_shards` | `None` / `16` | Explicit local OpenRaft shard directory and shard count (1–64). An unset directory or a count of `0` disables these shards. |
| `shared_dispatch_strategy` | `"round_robin"` | One of `round_robin`, `round_robin_per_group`, `local`, `random`, `sticky`, `hash_clientid`, `hash_topic`. |
| `heartbeat_interval_secs` / `peer_timeout_secs` | `2` / `10` | Liveness heartbeat cadence and dead-peer purge timeout. |
| `[cluster.tls]` | `None` | `cert_path`, `key_path`, `ca_cert_path`, `verify_peer` (default `true`), optional `server_name`. |
| `[[cluster.links]]` | `[]` | `name`, `remote_addr`, `topics`, `client_id`, `username`, `password`, `reconnect_ms` (1000), `clean_start` (`false`), `session_expiry_interval` (3600), `max_buffer_messages` (10000), `buffer_dir`. |

Default builds omit `fjall`. The `lsm` feature exposes only the `LsmDurableStore` library API. To run local shards, build with `cargo build -p relayx --features multi-raft-ds`, enable clustering and set `multi_raft_ds_dir`. This directory has no default under `data_dir`. An explicit directory with a positive shard count causes startup to fail with `Unsupported` in builds without `multi-raft-ds`.

### 2.5 `[otel]` & `[file_transfer]`

- **`[otel]`**: `enabled` (`false`), `service_name` (`"relayx"`), `endpoint` (`"http://127.0.0.1:4318/v1/traces"`), `headers`, `sample_ratio` (`1.0`), `batch_size` (`128`), `flush_interval_ms` (`1000`), `max_queue_size` (`4096`), `export_timeout_secs` (`5`), `metrics_enabled` (`false`), `metrics_endpoint` (auto-derived `/v1/metrics` if unset), `metrics_interval_ms` (`15000`).
- **`[file_transfer]`**: `enabled` (`false`), `root_dir` (`"data/file_transfer"`), `max_file_size_bytes` (`67108864` / 64 MiB), `max_concurrent_transfers` (`256`), `transfer_ttl_secs` (`3600`).

See [security.md](security.md) for `[security.*]` and [gateways-and-extensibility.md](gateways-and-extensibility.md) for `[gateways.*]` (also accepts TOML alias `[gateway.*]`).

---

## 3. `relayx` Binary CLI Flags & Component Environment Variables

### 3.1 Complete `relayx` CLI Flags (`crates/relayx/src/args.rs`)

| Category | Flags |
|---|---|
| **Core & Probe** | `--healthcheck <http://...>`, `-c, --config <path>`, `-w, --workers <N>`, `--log-level <filter>` (default `"info"`) |
| **MQTT Listeners** | `-l, --listen <addr>`, `--tls-listen <addr>`, `--tls-cert <pem>`, `--tls-key <pem>`, `--tls-ca <pem>`, `--ws-listen <addr>`, `--wss-listen <addr>`, `--proxy-protocol`, `--stats-addr <addr\|none>` |
| **Gateways & OTel** | `--quic-listen`, `--mqttsn-listen`, `--coap-listen`, `--lwm2m-listen`, `--exproto-listen`, `--exproto-handler-url`, `--stomp-listen`, `--jt808-listen`, `--gbt32960-listen`, `--ocpp-listen`, `--nats-listen`, `--otel-endpoint <url>` |
| **Storage** | `--data-dir <dir>`, `--storage-sync-mode <always\|os_buffered\|periodic:MS>`, `--storage-max-disk-bytes <N>`, `--storage-stream-retention-ms <N>` |
| **Clustering** | `--cluster`, `--node-id <id>`, `--role <core\|replicant>`, `--cluster-bind <addr>`, `--cluster-advertise <addr>`, `--seeds <csv>`, `--discovery-dns <host>`, `--core-voters <csv>`, `--raft-data-dir <dir>`, `--raft-fsync <bool>`, `--multi-raft-ds-dir <dir>`, `--multi-raft-ds-shards <N>`, `--cluster-tls-cert`, `--cluster-tls-key`, `--cluster-tls-ca`, `--cluster-tls-server-name`, `--shared-strategy <name>` |
| **Tuning & Security** | `--sys-interval <secs>`, `--allow-anonymous <bool>`, `--jwt-secret <str>`, `--max-packet-size <B>`, `--max-inflight <N>`, `--max-mqueue-len <N>`, `--mqueue-store-qos0 <bool>`, `--force-shutdown-max-mailbox <N>`, `--graceful-shutdown-timeout <secs>`, `--channel-capacity <N>` |

### 3.2 Environment Variables by Component

All `RELAYX_*` variables below automatically fall back to legacy `RUST_EMQX_*` names when unset.

| Component | Environment Variable | Default / Purpose |
|---|---|---|
| **`relayx-mgmt`** | `RELAYX_DASHBOARD_AUTH` | `"false"` (`"1"` / `"true"` enforces JWT / API Key auth on `/api/v5/*`). |
| | `RELAYX_DASHBOARD_USER` / `RELAYX_DASHBOARD_PASSWORD` | `"admin"` / `"public"` (built-in dashboard admin credentials). |
| | `RELAYX_DASHBOARD_JWT_SECRET` | `"relayx-dashboard-jwt-secret-v5"` (HS256 signing secret; **change in production**). |
| **`relayx-security` KMS** | `RELAYX_MASTER_KEY` / `RELAYX_MASTER_KEY_ID` | Local AES-256-GCM SecretVault master key & active key ID. |
| **`relayx-ctl`** | `RELAYX_API_URL` | `"http://127.0.0.1:18083"` |
| | `RELAYX_TOKEN` | Bearer JWT token (takes precedence over API key). |
| | `RELAYX_API_KEY` / `RELAYX_API_SECRET` | Scoped Basic Auth API key (`ak_*` / `sk_*`). |
| **K8s Operator** (`relayx-operator`) | `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT` | In-cluster Kubernetes API discovery (default port `"443"`). |
| | `RELAYX_API_TOKEN` | Optional bearer token for Operator calls to RelayX management API. |

---

## 4. Migrating from EMQX `emqx.conf` (HOCON)

`relayx-ctl migrate-config` ships a pure-Rust, zero-dependency HOCON parser (`MAX_PARSE_DEPTH = 32`, supports durations `ms/s/m/h/d` and sizes `B/KB/KiB/MB/MiB/GB/GiB`) that runs completely offline:

```bash
# Preview migration and warnings without writing a file
relayx-ctl migrate-config --input /etc/emqx/emqx.conf --dry-run

# Generate relayx.toml
relayx-ctl migrate-config --input /etc/emqx/emqx.conf --output relayx.toml
```

Translated sections include `node.*`, `cluster.*` (static seeds, DNS A/SRV, `core_nodes`, shared subscription strategy), `listeners.{tcp,ssl,ws,wss,quic}.default.*`, `dashboard.listeners.http.bind`, `mqtt.*`, `authentication` (JWT/HTTP/Redis), `authorization`, `flapping_detect`, `overload_protection`, and `gateway.{mqttsn,coap,stomp,jt808,lwm2m,exproto}`. Every unmapped HOCON leaf key is printed as an explicit migration warning (for example, `node.cookie` recommends switching to `[cluster.tls]` mTLS).

---

## 5. Production Operations Runbook

### 5.1 Zero-Downtime Hot TLS Certificate Reload

Replace the PEM files on disk (`tls_cert_path`, `tls_key_path`, optional `tls_ca_cert_path`) and trigger reload via either:

```bash
# Option 1 (Unix): send SIGHUP to the relayx process
kill -HUP <pid>

# Option 2 (Cross-platform): Management REST API
curl -X POST http://127.0.0.1:18083/api/v5/listeners/tls/reload \
  -H "Authorization: Bearer $TOKEN"
```

RelayX reads and validates the new certificate chain and key **before** acquiring the write lock (`ReloadableTlsAcceptor`). If parsing or validation fails, the previous `TlsAcceptor` remains active untouched; on success, new connections immediately use the rotated certificate while existing TLS/WSS connections stay connected uninterrupted.

### 5.2 Health Probes & Graceful Shutdown

- **Liveness (`GET /healthz`)**: Always returns `200 OK` (`{ "status": "ok", "node": "...", "uptime_secs": ... }`). Used by Docker `HEALTHCHECK` via `relayx --healthcheck http://127.0.0.1:18083/healthz`.
- **Readiness (`GET /readyz`)**: Returns `200 OK` when accepting traffic, or `503 Service Unavailable` during overload shedding, draining, eviction, or shutdown.
- **Shutdown Sequence (`SIGTERM` / `SIGINT`)**:
  1. Marks node unready (`/readyz` -> `503`) and stops accepting new sockets.
  2. Runs cluster `EvictionAgent` (sends MQTT 5.0 `0x9D ServerMoved` + `ServerReference` and migrates sessions to peers) and leaves the cluster cleanly.
  3. Waits up to 2s for active connection tasks to drain and stops subsystems (bridges, gateways, OTel providers).
  4. Compacts the segmented, timer and session stores and flushes any active local Multi-Raft shards.

### 5.3 Online Backup & Restore

```bash
# Export CRC32-verified snapshot bundle
relayx-ctl backup export --output relayx-backup.json

# Restore bundle (verifies canonical IEEE CRC32, hydrates state, replicates across cluster)
relayx-ctl backup import --input relayx-backup.json
```
