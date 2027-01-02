<div align="center">

# RelayX

**High-Performance, Cloud-Native, Distributed Core + Replicant MQTT 3.1 / 3.1.1 / 5.0 IoT Platform in 100% Pure Rust**

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![MQTT](https://img.shields.io/badge/MQTT-3.1%20%7C%203.1.1%20%7C%205.0-brightgreen.svg)](https://mqtt.org/)
[![CI](https://github.com/DarrenLuo/relayx/actions/workflows/ci.yml/badge.svg)](https://github.com/DarrenLuo/relayx/actions/workflows/ci.yml)

**English** | [简体中文](README.zh-CN.md) | [Documentation Hub](docs/README.md)

</div>

---

**RelayX** is an enterprise-grade, distributed IoT messaging platform engineered in **100% pure Rust** with **zero OpenSSL / C dependencies** (powered by `rustls`, `ring`, `tokio`, `openraft`, `tonic`, `wasmtime`, and `quinn`). Built around the **Core + Replicant** (Mria-style) clustered architecture, RelayX delivers **EMQX v5 compatible REST APIs, CLI workflows, SQL Rule Engine, Multi-Protocol Gateways, Enterprise Data Bridges, and an embedded React Web Dashboard** while achieving order-of-magnitude higher throughput, sub-millisecond tail latency, and **< 1 MiB idle memory footprint**.

## Key Highlights

- **Pure-Rust, Zero C/OpenSSL Stack**: Memory-safe, GC-free async runtime (`tokio`) with `rustls 0.23` (`ring`), `openraft 0.9`, optional `fjall 2` LSM storage, `sqlparser 0.55`, `tonic 0.12`, `quinn 0.11`, and `wasmtime 29`. Builds reproducibly offline without system OpenSSL or `protoc`.
- **Extreme Performance & Tiny Footprint**: Up to **7.19M msg/s** QoS 0 (1:1), **11.31M recv/s** QoS 0 fan-out, **2.91M msg/s** QoS 1 on 4 vCPU Docker — with **0.86 MiB idle memory** and **168 µs p50 / 372 µs p99** controlled E2E latency (see [Benchmarks](#benchmarks-vs-emqx)).
- **Core + Replicant Horizontal Clustering**: Odd-node **OpenRaft 0.9** Core consensus layer with crash-safe CRC32 WAL/Snapshot + dynamic Raft §6 membership, stateless horizontally auto-scaling Replicants, incremental `rlog` + zlib compressed sync, `bpapi` rolling-upgrade negotiation, 4-channel sharded per-topic FIFO data plane, two-phase cross-node Session Takeover (`0x8E`), 7 shared-subscription dispatch strategies, Multi-Cluster WAN Links, Auto Rebalance, and graceful Eviction (`0x9D`).
- **Full MQTT 3.1 / 3.1.1 / 5.0 & Enterprise Messaging**: All 15 control packets, all 27 MQTT 5.0 properties, SWAR wildcard engine, hybrid DashMap + Trie router, Retained, `$delayed/`, `$exclusive/`, `$share/`, `$SYS`, chunked `$file/` SHA-256 transfer, Durable Queues (`$q/` with visibility leases & DLQ), Append-Only Streams (`$s/` with cursor/offset/timestamp replay), MQTT 5.0 Enhanced Auth (`PLAIN`, `JWT`, `CHALLENGE-PLAIN`, `SCRAM-SHA-256`), Proxy Protocol v1/v2, and zero-downtime hot TLS reload.
- **Defense-in-Depth Security & Multi-Tenancy**: 10 AuthN providers (ClientInfo, Built-in DB + CSV bulk import, JWT/JWKS RS256 auto-rotation, Redis, PostgreSQL Wire v3, MySQL 4.1 Wire, MongoDB, LDAP/LDAPS/StartTLS + RFC 2696 paging, HTTP Webhook, External gRPC Plugin), X.509 mTLS + CRL/OCSP revocation, Multi-Source AuthZ + LRU cache, Hard Multi-Tenant Namespaces, Token-Bucket Rate Limiter, Flapping Detection, Overload Hysteresis, Slow Subscriptions, KMS Secret Vault (Local AES-256-GCM / HashiCorp Vault / AWS KMS), Dashboard RBAC + Scoped API Keys + Enterprise SSO (OIDC, SAML 2.0 XMLDSig, Direct LDAP v3), and SIEM Audit Export (RFC 5424 Syslog + Webhook).
- **SQL Rule Engine, Pipelines & 24+ Data Bridges**: EMQX SQL (`SELECT`, `FROM`, `WHERE`, nested `FOREACH ... DO ... INCASE`, `=~`, 71 built-in functions, 7 `$events/*` topics), Schema Registry (JSON Schema, Protobuf via `protox`/`prost-reflect`, Avro, Confluent 5-byte wire format), Topic Validation & 19 Message Transform ops, OpenAI-compatible AI Completion rule action, 3-layer `Connector -> Action / Source` resources across 24 connector types (Kafka, RabbitMQ, PostgreSQL/TimescaleDB, MySQL, MongoDB, Redis, NATS, ClickHouse, InfluxDB, TDengine, Elasticsearch, S3/MinIO + NDJSON/CSV Aggregator, Doris, GreptimeDB, IoTDB, AWS Kinesis/DynamoDB, GCP Pub/Sub, Azure Event Hubs, Pulsar, RocketMQ 5.x, Webhook, MQTT, and External gRPC Connector Plugins) with `HybridBuffer` disk spill, `CircuitBreaker`, live protocol probes, and OAuth 2.0.
- **11 Multi-Protocol Gateways & Sandboxed Extensibility**: MQTT over QUIC (TLS 1.3 + optional 0-RTT QoS 0 guard), MQTT-SN v1.2, CoAP (+ RFC 7641 Observe), OMA LwM2M 1.0/1.1, STOMP 1.2, JT/T 808-2013/2019, GB/T 32960.3 NEV, ExProto (TCP/UDP, HTTP/JSON & HTTP/2 gRPC), OCPP 1.6J/2.0.1 (+ async CSMS reply), NATS, and NB-IoT PSK — plus A2A Agent Registry (`$a2a/v1/`), External Subscriptions (`ExtSub`), ExHook (14 hook points over HTTP/JSON & HTTP/2 gRPC), and a fuel-metered `wasmtime 29` WebAssembly (`.wat`/`.wasm`) Plugin Sandbox.
- **Batteries-Included Operations**: Embedded React 19 + TypeScript + Tailwind CSS v4 bilingual Dashboard (20 views + built-in MQTT WebSocket client, zero Node.js required to build Rust/Docker), 100+ `/api/v5/*` endpoints, 41-command `relayx-ctl` CLI (with offline `emqx.conf` HOCON migrator & built-in Kubernetes Operator), Helm Chart, Prometheus (37 metrics + 15 alerts), Grafana dashboard, and OpenTelemetry OTLP traces & metrics.

---

## Benchmarks vs EMQX

Measured on identical Docker resource limits using `relayx-bench` (reproducible on Linux via [`scripts/bench_docker.sh`](scripts/bench_docker.sh) / [`scripts/bench_cluster_3node.sh`](scripts/bench_cluster_3node.sh) or on Windows via [`scripts/bench_docker.ps1`](scripts/bench_docker.ps1) / [`scripts/bench_cluster_3node.ps1`](scripts/bench_cluster_3node.ps1); full raw JSON results are committed in the repository and analyzed in [docs/deployment-and-benchmarks.md](docs/deployment-and-benchmarks.md)).

### Single-Node Docker (4 vCPU, 2 GiB RAM)

| Scenario | RelayX | EMQX (`emqx/emqx:latest`) | Ratio / Delta |
|---|---:|---:|---:|
| Cold Startup Time | **1.12 s** | 9.03 s | **8.1x faster** |
| Idle Memory | **0.86 MiB** | 396.4 MiB | **460x lower** |
| Memory @ 2,000 Connections | **18.88 MiB** | 399.9 MiB | **21.2x lower** |
| QoS 0 1:1 Peak (50p/50s, 64 B) | **7,189,234 recv/s** | 478,863 recv/s | **15.0x throughput** |
| QoS 1 1:1 Peak (50p/50s, 64 B) | **2,914,473 recv/s** | 114,777 recv/s | **25.4x throughput** |
| QoS 0 Fan-Out (1p → 50s, 64 B) | **11,312,519 recv/s** | 978,900 recv/s | **11.6x throughput** |
| Wildcard `+/+` QoS 1 (50p/50s, 64 B) | **2,332,685 recv/s** | 115,661 recv/s | **20.2x throughput** |
| MQTT 5.0 Shared Sub QoS 1 (20p/20s) | **2,012,137 recv/s** | 112,409 recv/s | **17.9x throughput** |
| Controlled Latency (10k msg/s QoS 1, 256 B, v5) | **p50 168 µs / p99 372 µs** (23.1% CPU, 12.7 MiB) | p50 271 µs / p99 652 µs (75.2% CPU, 387.5 MiB) | **1.8x lower p99, 30.5x less RAM** |

### 3-Node Docker Cluster (2 vCPU, 1.5 GiB RAM per Node)

> RelayX runs **1 Core + 2 Replicants**; EMQX OSS runs **3 Core** nodes (EMQX OSS restricts the Replicant role to Enterprise).

| Scenario | RelayX (3 Nodes) | EMQX (3 Nodes) | Ratio / Delta |
|---|---:|---:|---:|
| Cluster Ready Time | **4.79 s** | 10.39 s | **2.2x faster** |
| Idle Total Memory (3 Nodes) | **3.58 MiB** | 673.4 MiB | **188x lower** |
| 3-Node Balanced Mesh QoS 1 (60p/60s, v5) | **3,010,164 recv/s** (34.6 MiB) | 125,867 recv/s (802.8 MiB) | **23.9x throughput** |
| 100% Cross-Node QoS 0 (30p@rep1 → 30s@rep2) | **1,328,904 recv/s** (49.8 MiB) | 93,535 recv/s (964.8 MiB) | **14.2x throughput** |
| 100% Cross-Node QoS 1 (30p@rep1 → 30s@rep2) | **786,194 recv/s** (38.9 MiB) | 59,518 recv/s (811.9 MiB) | **13.2x throughput** |
| 100% Cross-Node Latency (6k msg/s QoS 1, 256 B, v5) | **p50 249 µs / p99 547 µs** (33.6 MiB) | p50 535 µs / p99 1,600 µs (778.9 MiB) | **2.9x lower p99, 23.2x less RAM** |

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Clients["IoT Devices, Vehicles & Services"]
        MQTT["MQTT 3.1 / 3.1.1 / 5.0<br/>TCP 1883 · TLS 8883 · WS 8083 · WSS 8084"]
        GW["Multi-Protocol Gateways<br/>QUIC · MQTT-SN · CoAP · LwM2M · STOMP<br/>JT/T 808 · GB/T 32960 · OCPP · ExProto · NATS · PSK"]
    end

    subgraph Replicants["Replicant Tier (Stateless Edge, Horizontal Auto-Scale)"]
        R1["Replicant Node 1<br/>Local Route Mirror + Session + Pipelines"]
        R2["Replicant Node N<br/>Local Route Mirror + Session + Pipelines"]
    end

    subgraph Cores["Core Tier (Odd 3/5 Nodes, OpenRaft 0.9 Strong Consistency)"]
        C1["Core 1 (Leader)<br/>OpenRaft WAL/Snap · Global Registry · Replicated DS"]
        C2["Core 2 (Follower)"]
        C3["Core 3 (Follower)"]
    end

    subgraph Integrations["Extensibility, Bridges & Observability"]
        RULES["SQL Rule Engine · Schema Registry · Transforms · AI Completion"]
        BRIDGES["24+ Data Bridges & External gRPC Connector Plugins"]
        HOOKS["ExHook (gRPC/HTTP) · Wasmtime 29 WASM Sandbox"]
        OPS["EMQX v5 REST API · React Dashboard · Prometheus · OTLP"]
    end

    MQTT --> R1 & R2
    GW --> R1 & R2
    R1 <-->|"rlog + zlib sync + RouteDelta"| C1
    R2 <-->|"rlog + zlib sync + RouteDelta"| C2
    C1 <-->|"OpenRaft mTLS"| C2 & C3
    R1 <-->|"4-Shard FIFO Data Plane (QoS 0 / Reliable QoS 1-2)"| R2
    R1 & R2 --> RULES --> BRIDGES
    R1 & R2 --> HOOKS
    C1 & R1 --> OPS
```

### Workspace Layout (15 Crates)

| Crate | Layer | Responsibility |
|---|---|---|
| [`relayx-common`](crates/relayx-common) | Leaf | Shared time, `rustls`/`ring` TLS builders, bounded HTTP reads, lock-free `CircuitBreaker`, RFC 5802/7677 SCRAM-SHA-256, strict JWT (`jsonwebtoken`), URL validation |
| [`relayx-proto`](crates/relayx-proto) | Leaf | Zero-copy MQTT 3.1 / 3.1.1 / 5.0 codec, all 15 packet types, all 27 V5 properties, SWAR wildcard detector, `$share/` / `$exclusive/` / `$delayed/` parsers |
| [`relayx-storage`](crates/relayx-storage) | Subsystem | Segmented CRC32 WAL (`Always` / `PeriodicMs` / `OsBuffered`), group commit, disk quota/TTL, Durable Streams, `DurableTimerStore`, `DurableSessionStore`, optional `LsmDurableStore` (`lsm` feature), canonical CRC32 backup/restore, `$file/` SHA-256 transfer |
| [`relayx-security`](crates/relayx-security) | Subsystem | 10 AuthN providers, SCRAM-SHA-256, X.509 mTLS + CRL/OCSP, Multi-Source AuthZ + LRU cache, Mountpoints/AutoSub/TopicRewrite, Hard Namespaces, Rate Limiter, Flapping, Overload, SlowSubs, Alarms, SIEM Audit Export, KMS Vault |
| [`relayx-rule-engine`](crates/relayx-rule-engine) | Subsystem | EMQX SQL (`sqlparser 0.55`, nested `FOREACH`, 71 builtins, 7 `$events/*`), Schema Registry (JSON/Protobuf/Avro/Confluent), Schema Validation, 19 Message Transforms, Rule Actions + OpenAI-compatible AI Completion |
| [`relayx-bridges`](crates/relayx-bridges) | Subsystem | 28 bridge types & 24 3-layer `Connector -> Action / Source` types, `HybridBuffer` memory+disk spill, `CircuitBreaker`, live protocol probes, OAuth 2.0, External gRPC Connector Plugin SDK (`proto/relayx_connector_plugin.proto`) |
| [`relayx-gateway`](crates/relayx-gateway) | Subsystem | 11 multi-protocol gateways (QUIC, MQTT-SN, CoAP, LwM2M, STOMP, JT/T 808, GB/T 32960, ExProto, OCPP, NATS, PSK), UDP Flood Guard, Proxy Protocol v1/v2, A2A Agent Registry, ExtSub |
| [`relayx-exhook`](crates/relayx-exhook) | Subsystem | External Hook engine (14 lifecycle points over HTTP/JSON & HTTP/2 `tonic`/`prost` gRPC with Circuit Breaker) + `wasmtime 29` fuel-metered WebAssembly & declarative script Plugin Sandbox |
| [`relayx-cluster`](crates/relayx-cluster) | Subsystem | Core+Replicant clustering (`openraft 0.9`, crash-safe Raft WAL, `rlog`, `bpapi`, compressed sync, 4-shard FIFO data plane, Takeover, 7 shared-sub strategies, Cluster Links, Rebalance, Eviction, DNS A/SRV, mTLS, Replicated DS, optional local `multi-raft-ds`, `$q/`, `$s/`) |
| [`relayx-core`](crates/relayx-core) | Core | Broker engine integrating all subsystems via `Weak` callbacks (zero circular `Arc` leaks), unified TCP/TLS/WS/WSS loops, `ListenerManager`, hot TLS reload, `force_shutdown`, Live Trace, OpenTelemetry 0.29 OTLP traces & metrics |
| [`relayx-mgmt`](crates/relayx-mgmt) | Edge | 100+ EMQX v5 REST API endpoints (`/api/v5/*`), Fine-Grained RBAC, Scoped API Keys, Enterprise SSO (OIDC, SAML 2.0, LDAP v3), `/healthz` & `/readyz`, 37 Prometheus `/metrics`, compile-time embedded React Dashboard |
| [`relayx-operator`](crates/relayx-operator) | Controller | Kubernetes `RelayXCluster` reconciliation for `relayx-ctl operator` |
| [`relayx-ctl`](crates/relayx-ctl) | CLI | 41-subcommand EMQX v5 compatible management CLI (`status`, `cluster`, `clients`, `rules`, `connectors`, `queues`, `streams`, `kms`, `pipelines`, `connector-plugins`, `audit-export`, `backup`, offline `migrate-config`, built-in K8s `operator`) |
| [`relayx`](crates/relayx) | Binary | Broker node entrypoint (`--config`, `--healthcheck`, CLI overrides, Unix `SIGHUP` TLS hot-reload, `SIGTERM`/`SIGINT` graceful drain) |
| [`relayx-bench`](crates/relayx-bench) | Tool | Multi-node async MQTT 3.1.1 / 5.0 benchmark (`conn`, `pubsub`) and long-duration `soak` memory-leak detection suite |

---

## Quick Start

### Prerequisites

- **Rust 1.88+** (for building from source; no C compiler, OpenSSL, `protoc`, or Node.js required)
- **Docker & Docker Compose** (optional, for containerized single-node or 5-node cluster stacks)

### 1. Build & Run Tests

```bash
cargo build --release --workspace
cargo test --workspace
```

#### Cargo feature profiles

`relayx`, `relayx-core` and `relayx-mgmt` use `default = ["full"]`. Target the binary with `-p relayx` to control which features Cargo enables across its dependencies.

| Profile | Build command |
|---|---|
| Full (default) | `cargo build -p relayx --release` |
| Lean edge | `cargo build -p relayx --release --no-default-features` |
| Lean edge with selected features | `cargo build -p relayx --release --no-default-features --features quic,otel,sso` |

Lean edge keeps the broker, management API, Dashboard and OIDC. Use `--features` to add any combination of the following capabilities.

| Feature | Enables |
|---|---|
| `quic`, `ocpp` | MQTT over QUIC and the OCPP gateway, respectively |
| `grpc` | gRPC hooks, connector plugins and the ExProto gateway |
| `wasm` | WebAssembly plugins |
| `otel` | OpenTelemetry trace and metric export |
| `sso` | LDAP and SAML login |
| `bridges` | Database, messaging and gRPC bridge drivers |
| `security-backends` | External database and LDAP authentication and authorization backends |
| `schemas` | Avro and Protobuf schemas |

On `x86_64-pc-windows-msvc` with Cargo 1.101.0, `cargo tree -p relayx --edges normal --prefix none` contained **492 distinct package versions** with defaults and **249** with `--no-default-features`, including `relayx`. Counting unique lines before stripping Cargo's `(*)` repeat marker gives 653 and 328, respectively. Counts vary by target and lockfile.

**Opt-in storage.** Core Raft replicated storage is available in both profiles. Even `full` leaves `lsm` and `multi-raft-ds` off. The `lsm` feature exposes `LsmDurableStore` for library users. To run local Multi-Raft shards, build with `cargo build -p relayx --release --features multi-raft-ds`, enable clustering and set `cluster.multi_raft_ds_dir`. Setting `data_dir` alone opens neither store.

#### Build and inspect an edge image

The Docker `edge` target packages just the broker. Set `RELAYX_NO_DEFAULT_FEATURES=true` for a lean build and use `RELAYX_FEATURES` to add selected capabilities.

```bash
docker build --target edge --build-arg RELAYX_NO_DEFAULT_FEATURES=true -t relayx:edge .
docker build --target edge --build-arg RELAYX_NO_DEFAULT_FEATURES=true \
  --build-arg RELAYX_FEATURES=quic,otel,sso -t relayx:custom .
docker run --rm relayx:edge --version
```

Run `relayx --version` (or `-V`) to check a local binary. For a running node, `GET /api/v5/status` and `relayx-ctl status` report the same `profile` and `features`. The default set is `full`. An empty set is `lean-edge` (`features=none` on the CLI and `[]` in JSON). Other combinations, including `full` with opt-in storage, are `custom`.

### 2. Run a Single Node

```bash
# Start with the full production configuration template
cp relayx.toml.example relayx.toml
./target/release/relayx --config relayx.toml

# Or start immediately with CLI flags (TCP 1883, WS 8083, REST API + Dashboard 18083)
./target/release/relayx \
  --listen 0.0.0.0:1883 \
  --ws-listen 0.0.0.0:8083 \
  --stats-addr 0.0.0.0:18083 \
  --data-dir ./data \
  --storage-sync-mode always \
  --sys-interval 10
```

Set `RUST_LOG=info,relayx_core=debug` to enable debug logs for the broker core. An explicit `--log-level` overrides `RUST_LOG`. Logging defaults to `info` when neither is set.

Open **`http://127.0.0.1:18083/`** in your browser to access the embedded **RelayX Web Dashboard** (including the built-in MQTT WebSocket client, SQL Rule Studio, and Cluster Topology view).

### 3. Migrate an Existing EMQX `emqx.conf` (HOCON)

```bash
./target/release/relayx-ctl migrate-config \
  --input /etc/emqx/emqx.conf \
  --output relayx.toml
```

### 4. Launch a 5-Node Production Cluster + Prometheus + Grafana (Docker Compose)

```bash
docker compose -f deploy/docker-compose.prod.yml up -d --build
```

- **RelayX Dashboard & API**: `http://127.0.0.1:18083` (`core1`), `:18084` (`rep1`), `:18085` (`rep2`)
- **MQTT TCP / WebSocket**: `127.0.0.1:1883` / `ws://127.0.0.1:8083/mqtt`
- **Prometheus**: `http://127.0.0.1:9090`
- **Grafana**: `http://127.0.0.1:3000` (default `admin` / `admin`, pre-provisioned with `relayx-dashboard.json`)

### 5. Deploy on Kubernetes (Helm Chart or Operator)

```bash
# Option A: Production Helm Chart (3 Core StatefulSet + HPA Replicants + PDB + NetworkPolicy + ServiceMonitor)
helm install relayx ./deploy/helm/relayx --namespace mqtt --create-namespace

# Option B: Pure-Rust Kubernetes Operator (RelayXCluster CRD)
kubectl apply -f deploy/operator/crd-relayxcluster.yaml
kubectl apply -f deploy/operator/operator-rbac-deployment.yaml
```

### 6. Rebuild the Embedded Dashboard (Optional)

Prebuilt single-bundle assets are committed under `crates/relayx-mgmt/src/dashboard/dist/` and embedded via `include_str!`. To customize the React 19 + TypeScript + Tailwind CSS v4 frontend:

```bash
cd dashboard && npm ci && npm run build
# Or run Vite HMR dev server proxying /api, /healthz, /readyz, /metrics -> http://127.0.0.1:18083
cd dashboard && npm run dev
```

---

## Documentation

Full technical guides are available in **English** and **Simplified Chinese (简体中文)** — see [docs/README.md](docs/README.md):

| Guide | English | 简体中文 |
|---|---|---|
| **Architecture, Clustering & Storage** | [docs/architecture.md](docs/architecture.md) | [docs/zh-CN/architecture.md](docs/zh-CN/architecture.md) |
| **Configuration & Operations** | [docs/configuration.md](docs/configuration.md) | [docs/zh-CN/configuration.md](docs/zh-CN/configuration.md) |
| **Security, Multi-Tenancy & Governance** | [docs/security.md](docs/security.md) | [docs/zh-CN/security.md](docs/zh-CN/security.md) |
| **Rule Engine, Pipelines & Data Bridges** | [docs/rule-engine-and-bridges.md](docs/rule-engine-and-bridges.md) | [docs/zh-CN/rule-engine-and-bridges.md](docs/zh-CN/rule-engine-and-bridges.md) |
| **Multi-Protocol Gateways, ExHook & WASM** | [docs/gateways-and-extensibility.md](docs/gateways-and-extensibility.md) | [docs/zh-CN/gateways-and-extensibility.md](docs/zh-CN/gateways-and-extensibility.md) |
| **REST API, CLI & Embedded Dashboard** | [docs/api-and-cli.md](docs/api-and-cli.md) | [docs/zh-CN/api-and-cli.md](docs/zh-CN/api-and-cli.md) |
| **Cloud-Native Deployment & Benchmarks** | [docs/deployment-and-benchmarks.md](docs/deployment-and-benchmarks.md) | [docs/zh-CN/deployment-and-benchmarks.md](docs/zh-CN/deployment-and-benchmarks.md) |
| **Contributing & Quality Gates** | [CONTRIBUTING.md](CONTRIBUTING.md) | — |

---

## Contributing & License

Contributions are welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md) for workspace layering rules, zero-panic / zero-lock-across-`.await` engineering standards, and local verification gates (`cargo fmt`, `cargo clippy`, `cargo doc`, `cargo test`, `cargo build --release`).

RelayX is licensed under the [Apache License 2.0](LICENSE).
