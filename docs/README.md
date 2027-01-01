# RelayX Documentation Hub / 文档导航中心

Welcome to the RelayX technical documentation. Every guide is maintained in both **English** and **Simplified Chinese (简体中文)** and verified directly against the workspace source code (`v0.2.0`).

欢迎查阅 RelayX 完整技术文档。所有文档均提供**英文**与**简体中文**双语版本，并基于 `v0.2.0` 工作区源码逐项核实。

## Guides / 文档目录

| Topic / 主题 | English | 简体中文 | Scope / 内容覆盖 |
|---|---|---|---|
| **1. Architecture, Clustering & Storage** | [architecture.md](architecture.md) | [zh-CN/architecture.md](zh-CN/architecture.md) | 15-crate workspace including `relayx-operator`, zero-overhead hot path, MQTT 3.1/3.1.1/5.0 engine, SWAR/DashMap+Trie routing, Core+Replicant OpenRaft 0.9, `rlog`/`bpapi`/zlib sync, 4-shard data plane, Session Takeover, Cluster Links, Rebalance, Eviction, Segmented WAL, Replicated DS, opt-in `lsm` and `multi-raft-ds` features (`fjall`), `$file/`, `$q/`, `$s/` |
| **2. Configuration & Operations** | [configuration.md](configuration.md) | [zh-CN/configuration.md](zh-CN/configuration.md) | Full `relayx.toml` schema & defaults, all `relayx` CLI flags, environment variables by component, offline `emqx.conf` HOCON migrator, hot TLS reload (`SIGHUP`/API), graceful shutdown, slow-consumer `force_shutdown`, CRC32 online backup/restore |
| **3. Security, Multi-Tenancy & Governance** | [security.md](security.md) | [zh-CN/security.md](zh-CN/security.md) | 10 AuthN backends + SCRAM-SHA-256 + X.509 mTLS (CRL/OCSP), Multi-Source AuthZ + LRU cache, Mountpoints/AutoSub/TopicRewrite, Hard Namespaces, Rate Limiter, Flapping, Overload, SlowSubs, Banned list, KMS Vault (Local/Vault/AWS KMS), RBAC, API Keys, SSO (OIDC/SAML/LDAP), SIEM Audit Export |
| **4. Rule Engine, Pipelines & Bridges** | [rule-engine-and-bridges.md](rule-engine-and-bridges.md) | [zh-CN/rule-engine-and-bridges.md) | EMQX SQL (`sqlparser 0.55`, nested `FOREACH`, 71 builtins, 7 `$events/*`), Schema Registry (JSON/Protobuf/Avro/Confluent), Schema Validation & 19 Message Transforms, AI Completion action, 3-layer `Connector -> Action / Source` across 24 connectors / 28 bridge types, `HybridBuffer`, `CircuitBreaker`, OAuth 2.0, External gRPC Connector Plugin SDK |
| **5. Gateways, ExHook & WASM Sandbox** | [gateways-and-extensibility.md](gateways-and-extensibility.md) | [zh-CN/gateways-and-extensibility.md](zh-CN/gateways-and-extensibility.md) | All 11 multi-protocol gateways (QUIC, MQTT-SN, CoAP, LwM2M, STOMP, JT/T 808, GB/T 32960, ExProto, OCPP, NATS, PSK), UDP Flood Guard, Proxy Protocol v1/v2, A2A Agent Registry, ExtSub, ExHook (14 lifecycle points, HTTP/JSON & HTTP/2 gRPC), `wasmtime 29` WebAssembly Plugin Sandbox (18 `"env"` host functions, fuel & memory limits, pooling allocator) |
| **6. REST API, CLI & Dashboard** | [api-and-cli.md](api-and-cli.md) | [zh-CN/api-and-cli.md](zh-CN/api-and-cli.md) | Full `/api/v5/*` endpoint catalog, pagination & auth conventions, all 41 `relayx-ctl` subcommands, embedded React 19 Dashboard (20 views + MQTT.js WebSocket client), `/healthz` & `/readyz`, 37 Prometheus metrics, OpenTelemetry 0.29 OTLP traces & metrics |
| **7. Deployment & Benchmarks** | [deployment-and-benchmarks.md](deployment-and-benchmarks.md) | [zh-CN/deployment-and-benchmarks.md](zh-CN/deployment-and-benchmarks.md) | Multi-stage Dockerfile, 5-node Production & Integration Docker Compose, Kubernetes Helm Chart, Pure-Rust Kubernetes Operator (`RelayXCluster` CRD), Prometheus alerts & Grafana dashboard, full Single-Node / 3-Node / Native Windows benchmark results vs EMQX, `relayx-bench` (`conn`, `pubsub`, `soak`) |

## Quick Links / 快速链接

- [English README](../README.md) · [简体中文 README](../README.zh-CN.md)
- [Production Configuration Template (`relayx.toml.example`)](../relayx.toml.example)
- [External Connector Plugin Proto (`proto/relayx_connector_plugin.proto`)](../proto/relayx_connector_plugin.proto)
- [Contributing Guide (`CONTRIBUTING.md`)](../CONTRIBUTING.md)
