<div align="center">

# RelayX

**100% 纯 Rust 构建的高性能、云原生、分布式 Core + Replicant MQTT 3.1 / 3.1.1 / 5.0 物联网消息平台**

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![MQTT](https://img.shields.io/badge/MQTT-3.1%20%7C%203.1.1%20%7C%205.0-brightgreen.svg)](https://mqtt.org/)
[![CI](https://github.com/DarrenLuo/relayx/actions/workflows/ci.yml/badge.svg)](https://github.com/DarrenLuo/relayx/actions/workflows/ci.yml)

[English](README.md) | **简体中文** | [文档导航中心](docs/README.md)

</div>

---

**RelayX** 是一款使用 **100% 纯 Rust** 编写的企业级分布式物联网消息平台，**零 OpenSSL / C 依赖**（底层基于 `rustls`、`ring`、`tokio`、`openraft`、`tonic`、`wasmtime` 与 `quinn`）。平台采用对齐 EMQX Mria 模型的 **Core + Replicant 分层集群架构**，完整兼容 **EMQX v5 REST API、CLI 运维体系、SQL 规则引擎、多协议物联网网关、企业级数据桥接以及内置 React Web 管理台**，同时实现了数量级领先的吞吐性能、亚毫秒级尾延迟以及 **< 1 MiB 的空载内存占用**。

## 核心特性

- **100% 纯 Rust，零 C/OpenSSL 依赖**：基于无 GC 异步运行时 `tokio`、`rustls 0.23` (`ring`)、`openraft 0.9`、可选的 `fjall 2` LSM 存储、`sqlparser 0.55`、`tonic 0.12`、`quinn 0.11` 与 `wasmtime 29`。无需系统 OpenSSL、`protoc` 或 Node.js 即可离线可复现构建。
- **极致性能与极低资源占用**：在 4 vCPU Docker 同规格对比下，单机 QoS 0 (1:1) 达 **719 万 msg/s**、QoS 0 扇出达 **1131 万 recv/s**、QoS 1 达 **291 万 msg/s**；空载内存仅 **0.86 MiB**，10k msg/s 受控压测端到端延迟 **p50 168 µs / p99 372 µs**（详见 [性能基准测试](#与-emqx-性能基准对比)）。
- **Core + Replicant 水平扩展集群**：奇数节点 **OpenRaft 0.9** Core 强一致控制面（带崩溃安全 CRC32 WAL/Snapshot 与 Raft §6 动态成员变更）+ 无状态可水平自动扩缩容的 Replicant 接入层；支持 `rlog` 增量流与 zlib 压缩同步、`bpapi` 滚动升级能力协商、4 通道按主题哈希保序的分片数据面、跨节点两阶段 Session Takeover (`0x8E`)、7 种共享订阅分发策略、多集群跨地域 WAN Links、自动负载均衡（Auto Rebalance）与优雅驱逐（Eviction `0x9D`）。
- **全功能 MQTT 3.1 / 3.1.1 / 5.0 与企业级消息能力**：全部 15 种控制报文、全部 27 个 MQTT 5.0 属性、SWAR 通配符引擎、Exact DashMap + Wildcard Trie 混合路由、保留消息、`$delayed/` 延迟发布、`$exclusive/` 独占订阅、`$share/` 共享订阅、`$SYS` 系统主题、`$file/` 分片 SHA-256 文件传输、持久化队列 `$q/`（可见性租约 + 死信队列 DLQ）、追加式持久化流 `$s/`（支持游标/偏移量/时间戳回放）、MQTT 5.0 增强认证（`PLAIN` / `JWT` / `CHALLENGE-PLAIN` / `SCRAM-SHA-256`）、Proxy Protocol v1/v2 与零中断 TLS 证书热重载。
- **纵深安全与多租户治理**：10 种认证（AuthN）后端（ClientInfo、内置数据库 + CSV 批量导入、JWT/JWKS RS256 自动轮换、Redis、PostgreSQL Wire v3、MySQL 4.1 Wire、MongoDB、LDAP/LDAPS/StartTLS + RFC 2696 分页、HTTP Webhook、外部 gRPC 插件）、X.509 mTLS + CRL/OCSP 吊销检查、多源鉴权（AuthZ）+ 每客户端 LRU 缓存、多租户硬隔离命名空间、令牌桶限流、抖动检测（Flapping）、过载迟滞保护、慢订阅监控、外部 KMS 密钥库（本地 AES-256-GCM / HashiCorp Vault / AWS KMS）、管理面细粒度 RBAC + 作用域 API Key + 企业 SSO（OIDC / SAML 2.0 XMLDSig / LDAP v3）以及 SIEM 审计导出（RFC 5424 Syslog + Webhook）。
- **SQL 规则引擎、数据流水线与 24+ 企业级数据桥接**：EMQX 兼容 SQL（`SELECT`/`FROM`/`WHERE`/嵌套 `FOREACH ... DO ... INCASE`/`=~`，内置 71 个函数与 7 类 `$events/*` 生命周期主题）、Schema Registry（JSON Schema、纯 Rust Protobuf `protox`/`prost-reflect`、Avro、Confluent 5 字节线格式）、主题级 Schema 校验与 19 种消息转换算子、OpenAI 兼容 AI/LLM 补全动作、三层 `Connector -> Action / Source` 模型覆盖 24 类连接器（Kafka、RabbitMQ、PostgreSQL/TimescaleDB、MySQL、MongoDB、Redis、NATS、ClickHouse、InfluxDB、TDengine、Elasticsearch、S3/MinIO + NDJSON/CSV 聚合器、Doris、GreptimeDB、IoTDB、AWS Kinesis/DynamoDB、GCP Pub/Sub、Azure Event Hubs、Pulsar、RocketMQ 5.x、Webhook、MQTT 与外部 gRPC 插件），内置 `HybridBuffer` 内存+磁盘溢写缓冲、熔断器、实时协议探活与 OAuth 2.0。
- **11 种多协议物联网网关与沙箱扩展**：MQTT over QUIC（TLS 1.3 + 可选 0-RTT QoS 0 重放防护）、MQTT-SN v1.2、CoAP（+ RFC 7641 Observe）、OMA LwM2M 1.0/1.1、STOMP 1.2、JT/T 808-2013/2019 车联网、GB/T 32960.3 新能源汽车国标、ExProto（TCP/UDP，HTTP/JSON 与 HTTP/2 gRPC）、OCPP 1.6J/2.0.1 充电桩（支持异步 CSMS 回复）、NATS 与 NB-IoT PSK 网关；并内置 A2A 智能体注册表（`$a2a/v1/`）、外部订阅（ExtSub）、ExHook（14 个生命周期钩子，HTTP/JSON 与 HTTP/2 gRPC）及基于 `wasmtime 29` 的燃料计量 WebAssembly（`.wat`/`.wasm`）插件沙箱。
- **开箱即用的云原生运维体验**：内置 React 19 + TypeScript + Tailwind CSS v4 中英双语 Dashboard（20 个运维视图 + 内置 MQTT WebSocket 客户端，编译 Rust/Docker 无需 Node.js）、100+ `/api/v5/*` 接口、41 个子命令的 `relayx-ctl` CLI（含离线 `emqx.conf` HOCON 迁移工具与内置 Kubernetes Operator）、生产级 Helm Chart、Prometheus（37 项指标 + 15 条告警规则）、预置 Grafana 仪表盘以及 OpenTelemetry OTLP 链路追踪与指标导出。

---

## 与 EMQX 性能基准对比

在相同 Docker 资源配额下使用 `relayx-bench` 实测（Linux 可通过 [`scripts/bench_docker.sh`](scripts/bench_docker.sh) / [`scripts/bench_cluster_3node.sh`](scripts/bench_cluster_3node.sh) 复现，Windows 可通过 [`scripts/bench_docker.ps1`](scripts/bench_docker.ps1) / [`scripts/bench_cluster_3node.ps1`](scripts/bench_cluster_3node.ps1) 复现，原始 JSON 报告均位于仓库根目录，完整分析见 [docs/zh-CN/deployment-and-benchmarks.md](docs/zh-CN/deployment-and-benchmarks.md)）。

### 单节点 Docker 对比（4 vCPU，2 GiB 内存）

| 测试场景 | RelayX | EMQX (`emqx/emqx:latest`) | 对比提升 |
|---|---:|---:|---:|
| 冷启动就绪时间 | **1.12 s** | 9.03 s | **快 8.1 倍** |
| 空载内存占用 | **0.86 MiB** | 396.4 MiB | **低 460 倍** |
| 2,000 并发连接内存 | **18.88 MiB** | 399.9 MiB | **低 21.2 倍** |
| QoS 0 1:1 峰值吞吐 (50p/50s, 64 B) | **7,189,234 recv/s** | 478,863 recv/s | **15.0x 吞吐** |
| QoS 1 1:1 峰值吞吐 (50p/50s, 64 B) | **2,914,473 recv/s** | 114,777 recv/s | **25.4x 吞吐** |
| QoS 0 扇出吞吐 (1p → 50s, 64 B) | **11,312,519 recv/s** | 978,900 recv/s | **11.6x 吞吐** |
| 通配符 `+/+` QoS 1 (50p/50s, 64 B) | **2,332,685 recv/s** | 115,661 recv/s | **20.2x 吞吐** |
| MQTT 5.0 共享订阅 QoS 1 (20p/20s) | **2,012,137 recv/s** | 112,409 recv/s | **17.9x 吞吐** |
| 受控延迟 (10k msg/s QoS 1, 256 B, v5) | **p50 168 µs / p99 372 µs** (CPU 23.1%, 12.7 MiB) | p50 271 µs / p99 652 µs (CPU 75.2%, 387.5 MiB) | **p99 降 1.8 倍，内存低 30.5 倍** |

### 3 节点 Docker 集群对比（每节点 2 vCPU，1.5 GiB 内存）

> RelayX 采用 **1 Core + 2 Replicants** 拓扑；EMQX 开源版因 Replicant 角色仅限企业版，采用 **3 Core** 拓扑。

| 测试场景 | RelayX（3 节点） | EMQX（3 节点） | 对比提升 |
|---|---:|---:|---:|
| 集群启动就绪时间 | **4.79 s** | 10.39 s | **快 2.2 倍** |
| 3 节点空载总内存 | **3.58 MiB** | 673.4 MiB | **低 188 倍** |
| 3 节点均衡网格 QoS 1 (60p/60s, v5) | **3,010,164 recv/s** (34.6 MiB) | 125,867 recv/s (802.8 MiB) | **23.9x 吞吐** |
| 100% 跨节点 QoS 0 (30p@rep1 → 30s@rep2) | **1,328,904 recv/s** (49.8 MiB) | 93,535 recv/s (964.8 MiB) | **14.2x 吞吐** |
| 100% 跨节点 QoS 1 (30p@rep1 → 30s@rep2) | **786,194 recv/s** (38.9 MiB) | 59,518 recv/s (811.9 MiB) | **13.2x 吞吐** |
| 100% 跨节点端到端延迟 (6k msg/s QoS 1, 256 B, v5) | **p50 249 µs / p99 547 µs** (33.6 MiB) | p50 535 µs / p99 1,600 µs (778.9 MiB) | **p99 降 2.9 倍，内存低 23.2 倍** |

---

## 总体架构

```mermaid
flowchart TB
    subgraph Clients["物联网设备、车联网终端与业务服务"]
        MQTT["MQTT 3.1 / 3.1.1 / 5.0<br/>TCP 1883 · TLS 8883 · WS 8083 · WSS 8084"]
        GW["11 种多协议接入网关<br/>QUIC · MQTT-SN · CoAP · LwM2M · STOMP<br/>JT/T 808 · GB/T 32960 · OCPP · ExProto · NATS · PSK"]
    end

    subgraph Replicants["Replicant 接入层（无状态边缘，支持 HPA 水平自动扩缩容）"]
        R1["Replicant 节点 1<br/>本地路由镜像 + 会话管理 + 数据流水线"]
        R2["Replicant 节点 N<br/>本地路由镜像 + 会话管理 + 数据流水线"]
    end

    subgraph Cores["Core 控制层（奇数 3/5 节点，OpenRaft 0.9 强一致共识）"]
        C1["Core 1 (Leader)<br/>OpenRaft WAL/Snap · 全局注册表 · 副本持久化存储"]
        C2["Core 2 (Follower)"]
        C3["Core 3 (Follower)"]
    end

    subgraph Integrations["规则处理、数据桥接与可观测性"]
        RULES["SQL 规则引擎 · Schema Registry · 消息转换 · AI 补全"]
        BRIDGES["24+ 企业数据桥接 & 外部 gRPC 连接器插件"]
        HOOKS["ExHook (gRPC/HTTP) · Wasmtime 29 WASM 插件沙箱"]
        OPS["EMQX v5 REST API · 内置 React Dashboard · Prometheus · OTLP"]
    end

    MQTT --> R1 & R2
    GW --> R1 & R2
    R1 <-->|"rlog + zlib 压缩同步 + RouteDelta"| C1
    R2 <-->|"rlog + zlib 压缩同步 + RouteDelta"| C2
    C1 <-->|"OpenRaft mTLS"| C2 & C3
    R1 <-->|"4 通道分片 FIFO 数据面 (QoS 0 / 可靠 QoS 1-2)"| R2
    R1 & R2 --> RULES --> BRIDGES
    R1 & R2 --> HOOKS
    C1 & R1 --> OPS
```

### 工作区结构（15 个 Crate）

| Crate | 层级 | 核心职责 |
|---|---|---|
| [`relayx-common`](crates/relayx-common) | 基础叶层 | 时间戳、`rustls`/`ring` TLS 构建器、有界 HTTP 读取、无锁 `CircuitBreaker`、RFC 5802/7677 SCRAM-SHA-256、严格 JWT 验签、URL 校验 |
| [`relayx-proto`](crates/relayx-proto) | 基础叶层 | 零拷贝 MQTT 3.1 / 3.1.1 / 5.0 编解码、全部 15 种报文、全部 27 个 V5 属性、SWAR 通配符检测、`$share/` / `$exclusive/` / `$delayed/` 解析 |
| [`relayx-storage`](crates/relayx-storage) | 子系统层 | 分段 CRC32 WAL（`Always`/`PeriodicMs`/`OsBuffered`）、组提交、磁盘配额/TTL、Durable Streams、`DurableTimerStore`、`DurableSessionStore`、可选的 `LsmDurableStore`（`lsm` 特性）、规范 CRC32 在线备份恢复、`$file/` 文件传输 |
| [`relayx-security`](crates/relayx-security) | 子系统层 | 10 种 AuthN 后端、SCRAM-SHA-256、X.509 mTLS + CRL/OCSP、多源 AuthZ + LRU 缓存、挂载点/自动订阅/主题重写、多租户硬隔离、限流、Flapping、过载保护、慢订阅、告警、SIEM 审计导出、KMS 密钥库 |
| [`relayx-rule-engine`](crates/relayx-rule-engine) | 子系统层 | EMQX SQL（`sqlparser 0.55`、嵌套 `FOREACH`、71 个内置函数、7 类 `$events/*`）、Schema Registry（JSON/Protobuf/Avro/Confluent）、主题级校验、19 种消息转换、规则动作与 OpenAI 兼容 AI 补全 |
| [`relayx-bridges`](crates/relayx-bridges) | 子系统层 | 28 种桥接与 24 类三层 `Connector -> Action / Source` 连接器、`HybridBuffer` 内存+磁盘溢写、熔断器、实时协议探活、OAuth 2.0、外部 gRPC 连接器插件 SDK（`proto/relayx_connector_plugin.proto`） |
| [`relayx-gateway`](crates/relayx-gateway) | 子系统层 | 11 种多协议接入网关（QUIC、MQTT-SN、CoAP、LwM2M、STOMP、JT/T 808、GB/T 32960、ExProto、OCPP、NATS、PSK）、UDP 洪泛防护、Proxy Protocol v1/v2、A2A 智能体注册表、外部订阅 ExtSub |
| [`relayx-exhook`](crates/relayx-exhook) | 子系统层 | ExHook 外部钩子引擎（14 个生命周期钩子，HTTP/JSON 与 HTTP/2 `tonic`/`prost` gRPC，带熔断器）+ `wasmtime 29` 燃料计量 WebAssembly 与声明式脚本插件沙箱 |
| [`relayx-cluster`](crates/relayx-cluster) | 子系统层 | Core+Replicant 集群（`openraft 0.9`、崩溃安全 Raft WAL、`rlog`、`bpapi`、压缩同步、4 通道分片数据面、Session Takeover、7 种共享订阅策略、多集群 Links、自动重平衡、驱逐代理、DNS A/SRV、mTLS、副本存储、可选的本地 `multi-raft-ds`、`$q/`、`$s/`） |
| [`relayx-core`](crates/relayx-core) | 核心编排 | 通过 `Weak` 回调集成全部子系统（零 `Arc` 循环引用泄漏）、统一 TCP/TLS/WS/WSS 连接循环、`ListenerManager`、TLS 热重载、`force_shutdown`、实时追踪、OpenTelemetry 0.29 OTLP 链路追踪与指标 |
| [`relayx-mgmt`](crates/relayx-mgmt) | 管理边缘 | 100+ EMQX v5 REST API（`/api/v5/*`）、细粒度 RBAC、作用域 API Key、企业 SSO（OIDC / SAML 2.0 / LDAP v3）、`/healthz` & `/readyz`、37 项 Prometheus `/metrics`、编译期嵌入的 React 管理台 |
| [`relayx-operator`](crates/relayx-operator) | 控制器 | 为 `relayx-ctl operator` 提供 Kubernetes `RelayXCluster` 资源协调逻辑 |
| [`relayx-ctl`](crates/relayx-ctl) | 命令行 | 41 个子命令的 EMQX v5 兼容 CLI（`status`、`cluster`、`clients`、`rules`、`connectors`、`queues`、`streams`、`kms`、`pipelines`、`connector-plugins`、`audit-export`、`backup`、离线 `migrate-config`、内置 K8s `operator`） |
| [`relayx`](crates/relayx) | 服务端入口 | Broker 主节点可执行文件（`--config`、`--healthcheck`、CLI 覆盖、Unix `SIGHUP` TLS 热重载、`SIGTERM`/`SIGINT` 优雅下线） |
| [`relayx-bench`](crates/relayx-bench) | 压测工具 | 多节点异步 MQTT 3.1.1 / 5.0 基准压测（`conn`、`pubsub`）与长稳 `soak` 内存泄漏检测套件 |

---

## 快速开始

### 环境要求

- **Rust 1.88+**（源码构建无需 C 编译器、OpenSSL、`protoc` 或 Node.js）
- **Docker 与 Docker Compose**（可选，用于容器化单节点或 5 节点生产集群部署）

### 1. 编译与测试

```bash
cargo build --release --workspace
cargo test --workspace
```

#### Cargo 特性组合

`relayx`、`relayx-core` 和 `relayx-mgmt` 均采用 `default = ["full"]`。使用 `-p relayx` 单独构建可执行文件，即可控制各依赖启用的特性。

| 构建方式 | 构建命令 |
|---|---|
| 完整版（默认） | `cargo build -p relayx --release` |
| 精简边缘版 | `cargo build -p relayx --release --no-default-features` |
| 精简边缘版按需添加特性 | `cargo build -p relayx --release --no-default-features --features quic,otel,sso` |

精简边缘版保留 MQTT Broker、管理 API、Dashboard 和 OIDC。可通过 `--features` 组合启用以下特性。

| 特性 | 启用的功能 |
|---|---|
| `quic`、`ocpp` | 分别启用 MQTT over QUIC 和 OCPP 网关 |
| `grpc` | gRPC 钩子、连接器插件和 ExProto 网关 |
| `wasm` | WebAssembly 插件 |
| `otel` | OpenTelemetry 链路追踪和指标导出 |
| `sso` | LDAP 和 SAML 登录 |
| `bridges` | 数据库、消息队列和 gRPC 桥接驱动 |
| `security-backends` | 外部数据库和 LDAP 认证与授权后端 |
| `schemas` | Avro 和 Protobuf 模式 |

在 `x86_64-pc-windows-msvc` 上使用 Cargo 1.101.0 实测，运行 `cargo tree -p relayx --edges normal --prefix none` 并按包名和版本去重（含 `relayx`），默认构建共 **492** 个包，添加 `--no-default-features` 后为 **249** 个。若保留 Cargo 的重复标记 `(*)` 并按整行去重，则分别为 653 行和 328 行。实际数量随目标平台和锁文件而变化。

**可选存储。** 两种构建均包含 Core Raft 副本存储。`full` 也不会自动启用 `lsm` 或 `multi-raft-ds`。启用 `lsm` 后，库调用方可直接使用 `LsmDurableStore`。如需运行本地 Multi-Raft 分片，请执行 `cargo build -p relayx --release --features multi-raft-ds`，启用集群并设置 `cluster.multi_raft_ds_dir`。仅设置 `data_dir` 不会打开这两种存储。

#### 构建并检查边缘版镜像

Docker 的 `edge` 目标只打包 Broker。设置 `RELAYX_NO_DEFAULT_FEATURES=true` 即可构建精简版，还可以通过 `RELAYX_FEATURES` 按需添加特性。

```bash
docker build --target edge --build-arg RELAYX_NO_DEFAULT_FEATURES=true -t relayx:edge .
docker build --target edge --build-arg RELAYX_NO_DEFAULT_FEATURES=true \
  --build-arg RELAYX_FEATURES=quic,otel,sso -t relayx:custom .
docker run --rm relayx:edge --version
```

运行 `relayx --version`（或 `-V`）可查看本地二进制文件的构建信息。对于运行中的节点，`GET /api/v5/status` 和 `relayx-ctl status` 会返回相同的 `profile` 和 `features`。默认特性组合对应 `full`，未启用任何可选特性时为 `lean-edge`（命令行显示 `features=none`，JSON 返回 `[]`）。其他组合均为 `custom`，包括在 `full` 基础上启用可选存储的构建。

### 2. 启动单节点

```bash
# 使用生产配置模板启动
cp relayx.toml.example relayx.toml
./target/release/relayx --config relayx.toml

# 或直接通过命令行参数启动（TCP 1883、WebSocket 8083、REST API 与 Dashboard 18083）
./target/release/relayx \
  --listen 0.0.0.0:1883 \
  --ws-listen 0.0.0.0:8083 \
  --stats-addr 0.0.0.0:18083 \
  --data-dir ./data \
  --storage-sync-mode always \
  --sys-interval 10
```

设置 `RUST_LOG=info,relayx_core=debug` 可开启 Broker 核心模块的调试日志。显式指定的 `--log-level` 优先于 `RUST_LOG`。两者均未设置时，日志级别默认为 `info`。

在浏览器打开 **`http://127.0.0.1:18083/`** 即可进入内置 **RelayX Web Dashboard**（包含内置 MQTT WebSocket 调试客户端、SQL 规则工作室和实时集群拓扑图）。

### 3. 从现有 EMQX `emqx.conf` (HOCON) 一键迁移配置

```bash
./target/release/relayx-ctl migrate-config \
  --input /etc/emqx/emqx.conf \
  --output relayx.toml
```

### 4. 启动 5 节点生产集群 + Prometheus + Grafana（Docker Compose）

```bash
docker compose -f deploy/docker-compose.prod.yml up -d --build
```

- **RelayX 管理台与 API**：`http://127.0.0.1:18083` (`core1`)、`:18084` (`rep1`)、`:18085` (`rep2`)
- **MQTT TCP / WebSocket**：`127.0.0.1:1883` / `ws://127.0.0.1:8083/mqtt`
- **Prometheus**：`http://127.0.0.1:9090`
- **Grafana**：`http://127.0.0.1:3000`（默认账号 `admin` / `admin`，已预配置 `relayx-dashboard.json`）

### 5. Kubernetes 部署（Helm Chart 或 Operator）

```bash
# 方式一：生产级 Helm Chart（3 Core StatefulSet + Replicant HPA + PDB + NetworkPolicy + ServiceMonitor）
helm install relayx ./deploy/helm/relayx --namespace mqtt --create-namespace

# 方式二：纯 Rust Kubernetes Operator（RelayXCluster CRD）
kubectl apply -f deploy/operator/crd-relayxcluster.yaml
kubectl apply -f deploy/operator/operator-rbac-deployment.yaml
```

### 6. 自定义重新构建内置 Dashboard（可选）

预构建产物位于 `crates/relayx-mgmt/src/dashboard/dist/` 并通过 `include_str!` 编译进二进制。如需二次开发 React 19 + TypeScript + Tailwind CSS v4 前端：

```bash
cd dashboard && npm ci && npm run build
# 或启动 Vite HMR 开发服务器（自动代理 /api, /healthz, /readyz, /metrics -> http://127.0.0.1:18083）
cd dashboard && npm run dev
```

---

## 详细文档导航

项目提供完整的中英双语技术文档，总目录见 [docs/README.md](docs/README.md)：

| 文档主题 | 简体中文 | English |
|---|---|---|
| **架构设计、集群与持久化存储** | [docs/zh-CN/architecture.md](docs/zh-CN/architecture.md) | [docs/architecture.md](docs/architecture.md) |
| **配置项详解与生产运维指南** | [docs/zh-CN/configuration.md](docs/zh-CN/configuration.md) | [docs/configuration.md](docs/configuration.md) |
| **安全认证、鉴权、多租户与治理** | [docs/zh-CN/security.md](docs/zh-CN/security.md) | [docs/security.md](docs/security.md) |
| **SQL 规则引擎、数据流水线与企业桥接** | [docs/zh-CN/rule-engine-and-bridges.md](docs/zh-CN/rule-engine-and-bridges.md) | [docs/rule-engine-and-bridges.md](docs/rule-engine-and-bridges.md) |
| **多协议物联网网关、ExHook 与 WASM 插件** | [docs/zh-CN/gateways-and-extensibility.md](docs/zh-CN/gateways-and-extensibility.md) | [docs/gateways-and-extensibility.md](docs/gateways-and-extensibility.md) |
| **REST API、CLI 与内置管理台参考** | [docs/zh-CN/api-and-cli.md](docs/zh-CN/api-and-cli.md) | [docs/api-and-cli.md](docs/api-and-cli.md) |
| **云原生部署、可观测性与性能压测** | [docs/zh-CN/deployment-and-benchmarks.md](docs/zh-CN/deployment-and-benchmarks.md) | [docs/deployment-and-benchmarks.md](docs/deployment-and-benchmarks.md) |
| **贡献指南与质量门禁** | [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING.md](CONTRIBUTING.md) |

---

## 参与贡献与开源协议

欢迎提交 Issue 与 Pull Request！请查阅 [CONTRIBUTING.md](CONTRIBUTING.md) 了解 15-Crate 分层依赖约束、零 Panic / 禁止跨 `.await` 持锁规范以及本地质量门禁。

RelayX 基于 [Apache License 2.0](LICENSE) 开源协议发布。
