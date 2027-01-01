# 配置项详解与生产运维指南

> **语言**: [English](../configuration.md) | **简体中文** · [文档导航中心](../README.md)

本文档完整说明 `relayx.toml` 配置结构、全部 `relayx` 命令行参数、各组件环境变量、离线 EMQX `emqx.conf` (HOCON) 迁移、TLS 证书热重载、优雅停机、慢消费者保护及在线备份恢复操作。

---

## 1. 配置优先级规则

1. **内置默认值**：定义于 `BrokerConfig::default()`（`crates/relayx-core/src/config.rs`）。
2. **TOML 配置文件**：通过 `--config <path>`（或 `-c`）加载，完整生产模板见 [`relayx.toml.example`](../../relayx.toml.example)。
3. **命令行参数覆盖**：显式传入的 `relayx` CLI 参数会覆盖配置文件中的同名项。
   - *说明*：未传 `--config` 时，CLI 默认将 `stats_addr` 设为 `"0.0.0.0:18083"`；在 TOML 文件中若未写 `stats_addr` 则默认为关闭（`None`），也可通过 `--stats-addr none` 或 `""` 显式关闭管理端口。
   - *说明*：`relayx` Broker 主二进制本身**不读取**环境变量（包括 `RUST_LOG`，日志级别通过 `--log-level` 控制，默认 `"info"`）。环境变量作用于 `relayx-mgmt`、`relayx-ctl`、`relayx-security` KMS 以及 Kubernetes Operator（详见第 3.2 节）。

---

## 2. `relayx.toml` 分节参考

### 2.1 顶层 Broker 与监听器配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `listen_addr` | `"0.0.0.0:1883"` | 主 MQTT TCP 监听地址。 |
| `tls_listen_addr` | `None` | 可选 MQTT over TLS / mTLS 监听地址（如 `"0.0.0.0:8883"`）。 |
| `tls_cert_path` / `tls_key_path` | `None` | TLS/WSS 服务端 PEM 证书链与私钥路径（QUIC 未单独指定时自动继承）。 |
| `tls_ca_cert_path` | `None` | 可选客户端 CA 证书路径，配置后启用 mTLS 双向认证。 |
| `ws_listen_addr` / `wss_listen_addr` | `None` | 可选 MQTT over WebSocket (`8083`) 与 WSS (`8084`) 监听地址。 |
| `ws_path` | `"/mqtt"` | WebSocket 握手路径。 |
| `stats_addr` | `None`（CLI 默认 `"0.0.0.0:18083"`） | EMQX v5 REST API、内置 Dashboard、`/healthz`、`/readyz` 与 `/metrics` 监听地址。 |
| `data_dir` | `None` | 分段日志、快照、`timers/` 与 `sessions/` 的根目录。 |
| `sys_interval_secs` | `0` | `$SYS/brokers/{node}/...` 周期指标发布间隔秒数（`0` 表示禁用周期发布）。 |
| `max_packet_size` | `1048576` (1 MiB) | 允许解码的最大 MQTT 报文长度（协议硬上限 `268,435,455` 字节）。 |
| `receive_maximum` | `65535` | 服务端通告的 MQTT 5.0 接收窗口上限。 |
| `max_inflight` | `128` | 单会话 QoS 1/2 未确认在途报文上限。 |
| `max_mqueue_len` | `1000` | 单会话下行消息队列上限（溢出时淘汰最旧消息）。 |
| `mqueue_store_qos0` | `true` | 背压或离线排队时是否在 mqueue 中缓冲 QoS 0 消息。 |
| `topic_alias_maximum` | `65535` | MQTT 5.0 主题别名最大值。 |
| `keepalive_multiplier` | `1.5` | 心跳超时倍率（`keepalive * 1.5`）。 |
| `retry_interval_secs` | `30` | QoS 1/2 未确认报文重传间隔（秒）。 |
| `handshake_timeout_secs` | `15` | TCP/TLS/MQTT `CONNECT` 握手超时时间（秒）。 |
| `channel_capacity` | `4096` | 每连接有界异步发送通道容量。 |
| `graceful_shutdown_timeout_secs` | `30` | 优雅退出最大等待时长（秒），支持热更新。Broker 收到 `SIGTERM` 或 `SIGINT` 时读取当前值。 |
| `proxy_protocol` | `false` | 在 TCP/TLS/WS/WSS 监听器上启用 HAProxy Proxy Protocol v1/v2 解析。 |
| `tcp_nodelay` / `tcp_backlog` | `true` / `4096` | TCP 无延迟选项与监听队列长度。 |

### 2.2 `[force_shutdown]`（慢消费者内存保护）

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `enable` | `true` | 主动断开阻塞的慢订阅者，避免拖垮同节点健康客户端。 |
| `max_mailbox_size` | `4096` | 单连接待发送消息数阈值。 |
| `max_heap_size` | `33554432` (32 MiB) | 单连接待发送载荷总字节数阈值（TCP 可写时先向 MQTT 5.0 客户端发 `0x97 QuotaExceeded`）。 |

### 2.3 `[storage]`（分段 WAL 持久化）

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `segment_max_bytes` | `16777216` (16 MiB) | WAL 与 Stream 分段滚动大小。 |
| `compact_ops_threshold` | `10000` | 累计写操作数达到阈值后触发后台压缩。 |
| `compact_interval_ms` | `30000` | 后台定时压缩周期（毫秒）。 |
| `group_commit_interval_ms` | `2` | 组提交后台线程聚合窗口（毫秒，`0` 表示同步内联提交）。 |
| `group_commit_max_batch` | `256` | 单次组提交合并的最大记录数。 |
| `sync_mode` | `"always"` | `"always"`（每批 `sync_data`）、`"os_buffered"`（仅刷入页缓存）或 `{ periodic_ms = 100 }`。 |
| `max_disk_bytes` | `1073741824` (1 GiB) | 存储目录磁盘配额上限（`0` 不限），超限时优先淘汰最旧的已封存流分段。 |
| `stream_retention_ms` | `0` | 流分段保留 TTL（毫秒，`0` 不限）。 |
| `stream_retention_max_segments` | `64` | 最多保留的已封存 `stream-*.seg` 文件数。 |
| `enable_background_compaction` | `true` | 是否启用后台 `"relayx-compactor"` 压缩线程。 |

### 2.4 `[cluster]`、`[cluster.tls]` 与 `[[cluster.links]]`

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `false` | 启用 Core + Replicant 分布式集群。 |
| `cluster_name` | `"relayxcl"` | 集群逻辑名称（同时用于多集群 Link 防环标识）。 |
| `node_id` | `"relayx@127.0.0.1"` | 节点全局唯一名称。 |
| `role` | `"core"` | `"core"`（OpenRaft 投票核心节点）或 `"replicant"`（无状态接入节点）。 |
| `bind_addr` / `advertise_addr` | `"0.0.0.0:5369"` / `"127.0.0.1:5369"` | 集群节点间通信监听与通告地址。 |
| `seeds` | `[]` | 静态种子节点列表（如 `["core1:5369", "core2:5369", "core3:5369"]`）。 |
| `discovery_dns` / `discovery_dns_port` / `discovery_dns_type` | `None` / `5369` / `"a"` | Kubernetes / Headless DNS 发现（`"a"` 或 RFC 2782 `"srv"`）。 |
| `core_voters` | `[]` | 初始 Core OpenRaft 投票节点列表（建议 3 或 5 个奇数节点）。 |
| `raft_data_dir` / `raft_fsync` | `None` / `true` | Core 节点 Raft WAL/HardState/Snapshot 持久化目录与 fsync 开关。 |
| `multi_raft_ds_dir` / `multi_raft_ds_shards` | `None` / `16` | 本地 OpenRaft 分片目录与分片数（1–64）。目录必须显式指定，分片数为 `0` 时禁用。 |
| `shared_dispatch_strategy` | `"round_robin"` | 可选 `round_robin`、`round_robin_per_group`、`local`、`random`、`sticky`、`hash_clientid`、`hash_topic`。 |
| `heartbeat_interval_secs` / `peer_timeout_secs` | `2` / `10` | 节点心跳间隔与失联节点清理超时（秒）。 |
| `[cluster.tls]` | `None` | 节点间 mTLS 配置：`cert_path`、`key_path`、`ca_cert_path`、`verify_peer`（默认 `true`）、可选 `server_name`。 |
| `[[cluster.links]]` | `[]` | 跨集群 WAN Link：`name`、`remote_addr`、`topics`、`client_id`、`username`、`password`、`reconnect_ms` (1000)、`clean_start` (`false`)、`session_expiry_interval` (3600)、`max_buffer_messages` (10000)、`buffer_dir`。 |

默认构建不依赖 `fjall`。`lsm` 特性仅提供 `LsmDurableStore` 库接口。要运行本地分片，请使用 `cargo build -p relayx --features multi-raft-ds` 构建，启用集群并设置 `multi_raft_ds_dir`。该目录不会从 `data_dir` 推导。若设置了目录且分片数大于零，缺少 `multi-raft-ds` 特性的构建会在启动时返回 `Unsupported`。

### 2.5 `[otel]` 与 `[file_transfer]`

- **`[otel]`**：`enabled` (`false`)、`service_name` (`"relayx"`)、`endpoint` (`"http://127.0.0.1:4318/v1/traces"`)、`headers`、`sample_ratio` (`1.0`)、`batch_size` (`128`)、`flush_interval_ms` (`1000`)、`max_queue_size` (`4096`)、`export_timeout_secs` (`5`)、`metrics_enabled` (`false`)、`metrics_endpoint`（未填时自动由 `endpoint` 替换 `/v1/metrics` 推导）、`metrics_interval_ms` (`15000`)。
- **`[file_transfer]`**：`enabled` (`false`)、`root_dir` (`"data/file_transfer"`)、`max_file_size_bytes` (`67108864` / 64 MiB)、`max_concurrent_transfers` (`256`)、`transfer_ttl_secs` (`3600`)。

安全配置 `[security.*]` 见 [security.md](security.md)，多协议网关 `[gateways.*]`（兼容别名 `[gateway.*]`）见 [gateways-and-extensibility.md](gateways-and-extensibility.md)。

---

## 3. `relayx` 命令行参数与组件环境变量

### 3.1 `relayx` 主程序 CLI 参数全表（`crates/relayx/src/args.rs`）

| 分类 | 参数列表 |
|---|---|
| **基础与探活** | `--healthcheck <http://...>`、`-c, --config <path>`、`-w, --workers <N>`、`--log-level <filter>`（默认 `"info"`） |
| **MQTT 监听器** | `-l, --listen <addr>`、`--tls-listen <addr>`、`--tls-cert <pem>`、`--tls-key <pem>`、`--tls-ca <pem>`、`--ws-listen <addr>`、`--wss-listen <addr>`、`--proxy-protocol`、`--stats-addr <addr\|none>` |
| **多协议网关与 OTel** | `--quic-listen`、`--mqttsn-listen`、`--coap-listen`、`--lwm2m-listen`、`--exproto-listen`、`--exproto-handler-url`、`--stomp-listen`、`--jt808-listen`、`--gbt32960-listen`、`--ocpp-listen`、`--nats-listen`、`--otel-endpoint <url>` |
| **存储引擎** | `--data-dir <dir>`、`--storage-sync-mode <always\|os_buffered\|periodic:MS>`、`--storage-max-disk-bytes <N>`、`--storage-stream-retention-ms <N>` |
| **集群与 mTLS** | `--cluster`、`--node-id <id>`、`--role <core\|replicant>`、`--cluster-bind <addr>`、`--cluster-advertise <addr>`、`--seeds <csv>`、`--discovery-dns <host>`、`--core-voters <csv>`、`--raft-data-dir <dir>`、`--raft-fsync <bool>`、`--multi-raft-ds-dir <dir>`、`--multi-raft-ds-shards <N>`、`--cluster-tls-cert`、`--cluster-tls-key`、`--cluster-tls-ca`、`--cluster-tls-server-name`、`--shared-strategy <name>` |
| **调优与安全** | `--sys-interval <secs>`、`--allow-anonymous <bool>`、`--jwt-secret <str>`、`--max-packet-size <B>`、`--max-inflight <N>`、`--max-mqueue-len <N>`、`--mqueue-store-qos0 <bool>`、`--force-shutdown-max-mailbox <N>`、`--graceful-shutdown-timeout <secs>`、`--channel-capacity <N>` |

### 3.2 各组件环境变量

以下所有 `RELAYX_*` 变量在未设置时均自动回退兼容旧名称 `RUST_EMQX_*`。

| 所属组件 | 环境变量 | 默认值与用途 |
|---|---|---|
| **`relayx-mgmt`** | `RELAYX_DASHBOARD_AUTH` | `"false"`（设为 `"1"` 或 `"true"` 对 `/api/v5/*` 强制鉴权）。 |
| | `RELAYX_DASHBOARD_USER` / `RELAYX_DASHBOARD_PASSWORD` | `"admin"` / `"public"`（管理台内置管理员账号密码）。 |
| | `RELAYX_DASHBOARD_JWT_SECRET` | `"relayx-dashboard-jwt-secret-v5"`（HS256 JWT 签发密钥，**生产环境务必修改**）。 |
| **`relayx-security` KMS** | `RELAYX_MASTER_KEY` / `RELAYX_MASTER_KEY_ID` | 本地 AES-256-GCM SecretVault 主密钥与当前 Key ID。 |
| **`relayx-ctl`** | `RELAYX_API_URL` | `"http://127.0.0.1:18083"` |
| | `RELAYX_TOKEN` | Bearer JWT 令牌（优先级高于 API Key）。 |
| | `RELAYX_API_KEY` / `RELAYX_API_SECRET` | 作用域 API Key（`ak_*` / `sk_*`）。 |
| **K8s Operator** (`relayx-operator`) | `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT` | 集群内 Kubernetes API 自动发现（默认端口 `"443"`）。 |
| | `RELAYX_API_TOKEN` | 可选：Operator 调用 RelayX 管理面 API 时使用的令牌。 |

---

## 4. 从 EMQX `emqx.conf` (HOCON) 离线迁移

`relayx-ctl migrate-config` 内置纯 Rust 零依赖 HOCON 解析器（支持最大嵌套深度 32、时长单位 `ms/s/m/h/d` 与字节单位 `B/KB/KiB/MB/MiB/GB/GiB`），无需连接 Broker 即可离线执行：

```bash
# 仅预览转换结果与未映射告警，不落盘
relayx-ctl migrate-config --input /etc/emqx/emqx.conf --dry-run

# 输出 relayx.toml
relayx-ctl migrate-config --input /etc/emqx/emqx.conf --output relayx.toml
```

自动转换范围包括 `node.*`、`cluster.*`（静态种子、DNS A/SRV、`core_nodes`、共享订阅策略）、`listeners.{tcp,ssl,ws,wss,quic}.default.*`、`dashboard.listeners.http.bind`、`mqtt.*`、`authentication`（JWT/HTTP/Redis）、`authorization`、`flapping_detect`、`overload_protection` 以及 `gateway.{mqttsn,coap,stomp,jt808,lwm2m,exproto}`。对于无法一对一映射的配置项（如 `node.cookie`），工具会输出清晰的迁移建议。

---

## 5. 生产运维手册

### 5.1 零中断 TLS 证书热重载

替换磁盘上的 PEM 文件后，可通过以下任一方式触发重载：

```bash
# 方式一（Unix/Linux）：发送 SIGHUP 信号
kill -HUP <pid>

# 方式二（全平台）：调用管理 API
curl -X POST http://127.0.0.1:18083/api/v5/listeners/tls/reload \
  -H "Authorization: Bearer $TOKEN"
```

`ReloadableTlsAcceptor` 会在获取写锁**之前**完成新证书链、私钥与可选客户端 CA 的加载校验。若新证书无效则自动回滚并保留旧证书生效；重载成功时新连接立即切换至新证书，存量 TLS/WSS 长连接零中断。

### 5.2 健康检查探针与优雅停机

- **存活探针（`GET /healthz`）**：恒定返回 `200 OK`；Docker 内置 `HEALTHCHECK` 通过 `relayx --healthcheck http://127.0.0.1:18083/healthz` 探测。
- **就绪探针（`GET /readyz`）**：正常接流量时返回 `200 OK`；进入过载卸流、驱逐排空或停机流程时返回 `503 Service Unavailable`。
- **优雅停机流程（`SIGTERM` / `SIGINT`）**：
  1. 将 `/readyz` 置为 `503` 并停止接收新连接。
  2. 触发集群 `EvictionAgent` 向客户端发送 MQTT 5.0 `0x9D ServerMoved` + `ServerReference`，并将存量会话迁移至其他存活节点后平滑退群。
  3. 最多等待 2 秒排空活跃连接任务，并有序关闭桥接、网关与 OTel 导出器。
  4. 压缩分段存储、定时器和会话存储。若启用了本地 Multi-Raft 分片，则将分片数据刷盘。

### 5.3 在线备份与恢复

```bash
# 导出带规范 IEEE CRC32 校验的快照备份包
relayx-ctl backup export --output relayx-backup.json

# 导入备份包（先验签 CRC32，再原子恢复并同步至集群）
relayx-ctl backup import --input relayx-backup.json
```
