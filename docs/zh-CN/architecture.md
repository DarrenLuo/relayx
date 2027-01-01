# 架构设计、分布式集群与持久化存储

> **语言**: [English](../architecture.md) | **简体中文** · [文档导航中心](../README.md)

本文档深入介绍 RelayX (`v0.2.0`) 的内部架构，涵盖 15-Crate 工作区分层、零开销 MQTT 转发热路径、基于 `openraft 0.9` 的 Core + Replicant 分布式集群以及多层级崩溃安全持久化存储引擎。

---

## 1. 工作区分层与核心工程准则

RelayX 采用严格单向依赖的 15-Crate Rust 工作区（`edition = "2021"`，MSRV `1.88`，`Apache-2.0` 协议），全栈 **零 C / OpenSSL 依赖**：

```text
第 1 层（零业务领域叶层）
  relayx-common ──── 时间工具、rustls/ring TLS 构建器、有界 HTTP、无锁熔断器、SCRAM-SHA-256、JWT、URL 校验
  relayx-proto  ──── 零拷贝 MQTT 3.1/3.1.1/5.0 编解码、全部 15 种报文、27 个 V5 属性、SWAR 主题引擎

第 2 层（独立领域子系统 —— 仅依赖第 1 层，绝不反向依赖 relayx-core / relayx-mgmt）
  relayx-storage     relayx-security     relayx-rule-engine     relayx-bridges
  relayx-gateway     relayx-exhook       relayx-cluster         relayx-operator

第 3 层（核心编排与可执行入口）
  relayx-core   ──── 通过 Weak<T> 回调编排全部子系统（杜绝 Arc 循环引用内存泄漏）
  relayx-mgmt   ──── Axum EMQX v5 REST API、RBAC/SSO、Prometheus 导出、嵌入式 React Dashboard
  relayx-ctl    ──── 41 子命令管理 CLI、HOCON 配置迁移器、通过 relayx-operator 运行 Kubernetes 控制器
  relayx        ──── Broker 服务端主程序
  relayx-bench  ──── 异步压测与长稳 Soak 内存泄漏检测工具
```

### 核心工程不变量

1. **不可信输入零 Panic**：所有网络报文、磁盘 WAL 帧与用户配置均经过严格边界校验，禁用 `.unwrap()` / `.expect()`。
2. **严禁跨 `.await` 持锁**：工作区全局启用 `[workspace.lints.clippy] await_holding_lock = "deny"`，所有锁临界区仅完成内存状态读写或 `Arc` 克隆后立即释放。
3. **热路径零开销抽象**：集群转发、AuthZ、SQL 规则、Schema 校验、消息转换、数据桥接、ExHook、WASM 插件、命名空间、限流、实时追踪与 OpenTelemetry 均采用单条无锁 `AtomicBool` / `AtomicU32` 快速守卫（约 0.5–1 ns）。未启用时零堆分配、零锁竞争。

---

## 2. MQTT 协议内核与发布流水线

### 2.1 零拷贝编解码器（`relayx-proto`）

- **协议版本**：完整支持 MQTT `3.1`（`MQIsdp` / Level 3）、`3.1.1`（`MQTT` / Level 4）与 `5.0`（`MQTT` / Level 5）。
- **控制报文与属性**：覆盖全部 15 种控制报文（`CONNECT` 至 `AUTH`）以及全部 27 个 MQTT 5.0 属性（`0x01`–`0x2A`），包括 `MessageExpiryInterval`、`SessionExpiryInterval`、`WillDelayInterval`、`TopicAlias`、`SubscriptionIdentifier`、`ReceiveMaximum`、`MaximumPacketSize`、`ServerReference`、`AuthenticationMethod`/`Data` 与 `UserProperty`。
- **零拷贝字符串**：`MqttStr` 基于经 UTF-8 校验的 `bytes::Bytes`，扇出分发时仅需 `O(1)` 引用计数克隆。
- **SWAR 通配符检测**：`topic_has_wildcard()` 利用 64 位 SWAR 位运算（`(w | 0x0808_0808_0808_0808) ^ 0x2B2B_2B2B_2B2B_2B2B`）每周期并行扫描 8 字节，同时检测 `+` (`0x2B`) 与 `#` (`0x23`)。

### 2.2 Exact DashMap + Wildcard Trie 混合路由器（`relayx-core/src/router/`）

- **精确普通订阅**：采用 `DashMap<MqttStr, SubscriberSet>`，`SubscriberSet` 内部结合紧凑 `Vec<SubEntry>` 与 `AHashMap<SessionId, usize>`，支持 `O(1)` 插入与 swap-remove 删除。当集群内无通配符与精确共享订阅时，消息分发路径**零堆内存分配**。
- **精确共享订阅**：`DashMap<MqttStr, AHashMap<String, SharedGroup>>`，采用无锁原子轮询游标，目标通道满或关闭时自动故障转移到下一订阅者。
- **通配符订阅（`+`、`#`）**：`RwLock<TrieNode>` 配合 16 层栈数组切分主题（超过 16 层才退化为 `Vec`）。通过线程局部 `DEDUP_SCRATCH` 对同一 `SessionId` 的重叠普通订阅去重（取最高 QoS 并按位或合并 `retain_as_published`），并在第 0 层严格遵守 `[MQTT-4.7.2-1]` 的 `$` 系统主题隔离规范。

### 2.3 本地发布流水线（`relayx-core/src/broker/publish.rs`）

```mermaid
flowchart LR
    P["PUBLISH"] --> SYS["特殊 $ 主题拦截<br/>($delayed · $file · $q · $s · $a2a)"]
    SYS --> PIPE["路由前数据流水线<br/>Schema 校验与消息转换"]
    PIPE --> OTEL["OTel Span 开启与<br/>W3C traceparent 注入"]
    OTEL --> RET["Retainer 更新与<br/>WAL / 集群同步"]
    RET --> ROUTE["混合路由分发<br/>(Exact DashMap + Trie)"]
    ROUTE --> SPILL["离线持久化会话<br/>磁盘溢写落盘"]
    SPILL --> POST["发布后扇出<br/>跨节点转发 · Cluster Links<br/>$q/ 与 $s/ 写入 · SQL 规则<br/>数据桥接 · 实时追踪"]
```

### 2.4 内置特殊主题命名空间

| 主题前缀 / 机制 | 功能说明 |
|---|---|
| `$SYS/brokers/{node}/...` | 当 `sys_interval_secs > 0` 时周期发布节点运行时长、版本、连接/订阅/收发指标；并按需发布 `clients/{id}/connected`、`disconnected` 及 `file_transfer/completed` 事件（无 `$SYS` 订阅者时零开销跳过）。 |
| `$share/{group}/{filter}` | MQTT 5.0 共享订阅，支持单机及跨集群节点 7 种负载均衡分发策略。 |
| `$exclusive/{filter}` | 独占订阅（`ExclusiveRegistry`），同一过滤器仅允许单个客户端持有，冲突订阅返回 MQTT 5.0 `0x8F TopicFilterInvalid`。 |
| `$delayed/{secs}/{topic}` | 延迟发布（`DelayedManager`，默认上限 `100,000` 条，最大延迟 `4,294,967s` ≈ 49.7 天），通过 `DurableTimerStore` 崩溃安全持久化并完整保留 MQTT 5.0 属性。 |
| `$file/{file_id}/{init\|offset\|fin}` | 分片二进制文件传输，支持乱序分片暂存、流式 SHA-256 校验与原子提交至 `{root_dir}/completed/{file_id}`。 |
| `$q/{name}` | 持久化 MQTT 消息队列（`MessageQueueManager`），支持可见性租约、`RoundRobin`/`LeastInflight` 分发、重试、TTL 与死信队列（DLQ）。 |
| `$s/{name}` | 追加式持久化消息流（`StreamManager`），支持通过 MQTT 5.0 User-Property（`stream-offset`、`stream-timestamp-ms`、`stream-cursor`、`stream-limit`、`stream-group`）指定起点回放并无缝衔接实时尾读。 |
| `$a2a/v1/...` | Agent-to-Agent (A2A) 智能体名片注册、在线状态、收件箱与 RPC 主题规范（`A2aRegistry`）。 |

---

## 3. Core + Replicant 分布式集群（`relayx-cluster`）

传统全对等 Raft 集群在超过 5–7 个节点后共识写放大急剧恶化。RelayX 完整实现了对标 EMQX Mria 的 **Core + Replicant 分层集群架构**：

- **Core 层（3 或 5 个奇数节点）**：运行 `openraft 0.9` 共识组，维护集群权威元数据、路由变更日志、全局 `client_id -> owner_node` 归属表、保留消息、安全配置、SQL 规则、队列/流元数据与多节点副本持久化存储。
- **Replicant 层（1 至百余个无状态边缘节点）**：通过订阅 Core 的增量 `rlog` 流在本地内存维护完整只读路由镜像。消息发布热路径**零 Core RPC**，直接通过分片二进制数据面单跳转发至目标节点。

### 3.1 OpenRaft 0.9 共识与崩溃安全 Raft WAL

- **确定性节点 ID**：节点名（如 `relayx@core1`）经 FNV-1a 哈希为非零 `u64` 作为 OpenRaft `NodeId`，`core_voters` 中最小 `NodeId` 自动负责初始集群引导。
- **动态 Raft §6 成员变更**：通过 `POST /api/v5/cluster/raft/voters`（`add_learner` + `change_membership`）与 `DELETE /api/v5/cluster/raft/voters/{node_id}` 实现不停机增删 Core 投票节点。
- **磁盘持久化（`raft_data_dir`）**：
  - `raft.hardstate`（魔数 `ORHS` v2）：任期、投票记录与已提交索引。
  - `raft.wal`（魔数 `ORWL`，上限 64 MiB）：`Append`、`Truncate`、`Purge` 日志记录。
  - `raft.snap`（魔数 `ORSN` v2，上限 256 MiB）：Core 状态机全量快照。
  - 全部文件均带 CRC32 校验，采用 `.tmp` + `sync_all`（当 `raft_fsync = true`）+ 原子 rename 写入，启动时自动修复并截断崩溃产生的尾部残帧。

### 3.2 路由聚合、`rlog`、`bpapi` 与压缩同步

1. **路由聚合（`RouteSyncer`）**：即使单台 Replicant 上有 50,000 个客户端订阅 `sensors/+/temp`，集群路由表仅维护 **1 条** `{filter -> rep1}` 记录；仅在订阅计数 `0 -> 1` 或 `1 -> 0` 时批量合并（每批最多 500 条 `RouteOp`）经 `RouteDeltaPush` 上报 Core。
2. **`bpapi` 滚动升级能力协商**：兼容协议 v1（`LegacyHelloFrame`）与 v2，通过 8 位 `CapabilityFlags` 位掩码（`OPENRAFT_V2`、`MQ_QUEUES`、`STREAMS`、`REPLICATED_DS`、`CLUSTER_LINK_WAN`、`ROLLING_UPGRADE`、`EXACT_SCHEMA_V2`、`COMPRESSED_SYNC`）计算集群在线节点的能力交集，自动对低版本节点过滤新特性日志或快照字段。
3. **压缩同步**：双方协商开启 `COMPRESSED_SYNC` 且序列化后的 `RlogBatch` / `HelloAck` 快照 `>= 256 B` 时，使用纯 Rust `flate2`（快速 zlib）压缩，并施加严格 `32 MiB` 解压上限防止解压炸弹。

### 3.3 按主题哈希保序的分片数据面

节点两两之间除控制通道外，由 `ShardedPeerPool` 维护 **`data_channels` 条并行 TCP/mTLS 数据通道**（默认 `4`，可配 `1..=16`）：

- **单主题严格保序、跨主题无队头阻塞**：`shard = fnv1a_hash(topic) % num_channels`。
- **QoS 双车道隔离**：
  - **QoS 0 尽力交付**：`ForwardBatch`（每帧最多合并 256 条消息，队列容量 8,192，过载丢弃保护内存）。
  - **QoS 1/2 可靠交付**：`ForwardReliableBatch { channel_id, seq, msgs }` 配合累计确认 `ForwardBatchAck` 滑窗（默认 `high_watermark = 4096`、`max_buffer = 65,536`、`window = 2048`）、接收端序号幂等去重以及断链后在途消息自动重排重传。

### 3.4 会话接管、共享订阅、跨集群互联、自动重平衡与驱逐

- **跨节点两阶段 Session Takeover**：设备漫游重连时，新节点向 Core OpenRaft 申请 `client_id` 归属（`RegisterClient`）；若原属主为其他节点，直接向旧节点发起 `TakeoverReq` RPC，旧节点向旧连接发送 MQTT 5.0 `DISCONNECT(0x8E SessionTakenOver)`、清理路由并返回 `SessionTransfer`（订阅与离线队列）。
- **7 种共享订阅分发策略**（`shared_dispatch_strategy`）：
  `round_robin`（默认）、`round_robin_per_group`、`local`（本地优先）、`random`、`sticky`（按发布者客户端粘性，缓存上限 65,536）、`hash_clientid`（别名 `hash_client_id`）、`hash_topic`。
- **多集群跨地域互联（Cluster Links）**：通过持久化 WAN MQTT 5.0 会话（`clean_start = false`）桥接多个独立集群，利用 `x-emqx-origin-cluster` 与 `x-emqx-cluster-hops`（默认最大 8 跳）防止路由环路，内置指数退避重连（最长 30s）与带 CRC32 校验的本地磁盘溢写缓冲（`LinkSpillBuffer`）。
- **自动重平衡与优雅驱逐**：
  - `RebalanceCoordinator` 在源节点同时满足 `conns - avg >= abs_conn_threshold` 且 `conns >= avg * rel_conn_threshold` 时按限速策略迁出会话。
  - `EvictionAgent` 在 `SIGTERM` 停机或滚动升级前将 `/readyz` 置为 `503`，向客户端发送 MQTT 5.0 `DISCONNECT(0x9D ServerMoved)` + `ServerReference`，并通过 `EvictSessionReq` 将会话无损迁至其他 Replicant。
- **节点发现与集群 mTLS**：支持 `Manual`、`Static`、`DNS A` 与纯 Rust RFC 1035 / RFC 2782 `DNS SRV` 发现；启用 `[cluster.tls]` 后对控制通道与全部分片数据通道强制双向 mTLS 加密认证。

---

## 4. 多层级持久化存储（`relayx-storage` 与 `replicated_ds`）

配置 `data_dir` 后，Broker 会打开分段日志、定时器与会话存储。其他存储各自独立配置。默认构建不依赖 `fjall`。

| 目录 / 存储组件 | 底层引擎 | 用途与磁盘格式 |
|---|---|---|
| `<data_dir>/wal-*.seg`、`stream-*.seg`、`state.snap.bin` | `SegmentedDurableStorage` | 保留消息、内置用户/ACL/黑名单、SQL 规则、路由扩展与 Durable Streams。14 字节 `EMQX` CRC32 二进制帧头，独立组提交线程与后台压缩线程，支持 `Always` / `PeriodicMs(N)` / `OsBuffered` 刷盘模式及磁盘配额/TTL 淘汰。 |
| `<data_dir>/timers/` | `DurableTimerStore` | 崩溃安全的 `$delayed/` 延迟发布持久化，完整保留 MQTT 5.0 属性。 |
| `<data_dir>/sessions/` | `DurableSessionStore` | 持久会话元数据、离线消息 FIFO 溢写队列（默认单客户端 10,000 条上限）及 QoS 1/2 在途报文。 |
| 调用方指定的目录（`lsm` 特性） | `LsmDurableStore` (`fjall 2`) | 纯 Rust LZ4 压缩 LSM-Tree，包含 8 个分区（`streams`、`time_index`、`timers`、`timer_ids`、`sessions`、`session_meta`、`inflight`、`meta`），支持零常驻内存的 `O(log N + K)` 磁盘范围查询。 |
| `cluster.raft_data_dir` | `RaftStorage` | Core 节点的 OpenRaft HardState、WAL 与快照（`ORHS` / `ORWL` / `ORSN`）。 |
| `<multi_raft_ds_dir>/shard-XXXX` | `MultiRaftDsEngine` | 1–64（默认 16）个独立本地分片 OpenRaft + `fjall 2` 键空间，用于高并发并行持久化写入与按时间/偏移量范围扫描。 |
| Core OpenRaft 状态机 | `ReplicatedDsStore` | 嵌入 Core Raft 共识组的多节点法定人数副本持久化存储（16 逻辑分片 + `BTreeSet<(ts_ms, seq)>` 时间索引），Replicant 透明代理读写。 |
| `file_transfer.root_dir` | `FileTransferManager` | `$file/` 分片暂存（`staging/`）与 SHA-256 校验落盘（`completed/`）。 |

`ReplicatedDsStore` 和 `DsState` 始终随 Core Raft 编译，负责跨节点法定人数复制。两个可选的 Cargo 特性各自引入 `fjall`。

- `lsm` 提供独立的 `LsmDurableStore` 库接口，Broker 启动时不会打开它。
- `multi-raft-ds` 提供单节点本地分片。启用集群后，只有显式指定 `cluster.multi_raft_ds_dir` 且 `multi_raft_ds_shards` 大于零时，才会启动这些分片。

### 在线备份与恢复

`StorageBackup` 可将保留消息、内置用户、ACL 规则、黑名单、SQL 规则与路由扩展导出为 JSON 备份包，并通过递归 `BTreeMap` 键排序后的**规范确定性 IEEE CRC32** 进行完整性签名（不受 HashMap 随机种子影响）。导入时先校验 CRC32，通过后原子恢复本地状态并同步全集群。
