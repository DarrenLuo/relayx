# Architecture, Clustering & Durable Storage

> **Language**: **English** | [简体中文](zh-CN/architecture.md) · [Documentation Hub](README.md)

This document details the internal architecture of RelayX (`v0.2.0`), covering its 15-crate workspace layering, zero-overhead MQTT hot path, Core + Replicant clustering powered by `openraft 0.9`, and multi-tier durable storage subsystems.

---

## 1. Workspace Layering & Engineering Principles

RelayX is organized as a strictly layered 15-crate Cargo workspace (`edition = "2021"`, MSRV `1.88`, `Apache-2.0`) with **zero C/OpenSSL dependencies**:

```text
Layer 1 (Zero-Domain Leaves)
  relayx-common ──── shared time, rustls/ring TLS, bounded HTTP, CircuitBreaker, SCRAM-SHA-256, JWT, URL
  relayx-proto  ──── zero-copy MQTT 3.1/3.1.1/5.0 codec, 15 packets, 27 V5 properties, SWAR topic engine

Layer 2 (Domain Subsystems — depend only on Layer 1, never on relayx-core or relayx-mgmt)
  relayx-storage     relayx-security     relayx-rule-engine     relayx-bridges
  relayx-gateway     relayx-exhook       relayx-cluster         relayx-operator

Layer 3 (Core Orchestration & Entrypoints)
  relayx-core   ──── wires all subsystems via Weak<T> callbacks (zero circular Arc leaks)
  relayx-mgmt   ──── Axum EMQX v5 REST API, RBAC/SSO, Prometheus, embedded React Dashboard
  relayx-ctl    ──── 41-subcommand management CLI, HOCON migrator, Kubernetes controller via relayx-operator
  relayx        ──── broker node binary
  relayx-bench  ──── async benchmark & soak leak-detection harness
```

### Core Engineering Invariants

1. **Zero Panics on Untrusted Input**: Network bytes, disk WAL frames, and user configurations are strictly bounds-checked without `.unwrap()` / `.expect()`.
2. **Zero Locks Across `.await`**: Enforced workspace-wide via `[workspace.lints.clippy] await_holding_lock = "deny"`. Short critical sections clone `Arc`s or snapshot state before releasing locks.
3. **Zero-Overhead Hot Path**: Every optional subsystem (Cluster forwarding, AuthZ, SQL Rules, Schema Validation, Transforms, Bridges, ExHook, Plugins, Namespaces, Rate Limiter, Live Trace, OpenTelemetry) is guarded by a single lock-free `AtomicBool` / `AtomicU32` load (~0.5–1 ns). Disabled subsystems allocate zero heap memory and acquire zero locks.

---

## 2. MQTT Protocol Engine & Publish Pipeline

### 2.1 Zero-Copy Codec & Protocol Support (`relayx-proto`)

- **Protocol Versions**: MQTT `3.1` (`"MQIsdp"`, level 3), `3.1.1` (`"MQTT"`, level 4), and `5.0` (`"MQTT"`, level 5).
- **Packet Types**: All 15 control packets (`CONNECT` through `AUTH`).
- **MQTT 5.0 Properties**: All 27 standard properties (`0x01`–`0x2A`), including `MessageExpiryInterval`, `SessionExpiryInterval`, `WillDelayInterval`, `TopicAlias`, `SubscriptionIdentifier`, `ReceiveMaximum`, `MaximumPacketSize`, `ServerReference`, `AuthenticationMethod`/`Data`, and `UserProperty`.
- **String Representation**: `MqttStr` wraps UTF-8 validated `bytes::Bytes`, providing `O(1)` ref-counted clones on fan-out without copying payload or topic buffers.
- **SWAR Wildcard Detection**: `topic_has_wildcard()` scans 8 bytes per CPU cycle using bitwise SWAR arithmetic (`(w | 0x0808_0808_0808_0808) ^ 0x2B2B_2B2B_2B2B_2B2B`) to simultaneously test for `+` (`0x2B`) and `#` (`0x23`).

### 2.2 Hybrid Exact + Wildcard Router (`relayx-core/src/router/`)

- **Exact Regular Subscriptions**: `DashMap<MqttStr, SubscriberSet>` where `SubscriberSet` packs entries into a contiguous `Vec<SubEntry>` paired with an `AHashMap<SessionId, usize>` for `O(1)` insert and swap-remove. When `wildcard_count == 0 && exact_shared_count == 0`, publish dispatch executes with **zero heap allocation**.
- **Exact Shared Subscriptions**: `DashMap<MqttStr, AHashMap<String, SharedGroup>>` with lock-free atomic round-robin cursors and automatic failover if a subscriber's outbound channel is full or closed.
- **Wildcard Subscriptions (`+`, `#`)**: `RwLock<TrieNode>` using a 16-level stack array for topic level splitting (overflowing to `Vec` only for >16-level topics). Thread-local `DEDUP_SCRATCH` deduplicates overlapping regular subscriptions per `SessionId` (choosing highest QoS and ORing `retain_as_published`) while strictly enforcing `[MQTT-4.7.2-1]` `$`-prefix isolation at depth 0.

### 2.3 Local Publish Pipeline (`relayx-core/src/broker/publish.rs`)

When a local client publishes a message, RelayX executes a deterministic pipeline:

```mermaid
flowchart LR
    P["PUBLISH"] --> SYS["Special $ Interception<br/>($delayed · $file · $q · $s · $a2a)"]
    SYS --> PIPE["Pre-Routing Pipelines<br/>Schema Validation &<br/>Message Transforms"]
    PIPE --> OTEL["OTel Span Start &<br/>W3C traceparent Inject"]
    OTEL --> RET["Retainer Update &<br/>WAL / Cluster Sync"]
    RET --> ROUTE["Hybrid Router Dispatch<br/>(Exact DashMap + Trie)"]
    ROUTE --> SPILL["Parked Offline Session<br/>Durable Spill"]
    SPILL --> POST["Post-Publish Fan-Out<br/>Cluster Forward · Cluster Links<br/>$q/ & $s/ Ingest · SQL Rules<br/>Data Bridges · Live Trace"]
```

### 2.4 Built-In Special Topic Namespaces

| Prefix / Mechanism | Description |
|---|---|
| `$SYS/brokers/{node}/...` | Periodic broker stats (`uptime`, `version`, connections, subscriptions, received/sent) when `sys_interval_secs > 0`, plus event-driven `clients/{id}/connected`, `disconnected`, and `file_transfer/completed` (zero-cost skip when `has_sys_subscribers()` is false). |
| `$share/{group}/{filter}` | MQTT 5.0 shared subscriptions across local subscribers and remote cluster nodes (7 dispatch strategies). |
| `$exclusive/{filter}` | Single-client exclusive subscription ownership (`ExclusiveRegistry`); competing subscribers receive MQTT 5.0 `0x8F TopicFilterInvalid`. |
| `$delayed/{secs}/{topic}` | Delayed publish (`DelayedManager`, cap `100,000`, max interval `4,294,967s` ≈ 49.7 days), crash-safely persisted in `DurableTimerStore` with MQTT 5.0 properties intact. |
| `$file/{file_id}/{init\|offset\|fin}` | Chunked binary file upload with out-of-order staging, streaming SHA-256 verification, and atomic publish to `{root_dir}/completed/{file_id}`. |
| `$q/{name}` | Durable MQTT message queues (`MessageQueueManager`) with visibility leases, `RoundRobin` / `LeastInflight` delivery, retries, TTL, and Dead Letter Queue (DLQ). |
| `$s/{name}` | Append-only durable streams (`StreamManager`) with MQTT 5.0 User-Property replay (`stream-offset`, `stream-timestamp-ms`, `stream-cursor`, `stream-limit`, `stream-group`) and live tailing. |
| `$a2a/v1/...` | Agent-to-Agent (A2A) card registry, presence, inbox, and RPC topics (`A2aRegistry`). |

---

## 3. Core + Replicant Distributed Clustering (`relayx-cluster`)

Full-mesh Raft clusters suffer rapidly escalating write amplification beyond 5–7 nodes. RelayX implements the **Core + Replicant** (EMQX Mria) split-plane architecture:

- **Core Nodes (3 or 5 odd replicas)**: Form an `openraft 0.9` consensus group maintaining authoritative cluster metadata, route logs, global `client_id -> owner_node` registry, retained messages, security configs, SQL rules, queues/streams, and quorum-replicated durable storage.
- **Replicant Nodes (1 to 100+ stateless edge nodes)**: Maintain an in-memory read-only mirror of cluster routing and metadata via incremental `rlog` streaming from Core nodes. Publish routing executes with **zero Core RPCs**—forwarding directly to target peers over the sharded binary data plane.

### 3.1 OpenRaft 0.9 Consensus & Crash-Safe Raft WAL

- **Deterministic Node IDs**: Each node string (e.g. `relayx@core1`) hashes via FNV-1a to a non-zero `u64` OpenRaft `NodeId`; the lowest `NodeId` among `core_voters` coordinates initial cluster bootstrap.
- **Dynamic Raft §6 Membership**: `POST /api/v5/cluster/raft/voters` (`add_learner` + `change_membership`) and `DELETE /api/v5/cluster/raft/voters/{node_id}` allow live Core membership changes without downtime.
- **On-Disk Raft Persistence (`raft_data_dir`)**:
  - `raft.hardstate` (magic `ORHS` v2): Term, voted-for, and committed index.
  - `raft.wal` (magic `ORWL`, max 64 MiB): `Append`, `Truncate`, and `Purge` records.
  - `raft.snap` (magic `ORSN` v2, max 256 MiB): Complete Core state-machine snapshot.
  - Every file is CRC32-verified and atomically replaced via `.tmp` + `sync_all` (when `raft_fsync = true`) + rename, with automatic torn-tail WAL truncation on crash recovery.

### 3.2 Route Aggregation, `rlog`, `bpapi` & Compressed Sync

1. **Route Aggregation (`RouteSyncer`)**: Even if 50,000 clients on `rep1` subscribe to `sensors/+/temp`, the cluster route table stores **one** `{filter -> rep1}` record. Only `0 -> 1` and `1 -> 0` transitions are batched (up to 500 `RouteOp`s) into `RouteDeltaPush` frames to Core.
2. **`bpapi` Rolling-Upgrade Negotiation**: Supports protocol v1 (`LegacyHelloFrame`) and v2 with an 8-bit `CapabilityFlags` bitmask (`OPENRAFT_V2`, `MQ_QUEUES`, `STREAMS`, `REPLICATED_DS`, `CLUSTER_LINK_WAN`, `ROLLING_UPGRADE`, `EXACT_SCHEMA_V2`, `COMPRESSED_SYNC`). The cluster computes the bitwise intersection across connected peers and strips unsupported `RlogEntry` variants or snapshot sections for down-level nodes.
3. **Compressed Sync**: When `COMPRESSED_SYNC` is negotiated and a serialized `RlogBatch` or `HelloAck` snapshot is `>= 256 B`, RelayX compresses it using pure-Rust `flate2` (fast zlib) with a strict `32 MiB` anti-zip-bomb decompression ceiling.

### 3.3 Sharded Per-Topic FIFO Data Plane

Every node pair maintains a control TCP/mTLS stream plus **`data_channels` parallel data channels** (default `4`, configurable `1..=16`) via `ShardedPeerPool`:

- **Per-Topic FIFO Without HOL Blocking**: `shard = fnv1a_hash(topic) % num_channels` guarantees strict ordering per topic while spreading traffic across parallel TCP streams.
- **Split QoS Lanes**:
  - **QoS 0 Best-Effort**: `ForwardBatch` (up to 256 messages/frame, 8,192 queue capacity, sheds under extreme saturation).
  - **QoS 1/2 Reliable**: `ForwardReliableBatch { channel_id, seq, msgs }` with cumulative `ForwardBatchAck` windowing (default `high_watermark = 4096`, `max_buffer = 65,536`, `window = 2048`), receiver-side sequence deduplication, and automatic in-flight requeue on connection drop.

### 3.4 Session Takeover, Shared Subscriptions, Cluster Links, Rebalance & Eviction

- **Two-Phase Session Takeover**: On connect, the accepting node claims `client_id` via Core OpenRaft (`RegisterClient`). If owned by another node, it issues a direct `TakeoverReq` RPC to the previous owner, which sends MQTT 5.0 `DISCONNECT(0x8E SessionTakenOver)`, tears down old routes, and returns the serialized `SessionTransfer` (subscriptions + offline queue).
- **7 Shared Subscription Dispatch Strategies** (`shared_dispatch_strategy`):
  `round_robin` (default), `round_robin_per_group`, `local` (local-first), `random`, `sticky` (per sender client ID, 65,536 cache cap), `hash_clientid` (alias `hash_client_id`), and `hash_topic`.
- **Multi-Cluster WAN Links**: Connects independent clusters over persistent WAN MQTT 5.0 sessions (`clean_start = false`) with `x-emqx-origin-cluster` / `x-emqx-cluster-hops` (default max 8 hops) loop prevention, exponential reconnect backoff (up to 30s), and a CRC32-verified disk spillover WAL (`LinkSpillBuffer`).
- **Auto Rebalance & Graceful Eviction**:
  - `RebalanceCoordinator` migrates sessions from overloaded donor nodes (triggered when both `conns - avg >= abs_conn_threshold` and `conns >= avg * rel_conn_threshold`) at controlled `conn_evict_rate` / `sess_evict_rate`.
  - `EvictionAgent` runs during `SIGTERM` graceful shutdown or manual drain, marking `/readyz` unready (`503`), sending MQTT 5.0 `DISCONNECT(0x9D ServerMoved)` with `ServerReference`, and migrating live sessions to peer Replicants via `EvictSessionReq`.
- **Peer Discovery & Inter-Node mTLS**: Supports `Manual`, `Static`, `DNS A`, and pure-Rust RFC 1035 / RFC 2782 `DNS SRV` discovery. Optional `[cluster.tls]` enforces mutual TLS across both control and sharded data channels.

---

## 4. Multi-Tier Durable Storage (`relayx-storage` & `relayx-cluster/src/replicated_ds`)

Setting `data_dir` opens the segmented log, timer store and session store. Other stores are configured independently. Default builds omit `fjall`.

| Directory / Store | Engine | Purpose & Format |
|---|---|---|
| `<data_dir>/wal-*.seg`, `stream-*.seg`, `state.snap.bin` | `SegmentedDurableStorage` | Retained messages, security users/ACLs/banned, SQL rules, routing extensions, and Durable Streams. 14-byte `EMQX` CRC32 binary frame header, background group-commit thread, background compactor, `Always` / `PeriodicMs(N)` / `OsBuffered` sync modes, disk quota & stream TTL eviction. |
| `<data_dir>/timers/` | `DurableTimerStore` | Crash-safe `$delayed/` timer persistence preserving full MQTT 5.0 properties. |
| `<data_dir>/sessions/` | `DurableSessionStore` | Persistent client session metadata, offline FIFO spill queues (default cap 10,000 msgs/client), and QoS 1/2 in-flight packets. |
| Caller-supplied path (`lsm` feature) | `LsmDurableStore` (`fjall 2`) | LZ4-compressed pure-Rust LSM-Tree with 8 partitions (`streams`, `time_index`, `timers`, `timer_ids`, `sessions`, `session_meta`, `inflight`, `meta`) enabling zero-RAM `O(log N + K)` disk range queries. |
| `cluster.raft_data_dir` | `RaftStorage` | Core node OpenRaft HardState, WAL, and Snapshots (`ORHS` / `ORWL` / `ORSN`). |
| `<multi_raft_ds_dir>/shard-XXXX` | `MultiRaftDsEngine` | 1–64 (default 16) local sharded OpenRaft + `fjall 2` keyspaces for parallel disk-backed stream writes and time/offset range scans. |
| Core OpenRaft State Machine | `ReplicatedDsStore` | Multi-node quorum-replicated durable storage embedded in Core Raft (16 logical shards + `BTreeSet<(ts_ms, seq)>` time index), transparently proxied from Replicants. |
| `file_transfer.root_dir` | `FileTransferManager` | `$file/` chunked staging (`staging/`) and SHA-256 verified artifacts (`completed/`). |

`ReplicatedDsStore` and `DsState` always compile with Core Raft for multi-node quorum replication. Two independent Cargo features pull in `fjall`.

- `lsm` exposes the standalone `LsmDurableStore` library API. Broker startup never opens it.
- `multi-raft-ds` provides local, single-node shards. Cluster startup opens them only with an explicit `cluster.multi_raft_ds_dir` and a positive `multi_raft_ds_shards` value.

### Online Backup & Restore

`StorageBackup` exports retained messages, built-in users, ACL rules, banned entries, SQL rules, and routing extensions into a JSON bundle sealed with a **canonical deterministic IEEE CRC32** (keys recursively sorted via `BTreeMap`, immune to hash-seed randomization). Restore validates integrity before atomically hydrating local state and replicating changes across the cluster.
