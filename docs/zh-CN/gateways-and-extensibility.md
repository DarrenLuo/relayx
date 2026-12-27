# 多协议物联网网关、ExHook 与 WebAssembly 插件沙箱

> **语言**: [English](../gateways-and-extensibility.md) | **简体中文** · [文档导航中心](../README.md)

RelayX 通过 `relayx-gateway` 将非 MQTT 物联网、车联网、充电桩与消息协议统一接入 MQTT 主题总线，并通过 `relayx-exhook` 提供跨语言进程外钩子（gRPC/HTTP）与进程内 `wasmtime 29` WebAssembly 安全插件沙箱。

---

## 1. 多协议物联网接入网关（`relayx-gateway`）

`GatewayManager` 统一管理 **11 种协议网关**（支持通过 `/api/v5/gateways/{name}/{enable,disable,clients}` 在线启停与查看会话），采用 `Weak<dyn GatewayBridge>` 避免 `Arc` 循环引用，并为所有 UDP 网关内置共享 **`UdpPeerGuard`** 洪泛防护（默认单 IP `500 pkt/s`、突发 `1,000`、总会话上限 `100,000`、追踪 IP 上限 `65,536`）。

### 1.1 11 种协议网关全表

| 网关名称（`name`） | 默认端口 | 传输层 | 协议 / 标准 | 默认挂载点与核心能力 |
|---|---|---|---|---|
| **MQTT over QUIC** (`quic`) | `14567` | QUIC / UDP (`quinn 0.11`, TLS 1.3 `ring`) | MQTT 3.1.1 / 5.0（ALPN `mqtt`、`mqttv5`、`mqttv3.1`） | 主题直通、多双向流并发复用；支持可选 0-RTT 重放防护（开启 `zero_rtt_qos0_only = true` 后在握手确认前仅放行 QoS 0 非保留发布，默认 `false`）。 |
| **MQTT-SN** (`mqttsn`) | `1884` | UDP | MQTT-SN v1.2 (`0x01`) | 支持动态 `REGISTER` 主题 ID、预定义主题与 2 字节短主题，支持 QoS 0/1/2 与免连接 QoS -1（`enable_qos3 = true`）。 |
| **CoAP** (`coap`) | `5683` | UDP | RFC 7252 CoAP v1 + RFC 7641 Observe | URI `/ps/{topic}` 或 `/mqtt/{topic}`；`POST`/`PUT` 发布、`GET` + `Observe=0` 订阅与通知、无 Observe `GET` 拉取保留消息；查询参数传 `c`/`u`/`p` 鉴权。 |
| **OMA LwM2M** (`lwm2m`) | `5684` | UDP (CoAP) | OMA LwM2M 1.0 / 1.1 | 上行 `lwm2m/{ep}/up/{register,update,deregister,resp,notify}`，下行 `lwm2m/{ep}/dn/#`（支持 `read`/`write`/`execute`/`delete`/`observe`/`cancel-observe`/`discover`），支持 NAT 地址重绑定。 |
| **STOMP** (`stomp`) | `61613` | TCP | STOMP 1.2 | `destination` 直接映射 MQTT 主题；支持 `SEND`、`SUBSCRIBE`、`UNSUBSCRIBE`、`ACK`/`NACK`、`RECEIPT` 以及缓冲事务（`BEGIN`/`COMMIT`/`ABORT`，最多 16 活跃事务 / 1,024 条消息）。 |
| **JT/T 808** (`jt808`) | `6207` | TCP | JT/T 808-2013（6B BCD）与 2019（10B BCD） | 上行 JSON `jt808/{phone}/up/{msg_id:04x}`（自动解析 `0x0100` 注册、`0x0200` 位置汇报及扩展 TLV）；下行二进制 `jt808/{phone}/dn/#`。 |
| **GB/T 32960.3** (`gbt32960`) | `7329` | TCP | GB/T 32960.3-2016 新能源国标 | 上行 `gbt32960/{vin}/up/{slug}`（严格 17 位 VIN 校验，自动解码未加密 `0x02`/`0x03` 整车/驱动电机/定位/极值/报警 JSON 遥测）；下行 `gbt32960/{vin}/dn/#`。 |
| **ExProto** (`exproto`) | `7993` | TCP 或 UDP | 自定义二进制协议（HTTP/JSON 或 HTTP/2 gRPC） | 将 `OnSocketCreated`、`OnReceivedBytes`、`OnReceivedMessages`、`OnSocketClosed` 转发至外部协议处理器（`http_json` 或 `/emqx.exproto.v1.ConnectionHandler/*` `grpc_compat`）。 |
| **OCPP** (`ocpp`) | `33033` | WebSocket / TCP | OCPP 1.6J (`ocpp1.6`) & 2.0.1 (`ocpp2.0.1`) | 握手路径 `/ocpp/{cp_id}`（支持 HTTP Basic 认证）；上行 `ocpp/cp/{cp_id}/up/{action}` 与 `.../up/reply`；下行 `ocpp/cp/{cp_id}/dn/{action}` 与 `.../dn/reply/{unique_id}`，支持非阻塞异步 CSMS 响应关联（`csms_reply_timeout_ms`）及按协议版本自动应答。 |
| **NATS** (`nats`) | `4222` | TCP | NATS 服务端协议 (`proto: 1`) | 支持 `CONNECT`、`PUB`、`HPUB`、`SUB`、`UNSUB`（含 `max_msgs`）、`PING`/`PONG`；自动双向转换主题（`.`/`*`/`>` ↔ `/`/`+`/`#`）。 |
| **NB-IoT PSK** (`psk`) | `8884` | TCP | 基于 RFC 8446 HKDF-SHA256 PSK 绑定器的二进制挑战帧 | 轻量级 TCP 挑战-绑定器协议（32B 随机 Nonce + RFC 8446 外部 PSK 绑定器恒定时间校验，`PskStore` 最多 100,000 密钥，支持 `/api/v5/psk` 热重载）；主题前缀 `psk/`。 |

### 1.2 Proxy Protocol v1/v2、A2A 智能体注册表与外部订阅

- **Proxy Protocol v1 & v2**（`relayx-gateway/src/proxy_proto/`）：完整流式编解码（支持 `TCP4`/`TCP6`/`UNKNOWN`、v2 `LOCAL`/`PROXY`、`AF_INET`/`AF_INET6`/`AF_UNIX`、TLV 与粘包保留），在 `relayx-core` TCP/TLS/WS/WSS 监听器上通过 `proxy_protocol = true` 启用。
- **A2A 智能体注册表（`$a2a/v1/`，`/api/v5/a2a/*`）**：支持最多 50,000 个 AI/IoT `AgentCard` 的注册、技能发现、心跳续期以及标准主题路由（`$a2a/v1/{cards,agents,presence,rpc}/{ns}/{id}/...`）。
- **外部订阅（`ExtSub`，`/api/v5/extsub/*`）**：从外部 `mqtt`、`kafka`、`rabbitmq` 或 `nats` 接入主题到本地总线，内置 SHA-256 滑动窗口消息去重（默认 60s / 4,096 容量）。

---

## 2. ExHook 外部钩子引擎（`relayx-exhook`）

ExHook 覆盖全部 **14 个 Broker 生命周期钩子点**，统一按优先级排序编排本地与远程钩子（空载时单次原子位掩码检测 `has_hook()` 耗时约 1 ns）：

| 序号 | 钩子名称 | gRPC 方法 | 支持主题过滤 |
|---:|---|---|:---:|
| 0–3 | `client.connect`、`client.connack`、`client.connected`、`client.disconnected` | `OnClientConnect` .. `OnClientDisconnected` | 否 |
| 4–5 | `client.authenticate`、`client.authorize` | `OnClientAuthenticate`、`OnClientAuthorize` | 仅 `authorize` |
| 6–9 | `session.created`、`session.subscribed`、`session.unsubscribed`、`session.terminated` | `OnSessionCreated` .. `OnSessionTerminated` | `subscribed`/`unsubscribed` |
| 10–13 | `message.publish`、`message.delivered`、`message.acked`、`message.dropped` | `OnMessagePublish` .. `OnMessageDropped` | **是** |

### 传输协议、熔断器与 `failed_action`

- **传输协议**：
  - `http_json`（默认）：`reqwest` (`rustls` + `ring`) 向 `{url}/v1/hooks/{hook.as_str()}` 发送 JSON POST（响应上限 4 MiB）。
  - `grpc_compat`（别名 `grpc`）：原生 HTTP/2 多路复用 `tonic 0.12` + 零 `protoc` `prost 0.13` 调用 `/emqx.exhook.v2.HookProvider/{OnProviderLoaded, OnProviderUnloaded, On...}`。
- **TLS 说明**：支持通过系统根证书或自定义 `ca_cert_path` / `ca_cert_pem` 验证远程服务端证书。*（注：`ExHookTlsConfig` 仅验证服务端证书，不配置客户端 mTLS 证书；`insecure_skip_verify` 仅对 `http_json` 生效，在 `grpc_compat` 下会被显式拒绝。）*
- **高可用与降级**：每个远程 ExHook 服务配备独立 `CircuitBreaker`（5 次失败熔断 / 30s 恢复）与 `failed_action`：
  - `deny`（默认）：RPC 异常、超时或熔断开路时，拒绝 `client.authenticate` / `client.authorize` 并丢弃 `message.publish`。
  - `ignore`：跳过失败服务继续执行后续钩子链。
- **链式编排与排序**：钩子可返回 `IGNORE`、`CONTINUE`（修改布尔结果/消息/属性）或 `STOP_AND_RETURN`（立即短路）；支持通过 `POST /api/v5/exhook/{name}/move` 动态调整顺序（`front`、`rear`、`before:<target>`、`after:<target>`）。

---

## 3. WebAssembly 插件沙箱（`PluginManager` + `wasmtime 29`）

RelayX 除声明式 `SandboxScript` 插件外，还内置基于 `wasmtime 29`（Cranelift JIT + 池化分配器）的进程内 WebAssembly 沙箱。

### 3.1 安全隔离与资源配额

- **严格零权限**：零 `unsafe`、**零 WASI**、零文件系统、零网络与系统调用权限。安装阶段通过 `validate_module_imports` 拒绝除 18 个白名单 `"env"` 宿主函数外的任何导入。
- **支持格式**：WebAssembly 文本格式（`.wat`）或 Base64/原始二进制模块（`.wasm`，校验 `\0asm` 魔数），源码上限 `2 MiB`。
- **燃料计量（Fuel Metering）**：每次调用受 `manifest.max_fuel`（默认 `10,000`）约束，宿主函数亦按 `(bytes / 256).max(1)` 扣减燃料；耗尽触发 `Trap::OutOfFuel`，记录 `fuel_exhausted` 并安全放行（`HookOutcome::Ignore`）。
- **内存与池化分配**：进程级池化分配器（`128` 核心实例/内存槽、`16 MiB` 预留，OS 虚拟内存受限时自动优雅回退至 `OnDemand`），线性内存默认上限 `4 MiB`（硬上限 `16 MiB`），输出载荷上限 `1 MiB`。
- **插件私有 KV 存储**：每插件独立有界 `DashMap<String, Vec<u8>>`（默认 `1,024` 键 / 硬上限 `100,000`，单值默认 `4 KiB` / 硬上限 `1 MiB`）。

### 3.2 Guest ABI 与 18 个 `"env"` 宿主函数

WASM 模块需导出 `on_hook`，签名支持 `(i32) -> i32`（传入 `hook as i32`，`0..=13`）、`() -> i32` 或 `() -> ()`（调用读写缓冲宿主函数时需同时导出 `"memory"`）。

- **返回值语义**：`0` = 继续/忽略、`1` = `allow`、`2` = `deny`、`3` = `drop_message`、`4` = `stop_chain`。
- **上下文读取**（传 `dst_cap == 0` 可查询字节长度）：`get_topic`、`get_client_id`、`get_username`、`get_peerhost`、`get_payload`、`get_header`、`topic_matches`。
- **插件持久 KV**：`kv_get`、`kv_set`、`kv_incr`（饱和 64 位原子计数）。
- **控制决策**：`allow`、`deny`、`drop_message`、`stop_chain`。
- **消息变更**：`rewrite_topic`、`prefix_topic`、`set_payload`、`add_prop`。

### 3.3 最小 `.wat` 插件示例与热重载管理

```wat
(module
  (import "env" "get_topic" (func $get_topic (param i32 i32) (result i32)))
  (import "env" "topic_matches" (func $topic_matches (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 256) "blocked/#")
  (func (export "on_hook") (param $hook i32) (result i32)
    (local $len i32)
    (local.set $len (call $get_topic (i32.const 0) (i32.const 256)))
    (if (i32.eq (call $topic_matches (i32.const 0) (local.get $len) (i32.const 256) (i32.const 9)) (i32.const 1))
      (then (return (i32.const 3)))) ;; 3 = drop_message
    (i32.const 0)))
```

可通过 `POST /api/v5/plugins/vm`、`PUT /api/v5/plugins/{name}/{start,stop,reload}` 或 Dashboard 的 **企业运维 → 插件管理** 页面在线上传、启停与**热重载**插件。
