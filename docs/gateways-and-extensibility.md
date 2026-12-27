# Multi-Protocol Gateways, ExHook & WebAssembly Plugin Sandbox

> **Language**: **English** | [简体中文](zh-CN/gateways-and-extensibility.md) · [Documentation Hub](README.md)

RelayX bridges non-MQTT IoT, industrial, automotive, and messaging protocols onto its unified MQTT topic bus (`relayx-gateway`) and provides both out-of-process gRPC/HTTP hooks and an in-process `wasmtime 29` WebAssembly plugin sandbox (`relayx-exhook`).

---

## 1. Multi-Protocol IoT Gateways (`relayx-gateway`)

`GatewayManager` manages **11 protocol gateways** with unified lifecycle control (`/api/v5/gateways/{name}/{enable,disable,clients}`), decoupled `Weak<dyn GatewayBridge>` wiring (zero `Arc` cycles), and a shared **`UdpPeerGuard`** (default `500 pkt/s` per IP, burst `1,000`, `100,000` max sessions, `65,536` tracked IPs) protecting all UDP gateways against flood/DoS attacks.

### 1.1 Complete Gateway Matrix

| Gateway (`name`) | Default Port | Transport | Protocol / Standard | Default Mountpoint & Topic Mapping |
|---|---|---|---|---|
| **MQTT over QUIC** (`quic`) | `14567` | QUIC / UDP (`quinn 0.11`, TLS 1.3 `ring`) | MQTT 3.1.1 / 5.0 (ALPN `mqtt`, `mqttv5`, `mqttv3.1`) | Direct MQTT pass-through; multi-stream concurrent bidi streams; optional 0-RTT replay guard (`zero_rtt_qos0_only: true` restricts unconfirmed 0-RTT to QoS 0 non-retained publishes; default `false`). |
| **MQTT-SN** (`mqttsn`) | `1884` | UDP | MQTT-SN v1.2 (`0x01`) | Direct MQTT topics via dynamic `REGISTER` IDs, `predefined_topics`, and 2-byte short topics; supports QoS 0/1/2 and connectionless QoS -1 (`enable_qos3: true`). |
| **CoAP** (`coap`) | `5683` | UDP | RFC 7252 CoAP v1 + RFC 7641 Observe | URI `/ps/{topic}` or `/mqtt/{topic}`; `POST`/`PUT` → publish, `GET` + `Observe=0` → subscribe & notify, `GET` (no Observe) → fetch retained; auth via query params (`c`/`u`/`p`). |
| **OMA LwM2M** (`lwm2m`) | `5684` | UDP (CoAP) | OMA LwM2M 1.0 / 1.1 | `lwm2m/{ep}/up/{register,update,deregister,resp,notify}` and downlink `lwm2m/{ep}/dn/#` (`read`, `write`, `execute`, `delete`, `observe`, `cancel-observe`, `discover`); handles NAT peer rebinding. |
| **STOMP** (`stomp`) | `61613` | TCP | STOMP 1.2 | Direct destination ↔ MQTT topic mapping; supports `SEND`, `SUBSCRIBE`, `UNSUBSCRIBE`, `ACK`/`NACK`, `RECEIPT`, and buffered transactions (`BEGIN`/`COMMIT`/`ABORT`, up to 16 active / 1,024 msgs). |
| **JT/T 808** (`jt808`) | `6207` | TCP | JT/T 808-2013 (6B BCD) & 2019 (10B BCD) | Uplink JSON `jt808/{phone}/up/{msg_id:04x}` (decodes `0x0100` registration, `0x0200` GPS location + extra TLVs); downlink binary `jt808/{phone}/dn/#`. |
| **GB/T 32960.3** (`gbt32960`) | `7329` | TCP | GB/T 32960.3-2016 NEV | `gbt32960/{vin}/up/{slug}` (strict 17-char VIN validation, auto-decodes unencrypted `0x02`/`0x03` telemetry: Vehicle, DriveMotor, Location, Extremum, Alarm); downlink `gbt32960/{vin}/dn/#`. |
| **ExProto** (`exproto`) | `7993` | TCP or UDP | Custom binary via HTTP/JSON or HTTP/2 gRPC | Delegates `OnSocketCreated`, `OnReceivedBytes`, `OnReceivedMessages`, `OnSocketClosed` to external handler (`http_json` or `/emqx.exproto.v1.ConnectionHandler/*` `grpc_compat`). |
| **OCPP** (`ocpp`) | `33033` | WebSocket / TCP | OCPP 1.6J (`ocpp1.6`) & 2.0.1 (`ocpp2.0.1`) | Upgrade `/ocpp/{cp_id}` with optional HTTP Basic Auth; uplink `ocpp/cp/{cp_id}/up/{action}` & `.../up/reply`; downlink `ocpp/cp/{cp_id}/dn/{action}` & `.../dn/reply/{unique_id}` with non-blocking async CSMS reply correlation (`csms_reply_timeout_ms`) + protocol-aware default replies. |
| **NATS** (`nats`) | `4222` | TCP | NATS Server (`proto: 1`) | `CONNECT`, `PUB`, `HPUB`, `SUB`, `UNSUB` (with `max_msgs`), `PING`/`PONG`; bidirectional subject translation (`.`/`*`/`>` ↔ `/`/`+`/`#`). |
| **NB-IoT PSK** (`psk`) | `8884` | TCP | Binary challenge-binder using RFC 8446 HKDF-SHA256 PSK binders | Lightweight TCP challenge-binder framing (32B CSPRNG nonce + RFC 8446 external PSK binder verified in constant time against `PskStore`, up to 100,000 keys with live CSV/JSON reload via `/api/v5/psk`); topics prefixed with `psk/`. |

### 1.2 Proxy Protocol v1/v2, A2A Agent Registry & External Subscriptions

- **Proxy Protocol v1 & v2** (`relayx-gateway/src/proxy_proto/`): Full streaming parser & encoder (`TCP4`, `TCP6`, `UNKNOWN`, v2 `LOCAL`/`PROXY`, `AF_INET`/`AF_INET6`/`AF_UNIX`, TLVs, coalesced byte preservation), integrated into `relayx-core` TCP/TLS/WS/WSS listeners via `proxy_protocol = true`.
- **A2A Agent Registry (`$a2a/v1/`, `/api/v5/a2a/*`)**: Registers and discovers up to 50,000 AI/IoT `AgentCard`s with skills, TTL heartbeats, and canonical topics (`$a2a/v1/{cards,agents,presence,rpc}/{ns}/{id}/...`).
- **External Subscriptions (`ExtSub`, `/api/v5/extsub/*`)**: Ingests topics from external `mqtt`, `kafka`, `rabbitmq`, or `nats` brokers into local topics with SHA-256 sliding-window message deduplication (60s / 4,096 capacity).

---

## 2. ExHook External Hook Engine (`relayx-exhook`)

ExHook intercepts **14 broker lifecycle points** across priority-ordered local hooks and remote servers (`has_hook()` single atomic bitmask check ~1 ns when idle):

| # | Hook Point | gRPC Method | Topic Filter |
|---:|---|---|:---:|
| 0–3 | `client.connect`, `client.connack`, `client.connected`, `client.disconnected` | `OnClientConnect` .. `OnClientDisconnected` | No |
| 4–5 | `client.authenticate`, `client.authorize` | `OnClientAuthenticate`, `OnClientAuthorize` | `authorize` only |
| 6–9 | `session.created`, `session.subscribed`, `session.unsubscribed`, `session.terminated` | `OnSessionCreated` .. `OnSessionTerminated` | `subscribed`/`unsubscribed` |
| 10–13 | `message.publish`, `message.delivered`, `message.acked`, `message.dropped` | `OnMessagePublish` .. `OnMessageDropped` | **Yes** |

### Transport, Circuit Breaker & `failed_action`

- **Transports**:
  - `http_json` (default): `reqwest` (`rustls` + `ring`) `POST {url}/v1/hooks/{hook.as_str()}` (4 MiB body cap).
  - `grpc_compat` (alias `grpc`): Native HTTP/2 multiplexed `tonic 0.12` + zero-`protoc` `prost 0.13` unary RPCs to `/emqx.exhook.v2.HookProvider/{OnProviderLoaded, OnProviderUnloaded, On...}`.
- **TLS Behavior**: Supports server TLS verification with system/webpki roots or custom `ca_cert_path` / `ca_cert_pem`. *(Note: `ExHookTlsConfig` validates the remote server certificate and does not configure client mTLS certificates; `insecure_skip_verify` is permitted only for `http_json` and explicitly rejected for `grpc_compat`.)*
- **Resilience**: Per-server `CircuitBreaker` (`failure_threshold: 5`, `reset_timeout_ms: 30,000`, `half_open_max_probes: 1`) and `failed_action`:
  - `deny` (default): denies `client.authenticate` / `client.authorize` and drops `message.publish` on RPC error, timeout, or open circuit.
  - `ignore`: continues hook chain without failing the operation.
- **Chaining & Reordering**: Hooks return `IGNORE`, `CONTINUE` (mutating bool/message/props), or `STOP_AND_RETURN` (short-circuiting remaining hooks). Servers reorder live via `POST /api/v5/exhook/{name}/move` (`front`, `rear`, `before:<target>`, `after:<target>`).

---

## 3. WebAssembly Plugin Sandbox (`PluginManager` + `wasmtime 29`)

RelayX executes untrusted user plugins **in-process** with strict deterministic isolation via `wasmtime 29` (Cranelift JIT + pooling allocator) alongside declarative `SandboxScript` plugins.

### 3.1 Security Isolation & Resource Quotas

- **Zero Capabilities**: Zero `unsafe`, **zero WASI**, zero filesystem, zero network, zero clock/syscall access. `validate_module_imports` rejects any import outside the 18 whitelisted `"env"` host functions.
- **Supported Inputs**: WebAssembly Text (`.wat`) or base64/raw compiled binary (`.wasm` with `\0asm` magic), max source size `2 MiB`.
- **Fuel Metering**: Per-invocation fuel budget (`manifest.max_fuel`, default `10,000`); host functions also charge `(bytes / 256).max(1)` fuel. Exhausting fuel traps cleanly (`Trap::OutOfFuel`), increments `fuel_exhausted`, and fails open (`HookOutcome::Ignore`).
- **Memory & Pooling**: Process-wide pooling allocator (`128` core instances / memories, `16 MiB` reservation, automatic fallback to `OnDemand` if OS virtual memory limits reject pooling), linear memory capped at `4 MiB` default (`16 MiB` hard max), output payload cap `1 MiB`.
- **Per-Plugin KV Store**: Bounded `DashMap<String, Vec<u8>>` (`1,024` keys default / `100,000` max, `4 KiB` value default / `1 MiB` max).

### 3.2 Guest ABI & 18 `"env"` Host Functions

A WASM plugin exports `on_hook` as `(i32) -> i32` (receiving `hook as i32`, `0..=13`), `() -> i32`, or `() -> ()` (plus `"memory"` when calling buffer host functions).

- **Return Codes**: `0` = continue/ignore, `1` = `allow`, `2` = `deny`, `3` = `drop_message`, `4` = `stop_chain`.
- **Context Readers** (`dst_cap == 0` queries length): `get_topic`, `get_client_id`, `get_username`, `get_peerhost`, `get_payload`, `get_header`, `topic_matches`.
- **Persistent Plugin KV**: `kv_get`, `kv_set`, `kv_incr` (saturating 64-bit counter).
- **Decisions**: `allow`, `deny`, `drop_message`, `stop_chain`.
- **Mutations**: `rewrite_topic`, `prefix_topic`, `set_payload`, `add_prop`.

### 3.3 Minimal `.wat` Plugin Example & Lifecycle API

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

Install, start, stop, or **hot-reload** plugins live via `POST /api/v5/plugins/vm`, `PUT /api/v5/plugins/{name}/{start,stop,reload}`, or the Dashboard **Enterprise Ops → Plugins** view.
