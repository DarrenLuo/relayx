# SQL Rule Engine, Data Pipelines & Enterprise Data Bridges

> **Language**: **English** | [简体中文](zh-CN/rule-engine-and-bridges.md) · [Documentation Hub](README.md)

RelayX includes a complete real-time data processing stack (`relayx-rule-engine` and `relayx-bridges`) supporting EMQX-compatible SQL, binary Protobuf/Avro/JSON Schema Registry & Confluent wire decoding, topic-level validation & transformation pipelines, OpenAI-compatible AI completion actions, 24+ enterprise data connectors, and out-of-process gRPC connector plugins.

---

## 1. EMQX-Compatible SQL Rule Engine (`relayx-rule-engine`)

### 1.1 SQL Grammar & Clauses

Built on `sqlparser 0.55` with an EMQX token preprocessor (`=~` MQTT topic match, `==`, `!`, trailing `;` normalization; safety bounds: `MAX_SQL_RECURSION = 64`, `MAX_FOREACH_DEPTH = 8`, `MAX_FOREACH_RESULTS = 10,000`):

```sql
-- Standard SELECT with MQTT wildcard topic filter & JSON path extraction
SELECT
  clientid,
  topic,
  payload.temp AS temperature,
  now_timestamp('ms') AS ts
FROM "sensors/+/telemetry", "devices/#"
WHERE payload.temp > 80 AND topic =~ 'sensors/factory-a/+'

-- Single & Nested FOREACH ... DO ... INCASE array/object unnesting
FOREACH payload.readings AS reading
DO
  clientid,
  reading.sensor_id AS sid,
  reading.value AS val
INCASE reading.value >= 100
FROM "batch/telemetry/#"
WHERE is_array(payload.readings)
```

Supported expressions: `*`, `AS`, dotted & bracket paths (`arr[0]`, `arr[-1]`, `obj['k']`), `AND`/`OR`/`NOT`, arithmetic (`+ - * / %`), comparisons, `=~`, `IS [NOT] NULL`, `[NOT] IN (...)`, `[NOT] LIKE` (non-backtracking DP matcher), and `CASE WHEN ... THEN ... ELSE ... END`.

### 1.2 Built-In SQL Functions (71 Functions / 76 Names with Aliases)

| Category | Functions |
|---|---|
| **Encoding & Crypto (6)** | `json_decode`, `json_encode`, `base64_encode`, `base64_decode`, `md5`, `sha256` |
| **String (23 + 4 aliases)** | `lower` (`lowercase`), `upper` (`uppercase`), `concat`, `split`, `substr`, `trim`, `ltrim`, `rtrim`, `strlen` (`length`), `replace`, `regex_match`, `regex_replace`, `regex_extract`, `join`, `contains`, `starts_with`, `ends_with`, `find` (`str_index`), `reverse`, `pad`, `sprintf`, `url_encode`, `url_decode` |
| **Math & Casting (16)** | `coalesce`, `abs`, `ceil`, `floor`, `round`, `pow`, `sqrt`, `log`, `log10`, `min`, `max`, `clamp`, `str`, `int`, `float`, `bool` |
| **Date / Time (3)** | `now_timestamp` (`s`/`ms`/`us`/`ns`), `date_to_unix_ts`, `unix_ts_to_rfc3339` |
| **Binary / Hex / Bits (4 + 1 alias)** | `bin2hex`, `bin2hexstr`, `hex2bin` (`hexstr2bin`), `subbits` (1-based offset, `integer`/`float`/`bits`, `signed`/`unsigned`, `big`/`little` endian) |
| **Context, Map, JSONPath & Types (15)** | `topic`, `nth`, `map_get`, `map_put`, `map_remove`, `map_keys`, `map_values`, `json_path`, `is_null`, `is_not_null`, `is_str`, `is_num`, `is_bool`, `is_map`, `is_array` |
| **Array Collections (4)** | `array_concat`, `array_distinct`, `array_slice`, `array_flatten` |

### 1.3 Lifecycle Event Topics (`$events/*`)

Rules can trigger on MQTT publish topics or any of **7 lifecycle event topics**:
`$events/client_connected`, `$events/client_disconnected`, `$events/session_subscribed`, `$events/session_unsubscribed`, `$events/message_delivered`, `$events/message_acked`, `$events/message_dropped`.

### 1.4 Rule Actions (`RuleAction`)

| `type` | Description |
|---|---|
| `republish` | Republishes onto a templated MQTT `topic` with configurable `qos`, `retain`, and optional `payload_template`. |
| `webhook` | Asynchronous HTTP `POST` JSON request with templated `url` and `headers` (5s timeout). |
| `bridge` | Dispatches to a named Data Bridge or Connector Action (`name` / `bridge_id`, optional `payload_template`). |
| `aicompletion` (alias `ai_completion`) | Calls an **OpenAI-compatible Chat Completions HTTP API** (`https://api.openai.com/v1/chat/completions` by default — works with OpenAI, Ollama, vLLM, Qwen, DeepSeek, etc.), protected by a `CircuitBreaker` (5 failures / 30s reset) and 512 KiB response cap, optionally republishing the completion to `output_topic`. |
| `console` | Emits structured `tracing::info!` output for rule debugging. |

Test any rule dry-run without persisting via `POST /api/v5/rule_test` or the Dashboard SQL Rule Studio.

---

## 2. Schema Registry, Validation & Message Transform Pipelines

### 2.1 Schema Registry (`/api/v5/schemas`) & Confluent Wire Format

- **`json`**: Draft-07 & Draft-2020-12 JSON Schema validator (`$ref`, `format`, numeric/string/array/object keywords, `allOf`/`anyOf`/`oneOf`/`not`, `if`/`then`/`else`).
- **`protobuf`**: Pure-Rust `.proto` compiler via `protox 0.7` (zero `protoc`) + `prost-reflect 0.14` dynamic binary decoding/validation (16 MiB cap, depth 32, rejects unknown fields).
- **`avro`**: Pure-Rust `apache-avro 0.17` record parser, preflight bounds checker, and binary datum → JSON decoder.
- **Confluent Schema Registry**: `ConfluentSchemaRegistryClient` fetches schemas via `/schemas/ids/{id}` and `/subjects/{subject}/versions/latest` with TTL caching and decodes 5-byte Confluent wire envelopes (`0x00` + `u32 BE schema_id` + Protobuf zigzag message index prefix).

### 2.2 Topic-Level Schema Validation (`/api/v5/schema_validation`)

Executes pre-routing checks (`schema`, `inline_json_schema`, or `sql` expression) with strategy `all_pass` or `any_pass` and failure action `drop`, `disconnect` (MQTT 5.0 `0x99 PayloadFormatInvalid`), or `ignore`. Supports ordered execution (`reorder` / `move`) and live dry-run testing (`POST /api/v5/schema_validation/test`).

### 2.3 Message Transformation Pipelines (`/api/v5/message_transformation`)

Executes ordered pre-routing transforms with **19 operations** (`op`):
`decode_json`, `decode_schema`, `decode_protobuf`, `decode_avro`, `encode_json`, `set_json_field` (`set_field`), `copy_field`, `remove_json_field` (`drop_field`), `rename_json_field` (`rename_field`), `set_payload`, `base64_encode_payload`, `base64_decode_payload`, `rewrite_topic` (`set_topic`), `set_qos`, `set_retain`, `set_content_type`, `set_user_property` (`set_user_prop`), `remove_user_property`, `sql_select`.

---

## 3. Enterprise Data Bridges & 3-Layer Connectors (`relayx-bridges`)

RelayX supports both direct bridges (`/api/v5/bridges`, **28 `BridgeConfig` `type` strings**) and the EMQX v5 **3-Layer Resource Model** (`Connector -> Action / Source` via `/api/v5/connectors`, `/api/v5/actions`, `/api/v5/sources` across **24 `ConnectorKind` types** with referential integrity and live protocol `probe`).

### 3.1 Complete Connector & Bridge Catalog

| `BridgeConfig` `type` | `ConnectorKind` | Direction | Protocol, Pure-Rust Crate & Key Features |
|---|---|---|---|
| `webhook` | `webhook` | Sink | HTTP/HTTPS (`reqwest`), templated URL/headers/body, single or `batch_json_array`, OAuth 2.0. |
| `mqtt` | `mqtt` | Sink + Source | MQTT 3.1.1 & 5.0 (`rumqttc 0.25` + `rustls`), QoS 0/1/2, egress templates + `ingress_subscriptions`. |
| `kafka` / `kafka_source` | `kafka` | Sink + Source | Native Kafka wire (`kafka-protocol 0.15` + `crc32c`): Produce v3 + Metadata v1 leader routing, Snappy, Fetch v4 + full Consumer Group (`JoinGroup`/`SyncGroup`/`OffsetCommit`), TLS/mTLS, SASL PLAIN & SCRAM-SHA-256. |
| `rabbitmq` / `rabbitmq_source` | `rabbitmq` | Sink + Source | AMQP 0-9-1 (`amqprs 2.1`), Publisher Confirms, `Basic.Qos` + manual `Basic.Ack` consumer, TLS/mTLS. |
| `timescaledb` | `postgres` (`timescaledb`) | Sink | PostgreSQL Wire v3 (`tokio-postgres 0.7` + `tokio-postgres-rustls`, prepared `$1..$N`, SCRAM-SHA-256, `disable`/`prefer`/`require` SSL) plus `postgrest` and `http_sql` modes. |
| `mysql` | `mysql` | Sink | MySQL 4.1 binary prepared statements (`mysql_async 0.35`, `rustls-tls` + `ring`). |
| `mongodb` | `mongodb` | Sink | MongoDB wire (`mongodb 3.10` + `rustls-tls`), `insert_many` BSON batching, `mongodb+srv://`. |
| `redis` | `redis` | Sink | Redis RESP2/RESP3 (`redis 0.29`), pipelined batches, TCP & `rediss://`, commands `set`/`publish`/`lpush`/`rpush`/`hset`/`sadd`/`raw`. |
| `nats` | `nats` | Sink | NATS `PUB`/`HPUB` (`async-nats 0.38` + `ring`), TLS/mTLS, token or user/pass, `/` → `.` mapping. |
| `clickhouse` | `clickhouse` | Sink | ClickHouse HTTP `INSERT ... FORMAT JSONEachRow`. |
| `influxdb` | `influxdb` | Sink | InfluxDB v1 (`/write`) and v2 (`/api/v2/write`) Line Protocol (`ns`/`us`/`ms`/`s`), OAuth 2.0. |
| `tdengine` | `tdengine` | Sink | TDengine taosAdapter HTTP `sql` (incl. `USING <super_table> TAGS`) and `schemaless` Line Protocol. |
| `elasticsearch` | `elasticsearch` | Sink | Elasticsearch / OpenSearch `_bulk` NDJSON (`index`/`create`, Basic/API-Key/Bearer auth, ingest `pipeline`). |
| `s3` / `s3_aggregator` | `s3` | Sink | AWS S3 / MinIO `PutObject` with pure-Rust AWS SigV4 + STS session token; `s3_aggregator` batches by `max_records` (1,000), `max_bytes` (4 MiB), or `flush_interval_ms` (5,000 ms) into `ndjson` or `csv`. |
| `doris` | `doris` | Sink | Apache Doris HTTP Stream Load (`_stream_load`, JSON-lines). |
| `greptimedb` | `greptimedb` | Sink | GreptimeDB HTTP `influx_line` or `sql`, Basic/Bearer/OAuth 2.0. |
| `iotdb` | `iotdb` | Sink | Apache IoTDB REST v2 `insertTablet` (aligned/unaligned typed tablets grouped by device). |
| `kinesis` | `kinesis` | Sink | AWS Kinesis `PutRecords` (up to 500/req) with pure-Rust AWS SigV4. |
| `dynamodb` | `dynamodb` | Sink | AWS DynamoDB `batch_write_item` (25/req) or `put_item` with typed JSON → `AttributeValue` & SigV4. |
| `gcp_pubsub` | `gcp_pubsub` | Sink | Google Cloud Pub/Sub REST `:publish` with OAuth 2.0 `client_credentials` / Bearer & `ordering_key`. |
| `azure_event_hubs` | `azure_event_hubs` | Sink | Azure Event Hubs REST `/messages` with HMAC-SHA256 SAS token, Entra ID OAuth 2.0, or Bearer. |
| `pulsar` | `pulsar` | Sink | Apache Pulsar Producer over WebSocket (`tokio-tungstenite` + `rustls`) or REST HTTP + OAuth 2.0. |
| `rocketmq` | `rocketmq` | Sink | Apache RocketMQ 5.x Proxy over native HTTP/2 `tonic`/`prost` gRPC (`SendMessage`) or HTTP fallback + ACL. |
| `grpc_plugin` / `grpc_plugin_source` | `grpc_plugin` | Sink + Source | Out-of-process gRPC plugin (`relayx.connector.v1.ConnectorPlugin`). |

### 3.2 Buffering, Circuit Breaker, Live Probe & OAuth 2.0

- **`HybridBuffer`**: Combines an in-memory ring (default `10,000` items) with optional 4 MiB segmented disk spillover files (`disk_dir`, default `64 MiB` cap), configurable `drop_oldest` / `drop_newest` overflow policy, FIFO recovery on restart, and `requeue_front` on batch failure.
- **Batching & Retries**: Default `batch_size = 100`, `batch_time_ms = 50`, `max_retries = 3` with exponential backoff (`200 ms * 2^attempt`, capped at `10,000 ms`).
- **Circuit Breaker**: Lock-free `CircuitBreaker` (`failure_threshold = 5`, `reset_timeout_ms = 30,000`, `half_open_max_probes = 1`) with cancellation-safe RAII `HalfOpenProbeGuard`.
- **Live Protocol Probes**: `POST /api/v5/connectors/{name}/probe` runs real protocol health checks (e.g. Redis `PING`, PG `SELECT 1`, MySQL `PING`, Kafka `ApiVersions`, MongoDB `{ping: 1}`, AWS `DescribeTable`/`DescribeStreamSummary`, gRPC `Probe`).
- **OAuth 2.0 Client Credentials**: Single-flight token refresh with proactive 60s margin across `webhook`, `influxdb`, `postgres`, `greptimedb`, `gcp_pubsub`, `azure_event_hubs`, and `pulsar`.

---

## 4. External gRPC Connector Plugin SDK (`proto/relayx_connector_plugin.proto`)

Extend RelayX with custom enterprise connectors (e.g. Oracle, Dameng, SQL Server, SAP, internal APIs) in **Go, Java, Python, Rust, or any gRPC language** without recompiling RelayX.

Service `relayx.connector.v1.ConnectorPlugin` defines **6 RPCs**:
1. `Describe` — returns `plugin_id`, `display_name`, `version`, `capabilities` (`SINK`, `SOURCE`, `AUTHN`, `AUTHZ`), and a Draft-07 `config_schema_json` dynamically rendered as a native form in the RelayX Dashboard.
2. `Probe` — live downstream connectivity and credential verification.
3. `SendBatch` — outbound MQTT → external system batched delivery.
4. `Subscribe` — server-streaming inbound external system → MQTT source.
5. `Authenticate` — MQTT client authentication hook (`IGNORE` / `ALLOW` / `DENY` + `is_superuser`).
6. `Authorize` — MQTT publish/subscribe authorization hook.

### Running the Built-In Reference Demo Plugin

```bash
# Terminal 1: Start the reference HTTP/2 gRPC plugin (implements all 6 RPCs)
cargo run --example connector_plugin_demo -p relayx-bridges -- --bind 127.0.0.1:50051

# Terminal 2: Register the plugin with a running RelayX node
relayx-ctl connector-plugins register http://127.0.0.1:50051
relayx-ctl connector-plugins list
```
