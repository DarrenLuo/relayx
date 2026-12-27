# SQL 规则引擎、数据流水线与企业级数据桥接

> **语言**: [English](../rule-engine-and-bridges.md) | **简体中文** · [文档导航中心](../README.md)

RelayX 内置完整的实时数据处理引擎（`relayx-rule-engine` 与 `relayx-bridges`），涵盖 EMQX 兼容 SQL、二进制 Protobuf/Avro/JSON Schema Registry 与 Confluent 线格式解码、主题级校验与转换流水线、OpenAI 兼容 AI 补全动作、24+ 企业级数据连接器以及跨语言外部 gRPC 连接器插件体系。

---

## 1. EMQX 兼容 SQL 规则引擎（`relayx-rule-engine`）

### 1.1 SQL 语法与子句

底层基于 `sqlparser 0.55` 并前置 EMQX 语法预处理器（支持 `=~` MQTT 通配符匹配、`==`、`!` 与末尾分号归一化；安全限制：`MAX_SQL_RECURSION = 64`、`MAX_FOREACH_DEPTH = 8`、`MAX_FOREACH_RESULTS = 10,000`）：

```sql
-- 标准 SELECT：多主题过滤 + JSON 嵌套取值 + 通配符匹配
SELECT
  clientid,
  topic,
  payload.temp AS temperature,
  now_timestamp('ms') AS ts
FROM "sensors/+/telemetry", "devices/#"
WHERE payload.temp > 80 AND topic =~ 'sensors/factory-a/+'

-- 单层与嵌套 FOREACH ... DO ... INCASE 数组/对象展开
FOREACH payload.readings AS reading
DO
  clientid,
  reading.sensor_id AS sid,
  reading.value AS val
INCASE reading.value >= 100
FROM "batch/telemetry/#"
WHERE is_array(payload.readings)
```

支持表达式：`*`、`AS`、点号与下标访问（`arr[0]`、`arr[-1]`、`obj['k']`）、逻辑/算术/比较运算、`=~`、`IS [NOT] NULL`、`[NOT] IN (...)`、`[NOT] LIKE`（非回溯动态规划匹配器）以及 `CASE WHEN ... THEN ... ELSE ... END`。

### 1.2 内置 SQL 函数全集（71 个函数 / 含别名共 76 个名称）

| 类别 | 函数列表 |
|---|---|
| **编解码与摘要 (6)** | `json_decode`、`json_encode`、`base64_encode`、`base64_decode`、`md5`、`sha256` |
| **字符串处理 (23 + 4 别名)** | `lower` (`lowercase`)、`upper` (`uppercase`)、`concat`、`split`、`substr`、`trim`、`ltrim`、`rtrim`、`strlen` (`length`)、`replace`、`regex_match`、`regex_replace`、`regex_extract`、`join`、`contains`、`starts_with`、`ends_with`、`find` (`str_index`)、`reverse`、`pad`、`sprintf`、`url_encode`、`url_decode` |
| **数学与类型转换 (16)** | `coalesce`、`abs`、`ceil`、`floor`、`round`、`pow`、`sqrt`、`log`、`log10`、`min`、`max`、`clamp`、`str`、`int`、`float`、`bool` |
| **日期与时间 (3)** | `now_timestamp`（`s`/`ms`/`us`/`ns`）、`date_to_unix_ts`、`unix_ts_to_rfc3339` |
| **二进制、十六进制与位切片 (4 + 1 别名)** | `bin2hex`、`bin2hexstr`、`hex2bin` (`hexstr2bin`)、`subbits`（1-based 位偏移，`integer`/`float`/`bits`，`signed`/`unsigned`，`big`/`little` 端序） |
| **上下文、Map、JSONPath 与类型判断 (15)** | `topic`、`nth`、`map_get`、`map_put`、`map_remove`、`map_keys`、`map_values`、`json_path`、`is_null`、`is_not_null`、`is_str`、`is_num`、`is_bool`、`is_map`、`is_array` |
| **数组集合操作 (4)** | `array_concat`、`array_distinct`、`array_slice`、`array_flatten` |

### 1.3 生命周期事件主题（`$events/*`）

除普通 MQTT 发布主题外，规则支持订阅全部 **7 类生命周期事件**：
`$events/client_connected`、`$events/client_disconnected`、`$events/session_subscribed`、`$events/session_unsubscribed`、`$events/message_delivered`、`$events/message_acked`、`$events/message_dropped`。

### 1.4 规则动作（`RuleAction`）

| `type` | 说明 |
|---|---|
| `republish` | 将结果重新发布到支持模板渲染的目标 MQTT `topic`（可配 `qos`、`retain`、`payload_template`）。 |
| `webhook` | 异步 HTTP `POST` JSON 回调（支持模板化 `url` 与 `headers`，5s 超时）。 |
| `bridge` | 投递至指定数据桥接或 Connector Action（`name` / `bridge_id`，可选 `payload_template`）。 |
| `aicompletion`（别名 `ai_completion`） | 调用 **OpenAI 兼容 Chat Completions HTTP 接口**（默认 `https://api.openai.com/v1/chat/completions`，兼容 OpenAI、Ollama、vLLM、通义千问、DeepSeek 等），内置 `CircuitBreaker`（5 次失败熔断 / 30s 恢复）与 512 KiB 响应上限，可选将模型回复重发至 `output_topic`。 |
| `console` | 输出结构化 `tracing::info!` 日志用于调试。 |

可通过 `POST /api/v5/rule_test` 或管理台 SQL 规则工作室执行在线空跑调试。

---

## 2. Schema Registry、主题校验与消息转换流水线

### 2.1 Schema Registry（`/api/v5/schemas`）与 Confluent 线格式

- **`json`**：Draft-07 / Draft-2020-12 JSON Schema 校验器（`$ref`、`format`、数值/字符串/数组/对象约束、`allOf`/`anyOf`/`oneOf`/`not`、`if`/`then`/`else`）。
- **`protobuf`**：基于 `protox 0.7`（零 `protoc` 依赖）实时编译 `.proto` 并通过 `prost-reflect 0.14` 动态解码与校验二进制报文（16 MiB 上限、最大嵌套 32 层、拒绝未知字段）。
- **`avro`**：纯 Rust `apache-avro 0.17` 记录解析、预检边界防护与二进制 datum → JSON 解码。
- **Confluent Schema Registry**：`ConfluentSchemaRegistryClient` 拉取 `/schemas/ids/{id}` 与 `/subjects/{subject}/versions/latest` 并带 TTL 缓存，自动解包 5 字节 Confluent 线格式信封（`0x00` + 大端 `u32 schema_id` + Protobuf zigzag 消息索引前缀）。

### 2.2 主题级 Schema 校验（`/api/v5/schema_validation`）

在路由分发前执行多条校验检查（`schema`、`inline_json_schema` 或 `sql` 表达式），支持 `all_pass` / `any_pass` 策略与失败动作 `drop`、`disconnect`（发送 MQTT 5.0 `0x99 PayloadFormatInvalid`）或 `ignore`，支持顺序重排与 `POST /api/v5/schema_validation/test` 在线测试。

### 2.3 消息转换流水线（`/api/v5/message_transformation`）

支持路由前按序执行 **19 种转换算子**（`op`）：
`decode_json`、`decode_schema`、`decode_protobuf`、`decode_avro`、`encode_json`、`set_json_field` (`set_field`)、`copy_field`、`remove_json_field` (`drop_field`)、`rename_json_field` (`rename_field`)、`set_payload`、`base64_encode_payload`、`base64_decode_payload`、`rewrite_topic` (`set_topic`)、`set_qos`、`set_retain`、`set_content_type`、`set_user_property` (`set_user_prop`)、`remove_user_property`、`sql_select`。

---

## 3. 企业级数据桥接与三层连接器架构（`relayx-bridges`）

同时支持直接桥接（`/api/v5/bridges`，**28 种 `BridgeConfig` `type`**）与 EMQX v5 **三层资源模型**（`Connector -> Action / Source`，覆盖 **24 类 `ConnectorKind`**，提供引用完整性校验与实时协议探活）。

### 3.1 数据连接器与桥接全表

| `BridgeConfig` `type` | `ConnectorKind` | 方向 | 协议、纯 Rust Crate 与核心能力 |
|---|---|---|---|
| `webhook` | `webhook` | Sink | HTTP/HTTPS (`reqwest`)，支持模板 URL/Header/Body、单条或 `batch_json_array` 批量、OAuth 2.0。 |
| `mqtt` | `mqtt` | 双向（Sink + Source） | MQTT 3.1.1 & 5.0 (`rumqttc 0.25` + `rustls`)，QoS 0/1/2，出向模板 + `ingress_subscriptions` 入向订阅。 |
| `kafka` / `kafka_source` | `kafka` | Sink + Source | 原生 Kafka 二进制协议 (`kafka-protocol 0.15` + `crc32c`)：Produce v3 + Metadata v1 Leader 路由、Snappy 压缩、Fetch v4 + 完整 Consumer Group、TLS/mTLS、SASL PLAIN / SCRAM-SHA-256。 |
| `rabbitmq` / `rabbitmq_source` | `rabbitmq` | Sink + Source | AMQP 0-9-1 (`amqprs 2.1`)，Publisher Confirms、`Basic.Qos` + 手动 `Basic.Ack` 消费、TLS/mTLS。 |
| `timescaledb` | `postgres` (`timescaledb`) | Sink | PostgreSQL Wire v3 (`tokio-postgres 0.7` + `tokio-postgres-rustls`，`$1..$N` 预编译、SCRAM-SHA-256、`disable`/`prefer`/`require` SSL)，另支持 `postgrest` 与 `http_sql` 模式。 |
| `mysql` | `mysql` | Sink | MySQL 4.1 二进制预处理语句 (`mysql_async 0.35`，`rustls-tls` + `ring`)。 |
| `mongodb` | `mongodb` | Sink | MongoDB 原生协议 (`mongodb 3.10` + `rustls-tls`)，`insert_many` BSON 批量写入，支持 `mongodb+srv://`。 |
| `redis` | `redis` | Sink | Redis RESP2/RESP3 (`redis 0.29`)，Pipeline 批量、TCP 与 `rediss://`，支持 `set`/`publish`/`lpush`/`rpush`/`hset`/`sadd`/`raw`。 |
| `nats` | `nats` | Sink | NATS `PUB`/`HPUB` (`async-nats 0.38` + `ring`)，TLS/mTLS、Token/账密认证、`/` → `.` 映射。 |
| `clickhouse` | `clickhouse` | Sink | ClickHouse HTTP `INSERT ... FORMAT JSONEachRow`。 |
| `influxdb` | `influxdb` | Sink | InfluxDB v1 (`/write`) 与 v2 (`/api/v2/write`) 行协议（`ns`/`us`/`ms`/`s`），支持 OAuth 2.0。 |
| `tdengine` | `tdengine` | Sink | TDengine taosAdapter HTTP `sql`（含 `USING <super_table> TAGS`）与 `schemaless` 行协议。 |
| `elasticsearch` | `elasticsearch` | Sink | Elasticsearch / OpenSearch `_bulk` NDJSON（`index`/`create`，Basic/API-Key/Bearer 认证，ingest `pipeline`）。 |
| `s3` / `s3_aggregator` | `s3` | Sink | AWS S3 / MinIO `PutObject`（纯 Rust AWS SigV4 + STS 临时令牌）；`s3_aggregator` 按 `max_records` (1,000)、`max_bytes` (4 MiB) 或 `flush_interval_ms` (5,000 ms) 聚合成 `ndjson` 或 `csv`。 |
| `doris` | `doris` | Sink | Apache Doris HTTP Stream Load（`_stream_load`，JSON-lines）。 |
| `greptimedb` | `greptimedb` | Sink | GreptimeDB HTTP `influx_line` 或 `sql`，支持 Basic/Bearer/OAuth 2.0。 |
| `iotdb` | `iotdb` | Sink | Apache IoTDB REST v2 `insertTablet`（按设备分组自动构造对齐/非对齐 Tablet）。 |
| `kinesis` | `kinesis` | Sink | AWS Kinesis `PutRecords`（单批最多 500 条）+ 纯 Rust AWS SigV4。 |
| `dynamodb` | `dynamodb` | Sink | AWS DynamoDB `batch_write_item`（25 条/批）或 `put_item`，自动 JSON → `AttributeValue` 转换 + SigV4。 |
| `gcp_pubsub` | `gcp_pubsub` | Sink | Google Cloud Pub/Sub REST `:publish`，支持 OAuth 2.0 `client_credentials` / Bearer 与 `ordering_key`。 |
| `azure_event_hubs` | `azure_event_hubs` | Sink | Azure Event Hubs REST `/messages`，支持 HMAC-SHA256 SAS、Entra ID OAuth 2.0 或 Bearer。 |
| `pulsar` | `pulsar` | Sink | Apache Pulsar 生产者，支持 WebSocket (`tokio-tungstenite` + `rustls`) 或 REST HTTP + OAuth 2.0。 |
| `rocketmq` | `rocketmq` | Sink | Apache RocketMQ 5.x Proxy，原生 HTTP/2 `tonic`/`prost` gRPC (`SendMessage`) 或 HTTP 回退 + ACL。 |
| `grpc_plugin` / `grpc_plugin_source` | `grpc_plugin` | Sink + Source | 进程外外部 gRPC 连接器插件（`relayx.connector.v1.ConnectorPlugin`）。 |

### 3.2 混合缓冲、熔断器、协议探活与 OAuth 2.0

- **`HybridBuffer`**：内存队列（默认 10,000 条）+ 可选 4 MiB 分段磁盘溢写（`disk_dir`，默认 64 MiB 上限），支持 `drop_oldest` / `drop_newest` 溢出策略、重启 FIFO 恢复及批次失败 `requeue_front`。
- **批处理与重试**：默认 `batch_size = 100`、`batch_time_ms = 50`、`max_retries = 3` + 指数退避（基数 `200 ms`，上限 `10,000 ms`）。
- **熔断器**：无锁 `CircuitBreaker`（5 次失败开路 / 30s 半开探测），配备取消安全的 RAII `HalfOpenProbeGuard`。
- **实时协议探活**：`POST /api/v5/connectors/{name}/probe` 针对 24 类连接器执行真实下游协议握手探测（Redis `PING`、PG `SELECT 1`、MySQL `PING`、Kafka `ApiVersions`、MongoDB `{ping: 1}`、AWS `DescribeTable`、gRPC `Probe` 等）。
- **OAuth 2.0 Client Credentials**：单飞刷新锁 + 提前 60s 自动续期，自动为 `webhook`、`influxdb`、`postgres`、`greptimedb`、`gcp_pubsub`、`azure_event_hubs`、`pulsar` 注入 Bearer 令牌。

---

## 4. 外部 gRPC 连接器插件 SDK（`proto/relayx_connector_plugin.proto`）

无需重新编译 RelayX，即可使用 **Go、Java、Python、Rust 等任意支持 gRPC 的语言** 编写自定义企业连接器（如 Oracle、达梦、SQL Server、SAP 或内部业务系统）。

`relayx.connector.v1.ConnectorPlugin` 定义了 **6 个 RPC**：
1. `Describe` — 返回 `plugin_id`、`display_name`、`version`、能力列表（`SINK`、`SOURCE`、`AUTHN`、`AUTHZ`）以及一份 Draft-07 `config_schema_json`，RelayX Dashboard 会据此动态渲染原生配置表单。
2. `Probe` — 实时探测下游连通性与凭据。
3. `SendBatch` — 出向批量投递（MQTT → 外部系统）。
4. `Subscribe` — 服务端流式入向接入（外部系统 → MQTT）。
5. `Authenticate` — MQTT 客户端认证钩子（`IGNORE` / `ALLOW` / `DENY` + `is_superuser`）。
6. `Authorize` — MQTT 发布/订阅鉴权钩子。

### 运行内置示例插件

```bash
# 终端 1：启动完整实现 6 个 RPC 的参考 HTTP/2 gRPC 插件
cargo run --example connector_plugin_demo -p relayx-bridges -- --bind 127.0.0.1:50051

# 终端 2：将插件注册到运行中的 RelayX 节点
relayx-ctl connector-plugins register http://127.0.0.1:50051
relayx-ctl connector-plugins list
```
