# REST API、`relayx-ctl` CLI、内置管理台与可观测性

> **语言**: [English](../api-and-cli.md) | **简体中文** · [文档导航中心](../README.md)

RelayX 提供完整兼容 EMQX v5 的 HTTP REST API（`relayx-mgmt`）、包含 41 个子命令的运维 CLI（`relayx-ctl`）、编译期内置的中英双语 React 19 Web 管理台（`dashboard/`）、37 项 Prometheus 指标以及 OpenTelemetry 0.29 OTLP 链路追踪与指标导出。

---

## 1. EMQX v5 兼容管理 REST API（`relayx-mgmt`）

默认监听地址：`0.0.0.0:18083`。

### 1.1 鉴权、分页与错误规范

- **鉴权方式**（`RELAYX_DASHBOARD_AUTH=true` 时强制开启；`/`、`/dashboard`、`/assets/*`、`/healthz`、`/readyz`、`/metrics`、`/api/v5/status`、`/api/v5/prometheus/stats`、`/api/v5/login`、`/api/v5/logout` 及 SSO 入口始终公开）：
  - `Authorization: Bearer <HS256 JWT>`（通过 `POST /api/v5/login` 或 OIDC/SAML/LDAP SSO 获取，默认有效期 24h，修改密码或登出立即吊销）。
  - `Authorization: Basic base64(app_id:secret_key)`（通过 `POST /api/v5/api_keys` 创建的作用域 RBAC API Key）。
- **分页规范**：`?page=1&limit=1000`（范围 `1..=10,000`），返回 `{ "data": [...], "meta": { "page": 1, "limit": 1000, "count": N, "hasnext": false } }`。
- **错误响应**：`{ "code": "...", "message": "..." }`。

### 1.2 接口总览

| 模块分组 | 接口路径与方法 |
|---|---|
| **管理台与探针** | `GET /`、`/dashboard`、`/assets/app.{js,css}`、`/healthz`、`/readyz`、`/status`、`/stats`、`/metrics` |
| **认证、API Key 与 SSO** | `POST /api/v5/{login,logout}` · `GET /api/v5/users` · `PUT /api/v5/users/{username}/change_pwd` · `GET/POST /api/v5/api_keys` · `GET/PUT/DELETE /api/v5/api_keys/{name}` · `GET/PUT /api/v5/sso{,/saml,/ldap}` · `GET /api/v5/sso/{oidc/login,saml/metadata,saml/login}` · `POST /api/v5/sso/{oidc/callback,saml/acs,ldap/login}` |
| **集群与监听器** | `GET /api/v5/{status,nodes,metrics,metrics/history,stats,monitor_current,prometheus/stats}` · `GET /api/v5/cluster{,/raft}` · `POST /api/v5/cluster/{join,leave}` · `DELETE /api/v5/cluster/nodes/{node}` · `POST /api/v5/cluster/raft/voters` · `DELETE /api/v5/cluster/raft/voters/{node_id}` · `GET/POST /api/v5/cluster/links` · `GET/PUT/DELETE /api/v5/cluster/links/{name}` · `GET /api/v5/cluster/links/{name}/metrics` · `GET /api/v5/load_rebalance/status` · `POST /api/v5/load_rebalance/{start,stop}` · `GET/POST /api/v5/listeners` · `POST /api/v5/listeners/tls/reload` · `GET/PUT/DELETE /api/v5/listeners/{id}` · `POST /api/v5/listeners/{id}/{start,stop,restart}` |
| **客户端与消息** | `GET /api/v5/{clients,subscriptions,routes}` · `GET/DELETE /api/v5/clients/{clientid}` · `GET /api/v5/clients/{clientid}/subscriptions` · `POST /api/v5/publish{,/bulk}` · `GET /api/v5/retainer/messages` · `GET/DELETE /api/v5/retainer/messages/{*topic}` · `GET/POST /api/v5/delayed/messages` · `DELETE /api/v5/delayed/messages/{*topic}` · `GET/POST /api/v5/{queues,streams}` · `GET/PUT/DELETE /api/v5/{queues,streams}/{name}` · `GET /api/v5/queues/{name}/dlq` · `GET /api/v5/streams/{name}/replay` · `GET/PUT /api/v5/streams/{name}/groups/{group}/offset` |
| **安全与 KMS** | `GET/POST /api/v5/authentication` · `GET/PUT/DELETE /api/v5/authentication/{id}` · `POST /api/v5/authentication/{id}/position` · `GET/POST /api/v5/authentication/users` · `POST /api/v5/authentication/users/import_csv` · `DELETE /api/v5/authentication/users/{username}` · `GET/POST /api/v5/authorization/sources` · `GET/PUT/DELETE /api/v5/authorization/sources/{id}` · `POST /api/v5/authorization/sources/{id}/position` · `GET/POST /api/v5/authorization/rules` · `DELETE /api/v5/authorization/rules/{id}` · `GET/POST /api/v5/banned` · `DELETE /api/v5/banned/{as_type}/{who}` · `POST /api/v5/revocation/crl/reload` · `GET/PUT /api/v5/vault/kms` · `POST /api/v5/vault/kms/test` |
| **规则与流水线** | `GET/POST /api/v5/rules` · `GET/PUT/DELETE /api/v5/rules/{id}` · `POST /api/v5/rule_test` · `GET/POST /api/v5/schemas` · `GET/DELETE /api/v5/schemas/{name}` · `POST /api/v5/schemas/validate` · `GET/POST /api/v5/{schema_validation,message_transformation}` · `GET/PUT/DELETE /api/v5/{schema_validation,message_transformation}/{name}` · `PUT .../enable` · `POST .../{move,reorder,test}` · `GET .../metrics` |
| **连接器与桥接** | `GET/POST /api/v5/{connectors,actions,sources,bridges}` · `GET/PUT/DELETE /api/v5/{connectors,actions,sources}/{name}` · `POST /api/v5/connectors/{name}/probe` · `GET/PUT/DELETE /api/v5/bridges/{id}` · `GET/POST /api/v5/connector_plugins` · `GET/DELETE /api/v5/connector_plugins/{id}` · `POST /api/v5/connector_plugins/{id}/refresh` |
| **网关、ExHook 与插件** | `GET /api/v5/gateways` · `GET/PUT /api/v5/gateways/{name}` · `GET /api/v5/gateways/{name}/clients` · `POST /api/v5/gateways/{name}/{enable,disable}` · `GET/POST /api/v5/exhook` · `GET/PUT/DELETE /api/v5/exhook/{name}` · `GET /api/v5/exhook/{name}/hooks` · `POST /api/v5/exhook/{name}/move` · `GET/POST /api/v5/plugins` · `POST /api/v5/plugins/vm` · `GET/DELETE /api/v5/plugins/{name}` · `PUT /api/v5/plugins/{name}/{start,stop,reload}` · `GET/POST/DELETE /api/v5/psk` · `POST /api/v5/psk/reload` · `DELETE /api/v5/psk/{id}` · `GET/POST/DELETE /api/v5/a2a/agents` · `GET/DELETE /api/v5/a2a/agents/{id}` · `POST /api/v5/a2a/agents/{id}/heartbeat` · `GET /api/v5/a2a/discover` · `GET/POST /api/v5/extsub` · `GET/PUT/DELETE /api/v5/extsub/{name}` · `POST /api/v5/extsub/{name}/{start,stop}` |
| **治理、配置与备份** | `GET/POST /api/v5/namespaces` · `GET/PUT/DELETE /api/v5/namespaces/{name}` · `GET /api/v5/namespaces/{name}/metrics` · `GET/POST/DELETE /api/v5/alarms` · `POST /api/v5/alarms/deactivate` · `GET /api/v5/audit` · `GET/PUT /api/v5/audit/export` · `POST /api/v5/audit/export/test` · `GET/DELETE /api/v5/slow_subscriptions` · `GET/PUT /api/v5/slow_subscriptions/settings` · `GET/POST /api/v5/topic_metrics` · `GET/PUT/DELETE /api/v5/topic_metrics/{*topic}` · `GET/POST/PUT /api/v5/{auto_subscribe,topic_rewrite}` · `DELETE /api/v5/auto_subscribe/{*topic}` · `DELETE /api/v5/topic_rewrite/{index}` · `GET/POST /api/v5/trace` · `PUT /api/v5/trace/{name}/stop` · `GET /api/v5/trace/{name}/log` · `DELETE /api/v5/trace/{name}` · `GET/PUT /api/v5/telemetry/otel` · `GET /api/v5/file_transfer` · `GET/PUT /api/v5/configs` · `POST /api/v5/data/{export,import}` |

---

## 2. `relayx-ctl` 命令行工具参考（41 个子命令）

### 全局选项

```bash
relayx-ctl \
  --url http://127.0.0.1:18083 \   # 环境变量: RELAYX_API_URL
  --token <JWT> \                  # 环境变量: RELAYX_TOKEN（或 --api-key / --api-secret）
  --json \                         # 输出格式化 JSON
  --timeout 10 \                   # 请求超时秒数
  <subcommand> ...
```

### 子命令分组速查

- **集群与节点**：`status`、`nodes`、`metrics`、`stats`、`monitor`、`health`、`cluster {status|raft|join|leave|link {list|add|delete}}`、`rebalance {status|start|stop}`、`listeners {list|show|create|start|stop|restart|delete}`。
- **消息与会话**：`clients {list|show|kick}`、`subscriptions list`、`routes list`、`publish <topic> <payload> [--qos] [--retain]`、`retainer {list|delete}`、`delayed {list|delete}`、`queues {list|show|create|delete|dlq}`、`streams {list|show|create|delete|replay}`。
- **安全与权限**：`login <user> <pass>`、`users {list|add|delete}`、`acl {list|add|delete}`、`banned {list|add|delete}`、`api-keys {list|create|delete}`、`namespaces {list|create|delete}`、`kms {status|configure|test}`、`sso status`、`audit-export {status|configure|test}`。
- **规则、桥接与扩展**：`rules {list|create|delete}`、`pipelines {list-validations|show-validation|delete-validation|test-validation|list-transforms|show-transform|delete-transform|test-transform}`、`connectors {list|show|create|probe|delete}`、`bridges {list|show|delete}`、`connector-plugins {list|show|register|refresh|delete}`、`gateways {list|show}`、`exhook {list|enable|disable|delete}`、`plugins {list|start|stop|uninstall}`。
- **运维与云原生**：`alarms list [--history]`、`trace {list|start|stop|log|delete}`、`otel status`、`configs {get|set}`、`backup {export|import}`、`migrate-config -i <emqx.conf> [-o <relayx.toml>] [--dry-run]`、`operator [-n <ns>] [--poll-interval-secs 10] [--once]`。

---

## 3. 内置 React 19 Web 管理台（`dashboard/`）

基于 **React 19 + TypeScript + Vite 6 + Tailwind CSS v4 + Lucide + MQTT.js** 构建，打包为单一确定的 `assets/app.js` 与 `assets/app.css`（位于 `crates/relayx-mgmt/src/dashboard/dist/`），在 Rust 编译期直接内嵌（`include_str!`）。

- **全局交互能力**：原生**中英双语切换**、**浅色/深色主题**、**`Ctrl+K` / `Cmd+K` 命令面板**（快速跳转 20 个视图、切换轮询频率 `1s`/`2s`/`5s`/`Off`、一键 TLS 热重载），支持管理员 JWT、API Key、OIDC、SAML 2.0 与 Direct LDAP 登录。
- **全部 20 个管理视图**：
  1. **集群与消息 (7)**：总览（实时与 15m/1h/6h 历史曲线 + 交互式 Core/Replicant/WAN SVG 拓扑）、客户端管理、订阅与路由、HTTP 消息发布（单条/批量）、**内置 MQTT WebSocket 调试客户端**（`ws://`/`wss://`，支持 MQTT 5.0 与 3.1.1、实时收发与报文过滤日志）、持久化队列与流（支持在线回放）、保留与延迟消息。
  2. **数据与扩展 (4)**：SQL 规则工作室（含在线空跑测试）、Schema 校验与消息转换流水线（可视化步骤编排）、三层连接器 / 外部 gRPC 插件 / Schema Registry（动态渲染 JSON Schema 表单）、多协议网关与 ExHook。
  3. **企业能力 (4)**：企业集群（WAN Links、重平衡、Raft 投票节点管理）、企业运维（多租户命名空间 + WASM/WAT 插件上传热重载）、遥测与 SSO（OTel、`$file/`、CRL 重载、OIDC/SAML/LDAP 配置）、扩展中心（PSK、A2A、ExtSub）。
  4. **安全与运维 (5)**：安全中心（认证/鉴权链、用户、黑名单、ACL、KMS 密钥库）、API Key 与管理员、治理中心（告警、慢订阅、主题指标/自动订阅/重写、SIEM 审计导出）、实时报文追踪、监听器 / 可视化运行时配置编辑器 / 拖拽式备份与恢复。

---

## 4. Prometheus 指标与 OpenTelemetry OTLP

### 4.1 37 项 Prometheus 指标（`GET /metrics` 与 `GET /api/v5/prometheus/stats`）

全部指标自带 `{node="<node_id>"}` 标签：
- **Broker 核心 (15)**：`emqx_connections_count`、`emqx_sessions_count`、`emqx_subscriptions_count`、`emqx_retained_count`、`emqx_delayed_count`、`emqx_messages_{received,sent,dropped,qos0_received,qos1_received,qos2_received,mqueue_dropped}_total`、`emqx_bytes_{received,sent}_total`、`emqx_clients_force_shutdown_total`。
- **安全与防护 (6)**：`emqx_client_auth_{success,failed}_total`、`emqx_client_acl_deny_total`、`emqx_alarms_active`、`emqx_overload_active`、`emqx_slow_subs_max_latency_ms`。
- **集群与存储 (7)**：`emqx_cluster_peers_count`、`emqx_cluster_raft_{term,is_leader}`、`emqx_cluster_forward_{sent,dropped}_total`、`emqx_bridges_circuit_open`、`emqx_storage_disk_bytes`。
- **企业特性 (9)**：`emqx_cluster_links_{count,connected}`、`emqx_cluster_links_dropped_total`、`emqx_namespaces_count`、`emqx_namespaces_rate_limited_total`、`emqx_plugins_active`、`emqx_otel_spans_{exported,dropped}_total`、`emqx_file_transfer_completed_total`。

### 4.2 OpenTelemetry 0.29 OTLP 链路追踪与指标（`[otel]`）

基于 OTLP/HTTP JSON（`rustls`/`ring`），关闭时 ~1 ns 原子跳过：
- **追踪 Span**：`mqtt.connect`、`mqtt.publish`、`mqtt.rule_eval`（关联父发布 Span）与 `mqtt.deliver`，完整支持通过 MQTT 5.0 `User-Property` 提取并注入 **W3C `traceparent` / `tracestate`**。
- **周期 OTLP 指标**：4 项 Gauge（`mqtt.{connections,sessions,subscriptions}.active`、`mqtt.retained.count`）与 9 项 Counter（`mqtt.connections.total`、`mqtt.messages.{received,sent,dropped,mqueue_dropped}`、`mqtt.packets.{received,sent}`、`mqtt.bytes.{received,sent}`）。
