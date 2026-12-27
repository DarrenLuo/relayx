# REST API, `relayx-ctl` CLI, Embedded Dashboard & Telemetry

> **Language**: **English** | [简体中文](zh-CN/api-and-cli.md) · [Documentation Hub](README.md)

RelayX exposes an EMQX v5 compatible HTTP REST API (`relayx-mgmt`), a 41-subcommand management CLI (`relayx-ctl`), a compile-time embedded bilingual React 19 Web Dashboard (`dashboard/`), 37 Prometheus metrics, and OpenTelemetry 0.29 OTLP traces & metrics.

---

## 1. EMQX v5 Compatible Management REST API (`relayx-mgmt`)

Default bind address: `0.0.0.0:18083`.

### 1.1 Authentication, Pagination & Error Conventions

- **Auth Modes** (enforced when `RELAYX_DASHBOARD_AUTH=true`; public paths `/`, `/dashboard`, `/assets/*`, `/healthz`, `/readyz`, `/metrics`, `/api/v5/status`, `/api/v5/prometheus/stats`, `/api/v5/login`, `/api/v5/logout`, and SSO initiation/callback routes always bypass auth):
  - `Authorization: Bearer <HS256 JWT>` (obtained via `POST /api/v5/login` or OIDC/SAML/LDAP SSO; default TTL 24h; invalidated immediately on password change or `POST /api/v5/logout`).
  - `Authorization: Basic base64(app_id:secret_key)` (scoped RBAC API Keys created via `POST /api/v5/api_keys`).
- **Pagination**: `?page=1&limit=1000` (clamped `1..=10,000`) returns `{ "data": [...], "meta": { "page": 1, "limit": 1000, "count": N, "hasnext": false } }`.
- **Errors**: `{ "code": "...", "message": "..." }`.

### 1.2 Endpoint Catalog

| Domain | Endpoints |
|---|---|
| **UI & Probes** | `GET /`, `/dashboard`, `/assets/app.{js,css}`, `/healthz`, `/readyz`, `/status`, `/stats`, `/metrics` |
| **Auth, API Keys & SSO** | `POST /api/v5/{login,logout}` · `GET /api/v5/users` · `PUT /api/v5/users/{username}/change_pwd` · `GET/POST /api/v5/api_keys` · `GET/PUT/DELETE /api/v5/api_keys/{name}` · `GET/PUT /api/v5/sso{,/saml,/ldap}` · `GET /api/v5/sso/{oidc/login,saml/metadata,saml/login}` · `POST /api/v5/sso/{oidc/callback,saml/acs,ldap/login}` |
| **Cluster & Listeners** | `GET /api/v5/{status,nodes,metrics,metrics/history,stats,monitor_current,prometheus/stats}` · `GET /api/v5/cluster{,/raft}` · `POST /api/v5/cluster/{join,leave}` · `DELETE /api/v5/cluster/nodes/{node}` · `POST /api/v5/cluster/raft/voters` · `DELETE /api/v5/cluster/raft/voters/{node_id}` · `GET/POST /api/v5/cluster/links` · `GET/PUT/DELETE /api/v5/cluster/links/{name}` · `GET /api/v5/cluster/links/{name}/metrics` · `GET /api/v5/load_rebalance/status` · `POST /api/v5/load_rebalance/{start,stop}` · `GET/POST /api/v5/listeners` · `POST /api/v5/listeners/tls/reload` · `GET/PUT/DELETE /api/v5/listeners/{id}` · `POST /api/v5/listeners/{id}/{start,stop,restart}` |
| **Clients & Messaging** | `GET /api/v5/{clients,subscriptions,routes}` · `GET/DELETE /api/v5/clients/{clientid}` · `GET /api/v5/clients/{clientid}/subscriptions` · `POST /api/v5/publish{,/bulk}` · `GET /api/v5/retainer/messages` · `GET/DELETE /api/v5/retainer/messages/{*topic}` · `GET/POST /api/v5/delayed/messages` · `DELETE /api/v5/delayed/messages/{*topic}` · `GET/POST /api/v5/{queues,streams}` · `GET/PUT/DELETE /api/v5/{queues,streams}/{name}` · `GET /api/v5/queues/{name}/dlq` · `GET /api/v5/streams/{name}/replay` · `GET/PUT /api/v5/streams/{name}/groups/{group}/offset` |
| **Security & KMS** | `GET/POST /api/v5/authentication` · `GET/PUT/DELETE /api/v5/authentication/{id}` · `POST /api/v5/authentication/{id}/position` · `GET/POST /api/v5/authentication/users` · `POST /api/v5/authentication/users/import_csv` · `DELETE /api/v5/authentication/users/{username}` · `GET/POST /api/v5/authorization/sources` · `GET/PUT/DELETE /api/v5/authorization/sources/{id}` · `POST /api/v5/authorization/sources/{id}/position` · `GET/POST /api/v5/authorization/rules` · `DELETE /api/v5/authorization/rules/{id}` · `GET/POST /api/v5/banned` · `DELETE /api/v5/banned/{as_type}/{who}` · `POST /api/v5/revocation/crl/reload` · `GET/PUT /api/v5/vault/kms` · `POST /api/v5/vault/kms/test` |
| **Rules & Pipelines** | `GET/POST /api/v5/rules` · `GET/PUT/DELETE /api/v5/rules/{id}` · `POST /api/v5/rule_test` · `GET/POST /api/v5/schemas` · `GET/DELETE /api/v5/schemas/{name}` · `POST /api/v5/schemas/validate` · `GET/POST /api/v5/{schema_validation,message_transformation}` · `GET/PUT/DELETE /api/v5/{schema_validation,message_transformation}/{name}` · `PUT .../enable` · `POST .../{move,reorder,test}` · `GET .../metrics` |
| **Connectors & Bridges** | `GET/POST /api/v5/{connectors,actions,sources,bridges}` · `GET/PUT/DELETE /api/v5/{connectors,actions,sources}/{name}` · `POST /api/v5/connectors/{name}/probe` · `GET/PUT/DELETE /api/v5/bridges/{id}` · `GET/POST /api/v5/connector_plugins` · `GET/DELETE /api/v5/connector_plugins/{id}` · `POST /api/v5/connector_plugins/{id}/refresh` |
| **Gateways, ExHook & Plugins** | `GET /api/v5/gateways` · `GET/PUT /api/v5/gateways/{name}` · `GET /api/v5/gateways/{name}/clients` · `POST /api/v5/gateways/{name}/{enable,disable}` · `GET/POST /api/v5/exhook` · `GET/PUT/DELETE /api/v5/exhook/{name}` · `GET /api/v5/exhook/{name}/hooks` · `POST /api/v5/exhook/{name}/move` · `GET/POST /api/v5/plugins` · `POST /api/v5/plugins/vm` · `GET/DELETE /api/v5/plugins/{name}` · `PUT /api/v5/plugins/{name}/{start,stop,reload}` · `GET/POST/DELETE /api/v5/psk` · `POST /api/v5/psk/reload` · `DELETE /api/v5/psk/{id}` · `GET/POST/DELETE /api/v5/a2a/agents` · `GET/DELETE /api/v5/a2a/agents/{id}` · `POST /api/v5/a2a/agents/{id}/heartbeat` · `GET /api/v5/a2a/discover` · `GET/POST /api/v5/extsub` · `GET/PUT/DELETE /api/v5/extsub/{name}` · `POST /api/v5/extsub/{name}/{start,stop}` |
| **Governance, Config & Backup** | `GET/POST /api/v5/namespaces` · `GET/PUT/DELETE /api/v5/namespaces/{name}` · `GET /api/v5/namespaces/{name}/metrics` · `GET/POST/DELETE /api/v5/alarms` · `POST /api/v5/alarms/deactivate` · `GET /api/v5/audit` · `GET/PUT /api/v5/audit/export` · `POST /api/v5/audit/export/test` · `GET/DELETE /api/v5/slow_subscriptions` · `GET/PUT /api/v5/slow_subscriptions/settings` · `GET/POST /api/v5/topic_metrics` · `GET/PUT/DELETE /api/v5/topic_metrics/{*topic}` · `GET/POST/PUT /api/v5/{auto_subscribe,topic_rewrite}` · `DELETE /api/v5/auto_subscribe/{*topic}` · `DELETE /api/v5/topic_rewrite/{index}` · `GET/POST /api/v5/trace` · `PUT /api/v5/trace/{name}/stop` · `GET /api/v5/trace/{name}/log` · `DELETE /api/v5/trace/{name}` · `GET/PUT /api/v5/telemetry/otel` · `GET /api/v5/file_transfer` · `GET/PUT /api/v5/configs` · `POST /api/v5/data/{export,import}` |

---

## 2. `relayx-ctl` CLI Reference (41 Subcommands)

### Global Flags

```bash
relayx-ctl \
  --url http://127.0.0.1:18083 \   # env: RELAYX_API_URL
  --token <JWT> \                  # env: RELAYX_TOKEN (or --api-key / --api-secret)
  --json \                         # pretty-printed JSON output
  --timeout 10 \                   # seconds
  <subcommand> ...
```

### Complete Subcommand Groups

- **Cluster & Status**: `status`, `nodes`, `metrics`, `stats`, `monitor`, `health`, `cluster {status|raft|join|leave|link {list|add|delete}}`, `rebalance {status|start|stop}`, `listeners {list|show|create|start|stop|restart|delete}`.
- **Messaging**: `clients {list|show|kick}`, `subscriptions list`, `routes list`, `publish <topic> <payload> [--qos] [--retain]`, `retainer {list|delete}`, `delayed {list|delete}`, `queues {list|show|create|delete|dlq}`, `streams {list|show|create|delete|replay}`.
- **Security & Auth**: `login <user> <pass>`, `users {list|add|delete}`, `acl {list|add|delete}`, `banned {list|add|delete}`, `api-keys {list|create|delete}`, `namespaces {list|create|delete}`, `kms {status|configure|test}`, `sso status`, `audit-export {status|configure|test}`.
- **Rules, Bridges & Extensions**: `rules {list|create|delete}`, `pipelines {list-validations|show-validation|delete-validation|test-validation|list-transforms|show-transform|delete-transform|test-transform}`, `connectors {list|show|create|probe|delete}`, `bridges {list|show|delete}`, `connector-plugins {list|show|register|refresh|delete}`, `gateways {list|show}`, `exhook {list|enable|disable|delete}`, `plugins {list|start|stop|uninstall}`.
- **Operations & Cloud-Native**: `alarms list [--history]`, `trace {list|start|stop|log|delete}`, `otel status`, `configs {get|set}`, `backup {export|import}`, `migrate-config -i <emqx.conf> [-o <relayx.toml>] [--dry-run]`, `operator [-n <ns>] [--poll-interval-secs 10] [--once]`.

---

## 3. Embedded React 19 Web Dashboard (`dashboard/`)

Built with **React 19 + TypeScript + Vite 6 + Tailwind CSS v4 + Lucide + MQTT.js**, bundled into a single deterministic `assets/app.js` + `assets/app.css` under `crates/relayx-mgmt/src/dashboard/dist/` and embedded into `relayx` at compile time (`include_str!`).

- **Global UX**: Full **English / Simplified Chinese** switcher, **Light / Dark theme**, **`Ctrl+K` / `Cmd+K` Command Palette** (jump to any view, adjust polling `1s`/`2s`/`5s`/`Off`, trigger TLS reload), Admin JWT / API Key / OIDC / SAML / Direct LDAP login.
- **20 Management Views**:
  1. **Cluster & Messaging (7)**: Overview (live & historical 15m/1h/6h charts + interactive SVG Core/Replicant/WAN Topology), Clients (search/inspector/kick), Subscriptions & Routes, HTTP Publish (single & bulk), **Built-in MQTT WebSocket Client** (connect via `ws://`/`wss://`, MQTT 5.0 & 3.1.1, live subscribe/publish, filterable packet log), Durable Queues & Streams (interactive replay panel), Retained & Delayed.
  2. **Data & Extensions (4)**: SQL Rule Studio (with live dry-run tester), Schema Validation & Message Transform Pipelines (visual step builder), Connectors / Actions / Sources / gRPC Plugins / Schema Registry (with dynamic JSON Schema forms), Gateways & ExHook.
  3. **Enterprise (4)**: Enterprise Cluster (WAN Links, Rebalance, Raft Voters), Enterprise Ops (Namespaces + WASM/WAT plugin upload & hot-reload), Telemetry & SSO (OTel, `$file/`, CRL reload, OIDC/SAML/LDAP panels), Extensions Hub (PSK, A2A, ExtSub).
  4. **Security & Operations (5)**: Security (AuthN/AuthZ chains, Users, Banned, ACL, KMS Vault), API Keys & Dashboard Admins, Governance (Alarms, Slow Subs, Topic Metrics/AutoSub/Rewrite, SIEM Audit Export), Live Packet Trace, Listeners / Runtime Config Editor / Drag-and-Drop Backup & Restore.

---

## 4. Prometheus Metrics & OpenTelemetry OTLP

### 4.1 37 Prometheus Metrics (`GET /metrics` & `GET /api/v5/prometheus/stats`)

All series carry `{node="<node_id>"}`:
- **Broker (15)**: `emqx_connections_count`, `emqx_sessions_count`, `emqx_subscriptions_count`, `emqx_retained_count`, `emqx_delayed_count`, `emqx_messages_{received,sent,dropped,qos0_received,qos1_received,qos2_received,mqueue_dropped}_total`, `emqx_bytes_{received,sent}_total`, `emqx_clients_force_shutdown_total`.
- **Security (6)**: `emqx_client_auth_{success,failed}_total`, `emqx_client_acl_deny_total`, `emqx_alarms_active`, `emqx_overload_active`, `emqx_slow_subs_max_latency_ms`.
- **Cluster & Storage (7)**: `emqx_cluster_peers_count`, `emqx_cluster_raft_{term,is_leader}`, `emqx_cluster_forward_{sent,dropped}_total`, `emqx_bridges_circuit_open`, `emqx_storage_disk_bytes`.
- **Enterprise (9)**: `emqx_cluster_links_{count,connected}`, `emqx_cluster_links_dropped_total`, `emqx_namespaces_count`, `emqx_namespaces_rate_limited_total`, `emqx_plugins_active`, `emqx_otel_spans_{exported,dropped}_total`, `emqx_file_transfer_completed_total`.

### 4.2 OpenTelemetry 0.29 OTLP Tracing & Metrics (`[otel]`)

Exports over OTLP/HTTP JSON (`rustls`/`ring`) with ~1 ns atomic bypass when disabled:
- **Spans**: `mqtt.connect`, `mqtt.publish`, `mqtt.rule_eval` (linked to publish span), and `mqtt.deliver` with full **W3C `traceparent` / `tracestate`** extraction & injection via MQTT 5.0 `User-Property`.
- **Periodic OTLP Metrics**: 4 observable gauges (`mqtt.{connections,sessions,subscriptions}.active`, `mqtt.retained.count`) + 9 observable counters (`mqtt.connections.total`, `mqtt.messages.{received,sent,dropped,mqueue_dropped}`, `mqtt.packets.{received,sent}`, `mqtt.bytes.{received,sent}`).
