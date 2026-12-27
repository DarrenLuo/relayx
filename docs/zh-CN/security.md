# 安全认证、鉴权、多租户与治理

> **语言**: [English](../security.md) | **简体中文** · [文档导航中心](../README.md)

RelayX 在 **MQTT 数据面**（`relayx-security`）与 **管理控制面**（`relayx-mgmt`）构建了全栈纯 Rust 纵深安全体系，不依赖 OpenSSL。

---

## 1. MQTT 客户端认证链（`AuthnChain`）

`SecurityEngine` 按确定顺序依次评估所有启用的认证源（支持通过 `front`、`rear`、`before:<id>`、`after:<id>` 动态调整顺序，并统计各源的 `matched`/`allow`/`deny`/`nomatch`/`failed` 指标）。

### 1.1 全部认证后端清单

| 规范源 ID | 协议 / 机制 | 核心能力 |
|---|---|---|
| `cinfo` | ClientInfo 属性规则（`CinfoAuthConfig`） | 预编译匹配器（`exact`、`prefix`、`suffix`、`regex`、`cidr`），针对 `clientid`、`username`、`peerhost`、`cert_cn`、`cert_san` 评估并支持取反与 `allow` / `allow_superuser` / `deny` / `ignore` 决策。 |
| `password_based:built_in_database` | 内置 WAL 持久化用户库 | 恒定时间校验裸 SHA-256 hex、`$sha256$`、`$sha512$`、`$pbkdf2-sha256$i=<N>$`（`ring::pbkdf2`，上限 200 万次迭代）及 `$plain$`；内置 RFC 4180 CSV 批量导入（`POST /api/v5/authentication/users/import_csv`，单次上限 100,000 行）。 |
| `jwt` | JWT / 远程 JWKS（`jsonwebtoken 9` + `ring`） | 支持 `HS256`/`HS384`/`HS512` 与 `RS256`（强制 >= 2048 位 RSA 模长）；校验 `exp`/`nbf`/可选 `clientid`/`username`/`is_superuser`，解析内联 `acl` 与 `acl_nomatch`。`JwksCache` 支持 `kid` 自动轮换（300s）、最小刷新间隔（5s）、未知 `kid` 负缓存防 DoS（30s）与 1 MiB 响应上限。Token 通过 MQTT `password` 字段传入。 |
| `password_based:redis` | Redis（`redis 0.29`，RESP2/RESP3） | 支持纯 TCP 与 `rediss://` TLS（`rustls` + `ring`），执行 `HMGET {key_prefix}{username} {password_hash_field} {salt_field} {is_superuser_field}`（默认前缀 `"mqtt_user:"`）。*（仅用于 AuthN。）* |
| `password_based:postgresql` | PostgreSQL Wire v3（`tokio-postgres 0.7`） | 支持 `Trust`、`CleartextPassword`、`MD5Password`、`SCRAM-SHA-256`、`SSLRequest` TLS、有界连接池（1..=64，默认 8）与 `$1` 参数化查询。 |
| `password_based:mysql` | MySQL 4.1 Wire（`mysql_async 0.35`） | 支持 `mysql_native_password`、`caching_sha2_password`、`CLIENT_SSL`（`rustls` + `ring`）、有界连接池（默认 8）与 `?` 预处理查询。 |
| `password_based:mongodb` | MongoDB（`mongodb 3.10`） | 支持 `mongodb://` 与 `mongodb+srv://` + `rustls` TLS、BSON `filter` 模板占位符（`${username}`、`${clientid}`、`${peerhost}`、`${cert_cn}`）与可配置哈希算法。 |
| `password_based:ldap` | LDAP v3 / LDAPS / StartTLS（`ldap3 0.12`） | 支持明文（389）、LDAPS（636）、RFC 4511 StartTLS、RFC 2696 分页查询、可取消有界 `LdapPool`（默认 8）、`hash`（`{SHA256}`/`{SSHA256}`/`{PLAIN}`/`pbkdf2_sha256:`）与 `bind` 模式（拒绝空密码防止 RFC 4513 匿名绑定绕过），以及 RFC 4515/4514 转义。 |
| `password_based:http` | HTTP Webhook（`http_auth_url`） | 发送 `POST` JSON `{clientid, username, password, peerhost, cert_cn}`（3s 超时），解析 `{result: "allow"|"deny"|"ignore", is_superuser: bool}`。 |
| `grpc_plugin` / `grpc_plugin:<id>` | 外部 gRPC 连接器插件 | 通过 `ExternalPluginAuthHook` 调用 `ConnectorPlugin/Authenticate`（未注册时原子跳过，零开销）。 |

### 1.2 MQTT 5.0 增强认证（`AUTH` `0x18` / `0x19`）

实现于 `relayx-core/src/enhanced_auth.rs` 与 `relayx-security/src/scram.rs`（最多 4 轮交互）：
- 支持的 `AuthenticationMethod`：`"PLAIN"`、`"JWT"`、`"CHALLENGE-PLAIN"` 以及 **`"SCRAM-SHA-256"`**（RFC 5802 / RFC 7677，基于 `ring`，迭代次数 `4,096..=1,000,000`，恒定时间签名比对，并支持 MQTT 5.0 `0x19` 在线重认证）。

### 1.3 X.509 mTLS 与证书吊销检查（CRL + OCSP）

配置 `tls_ca_cert_path` 启用客户端双向认证后：
- 使用 `x509-parser 0.18` 提取 `X509CertIdentity`（`common_name`、`organization`、`organizational_unit`、`subject_dn` 及 SAN DNS/Email/URI/IP），供 `cinfo`、多租户命名空间、挂载点与 `${cert_cn}` 占位符使用。
- `RevocationChecker`（`[security.revocation]`）依次执行：
  1. 本地 `CrlCache`（自动识别 PEM/DER 格式，支持 `POST /api/v5/revocation/crl/reload` 热重载）。
  2. RFC 6960 HTTP `OcspChecker`（`x509-ocsp` + `x509-cert` + `der`，SHA-256 `CertID`，支持静态 `responder_url` 或证书 AIA URI，默认 300s / 10,000 条 TTL 缓存，响应上限 64 KiB）。
  - `fail_closed = true` 时将 `unknown` 状态判定为拒绝（默认 `false`）。

---

## 2. MQTT 鉴权（`AuthZ`）、缓存与路由扩展

### 2.1 评估流水线

1. **超级用户直通**：已认证的超级用户直接跳过 ACL 检查。
2. **每客户端有界 LRU 缓存（`AuthzCache`）**：默认 `enabled: true`、`max_size_per_client: 64`、`ttl_secs: 60`、`max_clients: 100,000`。任意 ACL 规则变更通过原子 `generation` 递增实现 `O(1)` 全局即时失效。
3. **本地同步鉴权源**：
   - **JWT ACL 声明**（`jwt_acl`）：兼容 EMQX v5 对象映射（`pub`/`sub`/`all`/`deny_pub`/`deny_sub`/`deny_all`）与规则数组 `[{permission, action, topic}]`，支持令牌级 `acl_nomatch`。
   - **内置静态 ACL 规则**（`built_in_database`）：匹配 `action`（`publish`/`subscribe`/`all`）、`username`、`clientid`、`ipaddr`（单 IP 或 IPv4/IPv6 CIDR）及 `topic`（支持 `eq <topic>` 精确匹配、`+`/`#` 通配符以及 `${clientid}`、`${username}`、`${peerhost}`、`${cert_cn}` 占位符）。
4. **外部异步鉴权源（按 `AuthzChain` 顺序）**：PostgreSQL（`$1=username, $2=clientid`）、MySQL（`?=username, ?=clientid`）、MongoDB（`authz_collection`）、LDAP（`mqttAcl` / `mqttPublishTopic` / `mqttSubscribeTopic` / `mqttAllTopic`）、HTTP Webhook（`http_authz_url`）与外部 gRPC 插件（`grpc_plugin`）。
5. **未命中回退**：由 `security.acl_nomatch_allow` 控制（默认 `true`，生产环境建议设为 `false`）。

### 2.2 挂载点、自动订阅、主题重写与主题指标

- **挂载点（Mountpoint）**：优先采用命名空间挂载点，其次采用全局 `security.mountpoint` 模板；自动保留 `$share/{group}/` 与 `$exclusive/` 前缀、放行 `$SYS/`，并在下行投递时透明剥离前缀。
- **自动订阅（`/api/v5/auto_subscribe`）**：客户端上线自动展开占位符并订阅（支持 `topic`/`qos`/`rh`/`rap`/`nl`），WAL 持久化。
- **主题重写（`/api/v5/topic_rewrite`）**：基于 MQTT 过滤器与 `regex-automata` 捕获组（`$0..$9`）重写发布或订阅主题，WAL 持久化。
- **主题指标（`/api/v5/topic_metrics`）**：无锁统计指定主题的 `messages.in/out/dropped` 及分 QoS 0/1/2 计数。

---

## 3. 多租户硬隔离与过载防护

### 3.1 多租户硬命名空间（`[[security.namespaces]]` / `/api/v5/namespaces`）

未配置命名空间时通过 ~1 ns 原子检查直接跳过；启用后提供严格多租户隔离：

- **租户归属解析优先级**：(1) 显式前缀（`name` / `mountpoint_prefix`）→ (2) 显式用户名/客户端 ID 绑定 → (3) `{ns}/user` 或 `{ns}:user` 用户名映射 → (4) `{ns}/cid` 或 `{ns}:cid` 客户端 ID 映射 → (5) X.509 证书 Subject `OU` / `CN`。
- **硬性隔离配额**：独立主题 `mountpoint_prefix`、无锁 CAS `max_sessions` 会话上限（RAII `NamespaceSessionLease` 自动归还）、原子双令牌桶 `max_messages_per_sec` 与 `max_bytes_per_sec` 发布限流、租户独立 `allow_anonymous` 策略及实时指标（`GET /api/v5/namespaces/{name}/metrics`）。

### 3.2 限流、抖动检测、过载保护、慢订阅与黑名单

| 防护机制 | 配置节 / 接口 | 核心行为 |
|---|---|---|
| **令牌桶限流器** | `[security.rate_limit.{listener,client}]` | 监听器级建连速率与突发控制；单客户端原子双桶消息速率与字节速率限制（`max_tracked_clients: 200,000`，字节超限拒绝时不消耗消息令牌）。 |
| **抖动检测（Flapping）** | `[security.flapping]` | 默认 `60s` 内断连超过 `15` 次即自动封禁该 `clientid` `300s`，触发 `flapping_detected:<clientid>` 告警并写入审计日志。 |
| **过载保护（Overload）** | `[security.overload]` | 基于 `max_connections`、`max_inflight_global`、`max_mqueue_global` 的高/低水位迟滞保护（默认 `85%` / `70%`），触发时拒绝新建连、延迟发布（`10 ms`）并将 `/readyz` 置为 `503`。 |
| **慢订阅监控** | `[security.slow_subs]` | 记录投递耗时超过 `threshold_ms`（默认 `500 ms`）的 Top-K（`1000`）慢订阅，支持 `whole`、`internal`、`response` 三种计时口径。 |
| **黑名单（Banned）** | `/api/v5/banned` | 支持按 `clientid`、`username`、`peerhost`、`peerhost_net`（IPv4/IPv6 CIDR）及可选 `until_ms` 封禁，在认证链之前及 SCRAM 认证完成时拦截。 |

---

## 4. 密钥库与外部 KMS（`/api/v5/vault/kms`）

`SecretVault`（`crates/relayx-security/src/vault/`）支持静态加密存储连接器密码、API 令牌等敏感凭据：

| KMS 提供商 | 配置值 | 密文前缀 | 实现机制 |
|---|---|---|---|
| **本地加密** | `"local"` | `enc:v1:` | 纯 Rust `ring` AES-256-GCM + AAD 认证加密与密钥轮换（`RELAYX_MASTER_KEY` / `RELAYX_MASTER_KEY_ID`）。 |
| **HashiCorp Vault** | `"vault"` | `enc:vault:v1:` | 调用 Vault Transit 引擎（`/v1/{mount}/encrypt/{key}` 与 `decrypt`）。 |
| **AWS KMS** | `"aws_kms"` | `enc:awskms:v1:` | 纯 Rust AWS SigV4 信封加密（`GenerateDataKey` / `Decrypt`）+ TTL 缓存 DEK。 |

可通过 `POST /api/v5/vault/kms/test` 或 `relayx-ctl kms test` 在线执行加解密往返自检。

---

## 5. 管理面 RBAC、作用域 API Key、企业 SSO 与 SIEM 审计导出

### 5.1 细粒度 RBAC 与 API Key（`crates/relayx-mgmt/src/rbac/`、`src/auth/`）

- **10 个资源域**：`clients`、`messaging`、`rules`、`bridges`、`security`、`cluster`、`gateways`、`plugins`、`configs`、`system`。
- **3 级权限**：`read`（只读）、`write`（常规运维变更）、`admin`（`security`、`configs`、`listeners` 及集群关键变更）。
- **内置角色**：`administrator`（全管理权限）、`operator`（业务读写、安全与配置只读）、`viewer`（全局只读）、`auditor`（除 `messaging` 外全局只读），并支持最多 1,024 条 `custom:<name>` 自定义策略与 API Key 级联细粒度 `permissions`。
- **作用域 API Key（`/api/v5/api_keys`）**：创建时一次性返回 `app_id` (`ak_*`) 与 `secret_key` (`sk_*`)，服务端加盐 SHA-256 存储、恒定时间校验，支持 `expired_at` 与启停开关。

### 5.2 企业级单点登录（SSO）

- **OIDC（`/api/v5/sso`、`/api/v5/sso/oidc/{login,callback}`）**：支持 HS256 与 RS256（远程 JWKS + 固定公钥）、一次性 CSRF `state` 与 `nonce`、`iss`/`aud`/`exp`/`nbf` 校验及 `role_claim` 角色映射。
- **SAML 2.0（`/api/v5/sso/saml/{metadata,login,acs}`）**：输出 SP Metadata XML，HTTP-Redirect `AuthnRequest`（deflate + base64url + `RelayState`），ACS 校验 `InResponseTo`、`Destination`、`Conditions`、`Audience` 与 XMLDSig（RSA-SHA256/SHA512/ECDSA），按 `role_attribute` 映射管理角色。
- **Direct LDAP v3 SSO（`/api/v5/sso/ldap`、`/api/v5/sso/ldap/login`）**：基于 `ldap3`（明文/LDAPS/StartTLS），支持服务账号搜索或 `user_dn_template`、用户 Simple Bind（禁空密码）以及 `memberOf` 组到角色的映射。

### 5.3 告警与 SIEM 审计导出（`/api/v5/alarms`、`/api/v5/audit`、`/api/v5/audit/export`）

- `AlarmManager` 维护实时告警与最多 5,000 条历史告警；`AuditLogger` 保留最多 20,000 条审计记录。
- `AuditExporter` 通过 4,096 有界异步通道非阻塞投递审计事件至：
  - **RFC 5424 Syslog**（UDP 或 TCP，可配 facility 与 app_name）
  - **批量 JSON HTTP Webhook**（默认 `batch_size: 64`、`flush_interval_ms: 1000`，支持自定义鉴权头）
- 可通过 `POST /api/v5/audit/export/test` 或 `relayx-ctl audit-export test` 立即验证连通性。
