# Security, Multi-Tenancy & Governance

> **Language**: **English** | [简体中文](zh-CN/security.md) · [Documentation Hub](README.md)

RelayX implements defense-in-depth security across both the **MQTT data plane** (`relayx-security`) and the **Management control plane** (`relayx-mgmt`), all in 100% pure Rust without OpenSSL.

---

## 1. MQTT Client Authentication (`AuthnChain`)

`SecurityEngine` evaluates enabled authentication providers in deterministic chain order (dynamically reorderable via `front`, `rear`, `before:<id>`, `after:<id>` with per-source `matched`/`allow`/`deny`/`nomatch`/`failed` counters).

### 1.1 Supported Authentication Backends

| Canonical Source ID | Mechanism / Protocol | Key Capabilities |
|---|---|---|
| `cinfo` | ClientInfo Attribute Rules (`CinfoAuthConfig`) | Pre-compiled matchers (`exact`, `prefix`, `suffix`, `regex`, `cidr`) against `clientid`, `username`, `peerhost`, `cert_cn`, `cert_san` with optional negation and `allow` / `allow_superuser` / `deny` / `ignore` decisions. |
| `password_based:built_in_database` | Built-in WAL-Persisted Users | Constant-time verification for bare SHA-256 hex, `$sha256$`, `$sha512$`, `$pbkdf2-sha256$i=<N>$` (up to 2M iterations via `ring::pbkdf2`), and `$plain$`. Includes RFC 4180 CSV bulk user importer (`POST /api/v5/authentication/users/import_csv`, cap 100,000 rows). |
| `jwt` | JWT / Remote JWKS (`jsonwebtoken 9` + `ring`) | `HS256`, `HS384`, `HS512`, and `RS256` (>= 2048-bit RSA modulus). Validates `exp`, `nbf`, optional `clientid`/`username`/`is_superuser`, extracts inline `acl` + `acl_nomatch` claims. `JwksCache` supports `kid` rotation (`refresh_interval_secs: 300`), `min_refresh_gap_secs: 5`, negative-cache DoS throttling (`negative_cache_ttl_secs: 30`), and 1 MiB response cap. Token passed in MQTT `password`. |
| `password_based:redis` | Redis (`redis 0.29`, RESP2/RESP3) | Plain TCP or `rediss://` TLS (`rustls` + `ring`). Runs `HMGET {key_prefix}{username} {password_hash_field} {salt_field} {is_superuser_field}` (default prefix `"mqtt_user:"`). *(AuthN only.)* |
| `password_based:postgresql` | PostgreSQL Wire v3 (`tokio-postgres 0.7`) | `Trust`, `CleartextPassword`, `MD5Password`, `SCRAM-SHA-256`, `SSLRequest` TLS, bounded pool (`1..=64`, default `8`), parameterized `$1` query. |
| `password_based:mysql` | MySQL 4.1 Wire (`mysql_async 0.35`) | `mysql_native_password`, `caching_sha2_password`, `CLIENT_SSL` (`rustls` + `ring`), bounded pool (`1..=64`, default `8`), prepared `?` query. |
| `password_based:mongodb` | MongoDB (`mongodb 3.10`) | `mongodb://` & `mongodb+srv://` with `rustls` TLS, BSON `filter` templates (`${username}`, `${clientid}`, `${peerhost}`, `${cert_cn}`), configurable `hash_algorithm`. |
| `password_based:ldap` | LDAP v3 / LDAPS / StartTLS (`ldap3 0.12`) | Plaintext (`389`), LDAPS (`636`), RFC 4511 StartTLS, RFC 2696 Simple Paged Results (`page_size`), cancel-safe bounded `LdapPool` (default 8), `hash` (`{SHA256}`, `{SSHA256}`, `{PLAIN}`, `pbkdf2_sha256:`) or `bind` mode (rejects empty passwords to prevent anonymous-bind bypass), RFC 4515 filter & RFC 4514 DN escaping. |
| `password_based:http` | HTTP Webhook (`http_auth_url`) | `POST` JSON `{clientid, username, password, peerhost, cert_cn}` (3s timeout); expects `{result: "allow"|"deny"|"ignore", is_superuser: bool}`. |
| `grpc_plugin` / `grpc_plugin:<id>` | External gRPC Connector Plugin | Calls `ConnectorPlugin/Authenticate` via `ExternalPluginAuthHook` (zero-overhead atomic bypass when unregistered). |

### 1.2 MQTT 5.0 Enhanced Authentication (`AUTH` `0x18` / `0x19`)

Implemented in `relayx-core/src/enhanced_auth.rs` & `relayx-security/src/scram.rs` (`MAX_AUTH_ROUNDS = 4`):
- Supported `AuthenticationMethod` values: `"PLAIN"`, `"JWT"`, `"CHALLENGE-PLAIN"`, and **`"SCRAM-SHA-256"`** (RFC 5802 / RFC 7677 via `ring`, iterations `4,096..=1,000,000`, constant-time signature checks, and MQTT 5.0 Re-Authentication `0x19`).

### 1.3 X.509 mTLS & Certificate Revocation (CRL + OCSP)

When `tls_ca_cert_path` is configured:
- `x509-parser 0.18` extracts `X509CertIdentity` (`common_name`, `organization`, `organizational_unit`, `subject_dn`, SAN DNS/email/URI/IP) for `cinfo` rules, Multi-Tenant Namespace matching, mountpoints, and `${cert_cn}` placeholders.
- `RevocationChecker` (`[security.revocation]`) checks:
  1. Local `CrlCache` (auto-detects PEM or DER CRL; live-reloadable via `POST /api/v5/revocation/crl/reload`).
  2. RFC 6960 HTTP `OcspChecker` (`x509-ocsp` + `x509-cert` + `der`, SHA-256 `CertID`, static `responder_url` or cert AIA URI, TTL cache default `300s` / `10,000` entries, 64 KiB cap).
  - `fail_closed = true` rejects certificates whose status is `unknown` (default `false`).

---

## 2. MQTT Authorization (`AuthZ`), Caching & Routing Extensions

### 2.1 Evaluation Pipeline

1. **Superuser Bypass**: Authenticated superusers bypass ACL checks.
2. **Per-Client Bounded LRU Cache (`AuthzCache`)**: Defaults to `enabled: true`, `max_size_per_client: 64`, `ttl_secs: 60`, `max_clients: 100,000`. Global `O(1)` atomic generation bump invalidates all entries immediately on any ACL rule mutation.
3. **Local Synchronous Sources**:
   - **JWT ACL Claims** (`jwt_acl`): EMQX v5 object map (`pub`/`sub`/`all`/`deny_pub`/`deny_sub`/`deny_all`) or rule array `[{permission, action, topic}]`, plus per-token `acl_nomatch`.
   - **Built-in Static ACL Rules** (`built_in_database`): Matches `action` (`publish`/`subscribe`/`all`), optional `username`, `clientid`, `ipaddr` (exact IP or IPv4/IPv6 CIDR via `ipnet`), and `topic` (supports `eq <topic>` exact match, MQTT `+`/`#` wildcards, and `${clientid}` / `${username}` / `${peerhost}` / `${cert_cn}` placeholders).
4. **External Async Sources (`AuthzChain` order)**: PostgreSQL (`$1=username, $2=clientid`), MySQL (`?=username, ?=clientid`), MongoDB (`authz_collection`), LDAP (`mqttAcl` / `mqttPublishTopic` / `mqttSubscribeTopic` / `mqttAllTopic`), HTTP Webhook (`http_authz_url`), and External gRPC Connector Plugins (`grpc_plugin`).
5. **Fallback**: `security.acl_nomatch_allow` (default `true`; recommended `false` in production).

### 2.2 Mountpoints, Auto-Subscribe, Topic Rewrite & Topic Metrics

- **Mountpoints**: Namespace mountpoint takes precedence over global `security.mountpoint` (supports `${clientid}`, `${username}`, `${peerhost}`, `${cert_cn}`). Preserves `$share/{group}/` and `$exclusive/` prefixes, leaves `$SYS/` untouched, and automatically strips the prefix on outbound delivery.
- **Auto-Subscribe (`/api/v5/auto_subscribe`)**: Automatically subscribes clients upon connect with placeholder expansion (`topic`, `qos`, `rh`, `rap`, `nl`). WAL-persisted.
- **Topic Rewrite (`/api/v5/topic_rewrite`)**: Matches MQTT topic filters and applies `regex-automata` capture groups (`$0..$9`) + client placeholders for `publish`, `subscribe`, or `all`. WAL-persisted.
- **Topic Metrics (`/api/v5/topic_metrics`)**: Lock-free per-topic `messages.in/out/dropped` and per-QoS 0/1/2 counters.

---

## 3. Multi-Tenant Hard Namespaces & Traffic Protection

### 3.1 Multi-Tenant Hard Namespaces (`[[security.namespaces]]` / `/api/v5/namespaces`)

Provides strict tenant isolation with ~1 ns atomic bypass when no namespaces are configured:

- **Tenant Resolution Precedence**: (1) explicit prefix (`name` / `mountpoint_prefix`) → (2) explicit username/clientid binding → (3) `{ns}/user` or `{ns}:user` username prefix → (4) `{ns}/cid` or `{ns}:cid` clientid prefix → (5) X.509 Subject `OU`, then `CN`.
- **Hard Enforcements**:
  - Dedicated topic `mountpoint_prefix` (tenants cannot read or publish across tenant boundaries).
  - Lock-free CAS `max_sessions` quota (`NamespaceSessionLease` RAII guard).
  - Atomic dual token-bucket `max_messages_per_sec` & `max_bytes_per_sec` publish rate limits.
  - Per-tenant `allow_anonymous` policy and live metrics (`GET /api/v5/namespaces/{name}/metrics`).

### 3.2 Rate Limiting, Flapping, Overload, Slow Subs & Banned List

| Mechanism | Config Section | Key Behavior |
|---|---|---|
| **Token-Bucket Rate Limiter** | `[security.rate_limit.{listener,client}]` | Listener connection rate + burst; per-client atomic dual-bucket message & byte rate (`max_tracked_clients: 200,000`, byte rejection does not consume message tokens). |
| **Flapping Detection** | `[security.flapping]` | Default `max_count: 15` disconnects in `window_time_secs: 60` → automatically bans `clientid` for `ban_time_secs: 300`, raises alarm `flapping_detected:<clientid>`, and records an audit event. |
| **Overload Protection** | `[security.overload]` | High/low watermark hysteresis (`85%` / `70%`) across `max_connections`, `max_inflight_global`, and `max_mqueue_global`. Sheds new connections (`shed_new_connections: true`), delays publishes (`delay_publish_ms: 10`), and flips `/readyz` to `503`. |
| **Slow Subscriptions** | `[security.slow_subs]` | Tracks top-K (`1000`) slow deliveries exceeding `threshold_ms` (`500 ms`), supporting `whole`, `internal`, or `response` latency timing. |
| **Banned List** | `/api/v5/banned` | Blocks `clientid`, `username`, `peerhost`, or `peerhost_net` (IPv4/IPv6 CIDR) with optional `until_ms` expiry. Checked prior to AuthN and on SCRAM completion. |

---

## 4. Secret Vault & External KMS (`/api/v5/vault/kms`)

`SecretVault` (`crates/relayx-security/src/vault/`) encrypts sensitive credentials at rest (connector passwords, API tokens, webhook secrets) via three pluggable KMS providers:

| Provider | Value | Ciphertext Prefix | Mechanism |
|---|---|---|---|
| **Local** | `"local"` | `enc:v1:` | Pure-Rust `ring` AES-256-GCM with AAD & key rotation (`RELAYX_MASTER_KEY` / `RELAYX_MASTER_KEY_ID`). |
| **HashiCorp Vault** | `"vault"` | `enc:vault:v1:` | Vault Transit secrets engine (`/v1/{mount}/encrypt/{key}` & `decrypt`). |
| **AWS KMS** | `"aws_kms"` | `enc:awskms:v1:` | Pure-Rust AWS SigV4 envelope encryption (`GenerateDataKey` / `Decrypt`) with TTL-cached DEKs. |

Verify live KMS round-trip encryption/decryption with `POST /api/v5/vault/kms/test` or `relayx-ctl kms test`.

---

## 5. Management Plane RBAC, Scoped API Keys, Enterprise SSO & SIEM Audit

### 5.1 Fine-Grained RBAC & API Keys (`crates/relayx-mgmt/src/rbac/`, `src/auth/`)

- **10 Resource Domains**: `clients`, `messaging`, `rules`, `bridges`, `security`, `cluster`, `gateways`, `plugins`, `configs`, `system`.
- **3 Access Levels**: `read` (`GET`/`HEAD`/`OPTIONS`), `write` (operational mutations), `admin` (`security`, `configs`, `listeners`, and privileged cluster mutations).
- **Built-in Roles**: `administrator` (full `Admin`), `operator` (`Write` operational, `Read` security/configs), `viewer` (`Read` all), `auditor` (`Read` all except `messaging`), plus `custom:<name>` policies (up to 1,024) and inline per-API-key `permissions`.
- **Scoped API Keys (`/api/v5/api_keys`)**: Returns one-time `app_id` (`ak_*`) and `secret_key` (`sk_*`), stored as salted SHA-256 with constant-time verification, optional `expired_at`, and `enable` toggle.

### 5.2 Enterprise Single Sign-On (SSO)

- **OIDC (`/api/v5/sso`, `/api/v5/sso/oidc/{login,callback}`)**: HS256 & RS256 (remote JWKS + pinned key), single-use CSRF `state` & `nonce` (TTL 30–3600s), `iss`/`aud`/`exp`/`nbf` validation, `role_claim` → `RbacRole` mapping.
- **SAML 2.0 (`/api/v5/sso/saml/{metadata,login,acs}`)**: SP Metadata XML, HTTP-Redirect `AuthnRequest` (raw deflate + base64url + `RelayState`), ACS assertion validation (`InResponseTo`, `Destination`, `Conditions`, `Audience`, and XMLDSig RSA-SHA256/SHA512/ECDSA via `x509-parser` + `ring`), `role_attribute` → `role_mapping`.
- **Direct LDAP v3 SSO (`/api/v5/sso/ldap`, `/api/v5/sso/ldap/login`)**: Plaintext, LDAPS, or StartTLS via `ldap3` (`rustls`/`ring`), service bind + RFC 4515 subtree search or `user_dn_template`, non-empty password Simple Bind, `memberOf` group DN/CN → `role_mapping`.

### 5.3 Alarms & SIEM Audit Export (`/api/v5/alarms`, `/api/v5/audit`, `/api/v5/audit/export`)

- `AlarmManager` tracks active alarms + up to 5,000 historical alarms; `AuditLogger` retains up to 20,000 management/security audit entries.
- `AuditExporter` asynchronously streams audit events over a bounded 4,096-entry channel to:
  - **RFC 5424 Syslog** (UDP or TCP, configurable facility & app name)
  - **Batched JSON HTTP Webhook** (configurable `batch_size: 64`, `flush_interval_ms: 1000`, and auth header)
- Test delivery live via `POST /api/v5/audit/export/test` or `relayx-ctl audit-export test`.
