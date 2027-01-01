//! MongoDB AuthN & AuthZ Provider backed by official pure-Rust `mongodb 3.10.2` (`rustls-tls` + `ring`).
//!
//! Mirrors EMQX `emqx_authn_mongodb` / `emqx_authz_mongodb`:
//! - Parameterized BSON document queries with `${username}`, `${clientid}`, `${peerhost}`, and
//!   `${cert_cn}` placeholder expansion.
//! - Salted `SHA-256`, `SHA-512`, and `PBKDF2-HMAC-SHA256` password verification using
//!   `subtle::ConstantTimeEq`.
//! - Supports both EMQX per-user ACL documents (`publish`/`subscribe`/`all`/`rules`) and
//!   row-style ACL rule documents (`permission`, `action`, `topic`/`topics`).

use crate::auth_ext::PasswordHashAlgo;
use serde::{Deserialize, Serialize};
#[cfg(feature = "external-db")]
use {
    crate::auth_ext::{verify_password, verify_password_async, DbAuthOutcome},
    crate::pg_auth::ensure_rustls_ring_provider,
    crate::{
        acl_topic_matches, action_matches, expand_client_placeholders, AclAction, AuthRequest,
        ClientSecurityCtx,
    },
    mongodb::bson::{self, doc, Bson, Document},
    mongodb::options::ClientOptions,
    mongodb::Client,
    std::borrow::Cow,
    std::io,
    std::time::Duration,
    tokio::sync::OnceCell,
};

const DEFAULT_MAX_ACL_DOCS: usize = 256;

/// Configuration for the MongoDB AuthN & AuthZ provider (`emqx_authn_mongodb` / `emqx_authz_mongodb`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MongoAuthConfig {
    /// Enable MongoDB authentication and authorization.
    pub enabled: bool,
    /// MongoDB connection URI (`mongodb://...` or `mongodb+srv://...`, TLS via `rustls` + `ring`).
    pub uri: String,
    /// Target MongoDB database name.
    pub database: String,
    /// Collection containing MQTT user authentication documents.
    pub collection: String,
    /// Optional collection containing MQTT ACL authorization documents (`None` disables AuthZ).
    pub authz_collection: Option<String>,
    /// Document field storing the MQTT username (default `"username"`).
    pub username_field: String,
    /// Document field storing the password hash (default `"password_hash"`).
    pub password_hash_field: String,
    /// Document field storing the per-user password salt (default `"salt"`).
    pub salt_field: String,
    /// Document field storing the superuser flag (default `"is_superuser"`).
    pub is_superuser_field: String,
    /// Password hashing algorithm used when stored hashes omit an explicit `$...$` algorithm prefix.
    pub hash_algorithm: PasswordHashAlgo,
    /// Optional custom JSON/BSON filter template for AuthN queries (supports `${username}` etc.).
    pub filter: Option<serde_json::Value>,
    /// Optional custom JSON/BSON filter template for AuthZ queries (defaults to `$or` on username/clientid).
    pub authz_filter: Option<serde_json::Value>,
    /// Connect, server-selection, and per-query timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum ACL documents evaluated per authorization query (default `256`).
    pub max_acl_docs: usize,
}

impl Default for MongoAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            uri: "mongodb://127.0.0.1:27017".to_string(),
            database: "mqtt".to_string(),
            collection: "mqtt_user".to_string(),
            authz_collection: Some("mqtt_acl".to_string()),
            username_field: "username".to_string(),
            password_hash_field: "password_hash".to_string(),
            salt_field: "salt".to_string(),
            is_superuser_field: "is_superuser".to_string(),
            hash_algorithm: PasswordHashAlgo::Sha256,
            filter: None,
            authz_filter: None,
            timeout_ms: 3000,
            max_acl_docs: DEFAULT_MAX_ACL_DOCS,
        }
    }
}

/// Async MongoDB AuthN & AuthZ provider backed by `mongodb::Client` (`rustls-tls` + `ring`).
#[cfg(feature = "external-db")]
pub struct MongoAuthProvider {
    config: MongoAuthConfig,
    client: OnceCell<Client>,
}

#[cfg(feature = "external-db")]
impl std::fmt::Debug for MongoAuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MongoAuthProvider")
            .field("enabled", &self.config.enabled)
            .field("database", &self.config.database)
            .field("collection", &self.config.collection)
            .field("authz_collection", &self.config.authz_collection)
            .finish()
    }
}

#[cfg(feature = "external-db")]
impl MongoAuthProvider {
    /// Construct a new MongoDB AuthN/AuthZ provider with lazy client pool initialization.
    pub fn new(config: MongoAuthConfig) -> Self {
        Self {
            config,
            client: OnceCell::new(),
        }
    }

    /// Return `true` when this MongoDB provider is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Return `true` when MongoDB AuthZ is enabled with a non-empty `authz_collection`.
    #[inline]
    pub fn has_authz(&self) -> bool {
        self.config.enabled
            && self
                .config
                .authz_collection
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty())
    }

    /// Borrow the underlying [`MongoAuthConfig`].
    pub fn config(&self) -> &MongoAuthConfig {
        &self.config
    }

    /// Verify connectivity to the configured MongoDB deployment using `{ ping: 1 }`.
    pub async fn ping(&self) -> io::Result<()> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        let client = self.get_or_init_client(timeout).await?;
        let db = client.database(&self.config.database);
        tokio::time::timeout(timeout, db.run_command(doc! { "ping": 1 }))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MongoDB ping timeout"))?
            .map_err(map_mongo_err)?;
        Ok(())
    }

    /// Authenticate a connecting MQTT client against the configured MongoDB collection.
    pub async fn authenticate(&self, req: &AuthRequest<'_>) -> DbAuthOutcome {
        if !self.config.enabled {
            return DbAuthOutcome::Ignore;
        }
        let Some(username) = req.username else {
            return DbAuthOutcome::Ignore;
        };
        let password = req.password.unwrap_or(&[]);
        let filter = build_authn_filter(&self.config, req, username);
        match self.find_user_doc(filter).await {
            Ok(Some(user_doc)) => {
                if password.is_empty() {
                    return DbAuthOutcome::Deny;
                }
                let Some(hash) = doc_str(&user_doc, &self.config.password_hash_field) else {
                    return DbAuthOutcome::Ignore;
                };
                let hash = mongo_digest(hash, self.config.hash_algorithm);
                let salt = doc_str(&user_doc, &self.config.salt_field).unwrap_or("");
                if verify_password_async(password, salt, &hash).await {
                    DbAuthOutcome::Allow {
                        is_superuser: doc_bool(&user_doc, &self.config.is_superuser_field),
                    }
                } else {
                    DbAuthOutcome::Deny
                }
            }
            Ok(None) => DbAuthOutcome::Ignore,
            Err(err) => {
                tracing::debug!("MongoDB AuthN query failed for {}: {}", username, err);
                DbAuthOutcome::Ignore
            }
        }
    }

    /// Authorize an MQTT `PUBLISH` or `SUBSCRIBE` action against the MongoDB AuthZ collection.
    pub async fn authorize(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        self.authorize_with_cert(ctx, None, action, topic).await
    }

    /// Authorize an MQTT action with an optional X.509 certificate CN for `${cert_cn}` placeholders.
    pub async fn authorize_with_cert(
        &self,
        ctx: &ClientSecurityCtx,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        self.authorize_strict(ctx, cert_cn, action, topic)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "MongoDB authorization failed");
                None
            })
    }

    /// Evaluate ACLs while distinguishing backend failures from no match.
    pub async fn authorize_strict(
        &self,
        ctx: &ClientSecurityCtx,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> io::Result<Option<bool>> {
        if !self.has_authz() {
            return Ok(None);
        }
        let filter = build_authz_filter(&self.config, ctx, cert_cn);
        let docs = self.find_acl_docs(filter).await?;
        Ok(evaluate_mongo_acl_docs(&docs, ctx, cert_cn, action, topic))
    }

    async fn get_or_init_client(&self, timeout: Duration) -> io::Result<&Client> {
        self.client
            .get_or_try_init(|| async {
                ensure_rustls_ring_provider();
                let mut opts =
                    tokio::time::timeout(timeout, ClientOptions::parse(&self.config.uri))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "MongoDB URI parse timeout")
                        })?
                        .map_err(map_mongo_err)?;
                opts.connect_timeout = Some(timeout);
                opts.server_selection_timeout = Some(timeout);
                opts.app_name = Some("relayx-security".to_string());
                Client::with_options(opts).map_err(map_mongo_err)
            })
            .await
    }

    async fn find_user_doc(&self, filter: Document) -> io::Result<Option<Document>> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        let client = self.get_or_init_client(timeout).await?;
        let coll = client
            .database(&self.config.database)
            .collection::<Document>(&self.config.collection);
        tokio::time::timeout(timeout, coll.find_one(filter))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MongoDB AuthN query timeout"))?
            .map_err(map_mongo_err)
    }

    async fn find_acl_docs(&self, filter: Document) -> io::Result<Vec<Document>> {
        let Some(coll_name) = self.config.authz_collection.as_deref() else {
            return Ok(Vec::new());
        };
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        let max_docs = self.config.max_acl_docs.max(1);
        let client = self.get_or_init_client(timeout).await?;
        let coll = client
            .database(&self.config.database)
            .collection::<Document>(coll_name);

        let fut = async {
            let mut cursor = coll.find(filter).await.map_err(map_mongo_err)?;
            let mut docs = Vec::new();
            while cursor.advance().await.map_err(map_mongo_err)? {
                docs.push(cursor.deserialize_current().map_err(map_mongo_err)?);
                if docs.len() >= max_docs {
                    break;
                }
            }
            Ok::<_, io::Error>(docs)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MongoDB AuthZ query timeout"))?
    }
}

/// Evaluate a single MongoDB user document against `password` using [`MongoAuthConfig`].
#[cfg(feature = "external-db")]
pub fn evaluate_mongo_authn_doc(
    user_doc: &Document,
    password: &[u8],
    config: &MongoAuthConfig,
) -> DbAuthOutcome {
    if password.is_empty() {
        return DbAuthOutcome::Deny;
    }
    let Some(stored_hash) = doc_str(user_doc, &config.password_hash_field) else {
        return DbAuthOutcome::Ignore;
    };
    let salt = doc_str(user_doc, &config.salt_field).unwrap_or("");
    let is_superuser = doc_bool(user_doc, &config.is_superuser_field);

    if verify_mongo_password(password, salt, stored_hash, config.hash_algorithm) {
        DbAuthOutcome::Allow { is_superuser }
    } else {
        DbAuthOutcome::Deny
    }
}

/// Constant-time password verifier supporting prefixed (`$sha512$`, `$pbkdf2-sha256$`) and bare
/// algorithm-configured digests via `subtle::ConstantTimeEq`.
#[cfg(feature = "external-db")]
pub fn verify_mongo_password(
    password: &[u8],
    salt: &str,
    stored_hash: &str,
    algo: PasswordHashAlgo,
) -> bool {
    verify_password(password, salt, &mongo_digest(stored_hash, algo))
}

#[cfg(feature = "external-db")]
fn mongo_digest(hash: &str, algo: PasswordHashAlgo) -> Cow<'_, str> {
    let hash = hash.trim();
    if crate::auth_ext::password::has_digest_prefix(hash) {
        return Cow::Borrowed(hash);
    }
    match algo {
        PasswordHashAlgo::Sha256 => Cow::Borrowed(hash),
        PasswordHashAlgo::Sha512 => Cow::Owned(format!("$sha512${hash}")),
        PasswordHashAlgo::Pbkdf2Sha256 { iterations } => {
            Cow::Owned(format!("$pbkdf2-sha256$i={iterations}${hash}"))
        }
    }
}

/// Evaluate MongoDB ACL documents against the client context, action, and concrete topic.
///
/// Supports:
/// 1. Nested `rules` subdocuments (`[{ permission, action, topic | topics }]`),
/// 2. Row-style ACL documents (`{ permission, action, topic | topics }`), and
/// 3. EMQX `emqx_authz_mongodb` action-keyed arrays (`publish`, `subscribe`, `all`).
#[cfg(feature = "external-db")]
pub fn evaluate_mongo_acl_docs(
    docs: &[Document],
    ctx: &ClientSecurityCtx,
    cert_cn: Option<&str>,
    action: AclAction,
    topic: &str,
) -> Option<bool> {
    for acl_doc in docs {
        if let Some(decision) = evaluate_single_acl_doc(acl_doc, ctx, cert_cn, action, topic) {
            return Some(decision);
        }
    }
    None
}

#[cfg(feature = "external-db")]
fn evaluate_single_acl_doc(
    acl_doc: &Document,
    ctx: &ClientSecurityCtx,
    cert_cn: Option<&str>,
    action: AclAction,
    topic: &str,
) -> Option<bool> {
    if let Ok(rules) = acl_doc.get_array("rules") {
        for item in rules {
            if let Some(subdoc) = item.as_document() {
                if let Some(dec) = evaluate_rule_doc(subdoc, ctx, cert_cn, action, topic) {
                    return Some(dec);
                }
            }
        }
    }
    if let Some(dec) = evaluate_rule_doc(acl_doc, ctx, cert_cn, action, topic) {
        return Some(dec);
    }

    let perm = doc_str(acl_doc, "permission").unwrap_or("allow");
    let allow = perm.eq_ignore_ascii_case("allow");
    let action_key = match action {
        AclAction::Publish => "publish",
        AclAction::Subscribe => "subscribe",
    };
    for key in [action_key, "all"] {
        if matches_topic_field(acl_doc, key, ctx, cert_cn, topic) {
            return Some(allow);
        }
    }
    None
}

#[cfg(feature = "external-db")]
fn evaluate_rule_doc(
    rule_doc: &Document,
    ctx: &ClientSecurityCtx,
    cert_cn: Option<&str>,
    action: AclAction,
    topic: &str,
) -> Option<bool> {
    let rule_action = doc_str(rule_doc, "action")?;
    if !action_matches(rule_action, action) {
        return None;
    }
    let perm = doc_str(rule_doc, "permission").unwrap_or("allow");
    let matched = matches_topic_field(rule_doc, "topic", ctx, cert_cn, topic)
        || matches_topic_field(rule_doc, "topics", ctx, cert_cn, topic);
    matched.then(|| perm.eq_ignore_ascii_case("allow"))
}

#[cfg(feature = "external-db")]
fn matches_topic_field(
    doc: &Document,
    field: &str,
    ctx: &ClientSecurityCtx,
    cert_cn: Option<&str>,
    topic: &str,
) -> bool {
    match doc.get(field) {
        Some(Bson::String(pat)) => acl_topic_matches(
            pat,
            topic,
            &ctx.client_id,
            ctx.username.as_deref(),
            &ctx.peer_ip,
            cert_cn,
        ),
        Some(Bson::Array(arr)) => arr.iter().any(|item| {
            item.as_str().is_some_and(|pat| {
                acl_topic_matches(
                    pat,
                    topic,
                    &ctx.client_id,
                    ctx.username.as_deref(),
                    &ctx.peer_ip,
                    cert_cn,
                )
            })
        }),
        _ => false,
    }
}

#[cfg(feature = "external-db")]
fn build_authn_filter(config: &MongoAuthConfig, req: &AuthRequest<'_>, username: &str) -> Document {
    if let Some(template) = &config.filter {
        let expanded =
            expand_json_placeholders(template, req.client_id, Some(username), req.peer_ip, None);
        if let Ok(doc) = bson::to_document(&expanded) {
            return doc;
        }
    }
    let mut filter = Document::new();
    filter.insert(&config.username_field, username);
    filter
}

#[cfg(feature = "external-db")]
fn build_authz_filter(
    config: &MongoAuthConfig,
    ctx: &ClientSecurityCtx,
    cert_cn: Option<&str>,
) -> Document {
    if let Some(template) = &config.authz_filter {
        let expanded = expand_json_placeholders(
            template,
            &ctx.client_id,
            ctx.username.as_deref(),
            &ctx.peer_ip,
            cert_cn,
        );
        if let Ok(doc) = bson::to_document(&expanded) {
            return doc;
        }
    }
    let mut branches: Vec<Bson> = vec![Bson::Document(doc! { "clientid": &ctx.client_id })];
    if let Some(u) = ctx.username.as_deref() {
        let mut user_branch = Document::new();
        user_branch.insert(&config.username_field, u);
        branches.push(Bson::Document(user_branch));
    }
    doc! { "$or": branches }
}

#[cfg(feature = "external-db")]
fn expand_json_placeholders(
    val: &serde_json::Value,
    client_id: &str,
    username: Option<&str>,
    peer_ip: &str,
    cert_cn: Option<&str>,
) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(
            expand_client_placeholders(s, client_id, username, peer_ip, cert_cn).into_owned(),
        ),
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|v| expand_json_placeholders(v, client_id, username, peer_ip, cert_cn))
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        expand_json_placeholders(v, client_id, username, peer_ip, cert_cn),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(feature = "external-db")]
fn doc_str<'a>(doc: &'a Document, field: &str) -> Option<&'a str> {
    doc.get(field).and_then(Bson::as_str)
}

#[cfg(feature = "external-db")]
fn doc_bool(doc: &Document, field: &str) -> bool {
    match doc.get(field) {
        Some(Bson::Boolean(b)) => *b,
        Some(Bson::Int32(n)) => *n != 0,
        Some(Bson::Int64(n)) => *n != 0,
        Some(Bson::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "t"
        ),
        _ => false,
    }
}

#[cfg(feature = "external-db")]
fn map_mongo_err(err: mongodb::error::Error) -> io::Error {
    io::Error::other(err.to_string())
}

#[cfg(all(test, feature = "external-db"))]
mod tests;
