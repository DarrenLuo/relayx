//! Authentication chain (`CONNECT`) and MQTT 5.0 Enhanced Auth (SCRAM-SHA-256) methods
//! for [`SecurityEngine`].

use super::{AuthRequest, AuthResult, ClientJwtPolicy, SecurityEngine};
use crate::{
    extract_plugin_id_and_config, extract_x509_identity_der, verify_password, AuthnSource,
    CinfoAuthenticator, CinfoDecision, DbAuthOutcome, LdapAuthProvider, MongoAuthProvider,
    RedisAuthOutcome, ScramCredential, ScramError, ScramServerState, ScramStepResult,
    SourceDecision, X509CertIdentity, AUTHN_SRC_BUILTIN, AUTHN_SRC_CINFO, AUTHN_SRC_HTTP,
    AUTHN_SRC_JWT, AUTHN_SRC_LDAP, AUTHN_SRC_MONGODB, AUTHN_SRC_MYSQL, AUTHN_SRC_POSTGRESQL,
    AUTHN_SRC_REDIS,
};
use std::sync::atomic::Ordering;

impl SecurityEngine {
    /// Authenticate a connecting client together with an optional X.509 peer certificate (DER).
    /// Enforces CRL/OCSP revocation when enabled and replaces or clears any previous client cert identity on takeover.
    pub async fn authenticate_with_cert(
        &self,
        req: &AuthRequest<'_>,
        peer_cert_der: Option<&[u8]>,
    ) -> AuthResult {
        if self.revocation.is_enabled() {
            if let Some(der) = peer_cert_der {
                let status = self.revocation.check_peer_cert_der(der).await;
                if !self.revocation.is_permitted(status) {
                    self.auth_failed_cnt.fetch_add(1, Ordering::Relaxed);
                    return AuthResult::Deny;
                }
            }
        }
        let identity = peer_cert_der.and_then(|der| extract_x509_identity_der(der).ok());
        self.authenticate_with_cert_identity(req, identity).await
    }

    /// Authenticate a connecting client together with an optional pre-parsed [`X509CertIdentity`].
    pub async fn authenticate_with_cert_identity(
        &self,
        req: &AuthRequest<'_>,
        identity: Option<X509CertIdentity>,
    ) -> AuthResult {
        match identity {
            Some(id) => {
                self.set_client_cert_identity(req.client_id, id);
                self.authenticate_internal(req, true).await
            }
            None => self.authenticate_internal(req, false).await,
        }
    }

    /// Authenticate a connecting MQTT client through Ban check + AuthN chain.
    /// Clears any stale per-client AuthZ cache, JWT ACL, and non-mTLS cert identity on session takeover.
    pub async fn authenticate(&self, req: &AuthRequest<'_>) -> AuthResult {
        self.authenticate_internal(req, false).await
    }

    async fn authenticate_internal(
        &self,
        req: &AuthRequest<'_>,
        preserve_cert: bool,
    ) -> AuthResult {
        self.reset_client_session_state(req.client_id, preserve_cert);

        if self.has_banned.load(Ordering::Acquire) && self.is_banned(req) {
            return self.record_auth_result(AuthResult::Banned);
        }

        if !self.has_any_authn_backend() {
            return self.record_auth_result(if self.config.allow_anonymous {
                AuthResult::Allow {
                    is_superuser: false,
                }
            } else {
                AuthResult::Deny
            });
        }

        for src in self.authn_chain.ordered_enabled_sources() {
            let outcome = match src.id.as_str() {
                AUTHN_SRC_CINFO => self.try_cinfo_auth(req),
                AUTHN_SRC_BUILTIN => self.try_builtin_auth(req),
                AUTHN_SRC_JWT => self.try_jwt_auth(req).await,
                AUTHN_SRC_REDIS => self.try_redis_auth(req).await,
                AUTHN_SRC_POSTGRESQL => self.try_pg_auth(req).await,
                AUTHN_SRC_MYSQL => self.try_mysql_auth(req).await,
                AUTHN_SRC_MONGODB => self.try_mongo_auth(req).await,
                AUTHN_SRC_LDAP => self.try_ldap_auth(req).await,
                AUTHN_SRC_HTTP => self.try_http_auth(req).await,
                _ if src.is_grpc_plugin() => self.try_grpc_plugin_auth(&src, req).await,
                _ => None,
            };
            match outcome {
                Some(res @ AuthResult::Allow { .. }) => {
                    self.authn_chain
                        .record_outcome(&src.id, SourceDecision::Allow);
                    return self.record_auth_result(res);
                }
                Some(res @ (AuthResult::Deny | AuthResult::Banned)) => {
                    self.authn_chain
                        .record_outcome(&src.id, SourceDecision::Deny);
                    return self.record_auth_result(res);
                }
                None => {
                    self.authn_chain
                        .record_outcome(&src.id, SourceDecision::Nomatch);
                }
            }
        }

        if self.config.allow_anonymous && req.username.is_none() && req.password.is_none() {
            self.record_auth_result(AuthResult::Allow {
                is_superuser: false,
            })
        } else {
            self.record_auth_result(AuthResult::Deny)
        }
    }

    fn reset_client_session_state(&self, client_id: &str, preserve_cert: bool) {
        self.authz_cache.invalidate_client(client_id);
        if self.has_jwt_acls.load(Ordering::Acquire) && self.jwt_acls.remove(client_id).is_some() {
            self.has_jwt_acls
                .store(!self.jwt_acls.is_empty(), Ordering::Release);
        }
        if !preserve_cert
            && self.has_client_certs.load(Ordering::Acquire)
            && self.client_certs.remove(client_id).is_some()
        {
            self.has_client_certs
                .store(!self.client_certs.is_empty(), Ordering::Release);
        }
    }

    fn has_any_authn_backend(&self) -> bool {
        self.cinfo_auth
            .as_ref()
            .is_some_and(CinfoAuthenticator::is_enabled)
            || !self.users.is_empty()
            || self.jwt_auth.is_enabled()
            || self.redis_auth.is_some()
            || self.pg_auth.as_ref().is_some_and(|p| p.is_enabled())
            || self.mysql_auth.as_ref().is_some_and(|m| m.is_enabled())
            || self
                .mongo_auth
                .as_ref()
                .is_some_and(MongoAuthProvider::is_enabled)
            || self
                .ldap_auth
                .as_ref()
                .is_some_and(LdapAuthProvider::is_enabled)
            || self.config.http_auth_url.is_some()
            || (self.has_plugin_auth_hook.load(Ordering::Acquire)
                && self.authn_chain.has_enabled_grpc_plugin())
    }

    fn record_auth_result(&self, result: AuthResult) -> AuthResult {
        match &result {
            AuthResult::Allow { .. } => {
                self.auth_success_cnt.fetch_add(1, Ordering::Relaxed);
            }
            AuthResult::Deny | AuthResult::Banned => {
                self.auth_failed_cnt.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    fn try_cinfo_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let cinfo = self.cinfo_auth.as_ref().filter(|c| c.is_enabled())?;
        let cert = self.get_client_cert_identity(req.client_id);
        match cinfo.evaluate(req, cert.as_ref()) {
            CinfoDecision::Allow => Some(AuthResult::Allow {
                is_superuser: false,
            }),
            CinfoDecision::AllowSuperuser => Some(AuthResult::Allow { is_superuser: true }),
            CinfoDecision::Deny => Some(AuthResult::Deny),
            CinfoDecision::Ignore => None,
        }
    }

    fn try_builtin_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        if self.users.is_empty() {
            return None;
        }
        let username = req.username?;
        let user = self.users.get(username).map(|u| u.value().clone())?;
        let pw = req.password.unwrap_or(&[]);
        if verify_password(pw, &user.salt, &user.password_hash) {
            Some(AuthResult::Allow {
                is_superuser: user.is_superuser,
            })
        } else {
            Some(AuthResult::Deny)
        }
    }

    async fn try_jwt_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        if !self.jwt_auth.is_enabled() {
            return None;
        }
        let token = std::str::from_utf8(req.password?).ok()?;
        let jwt_res = self
            .jwt_auth
            .verify(token, req.client_id, req.username)
            .await?;
        if !jwt_res.acl_rules.is_empty() || jwt_res.acl_nomatch.is_some() {
            self.jwt_acls.insert(
                req.client_id.to_string(),
                ClientJwtPolicy {
                    rules: jwt_res.acl_rules,
                    nomatch: jwt_res.acl_nomatch,
                },
            );
            self.has_jwt_acls.store(true, Ordering::Release);
            self.authz_cache.invalidate_client(req.client_id);
        }
        Some(AuthResult::Allow {
            is_superuser: jwt_res.is_superuser,
        })
    }

    async fn try_redis_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let redis = self.redis_auth.as_ref()?;
        let username = req.username?;
        let pw = req.password.unwrap_or(&[]);
        match redis.authenticate(username, pw).await {
            RedisAuthOutcome::Allow { is_superuser } => Some(AuthResult::Allow { is_superuser }),
            RedisAuthOutcome::Deny => Some(AuthResult::Deny),
            RedisAuthOutcome::Ignore => None,
        }
    }

    async fn try_pg_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let pg = self.pg_auth.as_ref()?;
        let username = req.username?;
        map_db_outcome(pg.authenticate(username, req.password.unwrap_or(&[])).await)
    }

    async fn try_mysql_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let mysql = self.mysql_auth.as_ref()?;
        let username = req.username?;
        map_db_outcome(
            mysql
                .authenticate(username, req.password.unwrap_or(&[]))
                .await,
        )
    }

    async fn try_mongo_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let mongo = self.mongo_auth.as_ref()?;
        map_db_outcome(mongo.authenticate(req).await)
    }

    async fn try_ldap_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let ldap = self.ldap_auth.as_ref()?;
        let username = req.username?;
        map_db_outcome(
            ldap.authenticate(username, req.password.unwrap_or(&[]))
                .await,
        )
    }

    async fn try_http_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let url = self.config.http_auth_url.as_deref()?;
        let cert_cn = self
            .get_client_cert_identity(req.client_id)
            .and_then(|c| c.common_name);
        let body = serde_json::json!({
            "clientid": req.client_id,
            "username": req.username.unwrap_or(""),
            "password": req.password.and_then(|b| std::str::from_utf8(b).ok()).unwrap_or(""),
            "peerhost": req.peer_ip,
            "cert_cn": cert_cn.unwrap_or_default(),
        });
        let resp = self.http_client.post(url).json(&body).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            return Some(AuthResult::Allow {
                is_superuser: false,
            });
        };
        let res = val
            .get("result")
            .and_then(|v| v.as_str())
            .unwrap_or("allow");
        let is_super = val
            .get("is_superuser")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        match res {
            "allow" => Some(AuthResult::Allow {
                is_superuser: is_super,
            }),
            "deny" => Some(AuthResult::Deny),
            _ => None,
        }
    }

    async fn try_grpc_plugin_auth(
        &self,
        src: &AuthnSource,
        req: &AuthRequest<'_>,
    ) -> Option<AuthResult> {
        let hook = self.plugin_auth_hook()?;
        let (plugin_id, plugin_cfg) = extract_plugin_id_and_config(&src.id, &src.config)?;
        map_db_outcome(hook.authenticate(plugin_id, plugin_cfg, req).await)
    }

    // -----------------------------------------------------------------------
    // MQTT 5.0 Enhanced Auth (SCRAM-SHA-256) Helpers
    // -----------------------------------------------------------------------

    /// Register a SCRAM-SHA-256 user credential (derives `StoredKey` + `ServerKey` via PBKDF2-HMAC-SHA256).
    pub fn add_scram_user(
        &self,
        username: String,
        password: &str,
        iterations: u32,
        is_superuser: bool,
    ) {
        let cred = ScramCredential::generate(password.as_bytes(), iterations, is_superuser);
        self.scram_users.insert(username, cred);
    }

    /// Insert a pre-derived [`ScramCredential`] for `username`.
    pub fn insert_scram_credential(&self, username: String, cred: ScramCredential) {
        self.scram_users.insert(username, cred);
    }

    /// Remove a SCRAM-SHA-256 user credential, returning `true` if it existed.
    pub fn remove_scram_user(&self, username: &str) -> bool {
        self.scram_users.remove(username).is_some()
    }

    /// Look up the stored [`ScramCredential`] for `username`.
    pub fn get_scram_credential(&self, username: &str) -> Option<ScramCredential> {
        self.scram_users.get(username).map(|e| e.value().clone())
    }

    /// Drive a connection's [`ScramServerState`] one step against the engine's SCRAM user store,
    /// enforcing ban checks and updating `auth_success_cnt`/`auth_failed_cnt`.
    pub fn scram_step(
        &self,
        state: &mut ScramServerState,
        auth_data: &[u8],
        client_id: &str,
        peer_ip: &str,
    ) -> ScramStepResult {
        let res = state.step(auth_data, |u| self.get_scram_credential(u));
        match &res {
            ScramStepResult::Success { username, .. } => {
                if self.has_banned.load(Ordering::Acquire) {
                    let req = AuthRequest {
                        client_id,
                        username: Some(username.as_str()),
                        password: None,
                        peer_ip,
                    };
                    if self.is_banned(&req) {
                        self.auth_failed_cnt.fetch_add(1, Ordering::Relaxed);
                        return ScramStepResult::Failed(ScramError::InvalidProof);
                    }
                }
                self.auth_success_cnt.fetch_add(1, Ordering::Relaxed);
            }
            ScramStepResult::Failed(_) => {
                self.auth_failed_cnt.fetch_add(1, Ordering::Relaxed);
            }
            ScramStepResult::Continue { .. } => {}
        }
        res
    }
}

fn map_db_outcome(outcome: DbAuthOutcome) -> Option<AuthResult> {
    match outcome {
        DbAuthOutcome::Allow { is_superuser } => Some(AuthResult::Allow { is_superuser }),
        DbAuthOutcome::Deny => Some(AuthResult::Deny),
        DbAuthOutcome::Ignore => None,
    }
}
