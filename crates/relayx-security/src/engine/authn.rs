//! Authentication chain (`CONNECT`) and MQTT 5.0 Enhanced Auth (SCRAM-SHA-256) methods
//! for [`SecurityEngine`].

use super::{
    http_decision, AuthRequest, AuthResult, ClientJwtPolicy, HttpDecision,
    PendingClientSecurityState, SecurityEngine, StagedAuthOutcome,
};
use crate::{
    extract_plugin_id_and_config, extract_x509_identity_der, verify_password_async, AuthnSource,
    CinfoAuthenticator, CinfoDecision, DbAuthOutcome, ScramCredential, ScramError,
    ScramServerState, ScramStepResult, SourceDecision, X509CertIdentity, AUTHN_SRC_BUILTIN,
    AUTHN_SRC_CINFO, AUTHN_SRC_HTTP, AUTHN_SRC_JWT,
};
#[cfg(feature = "external-db")]
use crate::{
    LdapAuthProvider, MongoAuthProvider, RedisAuthOutcome, AUTHN_SRC_LDAP, AUTHN_SRC_MONGODB,
    AUTHN_SRC_MYSQL, AUTHN_SRC_POSTGRESQL, AUTHN_SRC_REDIS,
};
use std::sync::atomic::Ordering;

impl SecurityEngine {
    /// Parse an X.509 peer identity and enforce synchronous CRL policy.
    /// Staged authentication additionally checks the OCSP responder when configured.
    pub fn parse_and_check_peer_cert(
        &self,
        peer_cert_der: &[u8],
    ) -> Result<X509CertIdentity, AuthResult> {
        if !self
            .revocation
            .is_permitted(self.revocation.check_crl_der(peer_cert_der))
        {
            return Err(AuthResult::Deny);
        }
        extract_x509_identity_der(peer_cert_der).map_err(|_| AuthResult::Deny)
    }

    /// Evaluate a candidate CONNECT without modifying the installed session.
    pub async fn authenticate_staged(
        &self,
        req: &AuthRequest<'_>,
        peer_cert_der: Option<&[u8]>,
    ) -> StagedAuthOutcome {
        let Some(der) = peer_cert_der else {
            return self.stage_identity(req, None).await;
        };
        let identity = if self.revocation.ocsp.is_enabled() {
            let status = self.revocation.check_peer_cert_der(der).await;
            if self.revocation.is_permitted(status) {
                extract_x509_identity_der(der).map_err(|_| AuthResult::Deny)
            } else {
                Err(AuthResult::Deny)
            }
        } else {
            self.parse_and_check_peer_cert(der)
        };
        match identity {
            Ok(cert) => self.stage_identity(req, Some(cert)).await,
            Err(result) => StagedAuthOutcome {
                result: self.record_auth_result(result),
                pending: PendingClientSecurityState::default(),
            },
        }
    }

    /// Authenticate and install a peer identity only after a successful decision.
    pub async fn authenticate_with_cert(
        &self,
        req: &AuthRequest<'_>,
        peer_cert_der: Option<&[u8]>,
    ) -> AuthResult {
        let outcome = self.authenticate_staged(req, peer_cert_der).await;
        self.commit_allowed(req.client_id, outcome)
    }

    /// Authenticate a client with an optional pre-parsed X.509 identity.
    pub async fn authenticate_with_cert_identity(
        &self,
        req: &AuthRequest<'_>,
        identity: Option<X509CertIdentity>,
    ) -> AuthResult {
        let outcome = self.stage_identity(req, identity).await;
        self.commit_allowed(req.client_id, outcome)
    }

    /// Authenticate a connecting MQTT client without a certificate.
    pub async fn authenticate(&self, req: &AuthRequest<'_>) -> AuthResult {
        self.authenticate_with_cert_identity(req, None).await
    }

    fn commit_allowed(&self, client_id: &str, outcome: StagedAuthOutcome) -> AuthResult {
        if matches!(outcome.result, AuthResult::Allow { .. }) {
            self.install_untracked(client_id, Some(outcome.pending));
        }
        outcome.result
    }

    async fn stage_identity(
        &self,
        req: &AuthRequest<'_>,
        cert_identity: Option<X509CertIdentity>,
    ) -> StagedAuthOutcome {
        let (result, jwt_policy) = self
            .authenticate_internal(req, cert_identity.as_ref())
            .await;
        let pending = if matches!(result, AuthResult::Allow { .. }) {
            PendingClientSecurityState {
                cert_identity,
                jwt_policy,
            }
        } else {
            PendingClientSecurityState::default()
        };
        StagedAuthOutcome {
            result: self.record_auth_result(result),
            pending,
        }
    }

    async fn authenticate_internal(
        &self,
        req: &AuthRequest<'_>,
        candidate_cert: Option<&X509CertIdentity>,
    ) -> (AuthResult, Option<ClientJwtPolicy>) {
        if self.banned_count.load(Ordering::Acquire) > 0 && self.is_banned(req) {
            return (AuthResult::Banned, None);
        }
        if !self.has_any_authn_backend() {
            return (self.anonymous_result(), None);
        }

        for entry in self
            .authn_chain
            .snapshot()
            .iter()
            .filter(|e| e.source.enable)
        {
            let src = &entry.source;
            let mut policy = None;
            let outcome = match src.id.as_str() {
                AUTHN_SRC_CINFO => self.try_cinfo_auth(req, candidate_cert),
                AUTHN_SRC_BUILTIN => self.try_builtin_auth(req).await,
                AUTHN_SRC_JWT => self.try_jwt_auth(req).await.map(|(result, jwt_policy)| {
                    policy = jwt_policy;
                    result
                }),
                #[cfg(feature = "external-db")]
                AUTHN_SRC_REDIS => self.try_redis_auth(req).await,
                #[cfg(feature = "external-db")]
                AUTHN_SRC_POSTGRESQL => self.try_pg_auth(req).await,
                #[cfg(feature = "external-db")]
                AUTHN_SRC_MYSQL => self.try_mysql_auth(req).await,
                #[cfg(feature = "external-db")]
                AUTHN_SRC_MONGODB => self.try_mongo_auth(req).await,
                #[cfg(feature = "external-db")]
                AUTHN_SRC_LDAP => self.try_ldap_auth(req).await,
                #[cfg(not(feature = "external-db"))]
                id if super::external_db_provider_for_source(&self.config, id).is_some() => {
                    Some(AuthResult::Deny)
                }
                AUTHN_SRC_HTTP => self.try_http_auth(req, candidate_cert).await,
                _ if src.is_grpc_plugin() => self.try_grpc_plugin_auth(src, req).await,
                _ => None,
            };
            entry.metrics.record(match outcome {
                Some(AuthResult::Allow { .. }) => SourceDecision::Allow,
                Some(AuthResult::Deny | AuthResult::Banned) => SourceDecision::Deny,
                None => SourceDecision::Nomatch,
            });
            if let Some(result) = outcome {
                return (result, policy);
            }
        }

        #[cfg(not(feature = "external-db"))]
        if self.has_external_db_authn() {
            return (AuthResult::Deny, None);
        }
        if req.username.is_none() && req.password.is_none() {
            (self.anonymous_result(), None)
        } else {
            (AuthResult::Deny, None)
        }
    }

    fn anonymous_result(&self) -> AuthResult {
        if self.config.allow_anonymous {
            AuthResult::Allow {
                is_superuser: false,
            }
        } else {
            AuthResult::Deny
        }
    }

    fn has_any_authn_backend(&self) -> bool {
        self.cinfo_auth
            .as_ref()
            .is_some_and(CinfoAuthenticator::is_enabled)
            || !self.users.is_empty()
            || self.jwt_auth.is_enabled()
            || self.has_external_db_authn()
            || self.config.http_auth_url.is_some()
            || (self.has_plugin_auth_hook.load(Ordering::Acquire)
                && self.authn_chain.has_enabled_grpc_plugin())
    }

    #[cfg(feature = "external-db")]
    fn has_external_db_authn(&self) -> bool {
        self.redis_auth.is_some()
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
    }

    #[cfg(not(feature = "external-db"))]
    fn has_external_db_authn(&self) -> bool {
        super::configured_external_db_provider(&self.config).is_some()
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

    fn try_cinfo_auth(
        &self,
        req: &AuthRequest<'_>,
        candidate_cert: Option<&X509CertIdentity>,
    ) -> Option<AuthResult> {
        let cinfo = self.cinfo_auth.as_ref().filter(|c| c.is_enabled())?;
        match cinfo.evaluate(req, candidate_cert) {
            CinfoDecision::Allow => Some(AuthResult::Allow {
                is_superuser: false,
            }),
            CinfoDecision::AllowSuperuser => Some(AuthResult::Allow { is_superuser: true }),
            CinfoDecision::Deny => Some(AuthResult::Deny),
            CinfoDecision::Ignore => None,
        }
    }

    async fn try_builtin_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        if self.users.is_empty() {
            return None;
        }
        let username = req.username?;
        let user = self.users.get(username).map(|u| u.value().clone())?;
        let pw = req.password.unwrap_or(&[]);
        if verify_password_async(pw, &user.salt, &user.password_hash).await {
            Some(AuthResult::Allow {
                is_superuser: user.is_superuser,
            })
        } else {
            Some(AuthResult::Deny)
        }
    }

    async fn try_jwt_auth(
        &self,
        req: &AuthRequest<'_>,
    ) -> Option<(AuthResult, Option<ClientJwtPolicy>)> {
        if !self.jwt_auth.is_enabled() {
            return None;
        }
        let token = std::str::from_utf8(req.password?).ok()?;
        let jwt_res = self
            .jwt_auth
            .verify(token, req.client_id, req.username)
            .await?;
        let policy = (!jwt_res.acl_rules.is_empty() || jwt_res.acl_nomatch.is_some()).then_some(
            ClientJwtPolicy {
                rules: jwt_res.acl_rules,
                nomatch: jwt_res.acl_nomatch,
            },
        );
        Some((
            AuthResult::Allow {
                is_superuser: jwt_res.is_superuser,
            },
            policy,
        ))
    }

    #[cfg(feature = "external-db")]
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

    #[cfg(feature = "external-db")]
    async fn try_pg_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let pg = self.pg_auth.as_ref()?;
        let username = req.username?;
        map_db_outcome(pg.authenticate(username, req.password.unwrap_or(&[])).await)
    }

    #[cfg(feature = "external-db")]
    async fn try_mysql_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let mysql = self.mysql_auth.as_ref()?;
        let username = req.username?;
        map_db_outcome(
            mysql
                .authenticate(username, req.password.unwrap_or(&[]))
                .await,
        )
    }

    #[cfg(feature = "external-db")]
    async fn try_mongo_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let mongo = self.mongo_auth.as_ref()?;
        map_db_outcome(mongo.authenticate(req).await)
    }

    #[cfg(feature = "external-db")]
    async fn try_ldap_auth(&self, req: &AuthRequest<'_>) -> Option<AuthResult> {
        let ldap = self.ldap_auth.as_ref()?;
        let username = req.username?;
        map_db_outcome(
            ldap.authenticate(username, req.password.unwrap_or(&[]))
                .await,
        )
    }

    async fn try_http_auth(
        &self,
        req: &AuthRequest<'_>,
        candidate_cert: Option<&X509CertIdentity>,
    ) -> Option<AuthResult> {
        let url = self.config.http_auth_url.as_deref()?;
        let cert_cn = candidate_cert.and_then(|c| c.common_name.as_deref());
        let body = serde_json::json!({
            "clientid": req.client_id,
            "username": req.username.unwrap_or(""),
            "password": req.password.and_then(|b| std::str::from_utf8(b).ok()).unwrap_or(""),
            "peerhost": req.peer_ip,
            "cert_cn": cert_cn.unwrap_or_default(),
        });
        match http_decision(self.http_client.post(url).json(&body)).await {
            Ok(HttpDecision::Allow { is_superuser }) => Some(AuthResult::Allow { is_superuser }),
            Ok(HttpDecision::Ignore) => None,
            Ok(HttpDecision::Deny) | Err(()) => Some(AuthResult::Deny),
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
                if self.banned_count.load(Ordering::Acquire) > 0 {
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
