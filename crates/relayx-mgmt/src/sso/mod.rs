//! Enterprise Single Sign-On (SSO) subsystems for the Management API & Dashboard:
//! - **OIDC** (`/api/v5/sso`, `/api/v5/sso/oidc/{login,callback}`): HS256 & RS256 JWKS verification.
//! - **SAML 2.0** (`/api/v5/sso/saml`, `/api/v5/sso/saml/{metadata,login,acs}`): SP metadata XML,
//!   HTTP-Redirect `AuthnRequest` (raw deflate + base64url + single-use `RelayState`), and XMLDSig
//!   RSA-SHA256/SHA512/ECDSA signature verification backed by `quick-xml`, `flate2`, `x509-parser`, and `ring`.
//! - **Direct LDAP v3** (`/api/v5/sso/ldap`, `/api/v5/sso/ldap/login`): Search + Simple Bind +
//!   group-to-[`crate::rbac::RbacRole`] mapping backed by `ldap3 0.12`.

mod ldap_sso;
mod oidc;
mod saml;
#[cfg(feature = "sso")]
mod saml_sig;
#[cfg(feature = "sso")]
mod saml_xml;
#[cfg(test)]
mod tests;
mod token;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub use ldap_sso::{
    LdapIdentity, LdapLoginReq, LdapSsoConfig, LdapSsoConfigView, LdapSsoError, LdapSsoManager,
};
pub use oidc::{
    OidcCallbackReq, OidcError, OidcIdentity, OidcLoginStart, OidcSsoConfig, OidcSsoConfigView,
    OidcSsoManager,
};
pub use saml::{
    SamlAcsReq, SamlError, SamlIdentity, SamlLoginStart, SamlSsoConfig, SamlSsoConfigView,
    SamlSsoManager,
};

const EXCHANGE_CAPACITY: usize = 4096;
const EXCHANGE_TTL: Duration = Duration::from_secs(60);

/// Only the opaque lookup code is sent through the browser redirect.
#[derive(serde::Serialize)]
pub(crate) struct SsoExchangeSession {
    #[serde(skip_serializing)]
    pub token: String,
    pub username: String,
    pub role: String,
    pub provider: &'static str,
    pub subject: String,
    pub version: &'static str,
    #[serde(skip)]
    expires_at: Instant,
}

/// Shared by the callbacks and exchange endpoint of one management router.
#[derive(Default)]
pub(crate) struct SsoExchangeStore(Mutex<HashMap<String, SsoExchangeSession>>);

impl SsoExchangeStore {
    pub fn issue(
        &self,
        token: String,
        username: String,
        role: String,
        provider: &'static str,
        subject: String,
    ) -> Option<String> {
        let mut bytes = [0; 32];
        getrandom::getrandom(&mut bytes).ok()?;
        let code = URL_SAFE_NO_PAD.encode(bytes);
        let mut sessions = self.0.lock();
        let now = Instant::now();
        if sessions.len() >= EXCHANGE_CAPACITY / 2 {
            sessions.retain(|_, session| session.expires_at > now);
        }
        if sessions.len() >= EXCHANGE_CAPACITY || sessions.contains_key(&code) {
            return None;
        }
        sessions.insert(
            code.clone(),
            SsoExchangeSession {
                token,
                username,
                role,
                provider,
                subject,
                version: env!("CARGO_PKG_VERSION"),
                expires_at: now + EXCHANGE_TTL,
            },
        );
        Some(code)
    }

    pub fn consume(&self, code: &str) -> Option<SsoExchangeSession> {
        self.0
            .lock()
            .remove(code)
            .filter(|session| session.expires_at > Instant::now())
    }
}
