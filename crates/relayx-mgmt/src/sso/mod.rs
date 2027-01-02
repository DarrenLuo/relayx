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

use crate::auth::{now_secs, MgmtAuthManager};
use crate::rbac::RbacRole;
use relayx_common::token::{open_ephemeral_token, seal_ephemeral_token};
use serde::{Deserialize, Serialize};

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

const EXCHANGE_DOMAIN: &str = "relayx:sso:exchange:v1";
const EXCHANGE_AAD: &[u8] = b"sso:exchange";

/// A browser handoff carries only the authenticated identity until redemption.
#[derive(Serialize, Deserialize)]
pub(crate) struct SsoExchange {
    id: String,
    pub username: String,
    pub role: String,
    pub provider: String,
    pub subject: String,
    exp: u64,
}

impl SsoExchange {
    pub(crate) fn issue(
        auth: &MgmtAuthManager,
        username: String,
        role: String,
        provider: &str,
        subject: String,
    ) -> Result<String, &'static str> {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).map_err(|_| "failed to generate exchange ID")?;
        let payload = Self {
            id: hex::encode(id),
            username,
            role,
            provider: provider.into(),
            subject,
            exp: now_secs() + 60,
        };
        let key = auth.derive_ephemeral_key(EXCHANGE_DOMAIN);
        let plaintext = serde_json::to_vec(&payload).expect("SSO identity serializes");
        seal_ephemeral_token(&key, EXCHANGE_AAD, &plaintext)
    }

    pub(crate) fn consume(auth: &MgmtAuthManager, code: &str) -> Option<(Self, RbacRole)> {
        let key = auth.derive_ephemeral_key(EXCHANGE_DOMAIN);
        let plaintext = open_ephemeral_token(&key, EXCHANGE_AAD, code)?;
        let payload: Self = serde_json::from_slice(&plaintext).ok()?;
        if payload.exp <= now_secs() || !matches!(payload.provider.as_str(), "oidc" | "saml") {
            return None;
        }
        let role = RbacRole::parse(&payload.role).ok()?;
        auth.consume_ephemeral_jti(&format!("ssox:{}", payload.id), payload.exp)
            .then_some((payload, role))
    }
}
