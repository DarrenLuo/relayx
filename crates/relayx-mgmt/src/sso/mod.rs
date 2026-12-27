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
mod saml_sig;
mod saml_xml;
#[cfg(test)]
mod tests;
mod token;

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
