//! Enterprise SAML 2.0 Service Provider SSO subsystem (`/api/v5/sso/saml/*`).
//!
//! Architecture & invariants:
//! - Generates SAML 2.0 SP Metadata XML (`GET /api/v5/sso/saml/metadata`) via `quick-xml`.
//! - Initiates HTTP-Redirect login (`GET /api/v5/sso/saml/login`): builds `<samlp:AuthnRequest>`,
//!   raw-deflates with `flate2`, base64url-encodes `SAMLRequest`, and binds a single-use
//!   `RelayState` to the request ID and expiry.
//! - Verifies ACS responses (`POST /api/v5/sso/saml/acs`): consumes `RelayState` once, validates
//!   `StatusCode`, `InResponseTo`, `Destination`, `Conditions` (`NotBefore`/`NotOnOrAfter` with
//!   `clock_skew_secs`), `Audience`, and cryptographic XMLDSig `ds:Signature` (`x509-parser` +
//!   `ring`), then maps `NameID` + `role_attribute` to [`RbacRole`].

use crate::auth::MgmtAuthManager;
use crate::rbac::RbacRole;
use parking_lot::RwLock;
use relayx_common::url::validate_http_url;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use thiserror::Error;

#[cfg(feature = "sso")]
use {
    super::saml_sig::{parse_idp_cert_pem, verify_xml_signature, IdpPublicKey},
    super::saml_xml::{
        build_authn_request_xml, build_sp_metadata_xml, format_iso8601_utc, parse_saml_response,
        ParsedSamlResponse, SignatureTarget,
    },
    base64::{
        engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD},
        Engine,
    },
    dashmap::DashMap,
    flate2::{write::DeflateEncoder, Compression},
    relayx_common::{
        time::now_epoch_secs,
        token::{open_ephemeral_token, seal_ephemeral_token},
        url::percent_encode_segment,
    },
    std::io::Write,
    subtle::ConstantTimeEq,
};

#[cfg(not(feature = "sso"))]
const SAML_UNAVAILABLE: &str = "SAML SSO requires the `sso` feature of `relayx-mgmt`";

#[cfg(feature = "sso")]
const SAML_STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const DEFAULT_CLOCK_SKEW_SECS: u64 = 60;
const MAX_CLOCK_SKEW_SECS: u64 = 300;
const DEFAULT_STATE_TTL_SECS: u64 = 300;
const DEFAULT_MAX_PENDING_STATES: usize = 4096;
#[cfg(feature = "sso")]
const MAX_SAML_RESPONSE_BYTES: usize = 512 * 1024;

/// Typed errors emitted by the SAML 2.0 SSO flow.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SamlError {
    /// SAML 2.0 SSO is disabled in configuration.
    #[error("SAML 2.0 SSO is not enabled")]
    Disabled,
    /// Configuration lacks required SAML SP/IdP settings or has invalid URLs/certificates.
    #[error("SAML 2.0 SSO misconfigured: {0}")]
    Misconfigured(String),
    /// CSRF `RelayState` token missing, unknown, already consumed, or expired.
    #[error("invalid or expired SAML RelayState")]
    InvalidRelayState,
    /// SAML `<Response>` / `<Assertion>` structure, status, or conditions check failed.
    #[error("invalid SAML response: {0}")]
    InvalidResponse(String),
    /// Cryptographic XMLDSig digest or RSA/ECDSA signature verification failed.
    #[error("SAML signature verification failed: {0}")]
    SignatureVerificationFailed(String),
}

/// Configuration for Enterprise SAML 2.0 Dashboard SSO (`/api/v5/sso/saml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SamlSsoConfig {
    /// Whether SAML 2.0 SSO login is enabled.
    pub enabled: bool,
    /// Service Provider Entity ID (e.g. `https://relayx.example.com/saml/metadata`).
    pub entity_id: String,
    /// Identity Provider HTTP-Redirect SSO endpoint URL.
    pub idp_sso_url: String,
    /// Expected signed issuer when an IdP entity ID is configured.
    #[serde(default)]
    pub idp_entity_id: Option<String>,
    /// Assertion Consumer Service URL receiving IdP POST responses.
    pub acs_url: String,
    /// PEM-encoded X.509 certificate of the Identity Provider used to verify `ds:Signature`.
    pub idp_cert_pem: Option<String>,
    /// SAML `Attribute` name holding user role(s) (default `"role"`).
    pub role_attribute: String,
    /// Fallback RBAC role when `role_attribute` is absent or unrecognized (default `"viewer"`).
    pub default_role: String,
    /// Optional IdP role/group value -> RelayX RBAC role name mapping table.
    pub role_mapping: BTreeMap<String, String>,
    /// Accept an assertion signature or a covering response signature. False requires the response signature.
    pub want_assertions_signed: bool,
    /// Allowed clock skew in seconds (default 60, maximum 300).
    pub clock_skew_secs: u64,
    /// Single-use `RelayState` lifetime in seconds (default `300`).
    pub state_ttl_secs: u64,
    /// Maximum concurrent pending SAML login states retained in memory (default `4096`).
    pub max_pending_states: usize,
}

impl Default for SamlSsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            entity_id: "https://relayx.local/saml/metadata".to_string(),
            idp_sso_url: String::new(),
            idp_entity_id: None,
            acs_url: "http://127.0.0.1:18083/api/v5/sso/saml/acs".to_string(),
            idp_cert_pem: None,
            role_attribute: "role".to_string(),
            default_role: "viewer".to_string(),
            role_mapping: BTreeMap::new(),
            want_assertions_signed: true,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            state_ttl_secs: DEFAULT_STATE_TTL_SECS,
            max_pending_states: DEFAULT_MAX_PENDING_STATES,
        }
    }
}

/// Safe configuration view returned by `GET /api/v5/sso/saml`.
#[derive(Debug, Clone, Serialize)]
pub struct SamlSsoConfigView {
    /// Whether SAML 2.0 SSO login is enabled.
    pub enabled: bool,
    /// Service Provider Entity ID.
    pub entity_id: String,
    /// Identity Provider HTTP-Redirect SSO endpoint URL.
    pub idp_sso_url: String,
    /// Expected signed issuer, if configured.
    pub idp_entity_id: Option<String>,
    /// Assertion Consumer Service URL.
    pub acs_url: String,
    /// Whether an IdP X.509 signing certificate is configured.
    pub has_idp_cert: bool,
    /// Subject DN extracted from the configured IdP X.509 certificate, if any.
    pub idp_cert_subject: Option<String>,
    /// SAML attribute name used for role resolution.
    pub role_attribute: String,
    /// Fallback RBAC role name.
    pub default_role: String,
    /// Optional IdP role/group -> RelayX RBAC role mapping table.
    pub role_mapping: BTreeMap<String, String>,
    /// Whether a signed assertion is sufficient in place of a signed response.
    pub want_assertions_signed: bool,
    /// Allowed clock skew in seconds.
    pub clock_skew_secs: u64,
    /// Pending `RelayState` TTL in seconds.
    pub state_ttl_secs: u64,
    /// Maximum pending SAML login states.
    pub max_pending_states: usize,
    /// Current count of active pending SAML login states.
    pub pending_states: usize,
}

/// Response returned by `GET /api/v5/sso/saml/login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlLoginStart {
    /// Complete HTTP-Redirect URL containing `SAMLRequest` and `RelayState`.
    pub redirect_url: String,
    /// Single-use CSRF `RelayState` token echoed back by the IdP.
    pub relay_state: String,
    /// Unique `AuthnRequest` `ID` expected in `InResponseTo`.
    pub request_id: String,
    /// Lifetime of `relay_state` in seconds.
    pub expires_in_secs: u64,
}

/// Request payload accepted by `POST /api/v5/sso/saml/acs` (JSON or form-urlencoded).
#[derive(Debug, Clone, Deserialize)]
pub struct SamlAcsReq {
    /// Base64-encoded SAML 2.0 `<Response>` XML (accepts `"saml_response"` or `"SAMLResponse"`).
    #[serde(alias = "SAMLResponse")]
    pub saml_response: String,
    /// Single-use CSRF `RelayState` (accepts `"relay_state"` or `"RelayState"`).
    #[serde(alias = "RelayState")]
    pub relay_state: String,
}

/// Verified user identity and mapped RBAC role extracted from a SAML 2.0 Assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlIdentity {
    /// SAML `<NameID>` principal identifier.
    pub name_id: String,
    /// Resolved Dashboard username (attribute `username`/`uid`/`email`, or `name_id`).
    pub username: String,
    /// Mapped RelayX RBAC role.
    pub role: RbacRole,
    /// Extracted SAML `<AttributeStatement>` attributes.
    pub attributes: BTreeMap<String, Vec<String>>,
}

#[cfg(feature = "sso")]
#[derive(Debug, Clone)]
struct PendingSamlState {
    request_id: String,
    expires_at_secs: u64,
}

/// SAML service provider with sealed RelayState or a bounded standalone state store.
pub struct SamlSsoManager {
    config: RwLock<SamlSsoConfig>,
    #[cfg(feature = "sso")]
    auth: Option<Arc<MgmtAuthManager>>,
    #[cfg(feature = "sso")]
    pending_states: DashMap<String, PendingSamlState>,
}

impl SamlSsoManager {
    /// Create a new [`SamlSsoManager`] initialized with `cfg`.
    pub fn new(cfg: SamlSsoConfig) -> Self {
        Self {
            config: RwLock::new(cfg),
            #[cfg(feature = "sso")]
            auth: None,
            #[cfg(feature = "sso")]
            pending_states: DashMap::new(),
        }
    }

    /// Return `true` when SAML 2.0 SSO is enabled.
    pub fn is_enabled(&self) -> bool {
        self.config.read().enabled
    }

    /// Return a redacted configuration snapshot safe for API responses.
    pub fn config_view(&self) -> SamlSsoConfigView {
        let cfg = self.config.read().clone();
        #[cfg(feature = "sso")]
        let (has_idp_cert, idp_cert_subject, pending_states) = {
            let subject = cfg.signing_key().ok().map(|key| key.subject);
            (subject.is_some(), subject, self.pending_states.len())
        };
        #[cfg(not(feature = "sso"))]
        let (has_idp_cert, idp_cert_subject, pending_states) = (
            cfg.idp_cert_pem
                .as_deref()
                .is_some_and(|pem| !pem.trim().is_empty()),
            None,
            0,
        );
        SamlSsoConfigView {
            enabled: cfg.enabled,
            entity_id: cfg.entity_id,
            idp_sso_url: cfg.idp_sso_url,
            idp_entity_id: cfg.idp_entity_id,
            acs_url: cfg.acs_url,
            has_idp_cert,
            idp_cert_subject,
            role_attribute: cfg.role_attribute,
            default_role: cfg.default_role,
            role_mapping: cfg.role_mapping,
            want_assertions_signed: cfg.want_assertions_signed,
            clock_skew_secs: cfg.clock_skew_secs,
            state_ttl_secs: cfg.state_ttl_secs,
            max_pending_states: cfg.max_pending_states,
            pending_states,
        }
    }

    /// Validate and atomically update the live SAML 2.0 SSO configuration.
    pub fn update_config(&self, mut cfg: SamlSsoConfig) -> Result<SamlSsoConfigView, SamlError> {
        cfg.entity_id = cfg.entity_id.trim().to_owned();
        cfg.acs_url = cfg.acs_url.trim().to_owned();
        cfg.idp_entity_id = cfg
            .idp_entity_id
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty());
        if cfg.idp_cert_pem.is_none() {
            cfg.idp_cert_pem = self.config.read().idp_cert_pem.clone();
        } else if cfg
            .idp_cert_pem
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            cfg.idp_cert_pem = None;
        }
        cfg.validate()?;
        if cfg.role_attribute.trim().is_empty() {
            cfg.role_attribute = "role".to_string();
        }
        if cfg.default_role.trim().is_empty() {
            cfg.default_role = "viewer".to_string();
        }
        if RbacRole::parse(&cfg.default_role).is_err() {
            return Err(SamlError::Misconfigured(format!(
                "invalid default_role '{}'",
                cfg.default_role
            )));
        }
        if cfg.state_ttl_secs == 0 {
            cfg.state_ttl_secs = DEFAULT_STATE_TTL_SECS;
        }
        if cfg.max_pending_states == 0 {
            cfg.max_pending_states = DEFAULT_MAX_PENDING_STATES;
        }

        *self.config.write() = cfg;
        #[cfg(feature = "sso")]
        self.pending_states.clear();
        Ok(self.config_view())
    }
}

#[cfg(not(feature = "sso"))]
impl SamlSsoManager {
    pub(crate) fn with_auth(cfg: SamlSsoConfig, _: Arc<MgmtAuthManager>) -> Self {
        Self::new(cfg)
    }

    fn unavailable(&self) -> SamlError {
        if self.is_enabled() {
            SamlError::Misconfigured(SAML_UNAVAILABLE.into())
        } else {
            SamlError::Disabled
        }
    }

    pub fn sp_metadata_xml(&self) -> Result<String, SamlError> {
        Err(self.unavailable())
    }

    pub fn start_login(&self) -> Result<SamlLoginStart, SamlError> {
        Err(self.unavailable())
    }

    pub fn verify_acs_response(&self, _: &str, _: &str) -> Result<SamlIdentity, SamlError> {
        Err(self.unavailable())
    }
}

#[cfg(feature = "sso")]
impl SamlSsoManager {
    const RELAY_DOMAIN: &'static str = "relayx:sso:saml_relay:v1";
    const RELAY_AAD: &'static [u8] = b"sso:saml_relay";

    pub(crate) fn with_auth(cfg: SamlSsoConfig, auth: Arc<MgmtAuthManager>) -> Self {
        Self {
            auth: Some(auth),
            ..Self::new(cfg)
        }
    }

    /// Render the Service Provider SAML 2.0 metadata XML (`GET /api/v5/sso/saml/metadata`).
    pub fn sp_metadata_xml(&self) -> Result<String, SamlError> {
        let cfg = self.config.read().clone();
        if cfg.entity_id.trim().is_empty() || cfg.acs_url.trim().is_empty() {
            return Err(SamlError::Misconfigured(
                "entity_id and acs_url are required for SP metadata".into(),
            ));
        }
        build_sp_metadata_xml(
            cfg.entity_id.trim(),
            cfg.acs_url.trim(),
            cfg.want_assertions_signed,
        )
    }

    /// Initiate a SAML 2.0 HTTP-Redirect login flow (`GET /api/v5/sso/saml/login`).
    pub fn start_login(&self) -> Result<SamlLoginStart, SamlError> {
        let cfg = self.config.read().clone();
        if !cfg.enabled {
            return Err(SamlError::Disabled);
        }
        cfg.validate()?;

        let now = now_epoch_secs();
        let exp = now.saturating_add(cfg.state_ttl_secs);
        let mut req_bytes = [0; 16];
        getrandom::getrandom(&mut req_bytes)
            .map_err(|err| SamlError::Misconfigured(err.to_string()))?;
        let request_id = format!("_rx_{}", hex::encode(req_bytes));
        let issue_instant = format_iso8601_utc(now);

        let xml = build_authn_request_xml(
            &request_id,
            &issue_instant,
            cfg.idp_sso_url.trim(),
            cfg.entity_id.trim(),
            cfg.acs_url.trim(),
        )?;
        let saml_request_param = deflate_and_encode_b64url(xml.as_bytes())?;

        let relay_state = if let Some(auth) = &self.auth {
            // 24 plaintext bytes seal to 71 base64url characters, below the 80-byte limit.
            let mut plaintext = [0; 24];
            plaintext[..16].copy_from_slice(&req_bytes);
            plaintext[16..].copy_from_slice(&exp.to_le_bytes());
            let key = auth.derive_ephemeral_key(Self::RELAY_DOMAIN);
            seal_ephemeral_token(&key, Self::RELAY_AAD, &plaintext)
                .map_err(|err| SamlError::Misconfigured(err.into()))?
        } else {
            self.evict_expired(now, cfg.max_pending_states);
            let relay = crate::auth::generate_hex_token::<24>();
            self.pending_states.insert(
                relay.clone(),
                PendingSamlState {
                    request_id: request_id.clone(),
                    expires_at_secs: exp,
                },
            );
            relay
        };

        let sep = if cfg.idp_sso_url.contains('?') {
            '&'
        } else {
            '?'
        };
        let redirect_url = format!(
            "{}{}SAMLRequest={}&RelayState={}",
            cfg.idp_sso_url.trim(),
            sep,
            percent_encode_segment(&saml_request_param),
            percent_encode_segment(&relay_state),
        );

        Ok(SamlLoginStart {
            redirect_url,
            relay_state,
            request_id,
            expires_in_secs: cfg.state_ttl_secs,
        })
    }

    /// Verify a SAML 2.0 ACS POST response and return the authenticated [`SamlIdentity`].
    pub fn verify_acs_response(
        &self,
        saml_response_b64: &str,
        relay_state: &str,
    ) -> Result<SamlIdentity, SamlError> {
        let cfg = self.config.read().clone();
        if !cfg.enabled {
            return Err(SamlError::Disabled);
        }
        let now = now_epoch_secs();

        // Single-use RelayState consumption prevents CSRF and assertion replay.
        let request_id = self
            .consume_relay_state(relay_state, now)
            .ok_or(SamlError::InvalidRelayState)?;

        let xml = decode_saml_response_xml(saml_response_b64)?;
        let parsed = parse_saml_response(&xml)?;
        let key = cfg.signing_key()?;
        let sig = parsed.signature.as_ref().ok_or_else(|| {
            SamlError::SignatureVerificationFailed("missing required ds:Signature".into())
        })?;
        let target_id = match sig.target {
            SignatureTarget::Response => parsed.response_id.as_deref(),
            SignatureTarget::Assertion if cfg.want_assertions_signed => {
                parsed.assertion_id.as_deref()
            }
            SignatureTarget::Assertion => {
                return Err(SamlError::SignatureVerificationFailed(
                    "a signed SAML Response is required".into(),
                ))
            }
        }
        .ok_or_else(|| {
            SamlError::SignatureVerificationFailed("signed SAML element requires an ID".into())
        })?;
        verify_xml_signature(&xml, sig, target_id, &key)?;
        validate_parsed_response(&parsed, &cfg, &request_id, now)?;

        extract_saml_identity(&parsed, &cfg)
    }

    fn consume_relay_state(&self, relay: &str, now: u64) -> Option<String> {
        if let Some(auth) = &self.auth {
            let key = auth.derive_ephemeral_key(Self::RELAY_DOMAIN);
            let plaintext = open_ephemeral_token(&key, Self::RELAY_AAD, relay)?;
            if plaintext.len() != 24 {
                return None;
            }
            let req_hex = hex::encode(&plaintext[..16]);
            let exp = u64::from_le_bytes(plaintext[16..].try_into().expect("8-byte expiry"));
            return auth
                .consume_ephemeral_jti(&format!("sso_saml:{req_hex}"), exp)
                .then(|| format!("_rx_{req_hex}"));
        }
        let (_, pending) = self.pending_states.remove(relay)?;
        (now < pending.expires_at_secs).then_some(pending.request_id)
    }

    fn evict_expired(&self, now_secs: u64, cap: usize) {
        if self.pending_states.len() < cap / 2 {
            return;
        }
        self.pending_states
            .retain(|_, st| now_secs <= st.expires_at_secs);
        let len = self.pending_states.len();
        if len >= cap {
            let drop_count = len - cap + 1;
            let keys: Vec<String> = self
                .pending_states
                .iter()
                .take(drop_count)
                .map(|e| e.key().clone())
                .collect();
            for k in keys {
                self.pending_states.remove(&k);
            }
        }
    }
}

impl SamlSsoConfig {
    #[cfg(feature = "sso")]
    fn signing_key(&self) -> Result<IdpPublicKey, SamlError> {
        let pem = self.idp_cert_pem.as_deref().ok_or_else(|| {
            SamlError::Misconfigured("idp_cert_pem is required for SAML SSO".into())
        })?;
        parse_idp_cert_pem(pem)
    }

    /// Validate both the requested signature policy and its IdP trust anchor.
    pub fn validate(&self) -> Result<(), SamlError> {
        #[cfg(not(feature = "sso"))]
        if self.enabled {
            return Err(SamlError::Misconfigured(SAML_UNAVAILABLE.into()));
        }
        #[cfg(feature = "sso")]
        if self.enabled || self.idp_cert_pem.is_some() {
            self.signing_key()?;
        }
        if self.enabled || !self.idp_sso_url.trim().is_empty() {
            validate_http_url(&self.idp_sso_url)
                .map_err(|e| SamlError::Misconfigured(format!("invalid idp_sso_url: {e}")))?;
        }
        if !self.enabled {
            return Ok(());
        }
        if self.entity_id.trim().is_empty() {
            return Err(SamlError::Misconfigured("entity_id is required".into()));
        }
        if self.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(SamlError::Misconfigured(format!(
                "clock_skew_secs must not exceed {MAX_CLOCK_SKEW_SECS}"
            )));
        }
        validate_http_url(&self.acs_url)
            .map_err(|e| SamlError::Misconfigured(format!("invalid acs_url: {e}")))?;
        Ok(())
    }
}

#[cfg(feature = "sso")]
fn deflate_and_encode_b64url(xml: &[u8]) -> Result<String, SamlError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml)
        .map_err(|e| SamlError::Misconfigured(format!("deflate failed: {e}")))?;
    let deflated = encoder
        .finish()
        .map_err(|e| SamlError::Misconfigured(format!("deflate finish failed: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(&deflated))
}

#[cfg(feature = "sso")]
fn decode_saml_response_xml(raw_b64: &str) -> Result<String, SamlError> {
    let compact: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() || compact.len() > MAX_SAML_RESPONSE_BYTES * 2 {
        return Err(SamlError::InvalidResponse(
            "SAMLResponse is empty or exceeds size limit".into(),
        ));
    }
    let decoded = BASE64_STD
        .decode(&compact)
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|_| SamlError::InvalidResponse("SAMLResponse is not valid base64".into()))?;
    if decoded.len() > MAX_SAML_RESPONSE_BYTES {
        return Err(SamlError::InvalidResponse(
            "decoded SAMLResponse exceeds 512 KiB limit".into(),
        ));
    }
    String::from_utf8(decoded)
        .map_err(|_| SamlError::InvalidResponse("SAMLResponse XML must be valid UTF-8".into()))
}

#[cfg(feature = "sso")]
fn validate_parsed_response(
    parsed: &ParsedSamlResponse,
    cfg: &SamlSsoConfig,
    expected_req_id: &str,
    now_secs: u64,
) -> Result<(), SamlError> {
    if parsed.status_code.as_deref() != Some(SAML_STATUS_SUCCESS) {
        return Err(SamlError::InvalidResponse(format!(
            "SAML StatusCode is not Success (got {:?})",
            parsed.status_code
        )));
    }

    validate_in_response_to(parsed, expected_req_id)?;

    if parsed.destination.as_deref() != Some(cfg.acs_url.as_str()) {
        return Err(SamlError::InvalidResponse(
            "missing or mismatched SAML Destination".into(),
        ));
    }
    if parsed.recipient.as_deref() != Some(cfg.acs_url.as_str()) {
        return Err(SamlError::InvalidResponse(
            "missing or mismatched SubjectConfirmationData Recipient".into(),
        ));
    }
    if let Some(expected) = cfg.idp_entity_id.as_deref() {
        if parsed.issuer.as_deref() != Some(expected)
            || parsed
                .response_issuer
                .as_deref()
                .is_some_and(|issuer| issuer != expected)
        {
            return Err(SamlError::InvalidResponse(
                "missing or mismatched SAML Issuer".into(),
            ));
        }
    }
    if parsed.audiences.is_empty()
        || parsed
            .audiences
            .iter()
            .any(|group| !group.contains(&cfg.entity_id))
    {
        return Err(SamlError::InvalidResponse(
            "SAML AudienceRestriction does not match SP entity_id".into(),
        ));
    }
    validate_assertion_times(parsed, cfg.clock_skew_secs, now_secs)
}

#[cfg(feature = "sso")]
fn validate_assertion_times(
    parsed: &ParsedSamlResponse,
    skew: u64,
    now: u64,
) -> Result<(), SamlError> {
    if parsed
        .not_before
        .is_some_and(|start| now.saturating_add(skew) < start)
    {
        return Err(SamlError::InvalidResponse(
            "SAML assertion is not yet valid (NotBefore)".into(),
        ));
    }
    let expires = parsed
        .not_on_or_after
        .ok_or_else(|| SamlError::InvalidResponse("Conditions requires NotOnOrAfter".into()))?;
    let expired = |deadline: u64| now >= deadline.saturating_add(skew);
    if expired(expires) || parsed.subject_not_on_or_after.is_some_and(expired) {
        return Err(SamlError::InvalidResponse(
            "SAML assertion has expired (NotOnOrAfter)".into(),
        ));
    }
    Ok(())
}

#[cfg(feature = "sso")]
fn validate_in_response_to(
    parsed: &ParsedSamlResponse,
    expected_req_id: &str,
) -> Result<(), SamlError> {
    let mut matched = false;
    if let Some(resp_irt) = parsed.in_response_to.as_deref() {
        if !bool::from(resp_irt.as_bytes().ct_eq(expected_req_id.as_bytes())) {
            return Err(SamlError::InvalidResponse(
                "Response InResponseTo does not match issued AuthnRequest ID".into(),
            ));
        }
        matched = true;
    }
    if let Some(subj_irt) = parsed.subject_in_response_to.as_deref() {
        if !bool::from(subj_irt.as_bytes().ct_eq(expected_req_id.as_bytes())) {
            return Err(SamlError::InvalidResponse(
                "SubjectConfirmationData InResponseTo does not match issued AuthnRequest ID".into(),
            ));
        }
        matched = true;
    } else if matches!(
        parsed.signature.as_ref().map(|s| s.target),
        Some(SignatureTarget::Assertion)
    ) {
        return Err(SamlError::InvalidResponse(
            "Assertion-signed SAML response requires SubjectConfirmationData InResponseTo".into(),
        ));
    }
    if !matched {
        return Err(SamlError::InvalidResponse(
            "missing InResponseTo attribute on SAML response".into(),
        ));
    }
    Ok(())
}

#[cfg(feature = "sso")]
fn extract_saml_identity(
    parsed: &ParsedSamlResponse,
    cfg: &SamlSsoConfig,
) -> Result<SamlIdentity, SamlError> {
    let name_id = parsed
        .name_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidResponse("missing saml:NameID in assertion".into()))?
        .to_string();

    let username = ["username", "uid", "email", "mail"]
        .iter()
        .find_map(|k| {
            parsed
                .attributes
                .get(*k)
                .and_then(|vals| vals.first())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| name_id.clone());

    let default_role = RbacRole::parse(&cfg.default_role).unwrap_or(RbacRole::Viewer);
    let role = parsed
        .attributes
        .get(cfg.role_attribute.trim())
        .and_then(|vals| resolve_mapped_role(vals, &cfg.role_mapping))
        .unwrap_or(default_role);

    Ok(SamlIdentity {
        name_id,
        username,
        role,
        attributes: parsed.attributes.clone(),
    })
}

#[cfg(feature = "sso")]
fn resolve_mapped_role(values: &[String], mapping: &BTreeMap<String, String>) -> Option<RbacRole> {
    for raw in values {
        let trimmed = raw.trim();
        if let Some(mapped) = mapping.get(trimmed) {
            if let Ok(role) = RbacRole::parse(mapped) {
                return Some(role);
            }
        }
        let lower = trimmed.to_ascii_lowercase();
        for (k, v) in mapping {
            if k.to_ascii_lowercase() == lower {
                if let Ok(role) = RbacRole::parse(v) {
                    return Some(role);
                }
            }
        }
        if let Ok(role) = RbacRole::parse(trimmed) {
            return Some(role);
        }
    }
    None
}

#[cfg(all(test, feature = "sso"))]
mod tests {
    use super::*;

    #[test]
    fn pending_saml_cleanup_waits_for_threshold() {
        let manager = SamlSsoManager::new(Default::default());
        let expired = PendingSamlState {
            request_id: "expired".into(),
            expires_at_secs: 1,
        };
        manager.pending_states.insert("old".into(), expired);
        manager.evict_expired(2, 4);
        assert!(manager.pending_states.contains_key("old"));
        let live = PendingSamlState {
            request_id: "live".into(),
            expires_at_secs: 3,
        };
        manager.pending_states.insert("current".into(), live);
        manager.evict_expired(2, 4);
        assert!(!manager.pending_states.contains_key("old"));
        assert!(manager.pending_states.contains_key("current"));
    }
}
