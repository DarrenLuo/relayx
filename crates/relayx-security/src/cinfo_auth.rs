//! ClientInfo Authenticator (`emqx_auth_cinfo` parity).
//!
//! Evaluates ordered attribute rules against connecting MQTT client metadata
//! (`clientid`, `username`, `peerhost`, X.509 `cert_cn`, and X.509 `cert_san`)
//! using pre-compiled `Exact`, `Prefix`, `Suffix`, `Regex`, and `Cidr` predicates.
//!
//! All regexes and CIDR networks are compiled once at construction so `CONNECT`
//! authentication performs zero runtime regex compilation or allocation.

use crate::{AuthRequest, X509CertIdentity};
use ipnet::IpNet;
use regex_automata::meta::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;

/// Errors returned when compiling [`CinfoAuthConfig`] rules.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CinfoAuthError {
    /// A `Regex` matcher contains an invalid regular expression.
    #[error("invalid cinfo regex '{pattern}': {message}")]
    InvalidRegex {
        /// Original regex pattern string.
        pattern: String,
        /// Underlying regex compilation error message.
        message: String,
    },
    /// A `Cidr` matcher is neither a valid CIDR range nor an IP address.
    #[error("invalid cinfo CIDR '{pattern}'")]
    InvalidCidr {
        /// Original CIDR or IP string.
        pattern: String,
    },
}

/// Client attribute inspected by a [`CinfoCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CinfoField {
    /// MQTT Client Identifier (`CONNECT` clientid).
    #[serde(alias = "clientid")]
    ClientId,
    /// MQTT Username.
    Username,
    /// Remote peer IP address (`peerhost`).
    #[serde(alias = "peerhost")]
    PeerHost,
    /// X.509 peer certificate Subject Common Name (`CN`).
    #[serde(alias = "cert_cn")]
    CertCn,
    /// X.509 peer certificate Subject Alternative Names (DNS, email, URI, IP).
    #[serde(alias = "cert_san")]
    CertSan,
}

/// Matching predicate evaluated against a [`CinfoField`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CinfoMatcher {
    /// Exact string equality.
    Exact(String),
    /// String starts with the given prefix.
    Prefix(String),
    /// String ends with the given suffix.
    Suffix(String),
    /// Regular expression match (`regex-automata`).
    Regex(String),
    /// IPv4/IPv6 CIDR subnet or exact IP match (`ipnet`).
    Cidr(String),
}

/// Single attribute check inside a [`CinfoRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CinfoCheck {
    /// Client attribute to inspect.
    pub field: CinfoField,
    /// Predicate to apply to the attribute value(s).
    pub matcher: CinfoMatcher,
    /// Invert the check outcome when `true`.
    #[serde(default)]
    pub negate: bool,
}

/// Decision returned when all checks in a [`CinfoRule`] match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CinfoDecision {
    /// Allow the client as a standard user.
    Allow,
    /// Allow the client with superuser privileges.
    AllowSuperuser,
    /// Reject the client immediately.
    Deny,
    /// Fall through to subsequent authenticators in the chain.
    Ignore,
}

/// Ordered ClientInfo authentication rule (logical AND across `checks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CinfoRule {
    /// Human-readable rule name for logging and diagnostics.
    pub name: String,
    /// All checks must match for this rule to fire.
    pub checks: Vec<CinfoCheck>,
    /// Authentication decision emitted when all checks succeed.
    pub result: CinfoDecision,
}

/// Configuration for the ClientInfo authenticator (`emqx_auth_cinfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CinfoAuthConfig {
    /// Enable ClientInfo rule evaluation during `CONNECT` authentication.
    pub enabled: bool,
    /// Ordered rule list evaluated top-to-bottom (first match wins).
    pub rules: Vec<CinfoRule>,
}

enum CompiledMatcher {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Regex(Box<Regex>),
    Cidr(IpNet),
}

impl CompiledMatcher {
    fn compile(matcher: &CinfoMatcher) -> Result<Self, CinfoAuthError> {
        match matcher {
            CinfoMatcher::Exact(s) => Ok(Self::Exact(s.clone())),
            CinfoMatcher::Prefix(s) => Ok(Self::Prefix(s.clone())),
            CinfoMatcher::Suffix(s) => Ok(Self::Suffix(s.clone())),
            CinfoMatcher::Regex(pat) => {
                // Disable Unicode Perl-class tables so `\d`, `\w`, `\s` work cleanly
                // with `regex-automata`'s minimal offline feature set.
                let re = Regex::builder()
                    .syntax(regex_automata::util::syntax::Config::new().unicode(false))
                    .build(pat)
                    .map_err(|e| CinfoAuthError::InvalidRegex {
                        pattern: pat.clone(),
                        message: e.to_string(),
                    })?;
                Ok(Self::Regex(Box::new(re)))
            }
            CinfoMatcher::Cidr(raw) => {
                let net = parse_cidr_or_ip(raw).ok_or_else(|| CinfoAuthError::InvalidCidr {
                    pattern: raw.clone(),
                })?;
                Ok(Self::Cidr(net))
            }
        }
    }

    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Exact(s) => value == s,
            Self::Prefix(p) => value.starts_with(p.as_str()),
            Self::Suffix(s) => value.ends_with(s.as_str()),
            Self::Regex(re) => re.is_match(value),
            Self::Cidr(net) => value
                .parse::<IpAddr>()
                .map(|ip| net.contains(&ip))
                .unwrap_or(false),
        }
    }
}

struct CompiledCheck {
    field: CinfoField,
    matcher: CompiledMatcher,
    negate: bool,
}

impl CompiledCheck {
    fn matches(&self, req: &AuthRequest<'_>, cert: Option<&X509CertIdentity>) -> bool {
        let raw_match = match self.field {
            CinfoField::ClientId => self.matcher.matches(req.client_id),
            CinfoField::Username => req.username.is_some_and(|u| self.matcher.matches(u)),
            CinfoField::PeerHost => self.matcher.matches(req.peer_ip),
            CinfoField::CertCn => cert
                .and_then(|c| c.common_name.as_deref())
                .is_some_and(|cn| self.matcher.matches(cn)),
            CinfoField::CertSan => cert.is_some_and(|c| self.matches_any_san(c)),
        };
        if self.negate {
            !raw_match
        } else {
            raw_match
        }
    }

    fn matches_any_san(&self, cert: &X509CertIdentity) -> bool {
        cert.dns_names
            .iter()
            .chain(cert.emails.iter())
            .chain(cert.uris.iter())
            .chain(cert.ip_addresses.iter())
            .any(|san| self.matcher.matches(san))
    }
}

struct CompiledRule {
    checks: Vec<CompiledCheck>,
    result: CinfoDecision,
}

/// Pre-compiled ClientInfo authenticator.
pub struct CinfoAuthenticator {
    enabled: bool,
    rules: Vec<CompiledRule>,
}

impl CinfoAuthenticator {
    /// Compile a [`CinfoAuthConfig`], returning an error if any regex or CIDR is invalid.
    pub fn new(config: CinfoAuthConfig) -> Result<Self, CinfoAuthError> {
        let mut compiled = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            compiled.push(compile_rule(rule)?);
        }
        Ok(Self {
            enabled: config.enabled && !compiled.is_empty(),
            rules: compiled,
        })
    }

    /// Compile a [`CinfoAuthConfig`], logging and skipping any malformed rules.
    pub fn from_config_lenient(config: CinfoAuthConfig) -> Self {
        let mut compiled = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            match compile_rule(rule) {
                Ok(r) => compiled.push(r),
                Err(err) => {
                    tracing::warn!("skipping invalid cinfo_auth rule '{}': {}", rule.name, err);
                }
            }
        }
        Self {
            enabled: config.enabled && !compiled.is_empty(),
            rules: compiled,
        }
    }

    /// Return `true` when ClientInfo authentication is active and has at least one rule.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Evaluate compiled rules in order against the connection attributes and optional X.509 cert.
    pub fn evaluate(
        &self,
        req: &AuthRequest<'_>,
        cert: Option<&X509CertIdentity>,
    ) -> CinfoDecision {
        if !self.enabled {
            return CinfoDecision::Ignore;
        }
        for rule in &self.rules {
            if rule.checks.iter().all(|chk| chk.matches(req, cert)) {
                return rule.result;
            }
        }
        CinfoDecision::Ignore
    }
}

fn compile_rule(rule: &CinfoRule) -> Result<CompiledRule, CinfoAuthError> {
    let mut checks = Vec::with_capacity(rule.checks.len());
    for chk in &rule.checks {
        checks.push(CompiledCheck {
            field: chk.field,
            matcher: CompiledMatcher::compile(&chk.matcher)?,
            negate: chk.negate,
        });
    }
    Ok(CompiledRule {
        checks,
        result: rule.result,
    })
}

fn parse_cidr_or_ip(raw: &str) -> Option<IpNet> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Some(net);
    }
    raw.parse::<IpAddr>().ok().map(IpNet::from)
}
