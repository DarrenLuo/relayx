//! MQTT 5.0 Enhanced Authentication (`AUTH` packet `0x18` ContinueAuthentication
//! & `0x19` ReAuthenticate) state machine.
//!
//! Supports:
//! - `"PLAIN"` (SASL PLAIN `\0username\0password`, single-step or 1-round challenge if initial data omitted)
//! - `"JWT"` (bearer JWT token in `authentication_data`, single-step or 1-round challenge + re-authentication)
//! - `"CHALLENGE-PLAIN"` (explicit 2-round `AUTH 0x18` challenge-response exchange)
//!
//! Designed so `"SCRAM-SHA-256"` plugs straight into `EnhancedAuthState` once `relayx-security::scram` lands.

use crate::broker::Broker;
use bytes::Bytes;
use relayx_proto::{AuthPacket, AuthProperties, MqttStr, Packet, ReasonCode};
use relayx_security::{
    AuthRequest, AuthResult, ClientJwtPolicy, ClientSecurityCtx, PendingClientSecurityState,
    ScramServerState, ScramStepResult, SCRAM_SHA_256_METHOD,
};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum permitted `AUTH (0x18)` challenge-response round-trips per handshake/re-auth.
pub const MAX_AUTH_ROUNDS: usize = 4;

static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result of advancing an [`EnhancedAuthState`] step.
#[derive(Debug, Clone)]
pub enum EnhancedAuthOutcome {
    /// Send `AUTH (0x18 ContinueAuthentication)` with server challenge data and wait for client `AUTH (0x18)`.
    Continue {
        /// Negotiated authentication method name.
        method: MqttStr,
        /// Server challenge payload bytes.
        server_data: Bytes,
    },
    /// Authentication succeeded; complete `CONNACK (0x00)` or `AUTH (0x00)`.
    Success {
        /// Negotiated authentication method name.
        method: MqttStr,
        /// Resolved authenticated username, if any.
        username: Option<MqttStr>,
        /// Whether the authenticated principal holds superuser privileges.
        is_superuser: bool,
        /// ACLs from the verified token, staged until session acceptance.
        jwt_policy: Option<ClientJwtPolicy>,
        /// Optional server final verification payload (e.g. SCRAM `server-final-message`).
        final_data: Option<Bytes>,
    },
    /// Authentication failed; reject with MQTT 5.0 reason code.
    Failed(ReasonCode),
}

/// Per-connection MQTT 5.0 Enhanced Authentication state machine.
#[derive(Debug)]
pub struct EnhancedAuthState {
    /// Negotiated MQTT 5.0 authentication method (e.g. `SCRAM-SHA-256`, `PLAIN`, `JWT`).
    pub method: MqttStr,
    client_id: String,
    peer_ip: String,
    fallback_username: Option<String>,
    round: usize,
    challenge: Option<Bytes>,
    scram: Option<ScramServerState>,
}

impl EnhancedAuthState {
    /// Return `true` when `method` is supported by this broker.
    pub fn is_supported_method(method: &str) -> bool {
        matches!(
            method,
            "PLAIN" | "JWT" | "CHALLENGE-PLAIN" | SCRAM_SHA_256_METHOD
        )
    }

    /// Initialize an enhanced authentication state machine for `method`.
    pub fn new(
        method: MqttStr,
        client_id: String,
        peer_ip: String,
        fallback_username: Option<String>,
    ) -> Result<Self, ReasonCode> {
        if !Self::is_supported_method(method.as_str()) {
            return Err(ReasonCode::BadAuthenticationMethod);
        }
        let scram = if method.as_str() == SCRAM_SHA_256_METHOD {
            Some(ScramServerState::new())
        } else {
            None
        };
        Ok(Self {
            method,
            client_id,
            peer_ip,
            fallback_username,
            round: 0,
            challenge: None,
            scram,
        })
    }

    /// Process initial `CONNECT` or `AUTH (0x19 ReAuthenticate)` / `AUTH (0x18 ContinueAuthentication)` data.
    pub async fn step(
        &mut self,
        broker: &Broker,
        client_data: Option<&[u8]>,
    ) -> EnhancedAuthOutcome {
        self.round += 1;
        if self.round > MAX_AUTH_ROUNDS {
            return EnhancedAuthOutcome::Failed(ReasonCode::ProtocolError);
        }

        match self.method.as_str() {
            SCRAM_SHA_256_METHOD => {
                let Some(scram) = self.scram.as_mut() else {
                    return EnhancedAuthOutcome::Failed(ReasonCode::ProtocolError);
                };
                let data = client_data.unwrap_or(&[]);
                match broker
                    .security
                    .scram_step(scram, data, &self.client_id, &self.peer_ip)
                {
                    ScramStepResult::Continue { auth_data } => EnhancedAuthOutcome::Continue {
                        method: self.method.clone(),
                        server_data: Bytes::from(auth_data),
                    },
                    ScramStepResult::Success {
                        username,
                        is_superuser,
                        server_final_data,
                    } => EnhancedAuthOutcome::Success {
                        method: self.method.clone(),
                        username: Some(MqttStr::from(username)),
                        is_superuser,
                        jwt_policy: None,
                        final_data: Some(Bytes::from(server_final_data)),
                    },
                    ScramStepResult::Failed(_) => {
                        EnhancedAuthOutcome::Failed(ReasonCode::BadUserNameOrPassword)
                    }
                }
            }
            "PLAIN" => match client_data {
                Some(data) if !data.is_empty() => self.verify_plain(broker, data).await,
                _ if self.round == 1 => {
                    let nonce = format!(
                        "PLAIN-CHALLENGE-{}",
                        NONCE_SEQ.fetch_add(1, Ordering::Relaxed)
                    );
                    let data = Bytes::from(nonce.into_bytes());
                    self.challenge = Some(data.clone());
                    EnhancedAuthOutcome::Continue {
                        method: self.method.clone(),
                        server_data: data,
                    }
                }
                _ => EnhancedAuthOutcome::Failed(ReasonCode::BadUserNameOrPassword),
            },
            "CHALLENGE-PLAIN" => {
                if self.round == 1 {
                    let nonce = format!("NONCE-{}", NONCE_SEQ.fetch_add(1, Ordering::Relaxed));
                    let data = Bytes::from(nonce.into_bytes());
                    self.challenge = Some(data.clone());
                    EnhancedAuthOutcome::Continue {
                        method: self.method.clone(),
                        server_data: data,
                    }
                } else {
                    match client_data {
                        Some(data) if !data.is_empty() => self.verify_plain(broker, data).await,
                        _ => EnhancedAuthOutcome::Failed(ReasonCode::BadUserNameOrPassword),
                    }
                }
            }
            "JWT" => match client_data {
                Some(token) if !token.is_empty() => self.verify_jwt(broker, token).await,
                _ if self.round == 1 => EnhancedAuthOutcome::Continue {
                    method: self.method.clone(),
                    server_data: Bytes::from_static(b"JWT-TOKEN-REQUIRED"),
                },
                _ => EnhancedAuthOutcome::Failed(ReasonCode::NotAuthorized),
            },
            _ => EnhancedAuthOutcome::Failed(ReasonCode::BadAuthenticationMethod),
        }
    }

    async fn verify_plain(&self, broker: &Broker, data: &[u8]) -> EnhancedAuthOutcome {
        let (parsed_user, parsed_pass) = parse_sasl_plain(data);
        let user_ref = parsed_user.as_deref().or(self.fallback_username.as_deref());
        let res = broker
            .security
            .authenticate_staged(
                &AuthRequest {
                    client_id: &self.client_id,
                    username: user_ref,
                    password: Some(parsed_pass),
                    peer_ip: &self.peer_ip,
                },
                None,
            )
            .await;

        match res.result {
            AuthResult::Allow { is_superuser } => EnhancedAuthOutcome::Success {
                method: self.method.clone(),
                username: user_ref.map(MqttStr::from),
                is_superuser,
                jwt_policy: res.pending.jwt_policy,
                final_data: Some(Bytes::from_static(b"OK")),
            },
            AuthResult::Banned => EnhancedAuthOutcome::Failed(ReasonCode::Banned),
            AuthResult::Deny => EnhancedAuthOutcome::Failed(ReasonCode::BadUserNameOrPassword),
        }
    }

    async fn verify_jwt(&self, broker: &Broker, token: &[u8]) -> EnhancedAuthOutcome {
        let res = broker
            .security
            .authenticate_staged(
                &AuthRequest {
                    client_id: &self.client_id,
                    username: self.fallback_username.as_deref(),
                    password: Some(token),
                    peer_ip: &self.peer_ip,
                },
                None,
            )
            .await;

        match res.result {
            AuthResult::Allow { is_superuser } => EnhancedAuthOutcome::Success {
                method: self.method.clone(),
                username: self.fallback_username.as_deref().map(MqttStr::from),
                is_superuser,
                jwt_policy: res.pending.jwt_policy,
                final_data: Some(Bytes::from_static(b"OK")),
            },
            AuthResult::Banned => EnhancedAuthOutcome::Failed(ReasonCode::Banned),
            AuthResult::Deny => EnhancedAuthOutcome::Failed(ReasonCode::NotAuthorized),
        }
    }
}

/// Build an outbound MQTT 5.0 `AUTH` packet.
pub fn build_auth_packet(reason_code: ReasonCode, method: MqttStr, data: Option<Bytes>) -> Packet {
    Packet::Auth(AuthPacket {
        reason_code,
        properties: Some(Box::new(AuthProperties {
            authentication_method: Some(method),
            authentication_data: data,
            reason_string: None,
            user_properties: Vec::new(),
        })),
    })
}

/// Parse SASL PLAIN payload: `[authzid]\0authcid\0passwd` or `username:password`.
fn parse_sasl_plain(data: &[u8]) -> (Option<String>, &[u8]) {
    let parts: Vec<&[u8]> = data.split(|&b| b == 0).collect();
    if parts.len() >= 3 {
        let user = std::str::from_utf8(parts[1]).ok().filter(|s| !s.is_empty());
        return (user.map(|s| s.to_string()), parts[2]);
    }
    if parts.len() == 2 {
        let user = std::str::from_utf8(parts[0]).ok().filter(|s| !s.is_empty());
        return (user.map(|s| s.to_string()), parts[1]);
    }
    if let Some(colon) = data.iter().position(|&b| b == b':') {
        let user = std::str::from_utf8(&data[..colon])
            .ok()
            .filter(|s| !s.is_empty());
        return (user.map(|s| s.to_string()), &data[colon + 1..]);
    }
    (None, data)
}

/// Pure-async in-session MQTT 5.0 `AUTH` (`0x19 ReAuthenticate` / `0x18 ContinueAuthentication`) handler.
pub async fn handle_in_session_auth(
    broker: &Broker,
    auth_method: Option<&MqttStr>,
    reauth_state: &mut Option<EnhancedAuthState>,
    pkt: AuthPacket,
    ctx: &mut ClientSecurityCtx,
    conn_id: u64,
) -> Result<Packet, ReasonCode> {
    let Some(conn_method) = auth_method else {
        // [MQTT-4.12.1-1]: Client cannot re-authenticate if no auth method was negotiated on CONNECT
        return Err(ReasonCode::ProtocolError);
    };

    let pkt_method = pkt
        .properties
        .as_deref()
        .and_then(|p| p.authentication_method.as_ref());
    let pkt_data = pkt
        .properties
        .as_deref()
        .and_then(|p| p.authentication_data.as_deref());

    if let Some(m) = pkt_method {
        if m != conn_method {
            return Err(ReasonCode::BadAuthenticationMethod);
        }
    }

    match pkt.reason_code {
        ReasonCode::ReAuthenticate => {
            if pkt_method.is_none() {
                return Err(ReasonCode::BadAuthenticationMethod);
            }
            *reauth_state = Some(EnhancedAuthState::new(
                conn_method.clone(),
                ctx.client_id.clone(),
                ctx.peer_ip.clone(),
                ctx.username.clone(),
            )?);
        }
        ReasonCode::ContinueAuthentication => {}
        _ => return Err(ReasonCode::ProtocolError),
    }
    let mut state = reauth_state.take().ok_or(ReasonCode::ProtocolError)?;
    match state.step(broker, pkt_data).await {
        EnhancedAuthOutcome::Continue {
            method,
            server_data,
        } => {
            *reauth_state = Some(state);
            Ok(build_auth_packet(
                ReasonCode::ContinueAuthentication,
                method,
                Some(server_data),
            ))
        }
        EnhancedAuthOutcome::Success {
            method,
            final_data,
            username,
            is_superuser,
            jwt_policy,
        } => {
            if username.as_deref() != ctx.username.as_deref() {
                return Err(ReasonCode::NotAuthorized);
            }
            // Keep takeover excluded while refreshing the current token's ACLs.
            let active = broker
                .cm
                .active
                .get(ctx.client_id.as_str())
                .ok_or(ReasonCode::SessionTakenOver)?;
            if active.conn_id != conn_id {
                return Err(ReasonCode::SessionTakenOver);
            }
            let cert_identity = broker.security.get_client_cert_identity(&ctx.client_id);
            broker.security.commit_client_security_state(
                &ctx.client_id,
                conn_id,
                PendingClientSecurityState {
                    cert_identity,
                    jwt_policy,
                },
            );
            ctx.is_superuser = is_superuser;
            Ok(build_auth_packet(ReasonCode::Success, method, final_data))
        }
        EnhancedAuthOutcome::Failed(rc) => Err(rc),
    }
}
