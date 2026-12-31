//! Client authentication chain, ExHook authentication, and X.509 certificate revocation checks.

use super::{EnhancedAuthResult, HandshakeErr};
use crate::broker::Broker;
use bytes::Bytes;
use relayx_exhook::{HookClientInfo, HookPoint};
use relayx_proto::{ConnectPacket, MqttStr, ProtocolVersion, ReasonCode};
use relayx_security::{AuthRequest, AuthResult, PendingClientSecurityState, X509CertIdentity};

pub(super) struct AuthParams<'a> {
    pub connect_pkt: &'a ConnectPacket,
    pub client_id: &'a MqttStr,
    pub enhanced_auth: Option<EnhancedAuthResult>,
    pub peer_cert_der: Option<&'a [u8]>,
    pub peer_ip: &'a str,
    pub peer_port: u16,
    pub transport: &'static str,
}

pub(super) struct AuthenticatedClient {
    pub pending: PendingClientSecurityState,
    pub is_superuser: bool,
    pub username: Option<String>,
    pub auth_method: Option<MqttStr>,
    pub final_data: Option<Bytes>,
}

pub(super) async fn authenticate_client(
    broker: &Broker,
    params: AuthParams<'_>,
) -> Result<AuthenticatedClient, HandshakeErr> {
    let version = params.connect_pkt.protocol_version;
    if let Some(ea) = params.enhanced_auth {
        let cert_identity = checked_peer_cert(broker, params.peer_cert_der, version).await?;
        return Ok(AuthenticatedClient {
            pending: PendingClientSecurityState {
                cert_identity,
                jwt_policy: ea.jwt_policy,
            },
            is_superuser: ea.is_superuser,
            username: ea.username.map(|u| u.as_str().to_string()).or_else(|| {
                params
                    .connect_pkt
                    .username
                    .as_ref()
                    .map(|u| u.as_str().to_string())
            }),
            auth_method: Some(ea.method),
            final_data: ea.final_data,
        });
    }

    let exhook_auth = run_exhook_auth(broker, &params).await;
    let (is_super, pending) = match exhook_auth {
        Some(true) => {
            let cert_identity = checked_peer_cert(broker, params.peer_cert_der, version).await?;
            (
                false,
                PendingClientSecurityState {
                    cert_identity,
                    jwt_policy: None,
                },
            )
        }
        Some(false) => return Err((version, ReasonCode::BadUserNameOrPassword)),
        None => {
            let auth_res = broker
                .security
                .authenticate_staged(
                    &AuthRequest {
                        client_id: params.client_id.as_str(),
                        username: params.connect_pkt.username.as_deref(),
                        password: params.connect_pkt.password.as_deref(),
                        peer_ip: params.peer_ip,
                    },
                    params.peer_cert_der,
                )
                .await;
            match auth_res.result {
                AuthResult::Allow { is_superuser } => (is_superuser, auth_res.pending),
                AuthResult::Banned => return Err((version, ReasonCode::Banned)),
                AuthResult::Deny => return Err((version, ReasonCode::BadUserNameOrPassword)),
            }
        }
    };

    Ok(AuthenticatedClient {
        is_superuser: is_super,
        pending,
        username: params
            .connect_pkt
            .username
            .as_ref()
            .map(|u| u.as_str().to_string()),
        auth_method: None,
        final_data: None,
    })
}

async fn run_exhook_auth(broker: &Broker, params: &AuthParams<'_>) -> Option<bool> {
    if !broker.exhook.has_hook(HookPoint::ClientAuthenticate) {
        return None;
    }
    let ci = HookClientInfo {
        node: broker.cluster.config.node_id.clone(),
        clientid: params.client_id.as_str().to_string(),
        username: params
            .connect_pkt
            .username
            .as_ref()
            .map(|u| u.as_str().to_string())
            .unwrap_or_default(),
        password: params
            .connect_pkt
            .password
            .as_ref()
            .and_then(|p| std::str::from_utf8(p).ok())
            .map(|s| s.to_string()),
        peerhost: params.peer_ip.to_string(),
        sockport: params.peer_port,
        protocol: params.transport.to_string(),
        anonymous: params.connect_pkt.username.is_none(),
        ..Default::default()
    };
    broker.exhook.on_client_authenticate(ci).await
}

async fn checked_peer_cert(
    broker: &Broker,
    peer_cert_der: Option<&[u8]>,
    version: ProtocolVersion,
) -> Result<Option<X509CertIdentity>, HandshakeErr> {
    let Some(der) = peer_cert_der else {
        return Ok(None);
    };
    let revocation = &broker.security.revocation;
    if revocation.ocsp.is_enabled()
        && !revocation.is_permitted(revocation.check_peer_cert_der(der).await)
    {
        return Err((version, ReasonCode::NotAuthorized));
    }
    broker
        .security
        .parse_and_check_peer_cert(der)
        .map(Some)
        .map_err(|_| (version, ReasonCode::NotAuthorized))
}
