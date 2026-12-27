//! Client authentication chain, ExHook authentication, and X.509 certificate revocation checks.

use super::{EnhancedAuthResult, HandshakeErr};
use crate::broker::Broker;
use bytes::Bytes;
use relayx_exhook::{HookClientInfo, HookPoint};
use relayx_proto::{ConnectPacket, MqttStr, ProtocolVersion, ReasonCode};
use relayx_security::{AuthRequest, AuthResult, X509CertIdentity};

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
        check_peer_cert_revocation(broker, params.peer_cert_der, version).await?;
        sync_peer_cert_identity(broker, params.client_id.as_str(), params.peer_cert_der);
        return Ok(AuthenticatedClient {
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
    let is_super = match exhook_auth {
        Some(true) => {
            check_peer_cert_revocation(broker, params.peer_cert_der, version).await?;
            sync_peer_cert_identity(broker, params.client_id.as_str(), params.peer_cert_der);
            false
        }
        Some(false) => return Err((version, ReasonCode::BadUserNameOrPassword)),
        None => {
            let auth_res = broker
                .security
                .authenticate_with_cert(
                    &AuthRequest {
                        client_id: params.client_id.as_str(),
                        username: params.connect_pkt.username.as_deref(),
                        password: params.connect_pkt.password.as_deref(),
                        peer_ip: params.peer_ip,
                    },
                    params.peer_cert_der,
                )
                .await;
            match auth_res {
                AuthResult::Allow { is_superuser } => is_superuser,
                AuthResult::Banned => return Err((version, ReasonCode::Banned)),
                AuthResult::Deny => return Err((version, ReasonCode::BadUserNameOrPassword)),
            }
        }
    };

    Ok(AuthenticatedClient {
        is_superuser: is_super,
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

async fn check_peer_cert_revocation(
    broker: &Broker,
    peer_cert_der: Option<&[u8]>,
    version: ProtocolVersion,
) -> Result<(), HandshakeErr> {
    if broker.security.revocation.is_enabled() {
        if let Some(der) = peer_cert_der {
            let status = broker.security.revocation.check_peer_cert_der(der).await;
            if !broker.security.revocation.is_permitted(status) {
                return Err((version, ReasonCode::NotAuthorized));
            }
        }
    }
    Ok(())
}

fn sync_peer_cert_identity(broker: &Broker, client_id: &str, peer_cert_der: Option<&[u8]>) {
    if let Some(der) = peer_cert_der {
        if broker
            .security
            .register_client_cert_der(client_id, der)
            .is_ok()
        {
            return;
        }
    }
    if broker
        .security
        .get_client_cert_identity(client_id)
        .is_some()
    {
        broker
            .security
            .set_client_cert_identity(client_id, X509CertIdentity::default());
    }
}
