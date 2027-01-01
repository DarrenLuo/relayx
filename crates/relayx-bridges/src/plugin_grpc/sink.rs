//! `BridgeManager` egress `GrpcPluginSink` and ingress `GrpcPluginSource` implementations
//! backed by `ConnectorPluginRegistry` (or a direct `GrpcPluginClient`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[cfg(feature = "grpc")]
use {
    super::client::GrpcPluginClient,
    super::proto::{ConnectorPluginSpec, SourceMessage},
    super::registry::ConnectorPluginRegistry,
    crate::types::{
        now_ms, BridgeError, BridgeHealth, BridgeMessage, Connector, IngressCallback, Sink, Source,
    },
    async_trait::async_trait,
    std::sync::Arc,
    tokio::sync::watch,
};

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_empty_object() -> Value {
    json!({})
}

/// Configuration for `GrpcPluginSink` and `GrpcPluginSource`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcPluginSinkConfig {
    /// Registered plugin ID in `ConnectorPluginRegistry`.
    pub plugin_id: String,
    /// Plugin-specific JSON configuration object validated against `config_schema_json`.
    #[serde(default = "default_empty_object")]
    pub config: Value,
    /// Optional direct gRPC endpoint override when constructing standalone without a registry.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Optional PEM CA certificate when using direct `endpoint`.
    #[serde(default)]
    pub tls_ca_pem: Option<String>,
    /// Optional RPC timeout override in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// Configuration alias for `GrpcPluginSource` (shares identical plugin binding fields).
pub type GrpcPluginSourceConfig = GrpcPluginSinkConfig;

#[cfg(feature = "grpc")]
enum PluginBackend {
    Registry(Arc<ConnectorPluginRegistry>),
    Direct(Arc<GrpcPluginClient>),
}

#[cfg(feature = "grpc")]
/// Egress [`Sink`] delegating `Probe` and `SendBatch` to an external gRPC `ConnectorPlugin`.
pub struct GrpcPluginSink {
    name: String,
    cfg: GrpcPluginSinkConfig,
    backend: PluginBackend,
}

#[cfg(feature = "grpc")]
impl GrpcPluginSink {
    /// Construct a `GrpcPluginSink` resolved via a shared `ConnectorPluginRegistry`.
    pub fn with_registry(
        name: impl Into<String>,
        cfg: GrpcPluginSinkConfig,
        registry: Arc<ConnectorPluginRegistry>,
    ) -> Result<Self, BridgeError> {
        validate_sink_config(&cfg)?;
        Ok(Self {
            name: name.into(),
            cfg,
            backend: PluginBackend::Registry(registry),
        })
    }

    /// Construct a standalone `GrpcPluginSink` bound directly to `cfg.endpoint`.
    pub fn new(name: impl Into<String>, cfg: GrpcPluginSinkConfig) -> Result<Self, BridgeError> {
        validate_sink_config(&cfg)?;
        let endpoint = cfg.endpoint.clone().ok_or_else(|| {
            BridgeError::Config(
                "GrpcPluginSink::new without a registry requires 'endpoint' to be set".into(),
            )
        })?;
        let client = GrpcPluginClient::new(ConnectorPluginSpec {
            endpoint,
            tls_ca_pem: cfg.tls_ca_pem.clone(),
            timeout_ms: cfg.timeout_ms,
        })?;
        Ok(Self {
            name: name.into(),
            cfg,
            backend: PluginBackend::Direct(Arc::new(client)),
        })
    }
}

#[cfg(feature = "grpc")]
#[async_trait]
impl Connector for GrpcPluginSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "grpc_plugin"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        if let PluginBackend::Direct(ref client) = self.backend {
            client.reset_channel().await;
        }
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let res = match &self.backend {
            PluginBackend::Registry(reg) => {
                reg.probe_named(&self.cfg.plugin_id, &self.name, &self.cfg.config)
                    .await
            }
            PluginBackend::Direct(client) => client.probe(&self.name, &self.cfg.config).await,
        };
        match res {
            Ok(outcome) if outcome.ok => BridgeHealth::Connected,
            Ok(outcome) => BridgeHealth::Disconnected {
                reason: outcome.message,
            },
            Err(err) => BridgeHealth::Disconnected {
                reason: err.to_string(),
            },
        }
    }
}

#[cfg(feature = "grpc")]
#[async_trait]
impl Sink for GrpcPluginSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let outcome = match &self.backend {
            PluginBackend::Registry(reg) => {
                reg.send_batch(&self.cfg.plugin_id, &self.name, &self.cfg.config, batch)
                    .await?
            }
            PluginBackend::Direct(client) => {
                client
                    .send_batch(&self.name, &self.cfg.config, batch)
                    .await?
            }
        };
        if outcome.failed > 0 || outcome.accepted != batch.len() as u64 {
            return Err(BridgeError::Protocol(format!(
                "gRPC plugin SendBatch received {} messages, accepted {}, failed {}: {}",
                batch.len(),
                outcome.accepted,
                outcome.failed,
                outcome
                    .error_message
                    .as_deref()
                    .unwrap_or("incomplete acknowledgement")
            )));
        }
        Ok(())
    }
}

#[cfg(feature = "grpc")]
/// Ingress [`Source`] streaming `Subscribe` messages from an external gRPC `ConnectorPlugin`.
pub struct GrpcPluginSource {
    name: String,
    cfg: GrpcPluginSourceConfig,
    backend: PluginBackend,
}

#[cfg(feature = "grpc")]
impl GrpcPluginSource {
    /// Construct a `GrpcPluginSource` resolved via a shared `ConnectorPluginRegistry`.
    pub fn with_registry(
        name: impl Into<String>,
        cfg: GrpcPluginSourceConfig,
        registry: Arc<ConnectorPluginRegistry>,
    ) -> Result<Self, BridgeError> {
        validate_sink_config(&cfg)?;
        Ok(Self {
            name: name.into(),
            cfg,
            backend: PluginBackend::Registry(registry),
        })
    }

    /// Construct a standalone `GrpcPluginSource` bound directly to `cfg.endpoint`.
    pub fn new(name: impl Into<String>, cfg: GrpcPluginSourceConfig) -> Result<Self, BridgeError> {
        validate_sink_config(&cfg)?;
        let endpoint = cfg.endpoint.clone().ok_or_else(|| {
            BridgeError::Config(
                "GrpcPluginSource::new without a registry requires 'endpoint' to be set".into(),
            )
        })?;
        let client = GrpcPluginClient::new(ConnectorPluginSpec {
            endpoint,
            tls_ca_pem: cfg.tls_ca_pem.clone(),
            timeout_ms: cfg.timeout_ms,
        })?;
        Ok(Self {
            name: name.into(),
            cfg,
            backend: PluginBackend::Direct(Arc::new(client)),
        })
    }
}

#[cfg(feature = "grpc")]
#[async_trait]
impl Connector for GrpcPluginSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "grpc_plugin_source"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        if let PluginBackend::Direct(ref client) = self.backend {
            client.reset_channel().await;
        }
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let res = match &self.backend {
            PluginBackend::Registry(reg) => {
                reg.probe_named(&self.cfg.plugin_id, &self.name, &self.cfg.config)
                    .await
            }
            PluginBackend::Direct(client) => client.probe(&self.name, &self.cfg.config).await,
        };
        match res {
            Ok(outcome) if outcome.ok => BridgeHealth::Connected,
            Ok(outcome) => BridgeHealth::Disconnected {
                reason: outcome.message,
            },
            Err(err) => BridgeHealth::Disconnected {
                reason: err.to_string(),
            },
        }
    }
}

#[cfg(feature = "grpc")]
#[async_trait]
impl Source for GrpcPluginSource {
    async fn start_ingress(
        &self,
        callback: IngressCallback,
        mut stop: watch::Receiver<bool>,
    ) -> Result<(), BridgeError> {
        if *stop.borrow() {
            return Ok(());
        }
        let subscribe = async {
            match &self.backend {
                PluginBackend::Registry(reg) => {
                    reg.subscribe(&self.cfg.plugin_id, &self.name, &self.cfg.config)
                        .await
                }
                PluginBackend::Direct(client) => {
                    client.subscribe(&self.name, &self.cfg.config).await
                }
            }
        };
        let mut stream = tokio::select! {
            biased;
            _ = stop.changed() => return Ok(()),
            result = subscribe => result?,
        };
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                next = stream.message() => {
                    match next {
                        Ok(Some(msg)) => crate::types::handoff(&callback, source_msg_to_bridge(msg), &stop)?,
                        Ok(None) => break,
                        Err(status) => {
                            return Err(BridgeError::Protocol(format!(
                                "gRPC plugin Subscribe stream error: {status}"
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "grpc")]
fn validate_sink_config(cfg: &GrpcPluginSinkConfig) -> Result<(), BridgeError> {
    if cfg.plugin_id.trim().is_empty() {
        return Err(BridgeError::Config(
            "gRPC plugin connector requires non-empty 'plugin_id'".into(),
        ));
    }
    Ok(())
}

#[cfg(feature = "grpc")]
fn source_msg_to_bridge(m: SourceMessage) -> BridgeMessage {
    let ts = if m.timestamp_ms > 0 {
        m.timestamp_ms
    } else {
        now_ms()
    };
    let mut headers: Vec<(String, String)> = m.headers.into_iter().collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    BridgeMessage {
        id: if m.id.is_empty() {
            BridgeMessage::next_id(ts)
        } else {
            m.id
        },
        topic: m.topic,
        payload: m.payload,
        qos: (m.qos.min(2)) as u8,
        retain: m.retain,
        client_id: "grpc-plugin".into(),
        username: None,
        timestamp_ms: ts,
        headers,
        metadata: Value::Null,
    }
}
