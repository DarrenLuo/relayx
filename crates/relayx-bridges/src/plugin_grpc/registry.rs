//! Concurrent registry of external gRPC connector plugins discovered via `Describe()`.

use super::proto::{
    ConnectorPluginInfo, ConnectorPluginSpec, PluginAuthRequest, PluginAuthResult,
    PluginAuthzRequest, PluginAuthzResult, PluginBatchOutcome, PluginProbeOutcome,
};
use crate::types::{BridgeError, BridgeMessage};
use serde_json::Value;

#[cfg(feature = "grpc")]
use {
    super::client::GrpcPluginClient,
    super::proto::{DescribeResponse, PluginCapability, SourceMessage},
    crate::types::now_ms,
    dashmap::DashMap,
    parking_lot::RwLock,
    std::sync::Arc,
};

#[cfg(feature = "grpc")]
struct RegisteredPlugin {
    client: Arc<GrpcPluginClient>,
    info: RwLock<ConnectorPluginInfo>,
}

/// Thread-safe registry of external `relayx.connector.v1.ConnectorPlugin` gRPC services.
pub struct ConnectorPluginRegistry {
    #[cfg(feature = "grpc")]
    plugins: DashMap<String, Arc<RegisteredPlugin>>,
}

impl Default for ConnectorPluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "grpc")]
impl ConnectorPluginRegistry {
    /// Construct an empty [`ConnectorPluginRegistry`].
    pub fn new() -> Self {
        Self {
            plugins: DashMap::new(),
        }
    }

    /// Number of currently registered plugins.
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Returns `true` when no external plugins are registered.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Register (or update) an external gRPC plugin by calling live `Describe()` over HTTP/2.
    pub async fn register(
        &self,
        spec: ConnectorPluginSpec,
    ) -> Result<ConnectorPluginInfo, BridgeError> {
        let client = Arc::new(GrpcPluginClient::new(spec)?);
        let desc = client.describe().await?;
        let now = now_ms();
        let mut info = parse_describe_response(desc, client.endpoint(), now)?;
        if let Some(prev) = self.plugins.get(&info.plugin_id) {
            info.registered_at_ms = prev.info.read().registered_at_ms;
        }
        let plugin_id = info.plugin_id.clone();
        let entry = Arc::new(RegisteredPlugin {
            client,
            info: RwLock::new(info.clone()),
        });
        self.plugins.insert(plugin_id, entry);
        Ok(info)
    }

    /// Re-run live `Describe()` for an already registered plugin and refresh its metadata & health.
    pub async fn refresh(&self, plugin_id: &str) -> Result<ConnectorPluginInfo, BridgeError> {
        let entry = self.get_entry(plugin_id)?;
        match entry.client.describe().await {
            Ok(desc) => {
                let prev_reg = entry.info.read().registered_at_ms;
                let info = parse_describe_response(desc, entry.client.endpoint(), prev_reg)?;
                *entry.info.write() = info.clone();
                Ok(info)
            }
            Err(err) => {
                let mut guard = entry.info.write();
                guard.healthy = false;
                guard.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Unregister a plugin by `plugin_id`, returning `true` if it existed.
    pub fn unregister(&self, plugin_id: &str) -> bool {
        self.plugins.remove(plugin_id).is_some()
    }

    /// List all registered plugins sorted alphabetically by `plugin_id`.
    pub fn list(&self) -> Vec<ConnectorPluginInfo> {
        let mut out: Vec<ConnectorPluginInfo> = self
            .plugins
            .iter()
            .map(|e| e.value().info.read().clone())
            .collect();
        out.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
        out
    }

    /// Retrieve metadata for a single plugin by `plugin_id`.
    pub fn get(&self, plugin_id: &str) -> Option<ConnectorPluginInfo> {
        self.plugins
            .get(plugin_id)
            .map(|e| e.value().info.read().clone())
    }

    /// Invoke live `Probe` on `plugin_id` with `config_json` and update plugin health state.
    pub async fn probe(
        &self,
        plugin_id: &str,
        config_json: &Value,
    ) -> Result<PluginProbeOutcome, BridgeError> {
        self.probe_named(plugin_id, plugin_id, config_json).await
    }

    /// Invoke live `Probe` on `plugin_id` with an explicit connector resource name.
    pub async fn probe_named(
        &self,
        plugin_id: &str,
        connector_name: &str,
        config_json: &Value,
    ) -> Result<PluginProbeOutcome, BridgeError> {
        let entry = self.get_entry(plugin_id)?;
        match entry.client.probe(connector_name, config_json).await {
            Ok(outcome) => {
                let mut guard = entry.info.write();
                guard.healthy = outcome.ok;
                guard.last_error = if outcome.ok {
                    None
                } else {
                    Some(outcome.message.clone())
                };
                Ok(outcome)
            }
            Err(err) => {
                let mut guard = entry.info.write();
                guard.healthy = false;
                guard.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Invoke `SendBatch` on `plugin_id` for a batch of [`BridgeMessage`]s.
    pub async fn send_batch(
        &self,
        plugin_id: &str,
        connector_name: &str,
        config_json: &Value,
        batch: &[BridgeMessage],
    ) -> Result<PluginBatchOutcome, BridgeError> {
        let entry = self.get_entry(plugin_id)?;
        match entry
            .client
            .send_batch(connector_name, config_json, batch)
            .await
        {
            Ok(outcome) => {
                let mut guard = entry.info.write();
                guard.healthy = outcome.failed == 0 && outcome.accepted == batch.len() as u64;
                guard.last_error = (!guard.healthy).then(|| {
                    format!(
                        "plugin accepted {} of {}, failed {}",
                        outcome.accepted,
                        batch.len(),
                        outcome.failed
                    )
                });
                Ok(outcome)
            }
            Err(err) => {
                let mut guard = entry.info.write();
                guard.healthy = false;
                guard.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Invoke server-streaming `Subscribe` on `plugin_id` for an ingress source.
    pub async fn subscribe(
        &self,
        plugin_id: &str,
        source_name: &str,
        config_json: &Value,
    ) -> Result<tonic::Streaming<SourceMessage>, BridgeError> {
        let entry = self.get_entry(plugin_id)?;
        entry.client.subscribe(source_name, config_json).await
    }

    /// Invoke `Authenticate` on `plugin_id`.
    pub async fn authenticate(
        &self,
        plugin_id: &str,
        config_json: &Value,
        req: &PluginAuthRequest,
    ) -> Result<PluginAuthResult, BridgeError> {
        let entry = self.get_entry(plugin_id)?;
        entry.client.authenticate(config_json, req).await
    }

    /// Invoke `Authorize` on `plugin_id`.
    pub async fn authorize(
        &self,
        plugin_id: &str,
        config_json: &Value,
        req: &PluginAuthzRequest,
    ) -> Result<PluginAuthzResult, BridgeError> {
        let entry = self.get_entry(plugin_id)?;
        entry.client.authorize(config_json, req).await
    }

    fn get_entry(&self, plugin_id: &str) -> Result<Arc<RegisteredPlugin>, BridgeError> {
        self.plugins
            .get(plugin_id)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| {
                BridgeError::Config(format!(
                    "gRPC connector plugin '{}' not registered",
                    plugin_id
                ))
            })
    }
}

#[cfg(feature = "grpc")]
fn parse_describe_response(
    desc: DescribeResponse,
    endpoint: &str,
    registered_at_ms: u64,
) -> Result<ConnectorPluginInfo, BridgeError> {
    let plugin_id = desc.plugin_id.trim();
    if plugin_id.is_empty()
        || plugin_id.len() > 128
        || !plugin_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(BridgeError::Protocol(format!(
            "plugin Describe returned invalid plugin_id '{}'",
            desc.plugin_id
        )));
    }
    let schema_raw = if desc.config_schema_json.trim().is_empty() {
        "{}"
    } else {
        desc.config_schema_json.trim()
    };
    let config_schema_json: Value = serde_json::from_str(schema_raw).map_err(|e| {
        BridgeError::Protocol(format!(
            "plugin '{}' returned invalid config_schema_json: {e}",
            plugin_id
        ))
    })?;
    if !config_schema_json.is_object() {
        return Err(BridgeError::Protocol(format!(
            "plugin '{}' config_schema_json must be a JSON Schema object",
            plugin_id
        )));
    }
    let mut capabilities = Vec::new();
    for raw in desc.capabilities {
        if let Some(cap) = PluginCapability::from_proto_i32(raw) {
            if !capabilities.contains(&cap) {
                capabilities.push(cap);
            }
        }
    }
    let display_name = if desc.display_name.trim().is_empty() {
        plugin_id.to_string()
    } else {
        desc.display_name
    };
    Ok(ConnectorPluginInfo {
        plugin_id: plugin_id.to_string(),
        display_name,
        version: desc.version,
        description: desc.description,
        endpoint: endpoint.to_string(),
        capabilities,
        config_schema_json,
        healthy: true,
        registered_at_ms,
        last_error: None,
    })
}

#[cfg(not(feature = "grpc"))]
impl ConnectorPluginRegistry {
    fn disabled() -> BridgeError {
        BridgeError::missing_feature("gRPC connector plugin support", "grpc")
    }

    pub fn new() -> Self {
        Self {}
    }

    pub fn len(&self) -> usize {
        0
    }

    pub fn is_empty(&self) -> bool {
        true
    }

    pub async fn register(
        &self,
        _spec: ConnectorPluginSpec,
    ) -> Result<ConnectorPluginInfo, BridgeError> {
        Err(Self::disabled())
    }

    pub async fn refresh(&self, _plugin_id: &str) -> Result<ConnectorPluginInfo, BridgeError> {
        Err(Self::disabled())
    }

    pub fn unregister(&self, _plugin_id: &str) -> bool {
        false
    }

    pub fn list(&self) -> Vec<ConnectorPluginInfo> {
        Vec::new()
    }

    pub fn get(&self, _plugin_id: &str) -> Option<ConnectorPluginInfo> {
        None
    }

    pub async fn probe(
        &self,
        _plugin_id: &str,
        _config_json: &Value,
    ) -> Result<PluginProbeOutcome, BridgeError> {
        Err(Self::disabled())
    }

    pub async fn probe_named(
        &self,
        _plugin_id: &str,
        _connector_name: &str,
        _config_json: &Value,
    ) -> Result<PluginProbeOutcome, BridgeError> {
        Err(Self::disabled())
    }

    pub async fn send_batch(
        &self,
        _plugin_id: &str,
        _connector_name: &str,
        _config_json: &Value,
        _batch: &[BridgeMessage],
    ) -> Result<PluginBatchOutcome, BridgeError> {
        Err(Self::disabled())
    }

    pub async fn authenticate(
        &self,
        _plugin_id: &str,
        _config_json: &Value,
        _req: &PluginAuthRequest,
    ) -> Result<PluginAuthResult, BridgeError> {
        Err(Self::disabled())
    }

    pub async fn authorize(
        &self,
        _plugin_id: &str,
        _config_json: &Value,
        _req: &PluginAuthzRequest,
    ) -> Result<PluginAuthzResult, BridgeError> {
        Err(Self::disabled())
    }
}
