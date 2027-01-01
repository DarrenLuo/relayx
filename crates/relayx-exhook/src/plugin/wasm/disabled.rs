use super::*;

fn unavailable() -> PluginError {
    PluginError::InvalidManifest(
        "WebAssembly plugin runtime requires the `wasm` feature of `relayx-exhook`".into(),
    )
}

impl WasmProgram {
    pub fn from_source(_source: &str) -> Result<Self, PluginError> {
        Err(unavailable())
    }

    pub fn resolve_wasm_bytes(&self, _max_fuel: u64) -> Result<Vec<u8>, PluginError> {
        Err(unavailable())
    }
}

/// WebAssembly plugin handle. Construction requires the `wasm` feature.
pub struct WasmPlugin {
    _disabled: std::convert::Infallible,
}

impl WasmPlugin {
    pub fn new(_manifest: PluginManifest, _program: WasmProgram) -> Result<Self, PluginError> {
        Err(unavailable())
    }

    pub fn from_source(_manifest: PluginManifest, _source: &str) -> Result<Self, PluginError> {
        Err(unavailable())
    }

    pub fn from_wat(_manifest: PluginManifest, _wat: &str) -> Result<Self, PluginError> {
        Err(unavailable())
    }

    pub fn from_wasm_bytes(_manifest: PluginManifest, _bytes: &[u8]) -> Result<Self, PluginError> {
        Err(unavailable())
    }

    pub fn is_pooling_enabled(&self) -> bool {
        match self._disabled {}
    }

    pub fn state_get(&self, _key: &str) -> Option<Vec<u8>> {
        match self._disabled {}
    }

    pub fn state_get_i64(&self, _key: &str) -> Option<i64> {
        match self._disabled {}
    }

    pub fn state_len(&self) -> usize {
        match self._disabled {}
    }

    pub fn clear_state(&self) {
        match self._disabled {}
    }

    pub fn evaluate(
        &self,
        _hook: HookPoint,
        _req: &HookRequest,
    ) -> Result<WasmEvalReport, FuelExhausted> {
        match self._disabled {}
    }

    pub fn evaluate_shared(
        &self,
        _hook: HookPoint,
        _req: Arc<HookRequest>,
    ) -> Result<WasmEvalReport, FuelExhausted> {
        match self._disabled {}
    }
}

#[async_trait]
impl EmqxPlugin for WasmPlugin {
    fn manifest(&self) -> &PluginManifest {
        match self._disabled {}
    }

    async fn on_hook(&self, _hook: HookPoint, _req: &HookRequest) -> HookOutcome {
        match self._disabled {}
    }

    fn metrics(&self) -> PluginMetricsView {
        match self._disabled {}
    }
}
