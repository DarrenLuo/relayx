//! Standalone runtime overrides. Clustered nodes use Raft exclusively.

use super::Broker;
use crate::config::{
    is_node_local_config_key, json_values_equivalent, BrokerConfig, HOT_RELOADABLE_CONFIG_KEYS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const VERSION: u32 = 1;

// Namespaced flags are custom only outside broker sections, which may contain credentials.
pub(super) fn is_custom_cluster_key(base: &Value, key: &str) -> bool {
    if key.is_empty() || key.trim() != key {
        return false;
    }
    let root = key.split_once('.').map_or(key, |(root, _)| root);
    !root.is_empty() && root != "gateway" && base.get(root).is_none()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRuntimeConfig {
    version: u32,
    #[serde(default)]
    hot_overrides: BTreeMap<String, Value>,
    #[serde(default)]
    cluster_config: BTreeMap<String, String>,
}

impl Broker {
    pub(super) fn runtime_config_path(&self) -> Option<PathBuf> {
        if self.cluster.config.enabled {
            return None;
        }
        Some(Path::new(self.base_config.data_dir.as_ref()?).join("runtime_config.json"))
    }

    // Called with the exclusive updater guard held until the new snapshot is installed.
    pub(super) fn persist_runtime_config(
        &self,
        path: &Path,
        updated: &BrokerConfig,
        mut cluster_config: BTreeMap<String, String>,
    ) -> io::Result<()> {
        let base = serde_json::to_value(&*self.base_config)?;
        let current = serde_json::to_value(updated)?;
        let mut hot_overrides = BTreeMap::new();
        for &key in HOT_RELOADABLE_CONFIG_KEYS {
            if !json_values_equivalent(&base[key], &current[key]) {
                hot_overrides.insert(key.to_owned(), current[key].clone());
            }
        }
        // The mirror can also have been populated by a file from a previous startup.
        cluster_config.retain(|key, _| {
            is_custom_cluster_key(&base, key)
                || (!is_node_local_config_key(key)
                    && HOT_RELOADABLE_CONFIG_KEYS.contains(&key.as_str()))
        });
        let bytes = serde_json::to_vec(&PersistedRuntimeConfig {
            version: VERSION,
            hot_overrides,
            cluster_config,
        })?;
        let tmp = path.with_extension("json.tmp");
        let result = (|| {
            let mut file = File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)
        })();
        if result.is_err() {
            if let Err(err) = fs::remove_file(&tmp) {
                if err.kind() != ErrorKind::NotFound {
                    tracing::warn!(%err, "Failed to clean up runtime_config.json.tmp");
                }
            }
        }
        result
    }

    pub(super) fn hydrate_runtime_config(&self, strict: bool) -> io::Result<()> {
        let Some(path) = self.runtime_config_path() else {
            return Ok(());
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        let persisted: PersistedRuntimeConfig = serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;
        if persisted.version != VERSION {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "unsupported runtime_config.json version {}",
                    persisted.version
                ),
            ));
        }
        self.cluster
            .hydrate_standalone_cluster_config(persisted.cluster_config);
        let patch = persisted
            .hot_overrides
            .into_iter()
            .filter(|(key, _)| HOT_RELOADABLE_CONFIG_KEYS.contains(&key.as_str()))
            .collect();
        match Self::validated_config(&self.base_config, &Value::Object(patch)) {
            Ok(cfg) => *self.runtime_config.write() = Arc::new(cfg),
            Err(err) if strict => return Err(io::Error::new(ErrorKind::InvalidData, err)),
            Err(err) => tracing::warn!(%err, "Ignoring invalid runtime overrides"),
        }
        Ok(())
    }
}
