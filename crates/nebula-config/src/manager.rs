//! Configuration file loader and atomic `ArcSwap` hot-reload manager.

use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use nebula_core::{NebulaError, Result};

use crate::env::interpolate_env;
use crate::schema::NebulaConfig;
use crate::validate::ValidationReport;

/// Supported configuration serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// Native TOML format (default).
    Toml,
    /// JSON format.
    Json,
    /// YAML format.
    Yaml,
}

impl ConfigFormat {
    /// Infers the config format from a file path extension.
    pub fn from_path(path: &Path) -> Result<Self> {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("toml") => Ok(Self::Toml),
            Some("json") => Ok(Self::Json),
            Some("yaml") | Some("yml") => Ok(Self::Yaml),
            other => Err(NebulaError::Config(format!(
                "unsupported config file extension: {other:?}"
            ))),
        }
    }
}

/// Parses, interpolates env variables, and strictly validates a configuration string.
pub fn load_from_str(
    raw: &str,
    format: ConfigFormat,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<(NebulaConfig, ValidationReport)> {
    let interpolated = interpolate_env(raw, env_lookup)?;
    let cfg: NebulaConfig = match format {
        ConfigFormat::Toml => {
            toml::from_str(&interpolated).map_err(|e| NebulaError::Config(e.to_string()))?
        }
        ConfigFormat::Json => {
            serde_json::from_str(&interpolated).map_err(|e| NebulaError::Config(e.to_string()))?
        }
        ConfigFormat::Yaml => serde_yaml_ng::from_str(&interpolated)
            .map_err(|e| NebulaError::Config(e.to_string()))?,
    };
    let report = cfg.validate()?;
    Ok((cfg, report))
}

/// Reads, parses, interpolates using the process environment, and validates a config file.
pub fn load_from_file(path: &Path) -> Result<(NebulaConfig, ValidationReport)> {
    let format = ConfigFormat::from_path(path)?;
    let raw = std::fs::read_to_string(path)?;
    load_from_str(&raw, format, |key| std::env::var(key).ok())
}

/// Lock-free atomic manager holding the currently active [`NebulaConfig`].
pub struct ConfigManager {
    inner: ArcSwap<NebulaConfig>,
}

impl ConfigManager {
    /// Creates a new manager from an already validated configuration.
    pub fn new(config: NebulaConfig) -> Self {
        Self {
            inner: ArcSwap::from_pointee(config),
        }
    }

    /// Loads and validates configuration from disk into a new manager.
    pub fn from_file(path: &Path) -> Result<(Self, ValidationReport)> {
        let (cfg, report) = load_from_file(path)?;
        Ok((Self::new(cfg), report))
    }

    /// Returns a shared lock-free snapshot of the current active config.
    pub fn current(&self) -> Arc<NebulaConfig> {
        self.inner.load_full()
    }

    /// Atomically replaces the active config after parsing and validation succeed.
    ///
    /// If parsing or validation fails, the existing configuration remains untouched.
    pub fn reload_from_str(
        &self,
        raw: &str,
        format: ConfigFormat,
        env_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<ValidationReport> {
        let (cfg, report) = load_from_str(raw, format, env_lookup)?;
        self.inner.store(Arc::new(cfg));
        Ok(report)
    }
}
