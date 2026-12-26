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
///
/// Automatically detects and translates Mihomo/Clash YAML documents when `format` is YAML or JSON.
pub fn load_from_str(
    raw: &str,
    format: ConfigFormat,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<(NebulaConfig, ValidationReport)> {
    load_from_str_with_home(raw, format, None, env_lookup)
}

/// Same as [`load_from_str`] but resolves relative paths (providers, geodata, profiles) against `home_dir`.
pub fn load_from_str_with_home(
    raw: &str,
    format: ConfigFormat,
    home_dir: Option<&Path>,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<(NebulaConfig, ValidationReport)> {
    // Check Mihomo/Clash YAML *before* env interpolation so literal `$` / `${...}`
    // inside proxy passwords or regex rules do not trigger interpolation errors.
    if format == ConfigFormat::Yaml
        && let Ok(yaml_val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(raw)
        && crate::mihomo::is_mihomo_yaml(&yaml_val)
    {
        let (cfg, mut mihomo_warnings) = crate::mihomo::parse_mihomo_yaml(&yaml_val, home_dir)?;
        let mut report = cfg.validate()?;
        mihomo_warnings.append(&mut report.warnings);
        report.warnings = mihomo_warnings;
        return Ok((cfg, report));
    }
    if format == ConfigFormat::Json
        && let Ok(yaml_val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(raw)
        && crate::mihomo::is_mihomo_yaml(&yaml_val)
    {
        let (cfg, mut mihomo_warnings) = crate::mihomo::parse_mihomo_yaml(&yaml_val, home_dir)?;
        let mut report = cfg.validate()?;
        mihomo_warnings.append(&mut report.warnings);
        report.warnings = mihomo_warnings;
        return Ok((cfg, report));
    }
    let interpolated = interpolate_env(raw, env_lookup)?;
    match format {
        ConfigFormat::Toml => {
            let cfg: NebulaConfig =
                toml::from_str(&interpolated).map_err(|e| NebulaError::Config(e.to_string()))?;
            let report = cfg.validate()?;
            Ok((cfg, report))
        }
        ConfigFormat::Json => {
            let cfg: NebulaConfig = serde_json::from_str(&interpolated)
                .map_err(|e| NebulaError::Config(e.to_string()))?;
            let report = cfg.validate()?;
            Ok((cfg, report))
        }
        ConfigFormat::Yaml => {
            let yaml_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&interpolated)
                .map_err(|e| NebulaError::Config(e.to_string()))?;
            let cfg: NebulaConfig = serde_yaml_ng::from_value(yaml_val)
                .map_err(|e| NebulaError::Config(e.to_string()))?;
            let report = cfg.validate()?;
            Ok((cfg, report))
        }
    }
}

/// Reads, parses, interpolates using the process environment, and validates a config file.
pub fn load_from_file(path: &Path) -> Result<(NebulaConfig, ValidationReport)> {
    load_from_file_with_home(path, path.parent())
}

/// Reads, parses, and validates a config file with an explicit Mihomo home/working directory (`-d`).
pub fn load_from_file_with_home(
    path: &Path,
    home_dir: Option<&Path>,
) -> Result<(NebulaConfig, ValidationReport)> {
    let format = ConfigFormat::from_path(path)?;
    let raw = std::fs::read_to_string(path)?;
    // Skip env interpolation for Mihomo YAML files containing literal `${...}` or `$` passwords unless valid.
    load_from_str_with_home(&raw, format, home_dir, |key| std::env::var(key).ok())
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
