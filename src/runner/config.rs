//! Config & provider-config YAML handling, ported from `pkg/runner/config.go`
//! and `pkg/runner/options.go`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;

use crate::logger;
use crate::sources;
use crate::subscraping::KeyRequirement;

pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("suboxide")
}

pub fn default_config_location() -> PathBuf {
    for key in ["SUBOXIDE_CONFIG", "SUBFINDER_CONFIG"] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return PathBuf::from(v);
            }
        }
    }
    default_config_dir().join("config.yaml")
}

pub fn default_provider_config_location() -> PathBuf {
    for key in ["SUBOXIDE_PROVIDER_CONFIG", "SUBFINDER_PROVIDER_CONFIG"] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return PathBuf::from(v);
            }
        }
    }
    default_config_dir().join("provider-config.yaml")
}

pub fn create_provider_config_yaml(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for src in sources::all_sources() {
        if matches!(
            src.key_requirement(),
            KeyRequirement::RequiredKey | KeyRequirement::OptionalKey
        ) {
            map.insert(src.name().to_lowercase(), Vec::new());
        }
    }
    let yaml = serde_yaml::to_string(&map)?;
    fs::write(path, yaml).with_context(|| format!("could not write {}", path.display()))
}

pub fn load_provider_config(path: &Path) -> Result<HashMap<String, Vec<String>>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("could not read provider config {}", path.display()))?;
    let substituted = substitute_env_vars(&raw);
    if substituted.trim().is_empty() {
        return Ok(HashMap::new());
    }
    let parsed: HashMap<String, Vec<String>> = serde_yaml::from_str(&substituted)
        .with_context(|| format!("could not parse provider config {}", path.display()))?;
    Ok(parsed
        .into_iter()
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect())
}

fn substitute_env_vars(input: &str) -> String {
    let re = Regex::new(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))").unwrap();
    re.replace_all(input, |caps: &regex::Captures| {
        let name = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()).unwrap_or("");
        std::env::var(name).unwrap_or_default()
    })
    .into_owned()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub sources: Vec<String>,
    #[serde(rename = "exclude-sources")]
    pub exclude_sources: Vec<String>,
    pub resolvers: Vec<String>,
    #[serde(rename = "r")]
    pub r: Vec<String>,
    pub proxy: String,
    #[serde(rename = "rate-limit")]
    pub rate_limit: Option<u64>,
    #[serde(rename = "rate-limits")]
    pub rate_limits: Vec<String>,
    pub threads: Option<usize>,
    #[serde(rename = "t")]
    pub t: Option<usize>,
    pub timeout: Option<u64>,
    #[serde(rename = "max-time")]
    pub max_time: Option<u64>,
    pub all: Option<bool>,
    pub recursive: Option<bool>,
    #[serde(rename = "recursive-zones")]
    pub recursive_zones: Option<usize>,
    #[serde(rename = "provider-config")]
    pub provider_config: Option<String>,
}

pub fn load_flag_config(path: &Path) -> Result<FileConfig> {
    if !path.exists() {
        return Ok(FileConfig::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("could not read config {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(FileConfig::default());
    }
    let cfg: FileConfig = serde_yaml::from_str(&raw)
        .with_context(|| format!("could not parse config {}", path.display()))?;
    logger::debug(&format!("Loaded config from {}", path.display()));
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn substitutes_env_vars_and_parses_yaml() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("providers.yaml");
        unsafe { std::env::set_var("SUBFINDER_RS_TEST_KEY", "secret123") };
        fs::write(&path, "shodan:\n  - $SUBFINDER_RS_TEST_KEY\n  - ${SUBFINDER_RS_TEST_KEY}\n").unwrap();
        let loaded = load_provider_config(&path).unwrap();
        assert_eq!(loaded["shodan"], vec!["secret123", "secret123"]);
    }
}
