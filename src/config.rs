//! Restrict-only user configuration.
//!
//! Configuration may reduce what is eligible, but it may never disable a
//! safety check, add a deletion root, or allow protected paths.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use globset::GlobSet;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub retention: Retention,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub disabled: Disabled,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            exclude: Vec::new(),
            retention: Retention::default(),
            limits: Limits::default(),
            disabled: Disabled::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    #[serde(default = "default_logs_days")]
    pub logs_days: u64,
    #[serde(default = "default_temp_days")]
    pub temp_days: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            logs_days: default_logs_days(),
            temp_days: default_temp_days(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_plan_ttl_hours")]
    pub plan_ttl_hours: u64,
    #[serde(default = "default_max_cleanup_bytes")]
    pub max_cleanup_bytes: ByteSize,
    #[serde(default = "default_quarantine_max_bytes")]
    pub quarantine_max_bytes: ByteSize,
    #[serde(default = "default_confirm_bytes")]
    pub confirm_plan_id_over_bytes: ByteSize,
    #[serde(default = "default_confirm_items")]
    pub confirm_plan_id_over_items: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            plan_ttl_hours: default_plan_ttl_hours(),
            max_cleanup_bytes: default_max_cleanup_bytes(),
            quarantine_max_bytes: default_quarantine_max_bytes(),
            confirm_plan_id_over_bytes: default_confirm_bytes(),
            confirm_plan_id_over_items: default_confirm_items(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disabled {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub agents: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config {path}: {message}")]
    Parse { path: String, message: String },
    #[error("config schema_version must be {SCHEMA_VERSION}, got {0}")]
    Schema(u32),
    #[error("{field} must be between {min} and {max}, got {value}")]
    Range {
        field: &'static str,
        min: u64,
        max: u64,
        value: u64,
    },
    #[error("invalid exclusion pattern {pattern:?}: {message}")]
    Glob { pattern: String, message: String },
}

impl Config {
    pub fn path(env: &crate::env::Env) -> PathBuf {
        env.config_home.join("agent-sweep/config.toml")
    }

    /// Load a config, returning defaults if the file does not exist.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.display().to_string(),
                    source,
                });
            }
        };

        let config: Self = toml::from_str(&text).map_err(|error| ConfigError::Parse {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ConfigError::Schema(self.schema_version));
        }
        check_range("retention.logs_days", self.retention.logs_days, 1, 3650)?;
        check_range("retention.temp_days", self.retention.temp_days, 1, 3650)?;
        check_range("limits.plan_ttl_hours", self.limits.plan_ttl_hours, 1, 720)?;
        check_range(
            "limits.confirm_plan_id_over_items",
            self.limits.confirm_plan_id_over_items,
            1,
            1_000_000,
        )?;
        if self.limits.max_cleanup_bytes.0 == 0 {
            return Err(ConfigError::Parse {
                path: "<config>".to_string(),
                message: "limits.max_cleanup_bytes must be greater than zero".to_string(),
            });
        }
        if self.limits.quarantine_max_bytes.0 == 0 {
            return Err(ConfigError::Parse {
                path: "<config>".to_string(),
                message: "limits.quarantine_max_bytes must be greater than zero".to_string(),
            });
        }
        self.build_exclusion_set(None)?;
        Ok(())
    }

    /// Compile exclusions using the process HOME. Prefer building
    /// `Exclusions` with the resolved environment during planning.
    pub fn exclusion_set(&self) -> Result<GlobSet, ConfigError> {
        let home = std::env::var("HOME").ok().map(PathBuf::from);
        self.build_exclusion_set(home.as_deref())
    }

    fn build_exclusion_set(&self, home: Option<&Path>) -> Result<GlobSet, ConfigError> {
        let mut builder = globset::GlobSetBuilder::new();
        for pattern in &self.exclude {
            let expanded = expand_tilde_with(pattern, home);
            let glob = globset::Glob::new(&expanded).map_err(|error| ConfigError::Glob {
                pattern: pattern.clone(),
                message: error.to_string(),
            })?;
            builder.add(glob);
        }
        builder.build().map_err(|error| ConfigError::Glob {
            pattern: "<set>".to_string(),
            message: error.to_string(),
        })
    }
}

fn check_range(field: &'static str, value: u64, min: u64, max: u64) -> Result<(), ConfigError> {
    if value < min || value > max {
        return Err(ConfigError::Range {
            field,
            min,
            max,
            value,
        });
    }
    Ok(())
}

/// Expand a leading `~` in an exclusion pattern against `home`.
pub fn expand_exclude_pattern(pattern: &str, home: &Path) -> String {
    expand_tilde_with(pattern, Some(home))
}

fn expand_tilde_with(pattern: &str, home: Option<&Path>) -> String {
    let Some(home) = home else {
        return pattern.to_string();
    };
    let home = home.display();
    if pattern == "~" {
        return home.to_string();
    }
    if let Some(rest) = pattern.strip_prefix("~/") {
        return format!("{home}/{rest}");
    }
    pattern.to_string()
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}
fn default_logs_days() -> u64 {
    30
}
fn default_temp_days() -> u64 {
    7
}
fn default_plan_ttl_hours() -> u64 {
    24
}
fn default_max_cleanup_bytes() -> ByteSize {
    ByteSize(20 * 1024 * 1024 * 1024)
}
fn default_quarantine_max_bytes() -> ByteSize {
    ByteSize(5 * 1024 * 1024 * 1024)
}
fn default_confirm_bytes() -> ByteSize {
    ByteSize(1024 * 1024 * 1024)
}
fn default_confirm_items() -> u64 {
    10
}

/// A byte count parsed from either an integer or a human string like `20 GiB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub u64);

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", crate::util::format_bytes(self.0))
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ByteSizeVisitor;

        impl<'de> Visitor<'de> for ByteSizeVisitor {
            type Value = ByteSize;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte count such as 1073741824 or \"20 GiB\"")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ByteSize(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value < 0 {
                    return Err(E::custom("byte count cannot be negative"));
                }
                Ok(ByteSize(value as u64))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_size(value).map(ByteSize).map_err(E::custom)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_str(&value)
            }
        }

        deserializer.deserialize_any(ByteSizeVisitor)
    }
}

fn parse_size(input: &str) -> Result<u64, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("empty size".to_string());
    }
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: f64 = number
        .parse()
        .map_err(|_| format!("invalid number in size {input:?}"))?;
    if !number.is_finite() || number < 0.0 {
        return Err(format!("invalid size {input:?}"));
    }
    let unit = unit.trim().to_ascii_lowercase();
    let multiplier: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" | "k" => 1000.0,
        "kib" => 1024.0,
        "mb" | "m" => 1000.0 * 1000.0,
        "mib" => 1024.0 * 1024.0,
        "gb" | "g" => 1000.0 * 1000.0 * 1000.0,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "t" => 1000.0 * 1000.0 * 1000.0 * 1000.0,
        "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => return Err(format!("unknown size unit {other:?}")),
    };
    let bytes = number * multiplier;
    if bytes > u64::MAX as f64 {
        return Err(format!("size too large: {input:?}"));
    }
    Ok(bytes.round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn parses_human_sizes() {
        assert_eq!(parse_size("20 GiB").unwrap(), 20 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("1.5 MiB").unwrap(), 1_572_864);
        assert_eq!(parse_size("512").unwrap(), 512);
        assert!(parse_size("-1 GiB").is_err());
        assert!(parse_size("20 XiB").is_err());
    }

    #[test]
    fn rejects_unknown_keys() {
        let error = toml::from_str::<Config>("schema_version = 1\nrequire_confirmation = false\n")
            .unwrap_err();
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn rejects_bad_retention() {
        let config: Config = toml::from_str(
            r#"
schema_version = 1
[retention]
logs_days = 0
"#,
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn accepts_exclusions() {
        let config: Config = toml::from_str(
            r#"
schema_version = 1
exclude = ["~/.cache/keep/**", "/mnt/important"]
"#,
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.exclusion_set().unwrap().len(), 2);
    }
}
