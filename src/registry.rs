//! Embedded agent and cleanup-rule registry.
//!
//! The registry is data, but its safety properties are enforced in code: risk
//! ceilings by path kind, concrete paths only, required verification metadata.

use std::collections::BTreeSet;
use std::str::FromStr;

use serde::Deserialize;
use thiserror::Error;

use crate::env::Env;
use crate::paths::{self, PathError};

const AGENTS_TOML: &str = include_str!("../data/agents/agents.toml");
const CLEANUP_TOML: &str = include_str!("../data/rules/cleanup.toml");
const PROTECTED_TOML: &str = include_str!("../data/rules/protected.toml");

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("invalid embedded registry TOML: {0}")]
    Toml(String),
    #[error("duplicate agent id: {0}")]
    DuplicateAgent(String),
    #[error("duplicate rule id: {0}")]
    DuplicateRule(String),
    #[error("invalid rule {id}: {message}")]
    Rule { id: String, message: String },
    #[error("invalid agent {id}: {message}")]
    Agent { id: String, message: String },
    #[error("rule {rule_id} has an invalid path: {source}")]
    RulePath {
        rule_id: String,
        #[source]
        source: PathError,
    },
    #[error("invalid protected registry entry {entry:?}: {message}")]
    Protected { entry: String, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Safe,
    Caution,
    High,
    Protected,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::Safe => "safe",
            Risk::Caution => "caution",
            Risk::High => "high",
            Risk::Protected => "protected",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PathKind {
    Cache,
    Log,
    Temp,
    Config,
    Data,
    Session,
    Extension,
}

impl PathKind {
    /// Hard ceiling. TOML cannot raise this.
    pub fn max_risk(self) -> Risk {
        match self {
            PathKind::Cache => Risk::Safe,
            PathKind::Log | PathKind::Temp => Risk::Caution,
            PathKind::Config | PathKind::Data | PathKind::Session | PathKind::Extension => {
                Risk::Protected
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PathKind::Cache => "cache",
            PathKind::Log => "log",
            PathKind::Temp => "temp",
            PathKind::Config => "config",
            PathKind::Data => "data",
            PathKind::Session => "session",
            PathKind::Extension => "extension",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "cache" => Some(PathKind::Cache),
            "log" => Some(PathKind::Log),
            "temp" => Some(PathKind::Temp),
            "config" => Some(PathKind::Config),
            "data" => Some(PathKind::Data),
            "session" => Some(PathKind::Session),
            "extension" => Some(PathKind::Extension),
            _ => None,
        }
    }

    pub fn all() -> &'static [PathKind] {
        &[
            PathKind::Cache,
            PathKind::Log,
            PathKind::Temp,
            PathKind::Config,
            PathKind::Data,
            PathKind::Session,
            PathKind::Extension,
        ]
    }

    /// Protected kinds are inventory-only and can never become candidates.
    pub fn is_never_cleaned(self) -> bool {
        self.max_risk() == Risk::Protected
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub executables: Vec<String>,
    #[serde(default)]
    pub residual_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub owner: String,
    pub kind: PathKind,
    pub paths: Vec<String>,
    pub risk: Risk,
    pub reason: String,
    pub verified_on: String,
    pub source: String,
    #[serde(default)]
    pub min_age_days: u64,
}

impl Rule {
    pub fn resolved_paths(&self, env: &Env) -> Result<Vec<std::path::PathBuf>, RegistryError> {
        self.paths
            .iter()
            .map(|path| {
                paths::expand_path(path, env).map_err(|source| RegistryError::RulePath {
                    rule_id: self.id.clone(),
                    source,
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedRules {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentFile {
    #[serde(default)]
    agents: Vec<AgentDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanupFile {
    schema_version: u32,
    version: String,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Debug, Clone)]
pub struct Registry {
    pub version: String,
    pub agents: Vec<AgentDef>,
    pub rules: Vec<Rule>,
    pub protected: ProtectedRules,
}

impl Registry {
    pub fn load_embedded() -> Result<Self, RegistryError> {
        let agent_file: AgentFile =
            toml::from_str(AGENTS_TOML).map_err(|e| RegistryError::Toml(e.to_string()))?;
        let cleanup: CleanupFile =
            toml::from_str(CLEANUP_TOML).map_err(|e| RegistryError::Toml(e.to_string()))?;
        let protected: ProtectedRules =
            toml::from_str(PROTECTED_TOML).map_err(|e| RegistryError::Toml(e.to_string()))?;

        if cleanup.schema_version != 1 {
            return Err(RegistryError::Toml(format!(
                "unsupported cleanup registry schema_version {}",
                cleanup.schema_version
            )));
        }

        let mut agent_ids = BTreeSet::new();
        for agent in &agent_file.agents {
            if !agent_ids.insert(agent.id.clone()) {
                return Err(RegistryError::DuplicateAgent(agent.id.clone()));
            }
            if agent.id.trim().is_empty() || agent.name.trim().is_empty() {
                return Err(RegistryError::Agent {
                    id: agent.id.clone(),
                    message: "id and name must not be empty".to_string(),
                });
            }
            if agent.executables.is_empty() && agent.residual_names.is_empty() {
                return Err(RegistryError::Agent {
                    id: agent.id.clone(),
                    message: "needs at least one executable or residual name".to_string(),
                });
            }
        }

        let mut rule_ids = BTreeSet::new();
        for rule in &cleanup.rules {
            if !rule_ids.insert(rule.id.clone()) {
                return Err(RegistryError::DuplicateRule(rule.id.clone()));
            }
            validate_rule(rule)?;
        }

        validate_protected(&protected)?;

        Ok(Self {
            version: cleanup.version,
            agents: agent_file.agents,
            rules: cleanup.rules,
            protected,
        })
    }

    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.id == id)
    }
}

fn validate_rule(rule: &Rule) -> Result<(), RegistryError> {
    if !valid_identifier(&rule.id) {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: "id must be a non-empty ASCII identifier [a-z0-9._-]".to_string(),
        });
    }
    if !valid_identifier(&rule.owner) {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: "owner must be a non-empty ASCII identifier [a-z0-9._-]".to_string(),
        });
    }
    if rule.reason.trim().is_empty() {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: "reason must not be empty".to_string(),
        });
    }
    if !valid_source_url(&rule.source) {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: "source must be an http(s) URL".to_string(),
        });
    }
    if rule.paths.is_empty() {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: "at least one path is required".to_string(),
        });
    }
    if rule.risk > rule.kind.max_risk() {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: format!(
                "risk {} exceeds the hard ceiling {} for kind {}",
                rule.risk.as_str(),
                rule.kind.max_risk().as_str(),
                rule.kind.as_str()
            ),
        });
    }
    for path in &rule.paths {
        paths::validate_template(path).map_err(|error| RegistryError::Rule {
            id: rule.id.clone(),
            message: format!("invalid cleanup path {path:?}: {error}"),
        })?;
    }
    let verified = jiff::civil::Date::from_str(rule.verified_on.trim()).map_err(|error| {
        RegistryError::Rule {
            id: rule.id.clone(),
            message: format!("verified_on must be YYYY-MM-DD: {error}"),
        }
    })?;
    if verified > jiff::ZonedDateTime::now().date() {
        return Err(RegistryError::Rule {
            id: rule.id.clone(),
            message: "verified_on cannot be in the future".to_string(),
        });
    }
    Ok(())
}

fn validate_protected(protected: &ProtectedRules) -> Result<(), RegistryError> {
    for path in &protected.paths {
        paths::validate_template(path).map_err(|error| RegistryError::Protected {
            entry: path.clone(),
            message: error.to_string(),
        })?;
    }
    for pattern in &protected.patterns {
        if pattern.trim().is_empty() {
            return Err(RegistryError::Protected {
                entry: pattern.clone(),
                message: "protected name pattern must not be empty".to_string(),
            });
        }
        globset::GlobBuilder::new(pattern)
            .case_insensitive(true)
            .literal_separator(true)
            .build()
            .map_err(|error| RegistryError::Protected {
                entry: pattern.clone(),
                message: error.to_string(),
            })?;
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_source_url(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed != value || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    rest.len() > 3 && !rest.starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_registry_is_valid() {
        let registry = Registry::load_embedded().unwrap();
        assert!(!registry.agents.is_empty());
        assert_eq!(registry.rules.len(), 0);
        assert!(registry.protected.paths.iter().any(|p| p.contains(".ssh")));
    }

    #[test]
    fn risk_ceiling_is_hard() {
        assert_eq!(PathKind::Cache.max_risk(), Risk::Safe);
        assert_eq!(PathKind::Log.max_risk(), Risk::Caution);
        assert_eq!(PathKind::Session.max_risk(), Risk::Protected);
        assert_eq!(PathKind::Config.max_risk(), Risk::Protected);
    }

    fn sample_rule(kind: PathKind, risk: Risk) -> Rule {
        Rule {
            id: "example.cache".to_string(),
            owner: "example".to_string(),
            kind,
            paths: vec!["~/.cache/example".to_string()],
            risk,
            reason: "Regenerable cache.".to_string(),
            verified_on: "2026-12-21".to_string(),
            source: "https://example.com/docs/cache".to_string(),
            min_age_days: 0,
        }
    }

    #[test]
    fn validates_rule_metadata_and_paths() {
        assert!(validate_rule(&sample_rule(PathKind::Cache, Risk::Safe)).is_ok());
        assert!(validate_rule(&sample_rule(PathKind::Log, Risk::Caution)).is_ok());
        assert!(validate_rule(&sample_rule(PathKind::Session, Risk::Safe)).is_ok());

        // Risk above the hard ceiling is rejected.
        assert!(validate_rule(&sample_rule(PathKind::Cache, Risk::Caution)).is_err());
        assert!(validate_rule(&sample_rule(PathKind::Log, Risk::High)).is_err());

        let mut glob = sample_rule(PathKind::Cache, Risk::Safe);
        glob.paths = vec!["~/.cache/example/*".to_string()];
        assert!(validate_rule(&glob).is_err());

        let mut future = sample_rule(PathKind::Cache, Risk::Safe);
        future.verified_on = "2999-01-01".to_string();
        assert!(validate_rule(&future).is_err());

        let mut bad_source = sample_rule(PathKind::Cache, Risk::Safe);
        bad_source.source = "not a url".to_string();
        assert!(validate_rule(&bad_source).is_err());

        let mut empty_reason = sample_rule(PathKind::Cache, Risk::Safe);
        empty_reason.reason = "  ".to_string();
        assert!(validate_rule(&empty_reason).is_err());

        let mut bad_id = sample_rule(PathKind::Cache, Risk::Safe);
        bad_id.id = "bad id".to_string();
        assert!(validate_rule(&bad_id).is_err());
    }

    #[test]
    fn validates_protected_entries() {
        let mut rules = ProtectedRules {
            paths: vec!["~/.ssh".to_string()],
            patterns: vec!["id_rsa*".to_string(), ".env.*".to_string()],
        };
        validate_protected(&rules).unwrap();

        rules.paths = vec!["~/.ssh/*".to_string()];
        assert!(validate_protected(&rules).is_err());
        rules.paths = vec!["~/.ssh".to_string()];
        rules.patterns = vec!["[".to_string()];
        assert!(validate_protected(&rules).is_err());
        rules.patterns = vec!["  ".to_string()];
        assert!(validate_protected(&rules).is_err());
    }

    #[test]
    fn parses_path_kinds() {
        assert_eq!(PathKind::parse("cache"), Some(PathKind::Cache));
        assert_eq!(PathKind::parse("LOG"), Some(PathKind::Log));
        assert_eq!(PathKind::parse("nope"), None);
        assert!(PathKind::Session.is_never_cleaned());
        assert!(!PathKind::Cache.is_never_cleaned());
    }
}
