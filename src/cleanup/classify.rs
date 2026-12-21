//! Rule classification, risk ceilings, protected paths, protected-name
//! patterns, and restrict-only exclusions.
//!
//! This module is read-only: it decides what may become a candidate and why
//! anything else is preserved or excluded.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{self, Config};
use crate::env::Env;
use crate::paths;
use crate::registry::{PathKind, ProtectedRules, Risk, Rule};
use crate::state::StateDir;
use crate::util;

#[derive(Debug, Error)]
pub enum ClassifyError {
    #[error("invalid protected path {pattern:?}: {message}")]
    ProtectedPath { pattern: String, message: String },
    #[error("invalid protected name pattern {pattern:?}: {message}")]
    Pattern { pattern: String, message: String },
    #[error("invalid exclusion pattern {pattern:?}: {message}")]
    Exclusion { pattern: String, message: String },
}

/// The only two actions v1 can ever plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CleanupAction {
    /// Direct removal after validation (Safe cache only).
    Delete,
    /// Move into quarantine on the same filesystem (Caution log/temp).
    Quarantine,
}

impl CleanupAction {
    pub fn as_str(self) -> &'static str {
        match self {
            CleanupAction::Delete => "delete",
            CleanupAction::Quarantine => "quarantine",
        }
    }
}

/// Apply the hard eligibility ceiling from the plan (section 2.1).
///
/// * `cache` -> Safe, direct delete
/// * `log` / `temp` -> Caution, quarantine only
/// * `config` / `data` / `session` / `extension` -> Protected, never cleaned
///
/// Invalid or unknown combinations fail closed as Protected.
pub fn effective_risk(rule: &Rule) -> Risk {
    match rule.kind {
        PathKind::Cache => {
            if rule.risk <= Risk::Safe {
                Risk::Safe
            } else {
                Risk::Protected
            }
        }
        // Logs and temp data are never treated as direct-delete candidates:
        // even a rule that claims lower risk is quarantined, never deleted.
        PathKind::Log | PathKind::Temp => {
            if rule.risk > rule.kind.max_risk() {
                Risk::Protected
            } else {
                Risk::Caution
            }
        }
        PathKind::Config | PathKind::Data | PathKind::Session | PathKind::Extension => {
            Risk::Protected
        }
    }
}

pub fn action_for(rule: &Rule) -> Option<CleanupAction> {
    match effective_risk(rule) {
        Risk::Safe if rule.kind == PathKind::Cache => Some(CleanupAction::Delete),
        Risk::Caution if matches!(rule.kind, PathKind::Log | PathKind::Temp) => {
            Some(CleanupAction::Quarantine)
        }
        _ => None,
    }
}

pub fn is_never_cleaned(rule: &Rule) -> bool {
    rule.kind.is_never_cleaned() || action_for(rule).is_none()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectedScope {
    /// Never equal to or an ancestor of this path; descendants are allowed.
    Boundary,
    /// Never equal, inside, or an ancestor of this path.
    Subtree,
}

#[derive(Debug, Clone)]
struct ProtectedEntry {
    path: PathBuf,
    scope: ProtectedScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedViolation {
    pub protected: PathBuf,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ProtectedSet {
    entries: Vec<ProtectedEntry>,
    patterns: Vec<(String, GlobMatcher)>,
    cwd: Option<PathBuf>,
    cwd_is_base_ancestor: bool,
    home: PathBuf,
}

impl ProtectedSet {
    pub fn new(env: &Env, state: &StateDir, rules: &ProtectedRules) -> Result<Self, ClassifyError> {
        let cwd = std::env::current_dir()
            .ok()
            .map(|path| std::fs::canonicalize(&path).unwrap_or(path));
        let exe = std::env::current_exe()
            .ok()
            .map(|path| std::fs::canonicalize(&path).unwrap_or(path));
        Self::from_parts(env, state, rules, cwd, exe)
    }

    pub fn from_parts(
        env: &Env,
        state: &StateDir,
        rules: &ProtectedRules,
        cwd: Option<PathBuf>,
        exe: Option<PathBuf>,
    ) -> Result<Self, ClassifyError> {
        let mut entries: Vec<ProtectedEntry> = Vec::new();
        let mut add = |path: PathBuf, scope: ProtectedScope| {
            if let Some(existing) = entries.iter_mut().find(|entry| entry.path == path) {
                // `Subtree` is stricter than `Boundary`; never downgrade.
                if matches!(scope, ProtectedScope::Subtree) {
                    existing.scope = ProtectedScope::Subtree;
                }
            } else {
                entries.push(ProtectedEntry { path, scope });
            }
        };

        // Structural boundaries: descendants (the XDG base roots, home) are
        // valid areas for rules; the boundary and its ancestors are not.
        for boundary in [
            PathBuf::from("/"),
            PathBuf::from("/home"),
            PathBuf::from("/Users"),
            env.home.clone(),
        ] {
            add(boundary, ProtectedScope::Boundary);
        }
        for (_, root) in env.base_roots() {
            add(root.to_path_buf(), ProtectedScope::Boundary);
        }

        // Embedded protected paths.
        for pattern in &rules.paths {
            let path =
                paths::expand_path(pattern, env).map_err(|error| ClassifyError::ProtectedPath {
                    pattern: pattern.clone(),
                    message: error.to_string(),
                })?;
            add(path, ProtectedScope::Subtree);
        }

        // Code-level shell/tool configuration files (always protected).
        for relative in [
            ".bashrc",
            ".bash_profile",
            ".profile",
            ".zshrc",
            ".zprofile",
            ".bash_history",
            ".zsh_history",
            ".gitconfig",
            ".git-credentials",
            ".netrc",
            ".npmrc",
        ] {
            add(env.home.join(relative), ProtectedScope::Subtree);
        }

        // Dynamic state, config, and self paths. These are never candidates,
        // and candidates may not contain them either.
        add(state.root.clone(), ProtectedScope::Subtree);
        add(state.plans_dir(), ProtectedScope::Subtree);
        add(state.reports_dir(), ProtectedScope::Subtree);
        add(state.quarantine_dir(), ProtectedScope::Subtree);
        add(state.logs_dir(), ProtectedScope::Subtree);
        add(state.audit_log(), ProtectedScope::Subtree);
        add(state.lock_path(), ProtectedScope::Subtree);
        add(env.config_home.join("agent-sweep"), ProtectedScope::Subtree);
        add(Config::path(env), ProtectedScope::Subtree);
        if let Some(exe) = exe {
            add(exe, ProtectedScope::Subtree);
        }

        let mut patterns = Vec::new();
        for pattern in &rules.patterns {
            let glob = GlobBuilder::new(pattern)
                .case_insensitive(true)
                .literal_separator(true)
                .build()
                .map_err(|error| ClassifyError::Pattern {
                    pattern: pattern.clone(),
                    message: error.to_string(),
                })?;
            patterns.push((pattern.clone(), glob.compile_matcher()));
        }

        let cwd_is_base_ancestor = cwd.as_ref().is_some_and(|cwd| {
            env.base_roots()
                .iter()
                .any(|(_, root)| root.starts_with(cwd))
        });

        Ok(Self {
            entries,
            patterns,
            cwd,
            cwd_is_base_ancestor,
            home: env.home.clone(),
        })
    }

    /// Check target path relations. Returns the first violation.
    pub fn check_path(&self, candidate: &Path) -> Option<ProtectedViolation> {
        for entry in &self.entries {
            let protected = &entry.path;
            let (hit, word) = match entry.scope {
                ProtectedScope::Boundary => {
                    (protected.starts_with(candidate), "equals or contains")
                }
                ProtectedScope::Subtree => {
                    if candidate == protected {
                        (true, "equals")
                    } else if candidate.starts_with(protected) {
                        (true, "is inside")
                    } else if protected.starts_with(candidate) {
                        (true, "contains")
                    } else {
                        (false, "")
                    }
                }
            };
            if hit {
                return Some(ProtectedViolation {
                    protected: protected.clone(),
                    message: format!(
                        "{} protected path {}",
                        word,
                        util::display_path(protected, &self.home)
                    ),
                });
            }
        }

        if let Some(cwd) = &self.cwd {
            if candidate == cwd {
                return Some(ProtectedViolation {
                    protected: cwd.clone(),
                    message: format!(
                        "equals the current working directory {}",
                        util::display_path(cwd, &self.home)
                    ),
                });
            }
            if cwd.starts_with(candidate) {
                return Some(ProtectedViolation {
                    protected: cwd.clone(),
                    message: format!(
                        "contains the current working directory {}",
                        util::display_path(cwd, &self.home)
                    ),
                });
            }
            if candidate.starts_with(cwd) && !self.cwd_is_base_ancestor {
                return Some(ProtectedViolation {
                    protected: cwd.clone(),
                    message: format!(
                        "is inside the current working directory {}",
                        util::display_path(cwd, &self.home)
                    ),
                });
            }
        }
        None
    }

    /// Case-insensitive protected filename/component pattern check.
    pub fn matching_pattern(&self, name: &OsStr) -> Option<&str> {
        let path = Path::new(name);
        self.patterns
            .iter()
            .find(|(_, matcher)| matcher.is_match(path))
            .map(|(pattern, _)| pattern.as_str())
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }
}

/// Compiled restrict-only exclusions. Matching removes candidates.
#[derive(Debug, Clone)]
pub struct Exclusions {
    matchers: Vec<(String, Vec<GlobMatcher>)>,
}

impl Exclusions {
    pub fn new(config: &Config, env: &Env) -> Result<Self, ClassifyError> {
        let mut matchers = Vec::new();
        for pattern in &config.exclude {
            let expanded = config::expand_exclude_pattern(pattern, &env.home);
            let mut variants = Vec::new();
            for variant in [expanded, pattern.clone()] {
                push_variants(&mut variants, &variant);
            }
            let mut compiled = Vec::new();
            for variant in &variants {
                let glob =
                    globset::Glob::new(variant).map_err(|error| ClassifyError::Exclusion {
                        pattern: pattern.clone(),
                        message: error.to_string(),
                    })?;
                compiled.push(glob.compile_matcher());
            }
            matchers.push((pattern.clone(), compiled));
        }
        Ok(Self { matchers })
    }

    /// Return the exclusion pattern that matches, if any.
    pub fn matching(&self, path: &Path, display: &str) -> Option<&str> {
        for (pattern, matchers) in &self.matchers {
            if matchers
                .iter()
                .any(|matcher| matcher.is_match(path) || matcher.is_match(display))
            {
                return Some(pattern.as_str());
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.matchers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }
}

fn push_variants(variants: &mut Vec<String>, pattern: &str) {
    variants.push(pattern.to_string());
    if let Some(prefix) = pattern.strip_suffix("/**")
        && !prefix.is_empty()
    {
        variants.push(prefix.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{AgentDef, ProtectedRules};

    fn env_for(home: &Path) -> Env {
        let mut vars = std::collections::BTreeMap::new();
        vars.insert("HOME".to_string(), std::ffi::OsString::from(home));
        Env::from_vars(&vars, rustix::process::geteuid().as_raw()).unwrap()
    }

    fn rule(kind: PathKind, risk: Risk) -> Rule {
        Rule {
            id: "test.rule".to_string(),
            owner: "test".to_string(),
            kind,
            paths: vec!["~/.cache/test".to_string()],
            risk,
            reason: "test".to_string(),
            verified_on: "2026-12-21".to_string(),
            source: "https://example.com".to_string(),
            min_age_days: 0,
        }
    }

    fn protected_env() -> (tempfile::TempDir, Env, ProtectedSet) {
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            temp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let env = env_for(temp.path());
        let state = StateDir::new(&env);
        let rules = ProtectedRules {
            paths: vec!["~/.ssh".to_string(), "~/.config/agent-sweep".to_string()],
            patterns: vec![
                "id_rsa*".to_string(),
                "*.pem".to_string(),
                ".env".to_string(),
                ".env.*".to_string(),
                ".git".to_string(),
                "sessions".to_string(),
                "secrets*".to_string(),
            ],
        };
        let set = ProtectedSet::from_parts(&env, &state, &rules, None, None).unwrap();
        (temp, env, set)
    }

    #[test]
    fn ceiling_maps_kinds_to_actions() {
        assert_eq!(
            effective_risk(&rule(PathKind::Cache, Risk::Safe)),
            Risk::Safe
        );
        assert_eq!(
            action_for(&rule(PathKind::Cache, Risk::Safe)),
            Some(CleanupAction::Delete)
        );
        assert_eq!(
            effective_risk(&rule(PathKind::Log, Risk::Safe)),
            Risk::Caution
        );
        assert_eq!(
            action_for(&rule(PathKind::Log, Risk::Safe)),
            Some(CleanupAction::Quarantine)
        );
        assert_eq!(
            effective_risk(&rule(PathKind::Temp, Risk::Caution)),
            Risk::Caution
        );
        for kind in [
            PathKind::Config,
            PathKind::Data,
            PathKind::Session,
            PathKind::Extension,
        ] {
            assert_eq!(effective_risk(&rule(kind, Risk::Safe)), Risk::Protected);
            assert_eq!(action_for(&rule(kind, Risk::Safe)), None);
            assert!(is_never_cleaned(&rule(kind, Risk::Safe)));
        }
        // Invalid risk above ceiling fails closed.
        assert_eq!(
            effective_risk(&rule(PathKind::Cache, Risk::Caution)),
            Risk::Protected
        );
        assert_eq!(action_for(&rule(PathKind::Cache, Risk::Caution)), None);
        assert_eq!(action_for(&rule(PathKind::Log, Risk::High)), None);
    }

    #[test]
    fn rejects_candidate_inside_or_ancestor_of_protected_path() {
        let (_temp, env, set) = protected_env();
        let ssh = env.home.join(".ssh");
        assert!(set.check_path(&ssh).is_some());
        assert!(set.check_path(&ssh.join("config")).is_some());
        assert!(set.check_path(&env.home).is_some());
        assert!(set.check_path(&env.cache_home).is_some());
        assert!(set.check_path(Path::new("/")).is_some());
        assert!(
            set.check_path(&env.cache_home.join("agent/cache"))
                .is_none(),
            "normal cache entries must be allowed"
        );
        // A candidate containing a protected path is rejected.
        let config = env.config_home.clone();
        assert!(set.check_path(&config).is_some());
        assert!(
            set.check_path(&env.config_home.join("agent-sweep/settings"))
                .is_some()
        );
    }

    #[test]
    fn rejects_candidate_containing_dynamic_state_and_cwd() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            temp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let env = env_for(temp.path());
        let state = StateDir::new(&env);
        let set = ProtectedSet::from_parts(
            &env,
            &state,
            &ProtectedRules::default(),
            Some(env.home.join("project")),
            None,
        )
        .unwrap();
        assert!(set.check_path(&state.root).is_some());
        assert!(set.check_path(&state.plans_dir().join("x")).is_some());
        // Candidate ancestor of cwd.
        let project = env.home.join("project");
        std::fs::create_dir(&project).unwrap();
        assert!(set.check_path(&env.home).is_some());
        assert!(set.check_path(&project).is_some());
        assert!(
            set.check_path(&env.cache_home.join("agent/x")).is_none(),
            "cache outside cwd is allowed"
        );
        // Candidate inside cwd is rejected when cwd is not a base ancestor.
        let cwd_cache = env.home.join("project/.cache/target");
        let set_with_cwd = ProtectedSet::from_parts(
            &env,
            &state,
            &ProtectedRules::default(),
            Some(project.clone()),
            None,
        )
        .unwrap();
        assert!(set_with_cwd.check_path(&cwd_cache).is_some());
        // When cwd is HOME (an ancestor of base roots), normal caches are allowed.
        let set_home_cwd = ProtectedSet::from_parts(
            &env,
            &state,
            &ProtectedRules::default(),
            Some(env.home.clone()),
            None,
        )
        .unwrap();
        assert!(
            set_home_cwd
                .check_path(&env.cache_home.join("agent/x"))
                .is_none()
        );
        assert!(set_home_cwd.check_path(&env.home).is_some());
    }

    #[test]
    fn matches_protected_names_case_insensitively() {
        let (_temp, _env, set) = protected_env();
        assert_eq!(set.matching_pattern(OsStr::new("id_rsa")), Some("id_rsa*"));
        assert_eq!(
            set.matching_pattern(OsStr::new("ID_ED25519.pub")),
            None,
            "not configured in this fixture"
        );
        assert_eq!(set.matching_pattern(OsStr::new("cert.PEM")), Some("*.pem"));
        assert_eq!(
            set.matching_pattern(OsStr::new(".ENV.local")),
            Some(".env.*")
        );
        assert_eq!(set.matching_pattern(OsStr::new(".env")), Some(".env"));
        assert_eq!(set.matching_pattern(OsStr::new(".GIT")), Some(".git"));
        assert_eq!(
            set.matching_pattern(OsStr::new("Sessions")),
            Some("sessions")
        );
        assert_eq!(
            set.matching_pattern(OsStr::new("secrets.json")),
            Some("secrets*")
        );
        assert_eq!(set.matching_pattern(OsStr::new("cache.bin")), None);
    }

    #[test]
    fn exclusions_match_canonical_and_display_paths() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            temp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let env = env_for(temp.path());
        let config: Config = toml::from_str(
            r#"
schema_version = 1
exclude = ["~/.cache/keep/**", "/var/tmp/other"]
"#,
        )
        .unwrap();
        let exclusions = Exclusions::new(&config, &env).unwrap();
        assert_eq!(exclusions.len(), 2);
        let keep = env.cache_home.join("keep");
        let nested = keep.join("nested/file");
        let display = util::display_path(&nested, &env.home);
        assert_eq!(
            exclusions.matching(&nested, &display),
            Some("~/.cache/keep/**")
        );
        let keep_display = util::display_path(&keep, &env.home);
        assert_eq!(
            exclusions.matching(&keep, &keep_display),
            Some("~/.cache/keep/**")
        );
        let other = Path::new("/var/tmp/other");
        assert_eq!(
            exclusions.matching(other, "/var/tmp/other"),
            Some("/var/tmp/other")
        );
        let allowed = env.cache_home.join("allowed");
        let allowed_display = util::display_path(&allowed, &env.home);
        assert_eq!(exclusions.matching(&allowed, &allowed_display), None);
    }

    #[test]
    fn embedded_agents_are_constructible() {
        // Keep AgentDef referenced in this module's tests via a sanity check.
        let agent = AgentDef {
            id: "x".to_string(),
            name: "X".to_string(),
            executables: vec![],
            residual_names: vec!["x".to_string()],
        };
        assert_eq!(agent.id, "x");
    }
}
