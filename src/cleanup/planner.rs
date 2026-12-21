//! Read-only cleanup planner.
//!
//! Planning validates every rule path against the eligibility ceiling,
//! protected set, ownership, mount table, symlinks, protected names, age
//! filters and exclusions. It records a metadata snapshot hash for later
//! revalidation. **No deletion or rename of candidate data happens here.**

use std::collections::HashSet;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::WalkDir;

use crate::config::Config;
use crate::env::Env;
use crate::mounts::MountTable;
use crate::paths;
use crate::registry::{PathKind, Registry, Risk, Rule};
use crate::state::StateDir;
use crate::util;

use super::classify::{self, ClassifyError, CleanupAction, Exclusions, ProtectedSet};

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("invalid plan options: {0}")]
    InvalidOptions(String),
    #[error("cannot build protected set: {0}")]
    Protected(#[from] ClassifyError),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanOptions {
    pub category: Option<String>,
    pub agent: Option<String>,
    pub older_than: Option<String>,
    pub select_caution: bool,
}

impl PlanOptions {
    fn category_kind(&self) -> Result<Option<PathKind>, PlanError> {
        match &self.category {
            None => Ok(None),
            Some(value) => PathKind::parse(value).map(Some).ok_or_else(|| {
                PlanError::InvalidOptions(format!(
                    "unknown category {value:?}; use cache, log, temp, config, data, session or extension"
                ))
            }),
        }
    }

    fn older_than_seconds(&self) -> Result<Option<u64>, PlanError> {
        match &self.older_than {
            None => Ok(None),
            Some(value) => parse_age_duration(value).map(Some).ok_or_else(|| {
                PlanError::InvalidOptions(format!(
                    "invalid --older-than {value:?}; use a positive duration like 12h, 7d or 2w"
                ))
            }),
        }
    }
}

/// Parse a simple positive duration such as `12h`, `7d`, `2w`, `30m`, `60s`.
pub fn parse_age_duration(input: &str) -> Option<u64> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    if split == 0 {
        return None;
    }
    let number: u64 = text[..split].parse().ok()?;
    if number == 0 {
        return None;
    }
    let unit = text[split..].trim().to_ascii_lowercase();
    let multiplier: u64 = match unit.as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
        "d" | "day" | "days" => 86_400,
        "w" | "week" | "weeks" => 7 * 86_400,
        _ => return None,
    };
    number.checked_mul(multiplier)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreservedStatus {
    Protected,
    Missing,
    Disqualified,
    TooNew,
    Invalid,
}

impl PreservedStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PreservedStatus::Protected => "protected",
            PreservedStatus::Missing => "missing",
            PreservedStatus::Disqualified => "disqualified",
            PreservedStatus::TooNew => "too_new",
            PreservedStatus::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreservedEntry {
    pub rule_id: String,
    pub owner: String,
    pub kind: PathKind,
    /// Effective risk after applying the hard ceiling.
    pub risk: Risk,
    pub path: String,
    pub path_display: String,
    /// The rule's own explanation for why the path exists.
    pub rule_reason: String,
    pub status: PreservedStatus,
    /// Why this path was not made a candidate.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExcludedEntry {
    pub rule_id: String,
    pub owner: String,
    pub path: String,
    pub path_display: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Candidate {
    pub item_id: String,
    pub rule_id: String,
    pub owner: String,
    pub kind: PathKind,
    pub risk: Risk,
    pub action: CleanupAction,
    pub reason: String,
    pub source: String,
    pub verified_on: String,
    pub path: String,
    pub path_display: String,
    pub selected: bool,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub newest_mtime: Option<String>,
    /// SHA-256 of sorted `(relative path bytes, type, size, mtime, ino, dev)`
    /// records including the root. Per-entry metadata is never stored here.
    pub snapshot_hash: String,
    pub age_threshold_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanTotals {
    pub candidate_items: usize,
    pub candidate_allocated_bytes: u64,
    pub candidate_apparent_bytes: u64,
    pub selected_items: usize,
    pub selected_allocated_bytes: u64,
    pub selected_apparent_bytes: u64,
    pub selected_delete_items: usize,
    pub selected_delete_bytes: u64,
    pub selected_quarantine_items: usize,
    pub selected_quarantine_bytes: u64,
    pub unselected_items: usize,
    pub preserved_items: usize,
    pub excluded_items: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub id: String,
    pub created_at: String,
    pub expires_at: String,
    pub ttl_hours: u64,
    pub registry_version: String,
    pub machine_hash: String,
    pub options: PlanOptions,
    pub candidates: Vec<Candidate>,
    pub preserved: Vec<PreservedEntry>,
    pub excluded: Vec<ExcludedEntry>,
    pub totals: PlanTotals,
    pub warnings: Vec<String>,
}

impl Plan {
    /// Whether this plan's selected cleanup exceeds the configured plan limit.
    pub fn exceeds_cleanup_limit(&self, config: &Config) -> bool {
        self.totals.selected_allocated_bytes > config.limits.max_cleanup_bytes.0
    }

    pub fn selected_requires_typed_id(&self, config: &Config) -> bool {
        self.totals.selected_allocated_bytes >= config.limits.confirm_plan_id_over_bytes.0
            || self.totals.selected_items as u64 >= config.limits.confirm_plan_id_over_items
    }
}

/// Hash of host identity and resolved roots, used to refuse plans built on a
/// different machine/account.
pub fn machine_hash(env: &Env) -> String {
    let mut hasher = Sha256::new();
    let update_len = |hasher: &mut Sha256, bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    update_len(&mut hasher, env.hostname.as_bytes());
    hasher.update(env.uid.to_le_bytes());
    update_len(&mut hasher, env.home.as_os_str().as_bytes());
    for (kind, root) in env.base_roots() {
        update_len(&mut hasher, kind.as_bytes());
        update_len(&mut hasher, root.as_os_str().as_bytes());
    }
    finish_hex(hasher)
}

fn finish_hex(hasher: Sha256) -> String {
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest.iter() {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

struct PathContext<'a> {
    env: &'a Env,
    config: &'a Config,
    protected: &'a ProtectedSet,
    exclusions: &'a Exclusions,
    mounts: &'a MountTable,
}

#[derive(Debug)]
struct CandidateDraft {
    path: String,
    path_display: String,
    action: CleanupAction,
    risk: Risk,
    allocated_bytes: u64,
    apparent_bytes: u64,
    files: u64,
    dirs: u64,
    symlinks: u64,
    newest_mtime: Option<String>,
    snapshot_hash: String,
    age_threshold_secs: Option<u64>,
}

enum PathEvaluation {
    Candidate(CandidateDraft),
    Preserved {
        status: PreservedStatus,
        path: String,
        path_display: String,
        reason: String,
    },
    Excluded {
        path: String,
        path_display: String,
        reason: String,
    },
}

#[derive(Default)]
struct TreeStats {
    apparent: u64,
    allocated: u64,
    files: u64,
    dirs: u64,
    symlinks: u64,
    newest_mtime: Option<SystemTime>,
    records: Vec<SnapshotRecord>,
}

struct SnapshotRecord {
    relative: Vec<u8>,
    type_code: u8,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ino: u64,
    dev: u64,
}

impl TreeStats {
    fn snapshot_hash(&mut self) -> String {
        self.records.sort_by(|a, b| a.relative.cmp(&b.relative));
        let mut hasher = Sha256::new();
        for record in &self.records {
            hasher.update((record.relative.len() as u64).to_le_bytes());
            hasher.update(&record.relative);
            hasher.update([record.type_code]);
            hasher.update(record.size.to_le_bytes());
            hasher.update(record.mtime_sec.to_le_bytes());
            hasher.update(record.mtime_nsec.to_le_bytes());
            hasher.update(record.ino.to_le_bytes());
            hasher.update(record.dev.to_le_bytes());
        }
        finish_hex(hasher)
    }
}

/// Build a complete, deterministic plan. This function never mutates candidate
/// paths; the caller is responsible for allocating `plan_id` and saving it.
#[allow(clippy::too_many_arguments)]
pub fn build_plan(
    env: &Env,
    config: &Config,
    registry: &Registry,
    mounts: &MountTable,
    state: &StateDir,
    plan_id: &str,
    now: jiff::Timestamp,
    options: &PlanOptions,
) -> Result<Plan, PlanError> {
    let category = options.category_kind()?;
    let older_than_secs = options.older_than_seconds()?;
    let now_system = SystemTime::try_from(now)
        .map_err(|error| PlanError::InvalidOptions(format!("invalid current time: {error}")))?;
    let expires_at = now
        .checked_add(jiff::SignedDuration::from_hours(
            i64::try_from(config.limits.plan_ttl_hours).unwrap_or(24),
        ))
        .map_err(|error| {
            PlanError::InvalidOptions(format!("cannot compute plan expiry: {error}"))
        })?;

    let protected = ProtectedSet::new(env, state, &registry.protected)?;
    let exclusions = Exclusions::new(config, env)?;
    let context = PathContext {
        env,
        config,
        protected: &protected,
        exclusions: &exclusions,
        mounts,
    };

    let mut candidates = Vec::new();
    let mut preserved = Vec::new();
    let mut excluded = Vec::new();
    let mut warnings = env.warnings.clone();

    for rule in &registry.rules {
        if let Some(kind) = category
            && rule.kind != kind
        {
            continue;
        }
        if let Some(agent) = &options.agent
            && !rule.owner.eq_ignore_ascii_case(agent)
        {
            continue;
        }

        let action = classify::action_for(rule);
        let effective = classify::effective_risk(rule);

        if config.disabled.rules.iter().any(|id| id == &rule.id) {
            for template in &rule.paths {
                let (path, display) = display_template(template, env);
                excluded.push(ExcludedEntry {
                    rule_id: rule.id.clone(),
                    owner: rule.owner.clone(),
                    path,
                    path_display: display,
                    reason: "rule disabled in config.disabled.rules".to_string(),
                });
            }
            continue;
        }
        if config.disabled.agents.iter().any(|id| id == &rule.owner) {
            for template in &rule.paths {
                let (path, display) = display_template(template, env);
                excluded.push(ExcludedEntry {
                    rule_id: rule.id.clone(),
                    owner: rule.owner.clone(),
                    path,
                    path_display: display,
                    reason: "agent disabled in config.disabled.agents".to_string(),
                });
            }
            continue;
        }

        // Protected kinds (config/data/session/extension) are always
        // inventory-only. They are never walked as cleanup candidates.
        if action.is_none() {
            for template in &rule.paths {
                let (path, display) = display_template(template, env);
                preserved.push(PreservedEntry {
                    rule_id: rule.id.clone(),
                    owner: rule.owner.clone(),
                    kind: rule.kind,
                    risk: effective,
                    path,
                    path_display: display,
                    rule_reason: rule.reason.clone(),
                    status: PreservedStatus::Protected,
                    reason: format!("kind {} is never cleaned (protected)", rule.kind.as_str()),
                });
            }
            continue;
        }
        let action = action.unwrap_or(CleanupAction::Quarantine);

        for template in &rule.paths {
            match evaluate_path(
                &context,
                rule,
                action,
                template,
                older_than_secs,
                now_system,
            ) {
                PathEvaluation::Candidate(draft) => {
                    let selected = match draft.risk {
                        Risk::Safe => true,
                        Risk::Caution => options.select_caution,
                        Risk::High | Risk::Protected => false,
                    };
                    let item_id = format!("item-{:03}", candidates.len() + 1);
                    candidates.push(Candidate {
                        item_id,
                        rule_id: rule.id.clone(),
                        owner: rule.owner.clone(),
                        kind: rule.kind,
                        risk: draft.risk,
                        action: draft.action,
                        reason: rule.reason.clone(),
                        source: rule.source.clone(),
                        verified_on: rule.verified_on.clone(),
                        path: draft.path,
                        path_display: draft.path_display,
                        selected,
                        allocated_bytes: draft.allocated_bytes,
                        apparent_bytes: draft.apparent_bytes,
                        files: draft.files,
                        dirs: draft.dirs,
                        symlinks: draft.symlinks,
                        newest_mtime: draft.newest_mtime,
                        snapshot_hash: draft.snapshot_hash,
                        age_threshold_secs: draft.age_threshold_secs,
                    });
                }
                PathEvaluation::Preserved {
                    status,
                    path,
                    path_display,
                    reason,
                } => preserved.push(PreservedEntry {
                    rule_id: rule.id.clone(),
                    owner: rule.owner.clone(),
                    kind: rule.kind,
                    risk: effective,
                    path,
                    path_display,
                    rule_reason: rule.reason.clone(),
                    status,
                    reason,
                }),
                PathEvaluation::Excluded {
                    path,
                    path_display,
                    reason,
                } => excluded.push(ExcludedEntry {
                    rule_id: rule.id.clone(),
                    owner: rule.owner.clone(),
                    path,
                    path_display,
                    reason,
                }),
            }
        }
    }

    let mut totals = compute_totals(&candidates, preserved.len(), excluded.len());
    if totals.selected_allocated_bytes > config.limits.max_cleanup_bytes.0 {
        warnings.push(format!(
            "selected cleanup {} exceeds limits.max_cleanup_bytes {}; review carefully",
            util::format_bytes(totals.selected_allocated_bytes),
            util::format_bytes(config.limits.max_cleanup_bytes.0)
        ));
    }
    if totals.selected_allocated_bytes >= config.limits.confirm_plan_id_over_bytes.0
        || totals.selected_items as u64 >= config.limits.confirm_plan_id_over_items
    {
        warnings.push(
            "selected cleanup is above the confirmation threshold; applying it will require typing the plan ID"
                .to_string(),
        );
    }
    // Keep totals consistent with warnings.
    totals.preserved_items = preserved.len();
    totals.excluded_items = excluded.len();

    Ok(Plan {
        id: plan_id.to_string(),
        created_at: now.to_string(),
        expires_at: expires_at.to_string(),
        ttl_hours: config.limits.plan_ttl_hours,
        registry_version: registry.version.clone(),
        machine_hash: machine_hash(env),
        options: options.clone(),
        candidates,
        preserved,
        excluded,
        totals,
        warnings,
    })
}

fn compute_totals(
    candidates: &[Candidate],
    preserved_items: usize,
    excluded_items: usize,
) -> PlanTotals {
    let mut totals = PlanTotals {
        preserved_items,
        excluded_items,
        ..Default::default()
    };
    for candidate in candidates {
        totals.candidate_items += 1;
        totals.candidate_allocated_bytes = totals
            .candidate_allocated_bytes
            .saturating_add(candidate.allocated_bytes);
        totals.candidate_apparent_bytes = totals
            .candidate_apparent_bytes
            .saturating_add(candidate.apparent_bytes);
        if candidate.selected {
            totals.selected_items += 1;
            totals.selected_allocated_bytes = totals
                .selected_allocated_bytes
                .saturating_add(candidate.allocated_bytes);
            totals.selected_apparent_bytes = totals
                .selected_apparent_bytes
                .saturating_add(candidate.apparent_bytes);
            match candidate.action {
                CleanupAction::Delete => {
                    totals.selected_delete_items += 1;
                    totals.selected_delete_bytes = totals
                        .selected_delete_bytes
                        .saturating_add(candidate.allocated_bytes);
                }
                CleanupAction::Quarantine => {
                    totals.selected_quarantine_items += 1;
                    totals.selected_quarantine_bytes = totals
                        .selected_quarantine_bytes
                        .saturating_add(candidate.allocated_bytes);
                }
            }
        } else {
            totals.unselected_items += 1;
        }
    }
    totals
}

fn display_template(template: &str, env: &Env) -> (String, String) {
    match paths::expand_path(template, env) {
        Ok(path) => {
            let display = util::display_path(&path, &env.home);
            (path.to_string_lossy().into_owned(), display)
        }
        Err(_) => (template.to_string(), util::sanitize_display(template)),
    }
}

fn evaluate_path(
    context: &PathContext<'_>,
    rule: &Rule,
    action: CleanupAction,
    template: &str,
    older_than_secs: Option<u64>,
    now: SystemTime,
) -> PathEvaluation {
    let env = context.env;
    let expanded = match paths::expand_path(template, env) {
        Ok(path) => path,
        Err(error) => {
            return PathEvaluation::Preserved {
                status: PreservedStatus::Invalid,
                path: template.to_string(),
                path_display: util::sanitize_display(template),
                reason: format!("invalid rule path: {error}"),
            };
        }
    };
    let path_string = expanded.to_string_lossy().into_owned();
    let display = util::display_path(&expanded, &env.home);

    if let Some(pattern) = context.exclusions.matching(&expanded, &display) {
        return PathEvaluation::Excluded {
            path: path_string,
            path_display: display,
            reason: format!("matched exclusion pattern {pattern:?}"),
        };
    }

    let Some((_, base_root, relative)) = base_root_for(env, &expanded) else {
        return PathEvaluation::Preserved {
            status: PreservedStatus::Disqualified,
            path: path_string,
            path_display: display,
            reason: "outside the validated XDG base roots (cache, config, data, state)".to_string(),
        };
    };

    let components: Vec<_> = relative.components().collect();
    let mut current = base_root.to_path_buf();
    let mut target_meta = None;

    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return PathEvaluation::Preserved {
                status: PreservedStatus::Invalid,
                path: path_string,
                path_display: display,
                reason: "path has an invalid component".to_string(),
            };
        };
        current.push(name);
        let current_display = util::display_path(&current, &env.home);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return disqualified(
                        path_string,
                        display,
                        format!("path component is a symlink: {current_display}"),
                    );
                }
                let is_last = index + 1 == components.len();
                if !is_last && !meta.is_dir() {
                    return disqualified(
                        path_string,
                        display,
                        format!("path component is not a directory: {current_display}"),
                    );
                }
                if meta.uid() != env.uid {
                    return disqualified(
                        path_string,
                        display,
                        format!(
                            "{current_display} is owned by uid {}, expected {}",
                            meta.uid(),
                            env.uid
                        ),
                    );
                }
                if is_last {
                    target_meta = Some(meta);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return PathEvaluation::Preserved {
                    status: PreservedStatus::Missing,
                    path: path_string,
                    path_display: display,
                    reason: "not present on this machine".to_string(),
                };
            }
            Err(error) => {
                return disqualified(
                    path_string,
                    display,
                    format!("cannot inspect {current_display}: {error}"),
                );
            }
        }
    }

    let Some(target_meta) = target_meta else {
        return PathEvaluation::Preserved {
            status: PreservedStatus::Invalid,
            path: path_string,
            path_display: display,
            reason: "path is not strictly inside a base root".to_string(),
        };
    };
    let file_type = target_meta.file_type();
    if !file_type.is_dir() && !file_type.is_file() {
        return disqualified(
            path_string,
            display,
            "target has an unsupported file type".to_string(),
        );
    }

    if let Some(violation) = context.protected.check_path(&expanded) {
        return disqualified(
            path_string,
            display,
            format!("disqualified: {}", violation.message),
        );
    }

    if let Some(mount) = context.mounts.offending_mount(&expanded) {
        return disqualified(
            path_string,
            display,
            format!(
                "target is or contains a mount point: {}",
                util::display_path(mount, &env.home)
            ),
        );
    }

    let root_dev = target_meta.dev();
    let mut stats = TreeStats::default();
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    for entry in WalkDir::new(&expanded).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                return disqualified(path_string, display, format!("scan incomplete: {error}"));
            }
        };
        let entry_path = entry.path();
        let entry_display = util::display_path(entry_path, &env.home);
        let meta = match fs::symlink_metadata(entry_path) {
            Ok(meta) => meta,
            Err(error) => {
                return disqualified(
                    path_string,
                    display,
                    format!("scan incomplete at {entry_display}: {error}"),
                );
            }
        };
        if meta.uid() != env.uid {
            return disqualified(
                path_string,
                display,
                format!(
                    "scan disqualified: {entry_display} is owned by uid {}, expected {}",
                    meta.uid(),
                    env.uid
                ),
            );
        }
        if meta.dev() != root_dev {
            return disqualified(
                path_string,
                display,
                format!("scan disqualified: filesystem boundary crossed at {entry_display}"),
            );
        }
        if let Some(name) = entry_path.file_name()
            && let Some(pattern) = context.protected.matching_pattern(name)
        {
            let name = util::sanitize_display(&name.to_string_lossy());
            return disqualified(
                path_string,
                display,
                format!(
                    "scan disqualified: protected name {name:?} (pattern {pattern:?}) at {entry_display}"
                ),
            );
        }

        let entry_type = meta.file_type();
        let type_code = if entry_type.is_symlink() {
            b'l'
        } else if entry_type.is_dir() {
            b'd'
        } else if entry_type.is_file() {
            b'f'
        } else {
            return disqualified(
                path_string,
                display,
                format!("scan disqualified: unsupported file type at {entry_display}"),
            );
        };

        if let Ok(modified) = meta.modified() {
            stats.newest_mtime = Some(match stats.newest_mtime {
                Some(current) if current >= modified => current,
                _ => modified,
            });
        }

        match type_code {
            b'l' => {
                stats.symlinks += 1;
                stats.apparent = stats.apparent.saturating_add(meta.size());
                stats.allocated = stats
                    .allocated
                    .saturating_add(meta.blocks().saturating_mul(512));
            }
            b'd' => {
                stats.dirs += 1;
                stats.allocated = stats
                    .allocated
                    .saturating_add(meta.blocks().saturating_mul(512));
            }
            b'f' => {
                let is_duplicate_hardlink =
                    meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino()));
                if !is_duplicate_hardlink {
                    stats.files += 1;
                    stats.apparent = stats.apparent.saturating_add(meta.size());
                    stats.allocated = stats
                        .allocated
                        .saturating_add(meta.blocks().saturating_mul(512));
                }
            }
            _ => {}
        }

        let relative = entry_path
            .strip_prefix(&expanded)
            .unwrap_or_else(|_| Path::new(""))
            .as_os_str()
            .as_bytes()
            .to_vec();
        stats.records.push(SnapshotRecord {
            relative,
            type_code,
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ino: meta.ino(),
            dev: meta.dev(),
        });
    }

    if stats.records.is_empty() {
        return disqualified(
            path_string,
            display,
            "scan incomplete: no root entry observed".to_string(),
        );
    }

    // Age thresholds: rules may require a minimum age; log/temp also always
    // respect the configured retention thresholds.
    let rule_min_days = match rule.kind {
        PathKind::Log => rule.min_age_days.max(context.config.retention.logs_days),
        PathKind::Temp => rule.min_age_days.max(context.config.retention.temp_days),
        _ => rule.min_age_days,
    };
    let required_secs = rule_min_days
        .saturating_mul(86_400)
        .max(older_than_secs.unwrap_or(0));
    if required_secs > 0 {
        let Some(newest) = stats.newest_mtime else {
            return disqualified(
                path_string,
                display,
                "cannot determine newest modification time".to_string(),
            );
        };
        let cutoff = now
            .checked_sub(Duration::from_secs(required_secs))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if newest >= cutoff {
            return PathEvaluation::Preserved {
                status: PreservedStatus::TooNew,
                path: path_string,
                path_display: display,
                reason: format!(
                    "newest entry is not older than {}",
                    format_age_threshold(required_secs)
                ),
            };
        }
    }

    let snapshot_hash = stats.snapshot_hash();
    PathEvaluation::Candidate(CandidateDraft {
        path: path_string,
        path_display: display,
        action,
        risk: classify::effective_risk(rule),
        allocated_bytes: stats.allocated,
        apparent_bytes: stats.apparent,
        files: stats.files,
        dirs: stats.dirs,
        symlinks: stats.symlinks,
        newest_mtime: stats
            .newest_mtime
            .and_then(|time| jiff::Timestamp::try_from(time).ok())
            .map(|time| time.to_string()),
        snapshot_hash,
        age_threshold_secs: (required_secs > 0).then_some(required_secs),
    })
}

fn disqualified(path: String, path_display: String, reason: String) -> PathEvaluation {
    PathEvaluation::Preserved {
        status: PreservedStatus::Disqualified,
        path,
        path_display,
        reason,
    }
}

fn format_age_threshold(seconds: u64) -> String {
    if seconds.is_multiple_of(86_400) {
        let days = seconds / 86_400;
        if days == 1 {
            "1 day".to_string()
        } else {
            format!("{days} days")
        }
    } else if seconds.is_multiple_of(3_600) {
        let hours = seconds / 3_600;
        if hours == 1 {
            "1 hour".to_string()
        } else {
            format!("{hours} hours")
        }
    } else {
        format!("{seconds} seconds")
    }
}

fn base_root_for<'a>(env: &'a Env, path: &Path) -> Option<(&'static str, &'a Path, PathBuf)> {
    env.base_roots()
        .into_iter()
        .filter_map(|(kind, root)| {
            let relative = paths::relative_inside(path, root)?;
            Some((kind, root, relative.to_path_buf()))
        })
        .max_by_key(|(_, root, _)| root.as_os_str().len())
}

/// Check ownership metadata in isolation (used by tests and preflight checks).
pub fn owned_by(meta: &fs::Metadata, uid: u32) -> bool {
    meta.uid() == uid
}

/// Read-only rule inspection used by `explain` and `inventory --verify`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RulePathInspection {
    pub path: String,
    pub path_display: String,
    pub exists: bool,
    pub risk: Risk,
    pub action: Option<CleanupAction>,
    pub disposition: String,
}

/// Inspect every resolved path of a rule without creating candidates or
/// writing state. Useful for read-only explanation commands.
pub fn inspect_rule(
    env: &Env,
    config: &Config,
    registry: &Registry,
    mounts: &MountTable,
    state: &StateDir,
    rule: &Rule,
) -> Result<Vec<RulePathInspection>, PlanError> {
    let protected = ProtectedSet::new(env, state, &registry.protected)?;
    let exclusions = Exclusions::new(config, env)?;
    let effective = classify::effective_risk(rule);
    let action = classify::action_for(rule);
    let mut inspections = Vec::new();

    for template in &rule.paths {
        let expanded = paths::expand_path(template, env);
        let (path_string, display, exists) = match &expanded {
            Ok(path) => (
                path.to_string_lossy().into_owned(),
                util::display_path(path, &env.home),
                fs::symlink_metadata(path).is_ok(),
            ),
            Err(_) => (template.clone(), util::sanitize_display(template), false),
        };
        let disposition = match &expanded {
            Err(error) => format!("invalid path: {error}"),
            Ok(path) => {
                if let Some(pattern) = exclusions.matching(path, &display) {
                    format!("excluded by pattern {pattern:?}")
                } else if let Some(violation) = protected.check_path(path) {
                    format!("protected: {}", violation.message)
                } else if mounts.offending_mount(path).is_some() {
                    "is or contains a mount point".to_string()
                } else if action.is_none() {
                    format!("kind {} is never cleaned", rule.kind.as_str())
                } else if !exists {
                    "not present on this machine".to_string()
                } else {
                    "eligible for planning (planner revalidates depth, ownership, symlinks, names and age)"
                        .to_string()
                }
            }
        };
        inspections.push(RulePathInspection {
            path: path_string,
            path_display: display,
            exists,
            risk: effective,
            action,
            disposition,
        });
    }
    Ok(inspections)
}

/// Ensure a metadata check can be reused by tests.
pub fn is_private_dir(meta: &fs::Metadata) -> bool {
    meta.is_dir() && meta.mode() & 0o077 == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{AgentDef, ProtectedRules, Rule};
    use std::fs::FileTimes;
    use std::os::unix::fs::PermissionsExt;

    fn fake_env() -> (tempfile::TempDir, Env) {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut vars = std::collections::BTreeMap::new();
        vars.insert(
            "HOME".to_string(),
            std::ffi::OsString::from(temp.path().as_os_str()),
        );
        let env = Env::from_vars(&vars, rustix::process::geteuid().as_raw()).unwrap();
        (temp, env)
    }

    fn make_cache_dir(env: &Env, name: &str, bytes: usize) -> PathBuf {
        let dir = env.cache_home.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("data.bin"), vec![b'x'; bytes]).unwrap();
        dir
    }

    fn fixed_now_system() -> SystemTime {
        SystemTime::try_from(now()).unwrap()
    }

    fn set_tree_mtime(path: &Path, time: SystemTime) {
        if path.is_dir() {
            for entry in WalkDir::new(path).follow_links(false).into_iter() {
                let entry = entry.unwrap();
                fs::set_times(
                    entry.path(),
                    FileTimes::new().set_modified(time).set_accessed(time),
                )
                .unwrap();
            }
        } else {
            fs::set_times(path, FileTimes::new().set_modified(time).set_accessed(time)).unwrap();
        }
    }

    fn set_age(path: &Path, age: Duration) {
        let time = fixed_now_system() - age;
        set_tree_mtime(path, time);
    }

    fn rule(id: &str, kind: PathKind, risk: Risk, path: &str) -> Rule {
        Rule {
            id: id.to_string(),
            owner: "example".to_string(),
            kind,
            paths: vec![path.to_string()],
            risk,
            reason: "example reason".to_string(),
            verified_on: "2026-12-21".to_string(),
            source: "https://example.com/docs".to_string(),
            min_age_days: 0,
        }
    }

    fn registry(rules: Vec<Rule>) -> Registry {
        Registry {
            version: "test".to_string(),
            agents: vec![AgentDef {
                id: "example".to_string(),
                name: "Example".to_string(),
                executables: vec!["example".to_string()],
                residual_names: vec!["example".to_string()],
            }],
            rules,
            protected: ProtectedRules {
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
            },
        }
    }

    fn empty_mounts() -> MountTable {
        MountTable::default()
    }

    fn now() -> jiff::Timestamp {
        "2026-12-21T12:00:00Z".parse().unwrap()
    }

    fn build(
        env: &Env,
        config: &Config,
        registry: &Registry,
        state: &StateDir,
        options: &PlanOptions,
    ) -> Plan {
        build_plan(
            env,
            config,
            registry,
            &empty_mounts(),
            state,
            "2026-12-21-001",
            now(),
            options,
        )
        .unwrap()
    }

    #[test]
    fn safe_cache_is_selected_and_caution_is_unselected_by_default() {
        let (temp, env) = fake_env();
        let cache = make_cache_dir(&env, "agent/cache", 4096);
        set_age(&cache, Duration::from_secs(90 * 86_400));
        let log = env.state_home.join("agent/logs");
        fs::create_dir_all(&log).unwrap();
        fs::write(log.join("old.log"), b"log line").unwrap();
        set_age(&log, Duration::from_secs(90 * 86_400));

        let reg = registry(vec![
            rule(
                "example.cache",
                PathKind::Cache,
                Risk::Safe,
                "~/.cache/agent/cache",
            ),
            rule(
                "example.log",
                PathKind::Log,
                Risk::Caution,
                "~/.local/state/agent/logs",
            ),
        ]);
        let state = StateDir::new(&env);
        let config = Config::default();

        let plan = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert_eq!(plan.candidates.len(), 2);
        let cache_candidate = &plan.candidates[0];
        assert_eq!(cache_candidate.action, CleanupAction::Delete);
        assert_eq!(cache_candidate.risk, Risk::Safe);
        assert!(cache_candidate.selected);
        assert_eq!(cache_candidate.rule_id, "example.cache");
        assert_eq!(cache_candidate.owner, "example");
        assert_eq!(cache_candidate.reason, "example reason");
        assert_eq!(cache_candidate.source, "https://example.com/docs");
        assert_eq!(cache_candidate.verified_on, "2026-12-21");
        assert!(cache_candidate.allocated_bytes >= 4096);
        assert!(!cache_candidate.snapshot_hash.is_empty());
        let log_candidate = &plan.candidates[1];
        assert_eq!(log_candidate.action, CleanupAction::Quarantine);
        assert_eq!(log_candidate.risk, Risk::Caution);
        assert!(!log_candidate.selected);
        assert_eq!(log_candidate.owner, "example");
        assert_eq!(plan.totals.selected_items, 1);
        assert_eq!(plan.totals.selected_delete_items, 1);
        assert_eq!(plan.totals.selected_quarantine_items, 0);
        assert_eq!(plan.totals.unselected_items, 1);

        let select_caution = PlanOptions {
            select_caution: true,
            ..Default::default()
        };
        let plan = build(&env, &config, &reg, &state, &select_caution);
        assert!(plan.candidates.iter().all(|c| c.selected));
        assert_eq!(plan.totals.selected_quarantine_items, 1);
        assert!(plan.totals.selected_quarantine_bytes > 0);
        // StateDir would live under state_home; make sure temp dir still exists.
        let _ = temp;
    }

    #[test]
    fn protected_kinds_are_preserved_never_candidates() {
        let (_temp, env) = fake_env();
        fs::create_dir_all(env.config_home.join("example")).unwrap();
        fs::create_dir_all(env.data_home.join("example/sessions")).unwrap();
        let reg = registry(vec![
            rule(
                "example.config",
                PathKind::Config,
                Risk::Safe,
                "~/.config/example",
            ),
            rule(
                "example.session",
                PathKind::Session,
                Risk::Safe,
                "~/.local/share/example/sessions",
            ),
        ]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.preserved.len(), 2);
        assert!(plan.preserved.iter().all(|p| p.risk == Risk::Protected));
        assert!(
            plan.preserved
                .iter()
                .all(|p| p.status == PreservedStatus::Protected)
        );
        assert_eq!(plan.totals.preserved_items, 2);
    }

    #[test]
    fn missing_paths_are_preserved() {
        let (_temp, env) = fake_env();
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/does-not-exist",
        )]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.preserved.len(), 1);
        assert_eq!(plan.preserved[0].status, PreservedStatus::Missing);
    }

    #[test]
    fn rejects_symlink_component_and_target() {
        use std::os::unix::fs::symlink;

        let (temp, env) = fake_env();
        fs::create_dir_all(&env.cache_home).unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"important").unwrap();
        // Symlink as target.
        symlink(&outside, env.cache_home.join("linked")).unwrap();
        // Symlink as intermediate component.
        fs::create_dir_all(env.cache_home.join("real/inner")).unwrap();
        symlink(env.cache_home.join("real"), env.cache_home.join("via-link")).unwrap();

        let reg = registry(vec![
            rule(
                "example.linked",
                PathKind::Cache,
                Risk::Safe,
                "~/.cache/linked",
            ),
            rule(
                "example.via",
                PathKind::Cache,
                Risk::Safe,
                "~/.cache/via-link/inner",
            ),
        ]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.preserved.len(), 2);
        assert!(plan.preserved.iter().all(|p| {
            p.status == PreservedStatus::Disqualified && p.reason.contains("symlink")
        }));
        // Symlink target content was not counted/modified.
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"important");
    }

    #[test]
    fn allows_symlink_inside_target_without_following_it() {
        use std::os::unix::fs::symlink;

        let (temp, env) = fake_env();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("big"), vec![b'x'; 50_000]).unwrap();
        let cache = env.cache_home.join("agent/cache");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("small"), b"hi").unwrap();
        symlink(outside.join("big"), cache.join("link")).unwrap();

        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        assert_eq!(plan.candidates.len(), 1);
        let candidate = &plan.candidates[0];
        assert_eq!(candidate.symlinks, 1);
        assert!(
            candidate.allocated_bytes < 20_000,
            "must not follow symlink: {candidate:?}"
        );
        assert_eq!(fs::read(outside.join("big")).unwrap().len(), 50_000);
    }

    #[test]
    fn protected_names_disqualify_whole_candidate() {
        let (_temp, env) = fake_env();
        let cache = env.cache_home.join("agent/cache");
        fs::create_dir_all(cache.join("nested")).unwrap();
        fs::write(cache.join("nested/.env"), b"SECRET=1").unwrap();
        fs::write(cache.join("nested/ok.bin"), b"ok").unwrap();

        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.preserved.len(), 1);
        assert_eq!(plan.preserved[0].status, PreservedStatus::Disqualified);
        assert!(plan.preserved[0].reason.contains(".env"));

        // Case-insensitive and protected-name patterns on dirs.
        let cache2 = env.cache_home.join("agent/cache2");
        fs::create_dir_all(cache2.join("Sessions")).unwrap();
        fs::write(cache2.join("ok.bin"), b"ok").unwrap();
        let reg2 = registry(vec![rule(
            "example.cache2",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache2",
        )]);
        let plan = build(
            &env,
            &Config::default(),
            &reg2,
            &state,
            &PlanOptions::default(),
        );
        assert!(plan.candidates.is_empty());
        assert!(plan.preserved[0].reason.contains("sessions"));
    }

    #[test]
    fn exclusions_override_safe_rules_and_disabled_rules_are_excluded() {
        let (_temp, env) = fake_env();
        make_cache_dir(&env, "agent/keep", 1024);
        make_cache_dir(&env, "agent/drop", 1024);
        let reg = registry(vec![
            rule(
                "example.keep",
                PathKind::Cache,
                Risk::Safe,
                "~/.cache/agent/keep",
            ),
            rule(
                "example.drop",
                PathKind::Cache,
                Risk::Safe,
                "~/.cache/agent/drop",
            ),
        ]);
        let config: Config = toml::from_str(
            r#"
schema_version = 1
exclude = ["~/.cache/agent/keep/**"]
[disabled]
rules = ["example.drop"]
"#,
        )
        .unwrap();
        let state = StateDir::new(&env);
        let plan = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.excluded.len(), 2);
        assert!(
            plan.excluded
                .iter()
                .any(|e| e.reason.contains("exclusion pattern"))
        );
        assert!(plan.excluded.iter().any(|e| e.reason.contains("disabled")));
        assert_eq!(plan.totals.excluded_items, 2);
    }

    #[test]
    fn log_and_temp_age_thresholds_are_enforced() {
        let (_temp, env) = fake_env();
        let logs_old = env.state_home.join("agent/logs-old");
        let logs_new = env.state_home.join("agent/logs-new");
        let temp_old = env.cache_home.join("agent/tmp-old");
        for dir in [&logs_old, &logs_new, &temp_old] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("entry.log"), b"data").unwrap();
        }
        set_age(&logs_old, Duration::from_secs(40 * 86_400));
        set_age(&logs_new, Duration::from_secs(2 * 86_400));
        set_age(&temp_old, Duration::from_secs(10 * 86_400));

        let reg = registry(vec![
            rule(
                "example.logs-old",
                PathKind::Log,
                Risk::Caution,
                "~/.local/state/agent/logs-old",
            ),
            rule(
                "example.logs-new",
                PathKind::Log,
                Risk::Caution,
                "~/.local/state/agent/logs-new",
            ),
            rule(
                "example.tmp-old",
                PathKind::Temp,
                Risk::Caution,
                "~/.cache/agent/tmp-old",
            ),
        ]);
        let state = StateDir::new(&env);
        let config = Config::default(); // logs 30d, temp 7d
        let plan = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert_eq!(plan.candidates.len(), 2, "old log + old temp: {plan:?}");
        assert!(
            plan.candidates
                .iter()
                .any(|c| c.rule_id == "example.logs-old")
        );
        assert!(
            plan.candidates
                .iter()
                .any(|c| c.rule_id == "example.tmp-old")
        );
        assert!(
            plan.preserved.iter().any(|p| {
                p.rule_id == "example.logs-new" && p.status == PreservedStatus::TooNew
            }),
            "2-day-old log must be too new for the 30-day retention: {plan:?}"
        );
        let _ = logs_new;
    }

    #[test]
    fn age_filter_uses_configured_now() {
        let (_temp, env) = fake_env();
        let cache = make_cache_dir(&env, "agent/cache", 128);
        set_age(&cache, Duration::from_secs(10 * 86_400));
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let too_strict = PlanOptions {
            older_than: Some("30d".to_string()),
            ..Default::default()
        };
        let plan = build(&env, &Config::default(), &reg, &state, &too_strict);
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.preserved[0].status, PreservedStatus::TooNew);
        assert!(plan.preserved[0].reason.contains("30 days"));

        let lenient = PlanOptions {
            older_than: Some("7d".to_string()),
            ..Default::default()
        };
        let plan = build(&env, &Config::default(), &reg, &state, &lenient);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].age_threshold_secs, Some(7 * 86_400));
    }

    #[test]
    fn older_than_and_snapshot_detects_changes() {
        let (temp, env) = fake_env();
        let cache = make_cache_dir(&env, "agent/cache", 128);
        // Set a fixed old time well before the fixed planner now.
        let old = fixed_now_system() - Duration::from_secs(100 * 86_400);
        set_tree_mtime(&cache, old);
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let config = Config::default();
        let plan = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert_eq!(plan.candidates.len(), 1);
        let hash1 = plan.candidates[0].snapshot_hash.clone();

        // Change metadata: snapshot must change.
        fs::set_times(
            cache.join("data.bin"),
            FileTimes::new().set_modified(old + Duration::from_secs(60)),
        )
        .unwrap();
        let plan2 = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert_ne!(plan2.candidates[0].snapshot_hash, hash1);

        // Add a file: snapshot must change again.
        let hash2 = plan2.candidates[0].snapshot_hash.clone();
        fs::write(cache.join("extra.bin"), b"more").unwrap();
        let plan3 = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert_ne!(plan3.candidates[0].snapshot_hash, hash2);

        // too-new CLI filter preserves the candidate.
        let options = PlanOptions {
            older_than: Some("200w".to_string()),
            ..Default::default()
        };
        let plan4 = build(&env, &config, &reg, &state, &options);
        assert!(plan4.candidates.is_empty());
        assert!(
            plan4
                .preserved
                .iter()
                .any(|p| p.status == PreservedStatus::TooNew)
        );
        let _ = temp;
    }

    #[test]
    fn mount_point_at_or_below_target_disqualifies() {
        let (_temp, env) = fake_env();
        let cache = make_cache_dir(&env, "agent/cache/nested", 64);
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let mounts = MountTable::from_text(&format!(
            "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 0:50 / {} rw - tmpfs tmpfs rw\n",
            cache.display()
        ))
        .unwrap();
        let plan = build_plan(
            &env,
            &Config::default(),
            &reg,
            &mounts,
            &state,
            "2026-12-21-001",
            now(),
            &PlanOptions::default(),
        )
        .unwrap();
        assert!(plan.candidates.is_empty());
        assert!(plan.preserved[0].reason.contains("mount point"));

        // A mount above the target (e.g. home on its own filesystem) is fine.
        let mounts_above = MountTable::from_text(&format!(
            "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:1 /home {} rw - ext4 /dev/sda1 rw\n",
            env.home.display()
        ))
        .unwrap();
        let plan = build_plan(
            &env,
            &Config::default(),
            &reg,
            &mounts_above,
            &state,
            "2026-12-21-001",
            now(),
            &PlanOptions::default(),
        )
        .unwrap();
        assert_eq!(plan.candidates.len(), 1);
    }

    #[test]
    fn protected_and_out_of_root_paths_are_rejected() {
        let (_temp, env) = fake_env();
        let reg = registry(vec![
            rule("example.ssh", PathKind::Cache, Risk::Safe, "~/.ssh"),
            rule(
                "example.outside",
                PathKind::Cache,
                Risk::Safe,
                "/tmp/not-a-root",
            ),
            rule("example.base", PathKind::Cache, Risk::Safe, "~/.cache"),
            rule("example.glob", PathKind::Cache, Risk::Safe, "~/.cache/*"),
        ]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.preserved.len(), 4);
        assert!(plan.preserved.iter().all(|p| {
            matches!(
                p.status,
                PreservedStatus::Disqualified | PreservedStatus::Invalid | PreservedStatus::Missing
            )
        }));
        assert!(
            plan.preserved
                .iter()
                .any(|p| p.rule_id == "example.glob" && p.status == PreservedStatus::Invalid)
        );
    }

    #[test]
    fn filters_by_category_and_agent() {
        let (_temp, env) = fake_env();
        make_cache_dir(&env, "agent/cache", 100);
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let options = PlanOptions {
            category: Some("log".to_string()),
            ..Default::default()
        };
        let plan = build(&env, &Config::default(), &reg, &state, &options);
        assert_eq!(plan.totals.candidate_items, 0);
        assert_eq!(plan.totals.preserved_items, 0);
        let options = PlanOptions {
            agent: Some("other".to_string()),
            ..Default::default()
        };
        let plan = build(&env, &Config::default(), &reg, &state, &options);
        assert_eq!(plan.totals.candidate_items, 0);
        let options = PlanOptions {
            agent: Some("EXAMPLE".to_string()),
            ..Default::default()
        };
        let plan = build(&env, &Config::default(), &reg, &state, &options);
        assert_eq!(plan.totals.candidate_items, 1);
    }

    #[test]
    fn parses_age_durations() {
        assert_eq!(parse_age_duration("30m"), Some(1_800));
        assert_eq!(parse_age_duration("12h"), Some(43_200));
        assert_eq!(parse_age_duration("7d"), Some(604_800));
        assert_eq!(parse_age_duration("2w"), Some(1_209_600));
        assert_eq!(parse_age_duration("0d"), None);
        assert_eq!(parse_age_duration("-1d"), None);
        assert_eq!(parse_age_duration("7"), None);
        assert_eq!(parse_age_duration("nope"), None);
        assert_eq!(parse_age_duration(""), None);
    }

    #[test]
    fn plan_limit_flags_and_warning() {
        let (_temp, env) = fake_env();
        make_cache_dir(&env, "agent/cache", 2048);
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let config: Config = toml::from_str(
            r#"
schema_version = 1
[limits]
max_cleanup_bytes = "1 KiB"
confirm_plan_id_over_bytes = "1 KiB"
"#,
        )
        .unwrap();
        let plan = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert!(plan.exceeds_cleanup_limit(&config));
        assert!(plan.selected_requires_typed_id(&config));
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("max_cleanup_bytes"))
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("typing the plan ID"))
        );
    }

    #[test]
    fn ownership_helper_is_strict() {
        let (_temp, env) = fake_env();
        let meta = fs::metadata(&env.home).unwrap();
        assert!(owned_by(&meta, env.uid));
        assert!(!owned_by(&meta, env.uid.wrapping_add(1)));
    }

    #[test]
    fn machine_hash_changes_with_host_identity() {
        let (_temp, env) = fake_env();
        let first = machine_hash(&env);
        assert_eq!(first, machine_hash(&env));
        let mut other = env.clone();
        other.hostname.push_str("-other");
        assert_ne!(first, machine_hash(&other));
    }

    #[test]
    fn disabled_agents_are_excluded_with_reason() {
        let (_temp, env) = fake_env();
        make_cache_dir(&env, "agent/cache", 100);
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let config: Config = toml::from_str(
            r#"
schema_version = 1
[disabled]
agents = ["example"]
"#,
        )
        .unwrap();
        let state = StateDir::new(&env);
        let plan = build(&env, &config, &reg, &state, &PlanOptions::default());
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.excluded.len(), 1);
        assert!(plan.excluded[0].reason.contains("disabled"));
        assert_eq!(plan.totals.excluded_items, 1);
    }

    #[test]
    fn permission_error_during_walk_disqualifies_candidate() {
        use std::os::unix::fs::PermissionsExt;

        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let (_temp, env) = fake_env();
        let cache = env.cache_home.join("agent/cache");
        let blocked = cache.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(cache.join("ok.bin"), b"ok").unwrap();
        fs::write(blocked.join("hidden"), b"hidden").unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();

        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let plan = build(
            &env,
            &Config::default(),
            &reg,
            &state,
            &PlanOptions::default(),
        );
        // Restore permissions before assertions so the tempdir can be removed.
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700));

        assert!(
            plan.candidates.is_empty(),
            "incomplete walk must not be a candidate"
        );
        assert_eq!(plan.preserved.len(), 1);
        assert_eq!(plan.preserved[0].status, PreservedStatus::Disqualified);
        assert!(
            plan.preserved[0].reason.contains("scan incomplete")
                || plan.preserved[0].reason.contains("permission"),
            "unexpected reason: {}",
            plan.preserved[0].reason
        );
    }

    #[test]
    fn inspections_do_not_create_candidates_or_write() {
        let (_temp, env) = fake_env();
        let cache = make_cache_dir(&env, "agent/cache", 100);
        let reg = registry(vec![rule(
            "example.cache",
            PathKind::Cache,
            Risk::Safe,
            "~/.cache/agent/cache",
        )]);
        let state = StateDir::new(&env);
        let inspections = inspect_rule(
            &env,
            &Config::default(),
            &reg,
            &empty_mounts(),
            &state,
            &reg.rules[0],
        )
        .unwrap();
        assert_eq!(inspections.len(), 1);
        assert!(inspections[0].exists);
        assert_eq!(inspections[0].action, Some(CleanupAction::Delete));
        assert!(inspections[0].disposition.contains("eligible"));
        assert!(cache.exists());
        assert!(!state.root.exists(), "inspection must not create state");
    }
}
