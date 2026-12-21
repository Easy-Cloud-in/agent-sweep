//! Plan persistence: IDs, envelope checksum, TTL and machine binding.
//!
//! Plans are stored under the private state directory. Plan IDs are validated
//! before any path construction; `latest` is resolved by scanning, never by a
//! symlink.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::env::Env;
use crate::state::{self, StateDir, StateError};
use crate::util;

use super::planner::{Plan, machine_hash};

pub const PLAN_SCHEMA_VERSION: u32 = 1;
const PLANS_DIR: &str = "plans";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid plan id {0:?}: expected YYYY-MM-DD-NNN")]
    InvalidPlanId(String),
    #[error("no plans found; run `sweep plan` first")]
    NoPlans,
    #[error("plan sequence exhausted for {0}")]
    SequenceExhausted(String),
    #[error("plan {0} not found")]
    NotFound(String),
    #[error("invalid plan file: {0}")]
    Invalid(String),
    #[error("plan is stale: {0}")]
    Stale(String),
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error("cannot read plans directory {path}: {source}")]
    ReadDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("cannot encode plan: {0}")]
    Encode(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanEnvelope {
    pub schema_version: u32,
    pub plan: Plan,
    pub checksum: String,
}

impl PlanEnvelope {
    pub fn new(plan: Plan) -> Result<Self, StoreError> {
        let checksum = compute_checksum(&plan)?;
        Ok(Self {
            schema_version: PLAN_SCHEMA_VERSION,
            plan,
            checksum,
        })
    }

    pub fn verify_checksum(&self) -> Result<(), StoreError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(StoreError::Invalid(format!(
                "unsupported plan schema_version {}",
                self.schema_version
            )));
        }
        let expected = compute_checksum(&self.plan)?;
        if expected != self.checksum {
            return Err(StoreError::Stale(
                "plan checksum mismatch; the plan file was modified".to_string(),
            ));
        }
        Ok(())
    }
}

pub fn compute_checksum(plan: &Plan) -> Result<String, StoreError> {
    let bytes = serde_json::to_vec(plan)
        .map_err(|error| StoreError::Encode(format!("cannot encode plan for checksum: {error}")))?;
    Ok(util::sha256_hex(&bytes))
}

/// Strict plan ID check: `YYYY-MM-DD-NNN` with a real calendar date.
pub fn is_valid_plan_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 14 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        let expected_dash = matches!(index, 4 | 7 | 10);
        if expected_dash {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_digit() {
            return false;
        }
    }
    jiff::civil::Date::from_str(&id[..10]).is_ok()
}

pub fn validate_plan_id(id: &str) -> Result<(), StoreError> {
    if is_valid_plan_id(id) {
        Ok(())
    } else {
        Err(StoreError::InvalidPlanId(id.to_string()))
    }
}

fn plans_dir(state: &StateDir) -> PathBuf {
    state.root.join(PLANS_DIR)
}

fn plan_file_name(id: &str) -> String {
    format!("{id}.json")
}

pub fn plan_path(state: &StateDir, id: &str) -> Result<PathBuf, StoreError> {
    validate_plan_id(id)?;
    Ok(plans_dir(state).join(plan_file_name(id)))
}

/// Allocate the next local-date plan ID while scanning existing valid plan
/// names under the plans directory. Callers must hold the state lock.
pub fn allocate_plan_id(state: &StateDir, date: jiff::civil::Date) -> Result<String, StoreError> {
    let dir = state.ensure_child(PLANS_DIR)?;
    let date_text = date.to_string();
    let mut max_sequence: u32 = 0;

    for entry in fs::read_dir(&dir).map_err(|source| StoreError::ReadDir {
        path: dir.display().to_string(),
        source,
    })? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_plan_id(stem) || stem[..10] != date_text {
            continue;
        }
        if let Ok(sequence) = stem[11..14].parse::<u32>() {
            max_sequence = max_sequence.max(sequence);
        }
    }

    let next = max_sequence.saturating_add(1);
    if next > 999 {
        return Err(StoreError::SequenceExhausted(date_text));
    }
    Ok(format!("{date_text}-{next:03}"))
}

/// Resolve `latest` by scanning plan file names, ignoring symlinks and
/// invalid names.
pub fn resolve_latest_plan(state: &StateDir) -> Result<String, StoreError> {
    let dir = plans_dir(state);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(StoreError::NoPlans),
        Err(source) => {
            return Err(StoreError::ReadDir {
                path: dir.display().to_string(),
                source,
            });
        }
    };

    let mut latest: Option<String> = None;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_plan_id(stem) {
            continue;
        }
        // Never follow symlinks when resolving plans.
        match fs::symlink_metadata(entry.path()) {
            Ok(meta) if meta.file_type().is_file() => {}
            _ => continue,
        }
        if latest.as_deref().is_none_or(|current| stem > current) {
            latest = Some(stem.to_string());
        }
    }

    latest.ok_or(StoreError::NoPlans)
}

/// Resolve a user-supplied plan reference (`latest` or a strict plan ID).
pub fn resolve_plan_ref(state: &StateDir, plan_ref: &str) -> Result<String, StoreError> {
    if plan_ref == "latest" {
        resolve_latest_plan(state)
    } else {
        validate_plan_id(plan_ref)?;
        Ok(plan_ref.to_string())
    }
}

/// Save a plan atomically as a checksummed envelope under `plans/<id>.json`.
pub fn save_plan(state: &StateDir, plan: &Plan) -> Result<PathBuf, StoreError> {
    validate_plan_id(&plan.id)?;
    let envelope = PlanEnvelope::new(plan.clone())?;
    envelope.verify_checksum()?;
    let mut bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|error| StoreError::Encode(format!("cannot encode plan envelope: {error}")))?;
    bytes.push(b'\n');
    let relative = PathBuf::from(PLANS_DIR).join(plan_file_name(&plan.id));
    let path = state.write_atomic(&relative, &bytes)?;
    Ok(path)
}

/// Load and validate a plan under the state directory.
///
/// Validation covers: strict plan ID, symlink-refusing read, JSON/schema,
/// envelope checksum, plan id binding, machine hash and TTL.
pub fn load_plan(
    state: &StateDir,
    id: &str,
    env: &Env,
    now: jiff::Timestamp,
) -> Result<PlanEnvelope, StoreError> {
    validate_plan_id(id)?;
    let path = plan_path(state, id)?;
    let text = match state::read_nofollow(&path) {
        Ok(text) => text,
        Err(StateError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(StoreError::NotFound(id.to_string()));
        }
        Err(error) => return Err(StoreError::State(error)),
    };
    let envelope: PlanEnvelope = serde_json::from_str(&text)
        .map_err(|error| StoreError::Invalid(format!("cannot parse plan JSON: {error}")))?;
    envelope.verify_checksum()?;
    if envelope.plan.id != id {
        return Err(StoreError::Invalid(format!(
            "plan id mismatch: file is {} but requested {id}",
            envelope.plan.id
        )));
    }
    if envelope.plan.machine_hash != machine_hash(env) {
        return Err(StoreError::Stale(
            "machine, user or base directories changed since this plan was created".to_string(),
        ));
    }
    let expires = jiff::Timestamp::from_str(&envelope.plan.expires_at)
        .map_err(|error| StoreError::Invalid(format!("invalid expiry timestamp: {error}")))?;
    if now > expires {
        return Err(StoreError::Stale(format!(
            "plan expired at {}; run `sweep plan` again",
            envelope.plan.expires_at
        )));
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cleanup::planner::PlanOptions;
    use crate::registry::Risk;

    fn fake_env() -> (tempfile::TempDir, Env) {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(
            temp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let mut vars = std::collections::BTreeMap::new();
        vars.insert(
            "HOME".to_string(),
            std::ffi::OsString::from(temp.path().as_os_str()),
        );
        let env = Env::from_vars(&vars, rustix::process::geteuid().as_raw()).unwrap();
        (temp, env)
    }

    fn sample_plan(env: &Env, id: &str) -> Plan {
        Plan {
            id: id.to_string(),
            created_at: "2026-12-21T12:00:00Z".to_string(),
            expires_at: "2026-12-22T12:00:00Z".to_string(),
            ttl_hours: 24,
            registry_version: "test".to_string(),
            machine_hash: machine_hash(env),
            options: PlanOptions::default(),
            candidates: Vec::new(),
            preserved: Vec::new(),
            excluded: Vec::new(),
            totals: Default::default(),
            warnings: Vec::new(),
        }
    }

    fn fixed_now() -> jiff::Timestamp {
        "2026-12-21T13:00:00Z".parse().unwrap()
    }

    #[test]
    fn validates_plan_ids_strictly() {
        assert!(is_valid_plan_id("2026-12-21-001"));
        assert!(is_valid_plan_id("2026-12-21-999"));
        assert!(!is_valid_plan_id("2026-12-21-0001"));
        assert!(!is_valid_plan_id("2026-12-21-1"));
        assert!(!is_valid_plan_id("2026-13-21-001"));
        assert!(!is_valid_plan_id("../../etc/passwd"));
        assert!(!is_valid_plan_id("2026-12-21-001/../../x"));
        assert!(!is_valid_plan_id(""));
        assert!(validate_plan_id("../x").is_err());
    }

    #[test]
    fn envelope_roundtrip_and_checksum_detects_tampering() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let plan = sample_plan(&env, "2026-12-21-001");
        let saved = save_plan(&state, &plan).unwrap();
        let text = fs::read_to_string(&saved).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        // Tamper with a field inside the plan.
        value["plan"]["ttl_hours"] = serde_json::json!(999);
        let tampered = serde_json::to_string(&value).unwrap();
        fs::write(&saved, tampered).unwrap();
        let error = load_plan(&state, "2026-12-21-001", &env, fixed_now()).unwrap_err();
        assert!(matches!(error, StoreError::Stale(_)), "got {error:?}");
    }

    #[test]
    fn saved_plan_has_private_mode_and_loads() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let plan = sample_plan(&env, "2026-12-21-001");
        let saved = save_plan(&state, &plan).unwrap();
        let meta = fs::symlink_metadata(&saved).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777,
            0o600
        );
        let loaded = load_plan(&state, "2026-12-21-001", &env, fixed_now()).unwrap();
        assert_eq!(loaded.plan, plan);
    }

    #[test]
    fn rejects_expired_and_other_machine_plans() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let plan = sample_plan(&env, "2026-12-21-001");
        save_plan(&state, &plan).unwrap();
        let later: jiff::Timestamp = "2026-12-23T00:00:00Z".parse().unwrap();
        let error = load_plan(&state, "2026-12-21-001", &env, later).unwrap_err();
        assert!(matches!(error, StoreError::Stale(_)), "got {error:?}");

        let mut other = env.clone();
        other.hostname = "some-other-host".to_string();
        let error = load_plan(&state, "2026-12-21-001", &other, fixed_now()).unwrap_err();
        assert!(matches!(error, StoreError::Stale(_)), "got {error:?}");
    }

    #[test]
    fn allocates_next_sequence_under_lock_assumption() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let date = jiff::civil::Date::from_str("2026-12-21").unwrap();
        assert_eq!(allocate_plan_id(&state, date).unwrap(), "2026-12-21-001");
        state
            .write_atomic(std::path::Path::new("plans/2026-12-21-001.json"), b"{}")
            .unwrap();
        state
            .write_atomic(std::path::Path::new("plans/2026-12-21-003.json"), b"{}")
            .unwrap();
        state
            .write_atomic(std::path::Path::new("plans/2026-12-20-099.json"), b"{}")
            .unwrap();
        state
            .write_atomic(std::path::Path::new("plans/not-a-plan.json"), b"{}")
            .unwrap();
        assert_eq!(allocate_plan_id(&state, date).unwrap(), "2026-12-21-004");
    }

    #[test]
    fn latest_resolves_by_scanning_and_ignores_symlinks() {
        use std::os::unix::fs::symlink;

        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        assert!(matches!(
            resolve_latest_plan(&state),
            Err(StoreError::NoPlans)
        ));
        state
            .write_atomic(std::path::Path::new("plans/2026-12-21-001.json"), b"{}")
            .unwrap();
        state
            .write_atomic(std::path::Path::new("plans/2026-12-21-003.json"), b"{}")
            .unwrap();
        // A symlink with a newer valid-looking name must be ignored.
        symlink(
            state.plans_dir().join("2026-12-21-003.json"),
            state.plans_dir().join("2026-12-21-009.json"),
        )
        .unwrap();
        // Invalid names are ignored.
        state
            .write_atomic(std::path::Path::new("plans/zzz.json"), b"{}")
            .unwrap();
        assert_eq!(resolve_latest_plan(&state).unwrap(), "2026-12-21-003");
        assert_eq!(
            resolve_plan_ref(&state, "latest").unwrap(),
            "2026-12-21-003"
        );
        assert_eq!(
            resolve_plan_ref(&state, "2026-12-21-001").unwrap(),
            "2026-12-21-001"
        );
        assert!(resolve_plan_ref(&state, "../2026-12-21-001").is_err());
    }

    #[test]
    fn refuses_symlinked_plan_file() {
        use std::os::unix::fs::symlink;

        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let real = state.root.join("real.json");
        // Create plans directory and a symlink plan.
        state.ensure_child("plans").unwrap();
        fs::write(&real, b"{}").unwrap();
        symlink(&real, state.plans_dir().join("2026-12-21-001.json")).unwrap();
        let error = load_plan(&state, "2026-12-21-001", &env, fixed_now()).unwrap_err();
        assert!(matches!(error, StoreError::State(_)), "got {error:?}");
    }

    #[test]
    fn missing_plan_is_not_found() {
        let (_temp, env) = fake_env();
        let state = StateDir::new(&env);
        let error = load_plan(&state, "2026-12-21-001", &env, fixed_now()).unwrap_err();
        assert!(matches!(error, StoreError::NotFound(_)), "got {error:?}");
    }

    #[test]
    fn keep_risk_referenced_for_fixture_evolution() {
        // Plan risk values are serialized through Candidate; sanity check the
        // serializer surface exists for future tamper tests.
        let json = serde_json::to_string(&Risk::Safe).unwrap();
        assert_eq!(json, "\"safe\"");
    }
}
