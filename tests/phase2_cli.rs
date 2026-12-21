//! End-to-end checks for Phase 2 (planning, plan files, dashboard, doctor).
//!
//! These tests run the real binary against a private fake HOME and never touch
//! the user's real home or the real state directory.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use serde_json::Value;
use tempfile::TempDir;

struct TestHome {
    dir: TempDir,
}

impl TestHome {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir }
    }

    fn path(&self) -> &std::path::Path {
        self.dir.path()
    }

    fn sweep(&self) -> assert_cmd::Command {
        let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("sweep");
        cmd.env_clear();
        cmd.env("HOME", self.path());
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd
    }

    fn plans_dir(&self) -> PathBuf {
        self.path().join(".local/state/agent-sweep/plans")
    }
}

fn run_json(home: &TestHome, args: &[&str]) -> Value {
    let output = home.sweep().args(args).output().unwrap();
    assert!(
        output.status.success(),
        "sweep {args:?} failed with {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout was not JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn plan_json_saves_checksummed_plan_and_allocates_new_ids() {
    let home = TestHome::new();
    let first = run_json(&home, &["plan", "--json"]);
    assert_eq!(first["schema_version"], 1);
    let plan = &first["plan"];
    let id = plan["id"].as_str().unwrap();
    assert_eq!(id.len(), 14, "unexpected plan id {id:?}");
    assert!(id.starts_with(&format!("{}-", &id[..10])));
    assert!(plan["candidates"].as_array().unwrap().is_empty());
    assert!(plan["preserved"].as_array().unwrap().is_empty());
    assert!(plan["excluded"].as_array().unwrap().is_empty());
    assert_eq!(plan["totals"]["candidate_items"], 0);
    assert_eq!(plan["totals"]["selected_items"], 0);
    assert_eq!(plan["machine_hash"].as_str().unwrap().len(), 64);
    assert_eq!(first["checksum"].as_str().unwrap().len(), 64);

    // The envelope must verify under its own checksum and match the saved file.
    let envelope: agent_sweep::cleanup::plans::PlanEnvelope =
        serde_json::from_value(first.clone()).unwrap();
    envelope.verify_checksum().unwrap();

    let saved = home.plans_dir().join(format!("{id}.json"));
    let meta = fs::symlink_metadata(&saved).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let saved_json: Value = serde_json::from_str(&fs::read_to_string(&saved).unwrap()).unwrap();
    assert_eq!(saved_json, first);

    // A second plan gets a different sequence/ID and is also saved.
    let second = run_json(&home, &["plan", "--json"]);
    let second_id = second["plan"]["id"].as_str().unwrap();
    assert_ne!(id, second_id);
    assert!(home.plans_dir().join(format!("{second_id}.json")).exists());

    // Re-running with explicit filters still works and keeps the empty plan honest.
    let filtered = run_json(
        &home,
        &[
            "plan",
            "--json",
            "--category",
            "cache",
            "--agent",
            "codex",
            "--older-than",
            "7d",
            "--select-caution",
        ],
    );
    assert_eq!(filtered["plan"]["options"]["category"], "cache");
    assert_eq!(filtered["plan"]["options"]["agent"], "codex");
    assert_eq!(filtered["plan"]["options"]["older_than"], "7d");
    assert_eq!(filtered["plan"]["options"]["select_caution"], true);
}

#[test]
fn plan_rejects_invalid_filters_as_usage_before_touching_state() {
    let home = TestHome::new();
    home.sweep()
        .args(["plan", "--category", "bogus"])
        .assert()
        .code(2);
    home.sweep()
        .args(["plan", "--older-than", "soon"])
        .assert()
        .code(2);
    home.sweep()
        .args(["plan", "--older-than", "0d"])
        .assert()
        .code(2);
    assert!(
        !home.path().join(".local/state/agent-sweep/plans").exists(),
        "invalid options must not allocate or save a plan"
    );
}

#[test]
fn plan_human_output_shows_empty_plan_and_next_command() {
    let home = TestHome::new();
    let output = home.sweep().arg("plan").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Cleanup plan "), "{stdout}");
    assert!(stdout.contains("(no cleanup candidates)"), "{stdout}");
    assert!(stdout.contains("Saved plan"), "{stdout}");
    assert!(stdout.contains("Next: sweep clean --plan "), "{stdout}");
}

#[test]
fn explain_unknown_rule_fails_cleanly_in_json() {
    let home = TestHome::new();
    let output = home
        .sweep()
        .args(["--json", "explain", "no.such.rule"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["ok"], false);
    assert!(value["error"].as_str().unwrap().contains("unknown rule id"));
}

#[test]
fn inventory_verify_json_includes_empty_verification_list() {
    let home = TestHome::new();
    let value = run_json(&home, &["inventory", "--verify", "--json"]);
    assert_eq!(value["cleanup_rules"], 0);
    assert_eq!(value["verification"], serde_json::json!([]));

    let plain = run_json(&home, &["inventory", "--json"]);
    assert!(plain.get("verification").is_none());
}

#[test]
fn dashboard_reports_last_plan_and_detects_tampering() {
    let home = TestHome::new();
    let dashboard = run_json(&home, &["--json"]);
    assert!(dashboard["last_plan"].is_null());

    let plan = run_json(&home, &["plan", "--json"]);
    let id = plan["plan"]["id"].as_str().unwrap().to_string();
    let dashboard = run_json(&home, &["--json"]);
    assert_eq!(dashboard["last_plan"]["id"], id);
    assert_eq!(dashboard["last_plan"]["status"], "active");
    assert!(dashboard["last_plan"]["expires_at"].is_string());

    // Tamper with a plan field while keeping the old checksum.
    let saved = home.plans_dir().join(format!("{id}.json"));
    let mut value: Value = serde_json::from_str(&fs::read_to_string(&saved).unwrap()).unwrap();
    value["plan"]["totals"]["candidate_items"] = serde_json::json!(99);
    fs::write(&saved, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let dashboard = run_json(&home, &["--json"]);
    assert_eq!(dashboard["last_plan"]["id"], id);
    assert_eq!(dashboard["last_plan"]["status"], "stale");
    assert!(
        dashboard["last_plan"]["detail"]
            .as_str()
            .unwrap()
            .contains("checksum"),
        "unexpected detail: {}",
        dashboard["last_plan"]
    );
}

#[test]
fn plan_reports_lock_busy_with_exit_code_6() {
    let home = TestHome::new();
    let state = home.path().join(".local/state/agent-sweep");
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(&state).unwrap();
    for dir in [
        home.path().join(".local"),
        home.path().join(".local/state"),
        state.clone(),
    ] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(state.join("lock"))
        .unwrap();
    lock.try_lock().unwrap();

    let output = home.sweep().args(["--json", "plan"]).output().unwrap();
    assert_eq!(output.status.code(), Some(6));
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["ok"], false);
    assert!(value["error"].as_str().unwrap().contains("lock"));

    drop(lock);
    let output = home.sweep().args(["plan", "--json"]).output().unwrap();
    assert!(output.status.success());
}
