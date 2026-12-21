//! Command-line interface and read-only commands.

mod output;

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL};
use serde::Serialize;
use walkdir::WalkDir;

use crate::cleanup::classify::{self, CleanupAction};
use crate::cleanup::planner::{self, PlanOptions, RulePathInspection};
use crate::cleanup::plans::{self, PlanEnvelope, StoreError};
use crate::config::Config;
use crate::env::Env;
use crate::error::{exit_code, exit_with};
use crate::mounts::MountTable;
use crate::paths;
use crate::proc;
use crate::registry::{AgentDef, PathKind, Registry, Risk};
use crate::scan;
use crate::state::{StateDir, StateError};
use crate::util;

#[derive(Parser, Debug)]
#[command(
    name = "sweep",
    version,
    about = "Inventory and safely clean the leftover caches, logs and temp files coding agents leave behind",
    long_about = None
)]
pub struct Cli {
    /// Include detection source, rule ids and resolved paths where available.
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Print machine-readable JSON on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Color output: auto, always or never.
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inventory agents, paths and package managers without changing anything.
    Inventory {
        /// Show every registered rule path and whether it exists on this machine.
        #[arg(long)]
        verify: bool,
    },
    /// List detected coding agents and residual data directories.
    Agents,
    /// Inventory extension/plugin directories (read-only).
    Plugins,
    /// Rank directories by disk usage (read-only).
    Disk(DiskArgs),
    /// Build and save a cleanup plan (changes no cleanup targets).
    Plan(PlanArgs),
    /// Preview or apply a reviewed cleanup plan (not implemented yet; changes nothing).
    Clean(CleanArgs),
    /// Restore quarantined items (not implemented yet).
    Restore(RestoreArgs),
    /// Inspect or prune the quarantine (not implemented yet).
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommand,
    },
    /// Inspect package-manager caches using native commands (not implemented yet).
    Packages(PackagesArgs),
    /// Manage the optional report-only systemd timer (not implemented yet).
    Schedule(ScheduleArgs),
    /// Check environment, permissions, state, config and registry health.
    Doctor,
    /// Explain a cleanup rule and its verification date.
    Explain { rule_id: String },
    /// Show, validate or edit the configuration file.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Generate shell completions.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Debug, clap::Args)]
pub struct DiskArgs {
    /// Limit to one XDG base directory: cache, config, data or state.
    #[arg(long)]
    pub category: Option<String>,
    /// Number of largest entries to show per root (default 20).
    #[arg(long)]
    pub largest: Option<usize>,
    /// Scan a specific path instead of the XDG base directories.
    #[arg(long)]
    pub path: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub struct PlanArgs {
    #[arg(long)]
    pub category: Option<String>,
    #[arg(long)]
    pub agent: Option<String>,
    #[arg(long)]
    pub older_than: Option<String>,
    /// Mark Caution items as selected (they are still quarantined, never deleted).
    #[arg(long)]
    pub select_caution: bool,
}

#[derive(Debug, clap::Args)]
pub struct CleanArgs {
    /// Plan id, or `latest` to use the newest plan.
    #[arg(long)]
    pub plan: Option<String>,
    /// Execute the reviewed plan. Without this, only preview.
    #[arg(long)]
    pub apply: bool,
    /// Required in non-interactive mode; must exactly match the plan id.
    #[arg(long, value_name = "PLAN_ID")]
    pub yes_i_have_reviewed: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct RestoreArgs {
    pub plan_id: String,
    #[arg(long)]
    pub item: Option<String>,
    #[arg(long)]
    pub list: bool,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    List,
    Prune {
        #[arg(long)]
        older_than: Option<String>,
    },
    Empty {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, clap::Args)]
pub struct PackagesArgs {
    pub manager: String,
    pub action: String,
}

#[derive(Debug, clap::Args)]
pub struct ScheduleArgs {
    pub action: String,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print the configuration file path.
    Path,
    /// Validate the configuration file.
    Validate,
    /// Open the configuration file in $VISUAL/$EDITOR.
    Edit,
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let _ = cli.color;
    let _ = rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o077));

    let json = cli.json;
    match dispatch(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let code = crate::error::code_of(&error);
            let message = error.to_string();
            if json {
                if !message.is_empty() {
                    let payload = serde_json::json!({
                        "schema_version": 1,
                        "ok": false,
                        "error": message,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| "{\"ok\":false}".to_string())
                    );
                }
            } else if !message.is_empty() {
                eprintln!("error: {message}");
            }
            ExitCode::from(code)
        }
    }
}

fn identity_refusal(euid: u32, uid: u32) -> Option<String> {
    if euid == 0 {
        Some(
            "Refusing to run as root. Run `sweep` as your normal user; APT commands are printed for manual sudo use."
                .to_string(),
        )
    } else if euid != uid {
        Some(format!(
            "Refusing to run from a setuid/setgid process (effective uid {euid} != real uid {uid}). Run `sweep` directly as your normal user."
        ))
    } else {
        None
    }
}

fn dispatch(cli: &Cli) -> anyhow::Result<()> {
    if let Some(message) = identity_refusal(
        rustix::process::geteuid().as_raw(),
        rustix::process::getuid().as_raw(),
    ) {
        return Err(exit_with(exit_code::PRECONDITION, message));
    }

    match &cli.command {
        None => dashboard(cli),
        Some(Command::Inventory { verify }) => inventory(cli, *verify),
        Some(Command::Agents) => agents(cli),
        Some(Command::Plugins) => plugins(cli),
        Some(Command::Disk(args)) => disk(cli, args),
        Some(Command::Plan(args)) => plan(cli, args),
        Some(Command::Clean(_)) => Err(not_implemented("clean")),
        Some(Command::Restore(_)) => Err(not_implemented("restore")),
        Some(Command::Quarantine { .. }) => Err(not_implemented("quarantine")),
        Some(Command::Packages(_)) => Err(not_implemented("packages")),
        Some(Command::Schedule(_)) => Err(not_implemented("schedule")),
        Some(Command::Doctor) => doctor(cli),
        Some(Command::Explain { rule_id }) => explain(cli, rule_id),
        Some(Command::Config { command }) => config(cli, command),
        Some(Command::Completions { shell }) => completions(*shell),
    }
}

fn not_implemented(command: &str) -> anyhow::Error {
    exit_with(
        exit_code::ERROR,
        format!(
            "`{command}` is not implemented in this build yet. No cleanup targets were changed. \
             Read-only commands, `plan`, `explain` and `config` are available."
        ),
    )
}

fn load_env() -> anyhow::Result<Env> {
    Env::current().map_err(|error| exit_with(exit_code::PRECONDITION, error.to_string()))
}

fn load_registry() -> anyhow::Result<Registry> {
    Registry::load_embedded().map_err(|error| exit_with(exit_code::ERROR, error.to_string()))
}

fn store_error(error: StoreError) -> anyhow::Error {
    let code = match &error {
        StoreError::State(StateError::Locked { .. }) => exit_code::LOCKED,
        StoreError::Stale(_) | StoreError::Invalid(_) => exit_code::STALE_PLAN,
        StoreError::InvalidPlanId(_) => exit_code::USAGE,
        _ => exit_code::ERROR,
    };
    exit_with(code, error.to_string())
}

fn state_lock_error(error: StateError) -> anyhow::Error {
    let code = match &error {
        StateError::Locked { .. } => exit_code::LOCKED,
        _ => exit_code::PRECONDITION,
    };
    exit_with(code, error.to_string())
}

fn plan_error(error: planner::PlanError) -> anyhow::Error {
    let code = match &error {
        planner::PlanError::InvalidOptions(_) => exit_code::USAGE,
        _ => exit_code::ERROR,
    };
    exit_with(code, error.to_string())
}

fn days_since_verified(verified_on: &str, today: jiff::civil::Date) -> Option<i64> {
    let verified = verified_on.parse::<jiff::civil::Date>().ok()?;
    Some(today.duration_since(verified).as_secs() / 86_400)
}

#[derive(Debug, Clone)]
struct DetectedAgent {
    def: AgentDef,
    exe: Option<PathBuf>,
    residual: Vec<PathBuf>,
    running: bool,
}

impl DetectedAgent {
    fn installed(&self) -> bool {
        self.exe.is_some()
    }
}

fn detect_agents(env: &Env, registry: &Registry) -> Vec<DetectedAgent> {
    let mut roots = Vec::with_capacity(5);
    roots.push(env.home.clone());
    for (_, path) in env.base_roots() {
        roots.push(path.to_path_buf());
    }

    registry
        .agents
        .iter()
        .map(|def| {
            let exe = def
                .executables
                .iter()
                .find_map(|name| which::which(name).ok());
            let mut residual = Vec::new();
            for root in &roots {
                for name in &def.residual_names {
                    let candidate = root.join(name);
                    if fs::symlink_metadata(&candidate).is_ok() && !residual.contains(&candidate) {
                        residual.push(candidate);
                    }
                }
            }
            DetectedAgent {
                running: proc::agent_running(&def.executables),
                def: def.clone(),
                exe,
                residual,
            }
        })
        .collect()
}

#[derive(Serialize)]
struct BaseRootReport {
    kind: &'static str,
    path: String,
    exists: bool,
}

#[derive(Serialize)]
struct AgentReport {
    id: String,
    name: String,
    installed: bool,
    residual: bool,
    running: bool,
    executable: Option<String>,
    residual_paths: Vec<String>,
}

fn agent_reports(detected: &[DetectedAgent]) -> Vec<AgentReport> {
    detected
        .iter()
        .map(|agent| AgentReport {
            id: agent.def.id.clone(),
            name: agent.def.name.clone(),
            installed: agent.installed(),
            residual: !agent.residual.is_empty(),
            running: agent.running,
            executable: agent.exe.as_ref().map(|p| p.display().to_string()),
            residual_paths: agent
                .residual
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
        })
        .collect()
}

#[derive(Serialize, Clone)]
struct PathDetail {
    path: String,
    path_display: String,
    exists: bool,
    allocated_bytes: Option<u64>,
    apparent_bytes: Option<u64>,
    is_dir: Option<bool>,
    is_symlink: Option<bool>,
    disposition: String,
}

fn path_detail(inspection: &RulePathInspection) -> PathDetail {
    let path = Path::new(&inspection.path);
    let meta = if inspection.exists {
        fs::symlink_metadata(path).ok()
    } else {
        None
    };
    let summary = meta.as_ref().map(|_| scan::size_of(path));
    PathDetail {
        path: inspection.path.clone(),
        path_display: inspection.path_display.clone(),
        exists: inspection.exists,
        allocated_bytes: summary.as_ref().map(|size| size.allocated),
        apparent_bytes: summary.as_ref().map(|size| size.apparent),
        is_dir: meta.as_ref().map(|meta| meta.is_dir()),
        is_symlink: meta.as_ref().map(|meta| meta.file_type().is_symlink()),
        disposition: inspection.disposition.clone(),
    }
}

#[derive(Serialize)]
struct RuleVerificationReport {
    rule_id: String,
    owner: String,
    kind: &'static str,
    rule_risk: Risk,
    effective_risk: Risk,
    action: Option<CleanupAction>,
    verified_on: String,
    source: String,
    reason: String,
    paths: Vec<PathDetail>,
}

fn verify_rules(env: &Env, registry: &Registry) -> anyhow::Result<Vec<RuleVerificationReport>> {
    if registry.rules.is_empty() {
        return Ok(Vec::new());
    }
    let config = Config::load(&Config::path(env))
        .map_err(|error| exit_with(exit_code::ERROR, format!("cannot verify rules: {error}")))?;
    let mounts = MountTable::read()
        .map_err(|error| exit_with(exit_code::ERROR, format!("cannot verify rules: {error}")))?;
    let state = StateDir::new(env);
    let mut reports = Vec::with_capacity(registry.rules.len());
    for rule in &registry.rules {
        let inspections = planner::inspect_rule(env, &config, registry, &mounts, &state, rule)
            .map_err(plan_error)?;
        reports.push(RuleVerificationReport {
            rule_id: rule.id.clone(),
            owner: rule.owner.clone(),
            kind: rule.kind.as_str(),
            rule_risk: rule.risk,
            effective_risk: classify::effective_risk(rule),
            action: classify::action_for(rule),
            verified_on: rule.verified_on.clone(),
            source: rule.source.clone(),
            reason: rule.reason.clone(),
            paths: inspections.iter().map(path_detail).collect(),
        });
    }
    Ok(reports)
}

#[derive(Serialize)]
struct InventoryReport {
    schema_version: u32,
    generated_at: String,
    registry_version: String,
    home: String,
    uid: u32,
    hostname: String,
    base_roots: Vec<BaseRootReport>,
    agents: Vec<AgentReport>,
    cleanup_rules: usize,
    protected_paths: usize,
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<Vec<RuleVerificationReport>>,
}

fn inventory(cli: &Cli, verify: bool) -> anyhow::Result<()> {
    let env = load_env()?;
    let registry = load_registry()?;
    let detected = detect_agents(&env, &registry);
    let verification = if verify {
        Some(verify_rules(&env, &registry)?)
    } else {
        None
    };

    let base_roots = env
        .base_roots()
        .iter()
        .map(|(kind, path)| BaseRootReport {
            kind,
            path: path.display().to_string(),
            exists: path.exists(),
        })
        .collect::<Vec<_>>();

    let report = InventoryReport {
        schema_version: 1,
        generated_at: util::now_rfc3339(),
        registry_version: registry.version.clone(),
        home: env.home.display().to_string(),
        uid: env.uid,
        hostname: env.hostname.clone(),
        base_roots,
        agents: agent_reports(&detected),
        cleanup_rules: registry.rules.len(),
        protected_paths: registry.protected.paths.len(),
        warnings: env.warnings.clone(),
        verification,
    };

    if cli.json {
        output::json(&report)?;
    } else {
        println!(
            "agent-sweep inventory  (read-only, registry {})",
            registry.version
        );
        output::section("Environment");
        output::kv("Home", util::display_path(&env.home, &env.home));
        output::kv("Host", &env.hostname);
        output::kv("User uid", env.uid);
        for (kind, path) in env.base_roots() {
            output::kv(
                kind,
                format!(
                    "{} ({})",
                    util::display_path(path, &env.home),
                    if path.exists() { "present" } else { "missing" }
                ),
            );
        }
        for warning in &env.warnings {
            println!("  warning: {warning}");
        }

        output::section("Agents");
        if detected.is_empty() {
            println!("  no agents in registry");
        } else {
            for agent in &detected {
                let status = if agent.installed() {
                    "installed"
                } else if !agent.residual.is_empty() {
                    "residual "
                } else {
                    "absent   "
                };
                let exe = agent
                    .exe
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let running = if agent.running { "  running" } else { "" };
                println!("  [{status}] {:<20} {}{running}", agent.def.name, exe);
                if cli.verbose {
                    for path in &agent.residual {
                        println!(
                            "             residual: {}",
                            util::display_path(path, &env.home)
                        );
                    }
                }
            }
        }

        output::section("Registry");
        output::kv("Cleanup rules", registry.rules.len());
        output::kv("Protected paths", registry.protected.paths.len());
        output::kv("Protected name patterns", registry.protected.patterns.len());

        if let Some(rules) = &report.verification {
            output::section("Rule verification");
            if rules.is_empty() {
                println!(
                    "  No cleanup rules are registered yet. This is intentional: paths must be\n  verified on this machine before any Safe rule is added."
                );
            } else {
                for rule in rules {
                    let action = rule
                        .action
                        .map(CleanupAction::as_str)
                        .unwrap_or("none (never cleaned)");
                    println!(
                        "  {} [{} / rule {} / effective {} / {}] verified {}",
                        rule.rule_id,
                        rule.kind,
                        rule.rule_risk.as_str(),
                        rule.effective_risk.as_str(),
                        action,
                        rule.verified_on
                    );
                    println!(
                        "      owner {}  source {}",
                        rule.owner,
                        util::sanitize_display(&rule.source)
                    );
                    for path in &rule.paths {
                        let size = path
                            .allocated_bytes
                            .map(|bytes| format!("  ({})", util::format_bytes(bytes)))
                            .unwrap_or_default();
                        println!(
                            "      {}  {}{}  -- {}",
                            if path.exists { "exists " } else { "missing" },
                            path.path_display,
                            size,
                            util::sanitize_display(&path.disposition)
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

fn agents(cli: &Cli) -> anyhow::Result<()> {
    let env = load_env()?;
    let registry = load_registry()?;
    let detected = detect_agents(&env, &registry);
    let reports = agent_reports(&detected);

    if cli.json {
        output::json(&serde_json::json!({
            "schema_version": 1,
            "generated_at": util::now_rfc3339(),
            "agents": reports,
        }))?;
        return Ok(());
    }

    println!("Detected agents  (read-only)");
    for agent in &detected {
        let status = if agent.installed() {
            "installed"
        } else if !agent.residual.is_empty() {
            "residual"
        } else {
            "absent"
        };
        let exe = agent
            .exe
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "  {:<20} {:<10} {}{}",
            agent.def.name,
            status,
            exe,
            if agent.running { "  (running)" } else { "" }
        );
        for path in &agent.residual {
            println!("      residual: {}", util::display_path(path, &env.home));
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct PluginEntry {
    path: String,
    apparent: u64,
    allocated: u64,
    files: u64,
    dirs: u64,
    errors: u64,
}

fn plugins(cli: &Cli) -> anyhow::Result<()> {
    let env = load_env()?;
    let names = ["extensions", "plugins", "skills", "mcps", "mcp"];
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();

    for root in [&env.config_home, &env.data_home, &env.cache_home] {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.depth() == 0 || !entry.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !names.contains(&name.as_str()) {
                continue;
            }
            let path = entry.path().to_path_buf();
            if !seen.insert(path.clone()) {
                continue;
            }
            let summary = scan::size_of(&path);
            entries.push(PluginEntry {
                path: path.display().to_string(),
                apparent: summary.apparent,
                allocated: summary.allocated,
                files: summary.files,
                dirs: summary.dirs,
                errors: summary.errors,
            });
            if entries.len() >= 200 {
                break;
            }
        }
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.allocated));

    if cli.json {
        output::json(&serde_json::json!({
            "schema_version": 1,
            "generated_at": util::now_rfc3339(),
            "note": "Inventory only; directory names do not make anything eligible for cleanup.",
            "plugins": entries,
        }))?;
        return Ok(());
    }

    println!("Plugin/extension inventory  (read-only)");
    println!("  Directory names alone never make anything eligible for cleanup.");
    if entries.is_empty() {
        println!("  No extension/plugin directories found.");
        return Ok(());
    }
    for entry in &entries {
        println!(
            "  {:>9}  {}",
            util::format_bytes(entry.allocated),
            util::display_path(Path::new(&entry.path), &env.home)
        );
        if entry.errors > 0 {
            println!(
                "             warning: incomplete scan ({} errors)",
                entry.errors
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct DiskEntry {
    name: String,
    path: String,
    apparent: u64,
    allocated: u64,
    files: u64,
    dirs: u64,
    errors: u64,
}

#[derive(Serialize)]
struct DiskRoot {
    kind: String,
    path: String,
    exists: bool,
    entries: Vec<DiskEntry>,
}

fn disk(cli: &Cli, args: &DiskArgs) -> anyhow::Result<()> {
    let env = load_env()?;
    let largest = args.largest.unwrap_or(20);
    if largest == 0 {
        return Err(exit_with(
            exit_code::USAGE,
            "--largest must be greater than zero",
        ));
    }

    let roots: Vec<(String, PathBuf)> = if let Some(path) = &args.path {
        let target = if path.is_absolute() {
            path.clone()
        } else if let Some(text) = path.to_str() {
            if text.starts_with('~') {
                paths::expand_path(text, &env)
                    .map_err(|error| exit_with(exit_code::USAGE, error.to_string()))?
            } else {
                std::env::current_dir()
                    .map_err(|error| exit_with(exit_code::ERROR, error.to_string()))?
                    .join(path)
            }
        } else {
            std::env::current_dir()
                .map_err(|error| exit_with(exit_code::ERROR, error.to_string()))?
                .join(path)
        };
        let target = fs::canonicalize(&target).map_err(|error| {
            exit_with(
                exit_code::ERROR,
                format!("cannot scan {}: {error}", target.display()),
            )
        })?;
        vec![("path".to_string(), target)]
    } else {
        let mut roots = Vec::new();
        for (kind, path) in env.base_roots() {
            if let Some(category) = &args.category
                && category != kind
            {
                continue;
            }
            roots.push((kind.to_string(), path.to_path_buf()));
        }
        if let Some(category) = &args.category
            && !matches!(category.as_str(), "cache" | "config" | "data" | "state")
        {
            return Err(exit_with(
                exit_code::USAGE,
                format!("unknown category {category:?}; use cache, config, data or state"),
            ));
        }
        roots
    };

    let mut reports = Vec::new();
    for (kind, root) in roots {
        let exists = root.exists();
        let mut entries = Vec::new();
        if exists {
            let meta = fs::symlink_metadata(&root).map_err(|error| {
                exit_with(
                    exit_code::ERROR,
                    format!("cannot inspect {}: {error}", root.display()),
                )
            })?;
            if meta.is_dir() {
                let top = scan::top_entries(&root).map_err(|error| {
                    exit_with(
                        exit_code::ERROR,
                        format!("cannot scan {}: {error}", root.display()),
                    )
                })?;
                for entry in top.into_iter().take(largest) {
                    entries.push(DiskEntry {
                        name: entry.name,
                        path: entry.path.display().to_string(),
                        apparent: entry.size.apparent,
                        allocated: entry.size.allocated,
                        files: entry.size.files,
                        dirs: entry.size.dirs,
                        errors: entry.size.errors,
                    });
                }
            } else {
                let summary = scan::size_of(&root);
                entries.push(DiskEntry {
                    name: root
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| root.display().to_string()),
                    path: root.display().to_string(),
                    apparent: summary.apparent,
                    allocated: summary.allocated,
                    files: summary.files,
                    dirs: summary.dirs,
                    errors: summary.errors,
                });
            }
        }
        reports.push(DiskRoot {
            kind,
            path: root.display().to_string(),
            exists,
            entries,
        });
    }

    if cli.json {
        output::json(&serde_json::json!({
            "schema_version": 1,
            "generated_at": util::now_rfc3339(),
            "roots": reports,
        }))?;
        return Ok(());
    }

    println!("Disk usage  (read-only; symlinks are not followed)");
    for root in &reports {
        println!();
        println!(
            "{}  {}",
            root.kind,
            util::display_path(Path::new(&root.path), &env.home)
        );
        if !root.exists {
            println!("  (missing)");
            continue;
        }
        if root.entries.is_empty() {
            println!("  (empty)");
            continue;
        }
        for entry in &root.entries {
            println!(
                "  {:>9}  {:<40} {}",
                util::format_bytes(entry.allocated),
                util::display_path(Path::new(&entry.path), &env.home),
                if entry.errors > 0 { "incomplete" } else { "" }
            );
        }
    }
    Ok(())
}

fn plan(cli: &Cli, args: &PlanArgs) -> anyhow::Result<()> {
    let env = load_env()?;
    let registry = load_registry()?;
    let config = Config::load(&Config::path(&env))
        .map_err(|error| exit_with(exit_code::ERROR, error.to_string()))?;

    if let Some(category) = &args.category
        && PathKind::parse(category).is_none()
    {
        return Err(exit_with(
            exit_code::USAGE,
            format!(
                "unknown category {category:?}; use cache, log, temp, config, data, session or extension"
            ),
        ));
    }
    if let Some(older_than) = &args.older_than
        && planner::parse_age_duration(older_than).is_none()
    {
        return Err(exit_with(
            exit_code::USAGE,
            format!(
                "invalid --older-than {older_than:?}; use a positive duration like 12h, 7d or 2w"
            ),
        ));
    }
    let options = PlanOptions {
        category: args.category.clone(),
        agent: args.agent.clone(),
        older_than: args.older_than.clone(),
        select_caution: args.select_caution,
    };

    let mounts = MountTable::read().map_err(|error| {
        exit_with(
            exit_code::ERROR,
            format!("cannot read mount table: {error}"),
        )
    })?;
    let state = StateDir::new(&env);
    let _guard = state.lock("plan").map_err(state_lock_error)?;
    let now = jiff::Timestamp::now();
    let date = now.to_zoned_datetime(jiff::tz::TimeZone::system()).date();
    let plan_id = plans::allocate_plan_id(&state, date).map_err(store_error)?;
    let plan = planner::build_plan(
        &env, &config, &registry, &mounts, &state, &plan_id, now, &options,
    )
    .map_err(plan_error)?;
    let envelope = PlanEnvelope::new(plan.clone()).map_err(store_error)?;
    let saved = plans::save_plan(&state, &plan).map_err(store_error)?;

    if cli.json {
        output::json(&envelope)?;
        return Ok(());
    }

    println!("Cleanup plan {}", plan.id);
    output::kv("Created", &plan.created_at);
    output::kv("Expires", &plan.expires_at);
    output::kv("TTL", format!("{} hours", plan.ttl_hours));
    output::kv("Registry", &plan.registry_version);
    output::kv("Machine hash", &plan.machine_hash);
    output::kv("Options", format_plan_options(&plan.options));

    output::section("Candidates");
    if plan.candidates.is_empty() {
        println!("  (no cleanup candidates)");
    } else {
        let mut table = Table::new();
        table.load_style(UTF8_FULL);
        table.set_content_arrangement(ContentArrangement::Dynamic);
        table.set_header(vec![
            "Item", "Sel", "Risk", "Action", "Size", "Rule", "Path",
        ]);
        for candidate in &plan.candidates {
            table.add_row(vec![
                candidate.item_id.clone(),
                if candidate.selected { "yes" } else { "no" }.to_string(),
                candidate.risk.as_str().to_string(),
                candidate.action.as_str().to_string(),
                util::format_bytes(candidate.allocated_bytes),
                candidate.rule_id.clone(),
                candidate.path_display.clone(),
            ]);
        }
        println!("{table}");
        let unselected_caution = plan
            .candidates
            .iter()
            .filter(|candidate| !candidate.selected && candidate.risk == Risk::Caution)
            .count();
        if unselected_caution > 0 {
            println!(
                "  {unselected_caution} Caution item(s) are unselected. Use --select-caution to select them (they are quarantined, never deleted)."
            );
        }
    }

    output::section("Totals");
    println!(
        "  candidates: {} ({})",
        plan.totals.candidate_items,
        util::format_bytes(plan.totals.candidate_allocated_bytes)
    );
    println!(
        "  selected:   {} ({}) -- {} delete ({}), {} quarantine ({})",
        plan.totals.selected_items,
        util::format_bytes(plan.totals.selected_allocated_bytes),
        plan.totals.selected_delete_items,
        util::format_bytes(plan.totals.selected_delete_bytes),
        plan.totals.selected_quarantine_items,
        util::format_bytes(plan.totals.selected_quarantine_bytes)
    );
    println!("  unselected: {}", plan.totals.unselected_items);
    println!("  preserved:  {}", plan.totals.preserved_items);
    println!("  excluded:   {}", plan.totals.excluded_items);

    if !plan.preserved.is_empty() {
        output::section("Preserved (never candidates)");
        for entry in &plan.preserved {
            println!(
                "  [{}] {} ({} / {})  {}",
                entry.status.as_str(),
                entry.rule_id,
                entry.kind.as_str(),
                entry.risk.as_str(),
                entry.path_display
            );
            println!("      reason: {}", util::sanitize_display(&entry.reason));
        }
    }

    if !plan.excluded.is_empty() {
        output::section("Excluded");
        for entry in &plan.excluded {
            println!("  {}  {}", entry.rule_id, entry.path_display);
            println!("      reason: {}", util::sanitize_display(&entry.reason));
        }
    }

    if !plan.warnings.is_empty() {
        output::section("Warnings");
        for warning in &plan.warnings {
            println!("  warning: {}", util::sanitize_display(warning));
        }
    }

    output::section("Saved plan");
    output::kv("File", util::display_path(&saved, &env.home));
    println!();
    println!("Next: sweep clean --plan {}", plan.id);
    println!("      (review the plan above before applying anything)");
    Ok(())
}

fn format_plan_options(options: &PlanOptions) -> String {
    let mut parts = Vec::new();
    if let Some(category) = &options.category {
        parts.push(format!("category={}", util::sanitize_display(category)));
    }
    if let Some(agent) = &options.agent {
        parts.push(format!("agent={}", util::sanitize_display(agent)));
    }
    if let Some(older_than) = &options.older_than {
        parts.push(format!("older_than={}", util::sanitize_display(older_than)));
    }
    if options.select_caution {
        parts.push("select_caution=true".to_string());
    }
    if parts.is_empty() {
        "defaults (Safe only)".to_string()
    } else {
        parts.join(", ")
    }
}

#[derive(Serialize)]
struct LastPlanSummary {
    id: String,
    status: &'static str,
    expires_at: Option<String>,
    detail: Option<String>,
}

fn last_plan_summary(env: &Env, state: &StateDir) -> Option<LastPlanSummary> {
    let id = match plans::resolve_latest_plan(state) {
        Ok(id) => id,
        Err(StoreError::NoPlans) => return None,
        Err(error) => {
            return Some(LastPlanSummary {
                id: "unknown".to_string(),
                status: "invalid",
                expires_at: None,
                detail: Some(error.to_string()),
            });
        }
    };
    match plans::load_plan(state, &id, env, jiff::Timestamp::now()) {
        Ok(envelope) => Some(LastPlanSummary {
            id,
            status: "active",
            expires_at: Some(envelope.plan.expires_at),
            detail: None,
        }),
        Err(error) => {
            let status = if matches!(error, StoreError::Stale(_)) {
                "stale"
            } else {
                "invalid"
            };
            Some(LastPlanSummary {
                id,
                status,
                expires_at: None,
                detail: Some(error.to_string()),
            })
        }
    }
}

fn dashboard(cli: &Cli) -> anyhow::Result<()> {
    let env = load_env()?;
    let registry = load_registry()?;
    let detected = detect_agents(&env, &registry);
    let installed = detected.iter().filter(|agent| agent.installed()).count();
    let residual = detected
        .iter()
        .filter(|agent| !agent.installed() && !agent.residual.is_empty())
        .count();
    let state = StateDir::new(&env);
    let state_exists = state.root.exists();
    let last_plan = last_plan_summary(&env, &state);

    if cli.json {
        output::json(&serde_json::json!({
            "schema_version": 1,
            "generated_at": util::now_rfc3339(),
            "version": env!("CARGO_PKG_VERSION"),
            "home": env.home.display().to_string(),
            "installed_agents": installed,
            "residual_agents": residual,
            "cleanup_rules": registry.rules.len(),
            "state_exists": state_exists,
            "last_plan": last_plan,
            "warnings": env.warnings,
        }))?;
        return Ok(());
    }

    println!("agent-sweep {}", env!("CARGO_PKG_VERSION"));
    println!();
    output::kv("Home", util::display_path(&env.home, &env.home));
    output::kv("Installed agents", installed);
    output::kv("Residual agents", residual);
    output::kv("Cleanup rules", registry.rules.len());
    output::kv(
        "State",
        if state_exists {
            util::display_path(&state.root, &env.home)
        } else {
            "not created yet".to_string()
        },
    );
    match &last_plan {
        Some(plan) => {
            let expires = plan
                .expires_at
                .as_ref()
                .map(|value| format!(", expires {value}"))
                .unwrap_or_default();
            output::kv(
                "Last plan",
                format!("{} ({}{expires})", plan.id, plan.status),
            );
            if let Some(detail) = &plan.detail {
                println!("             {}", util::sanitize_display(detail));
            }
        }
        None => output::kv("Last plan", "none"),
    }
    if registry.rules.is_empty() {
        println!();
        println!("  Safe cleanup is not enabled yet: no verified cleanup rules are registered.");
        println!("  This is intentional. Inventory the machine first, then add rules with a");
        println!("  source URL and `verified_on` date.");
    }
    println!();
    println!("  Next: sweep inventory      (read-only)");
    println!("        sweep inventory --verify");
    println!("        sweep plan           (build a cleanup plan; changes nothing)");
    println!("        sweep doctor");
    Ok(())
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Serialize)]
struct DoctorCheck {
    name: String,
    status: CheckStatus,
    detail: String,
}

#[derive(Serialize)]
struct DoctorReport {
    schema_version: u32,
    generated_at: String,
    ok: bool,
    checks: Vec<DoctorCheck>,
}

fn doctor(cli: &Cli) -> anyhow::Result<()> {
    let mut checks = Vec::new();
    let mut add = |name: &str, status: CheckStatus, detail: String| {
        checks.push(DoctorCheck {
            name: name.to_string(),
            status,
            detail,
        });
    };

    add(
        "user",
        CheckStatus::Ok,
        format!("running as uid {}", rustix::process::geteuid().as_raw()),
    );

    let env = match Env::current() {
        Ok(env) => {
            add(
                "environment",
                CheckStatus::Ok,
                format!("HOME={} host={}", env.home.display(), env.hostname),
            );
            env
        }
        Err(error) => {
            add("environment", CheckStatus::Fail, error.to_string());
            let report = DoctorReport {
                schema_version: 1,
                generated_at: util::now_rfc3339(),
                ok: false,
                checks,
            };
            emit_doctor(cli, &report)?;
            return Err(exit_with(exit_code::ERROR, ""));
        }
    };

    for warning in &env.warnings {
        add("environment warning", CheckStatus::Warn, warning.clone());
    }

    for (kind, path) in env.base_roots() {
        let label = format!("XDG {kind}");
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    add(
                        &label,
                        CheckStatus::Fail,
                        format!("{} is a symlink", path.display()),
                    );
                } else if !meta.is_dir() {
                    add(
                        &label,
                        CheckStatus::Fail,
                        format!("{} is not a directory", path.display()),
                    );
                } else if meta.uid() != env.uid {
                    add(
                        &label,
                        CheckStatus::Fail,
                        format!(
                            "{} is owned by uid {}, expected {}",
                            path.display(),
                            meta.uid(),
                            env.uid
                        ),
                    );
                } else if meta.mode() & 0o022 != 0 {
                    add(
                        &label,
                        CheckStatus::Fail,
                        format!("{} is group/world writable", path.display()),
                    );
                } else {
                    add(
                        &label,
                        CheckStatus::Ok,
                        format!("{} (mode {:04o})", path.display(), meta.mode() & 0o777),
                    );
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                add(
                    &label,
                    CheckStatus::Warn,
                    format!("{} does not exist yet", path.display()),
                );
            }
            Err(error) => {
                add(
                    &label,
                    CheckStatus::Fail,
                    format!("cannot inspect {}: {error}", path.display()),
                );
            }
        }
    }

    let state = StateDir::new(&env);
    match fs::symlink_metadata(&state.root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                add(
                    "state",
                    CheckStatus::Fail,
                    format!("{} is a symlink", state.root.display()),
                );
            } else if !meta.is_dir() {
                add(
                    "state",
                    CheckStatus::Fail,
                    format!("{} is not a directory", state.root.display()),
                );
            } else if meta.uid() != env.uid {
                add(
                    "state",
                    CheckStatus::Fail,
                    format!("{} has the wrong owner", state.root.display()),
                );
            } else if meta.mode() & 0o077 != 0 {
                add(
                    "state",
                    CheckStatus::Fail,
                    format!(
                        "{} is not private (mode {:04o})",
                        state.root.display(),
                        meta.mode() & 0o777
                    ),
                );
            } else {
                add(
                    "state",
                    CheckStatus::Ok,
                    format!(
                        "{} (mode {:04o})",
                        state.root.display(),
                        meta.mode() & 0o777
                    ),
                );
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            add(
                "state",
                CheckStatus::Warn,
                "state directory does not exist yet; it will be created with mode 0700 when needed"
                    .to_string(),
            );
        }
        Err(error) => {
            add(
                "state",
                CheckStatus::Fail,
                format!("cannot inspect {}: {error}", state.root.display()),
            );
        }
    }

    if state.lock_path().exists() {
        match fs::symlink_metadata(state.lock_path()) {
            Ok(meta) if meta.file_type().is_symlink() => add(
                "lock",
                CheckStatus::Fail,
                format!("{} is a symlink", state.lock_path().display()),
            ),
            Ok(_) => match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(state.lock_path())
            {
                Ok(file) => match file.try_lock() {
                    Ok(()) => {
                        let _ = file.unlock();
                        add(
                            "lock",
                            CheckStatus::Ok,
                            "lock file is available".to_string(),
                        );
                    }
                    Err(std::fs::TryLockError::WouldBlock) => add(
                        "lock",
                        CheckStatus::Warn,
                        "another sweep instance currently holds the lock".to_string(),
                    ),
                    Err(std::fs::TryLockError::Error(error)) => add(
                        "lock",
                        CheckStatus::Fail,
                        format!("cannot test lock: {error}"),
                    ),
                },
                Err(error) => add(
                    "lock",
                    CheckStatus::Fail,
                    format!("cannot open lock file: {error}"),
                ),
            },
            Err(error) => add(
                "lock",
                CheckStatus::Fail,
                format!("cannot inspect lock file: {error}"),
            ),
        }
    } else {
        add(
            "lock",
            CheckStatus::Ok,
            "no lock file (no sweep instance is running)".to_string(),
        );
    }

    match Config::load(&Config::path(&env)) {
        Ok(_) => add(
            "config",
            CheckStatus::Ok,
            format!("{} is valid (or absent)", Config::path(&env).display()),
        ),
        Err(error) => add("config", CheckStatus::Fail, error.to_string()),
    }

    let registry = match Registry::load_embedded() {
        Ok(registry) => {
            add(
                "registry",
                CheckStatus::Ok,
                format!(
                    "version {}: {} agents, {} cleanup rules",
                    registry.version,
                    registry.agents.len(),
                    registry.rules.len()
                ),
            );
            Some(registry)
        }
        Err(error) => {
            add("registry", CheckStatus::Fail, error.to_string());
            None
        }
    };

    if let Some(registry) = &registry {
        let today = jiff::ZonedDateTime::now().date();
        for rule in &registry.rules {
            if rule.risk != Risk::Safe {
                continue;
            }
            if let Some(days) = days_since_verified(&rule.verified_on, today)
                && days > 180
            {
                add(
                    "registry age",
                    CheckStatus::Warn,
                    format!(
                        "rule {} was verified {} days ago (over 180); re-verify it before relying on it",
                        rule.id, days
                    ),
                );
            }
        }
    }

    match MountTable::read() {
        Ok(table) => add(
            "mount table",
            CheckStatus::Ok,
            format!(
                "/proc/self/mountinfo readable ({} mount points)",
                table.entries().len()
            ),
        ),
        Err(error) => add("mount table", CheckStatus::Fail, error.to_string()),
    }

    let visibility = proc::visibility();
    if visibility.process_dirs == 0 {
        add(
            "process visibility",
            CheckStatus::Fail,
            "cannot see any /proc process entries".to_string(),
        );
    } else if visibility.readable_exe == 0 {
        add(
            "process visibility",
            CheckStatus::Warn,
            format!(
                "{} process dirs, but no readable exe links; process checks may be limited",
                visibility.process_dirs
            ),
        );
    } else {
        add(
            "process visibility",
            CheckStatus::Ok,
            format!(
                "{} process dirs, {} readable exe links",
                visibility.process_dirs, visibility.readable_exe
            ),
        );
    }

    let systemd =
        std::env::var_os("XDG_RUNTIME_DIR").map(|dir| PathBuf::from(dir).join("systemd/private"));
    match systemd {
        Some(path) if path.exists() => add(
            "systemd user",
            CheckStatus::Ok,
            "user systemd is available for the optional scheduler".to_string(),
        ),
        _ => add(
            "systemd user",
            CheckStatus::Warn,
            "user systemd not detected; the optional scheduler will be unavailable".to_string(),
        ),
    }

    let ok = !checks
        .iter()
        .any(|check| matches!(check.status, CheckStatus::Fail));
    let report = DoctorReport {
        schema_version: 1,
        generated_at: util::now_rfc3339(),
        ok,
        checks,
    };
    emit_doctor(cli, &report)?;

    if ok {
        Ok(())
    } else {
        Err(exit_with(exit_code::ERROR, ""))
    }
}

fn emit_doctor(cli: &Cli, report: &DoctorReport) -> anyhow::Result<()> {
    if cli.json {
        return output::json(report);
    }
    println!("sweep doctor");
    for check in &report.checks {
        let marker = match check.status {
            CheckStatus::Ok => "ok  ",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "FAIL",
        };
        println!("  [{marker}] {:<20} {}", check.name, check.detail);
    }
    if report.ok {
        println!("\nAll checks passed.");
    } else {
        println!("\nOne or more checks failed.");
    }
    Ok(())
}

fn explain(cli: &Cli, rule_id: &str) -> anyhow::Result<()> {
    let env = load_env()?;
    let registry = load_registry()?;
    let Some(rule) = registry.rule(rule_id) else {
        return Err(exit_with(
            exit_code::ERROR,
            format!("unknown rule id {rule_id:?}. No cleanup rule is registered with that id."),
        ));
    };
    let config = Config::load(&Config::path(&env))
        .map_err(|error| exit_with(exit_code::ERROR, error.to_string()))?;
    let mounts = MountTable::read().map_err(|error| {
        exit_with(
            exit_code::ERROR,
            format!("cannot read mount table: {error}"),
        )
    })?;
    let state = StateDir::new(&env);
    let inspections = planner::inspect_rule(&env, &config, &registry, &mounts, &state, rule)
        .map_err(plan_error)?;
    let paths: Vec<PathDetail> = inspections.iter().map(path_detail).collect();
    let effective_risk = classify::effective_risk(rule);
    let action = classify::action_for(rule);
    let today = jiff::ZonedDateTime::now().date();
    let age_days = days_since_verified(&rule.verified_on, today);
    let reverify_warning = rule.risk == Risk::Safe && age_days.is_some_and(|days| days > 180);

    if cli.json {
        output::json(&serde_json::json!({
            "schema_version": 1,
            "generated_at": util::now_rfc3339(),
            "rule": rule,
            "effective_risk": effective_risk,
            "action": action,
            "verified_age_days": age_days,
            "reverify_warning": reverify_warning,
            "paths": paths,
        }))?;
        return Ok(());
    }

    println!("Rule {}", rule.id);
    output::kv("Owner", &rule.owner);
    output::kv("Kind", rule.kind.as_str());
    output::kv("Rule risk", rule.risk.as_str());
    output::kv("Effective risk", effective_risk.as_str());
    output::kv(
        "Action",
        action
            .map(CleanupAction::as_str)
            .unwrap_or("none (never cleaned)"),
    );
    output::kv(
        "Verified",
        format!(
            "{} ({} days ago)",
            rule.verified_on,
            age_days
                .map(|days| days.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ),
    );
    output::kv("Source", util::sanitize_display(&rule.source));
    output::kv("Reason", util::sanitize_display(&rule.reason));
    output::section("Resolved paths on this machine");
    if paths.is_empty() {
        println!("  (no paths)");
    } else {
        for path in &paths {
            let size = path
                .allocated_bytes
                .map(|bytes| format!(", {}", util::format_bytes(bytes)))
                .unwrap_or_default();
            println!(
                "  [{}] {}{}",
                if path.exists { "exists " } else { "missing" },
                path.path_display,
                size
            );
            println!("      {}", util::sanitize_display(&path.disposition));
        }
    }
    if reverify_warning {
        println!();
        println!(
            "  warning: this Safe rule was verified more than 180 days ago; re-verify it before relying on it."
        );
    }
    Ok(())
}

fn config(cli: &Cli, command: &ConfigCommand) -> anyhow::Result<()> {
    let env = load_env()?;
    let path = Config::path(&env);
    match command {
        ConfigCommand::Path => {
            if cli.json {
                output::json(&serde_json::json!({
                    "schema_version": 1,
                    "path": path.display().to_string(),
                    "exists": path.exists(),
                }))?;
            } else {
                println!("{}", path.display());
            }
        }
        ConfigCommand::Validate => match Config::load(&path) {
            Ok(_) => {
                if cli.json {
                    output::json(&serde_json::json!({
                        "schema_version": 1,
                        "ok": true,
                        "path": path.display().to_string(),
                        "note": if path.exists() { "valid" } else { "no file; defaults are valid" },
                    }))?;
                } else if path.exists() {
                    println!("config is valid: {}", path.display());
                } else {
                    println!(
                        "no config file at {}; built-in defaults are valid",
                        path.display()
                    );
                }
            }
            Err(error) => {
                return Err(exit_with(exit_code::ERROR, error.to_string()));
            }
        },
        ConfigCommand::Edit => {
            ensure_config_file(&path)?;
            let editor = std::env::var_os("VISUAL")
                .or_else(|| std::env::var_os("EDITOR"))
                .filter(|value| !value.is_empty());
            let Some(editor) = editor else {
                println!("{}", path.display());
                println!("Set $VISUAL or $EDITOR to open it automatically.");
                return Ok(());
            };
            let status = std::process::Command::new(&editor)
                .arg(&path)
                .status()
                .map_err(|error| {
                    exit_with(
                        exit_code::ERROR,
                        format!(
                            "cannot run editor {}: {error}",
                            Path::new(&editor).display()
                        ),
                    )
                })?;
            if !status.success() {
                return Err(exit_with(
                    exit_code::ERROR,
                    format!("editor exited with {status}"),
                ));
            }
        }
    }
    Ok(())
}

fn ensure_config_file(path: &Path) -> anyhow::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(exit_with(exit_code::ERROR, "invalid config path"));
    };
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|error| {
            exit_with(
                exit_code::ERROR,
                format!("cannot create {}: {error}", parent.display()),
            )
        })?;
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|error| {
        exit_with(
            exit_code::ERROR,
            format!("cannot secure {}: {error}", parent.display()),
        )
    })?;
    if !path.exists() {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| {
                exit_with(
                    exit_code::ERROR,
                    format!("cannot create {}: {error}", path.display()),
                )
            })?;
        use std::io::Write;
        file.write_all(b"# agent-sweep configuration (restrict-only)\nschema_version = 1\n")
            .map_err(|error| {
                exit_with(exit_code::ERROR, format!("cannot write config: {error}"))
            })?;
    }
    Ok(())
}

fn completions(shell: clap_complete::Shell) -> anyhow::Result<()> {
    let mut command = Cli::command();
    clap_complete::generate(shell, &mut command, "sweep", &mut io::stdout());
    Ok(())
}

// Keep Risk imported for future rule rendering helpers; this also documents the
// intended serialization surface for `explain`.
#[allow(dead_code)]
fn risk_label(risk: Risk) -> &'static str {
    risk.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_root_and_setuid_identities() {
        assert!(identity_refusal(0, 0).is_some());
        assert!(identity_refusal(1000, 0).is_some());
        assert!(identity_refusal(0, 1000).is_some());
        assert!(identity_refusal(1000, 1000).is_none());
    }

    #[test]
    fn computes_days_since_verified() {
        let today = "2026-12-21".parse::<jiff::civil::Date>().unwrap();
        assert_eq!(days_since_verified("2026-12-21", today), Some(0));
        assert_eq!(days_since_verified("2026-12-01", today), Some(20));
        assert_eq!(days_since_verified("2027-01-01", today), Some(-11));
        assert_eq!(days_since_verified("not-a-date", today), None);
    }

    #[test]
    fn formats_plan_options_without_terminal_escapes() {
        assert_eq!(
            format_plan_options(&PlanOptions::default()),
            "defaults (Safe only)"
        );
        let options = PlanOptions {
            category: Some("cache".to_string()),
            agent: Some("codex\n".to_string()),
            older_than: Some("7d".to_string()),
            select_caution: true,
        };
        let rendered = format_plan_options(&options);
        assert!(rendered.contains("category=cache"));
        assert!(rendered.contains("agent=codex\\n"));
        assert!(rendered.contains("older_than=7d"));
        assert!(rendered.contains("select_caution=true"));
        assert!(!rendered.contains('\n'));
    }
}
