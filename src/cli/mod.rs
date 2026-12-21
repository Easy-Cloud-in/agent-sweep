//! Command-line interface and read-only commands.

mod output;

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use walkdir::WalkDir;

use crate::config::Config;
use crate::env::Env;
use crate::error::{exit_code, exit_with};
use crate::paths;
use crate::proc;
use crate::registry::{AgentDef, Registry, Risk};
use crate::scan;
use crate::state::StateDir;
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
    /// Build a cleanup plan (not implemented yet; changes nothing).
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

fn dispatch(cli: &Cli) -> anyhow::Result<()> {
    if rustix::process::geteuid().as_raw() == 0 {
        return Err(exit_with(
            exit_code::PRECONDITION,
            "Refusing to run as root. Run `sweep` as your normal user; APT commands are printed for manual sudo use.",
        ));
    }

    match &cli.command {
        None => dashboard(cli),
        Some(Command::Inventory { verify }) => inventory(cli, *verify),
        Some(Command::Agents) => agents(cli),
        Some(Command::Plugins) => plugins(cli),
        Some(Command::Disk(args)) => disk(cli, args),
        Some(Command::Plan(_)) => Err(not_implemented("plan")),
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
            "`{command}` is not implemented in this build yet. No files were changed. \
             Read-only commands (inventory, agents, plugins, disk, doctor) are available."
        ),
    )
}

fn load_env() -> anyhow::Result<Env> {
    Env::current().map_err(|error| exit_with(exit_code::PRECONDITION, error.to_string()))
}

fn load_registry() -> anyhow::Result<Registry> {
    Registry::load_embedded().map_err(|error| exit_with(exit_code::ERROR, error.to_string()))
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
}

fn inventory(cli: &Cli, verify: bool) -> anyhow::Result<()> {
    let env = load_env()?;
    let registry = load_registry()?;
    let detected = detect_agents(&env, &registry);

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

        if verify {
            output::section("Rule verification");
            if registry.rules.is_empty() {
                println!(
                    "  No cleanup rules are registered yet. This is intentional: paths must be\n  verified on this machine before any Safe rule is added."
                );
            } else {
                for rule in &registry.rules {
                    println!(
                        "  {} [{} / {}] verified {}",
                        rule.id,
                        rule.kind.as_str(),
                        rule.risk.as_str(),
                        rule.verified_on
                    );
                    match rule.resolved_paths(&env) {
                        Ok(paths) => {
                            for path in paths {
                                println!(
                                    "      {}  {}",
                                    if path.exists() { "exists " } else { "missing" },
                                    util::display_path(&path, &env.home)
                                );
                            }
                        }
                        Err(error) => println!("      invalid path: {error}"),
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
    if registry.rules.is_empty() {
        println!();
        println!("  Safe cleanup is not enabled yet: no verified cleanup rules are registered.");
        println!("  This is intentional. Inventory the machine first, then add rules with a");
        println!("  source URL and `verified_on` date.");
    }
    println!();
    println!("  Next: sweep inventory      (read-only)");
    println!("        sweep inventory --verify");
    println!("        sweep disk --largest 20");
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

    match Registry::load_embedded() {
        Ok(registry) => add(
            "registry",
            CheckStatus::Ok,
            format!(
                "version {}: {} agents, {} cleanup rules",
                registry.version,
                registry.agents.len(),
                registry.rules.len()
            ),
        ),
        Err(error) => add("registry", CheckStatus::Fail, error.to_string()),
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
            format!(
                "unknown rule id {rule_id:?}. No cleanup rules are registered in this build yet."
            ),
        ));
    };

    let resolved = rule
        .resolved_paths(&env)
        .map_err(|error| exit_with(exit_code::ERROR, error.to_string()))?;

    if cli.json {
        output::json(&serde_json::json!({
            "schema_version": 1,
            "rule": rule,
            "resolved_paths": resolved.iter().map(|path| serde_json::json!({
                "path": path.display().to_string(),
                "exists": path.exists(),
            })).collect::<Vec<_>>(),
        }))?;
        return Ok(());
    }

    println!("Rule {}", rule.id);
    output::kv("Owner", &rule.owner);
    output::kv("Kind", rule.kind.as_str());
    output::kv("Risk", rule.risk.as_str());
    output::kv("Verified", &rule.verified_on);
    output::kv("Source", &rule.source);
    output::kv("Reason", &rule.reason);
    output::section("Resolved paths on this machine");
    for path in resolved {
        println!(
            "  {}  {}",
            if path.exists() { "exists " } else { "missing" },
            util::display_path(&path, &env.home)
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
