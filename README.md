# agent-sweep

<p align="center">
  <img src="assets/agent-sweep-logo.svg" alt="agent-sweep logo" width="96">
</p>

<p align="center">
  <a href="https://github.com/Easy-Cloud-in/agent-sweep/releases"><img alt="Version 0.1.0" src="https://img.shields.io/badge/version-0.1.0-blue.svg"></a>
  <a href="https://easy-cloud.in"><img alt="Author Sakar SR" src="https://img.shields.io/badge/author-Sakar%20SR-brightgreen.svg"></a>
  <a href="https://easy-cloud.in"><img alt="Company easy-cloud.in" src="https://img.shields.io/badge/company-easy--cloud.in-orange.svg"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-dea584.svg?logo=rust">
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-yellow.svg"></a>
  <a href="https://github.com/Easy-Cloud-in/agent-sweep"><img alt="GitHub repository" src="https://img.shields.io/badge/GitHub-Easy--Cloud--in%2Fagent--sweep-181717.svg?logo=github"></a>
</p>

Inventory and safely clean the leftover caches, logs and temporary files that
coding agents and editors leave behind. Command: **`sweep`**.

Version 0.1 targets Ubuntu 24.04 LTS, per-user, Linux only. **This is an early
work-in-progress build.** Inventory and planning are implemented; there is no
cleanup executor yet. `sweep plan` writes only a plan file under the private
state directory and never modifies cleanup candidates.

## Status

Implemented commands (all support the global `--json` flag where applicable):

- `sweep` — dashboard: installed/residual agents, rule count, state directory and
  the last saved plan with its current status (`active`, `stale` or `invalid`)
- `sweep inventory [--verify]` — environment, agents, residual directories and
  (with `--verify`) enriched per-rule path verification
- `sweep agents` — detected coding agents and residual data directories
- `sweep plugins` — extension/plugin directory inventory
- `sweep disk [--category K] [--largest N] [--path PATH]` — read-only disk usage
  ranking; never follows symlinks
- `sweep plan [--category K] [--agent A] [--older-than D] [--select-caution]` —
  build and save a reviewed cleanup plan; changes no cleanup targets
- `sweep doctor` — environment, permissions, state, config, registry age, mount
  table and process visibility checks
- `sweep explain <rule-id>` — effective risk/action, verification age, resolved
  paths, current sizes and eligibility reasons
- `sweep config <path|validate|edit>` — show, validate or edit the restrict-only
  config file at `~/.config/agent-sweep/config.toml`
- `sweep completions <bash|zsh|fish|elvish|powershell>` — shell completions

Global options: `--json`, `--verbose`, `--color auto|always|never`.

Not implemented yet (these subcommands return a clear message and change nothing
to cleanup targets):

- `sweep clean`, `sweep restore`, `sweep quarantine`
- `sweep packages`, `sweep schedule`

**No safe cleanup rules are registered yet.** This is intentional: every rule
must be verified on the real machine first (`sweep inventory --verify`) and
must carry a source URL and `verified_on` date. See
[docs/RULES.md](docs/RULES.md) for the rule format, hard risk ceilings,
protected set and planning validation steps.

## Disclaimer — use at your own risk

This tool is designed to delete files. It is provided under the MIT License
"as is", without warranty of any kind. You must review the plan before
applying any cleanup, keep backups of anything important, and test on your own
machine first. The author is not liable for data loss or other damages.

## Safety foundations in this build

- Refuses to run as root or from a setuid/setgid process; always uses `umask 077`.
- Resolves and validates HOME and XDG base directories; rejects relative XDG
  values, group/world-writable base roots, overlapping roots, wrong ownership,
  and roots that are `/` or HOME.
- State lives under `~/.local/state/agent-sweep` with private `0700`
  directories, `0600` files, symlink-refusing lock/state opens, exclusive
  advisory lock, and atomic writes.
- Config is restrict-only with strict schemas; unknown keys are errors. It can
  narrow eligibility (exclusions, disabled rules/agents, retention, limits) but
  cannot widen it. See [config.example.toml](config.example.toml).
- Risk ceilings by path kind are enforced in code, not TOML: `cache` max Safe;
  `log`/`temp` max Caution; config/data/session/extension are never eligible.
- Registry requires `verified_on`, source URL and reason; cleanup paths must be
  concrete (no globs). No rules are registered yet.
- Static and dynamic protected paths plus case-insensitive protected name
  patterns are checked before anything can become a candidate.
- Planning checks strict base-root containment, symlinks, ownership, mount
  points/device boundaries, walk completeness, protected names, age/retention
  thresholds and restrict-only config exclusions. Preserved and excluded paths
  are reported with reasons.
- Plans store a SHA-256 metadata snapshot per candidate, a plan ID
  (`YYYY-MM-DD-NNN`), TTL, machine hash and envelope checksum. Plan files are
  written atomically with mode `0600` under the state lock. Loading rejects
  tampered, expired, wrong-machine or invalid-ID plans. There is no delete or
  quarantine executor in this build.
- `disk`/`plugins` scanning uses `symlink_metadata` semantics and never follows
  symlinks; reads never store file contents.

## Planning and selection

`sweep plan` selects only **Safe** items by default. Safe cache items are
planned as `delete`; Caution log/temp items are listed as unselected with their
reason. Passing `--select-caution` selects Caution items, which are still
planned as `quarantine` (same-filesystem rename), never direct deletion.

Plan filters:

- `--category <cache|log|temp|config|data|session|extension>` matches rule kind.
- `--agent <owner>` matches rule owner (case-insensitive).
- `--older-than <duration>` adds a minimum-age threshold, for example `12h`,
  `7d` or `2w`. Log/temp rules use the largest of the rule's `min_age_days`,
  `retention.logs_days`/`retention.temp_days`, and `--older-than`.

Each plan is saved as a checksummed JSON envelope
(`{schema_version, plan, checksum}`) at
`~/.local/state/agent-sweep/plans/<plan-id>.json`. `sweep plan --json` prints
only this envelope on stdout. The human output lists candidates, totals,
preserved paths, exclusions, warnings and where the plan was saved. Details of
every validation step and plan field are in [docs/RULES.md](docs/RULES.md).

## Build, install and release

Requires Rust 1.89 or newer (edition 2024).

```bash
cargo build --release --locked
./target/release/sweep --version
./target/release/sweep doctor
```

A `Makefile` wraps the common tasks:

```bash
make build                    # cargo build --release --locked
make test                     # cargo test --locked
make fmt                      # cargo fmt --all -- --check
make clippy                   # clippy with -D warnings
make check                    # fmt + clippy + tests
make install                  # run scripts/install.sh (~/.local/bin)
make install PREFIX=/path     # run scripts/install.sh into /path/bin (writable)
make clean                    # cargo clean
```

Or use the scripts directly:

```bash
./scripts/install.sh                      # installs into ${PREFIX:-$HOME/.local}/bin
PREFIX=/path ./scripts/install.sh         # custom prefix (writable by current user)
./scripts/release.sh --help               # release helper usage
./scripts/release.sh patch                # bump version, verify, build and commit
./scripts/release.sh 1.0.1 --push         # also push the release commit
```

`scripts/install.sh` builds with `--locked`, installs `sweep` with mode `0755`,
and prints `sweep --version`. For a system-wide install, build as yourself and
install the binary with sudo:

```bash
make build
sudo install -m 0755 target/release/sweep /usr/local/bin/sweep
```

The release helper (`make release VERSION=... [PUSH=1] [ALLOW_DIRTY=1]`, which
runs `scripts/release.sh <version|major|minor|patch> [--push] [--allow-dirty]`)
refuses a dirty working tree by default, updates `Cargo.toml`, refreshes
`Cargo.lock`, updates the README version badge, runs fmt/clippy/tests and a
release build, verifies `sweep --version`, and commits
`Release v<version>`. It only pushes when requested. Pushing triggers the
Release workflow, which creates or updates the GitHub Release for
`v<version>`.

CI (`.github/workflows/ci.yml`) runs fmt, clippy, tests, release build and a
version smoke test on pushes and pull requests. The Release workflow
(`.github/workflows/release.yml`) publishes a GitHub Release when the version
in `Cargo.toml` changes, when no release exists for the current version yet,
on `v*` tags, or when manually dispatched. Each release includes
`agent-sweep-<version>-linux-x86_64.zip` (binary, README and LICENSE) and its
SHA-256 checksum, and also uploads them as a workflow artifact.

## Quick tour (read-only and planning)

```bash
sweep                     # dashboard with last-plan status
sweep doctor              # environment, state, config, registry, mount checks
sweep inventory           # read-only inventory
sweep inventory --verify  # show registered rule paths and whether they exist
sweep disk --largest 20   # rank XDG directories by usage
sweep plan                # build and save a plan (no cleanup targets change)
sweep plan --json         # machine-readable plan envelope with checksum
sweep --json              # dashboard JSON including last-plan status
sweep explain <rule-id>   # inspect a registered rule (none ship yet)
sweep config validate     # validate the optional config file
sweep completions bash    # generate shell completions
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error / failed doctor check |
| 2 | CLI usage error or invalid plan ID |
| 3 | Cancelled by user (reserved) |
| 4 | Stale plan (expired, tampered or machine mismatch; also reserved for apply revalidation) |
| 5 | Partial cleanup (reserved for executor) |
| 6 | Another instance holds the lock |
| 7 | Preconditions refused (root/setuid, bad HOME/XDG, permissions) |

## Repository notes

- `.gitignore` excludes Rust build output (`/target/`), coverage artifacts,
  editor/OS files, local `/plans/`, and local secret files (`.env*`, keys and
  certificates). `Cargo.lock` is intentionally tracked for reproducible builds.
- Local design/planning documents under `/plans/` are not published.
- Additional rule and planning documentation lives in
  [docs/RULES.md](docs/RULES.md).

## License

MIT — Copyright (c) 2026 Sakar SR. See [LICENSE](LICENSE).
