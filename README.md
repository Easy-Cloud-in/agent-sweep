# agent-sweep

<img src="assets/agent-sweep-logo.svg" alt="agent-sweep logo" width="96" />

Inventory and safely clean the leftover caches, logs and temporary files that
coding agents and editors leave behind. Command: **`sweep`**.

Version 0.1 targets Ubuntu 24.04 LTS, per-user, Linux only. **This is an early
work-in-progress build.** Read-only commands and planning are implemented;
there is no cleanup executor yet. `sweep plan` writes only a plan file under the
private state directory and never modifies cleanup candidates.

## Status

Implemented:

- `sweep` — dashboard, including the last saved plan and whether it is still valid
- `sweep inventory [--verify]` — environment, agents, residual directories and enriched rule verification
- `sweep agents` — detected coding agents (read-only)
- `sweep plugins` — extension/plugin directory inventory (read-only)
- `sweep disk` — disk usage ranking (read-only, never follows symlinks)
- `sweep plan [--category K] [--agent A] [--older-than D] [--select-caution] [--json]` — build and save a reviewed cleanup plan (changes no cleanup targets)
- `sweep doctor` — environment, permissions, state, config, registry age, mount table and process visibility checks
- `sweep explain <rule-id>` — effective risk/action, verification age, resolved paths, current sizes and eligibility reasons
- `sweep config <path|validate|edit>`
- `sweep completions <shell>`

Not implemented yet (commands return a clear message and change nothing to
cleanup targets):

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

## Safety foundations already in this build

- Refuses to run as root or from a setuid/setgid process; always uses `umask 077`.
- Resolves and validates HOME and XDG base directories; rejects relative XDG
  values, group/world-writable base roots, overlapping roots, wrong ownership,
  and roots that are `/` or HOME.
- State lives under `~/.local/state/agent-sweep` with private `0700`
  directories, `0600` files, symlink-refusing lock/state opens, exclusive
  advisory lock, and atomic writes.
- Config is restrict-only with strict schemas; unknown keys are errors.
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
  written atomically with mode `0600` under the state lock. There is no delete
  or quarantine executor in this build.
- `disk`/`plugins` scanning uses `symlink_metadata` semantics and never follows
  symlinks; reads never store file contents.

## Build

```bash
cargo build --release
./target/release/sweep --version
./target/release/sweep doctor
```

Requires Rust 1.89 or newer (edition 2024). A `Makefile` wraps the common
tasks:

```bash
make build                    # cargo build --release --locked
make test                     # cargo test --locked
make check                    # fmt + clippy + tests
make install                  # install sweep into ~/.local/bin
make install PREFIX=/usr/local
make release VERSION=patch    # bump version, test, build and commit release
make clean
```

Or use the scripts directly:

```bash
./scripts/install.sh                          # installs into ~/.local/bin
PREFIX=/usr/local ./scripts/install.sh        # custom prefix
./scripts/release.sh patch --allow-dirty      # release helper
```

## Quick tour (read-only and planning)

```bash
sweep                     # dashboard
sweep doctor              # check environment and permissions
sweep inventory           # read-only inventory
sweep inventory --verify  # show registered rule paths and whether they exist
sweep disk --largest 20   # rank XDG directories by usage
sweep plan                # build and save a plan (no cleanup targets change)
sweep plan --json         # machine-readable plan envelope with checksum
sweep --json              # dashboard including last-plan status
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error / failed doctor check |
| 2 | CLI usage error |
| 3 | Cancelled by user (reserved) |
| 4 | Stale plan (expired, tampered or machine mismatch; also reserved for apply revalidation) |
| 5 | Partial cleanup (reserved for executor) |
| 6 | Another instance holds the lock |
| 7 | Preconditions refused (root/setuid, bad HOME/XDG, permissions) |

## License

MIT — Copyright (c) 2026 Sakar SR. See [LICENSE](LICENSE).
