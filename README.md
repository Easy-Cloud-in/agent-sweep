# agent-sweep

<img src="assets/agent-sweep-logo.svg" alt="agent-sweep logo" width="96" />

Inventory and safely clean the leftover caches, logs and temporary files that
coding agents and editors leave behind. Command: **`sweep`**.

Version 0.1 targets Ubuntu 24.04 LTS, per-user, Linux only. **This is an early
work-in-progress build.** Only read-only commands are implemented so far.

## Status

Implemented:

- `sweep` — read-only dashboard
- `sweep inventory [--verify]` — environment, agents, residual directories and rule verification
- `sweep agents` — detected coding agents (read-only)
- `sweep plugins` — extension/plugin directory inventory (read-only)
- `sweep disk` — disk usage ranking (read-only, never follows symlinks)
- `sweep doctor` — environment, permissions, state, config, registry and process visibility checks
- `sweep explain <rule-id>` — rule details (registry currently has no cleanup rules)
- `sweep config <path|validate|edit>`
- `sweep completions <shell>`

Not implemented yet (commands return a clear message and change nothing):

- `sweep plan`, `sweep clean`, `sweep restore`, `sweep quarantine`
- `sweep packages`, `sweep schedule`

**No safe cleanup rules are registered yet.** This is intentional: every rule
must be verified on the real machine first (`sweep inventory --verify`).

## Disclaimer — use at your own risk

This tool is designed to delete files. It is provided under the MIT License
"as is", without warranty of any kind. You must review the plan before
applying any cleanup, keep backups of anything important, and test on your own
machine first. The author is not liable for data loss or other damages.

## Safety foundations already in this build

- Refuses to run as root; always uses `umask 077`.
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
- `disk`/`plugins` scanning uses `symlink_metadata` semantics and never follows
  symlinks; reads never store file contents.

## Build

```bash
cargo build --release
./target/release/sweep --version
./target/release/sweep doctor
```

Requires Rust 1.89 or newer (edition 2024). Install to `~/.local/bin` or
`/usr/local/bin` with `cargo install --path .`, or copy the release binary.

## Quick tour (safe/read-only)

```bash
sweep                     # dashboard
sweep doctor              # check environment and permissions
sweep inventory           # read-only inventory
sweep inventory --verify  # show registered rule paths and whether they exist
sweep disk --largest 20   # rank XDG directories by usage
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error / failed doctor check |
| 2 | CLI usage error |
| 3 | Cancelled by user (reserved) |
| 4 | Stale plan / revalidation failed (reserved) |
| 5 | Partial cleanup (reserved) |
| 6 | Another instance holds the lock (reserved) |
| 7 | Preconditions refused (root, bad HOME/XDG, permissions) |

## License

MIT — Copyright (c) 2026 Sakar SR. See [LICENSE](LICENSE).
