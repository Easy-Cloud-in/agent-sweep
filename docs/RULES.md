# Cleanup rules and safety ceilings

`agent-sweep` is fail-closed. A path can become a cleanup candidate only when an
embedded, verified rule explains it and every safety check passes.

## Current status

The embedded cleanup registry (`data/rules/cleanup.toml`) intentionally ships
with **zero cleanup rules** in this build. No path has been verified on the
target Ubuntu machine yet, so `sweep plan` produces an empty plan and
`sweep explain <rule-id>` reports that the rule is unknown. This is deliberate:
the project does not guess cache or log locations.

To validate a candidate path on a real machine, first run read-only inventory:

```bash
sweep inventory
sweep inventory --verify
sweep disk --largest 20
```

Do not add a rule until its path is observed on the machine, its upstream
documentation URL is recorded, and the date of verification is known.

## Rule requirements

Every entry in `data/rules/cleanup.toml` must include:

| Field | Requirement |
|---|---|
| `id` | Unique ASCII identifier (`[a-z0-9._-]`, at most 128 characters) |
| `owner` | Agent/application identifier (`[a-z0-9._-]`) |
| `kind` | One of `cache`, `log`, `temp`, `config`, `data`, `session`, `extension` |
| `paths` | One or more concrete absolute/tilde/XDG-template paths |
| `risk` | Requested risk; the hard ceiling below is enforced in code |
| `reason` | Human explanation of what the data is and why it is safe to remove |
| `verified_on` | Calendar date `YYYY-MM-DD`, not in the future |
| `source` | `http://` or `https://` documentation URL |
| `min_age_days` | Optional non-negative minimum age (default `0`) |

Cleanup target paths are **concrete only**. Wildcards/globs (`*`, `?`, `[`,
`]`) are rejected at registry validation. Only `~` and the placeholders
`${HOME}`, `${XDG_CACHE_HOME}`, `${XDG_CONFIG_HOME}`, `${XDG_DATA_HOME}` and
`${XDG_STATE_HOME}` may appear. A target must resolve **strictly inside** one of
the validated XDG base roots; base roots themselves can never be candidates.

Globs are allowed only in `config.exclude` and in protected name patterns, and
both only ever remove candidates.

## Hard risk ceilings

These ceilings live in Rust (`src/registry.rs` and
`src/cleanup/classify.rs`). TOML, config and CLI flags cannot raise them.

| Path kind | Maximum risk | Planned action | Treatment |
|---|---|---|---|
| `cache` | Safe | `delete` after revalidation | Regenerable cache |
| `log` | Caution | `quarantine` (same-filesystem rename) | Recoverable |
| `temp` | Caution | `quarantine` (same-filesystem rename) | Recoverable |
| `config` | Protected | none | Inventory only, never a candidate |
| `data` | Protected | none | Inventory only, never a candidate |
| `session` | Protected | none | Inventory only, never a candidate |
| `extension` | Protected | none | Inventory only, never a candidate |

Consequences enforced in code:

- A `cache` rule requesting `caution`, `high` or `protected` fails registry
  validation.
- A `log` or `temp` rule is always planned as Caution and quarantined, even if
  the TOML asks for a lower risk.
- A `config`, `data`, `session` or `extension` rule is always moved to
  `Protected`; it is recorded as preserved and never becomes a candidate.
- There is no `--allow-high` or equivalent flag. High-risk paths are not
  executable in v1.

## Selection model

`sweep plan` selects only Safe items by default. Caution items are listed in
the plan as `selected: false` with their reason. Passing
`--select-caution` marks Caution items as selected; they are still planned as
`quarantine`, never direct deletion.

Useful filters:

- `--category <cache|log|temp|config|data|session|extension>` matches the rule
  kind.
- `--agent <owner>` matches the rule owner (case-insensitive).
- `--older-than <12h|7d|2w|...>` adds a minimum-age filter. For log/temp rules
  the effective threshold is the larger of the rule's `min_age_days`, the
  configured `retention.logs_days` / `retention.temp_days`, and
  `--older-than`. The newest entry in a target tree must be older than the
  threshold; individual files are never selected from inside a directory
  candidate.

## Protected set

Even a verified rule is disqualified if its target or any entry in its tree
violates the protected set. Protection is defined in code
(`src/cleanup/classify.rs`) plus `data/rules/protected.toml`.

Fixed and dynamic protections include:

- Filesystem boundaries `/`, `/home`, `/Users`, the user's `HOME`, and all XDG
  base roots (a candidate can never equal or contain them).
- Sensitive directories such as `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`,
  `~/.docker`, `~/.config/agent-sweep`, shell startup files, Git/npm/Netrc
  config and Cargo credentials.
- `agent-sweep` state: its state root, plans, reports, quarantine, logs, audit
  log and lock file.
- The user config file, the running binary's own path, and the current working
  directory (with the special case that running from an ancestor of the base
  roots, such as `HOME`, still allows planning normal cache paths).

Case-insensitive protected name patterns are checked on every file and
directory encountered during the candidate tree walk. Finding any match
disqualifies the **whole candidate** and reports the reason. Examples include
`id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`, `.env`, `.env.*`, `.git`,
`credentials*`, `auth.json`, `cookies`, `keyrings`, `secrets*`, `tokens*` and
`sessions`.

## Planning validation

For each rule path, the planner (`src/cleanup/planner.rs`):

1. Expands placeholders using the resolved environment.
2. Applies restrict-only exclusions and disabled rules/agents first; these
   always win.
3. Requires the target to be strictly inside the longest matching base root.
4. Rejects symlinks in any component from the base root to the target, and
   requires every visited component and tree entry to be owned by the current
   uid.
5. Rejects protected paths and ancestors/descendants, mount points at or below
   the target, and entries whose device differs from the target.
6. Walks the whole tree without following symlinks. Any walk error, permission
   error, unsupported file type, foreign owner, or protected name disqualifies
   the candidate.
7. Computes sizes, counts, newest mtime and a `TargetSnapshot` SHA-256 over
   sorted metadata records (relative path bytes, file type, size, mtime, inode,
   device) including the root. Only the hash is stored in the plan.
8. Enforces the age threshold; too-new targets are preserved with a reason.

Preserved and excluded paths are recorded with reasons in the plan so nothing
is silently dropped. Every candidate carries its rule id, owner, reason, source
URL, verification date, effective risk, action, selection state and snapshot
hash.

## Plan files

Plans are written under `XDG_STATE_HOME/agent-sweep/plans/<plan-id>.json` with
mode `0600` and an exclusive state lock:

```json
{
  "schema_version": 1,
  "plan": { "...": "..." },
  "checksum": "sha256 of the compact canonical plan JSON"
}
```

- Plan IDs use the local date and a zero-padded sequence:
  `YYYY-MM-DD-NNN` (sequence `001`..`999`). IDs are validated before any path
  construction; `latest` is resolved by scanning plan filenames and ignoring
  symlinks.
- Loading rejects a mismatched plan id, checksum tampering, a different
  machine/user/base-root hash, or an expired TTL as a stale plan.
- The plan TTL comes from `limits.plan_ttl_hours` (default 24, range 1..=720).
- Candidate confirmation thresholds (`confirm_plan_id_over_bytes` and
  `confirm_plan_id_over_items`) and `max_cleanup_bytes` produce plan warnings
  and are consumed by the later apply flow.

Planning changes no cleanup target. The executor (`sweep clean --apply`,
quarantine, restore) is a later phase; no deletion code exists in this build.
