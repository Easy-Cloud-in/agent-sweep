#!/usr/bin/env bash
# Bump sweep's version, update Cargo.lock, run release checks, and commit.
#
# Usage:
#   ./scripts/release.sh 1.0.1
#   ./scripts/release.sh patch
#   ./scripts/release.sh minor --push
#   ./scripts/release.sh major --allow-dirty
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/release.sh <version|major|minor|patch> [--push] [--allow-dirty]

  version      New semantic version, e.g. 1.0.1
  major|minor|patch
               Bump the current Cargo.toml version automatically
  --push       Also push the release commit to origin
  --allow-dirty
               Allow uncommitted changes (only Cargo.toml/Cargo.lock/README.md are committed)
  -h, --help   Show this help

The script refuses a dirty working tree by default, updates Cargo.toml,
Cargo.lock and the README version badge when present, runs
fmt/clippy/tests + release build, checks `sweep --version`, and creates the
commit "Release v<version>".
EOF
}

cd "$(dirname "$0")/.."

target_version=""
do_push=0
allow_dirty=0

for arg in "$@"; do
    case "$arg" in
        --push) do_push=1 ;;
        --allow-dirty) allow_dirty=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "error: unknown option: $arg" >&2; usage >&2; exit 2 ;;
        *)
            if [ -n "$target_version" ]; then
                echo "error: only one version argument is allowed" >&2
                exit 2
            fi
            target_version="$arg"
            ;;
    esac
done

if [ -z "$target_version" ]; then
    usage >&2
    exit 2
fi

if [ "$allow_dirty" -ne 1 ] && [ -n "$(git status --porcelain)" ]; then
    echo "error: working tree is not clean. Commit/stash changes first, or pass --allow-dirty." >&2
    git status --short >&2
    exit 1
fi

current=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
if ! [[ "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: could not read a valid version from Cargo.toml (found: '$current')" >&2
    exit 1
fi

case "$target_version" in
    major|minor|patch)
        IFS=. read -r major minor patch <<< "$current"
        case "$target_version" in
            major) major=$((major + 1)); minor=0; patch=0 ;;
            minor) minor=$((minor + 1)); patch=0 ;;
            patch) patch=$((patch + 1)) ;;
        esac
        new_version="${major}.${minor}.${patch}"
        ;;
    *)
        if ! [[ "$target_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "error: version must look like X.Y.Z (e.g. 1.0.1), or be major/minor/patch" >&2
            exit 2
        fi
        new_version="$target_version"
        ;;
esac

if [ "$new_version" = "$current" ]; then
    echo "error: version is already $current; nothing to bump" >&2
    exit 1
fi

echo "Bumping sweep: $current -> $new_version"

# Replace the package version line (the first top-level `version = ...` line).
sed -i "0,/^version = \"[^\"]*\"/s//version = \"${new_version}\"/" Cargo.toml
actual=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
if [ "$actual" != "$new_version" ]; then
    echo "error: failed to update Cargo.toml version (found '$actual')" >&2
    exit 1
fi

# Keep an optional README version badge in sync with Cargo.toml.
badge_updated=0
if grep -q 'version-[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*-blue\.svg' README.md; then
    sed -i -E "s/version-[0-9]+\.[0-9]+\.[0-9]+-blue\.svg/version-${new_version}-blue.svg/g" README.md
    if ! grep -q "version-${new_version}-blue.svg" README.md; then
        echo "error: failed to update README version badge" >&2
        exit 1
    fi
    badge_updated=1
    echo "Updated README version badge to ${new_version}"
else
    echo "No README version badge found; skipping badge update."
fi

# Build without --locked so Cargo.lock picks up the new package version.
echo "Updating Cargo.lock and building release..."
cargo build --release

target_dir="${CARGO_TARGET_DIR:-target}"
binary="${target_dir%/}/release/sweep"
built_version=$("$binary" --version | awk '{print $2}')
if [ "$built_version" != "$new_version" ]; then
    echo "error: built binary reports '$built_version', expected '$new_version'" >&2
    exit 1
fi

echo "Running format, clippy and tests..."
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

files=(Cargo.toml Cargo.lock)
if [ "$badge_updated" -eq 1 ]; then
    files+=(README.md)
fi
git add "${files[@]}"
git commit -m "Release v${new_version}"

branch=$(git symbolic-ref --short HEAD 2>/dev/null || true)
if [ -z "$branch" ]; then
    echo "error: detached HEAD; cannot determine branch to push" >&2
    exit 1
fi

if [ "$do_push" -eq 1 ]; then
    echo "Pushing ${branch} to origin..."
    git push origin HEAD
    echo "Pushed. GitHub Actions will run the Release workflow for v${new_version}."
else
    echo "Committed Release v${new_version}."
    echo "Push it to trigger the GitHub release:"
    echo "  git push origin ${branch}"
fi
