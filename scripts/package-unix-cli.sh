#!/usr/bin/env bash
# Stage a Unix CLI tarball for Linux arm64 or macOS (x64 / arm64).
#
# Usage:
#   bash scripts/package-unix-cli.sh --platform linux-arm64 --binary target/release/qat
#   bash scripts/package-unix-cli.sh --platform darwin-arm64 --binary target/release/qat
#   bash scripts/package-unix-cli.sh --platform darwin-x64 --binary target/release/qat
#
# Writes:
#   dist/qat-v<version>-<platform>.tar.gz
#   dist/SHA256SUMS-<platform>.txt
#   dist/SHA256SUMS.txt and dist/CHECKSUMS.txt (merged)

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VERSION=""
PLATFORM=""
BINARY=""
DIST_DIR=""

die() { printf '\npackage-unix-cli failed: %s\n' "$*" >&2; exit 1; }
info() { printf '  [i]  %s\n' "$*" >&2; }
ok() { printf '  [OK] %s\n' "$*" >&2; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --platform) PLATFORM="$2"; shift 2 ;;
        --binary) BINARY="$2"; shift 2 ;;
        --dist-dir) DIST_DIR="$2"; shift 2 ;;
        -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[ -f "$REPO_ROOT/Cargo.toml" ] || die "Not a QAT checkout: $REPO_ROOT"
CARGO_VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)"
[ -n "$VERSION" ] || VERSION="$CARGO_VERSION"
[ "$VERSION" = "$CARGO_VERSION" ] || die "Version mismatch: $VERSION vs Cargo.toml $CARGO_VERSION"

case "$PLATFORM" in
    linux-arm64) TARGET="aarch64-unknown-linux-gnu" ;;
    darwin-arm64) TARGET="aarch64-apple-darwin" ;;
    darwin-x64) TARGET="x86_64-apple-darwin" ;;
    *) die "Unsupported --platform '$PLATFORM' (linux-arm64, darwin-arm64, darwin-x64)" ;;
esac

[ -n "$BINARY" ] || BINARY="$REPO_ROOT/target/release/qat"
[ -x "$BINARY" ] || die "CLI binary not found or not executable: $BINARY"
[ -n "$DIST_DIR" ] || DIST_DIR="$REPO_ROOT/dist"
mkdir -p "$DIST_DIR"
DIST_DIR="$(cd "$DIST_DIR" && pwd)"

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$1" | awk '{print tolower($1)}'
    else
        shasum -a 256 -- "$1" | awk '{print tolower($1)}'
    fi
}

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/qat-unix-stage.XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
PAYLOAD="$STAGE/qat"
mkdir -p "$PAYLOAD"
install -m 0755 -- "$BINARY" "$PAYLOAD/qat"
for doc in LICENSE NOTICE CREDITS.md THIRD_PARTY_NOTICES.md; do
    [ -f "$REPO_ROOT/$doc" ] || die "Required release document is missing: $doc"
    install -m 0644 -- "$REPO_ROOT/$doc" "$PAYLOAD/$doc"
done
if [ -f "$REPO_ROOT/README.md" ]; then
    install -m 0644 -- "$REPO_ROOT/README.md" "$PAYLOAD/README.md"
fi

BUILT_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
COMMIT=""
if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse HEAD >/dev/null 2>&1; then
    COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
fi
if [ -n "$COMMIT" ]; then SOURCE_COMMIT_JSON="\"$COMMIT\""; else SOURCE_COMMIT_JSON="null"; fi

FILES_LIST="$STAGE/payload-files.txt"
( cd "$PAYLOAD" && find . -type f | sed 's|^\./||' | LC_ALL=C sort ) > "$FILES_LIST"

{
    printf '{\n'
    printf '  "schema": "qat.release-manifest.v1",\n'
    printf '  "name": "QAT",\n'
    printf '  "version": "%s",\n' "$VERSION"
    printf '  "platform": "%s",\n' "$PLATFORM"
    printf '  "target": "%s",\n' "$TARGET"
    printf '  "artifact": "qat-v%s-%s.tar.gz",\n' "$VERSION" "$PLATFORM"
    printf '  "entrypoints": {"cli": "qat"},\n'
    printf '  "built_utc": "%s",\n' "$BUILT_UTC"
    printf '  "source_commit": %s,\n' "$SOURCE_COMMIT_JSON"
    printf '  "files": [\n'
    first=1
    while IFS= read -r rel; do
        size="$(wc -c <"$PAYLOAD/$rel" | tr -d ' ')"
        hash="$(hash_file "$PAYLOAD/$rel")"
        if [ "$first" -eq 1 ]; then first=0; else printf ',\n'; fi
        printf '    {"path": "%s", "size": %s, "sha256": "%s"}' "$rel" "$size" "$hash"
    done < "$FILES_LIST"
    printf '\n  ],\n'
    printf '  "notes": ["CLI-only Unix artifact. The Flutter HUD is Windows-only."]\n'
    printf '}\n'
} > "$PAYLOAD/manifest.json"

(
    cd "$PAYLOAD"
    find . -type f ! -name SHA256SUMS.txt | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r rel; do
        printf '%s  %s\n' "$(hash_file "$rel")" "$rel"
    done
) > "$PAYLOAD/SHA256SUMS.txt"

ASSET="qat-v${VERSION}-${PLATFORM}.tar.gz"
TAR_PATH="$DIST_DIR/$ASSET"
tar -C "$STAGE" -czf "$TAR_PATH" qat
ASSET_HASH="$(hash_file "$TAR_PATH")"
printf '%s  %s\n' "$ASSET_HASH" "$ASSET" > "$DIST_DIR/SHA256SUMS-${PLATFORM}.txt"

python3 - "$DIST_DIR" "$ASSET" "$ASSET_HASH" <<'PY'
import pathlib, sys
dist = pathlib.Path(sys.argv[1])
asset, digest = sys.argv[2], sys.argv[3]
entries = {}
for name in ("SHA256SUMS.txt", "CHECKSUMS.txt"):
    path = dist / name
    if not path.is_file():
        continue
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            entries[parts[-1].lstrip("*")] = parts[0].lower()
entries[asset] = digest
text = "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))
(dist / "SHA256SUMS.txt").write_text(text, encoding="utf-8")
(dist / "CHECKSUMS.txt").write_text(text, encoding="utf-8")
PY

ok "$ASSET ($ASSET_HASH)"
info "Wrote $DIST_DIR/SHA256SUMS.txt and $DIST_DIR/CHECKSUMS.txt"
