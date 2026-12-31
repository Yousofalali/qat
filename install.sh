#!/usr/bin/env bash
# QAT Unix installer (Linux x64/arm64 and macOS x64/arm64 release tarballs).
#
# Downloads qat-v<version>-<platform>.tar.gz and CHECKSUMS.txt (or SHA256SUMS.txt)
# from the GitHub release, verifies the archive digest and the in-archive
# SHA256SUMS.txt, then installs to ~/.local/qat (or /opt/qat when run as root)
# and links `qat`.
#
# One-line install (Linux / macOS):
#   curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
#
# High-assurance path: download the script, inspect it, then run `bash install.sh`.
# Every verification failure aborts before the existing installation is touched.
#
# Usage:
#   bash install.sh [options]
#   curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
#
# Options:
#   --version <x.y.z>       Release to install (default: latest published release)
#   --local-archive <tar.gz> Install from a locally built release tarball
#   --checksum-file <path>  CHECKSUMS.txt or SHA256SUMS.txt covering the archive
#   --sha256 <hex>          Expected SHA-256 of the archive (overrides checksum file)
#   --prefix <dir>          Install directory (default: ~/.local/qat; /opt/qat needs root)
#   --bin-dir <dir>         Where to create the `qat` symlink (default: ~/.local/bin,
#                           or /usr/local/bin when --prefix is /opt/qat)
#   --no-path               Do not create the symlink or print PATH guidance
#   --add-path              If ~/.local/bin is not on PATH, add a managed block to ~/.profile
#   --no-doctor             Do not run `qat doctor` after installing
#   --require-doctor        Treat a non-zero `qat doctor` exit as a failure
#   -h, --help              Show this help
#
# Notes:
#   * Linux ships the CLI only. There is no Linux HUD build in this release.
#   * zword is bundled when the release includes it; otherwise decompilation
#     remains available after installing zword separately (see the docs).
#   * `qat doctor` reports a required-check failure when the Rust wasm32-wasip2
#     target is missing; installation still succeeds unless --require-doctor.

set -euo pipefail
umask 022

REPO="Yousofalali/qat"
RELEASE_BASE="https://github.com/${REPO}/releases/download"
LATEST_API="https://api.github.com/repos/${REPO}/releases/latest"
MANIFEST_SCHEMA="qat.release-manifest.v1"
PLATFORM=""
ASSET_PREFIX="qat-v"

VERSION="latest"
LOCAL_ARCHIVE=""
CHECKSUM_FILE=""
SHA256=""
PREFIX=""
BIN_DIR=""
NO_PATH=0
ADD_PATH=0
NO_DOCTOR=0
REQUIRE_DOCTOR=0

TMP_ROOT=""
EXTRACT_DIR=""
ROOT=""

info() { printf '  [i]  %s\n' "$*" >&2; }
ok()   { printf '  [OK] %s\n' "$*" >&2; }
warn() { printf '  [!]  %s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*" >&2; }
die()  { printf '\ninstall failed: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
QAT Unix installer (Linux x64/arm64 and macOS x64/arm64).

Usage:
  bash install.sh [options]
  curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash

Options:
  --version <x.y.z>       Release to install (default: latest published release)
  --local-archive <tar.gz> Install from a locally built release tarball
  --checksum-file <path>  CHECKSUMS.txt or SHA256SUMS.txt covering the archive
  --sha256 <hex>          Expected SHA-256 of the archive (overrides checksum file)
  --prefix <dir>          Install directory (default: ~/.local/qat; /opt/qat needs root)
  --bin-dir <dir>         Where to create the `qat` symlink (default: ~/.local/bin,
                          or /usr/local/bin when --prefix is /opt/qat)
  --no-path               Do not create the symlink or print PATH guidance
  --add-path              If ~/.local/bin is not on PATH, add a managed block to ~/.profile
  --no-doctor             Do not run `qat doctor` after installing
  --require-doctor        Treat a non-zero `qat doctor` exit as a failure
  -h, --help              Show this help
EOF
}

cleanup() {
    if [ -n "$TMP_ROOT" ] && [ -d "$TMP_ROOT" ]; then
        rm -rf -- "$TMP_ROOT"
    fi
}
trap cleanup EXIT

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

# Print the lower-case SHA-256 of one file.
get_sha256() {
    local file="$1" out=""
    if command -v sha256sum >/dev/null 2>&1; then
        out="$(sha256sum -- "$file" | awk '{print tolower($1)}')" || return 1
    elif command -v shasum >/dev/null 2>&1; then
        out="$(shasum -a 256 -- "$file" | awk '{print tolower($1)}')" || return 1
    else
        die "Neither sha256sum nor shasum is available; cannot verify downloads."
    fi
    [ -n "$out" ] || return 1
    printf '%s\n' "$out"
}

# Look up "ASSET" in a sha256sum-compatible file. Exits 1 if absent.
lookup_hash() {
    local sums="$1" asset="$2" hash=""
    [ -f "$sums" ] || return 1
    hash="$(awk -v asset="$asset" '
        {
            h = tolower($1); n = $2; sub(/^\*/, "", n);
            if (n == asset) { print h; found = 1; exit }
        }
        END { if (!found) exit 1 }
    ' "$sums")" || return 1
    [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$hash"
}

# Resolve the tag_name of the latest GitHub release and print "x.y.z".
resolve_latest_version() {
    local json tag
    json="$(curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
        -H 'Accept: application/vnd.github+json' -H 'User-Agent: qat-installer/1.0' \
        "$LATEST_API")" || die "Could not resolve the latest QAT release from $LATEST_API. Pass --version <x.y.z> or --local-archive <tar.gz>."
    tag="$(printf '%s\n' "$json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    [ -n "$tag" ] || die "Latest release JSON did not contain a tag_name; pass --version <x.y.z>."
    tag="${tag#v}"
    [[ "$tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || die "Latest release tag '$tag' is not a recognised QAT version; pass --version explicitly."
    printf '%s\n' "$tag"
}

download() {
    local url="$1" out="$2"
    curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 --proto '=https' \
        -H 'User-Agent: qat-installer/1.0' -o "$out" "$url" \
        || die "Download failed: $url"
    [ -s "$out" ] || die "Download produced an empty file: $url"
}

download_optional() {
    local url="$1" out="$2"
    curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 --proto '=https' \
        -H 'User-Agent: qat-installer/1.0' -o "$out" "$url" >/dev/null 2>&1 || return 1
    [ -s "$out" ]
}

detect_platform() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}-${arch}" in
        Linux-x86_64|Linux-amd64) PLATFORM="linux-x64" ;;
        Linux-aarch64|Linux-arm64) PLATFORM="linux-arm64" ;;
        Darwin-x86_64) PLATFORM="darwin-x64" ;;
        Darwin-arm64|Darwin-aarch64) PLATFORM="darwin-arm64" ;;
        *) die "Unsupported platform ${os}/${arch}. QAT install.sh supports Linux x64/arm64 and macOS x64/arm64. On Windows use install.ps1." ;;
    esac
}

download_release_sums() {
    local base_url="$1" dest_dir="$2"
    if download_optional "$base_url/CHECKSUMS.txt" "$dest_dir/CHECKSUMS.txt"; then
        printf '%s\n' "$dest_dir/CHECKSUMS.txt"
        return 0
    fi
    if download_optional "$base_url/SHA256SUMS.txt" "$dest_dir/SHA256SUMS.txt"; then
        printf '%s\n' "$dest_dir/SHA256SUMS.txt"
        return 0
    fi
    return 1
}

# Verify the SHA256SUMS.txt embedded in the archive (covers the manifest too).
verify_inner_sums() {
    local root="$1"
    [ -f "$root/SHA256SUMS.txt" ] || die "Archive is missing SHA256SUMS.txt; refusing to install."
    if command -v sha256sum >/dev/null 2>&1; then
        ( cd "$root" && sha256sum -c SHA256SUMS.txt >/dev/null ) \
            || die "In-archive SHA256SUMS.txt verification failed."
    else
        local line hash name actual
        while IFS= read -r line || [ -n "$line" ]; do
            [ -n "$line" ] || continue
            read -r hash name <<<"$line"
            name="${name#\*}"
            [ -n "$name" ] || die "Malformed line in archive SHA256SUMS.txt."
            actual="$(get_sha256 "$root/$name")" || die "Cannot hash $name from the archive."
            [ "$actual" = "${hash,,}" ] || die "In-archive SHA256SUMS.txt mismatch for $name."
        done < "$root/SHA256SUMS.txt"
    fi
}

manifest_field() {
    local file="$1" key="$2"
    sed -n "s/^[[:space:]]*\"$key\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$file" | head -n 1
}

# --- argument parsing --------------------------------------------------------
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)        [ "$#" -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
        --version=*)      VERSION="${1#*=}"; shift ;;
        --local-archive)  [ "$#" -ge 2 ] || die "--local-archive needs a value"; LOCAL_ARCHIVE="$2"; shift 2 ;;
        --local-archive=*) LOCAL_ARCHIVE="${1#*=}"; shift ;;
        --checksum-file)  [ "$#" -ge 2 ] || die "--checksum-file needs a value"; CHECKSUM_FILE="$2"; shift 2 ;;
        --checksum-file=*) CHECKSUM_FILE="${1#*=}"; shift ;;
        --sha256)         [ "$#" -ge 2 ] || die "--sha256 needs a value"; SHA256="$2"; shift 2 ;;
        --sha256=*)       SHA256="${1#*=}"; shift ;;
        --prefix)         [ "$#" -ge 2 ] || die "--prefix needs a value"; PREFIX="$2"; shift 2 ;;
        --prefix=*)       PREFIX="${1#*=}"; shift ;;
        --bin-dir)        [ "$#" -ge 2 ] || die "--bin-dir needs a value"; BIN_DIR="$2"; shift 2 ;;
        --bin-dir=*)      BIN_DIR="${1#*=}"; shift ;;
        --no-path)        NO_PATH=1; shift ;;
        --add-path)       ADD_PATH=1; shift ;;
        --no-doctor)      NO_DOCTOR=1; shift ;;
        --require-doctor) REQUIRE_DOCTOR=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) die "Unknown option: $1 (try --help)" ;;
    esac
done

[ "$NO_DOCTOR" -eq 0 ] || [ "$REQUIRE_DOCTOR" -eq 0 ] || die "--no-doctor and --require-doctor cannot be combined."
[ "$NO_PATH" -eq 0 ] || [ "$ADD_PATH" -eq 0 ] || die "--no-path and --add-path cannot be combined."
if [ -n "$SHA256" ]; then
    SHA256="$(printf '%s' "$SHA256" | tr '[:upper:]' '[:lower:]')"
    [[ "$SHA256" =~ ^[0-9a-f]{64}$ ]] || die "--sha256 must be exactly 64 hexadecimal characters."
fi
[ -z "$SHA256" ] || [ -z "$CHECKSUM_FILE" ] || die "Pass either --sha256 or --checksum-file, not both."

for cmd in curl tar grep sed awk head tr uname; do need_cmd "$cmd"; done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die "Neither sha256sum nor shasum is available; cannot verify downloads."
fi
detect_platform

if [ "$VERSION" != "latest" ]; then
    [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] \
        || die "Invalid --version '$VERSION'; expected a semantic version such as 1.0.0."
fi

# --- decide install location -------------------------------------------------
if [ -z "$PREFIX" ]; then
    PREFIX="${HOME}/.local/qat"
fi
case "$PREFIX" in
    /*) ;;
    *) die "--prefix must be an absolute path (got '$PREFIX')." ;;
esac
while [ "$PREFIX" != "/" ] && [ "${PREFIX%/}" != "$PREFIX" ]; do PREFIX="${PREFIX%/}"; done
[ "$PREFIX" != "/" ] || die "Refusing to install into /."
if [ -e "$PREFIX" ] && [ ! -d "$PREFIX" ]; then
    die "$PREFIX exists and is not a directory."
fi

# --- obtain and verify the archive -------------------------------------------
IS_LOCAL=0
if [ -n "$LOCAL_ARCHIVE" ]; then IS_LOCAL=1; fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/qat-install.XXXXXX")"
EXTRACT_DIR="$TMP_ROOT/extract"
mkdir -p "$EXTRACT_DIR"

EXPECTED_HASH=""
SUMS_LABEL=""
ARCHIVE=""
ASSET=""
RESOLVED_VERSION=""

if [ "$IS_LOCAL" -eq 1 ]; then
    step "Preparing local archive"
    [ -f "$LOCAL_ARCHIVE" ] || die "Local archive not found: $LOCAL_ARCHIVE"
    ARCHIVE="$LOCAL_ARCHIVE"
    ASSET="$(basename -- "$ARCHIVE")"
    case "$ASSET" in
        *.tar.gz|*.tgz) ;;
        *) die "--local-archive must be a .tar.gz release tarball: $ARCHIVE" ;;
    esac
    [ "$VERSION" = "latest" ] || RESOLVED_VERSION="$VERSION"
    info "Archive: $ARCHIVE"
    info "Asset:   $ASSET"

    if [ -n "$SHA256" ]; then
        EXPECTED_HASH="$SHA256"
        SUMS_LABEL="--sha256 argument"
    else
        CANDIDATES=()
        if [ -n "$CHECKSUM_FILE" ]; then
            [ -f "$CHECKSUM_FILE" ] || die "Checksum file not found: $CHECKSUM_FILE"
            CANDIDATES+=("$CHECKSUM_FILE")
        else
            archive_dir="$(dirname -- "$ARCHIVE")"
            for candidate in "$archive_dir/CHECKSUMS.txt" "$archive_dir/SHA256SUMS.txt" "$archive_dir/SHA256SUMS-${PLATFORM}.txt" "$archive_dir/SHA256SUMS-linux-x64.txt"; do
                [ -f "$candidate" ] && CANDIDATES+=("$candidate")
            done
        fi
        [ "${#CANDIDATES[@]}" -gt 0 ] || die "No checksum source found for $ASSET. Put the published CHECKSUMS.txt or SHA256SUMS.txt next to the archive, or pass --checksum-file <path> / --sha256 <64 hex>. Refusing to install an unverified archive."
        for candidate in "${CANDIDATES[@]}"; do
            if EXPECTED_HASH="$(lookup_hash "$candidate" "$ASSET")"; then
                SUMS_LABEL="$candidate"
                break
            fi
            EXPECTED_HASH=""
        done
        [ -n "$EXPECTED_HASH" ] || die "No SHA-256 entry for '$ASSET' in: ${CANDIDATES[*]}. Pass the SHA256SUMS.txt from the same release with --checksum-file, or --sha256."
    fi
else
    step "Resolving release"
    if [ "$VERSION" = "latest" ]; then
        info "Resolving the latest published release through the GitHub API ..."
        RESOLVED_VERSION="$(resolve_latest_version)"
    else
        RESOLVED_VERSION="$VERSION"
    fi
    ASSET="${ASSET_PREFIX}${RESOLVED_VERSION}-${PLATFORM}.tar.gz"
    BASE_URL="${RELEASE_BASE}/v${RESOLVED_VERSION}"
    ARCHIVE="$TMP_ROOT/$ASSET"
    info "Release: v${RESOLVED_VERSION}"
    info "Asset:   $ASSET"

    step "Downloading $ASSET"
    download "$BASE_URL/$ASSET" "$ARCHIVE"
    ok "Downloaded $(wc -c <"$ARCHIVE" | tr -d ' ') bytes"

    if [ -n "$SHA256" ]; then
        EXPECTED_HASH="$SHA256"
        SUMS_LABEL="--sha256 argument"
    else
        SUMS_PATH="$(download_release_sums "$BASE_URL" "$TMP_ROOT")" \
            || die "Could not download CHECKSUMS.txt or SHA256SUMS.txt from $BASE_URL; refusing to install an unverified archive."
        EXPECTED_HASH="$(lookup_hash "$SUMS_PATH" "$ASSET")" \
            || die "$(basename -- "$SUMS_PATH") from the release does not list '$ASSET'; refusing to install an unverified archive. Pass --sha256 explicitly if you pinned the digest out of band."
        SUMS_LABEL="release $(basename -- "$SUMS_PATH")"
    fi
fi

step "Verifying archive SHA-256"
ACTUAL_HASH="$(get_sha256 "$ARCHIVE")" || die "Could not compute the SHA-256 of $ARCHIVE."
if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
    die "SHA-256 mismatch for $ASSET.
  expected ($SUMS_LABEL): $EXPECTED_HASH
  actual:                $ACTUAL_HASH
The archive was NOT extracted and the existing installation was NOT changed."
fi
ok "SHA-256 matches ($SUMS_LABEL): $ACTUAL_HASH"

step "Extracting and verifying the archive manifest"
tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR" || die "Could not extract $ASSET."
if [ -f "$EXTRACT_DIR/qat/qat" ]; then
    ROOT="$EXTRACT_DIR/qat"
elif [ -f "$EXTRACT_DIR/qat" ]; then
    ROOT="$EXTRACT_DIR"
else
    die "Unexpected archive layout: qat/qat was not found at the archive root."
fi

[ -f "$ROOT/manifest.json" ] || die "Archive does not contain manifest.json; refusing to install an unverifiable tree."
grep -q "\"schema\"[[:space:]]*:[[:space:]]*\"$MANIFEST_SCHEMA\"" "$ROOT/manifest.json" \
    || die "Unsupported manifest schema (expected $MANIFEST_SCHEMA)."
MANIFEST_PLATFORM="$(manifest_field "$ROOT/manifest.json" platform)"
[ -n "$MANIFEST_PLATFORM" ] || die "Archive manifest has no platform."
if [ "$IS_LOCAL" -eq 1 ]; then
    PLATFORM="$MANIFEST_PLATFORM"
else
    [ "$MANIFEST_PLATFORM" = "$PLATFORM" ] || die "Archive is not a $PLATFORM package (manifest says $MANIFEST_PLATFORM)."
fi

MANIFEST_VERSION="$(manifest_field "$ROOT/manifest.json" version)"
[ -n "$MANIFEST_VERSION" ] || die "Archive manifest has no version."
[[ "$MANIFEST_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] \
    || die "Archive manifest version '$MANIFEST_VERSION' is not valid."
if [ -n "$RESOLVED_VERSION" ] && [ "$RESOLVED_VERSION" != "$MANIFEST_VERSION" ]; then
    die "Version mismatch: requested $RESOLVED_VERSION but the archive manifest says $MANIFEST_VERSION."
fi
RESOLVED_VERSION="$MANIFEST_VERSION"

verify_inner_sums "$ROOT"

for required in qat LICENSE NOTICE CREDITS.md THIRD_PARTY_NOTICES.md manifest.json SHA256SUMS.txt; do
    [ -e "$ROOT/$required" ] || die "Required payload item is missing from the archive: $required"
done
[ -f "$ROOT/qat" ] || die "Required payload item is missing from the archive: qat"
ok "Manifest and in-archive checksums verified (version $RESOLVED_VERSION, platform $PLATFORM)"

# --- install -----------------------------------------------------------------
step "Installing to $PREFIX"
PREFIX_PARENT="$(dirname -- "$PREFIX")"
mkdir -p -- "$PREFIX_PARENT" 2>/dev/null \
    || die "Cannot create $PREFIX_PARENT. For /opt/qat run with sudo, or use the default --prefix \"\$HOME/.local/qat\"."
STAGE="$(mktemp -d "$PREFIX_PARENT/.qat-stage.XXXXXX")" \
    || die "Cannot create a staging directory in $PREFIX_PARENT (permission denied?)."
if ! cp -a "$ROOT/." "$STAGE/"; then
    rm -rf -- "$STAGE"
    die "Could not copy the verified files into $STAGE."
fi

BACKUP=""
HAD_EXISTING=0
if [ -e "$PREFIX" ]; then
    HAD_EXISTING=1
    BACKUP="${PREFIX}.qat-old.$$"
    if ! mv -- "$PREFIX" "$BACKUP"; then
        rm -rf -- "$STAGE"
        die "Could not move the existing installation ($PREFIX) aside. Close running QAT processes and retry."
    fi
fi
if ! mv -- "$STAGE" "$PREFIX"; then
    if [ -n "$BACKUP" ] && [ -e "$BACKUP" ] && [ ! -e "$PREFIX" ]; then
        mv -- "$BACKUP" "$PREFIX" || warn "Could not restore the previous installation from $BACKUP."
    fi
    rm -rf -- "$STAGE"
    die "Could not move the new installation into $PREFIX."
fi
if [ -n "$BACKUP" ]; then
    if ! rm -rf -- "$BACKUP"; then
        warn "The new version is installed, but the old tree could not be removed: $BACKUP"
    fi
fi

chmod 755 "$PREFIX/qat"
if [ -f "$PREFIX/tools/zword" ]; then chmod 755 "$PREFIX/tools/zword"; fi
[ -x "$PREFIX/qat" ] || die "Installation finished but $PREFIX/qat is not executable."
if [ "$HAD_EXISTING" -eq 1 ]; then
    ok "Installed QAT $RESOLVED_VERSION (upgraded an existing installation)"
else
    ok "Installed QAT $RESOLVED_VERSION"
fi

# --- symlink and PATH guidance -----------------------------------------------
if [ "$NO_PATH" -eq 1 ]; then
    info "Symlink and PATH were not modified (--no-path)."
    info "Run QAT with: $PREFIX/qat"
else
    if [ -z "$BIN_DIR" ]; then
        if [ "$PREFIX" = "/opt/qat" ]; then
            BIN_DIR="/usr/local/bin"
        else
            BIN_DIR="${HOME}/.local/bin"
        fi
    fi
    case "$BIN_DIR" in
        /*) ;;
        *) die "--bin-dir must be an absolute path (got '$BIN_DIR')." ;;
    esac
    mkdir -p -- "$BIN_DIR" 2>/dev/null \
        || die "Cannot create $BIN_DIR. Run with sudo for a system-wide symlink, or pass --bin-dir <writable dir> / --no-path."
    LINK="$BIN_DIR/qat"
    if [ -L "$LINK" ]; then
        ln -sfn -- "$PREFIX/qat" "$LINK" || die "Could not update symlink $LINK."
        ok "Updated symlink $LINK -> $PREFIX/qat"
    elif [ -e "$LINK" ]; then
        die "$LINK exists and is not a symlink; refusing to overwrite it. Remove it, or pass --no-path / --bin-dir <dir>."
    else
        ln -s -- "$PREFIX/qat" "$LINK" || die "Could not create symlink $LINK."
        ok "Linked $LINK -> $PREFIX/qat"
    fi

    case ":${PATH}:" in
        *":${BIN_DIR}:"*) ON_PATH=1 ;;
        *) ON_PATH=0 ;;
    esac
    if [ "$ON_PATH" -eq 0 ]; then
        if [ "$ADD_PATH" -eq 1 ] && [ "$BIN_DIR" = "${HOME}/.local/bin" ]; then
            PROFILE="${HOME}/.profile"
            if ! grep -q '# >>> qat installer >>>' "$PROFILE" 2>/dev/null; then
                {
                    printf '\n# >>> qat installer >>>\n'
                    printf 'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac\n'
                    printf '# <<< qat installer <<<\n'
                } >> "$PROFILE" || die "Could not append the PATH block to $PROFILE."
                info "Added ~/.local/bin to PATH in $PROFILE (open a new login shell or source it)."
            else
                info "$PROFILE already contains the QAT PATH block."
            fi
        else
            info "Add $BIN_DIR to your PATH: export PATH=\"$BIN_DIR:\$PATH\"  (or rerun with --add-path to update ~/.profile)"
        fi
    fi
    hash -r 2>/dev/null || true
fi

# --- doctor ------------------------------------------------------------------
if [ "$NO_DOCTOR" -eq 1 ]; then
    info "Skipped \`qat doctor\` (--no-doctor)."
else
    step "Running qat doctor"
    if "$PREFIX/qat" doctor; then
        ok "qat doctor passed its required checks."
    else
        doctor_rc=$?
        if [ "$REQUIRE_DOCTOR" -eq 1 ]; then
            die "qat doctor exited with code $doctor_rc; --require-doctor was requested."
        fi
        warn "qat doctor exited with code $doctor_rc. The installation is in place, but review the report above. The doctor requires the Rust wasm32-wasip2 target for a green result; see docs/INSTALL.md."
    fi
fi

printf '\nQAT %s is installed.\n' "$RESOLVED_VERSION" >&2
printf '  CLI:    %s/qat\n' "$PREFIX" >&2
printf '  Verify: %s/qat doctor\n' "$PREFIX" >&2
if [ "$NO_PATH" -eq 0 ]; then
    printf '  New shell: hash -r; qat doctor\n' >&2
fi
printf '\n' >&2
exit 0
