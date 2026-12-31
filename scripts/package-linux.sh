#!/usr/bin/env bash
# Stage and package the Linux x64 QAT CLI release on a Linux host.
#
# This script does NOT build the Rust binary; build it first with:
#   cargo build --release -p qat-cli --locked
#
# Artifacts (in --dist-dir, default <repo>/dist):
#   qat-v<version>-linux-x64.tar.gz        top-level qat/ (install.sh consumes this)
#   qat_<debversion>_amd64.deb             /usr/lib/qat + /usr/bin/qat symlink
#   qat-v<version>-linux-x64.AppImage      when appimagetool is available (otherwise skipped)
#   SHA256SUMS-linux-x64.txt               checksums for the Linux artifacts
#   SHA256SUMS.txt                         merged, all-platform checksums in dist
# plus the staged tree dist/linux/qat/ and the AppDir recipe dist/linux/qat.AppDir/.
#
# Usage:
#   bash scripts/package-linux.sh [options]
# Options:
#   --version <x.y.z>       Release version (default: Cargo.toml; must match Cargo.toml)
#   --dist-dir <dir>        Output directory (default: <repo>/dist)
#   --binary <path>         CLI binary (default: <repo>/target/release/qat)
#   --zword-dir <dir>       Directory from fetch-zword-linux.sh (zword + license + notices)
#   --appimage-tool <path>  appimagetool binary/AppImage (also $APPIMAGETOOL or PATH)
#   --no-deb                Do not build the .deb
#   --no-appimage           Do not build the AppDir or AppImage
#   --glibc-floor <ver>     Minimum glibc recorded in Depends (default: 2.35)
#   -h, --help
#
# The Linux package is CLI-only: no Flutter HUD is built or shipped for Linux, and
# no Linux eBPF/Ring-0 execution is claimed. See docs/RELEASE.md.

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_URL="https://github.com/Yousofalali/qat"

VERSION=""
DIST_DIR=""
BINARY=""
ZWORD_DIR=""
APPIMAGE_TOOL="${APPIMAGETOOL:-}"
BUILD_DEB=1
BUILD_APPIMAGE=1
GLIBC_FLOOR="${QAT_LINUX_GLIBC_FLOOR:-2.35}"

info() { printf '  [i]  %s\n' "$*" >&2; }
ok()   { printf '  [OK] %s\n' "$*" >&2; }
warn() { printf '  [!]  %s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*" >&2; }
die()  { printf '\npackage-linux failed: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//'; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)        [ "$#" -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
        --version=*)      VERSION="${1#*=}"; shift ;;
        --dist-dir)       [ "$#" -ge 2 ] || die "--dist-dir needs a value"; DIST_DIR="$2"; shift 2 ;;
        --dist-dir=*)     DIST_DIR="${1#*=}"; shift ;;
        --binary)         [ "$#" -ge 2 ] || die "--binary needs a value"; BINARY="$2"; shift 2 ;;
        --binary=*)       BINARY="${1#*=}"; shift ;;
        --zword-dir)      [ "$#" -ge 2 ] || die "--zword-dir needs a value"; ZWORD_DIR="$2"; shift 2 ;;
        --zword-dir=*)    ZWORD_DIR="${1#*=}"; shift ;;
        --appimage-tool)  [ "$#" -ge 2 ] || die "--appimage-tool needs a value"; APPIMAGE_TOOL="$2"; shift 2 ;;
        --appimage-tool=*) APPIMAGE_TOOL="${1#*=}"; shift ;;
        --glibc-floor)    [ "$#" -ge 2 ] || die "--glibc-floor needs a value"; GLIBC_FLOOR="$2"; shift 2 ;;
        --glibc-floor=*)  GLIBC_FLOOR="${1#*=}"; shift ;;
        --no-deb)         BUILD_DEB=0; shift ;;
        --no-appimage)    BUILD_APPIMAGE=0; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) die "Unknown option: $1 (try --help)" ;;
    esac
done

for cmd in tar gzip sha256sum find sort awk sed grep wc tr du basename dirname cp install mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done

[ -f "$REPO_ROOT/Cargo.toml" ] || die "Not a QAT checkout: $REPO_ROOT"
CARGO_VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)"
[ -n "$CARGO_VERSION" ] || die "Could not read the workspace version from Cargo.toml."
if [ -z "$VERSION" ]; then VERSION="$CARGO_VERSION"; fi
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || die "Invalid --version '$VERSION'."
[ "$VERSION" = "$CARGO_VERSION" ] || die "Version mismatch: --version $VERSION does not match Cargo.toml ($CARGO_VERSION)."

if [ -z "$BINARY" ]; then BINARY="$REPO_ROOT/target/release/qat"; fi
if [ -z "$DIST_DIR" ]; then DIST_DIR="$REPO_ROOT/dist"; fi
mkdir -p "$DIST_DIR" || die "Cannot create dist dir: $DIST_DIR"
DIST_DIR="$(cd "$DIST_DIR" && pwd)"
WORK="$DIST_DIR/linux"
mkdir -p "$WORK"

info "Version: $VERSION"
info "Repo:    $REPO_ROOT"
info "Dist:    $DIST_DIR"

STAGE=""
DEB_ROOT=""
APPDIR_STAGE=""
cleanup() {
    [ -n "$STAGE" ] && [ -d "$STAGE" ] && rm -rf -- "$STAGE"
    [ -n "$DEB_ROOT" ] && [ -d "$DEB_ROOT" ] && rm -rf -- "$DEB_ROOT"
    [ -n "$APPDIR_STAGE" ] && [ -d "$APPDIR_STAGE" ] && rm -rf -- "$APPDIR_STAGE"
    # Do not let the last short-circuit test in an EXIT trap become the
    # script's exit status after a successful package run.
    return 0
}
trap cleanup EXIT

# ---- inputs ----------------------------------------------------------------
[ -f "$BINARY" ] || die "Linux CLI binary not found: $BINARY (run: cargo build --release -p qat-cli --locked)"
[ -x "$BINARY" ] || die "$BINARY is not executable. Build it on Linux (the CI linux-x64 job does this)."
BINARY="$(cd "$(dirname "$BINARY")" && pwd)/$(basename "$BINARY")"

for doc in LICENSE NOTICE CREDITS.md THIRD_PARTY_NOTICES.md; do
    [ -f "$REPO_ROOT/$doc" ] || die "Required release document is missing: $doc"
done

# ---- stage the tree --------------------------------------------------------
STAGE="$WORK/.qat-stage.$$"
mkdir -p "$STAGE"
step "Staging qat/ (Linux CLI)"
install -m 0755 -- "$BINARY" "$STAGE/qat"
ok "qat (CLI binary, $(wc -c <"$STAGE/qat" | tr -d ' ') bytes)"

NOTICE_GAPS=()
ZWORD_BUNDLED=0
ZW_VERSION=""
ZW_TAG=""
ZW_TAG_COMMIT=""
ZW_ARCHIVE_SHA=""
ZW_ARCHIVE_URL=""
if [ -n "$ZWORD_DIR" ] && [ -f "$ZWORD_DIR/zword" ]; then
    [ -f "$ZWORD_DIR/zword.LICENSE" ] || die "$ZWORD_DIR/zword.LICENSE is missing; refusing to bundle zword without its licence."
    mkdir -p "$STAGE/tools"
    install -m 0755 -- "$ZWORD_DIR/zword" "$STAGE/tools/zword"
    install -m 0644 -- "$ZWORD_DIR/zword.LICENSE" "$STAGE/tools/zword.LICENSE"
    for extra in zword.THIRD-PARTY-NOTICES.txt zword.PROVENANCE.txt zword.sha256; do
        if [ -f "$ZWORD_DIR/$extra" ]; then install -m 0644 -- "$ZWORD_DIR/$extra" "$STAGE/tools/$extra"; fi
    done
    ZWORD_BUNDLED=1
    PROV="$ZWORD_DIR/zword.PROVENANCE.txt"
    kv_get() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | head -n 1 || true; }
    ZW_VERSION="$(kv_get "$PROV" version)"
    ZW_TAG="$(kv_get "$PROV" tag)"
    ZW_TAG_COMMIT="$(kv_get "$PROV" tag_commit)"
    ZW_ARCHIVE_SHA="$(kv_get "$PROV" archive_sha256)"
    ZW_ARCHIVE_URL="$(kv_get "$PROV" archive_url)"
    ok "tools/zword (v${ZW_VERSION:-unknown}, upstream release asset) + license"
    if [ ! -f "$ZWORD_DIR/zword.THIRD-PARTY-NOTICES.txt" ]; then
        warn "zword.THIRD-PARTY-NOTICES.txt is absent; zword's dependency notices are not bundled."
        NOTICE_GAPS+=("zword third-party dependency notice (tools/zword.THIRD-PARTY-NOTICES.txt) is not bundled")
    fi
else
    warn "No Linux zword binary supplied (--zword-dir). Packaging without zword; decompilation needs zword installed separately (set QAT_ZWORD_BIN or put zword on PATH)."
    NOTICE_GAPS+=("zword is not bundled in this Linux artifact (asset unavailable at package time)")
fi

for doc in LICENSE NOTICE CREDITS.md THIRD_PARTY_NOTICES.md; do
    install -m 0644 -- "$REPO_ROOT/$doc" "$STAGE/$doc"
done
ok "LICENSE, NOTICE, CREDITS.md, THIRD_PARTY_NOTICES.md"
if [ -f "$REPO_ROOT/README.md" ]; then
    install -m 0644 -- "$REPO_ROOT/README.md" "$STAGE/README.md"
    ok "README.md"
fi
if [ -d "$REPO_ROOT/packaging/notices" ]; then
    EXTRA_COUNT=0
    while IFS= read -r -d '' extra; do
        rel="${extra#"$REPO_ROOT/packaging/notices/"}"
        [ "$(basename "$rel")" = "README.md" ] && continue
        mkdir -p "$STAGE/licenses/$(dirname "$rel")"
        install -m 0644 -- "$extra" "$STAGE/licenses/$rel"
        EXTRA_COUNT=$((EXTRA_COUNT + 1))
    done < <(find "$REPO_ROOT/packaging/notices" -type f -print0)
    if [ "$EXTRA_COUNT" -gt 0 ]; then ok "licenses/ ($EXTRA_COUNT extra notice file(s) from packaging/notices)"; fi
fi
if [ ! -f "$STAGE/licenses/onnxruntime-ThirdPartyNotices.txt" ]; then
    NOTICE_GAPS+=("ONNX Runtime ThirdPartyNotices.txt (v1.31.0) is not bundled; place it at packaging/notices/onnxruntime-ThirdPartyNotices.txt and restage")
fi

# ---- manifest.json + SHA256SUMS.txt ---------------------------------------
step "Writing manifest.json and SHA256SUMS.txt"

json_escape() {
    # Only our own controlled paths/labels pass through here; reject anything that
    # would need JSON escaping instead of silently producing invalid JSON.
    if ! printf '%s' "$1" | grep -Eq '^[A-Za-z0-9._/@:+ (),;~|=?-]*$'; then
        die "Unsupported character in manifest string: $1"
    fi
    printf '%s' "$1"
}

json_string_array() {
    local first=1 item
    printf '['
    if [ "$#" -gt 0 ]; then
        for item in "$@"; do
            [ "$first" -eq 1 ] || printf ', '
            first=0
            printf '"%s"' "$(json_escape "$item")"
        done
    fi
    printf ']'
}

BUILT_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
COMMIT=""
if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse HEAD >/dev/null 2>&1; then
    COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
fi
if [ -n "$COMMIT" ]; then SOURCE_COMMIT_JSON="\"$COMMIT\""; else SOURCE_COMMIT_JSON="null"; fi
if [ -n "$COMMIT" ] && [ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)" ]; then
    SOURCE_DIRTY_JSON="true"
else
    SOURCE_DIRTY_JSON="false"
fi
SOURCE_CHANGES=()
if [ "$SOURCE_DIRTY_JSON" = "true" ]; then
    while IFS= read -r change; do
        SOURCE_CHANGES+=("$change")
        printf 'source differs from the commit: %s\n' "$change"
    done < <(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)
fi

if [ "$ZWORD_BUNDLED" -eq 1 ]; then
    ZWORD_JSON="{\"bundled\": true, \"binary\": \"tools/zword\", \"license\": \"Apache-2.0\", \"license_file\": \"tools/zword.LICENSE\", \"version\": \"$(json_escape "$ZW_VERSION")\", \"tag\": \"$(json_escape "$ZW_TAG")\", \"tag_commit\": \"$(json_escape "$ZW_TAG_COMMIT")\", \"archive_sha256\": \"$(json_escape "$ZW_ARCHIVE_SHA")\"}"
else
    ZWORD_JSON='{"bundled": false, "reason": "Linux zword asset was unavailable at package time; install zword separately from https://github.com/sai2fast/zword or set QAT_ZWORD_LINUX_URL and QAT_ZWORD_LINUX_SHA256."}'
fi

FILES_LIST="$STAGE/.payload-files.txt"
( cd "$STAGE" && find . -type f ! -name manifest.json ! -name SHA256SUMS.txt | sed 's|^\./||' | LC_ALL=C sort ) > "$FILES_LIST"
[ -s "$FILES_LIST" ] || die "Staging directory is empty; nothing to package."

MANIFEST_TMP="$STAGE/.manifest.json.tmp"
{
    printf '{\n'
    printf '  "schema": "qat.release-manifest.v1",\n'
    printf '  "name": "QAT",\n'
    printf '  "version": "%s",\n' "$VERSION"
    printf '  "platform": "linux-x64",\n'
    printf '  "target": "x86_64-unknown-linux-gnu",\n'
    printf '  "artifact": "qat-v%s-linux-x64.tar.gz",\n' "$VERSION"
    printf '  "entrypoints": {"cli": "qat"},\n'
    printf '  "built_utc": "%s",\n' "$BUILT_UTC"
    printf '  "source_commit": %s,\n' "$SOURCE_COMMIT_JSON"
    printf '  "source_dirty": %s,\n' "$SOURCE_DIRTY_JSON"
    printf '  "source_changes": %s,\n' "$(json_string_array "${SOURCE_CHANGES[@]+"${SOURCE_CHANGES[@]}"}")"
    printf '  "zword": %s,\n' "$ZWORD_JSON"
    printf '  "files": [\n'
    FIRST=1
    while IFS= read -r rel; do
        printf '%s' "$rel" | grep -Eq '^[A-Za-z0-9._/@+-]+$' || die "Unsupported character in payload path: $rel"
        size="$(wc -c <"$STAGE/$rel" | tr -d ' ')"
        hash="$(sha256sum -- "$STAGE/$rel" | awk '{print tolower($1)}')"
        if [ "$FIRST" -eq 1 ]; then FIRST=0; else printf ',\n'; fi
        printf '    {"path": "%s", "size": %s, "sha256": "%s"}' "$rel" "$size" "$hash"
    done < "$FILES_LIST"
    printf '\n  ],\n'
    printf '  "notice_gaps": %s,\n' "$(json_string_array "${NOTICE_GAPS[@]}")"
    printf '  "notes": [\n'
    printf '    "Linux CLI-only artifact: the Flutter HUD is not built or shipped for Linux in this release.",\n'
    printf '    "Linux eBPF/Ring-0 enforcement is not exercised by this package or its CI; it remains UNVERIFIED on this host.",\n'
    printf '    "DirectML.dll and the Windows HUD are Windows-only and are not part of this artifact."\n'
    printf '  ]\n'
    printf '}\n'
} > "$MANIFEST_TMP"
mv -- "$MANIFEST_TMP" "$STAGE/manifest.json"

if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$STAGE/manifest.json" >/dev/null || die "Generated manifest.json is not valid JSON."
fi

( cd "$STAGE" && find . -type f ! -name SHA256SUMS.txt | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r rel; do
    sha256sum -- "$rel"
done ) > "$STAGE/SHA256SUMS.txt"

( cd "$STAGE" && sha256sum -c SHA256SUMS.txt >/dev/null ) || die "In-tree SHA256SUMS.txt self-check failed."
ok "manifest.json: $(wc -l <"$FILES_LIST" | tr -d ' ') payload files hashed"
ok "SHA256SUMS.txt verified (includes manifest.json)"

# ---- publish dist/linux/qat ------------------------------------------------
replace_staged_dir() {
    local new_dir="$1" target="$2"
    if [ -e "$target" ]; then
        if [ -f "$target/manifest.json" ] && grep -q '"schema": "qat.release-manifest.v1"' "$target/manifest.json"; then
            rm -rf -- "$target"
        elif [ -z "$(ls -A "$target" 2>/dev/null)" ]; then
            rmdir -- "$target"
        else
            die "Refusing to delete '$target': it is not a QAT staging directory. Use a clean --dist-dir or remove it manually."
        fi
    fi
    mv -- "$new_dir" "$target"
}
replace_staged_dir "$STAGE" "$WORK/qat"
STAGE="$WORK/qat"
if [ -d "$WORK/qat" ] && [ -f "$WORK/qat/manifest.json" ]; then :; else die "Staging publish failed."; fi

# ---- tar.gz ----------------------------------------------------------------
TAR_NAME="qat-v${VERSION}-linux-x64.tar.gz"
TAR_PATH="$DIST_DIR/$TAR_NAME"
step "Creating $TAR_NAME"
rm -f -- "$TAR_PATH"
tar -C "$WORK" -czf "$TAR_PATH" qat
TAR_HASH="$(sha256sum -- "$TAR_PATH" | awk '{print tolower($1)}')"
ok "$TAR_NAME ($(wc -c <"$TAR_PATH" | tr -d ' ') bytes, sha256 $TAR_HASH)"

CHECK_NAMES=("$TAR_NAME")
CHECK_HASHES=("$TAR_HASH")

# ---- .deb ------------------------------------------------------------------
DEB_NAME=""
if [ "$BUILD_DEB" -eq 1 ]; then
    DEB_VERSION="${VERSION//-/\~}"
    DEB_NAME="qat_${DEB_VERSION}_amd64.deb"
    DEB_PATH="$DIST_DIR/$DEB_NAME"
    if ! command -v dpkg-deb >/dev/null 2>&1; then
        warn "dpkg-deb not found: skipping the .deb (build it on Debian/Ubuntu or in the linux-x64 CI job)."
        DEB_NAME=""
    else
        step "Creating $DEB_NAME"
        DEB_ROOT="$(mktemp -d "$WORK/.deb-root.XXXXXX")"
        mkdir -p "$DEB_ROOT/DEBIAN" "$DEB_ROOT/usr/lib/qat" "$DEB_ROOT/usr/bin" "$DEB_ROOT/usr/share/doc/qat"
        cp -a "$WORK/qat/." "$DEB_ROOT/usr/lib/qat/"
        cp -a "$WORK/qat/LICENSE" "$DEB_ROOT/usr/share/doc/qat/copyright"
        for doc in NOTICE CREDITS.md THIRD_PARTY_NOTICES.md README.md; do
            [ -f "$WORK/qat/$doc" ] && cp -a "$WORK/qat/$doc" "$DEB_ROOT/usr/share/doc/qat/$doc"
        done
        ln -s ../lib/qat/qat "$DEB_ROOT/usr/bin/qat"
        INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | awk '{print $1}')"
        cat >"$DEB_ROOT/DEBIAN/control" <<EOF
Package: qat
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: QAT Project Contributors <Yousofalali@users.noreply.github.com>
Installed-Size: ${INSTALLED_KB}
Depends: libc6 (>= ${GLIBC_FLOOR}), libgcc-s1, libstdc++6
Homepage: ${REPO_URL}
Description: QAT — sovereign autonomous cybernetics OS (CLI)
 QAT is a local-first cybernetics operating layer with a signed evidence
 ledger, default-deny capability tokens, QUIC mesh, a hybrid cloud/local
 router, reverse-engineering, fuzzing and kernel-policy engines, plus a
 Flutter HUD on Windows.
 .
 This package contains the Linux x86-64 command-line interface only. It
 does not include the Flutter HUD, the Windows DirectML runtime or any
 Linux kernel/eBPF module.
EOF
        chmod 0644 "$DEB_ROOT/DEBIAN/control"
        rm -f -- "$DEB_PATH"
        if dpkg-deb --root-owner-group --build "$DEB_ROOT" "$DEB_PATH" >/dev/null; then
            DEB_HASH="$(sha256sum -- "$DEB_PATH" | awk '{print tolower($1)}')"
            CHECK_NAMES+=("$DEB_NAME")
            CHECK_HASHES+=("$DEB_HASH")
            ok "$DEB_NAME ($(wc -c <"$DEB_PATH" | tr -d ' ') bytes, sha256 $DEB_HASH)"
        else
            warn "dpkg-deb failed; the .deb was skipped."
            DEB_NAME=""
            rm -f -- "$DEB_PATH"
        fi
        rm -rf -- "$DEB_ROOT"
        DEB_ROOT=""
    fi
else
    info "Skipping .deb (--no-deb)."
fi

# ---- AppDir + AppImage ------------------------------------------------------
APPIMAGE_NAME=""
if [ "$BUILD_APPIMAGE" -eq 1 ]; then
    step "Creating AppDir recipe (dist/linux/qat.AppDir)"
    APPDIR_STAGE="$WORK/.qat.AppDir.$$"
    mkdir -p "$APPDIR_STAGE/usr/bin" "$APPDIR_STAGE/usr/lib/qat" \
        "$APPDIR_STAGE/usr/share/applications" "$APPDIR_STAGE/usr/share/icons/hicolor/256x256/apps" \
        "$APPDIR_STAGE/usr/share/doc/qat"
    install -m 0755 -- "$REPO_ROOT/packaging/linux/AppRun" "$APPDIR_STAGE/AppRun"
    install -m 0644 -- "$REPO_ROOT/packaging/linux/qat.desktop" "$APPDIR_STAGE/qat.desktop"
    install -m 0644 -- "$REPO_ROOT/packaging/linux/qat.png" "$APPDIR_STAGE/qat.png"
    install -m 0755 -- "$WORK/qat/qat" "$APPDIR_STAGE/usr/bin/qat"
    cp -a "$WORK/qat/." "$APPDIR_STAGE/usr/lib/qat/"
    install -m 0644 -- "$REPO_ROOT/packaging/linux/qat.desktop" "$APPDIR_STAGE/usr/share/applications/qat.desktop"
    install -m 0644 -- "$REPO_ROOT/packaging/linux/qat.png" "$APPDIR_STAGE/usr/share/icons/hicolor/256x256/apps/qat.png"
    for doc in LICENSE NOTICE CREDITS.md THIRD_PARTY_NOTICES.md README.md; do
        [ -f "$WORK/qat/$doc" ] && install -m 0644 -- "$WORK/qat/$doc" "$APPDIR_STAGE/usr/share/doc/qat/$doc"
    done
    : >"$APPDIR_STAGE/.qat-appdir"
    if [ -e "$WORK/qat.AppDir" ]; then
        if [ -f "$WORK/qat.AppDir/.qat-appdir" ]; then rm -rf -- "$WORK/qat.AppDir"; else die "Refusing to delete '$WORK/qat.AppDir': not created by package-linux.sh."; fi
    fi
    mv -- "$APPDIR_STAGE" "$WORK/qat.AppDir"
    APPDIR_STAGE=""
    ok "AppDir: $WORK/qat.AppDir"

    TOOL="$APPIMAGE_TOOL"
    if [ -z "$TOOL" ] && command -v appimagetool >/dev/null 2>&1; then TOOL="$(command -v appimagetool)"; fi
    if [ -z "$TOOL" ]; then
        info "appimagetool not found: AppImage not built. Build it from $WORK/qat.AppDir with appimagetool 1.9.1 (--no-appstream)."
    else
        [ -x "$TOOL" ] || die "appimagetool is not executable: $TOOL"
        APPIMAGE_NAME="qat-v${VERSION}-linux-x64.AppImage"
        APPIMAGE_PATH="$DIST_DIR/$APPIMAGE_NAME"
        rm -f -- "$APPIMAGE_PATH"
        step "Building $APPIMAGE_NAME with $TOOL"
        if env ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream "$WORK/qat.AppDir" "$APPIMAGE_PATH"; then
            if [ -f "$APPIMAGE_PATH" ]; then
                APPIMAGE_HASH="$(sha256sum -- "$APPIMAGE_PATH" | awk '{print tolower($1)}')"
                CHECK_NAMES+=("$APPIMAGE_NAME")
                CHECK_HASHES+=("$APPIMAGE_HASH")
                ok "$APPIMAGE_NAME ($(wc -c <"$APPIMAGE_PATH" | tr -d ' ') bytes, sha256 $APPIMAGE_HASH)"
            else
                warn "appimagetool exited 0 but produced no $APPIMAGE_NAME; AppImage skipped."
                APPIMAGE_NAME=""
                rm -f -- "$APPIMAGE_PATH"
            fi
        else
            warn "appimagetool failed; AppImage skipped (the AppDir recipe remains at $WORK/qat.AppDir)."
            APPIMAGE_NAME=""
            rm -f -- "$APPIMAGE_PATH"
        fi
    fi
else
    info "Skipping AppDir/AppImage (--no-appimage)."
fi

# ---- checksums --------------------------------------------------------------
step "Writing SHA256SUMS-linux-x64.txt and merging dist/SHA256SUMS.txt"
PLATFORM_SUMS="$DIST_DIR/SHA256SUMS-linux-x64.txt"
MERGED_SUMS="$DIST_DIR/SHA256SUMS.txt"

write_sums_from_arrays() {
    local out="$1" i
    : >"$out"
    for i in "${!CHECK_NAMES[@]}"; do
        printf '%s  %s\n' "${CHECK_HASHES[$i]}" "${CHECK_NAMES[$i]}" >>"$out"
    done
    LC_ALL=C sort -k2 -o "$out" "$out"
}
write_sums_from_arrays "$PLATFORM_SUMS"

declare -A SUMS=()
if [ -f "$MERGED_SUMS" ]; then
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        name="${line#*  }"
        hash="${line%%  *}"
        [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || continue
        SUMS["$name"]="$hash"
    done < "$MERGED_SUMS"
fi
for i in "${!CHECK_NAMES[@]}"; do SUMS["${CHECK_NAMES[$i]}"]="${CHECK_HASHES[$i]}"; done
: >"$MERGED_SUMS"
while IFS= read -r name; do
    printf '%s  %s\n' "${SUMS[$name]}" "$name" >>"$MERGED_SUMS"
done < <(printf '%s\n' "${!SUMS[@]}" | LC_ALL=C sort)
unset SUMS
ok "$PLATFORM_SUMS"
ok "$MERGED_SUMS (merged; Windows entries preserved)"
cp -- "$MERGED_SUMS" "$DIST_DIR/CHECKSUMS.txt"
ok "$DIST_DIR/CHECKSUMS.txt (copy of SHA256SUMS.txt)"

# ---- summary ----------------------------------------------------------------
step "Linux package summary"
printf '  Staged tree: %s\n' "$WORK/qat"
printf '  Tar:         %s\n' "$TAR_PATH"
if [ -n "$DEB_NAME" ]; then printf '  Deb:         %s/%s\n' "$DIST_DIR" "$DEB_NAME"; else printf '  Deb:         (not built)\n'; fi
if [ -n "$APPIMAGE_NAME" ]; then printf '  AppImage:    %s/%s\n' "$DIST_DIR" "$APPIMAGE_NAME"; else printf '  AppImage:    (not built; AppDir recipe at %s/qat.AppDir)\n' "$WORK"; fi
printf '  Checksums:   %s\n' "$PLATFORM_SUMS"
if [ "${#NOTICE_GAPS[@]}" -gt 0 ]; then
    printf '  Open notice gates:\n'
    for gap in "${NOTICE_GAPS[@]}"; do printf '    - %s\n' "$gap"; done
fi
printf '\n'
ok "Linux package staging complete."
