#!/usr/bin/env bash
# Fetch a prebuilt Linux x64 zword binary for bundling with QAT (CLI only).
#
# Default source: the upstream zword v0.2.3 release archive
#   https://github.com/sai2fast/zword/releases/download/v0.2.3/zword-v0.2.3-x86_64-unknown-linux-gnu.tar.gz
# pinned by SHA-256 (verified against the upstream SHA256SUMS).
#
# The Windows tools/zword.exe was built from upstream checkout 1d2f55f (also
# version 0.2.3). The Linux artifact is the upstream v0.2.3 release asset, built
# from tag v0.2.3 (tag commit 41a9c7fbc4d738779546a662b7bb1fbc5971f9d8). The
# manifest records both provenances separately.
#
# Override for a mirror or a different prebuilt asset (for example when the
# upstream asset disappears) with the repository variables/CI env:
#   QAT_ZWORD_LINUX_URL     direct https URL to a .tar.gz containing zword
#   QAT_ZWORD_LINUX_SHA256  its SHA-256 (64 hex characters; required with the URL)
#
# Usage: bash scripts/fetch-zword-linux.sh --out-dir <dir>
# Outputs in <dir>: zword, zword.LICENSE, zword.THIRD-PARTY-NOTICES.txt,
# zword.PROVENANCE.txt and zword.sha256. Exit 0 only after SHA-256 verification.

set -euo pipefail
umask 022

ZWORD_VERSION="0.2.3"
ZWORD_TAG="v0.2.3"
ZWORD_TAG_COMMIT="41a9c7fbc4d738779546a662b7bb1fbc5971f9d8"
ZWORD_ARCHIVE="zword-v${ZWORD_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
DEFAULT_URL="https://github.com/sai2fast/zword/releases/download/${ZWORD_TAG}/${ZWORD_ARCHIVE}"
DEFAULT_SHA256="419effa4964b2a648c0f70a2cd482e81a6e8d3f6d02049f9c001f8698540ecb3"

OUT_DIR=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --out-dir) [ "$#" -ge 2 ] || { echo "--out-dir needs a value" >&2; exit 2; }; OUT_DIR="$2"; shift 2 ;;
        --out-dir=*) OUT_DIR="${1#*=}"; shift ;;
        -h|--help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
[ -n "$OUT_DIR" ] || { echo "usage: fetch-zword-linux.sh --out-dir <dir>" >&2; exit 2; }

URL="${QAT_ZWORD_LINUX_URL:-$DEFAULT_URL}"
SHA256="${QAT_ZWORD_LINUX_SHA256:-}"
if [ -z "${QAT_ZWORD_LINUX_URL:-}" ] && [ -z "$SHA256" ]; then
    SHA256="$DEFAULT_SHA256"
fi
if [ -n "${QAT_ZWORD_LINUX_URL:-}" ] && [ -z "$SHA256" ]; then
    echo "QAT_ZWORD_LINUX_URL is set but QAT_ZWORD_LINUX_SHA256 is not; refusing an unverified download." >&2
    exit 1
fi
SHA256="$(printf '%s' "$SHA256" | tr '[:upper:]' '[:lower:]')"
[[ "$SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "QAT_ZWORD_LINUX_SHA256 is not a 64-hex SHA-256." >&2; exit 1; }

for cmd in curl tar sha256sum find install grep sed awk head tr basename dirname mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "Required command not found: $cmd" >&2; exit 1; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/qat-zword.XXXXXX")"
cleanup() { rm -rf -- "$WORK"; }
trap cleanup EXIT

ARCHIVE="$WORK/zword-linux.tar.gz"
echo "Downloading $URL"
curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 --proto '=https' \
    -H 'User-Agent: qat-release-packager/1.0' -o "$ARCHIVE" "$URL"

ACTUAL="$(sha256sum -- "$ARCHIVE" | awk '{print tolower($1)}')"
if [ "$ACTUAL" != "$SHA256" ]; then
    echo "zword archive SHA-256 mismatch: expected $SHA256, got $ACTUAL" >&2
    exit 1
fi
echo "zword archive SHA-256 verified: $ACTUAL"

tar -xzf "$ARCHIVE" -C "$WORK"
ZW_BIN="$(find "$WORK" -maxdepth 3 -type f -name zword ! -path '*/docs/*' | head -n 1)"
[ -n "$ZW_BIN" ] || { echo "zword binary not found in the archive." >&2; exit 1; }
ZW_ROOT="$(dirname "$ZW_BIN")"

mkdir -p -- "$OUT_DIR"
install -m 0755 -- "$ZW_BIN" "$OUT_DIR/zword"
if [ -f "$ZW_ROOT/LICENSE" ]; then
    install -m 0644 -- "$ZW_ROOT/LICENSE" "$OUT_DIR/zword.LICENSE"
else
    echo "zword archive has no LICENSE file." >&2
    exit 1
fi
if [ -f "$ZW_ROOT/THIRD-PARTY-NOTICES.txt" ]; then
    install -m 0644 -- "$ZW_ROOT/THIRD-PARTY-NOTICES.txt" "$OUT_DIR/zword.THIRD-PARTY-NOTICES.txt"
else
    echo "WARNING: zword archive has no THIRD-PARTY-NOTICES.txt; the notice bundle will be incomplete." >&2
fi

cat >"$OUT_DIR/zword.PROVENANCE.txt" <<EOF
upstream=https://github.com/sai2fast/zword
version=${ZWORD_VERSION}
tag=${ZWORD_TAG}
tag_commit=${ZWORD_TAG_COMMIT}
archive=${ZWORD_ARCHIVE}
archive_url=${URL}
archive_sha256=${ACTUAL}
binary=zword
license=Apache-2.0
note=Upstream release asset; Windows tools/zword.exe is built from upstream checkout 1d2f55fbc66bf86f6896452122d0f94e26955190 (also 0.2.3).
EOF
printf '%s  zword\n' "$(sha256sum -- "$OUT_DIR/zword" | awk '{print $1}')" >"$OUT_DIR/zword.sha256"

echo "zword ready: $OUT_DIR/zword ($(wc -c <"$OUT_DIR/zword" | tr -d ' ') bytes)"
