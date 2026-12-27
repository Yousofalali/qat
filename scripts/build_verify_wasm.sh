#!/usr/bin/env bash
# Rebuild the browser verifier docs/wasm/qat_verify.wasm from source, reproducibly.
#
#   scripts/build_verify_wasm.sh            # build and overwrite docs/wasm/qat_verify.wasm
#   scripts/build_verify_wasm.sh --check    # build and fail unless the checked-in file is identical
#   scripts/build_verify_wasm.sh --print    # build and print the SHA-256 only
#
# The bytes depend on the toolchain, the host, and on the paths the compiler
# embeds in panic messages, so the build is pinned:
#   * Rust toolchain from $QAT_RUST_TOOLCHAIN (default 1.100.1, the CI pin);
#   * target wasm32-wasip1, release profile from the workspace Cargo.toml, --locked;
#   * cargo registry and workspace paths remapped to fixed prefixes, so the
#     output does not depend on where the repository or CARGO_HOME lives.
# Linux x86_64 builds are byte-identical between runs. Windows and macOS hosts
# emit different wasm bytes from the same toolchain, so the checked-in file is
# the Linux x86_64 build and the Evidence workflow enforces that rebuild.
set -euo pipefail

mode="install"
case "${1:-}" in
  --check) mode="check" ;;
  --print) mode="print" ;;
  "") ;;
  *) echo "usage: $0 [--check|--print]" >&2; exit 2 ;;
esac

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

toolchain="${QAT_RUST_TOOLCHAIN:-1.100.1}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
target="wasm32-wasip1"
built="target/${target}/release/qat_verify.wasm"
shipped="docs/wasm/qat_verify.wasm"

if ! rustup target list --installed --toolchain "$toolchain" 2>/dev/null | grep -qx "$target"; then
  echo "installing target $target for toolchain $toolchain" >&2
  rustup target add "$target" --toolchain "$toolchain"
fi

export RUSTFLAGS="--remap-path-prefix=${cargo_home}/registry/src=/cargo/registry/src --remap-path-prefix=${cargo_home}/git=/cargo/git --remap-path-prefix=${repo}=/qat${RUSTFLAGS:+ $RUSTFLAGS}"
cargo "+${toolchain}" build --release -p qat-verify-wasm --target "$target" --locked

built_sha="$(sha256sum "$built" | cut -d' ' -f1)"
built_bytes="$(wc -c < "$built" | tr -d ' ')"
version="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')"

if command -v strings >/dev/null 2>&1; then
  version_found="$(strings -n 8 "$built" | grep -Fq "qat-verify-wasm ${version}" && echo yes || echo no)"
else
  # Git Bash on Windows may not ship binutils' strings; grep -a reads the binary.
  version_found="$(grep -aFq "qat-verify-wasm ${version}" "$built" && echo yes || echo no)"
fi
if [ "$version_found" != "yes" ]; then
  echo "rebuilt wasm does not embed 'qat-verify-wasm ${version}' (workspace version); refusing" >&2
  exit 1
fi

case "$mode" in
  print)
    echo "$built_sha  $built  ($built_bytes bytes, qat-verify-wasm $version)"
    ;;
  install)
    cp "$built" "$shipped"
    echo "installed $shipped: $built_bytes bytes, sha256 $built_sha, qat-verify-wasm $version"
    echo "next: update wasm_sha256/wasm_bytes in standards/conformance/vectors/manifest.json and re-run the conformance suite"
    ;;
  check)
    shipped_sha="$(sha256sum "$shipped" | cut -d' ' -f1)"
    if [ "$built_sha" != "$shipped_sha" ]; then
      echo "MISMATCH: $shipped is not the build of this source tree" >&2
      echo "  checked in: $shipped_sha ($(wc -c < "$shipped" | tr -d ' ') bytes)" >&2
      echo "  rebuilt:    $built_sha ($built_bytes bytes)" >&2
      echo "  rebuild with scripts/build_verify_wasm.sh and commit the result" >&2
      exit 1
    fi
    echo "OK: $shipped matches the rebuild ($built_bytes bytes, sha256 $built_sha, qat-verify-wasm $version)"
    ;;
esac
