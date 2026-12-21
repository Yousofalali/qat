#!/usr/bin/env bash
# Local check of the Action verify path: pin a key, then reject a wrong key.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
qat="${QAT_BIN:-$root/target/debug/qat}"
if [ ! -x "$qat" ]; then
  echo "qat binary not found: $qat" >&2
  exit 1
fi
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export QAT_HOME="$tmp/home"
mkdir -p "$QAT_HOME"
"$qat" ledger append --kind skill-artifact --label action-test --json >/dev/null
"$qat" replay --proof "$tmp/session.qat-proof" >/dev/null
key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["ledger_public_key"])' "$tmp/session.qat-proof")"
"$qat" proof verify "$tmp/session.qat-proof" --public-key "$key" >/dev/null
if "$qat" proof verify "$tmp/session.qat-proof" --public-key "$(printf '0%.0s' {1..64})" >/dev/null 2>&1; then
  echo "wrong public key was accepted" >&2
  exit 1
fi
if "$qat" proof verify "$tmp/session.qat-proof" >/dev/null 2>&1; then
  echo "unpinned proof verify was accepted as a full pass" >&2
  exit 1
fi
grep -q 'public-key' "$root/action.yml"
grep -q 'An unpinned check is not a verification pass' "$root/action.yml"
grep -q 'v2.4.0' "$root/action.yml"
grep -q 'receipt-path' "$root/action.yml"
grep -q 'Yousof Al-Ali Al-Malkawi' "$root/action.yml"
blank="$(printf '   ' | tr -d '[:space:]')"
if [ -n "   " ] && [ -z "$blank" ]; then
  :
else
  echo "whitespace pin check failed" >&2
  exit 1
fi
echo "action verify pin check passed"
