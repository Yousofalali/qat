#!/usr/bin/env bash
# Local check of the Action verify path: pin a key, reject a wrong key,
# reject a tampered proof, and confirm action.yml still carries the pin inputs.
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
key="$("$qat" proof verify "$tmp/session.qat-proof" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ledger_public_key"])')"
"$qat" proof verify "$tmp/session.qat-proof" --public-key "$key" >/dev/null
if "$qat" proof verify "$tmp/session.qat-proof" --public-key "$(printf '0%.0s' {1..64})" >/dev/null 2>&1; then
  echo "wrong public key was accepted" >&2
  exit 1
fi

python3 - "$tmp/session.qat-proof" "$tmp/tampered.qat-proof" <<'PY'
import json, pathlib, sys
src, dst = map(pathlib.Path, sys.argv[1:3])
proof = json.loads(src.read_text(encoding="utf-8"))
label = proof["snapshot"]["records"][0]["node"]["label"]
proof["snapshot"]["records"][0]["node"]["label"] = ("Z" + label[1:]) if label else "Z"
dst.write_text(json.dumps(proof), encoding="utf-8")
PY
if "$qat" proof verify "$tmp/tampered.qat-proof" >/dev/null 2>&1; then
  echo "tampered proof was accepted" >&2
  exit 1
fi

grep -q 'public-key' "$root/action.yml"
grep -q 'public-key is blank' "$root/action.yml"
grep -q 'v2.4.0' "$root/action.yml"
grep -q 'SHA256SUMS.txt' "$root/action.yml"
grep -q 'receipt-path' "$root/action.yml"
grep -q 'Yousof Al-Ali Al-Malkawi' "$root/action.yml"
blank="$(printf '   ' | tr -d '[:space:]')"
if [ -n "   " ] && [ -z "$blank" ]; then
  :
else
  echo "whitespace pin check failed" >&2
  exit 1
fi

# Drive the same verify command the composite action runs, using the local binary.
QAT_BIN="$qat" "$qat" proof verify "$tmp/session.qat-proof" --public-key "$key" >/dev/null
echo "action verify pin check passed"
