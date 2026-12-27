#!/bin/sh
# Offline smoke checks for the QAT Aegis verifier image.
#
# Runs as the non-root image user. No network is used. Exercises the bundled
# allowed/blocked/tampered bundles, composition of two committed bundles and a
# signed .qat-proof. The demo is not run here because a blocked demo
# transaction depends on OS confinement being available inside the container.
set -eu

QAT="${QAT_BIN:-/usr/local/bin/qat}"
EX="${QAT_EXAMPLES:-/opt/qat/examples}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

[ "$(id -u)" != "0" ] || fail "image must not run as root"
[ -x "$QAT" ] || fail "qat binary not executable at $QAT"

echo "== qat version =="
"$QAT" --version || fail "qat --version failed"

echo "== allowed bundle =="
"$QAT" aegis verify --json "$EX/allowed.aegis.json" > "$TMP/allowed.json" \
  || fail "allowed bundle did not verify"
grep -q '"valid": true' "$TMP/allowed.json" || fail "allowed report is not valid"

echo "== blocked bundle (valid evidence of a blocked transaction) =="
"$QAT" aegis verify --json "$EX/blocked.aegis.json" > "$TMP/blocked.json" \
  || fail "blocked bundle did not verify"
grep -q '"valid": true' "$TMP/blocked.json" || fail "blocked report is not valid"

echo "== tampered bundle (must be rejected) =="
if "$QAT" aegis verify --json "$EX/tampered.aegis.json" > "$TMP/tampered.json" 2> "$TMP/tampered.err"; then
  fail "tampered bundle was accepted"
fi
grep -q '"valid": false' "$TMP/tampered.json" || fail "tampered report did not say valid: false"
echo "tampered bundle rejected as expected"

echo "== compose two committed bundles =="
"$QAT" aegis compose --json "$EX/allowed.aegis.json" "$EX/allowed.aegis.json" > "$TMP/compose.json" \
  || fail "composition of two allowed bundles did not return allow"
grep -q '"outcome": "allow"' "$TMP/compose.json" || fail "composition outcome is not allow"

echo "== signed .qat-proof =="
"$QAT" proof verify "$EX/allowed.qat-proof" > "$TMP/proof.json" \
  || fail "allowed.qat-proof did not verify"
grep -q '"ok": true' "$TMP/proof.json" || fail "proof report is not ok"

echo "OK: Aegis verifier image smoke checks passed (offline; self-consistency only, no pinned key)"

