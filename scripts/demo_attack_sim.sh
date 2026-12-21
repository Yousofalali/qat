#!/usr/bin/env bash
# One-command offline QAT Shield attack simulation.
# Builds the CLI if needed, runs the deterministic scenario, and exits non-zero
# if any attack is allowed or tamper detection fails.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

QAT_BIN="${QAT_BIN:-}"
if [[ -z "$QAT_BIN" ]]; then
  if [[ -x "$ROOT/target/release/qat" ]]; then
    QAT_BIN="$ROOT/target/release/qat"
  elif [[ -x "$ROOT/target/debug/qat" ]]; then
    QAT_BIN="$ROOT/target/debug/qat"
  else
    cargo build -p qat-cli --locked
    QAT_BIN="$ROOT/target/debug/qat"
  fi
fi

HOME_DIR="${QAT_ATTACK_SIM_HOME:-$(mktemp -d "${TMPDIR:-/tmp}/qat-shield-XXXXXX")}"
PROOF_OUT="${QAT_ATTACK_SIM_PROOF:-$HOME_DIR/session.qat-proof}"
RECEIPTS_OUT="${QAT_ATTACK_SIM_RECEIPTS:-$HOME_DIR/shield-receipts.json}"

"$QAT_BIN" demo --attack-sim --non-interactive \
  --home "$HOME_DIR" \
  --proof-out "$PROOF_OUT" \
  --receipts-out "$RECEIPTS_OUT"

"$QAT_BIN" shield verify --receipts "$RECEIPTS_OUT"
"$QAT_BIN" proof verify "$PROOF_OUT" >/dev/null

echo "verified receipts: $RECEIPTS_OUT"
echo "verified proof:    $PROOF_OUT"
