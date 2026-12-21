#!/usr/bin/env bash
# Build the CI image from a local release binary and run CLI verification inside it.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
qat="${QAT_BIN:-$root/target/release/qat}"
if [ ! -x "$qat" ]; then
  echo "release qat binary not found: $qat" >&2
  exit 1
fi
image="${QAT_DOCKER_IMAGE:-qat-ci:local}"
docker_cmd=(docker)
if ! docker info >/dev/null 2>&1; then
  docker_cmd=(sudo docker)
fi
ctx="$(mktemp -d)"
tmpdir="$(mktemp -d)"
trap 'rm -rf -- "$ctx" || true; rm -rf -- "$tmpdir" 2>/dev/null || sudo rm -rf -- "$tmpdir" || true' EXIT
cp "$qat" "$ctx/qat"
cp "$root/packaging/docker/Dockerfile.ci" "$ctx/Dockerfile"
"${docker_cmd[@]}" build -t "$image" "$ctx"
"${docker_cmd[@]}" run --rm "$image" --help >/dev/null
"${docker_cmd[@]}" run --rm -v "$tmpdir:/work" -e QAT_HOME=/work/home "$image" \
  ledger append --kind host --label docker-host --json >/dev/null
"${docker_cmd[@]}" run --rm -v "$tmpdir:/work" -e QAT_HOME=/work/home "$image" \
  replay --proof /work/session.qat-proof >/dev/null
"${docker_cmd[@]}" run --rm -v "$tmpdir:/work" "$image" proof verify /work/session.qat-proof >"$tmpdir/proof.json"
python3 - "$tmpdir/proof.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report.get("ok") is True, report
print("docker proof verify ok")
PY
echo "docker verification passed"
