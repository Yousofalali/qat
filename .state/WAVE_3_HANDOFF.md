# WAVE 3 HANDOFF — Recursive self-improvement (qat-rsi)

**Gate:** live Wasm synthesis → compile → sandbox → hot-mount → invoke → hot-swap → signed
skill bundle; **`cargo test -p qat-rsi` exit 0** (`32 unit + 2 DeepSeek worker + 2 pipeline
+ 3 sandbox limits + 1 doctest`). Log: `.state/evidence/wave3-rsi-tests.log`.

## Runtime

- wasmtime **36.0.8** (RUSTSEC-2026-0114/CVE-2026-44216 fixed; 30.0.0 removed).
- WIT: `package qat:tool@0.1.0; world tool { export run: func(input: string) -> string; }`.
- Guest template: `rsi-tool-template/` (standalone workspace, `#![no_std]`, bump allocator,
  `wit_bindgen` 0.57.1 pinned in its lockfile, `crate-type=cdylib`, imports nothing).
- Host: `wasmtime::component::bindgen!({ path: "wit/tool.wit", world: "tool" })`, empty linker;
  fuel 250M, epoch 5s, 64 MiB memory limiter, 128 KiB input, 8 MiB output per invocation.
- `WasmToolRuntime`, `HotToolRegistry`, `ToolBuilder`, `RsiEngine`; stats:
  `tools() -> Vec<ToolDescriptor>`, `invoke("hex-decode", "68656c6c6f") == "hello"`.
- Hot-swapping: atomic same-name replacement, monotonic generation; concurrent invocation
  regression: 320 calls raced a v1→v2 swap and all returned either v1 or v2 output.

## Synthesis and honesty

- `AutoSynthesizer`: if `HybridRouter` selects cloud, `DeepSeekSynthesizer` calls real
  `complete()` (OpenAI-compatible loopback HTTP server test covers it), extracts fenced Rust,
  validates; otherwise/on failure `TemplateSynthesizer` produces deterministic source for
  HexDecode, HexEncode, KeyValueParse, JsonNormalize, CustomExpression.
- `SynthesisOutcome.backend` is `deepseek` or `template`, with `model`,
  `fallback_reason`; no fabricated model claim. DeepSeek has **not** been called against
  api.deepseek.com here (no API key).
- Build uses `cargo build --target wasm32-wasip2 --release --locked` (target installed).
  Cold-cache run: 37.5 s; warm: ~4 s. Test target dir is cached under
  `target/tmp/qat-rsi-cargo-target` or `QAT_RSI_TEST_TARGET_DIR`.

## Skills

- `distill_episode_from_mount` creates `~/.agents/skills/hex-decode/` (or
  `QAT_RSI_SKILLS_DIR` / `<QAT_HOME>/skills`): `SKILL.md`, `tool.wasm`, `source.rs`,
  `skill.json`, `skill.sig`; Ed25519 over BLAKE3 of canonical manifest, SHA-256 per file.
- Verification detects tampering with any file/manifest/signature; evidence classes:
  episode/source observed, distilled procedure inferred.
- Each mount/distill appends observed `SkillArtifact` ledger nodes and publishes
  `qat.rsi.tool.mounted` / `qat.rsi.skill.distilled`.
- Registry is in-process; hot tools are held in memory and rebuilt on process start from the
  compiled cache. No persistent MCP tool manifest is claimed yet.

## Integration

- `qat-ffi::qat_rsi_synthesize()` constructs `RsiEngine`, synthesizes `hex-decode` via
  `AutoSynthesizer`, mounts, invokes `"hello"`, distills a signed skill, updates the HUD
  `rsi` projection. Verified by `ffi_smoke`: `tools=1 skills=1 backend="template" output="hello"`.
- NVIDIA SkillEvaluator 1.5.0 gating for distilled skills is **not yet integrated**; skills are
  off by default and this is documented as a follow-on gate.
