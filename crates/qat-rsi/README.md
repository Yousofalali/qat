# qat-rsi — recursive self-improvement for PROJECT QAT

`qat-rsi` turns an observed gap into a compiled, sandbox-verified, hot-swappable
WIT tool and then into an Ed25519-signed procedural skill.

```
SynthesisRequest ──► Synthesizer ──► Rust guest source
                                           │
                     cargo build --target wasm32-wasip2 --release --locked
                                           │
                      WasmToolRuntime (fuel + epoch + memory + size limits)
                                           │
                  HotToolRegistry::mount_built (all sandbox cases must match)
                                           │
             Episode + verified wasm ──► SkillDistiller ──► ~/.agents/skills/<name>/
```

## Public surface

| Area | Exports |
| --- | --- |
| Engine | `RsiEngine::{new, with_config, synthesize, synthesize_and_mount, invoke, invoke_report, tools, unmount, distill_skill, distill_mounted_tool, distill_episode_from_mount}`, `RsiEngineConfig`, `SynthesisMountReport`, `TOPIC_TOOL_MOUNTED`, `TOPIC_SKILL_DISTILLED` |
| Synthesis | `SynthesisRequest`, `SynthesisOutcome`, `SynthesisBackend`, `Synthesizer`, `AutoSynthesizer`, `DeepSeekSynthesizer`, `TemplateSynthesizer`, `extract_fenced_rust_code` |
| Operations | `ToolOperation::{HexDecode, HexEncode, KeyValueParse, JsonNormalize, CustomExpression}`, `Example`, `TestCase`, `validate_tool_name`, `validate_version` |
| Build | `ToolBuilder::{new, with_timeout, materialize, build_source}`, `BuiltTool`, `validate_guest_source`, `TEMPLATE_*` / `HOST_WIT` constants |
| Sandbox | `WasmToolRuntime::{new, compile, invoke, invoke_with_config}`, `SandboxConfig`, `InvocationReport` |
| Registry | `HotToolRegistry::{new, with_runtime, mount_built, mount_wasm, invoke, invoke_report, descriptor, list, contains, len, unmount, artifact}`, `ToolDescriptor`, `MountOutcome`, `SandboxReport` |
| Skills | `Episode`, `EpisodeStep`, `EpisodeOutcome`, `SkillArtifact`, `SkillDistiller::{open, generate, from_signing_key, distill, default_skills_dir}`, `SkillBundle`, `SkillManifest`, `SkillSignature`, `SignedSkillDocument`, `verify_skill_bundle`, `verify_skill_bundle_with_key`, `SkillVerification` |
| Errors | `RsiError`, `RsiResult` |

## WIT and sandbox model

* WIT: `package qat:tool@0.1.0; world tool { export run: func(input: string) -> string; }`.
* Host bindings: `wasmtime::component::bindgen!({ path: "wit/tool.wit", world: "tool" })`
  in `src/abi.rs`. The macro resolves `path` against `CARGO_MANIFEST_DIR`, never
  the process working directory.
* Guest template: `qat/rsi-tool-template/` (standalone `[workspace]`, excluded
  from the root workspace). It is `#![no_std]`, uses `wit_bindgen::generate!`
  with `path: "wit/tool.wit"`, and provides a bump allocator, `cabi_realloc`, a
  trapping panic handler and the `mem*` intrinsics LLVM may emit. Because the
  guest imports nothing, the host linker is empty: no WASI, filesystem, network,
  environment, clock or randomness access exists.
* Template files are embedded into `qat-rsi` with `include_str!` and written
  into an isolated Cargo project; `qat/rsi-tool-template` remains the editable
  canonical copy. A unit test asserts embedded, host and on-disk WIT are
  byte-identical.
* `validate_guest_source` is an allowlist: the source must keep the `#![no_std]`
  WIT scaffold and must not contain host constructs such as `std::`, `include!`,
  `asm!`, `libc::` or `#[link`. `RsiEngine::synthesize_and_mount` calls
  `runtime.authorize("synthesize", ScopeTarget::Process("cargo"))` before the
  host build. The Cargo subprocess starts with a cleared environment and
  restores only `BUILD_ENV_ALLOWLIST` (`PATH`, `RUSTUP_HOME`,
  `HOME`/`USERPROFILE`, temp dirs, Windows MSVC linker variables, and
  `ProgramFiles` so rustc can run `vswhere`). When Visual Studio is installed,
  the host MSVC `link.exe` is prepended to `PATH`, and `LIB`/`INCLUDE` are
  filled from the MSVC and Windows SDK library directories when vcvars did not
  set them. That keeps Git Bash from substituting Coreutils `link.exe` and
  lets the MSVC linker find `kernel32.lib`.
  `CARGO_HOME` is replaced with an isolated directory that reuses the registry
  cache and does not copy the operator `config.toml`. Guest checks ignore
  whitespace and comments, so `include_bytes ! (` and `env ! (` are rejected.
  Ambient secrets are not inherited. This is not a filesystem jail: Cargo still
  reads the isolated project directory and the shared target dir.
* Every invocation gets a fresh `Store` and instance. Limits: fuel (Wasmtime
  fuel metering), wall-clock epoch watchdog, linear-memory/table store limits,
  input cap and output cap. Fuel exhaustion and epoch timeouts become
  `RsiError::Sandbox`; other traps become `RsiError::Trap`; neither poisons the
  next call.
* `HotToolRegistry::mount_*` compiles and runs every sandbox case **before**
  inserting. Failed candidates leave the live map untouched; a successful mount
  with an existing name is a hot-swap. Invocations clone the live `Arc` under a
  brief read lock and run lock-free, so in-flight calls finish on the old
  version while new calls see the new one.

## Synthesis honesty

* `DeepSeekSynthesizer` calls the real `HybridRouter::complete` and extracts the
  fenced `rust`/`rs` code block. It never invents a model result: a local
  survival response is a typed error.
* `AutoSynthesizer` uses the DeepSeek worker only when `HybridRouter::route()`
  selects a cloud endpoint; otherwise the deterministic `TemplateSynthesizer`
  runs. On DeepSeek failure, or if its source fails build/sandbox verification,
  `SynthesisOutcome::backend` says `template` and `fallback_reason` records
  why. No fallback claims a model was contacted.
* `TemplateSynthesizer` covers hex decode/encode, key=value → canonical JSON,
  JSON canonicalization and the QAT expression language. Its guest code mirrors
  the host reference semantics in `operations.rs`, which are also the source of
  the sandbox expectations.

## Signed skills

Default root: `QAT_RSI_SKILLS_DIR` → else `<QAT_HOME>/skills` → else
`~/.agents/skills`. Callers can pass an explicit `output_dir`.

```
<skill-name>/
  SKILL.md      procedure, outcome, tool provenance, evidence classes
  tool.wasm     the exact verified component bytes
  source.rs     generated Rust source (when available)
  skill.json    canonical manifest + signature block
  skill.sig     hex Ed25519 signature (duplicated for simple tooling)
```

* Signing key: `<runtime.data_dir>/keys/rsi-skills.ed25519` (created on first
  use; a corrupt key is reported, never replaced).
* Signature: Ed25519 over the BLAKE3 digest of the canonical JSON manifest
  (sorted keys, no whitespace); SHA-256 digest is also recorded.
* `verify_skill_bundle` re-derives both digests, verifies the signature, checks
  `skill.sig`, the directory name, and the hashes/sizes of `SKILL.md`,
  `tool.wasm` and `source.rs`.
  `verify_skill_bundle_with_key` additionally pins the issuer key.
* Evidence classes: episode/step evidence is preserved verbatim; the distilled
  procedure is always marked `inferred` while the episode source evidence is
  carried separately. `RsiEngine` records `SkillArtifact` ledger nodes
  (`Observed`) and publishes bus topics.

## Tests

```powershell
cargo test -p qat-rsi
```

* 24 unit tests (operations, expression language, codegen, signing, tamper
  detection, WIT/template consistency).
* `tests/rsi_pipeline.rs` — really runs
  `cargo build --target wasm32-wasip2 --release --locked` through `ToolBuilder`
  (shared cache at `target/tmp/qat-rsi-cargo-target`; override with
  `QAT_RSI_TEST_TARGET_DIR`), sandboxes, hot-loads, invokes, races 320 live
  invocations against a hot-swap to v2, invokes again, distills + verifies the
  Ed25519 skill bundle, tampers with `SKILL.md`/`tool.wasm`, and checks the
  ledger/bus. A second test compiles and runs every template operation.
* `tests/deepseek_worker.rs` — a real loopback OpenAI-compatible HTTP server
  exercises `HybridRouter::complete` → fenced code parsing → compile → sandbox →
  invoke, and checks the local-route template fallback.
* `tests/sandbox_limits.rs` — infinite-loop guest stopped by fuel and by epoch;
  input/output caps; malformed component; deterministic fuel; mount blocked on
  an empty or failing sandbox and failed hot-swap candidates do not disturb the
  live version.

The first `cargo test` run compiles the guest dependencies (`wit-bindgen`
0.57.1, pinned by `rsi-tool-template/Cargo.lock`) into the shared cache and can
take a few minutes; later runs are a few seconds.

## Licence

Apache-2.0. `rsi-tool-template/Cargo.toml` declares `license = "Apache-2.0"`
and its guest source carries an SPDX notice; tool source and components
generated from the template are provided under the same terms.
