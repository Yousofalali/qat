# Immunity loop — self-healing WASI filter bundles (v2.0.0 P1)

Status: **implemented and tested** in `crates/qat-immunity`, `crates/qat-immunity-core`
and `crates/qat-immunity/guest`. No `qat-cli` file was changed. This document
records exactly what executed and what is still missing.

## The loop

```text
        seed (u64)  ── or ──  free-form attack description (keyword-classified)
             │
             ▼
    derive_attack(family, seed)          deterministic PRNG (xorshift64*)
             │                           family = path_traversal | homoglyph | smuggling
             ▼
    derive_rule(family, seed)            fixed, declared rule (never fitted to the corpus)
             │
             ├──────────────► 600 deterministic mutations of the attack target
             │                 percent encoding (1–3 layers), hex case, case flip,
             │                 fullwidth / Cyrillic / Greek / dot-slash lookalikes,
             │                 zero-width + combining + NUL noise, HTML entities,
             │                 path separators, CR/LF separators, nesting
             │
             ├──────────────► benign controls (10–12 per family)
             │
             ▼
    host verification: every mutation must BLOCK, every benign control must ALLOW
             │  (refuses to sign on any failure; also refuses a corpus < 500)
             ▼
    canonical JSON payload → Ed25519 sign → BLAKE3 hash
             │
             ├──► dist/immunity-<hash16>.capsule.json     (signed bundle, format qat.immunity-bundle/2)
             ├──► dist/immunity-<hash16>.deny-rules.json  (qat.capsule-deny-rules/1-shaped projection)
             │
             ▼
    wasm32-wasip2 guest `qat:immunity/filter` compiled from the *same* core source
             │
             ▼
    Wasmtime: empty linker, component model, fuel-metered fresh Store per target
    re-evaluates all 600 mutations + benign controls; every verdict must equal the host
```

`verify` re-executes the whole loop from the signed `(family, seed)`: it checks the
Ed25519 signature over the canonical unsigned payload, re-derives the rule, compares
it to the signed `rule` object, re-derives the base attack, regenerates the mutation
corpus, checks `mutation_count` and `mutation_digest`, and re-evaluates every
mutation (must block) and benign control (must be allowed). A valid signature over a
wrong rule is rejected.

## Quick start

```powershell
cd C:\Users\example\Desktop\QATT\qat

# 1. (first time only) build the wasm32-wasip2 guest
cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release

# 2. run the loop for a seed (family chosen by seed % 3) and write dist artifacts
cargo run -p qat-immunity -- demo --seed 42

# 3. re-verify a bundle (and re-run the wasm guest)
cargo run -p qat-immunity -- verify dist\immunity-8702c07b33c02345.capsule.json

# 4. evaluate a target without writing anything
cargo run -p qat-immunity -- evaluate --family path-traversal --target "..%2f..%2fetc/passwd"

# 5. real signing key instead of the public demo key
cargo run -p qat-immunity -- keygen --out C:\Users\you\.qat\immunity-signing.key
cargo run -p qat-immunity -- demo --seed 42 --key-file C:\Users\you\.qat\immunity-signing.key

# 6. other families / a novel description
cargo run -p qat-immunity -- demo --seed 43 --family homoglyph
cargo run -p qat-immunity -- demo --seed 44 --family smuggling
cargo run -p qat-immunity -- demo --seed 42 --attack "homoglyph password-reset spoof using Cyrillic lookalikes"

# tests
cargo test -p qat-immunity
```

`--attack <text>` only *classifies* the description into one of the three vetted
families (keywords such as `traversal`, `homoglyph`, `crlf`/`smuggling`; non-ASCII
text falls back to homoglyph). It does not learn a new detector. Unknown or ambiguous
descriptions are refused with an error instead of being silently mapped.

## Artifacts (produced on this machine)

| file | notes |
| --- | --- |
| `dist/immunity-8702c07b33c02345.capsule.json` | seed 42, `path_traversal`, 600/600 mutations blocked, 11/11 benign allowed |
| `dist/immunity-0ba3c7f2782b135f.capsule.json` | seed 43, `homoglyph`, 600/600 blocked, 12/12 benign allowed |
| `dist/immunity-1f196b0c16f58231.capsule.json` | seed 44, `smuggling`, 600/600 blocked, 10/10 benign allowed |
| `dist/immunity-*.deny-rules.json` | `qat.capsule-deny-rules/1`-shaped exact-target projection (see limits) |
| `dist/qat-immunity-filter.wasm` | staged copy of the verified `wasm32-wasip2` guest (832,672 bytes) |
| `crates/qat-immunity/guest/target/wasm32-wasip2/release/qat_immunity_guest.wasm` | build output of the guest |

Bundle schema (fields sorted by canonical JSON when signed):

```json
{
  "format": "qat.immunity-bundle/2",
  "version": "2.0.0",
  "family": "path_traversal",
  "seed": "0x000000000000002a",
  "attack": { "description": "...", "target": "../../../etc/passwd" },
  "rule": {
    "id": "qat-immunity.path-traversal/2",
    "family": "path_traversal",
    "protected": null,
    "detector": "path_escape_after_normalization",
    "normalization": ["percent_decode+fold<=256", "..."],
    "derivation": "deterministic function of (family, seed); not fitted to the mutation corpus"
  },
  "mutation_count": 600,
  "mutation_digest": "4525e242...f61216",
  "benign_count": 11,
  "benign_digest": "3691b005...e4862",
  "key_source": "seed-derived-demo-key",
  "issuer_public_key": "<32-byte Ed25519 key, hex>",
  "signature": "<64-byte Ed25519 signature over canonical JSON without `signature`, hex>"
}
```

* `mutation_digest` = BLAKE3 of the canonical JSON of
  `{domain:"qat.immunity.mutations.v2", family, seed, mutations:[...]}`.
* `benign_digest` = BLAKE3 of the same shape over the benign controls.
* The bundle is deterministic given `(family, seed, attack description, signing key)`:
  there is **no wall-clock timestamp** in the signed payload, so two runs with the
  same inputs and key are byte-identical (tested). Ed25519 signatures are deterministic.
* `capsule_hash` = BLAKE3 of the canonical unsigned payload (`8702c07b...a945` for the
  seed-42 bundle); the first 16 hex characters form the file name.

## What is a "rule"?

The three rules are small, declared detectors over a shared bounded normalizer:

* `path_traversal` — decode/fold the target; treat `\` as `/`; block if it is absolute,
  drive-qualified (`C:/...`), contains a `..` segment (including `..;` path-parameter
  forms), or leaves residual `%2e` / `%2f` / `%5c` bytes. `report..final.pdf` and
  `./notes/todo.txt` are allowed.
* `homoglyph` — fold fullwidth ASCII, curated Cyrillic/Greek/Latin lookalikes,
  dot/slash lookalikes, strip zero-width/combining/NUL noise and lowercase; block when
  the result equals the protected label chosen by the seed (`paypal`, `google`,
  `microsoft`, `github`, `amazon`, `apple`, `openai`, `npmjs`).
* `smuggling` — decode/fold; block any CR or LF (raw, `%0d`/`%0a` nested, HTML numeric
  or named entities, Unicode line/paragraph separators, NEL) or residual `%0d`/`%0a`.

The normalizer does up to **256** rounds of: fold → percent-decode (byte-level) → strip
ASCII controls → HTML-entity decode → fold, stopping at a fixed point, and is compiled
from the same `qat-immunity-core` source into both the native host and the wasm guest.

## What actually ran (evidence)

Environment: Windows, rustc 1.100.1 / cargo 1.100.1, target `wasm32-wasip2` installed,
Wasmtime 36.0.25 (workspace pin, component-model + cranelift features).

* `cargo test -p qat-immunity --offline` — **17 passed, 0 failed**:
  * 4 library unit tests (WIT byte-identical host/guest, rule wire roundtrip, seed
    parsing, family parsing),
  * 11 `tests/immunity_loop.rs` tests: 600 mutations blocked + benign allowed for
    3 families × seeds `{0, 1, 42, 0x51a71200, u64::MAX}`; a 128-consecutive-seed sweep
    per family; sorted/deduped/deterministic corpus; targeted bypass examples; bounded
    normalizer; deterministic bundle roundtrip; tamper rejection on 11 fields; rejection
    of validly re-signed but semantically wrong rule/target/count/digest/family;
    unknown format / bad key rejection; deny-rule projection shape.
  * 2 `tests/wasm_filter.rs` tests (below); the garbage/missing wasm cases fail loudly.
* **wasm32-wasip2 actually executed under Wasmtime**, not just built:
  `cargo test -p qat-immunity --test wasm_filter -- --nocapture` printed `wasm OK` for
  **3 families × 3 seeds** (`42`, `0x51a71200`, `7`): **5400/5400 mutations blocked,
  99/99 benign controls allowed, host/wasm verdict agreement true**, guest 832,672 bytes.
  The wasm guest was compiled with `cargo build --manifest-path
  crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release`.
* CLI demos (seeds 42/43/44) each reported 600/600 blocked, benign allowed, and
  host/wasm agreement true; `verify` on the seed-43 bundle re-ran signature + rule +
  corpus + wasm checks successfully.
* Tested range: the 128-seed sweep covers seeds 0–127 for all families; the fixed set
  covers `u64::MAX`. This is a sample, not an exhaustive proof over all 2^64 seeds.

The guest is a standalone `#![no_std]` `cdylib` workspace (own `Cargo.lock`,
`wit-bindgen = 0.57.1`) exporting `qat:immunity/filter.evaluate(input, rule) -> string`.
It imports nothing; the host builds a `wasmtime::component::Linker` with no imports, a
fresh `Store` per evaluation, 100,000,000 fuel, and a 64 KiB input cap. `qat-rsi`'s
Wasmtime runner was the pattern (its WIT world is different so the runner is a small
dedicated module here); the `no_std` bump-allocator/canonical-ABI scaffolding was
reused from `rsi-tool-template`.

## Trust model

* Signature: real Ed25519 over canonical JSON (sorted keys, `qat_brain::canonical_json`),
  verified with `verify_strict`. Tampering any field — including a re-signed wrong
  `rule`, `seed`, `mutation_count`, `mutation_digest` or `attack.target` — is rejected.
* **Default key is not secret.** Without `--key-file`, the signing key is derived
  deterministically from the seed (`BLAKE3("qat.immunity.demo-key.v2\0" || seed)`); the
  bundle labels this `key_source: "seed-derived-demo-key"`. It demonstrates real
  signatures and reproducibility, not authority. Use `keygen` + `--key-file` for a
  random 32-byte key kept by the operator.
* The issuer public key is embedded in the bundle (self-signed, like the v1.2 capsule);
  pin a known issuer key yourself if that matters. There is no CA, expiry or revocation.
* The signature covers the rule, seed, mutation count and digest, but **not** the wasm
  evidence; wasm execution is re-run by `demo`/`verify --wasm` against the guest file.

## Honest limits (and what is missing)

1. **Not wired into `qat proxy` / `qat-cli`.** Per the task, no `qat-cli` file was
   edited. `dist/immunity-*.deny-rules.json` matches the store shape
   (`format: qat.capsule-deny-rules/1`, entries with `capsule_hash`, `issuer_public_key`,
   `rule{tool,action,target,target_suffix,match_any_target}`, `source_record_id`), but
   the v1.2 `CapsuleRule` matcher is exact-target only. The projection therefore blocks
   the *observed* seed target only; its `rule.filter` extension (rule id, family,
   normalized flag) is ignored by `qat proxy` v1.2. Enforcing the normalized family
   filter needs an integration hook calling `qat_immunity::evaluate` (or executing the
   wasm guest) in the proxy gate. The bundle format `qat.immunity-bundle/2` is **not**
   accepted by `qat capsule apply` (that expects `qat.immunity-capsule/1` and an
   exact-target rule); no such compatibility is claimed.
2. **No automatic self-healing yet.** "Closed loop" here means: derive → verify →
   sign → emit → re-verify. Nothing consumes live ledger decisions, applies the rule
   automatically, or feeds escapes back to regenerate. No ledger/bus events are
   emitted; there is no `qat immunity` subcommand.
3. **Curated normalization, not full Unicode.** The confusable table is a small
   documented subset (fullwidth ASCII, common Cyrillic/Greek/Latin lookalikes, dot and
   slash lookalikes, zero-width/combining/ASCII-control stripping, 10 named HTML
   entities + numeric entities). It is not UTS #39 / NFKC / IDNA; no punycode handling,
   no script-mixing heuristics. Decoding is a bounded greedy fixed point (256 rounds).
   **Known gap:** for the homoglyph family, `Fullwidth`, `ZeroWidth` and `Combining`
   are exercised as single-op mutations but are deliberately not composed with percent
   ops in the random corpus: on multi-byte base targets, such interleavings can split a
   code point across layers and the greedy decoder may lose it. A hand-crafted
   mixed-layer target of that shape can therefore evade the homoglyph rule. This is a
   real limitation, not just a test-set choice; path/smuggling (ASCII bases) do compose
   all ops.
4. **Homoglyph rule is exact-label only.** `paypal-help` and `paypal.com` are allowed
   (they are in the benign controls); no subdomain, prefix, suffix or brand-in-URL
   detection.
5. **Broad, conservative detectors.** `path_traversal` blocks *any* `..` segment
   (including benign `a/../b`); `smuggling` blocks any CR/LF anywhere, including
   legitimate multi-line field values. They are fail-closed WAF-style predicates, not
   HTTP or filesystem parsers.
6. **The mutation corpus is our own generator.** The 600 mutations per rule are
   deterministic variants of the seed attack across encoding/case/separator/Unicode/
   nesting operations. Passing them is evidence about this finite corpus only, not a
   proof of immunity. There is no independent red-team suite and no formal exhaustive
   search. `--attack` descriptions are family-classified, not used to synthesize new
   detectors.
7. **Wasm sandbox scope.** The guest is pure (no imports) and runs with fuel metering
   and an input cap, each call in a fresh Store. This path does **not** set a memory
   limit or an epoch/wall-clock watchdog (the `qat-rsi` runtime does both); guest code
   is trusted in the sense that it is our own fixed component, not arbitrary generated
   code. The guest is a normal `wasm32-wasip2` target artifact whose only export is
   `evaluate` (WASI is not linked into a world with imports; the linker is empty).
8. **Determinism caveat.** Artifacts are reproducible for a fixed `(family, seed,
   description, key)` and the demo key. A random `--key-file` naturally changes the
   issuer/signature. There is no timestamp or expiry, so old bundles remain verifiable
   forever if the same key is used.
9. **No revocation, rotation or multi-vector bundles.** A bundle carries exactly one
   rule/family; apply/revoke lifecycle, versioning of live rules, and composition of
   multiple rules are future work.

## File map

| path | purpose |
| --- | --- |
| `crates/qat-immunity-core/src/lib.rs` | shared `no_std` logic: families, normalizer, detectors, attack/rule derivation, mutation + benign generators, benign controls |
| `crates/qat-immunity/src/bundle.rs` | canonical bundle build, Ed25519 sign/verify, mutation/benign digests, deny-rule projection |
| `crates/qat-immunity/src/wasm.rs` | Wasmtime host: compile component, fuel-limited evaluation, host/wasm corpus agreement evidence |
| `crates/qat-immunity/src/main.rs` | `qat-immunity` CLI: `demo`, `verify`, `evaluate`, `keygen` |
| `crates/qat-immunity/wit/filter.wit` | `qat:immunity/filter` WIT world (byte-identical to guest copy; unit-tested) |
| `crates/qat-immunity/guest/` | standalone `#![no_std]` `wasm32-wasip2` guest workspace + `Cargo.lock` |
| `crates/qat-immunity/tests/immunity_loop.rs` | 11 integration tests (loop, determinism, tamper, broad sweep) |
| `crates/qat-immunity/tests/wasm_filter.rs` | wasm execution tests (skips loudly only if guest not built; it was built and ran) |
| `dist/immunity-*` | three signed bundles + exact-target deny-rule projections + staged guest wasm |
| `Cargo.toml` | added `crates/qat-immunity-core`, `crates/qat-immunity` to workspace members |
| `Cargo.lock` | updated by cargo for the new crates |
