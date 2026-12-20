# Immunity loop — self-healing WASI filter bundles

Status: **implemented and tested** in `crates/qat-immunity`,
`crates/qat-immunity-core`, `crates/qat-immunity/guest`, and wired into
`qat proxy` (`--immunity-filter`, `--immunity-bundle`) and the signed capsule
store. This document records the guarantee, the trust anchors, and the limits.

## The loop

```text
blocked tools/call target  ── or ──  seed (u64) / attack description
             │
             ▼
    classify_incident / derive_attack     deterministic; three vetted families
             │                            path_traversal | homoglyph | smuggling
             ▼
    derive_rule_from_incident / derive_rule
             │                            fixed detector, never fitted to a corpus
             │
             ├──────────────► incident variants, or 600 seed mutations
             ├──────────────► benign controls
             ▼
    host verification: every variant/mutation BLOCK, every benign ALLOW
             ▼
    canonical JSON → Ed25519 sign → BLAKE3 hash
             │
             ├──► qat.immunity-incident/1   (learned from one blocked target)
             ├──► qat.immunity-bundle/2     (seed loop)
             ▼
    qat proxy --immunity-bundle FILE --immunity-issuer HEX
             │     re-derives the rule, checks the pin, enforces the detector
             └──► optional --immunity-filter WASM --immunity-wasm-blake3 HEX
                   Wasmtime: empty linker, fuel, 16 MiB memory cap
```

The seed loop (`qat-immunity demo` / `verify`) is unchanged: it re-derives the
rule from `(family, seed)`, regenerates 600 mutations, and refuses a valid
signature over a wrong rule. The incident loop is the live learning step:
`qat-immunity learn --incident TEXT --key-file KEY --out FILE` classifies the
blocked target, checks the derived rule against deterministic variants and
benign controls, and signs `qat.immunity-incident/1`. Verification re-derives
the rule from the signed incident, so a re-signed wrong family is rejected.

## Proxy enforcement

`qat proxy` loads only what it can verify:

* `--immunity-filter WASM` **requires** `--immunity-wasm-blake3 HEX`. A
  component whose BLAKE3 does not match the pin is never compiled. The guest
  runs with an empty linker, 100,000,000 fuel, a 64 KiB input cap, and a
  16 MiB linear-memory limit (`StoreLimitsBuilder`). A BLOCK verdict, a trap,
  or a malformed rule denies the call.
* `--immunity-bundle FILE` **requires** `--immunity-issuer HEX`. The bundle
  signature must verify, the issuer must equal the pin, and the rule must
  re-derive from the signed incident. Without a wasm filter the same
  `qat-immunity-core` detector runs on the host. With a wasm filter the guest
  evaluates the incident wire rule (`incident:path_traversal`,
  `incident:smuggling`, `incident:homoglyph:<label>`).
* Capsule deny rules live in `<home>/capsules/deny-rules.json` as
  `qat.capsule-deny-rules/2`, signed by the home capsule key. A missing store
  means no rules. An unsigned v1 store, a bad signature, or an entry whose
  issuer is not trusted stops the proxy. `qat capsule apply` accepts a capsule
  only when `--issuer` pins the key (and records the pin) or the issuer is
  already trusted by that home. Apply takes an exclusive lock on
  `deny-rules.json.lock` for the read-modify-write and writes through a unique
  temporary file, so two concurrent applies cannot drop a deny rule.

Decision records gain additive attributes `immunity_bundle_hash` and
`immunity_issuer` when an incident bundle is loaded. Existing attributes are
unchanged.

## Guarantee

After a verified incident bundle is loaded under a pinned issuer, every later
`tools/call` whose path/url/host-like argument matches the family detector is
denied, including the deterministic variants checked at learn time
(percent-encoding, double encoding, fullwidth, zero-width noise, case flip).
A benign relative path such as `notes/todo.txt` is allowed by the
path-traversal detector.

Not covered: incidents that do not classify into the three families (those
must fall back to an exact-target capsule); the known gaps listed below;
secrets or attacks that never appear in a filtered argument key; anything the
MCP server does outside this stdio pipe.

## Independent corpus and known gaps

`crates/qat-immunity-core/tests/corpus/` is hand-written from public attack
taxonomies, not produced by `generate_mutations`. `known_gaps.txt` lists
attacks the current detectors still allow (`....//`, overlong UTF-8, `file:///`
URLs, some unmapped confusables). Those lines are asserted to stay allowed so
the documentation cannot drift ahead of the code.

## Honest limits

1. **Fixed detectors, not a learned model.** Learning means classifying the
   incident into one of three reviewed predicates. An unexplained string is
   refused rather than turned into a new detector.
2. **Curated Unicode.** The confusable table is a documented subset, not UTS
   #39. Homoglyph rules match an exact folded label.
3. **Broad predicates.** Path traversal blocks any `..` segment; smuggling
   blocks any CR/LF.
4. **The 600-mutation corpus is our generator.** Passing it is evidence about
   that finite set. The independent corpus is the extra check.
5. **Wasm is our guest, pinned by hash.** The pin stops a swapped component.
   It does not prove the guest source. Memory is capped; there is no epoch
   watchdog.
6. **No automatic apply.** A blocked call does not write a bundle by itself.
   The operator runs `qat-immunity learn` and restarts the proxy with the pin.
7. **Demo seed keys are public.** Incident bundles require `--key-file`.
8. **No revocation or multi-rule incident bundles.** One bundle carries one
   rule.

## Quick start

```text
cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release
cargo test -p qat-immunity-core --test incident_rules
cargo test -p qat-immunity --test incident_bundle
cargo test -p qat-immunity --test wasm_filter -- --nocapture

qat-immunity keygen --out immunity-signing.key
qat-immunity learn --incident 'notes/..;/secret.txt' --tool read_file \
  --key-file immunity-signing.key --out incident.bundle.json
qat-immunity verify-incident incident.bundle.json --issuer <hex>

qat proxy --auto-scope \
  --immunity-bundle incident.bundle.json --immunity-issuer <hex> \
  --immunity-filter dist/qat-immunity-filter.wasm \
  --immunity-wasm-blake3 <blake3> \
  -- <mcp-server>
```

`cargo test -p qat-immunity --test wasm_filter` fails if the guest artifact is
missing. CI builds the guest before `cargo test --workspace`.

## File map

| path | purpose |
| --- | --- |
| `crates/qat-immunity-core/src/lib.rs` | shared detectors, seed loop, incident classification |
| `crates/qat-immunity-core/tests/` | independent corpus, known gaps |
| `crates/qat-immunity/src/incident.rs` | learn / verify / pin incident bundles |
| `crates/qat-immunity/src/wasm.rs` | Wasmtime host, hash pin, memory limit |
| `crates/qat-cli/src/proxy.rs` | live filter and incident-bundle layer |
| `crates/qat-cli/src/capsule.rs` | signed fail-closed deny-rule store |
