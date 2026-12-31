# Receipt verifier — drop any agent receipt

`docs/verify-receipt.html` is a static, browser-native verifier for two artifact
types:

* a signed Sijill **`.qat-proof`** (`qat-sijill/1`), verified with the real
  `docs/wasm/qat_verify.wasm` Rust verifier (through `docs/wasm/verify_shim.js`);
* a **`qat.redacted-proof/1`** selective-disclosure projection, whose salted
  BLAKE3 commitments and openings are recomputed in the browser with a real
  BLAKE3 implementation, and — when the original `.qat-proof` is supplied — tied
  back to the signed original.

The page has no backend, no upload, no CDN and no third-party JavaScript. All
files it needs (including the sample receipts) are loaded from the same static
folder; after page load it makes **zero network requests**, verified by the test
suite.

> **This is a local browser verifier, not an audit.** A green verdict means the
> receipt you handed this tab verified under the checks listed below. It does not
> attest your browser, your clock, your keys, or the honesty of the producer.

**Status:** the page and samples are prepared and tested under `docs/`; they are
**not deployed**. `verify.steadywrk.app` does not resolve (no DNS control /
hosting credentials in this environment) — see [Deployment](#5-deployment).

---

## 1. What the page accepts and what each verdict means

| Input dropped / picked | Verdict (data attribute) | Is it a pass? |
| --- | --- | --- |
| signed `.qat-proof` only, valid | `proof-verified` — “Signed proof verified.” | The signed artifact passed the real WASM verifier. |
| signed `.qat-proof` only, invalid | `proof-invalid` — “Invalid proof.” | No. Failing record/check reason is shown. |
| projection only (no original) | `self-consistent-only` — “Self-consistent only. Not a pass.” | **No.** Internal consistency only; no signature, chain or origin check. |
| projection + original, no ledger key pin | `anchored-unpinned` — “Anchored to the original. Key not pinned.” | **No** (the Rust CLI also reports `rejected` without `--public-key`). Every check recomputes against the verified original, but no independent key pin exists. |
| projection + original + matching ledger key pin | `verified-against-original` — “Verified against the original.” | **Yes** — the browser equivalent of a CLI pass: original verified by WASM, exact-bytes SHA-256 match, reference match, commitments/openings recomputed from the original, projection equals original + markers, pinned key matches. |
| tampered opening / projection / reference / original | `rejected` — “Rejected.” | No. Failed checks are listed with details. |

A `verified-against-original` pass therefore requires **all** of:

1. `document_header` — exact `qat.redacted-proof/1` header, fixed notice and exact
   ten-step verifier recipe (a tampered disclaimer/recipe is rejected).
2. `commitment_spec` — the fixed `blake3-salted/1` scheme descriptor.
3. `original_reference` — well-formed `original` block (hex lengths, format).
4. `redaction_manifest` — unique, non-overlapping JSON Pointer paths; lowercase
   hex salts/commitments; projection carries `{"$qat_redacted": commitment}` at
   every redacted path.
5. `openings` — every opening recomputes to its manifest commitment; revealed
   redactions have exactly one opening; hidden redactions have none; types/salts
   agree.
6. `metadata_consistency` — unredacted projection metadata agrees with the
   `original` reference; a supplied pin must equal the document’s ledger key.
7. `original_proof` — the original passed `qat_verify.wasm` (canonical JSON,
   BLAKE3/SHA-256 ids, Ed25519 record + bundle signatures, hash chain, parent
   DAG, bundle seal), the SHA-256 of the exact original file bytes equals
   `original.proof_sha256`, and the pin equals the key verified in the original.
8. `original_reference_match` — the original’s `format`, `snapshot.head`,
   `ledger_public_key`, `bundle_hash`, `issued_at_us`, record count and exact
   bytes match the reference block (WASM report cross-checked too).
9. `commitments_against_original` — **all** commitments (including hidden ones)
   are recomputed from the original value at their path using the manifest salt;
   every revealed opening equals the original value.
10. `projection_matches_original` — the projection equals the original with
    exactly the listed redaction paths replaced by their commitment markers;
    every unredacted value is bound to the signed original.

Checks 1–6 run without the original (six local checks). Checks 7–10 require it.
The WASM report contributes eight further checks (format, ledger key, node/edge
mirrors, head, `as_of`, bundle hash, bundle signature), shown alongside.

### The three distinct claims

* **(a) Signed original.** The real `qat_verify.wasm` checks the original file’s
  canonical JSON, BLAKE3/SHA-256 record ids, Ed25519 signatures, hash chain,
  parent DAG and bundle seal. This is offline verification of *that file* — not
  proof that the signer is honest or that recorded events happened.
* **(b) Projection commitments.** The browser computes real BLAKE3 commitments
  and openings, and (with the original) recomputes every commitment from the
  original value and checks exact projection equality. The redacted projection
  is **not signed**, and the original Ed25519 signature **never covers it**.
* **(c) Toggling.** A live view control over what is revealed on screen. It is
  **not** a redaction of either file and does not change the document verdict or
  what was verified.

---

## 2. Redacted-proof format and commitment math

A `qat.redacted-proof/1` document (written by `qat proof redact`, verified by
`qat proof verify-redacted`, implemented in `crates/qat-cli/src/redact.rs`) is a
separate projection document. The signed original is neither modified nor
erased. Its fields:

* `format = "qat.redacted-proof/1"`, `kind = "redacted-projection"`,
  `verifier = "qat-redact/1"`, `created_at_us`;
* `notice` — the fixed disclaimer; `recipe` — the fixed ten-step verifier
  recipe; both are compared exactly and tampering rejects;
* `original` — reference to the signed original: `format`, `head`,
  `ledger_public_key`, `bundle_hash`, `issued_at_us`, `record_count`,
  `proof_sha256` (SHA-256 of the exact original file bytes);
* `commitment` — scheme descriptor
  (`blake3-salted/1`, `BLAKE3-256`, domain `qat.redacted-proof/v1/field`,
  32-byte salt, lowercase hex);
* `redactions[]` — `{path, commitment, salt, value_type, revealed}`;
* `openings[]` — `{path, salt, value}` for revealed redactions;
* `projection` — the original proof JSON with each redacted value replaced by
  `{"$qat_redacted": "<commitment>"}`.

### Commitment

```text
descriptor   = canonical_json({"path": <JSON Pointer>, "value": <original JSON value>})
preimage     = "qat.redacted-proof/v1/field" || 0x00 || salt[32] || 0x00 || descriptor
commitment   = hex(BLAKE3(preimage))
```

`canonical_json` follows the Sijill spec (`docs/QAT_PROOF_SPEC.md` §3): UTF-8,
compact separators, object keys sorted by Unicode code point at every level,
`serde_json` number formatting, standard JSON string escapes. The descriptor
therefore starts `{"path":...,"value":...}` (keys sorted) and preserves the
original value precisely — the salt is the only secret in the preimage.

`path` is an RFC 6901 JSON Pointer (tokens escape `~` as `~0` and `/` as `~1`).
The marker object in `projection` at that path must contain only
`$qat_redacted` with the exact manifest commitment.

The sample projection (`docs/assets/verify-receipt/sample.redacted.json`) has
**6 redactions** (including mirror copies under `snapshot.nodes` /
`snapshot.edges`), **4 openings** (2 revealed values, mirrored) and **2 hidden
redactions**. Its SHA-256 `proof_sha256` is
`6099b1a9400613bd45af2d33a611ca2f35062857c97770e052d070281f436b1c`; the demo
ledger key is
`4d140bbc2c081e3e59bd6eb1a0199c52b717d8ecc0123c648b029bc60cdb92d2`.

### What a hidden redemption does and does not hide

* Salts and commitments are **public** in the document. Hidden low-entropy
  values can be guessed by hashing candidates; commitments are **not
  encryption**.
* Structural metadata, hashes, ids and any unredacted copies of a value remain
  visible. On the sample, the two revealed `label` mirrors show the same value;
  hiding one opening card in the UI leaves the other copy visible.
* The original file is never modified or erased by redaction or by this page.

### Toggling openings in the page

Every redaction is shown; only redactions with an opening have a
**Hide opening / Reveal opening** switch. Hiding an opening:

* removes its value and salt from the opening card and marks it
  `WITHHELD IN VIEW`; the manifest commitment stays visible;
* removes it from the live tally (“Openings in view: 3 of 4 revealed, …”) and
  skips its live check (“Live check skipped — opening withheld in this view”);
* does **not** modify the document, re-run or change the verdict, or erase the
  value from the original proof. The document-level check result computed at
  load remains visible as “Document check at load”;
* if the original is loaded, its values are already in this tab and the
  anchoring checks used them regardless of the toggle.

Revealing an opening again recomputes
`fieldCommitment(path, opening.salt, opening.value)` with real BLAKE3 on the spot
and reports match/mismatch plus the measured recompute time. The opening tally
and the “Openings in view” scoreboard card update live. A by-design consequence:
the payload value can remain visible in a mirror redaction or in the original
panel, exactly as the source files carry it.

---

## 3. Browser implementation

* **BLAKE3** — pure JavaScript one-shot implementation with the full binary tree
  (`docs/verify-receipt.js`). Validated against the official BLAKE3 test vectors
  for input lengths 0, 1, 64, 1025, 16384 and 102400 bytes (single-chunk and
  multi-chunk), and against the Rust-produced commitment for every opening and
  every hidden redaction in the sample. On the tampered sample it reproduces the
  Rust CLI’s computed hash `ad2ddc531d44030179f0d81528c0d5b9c18d1080555eb54012e90a36d8fbef4a`
  for the altered `/snapshot/records/0/node/label`.
* **SHA-256** — pure JavaScript so `proof_sha256` works over any transport;
  tested against Node’s crypto across block boundaries.
* **Canonical JSON** — mirrors `crates/qat-verify-wasm/src/canonical.rs` (sorted
  keys by code point, compact, `JSON.stringify` string escaping, integer number
  formatting). **Numeric limit:** JS numbers are exact for integers within
  IEEE-754’s safe range and for round-trippable non-integers; values outside
  that (or `-0`) are reported as **unsupported** for commitment recomputation,
  never silently treated as a match or mismatch. The CLI remains authoritative.
* **Signature/chain verification** — not reimplemented: the real
  `docs/wasm/qat_verify.wasm` binary is loaded through the
  `docs/wasm/verify_shim.js` preview1 shim and run in the tab. `verify.html`,
  `qat_verify.wasm` and `verify_shim.js` were **not modified**; no new WASM was
  needed and no crate/Cargo files were changed.
* **Verifier logic** — `evaluateRedacted()` mirrors the checks of
  `qat proof verify-redacted` (`crates/qat-cli/src/redact.rs`), including strict
  schema (`deny_unknown_fields` equivalent), fixed recipe/notice, manifest
  markers, nested-path rejection, opening/salt/type rules, metadata consistency,
  reference match, commitments against the original and exact projection
  equality. It is an independent browser reimplementation, not a compiled copy of
  the Rust verifier; the test suite differentially checks it against the CLI on
  valid, unpinned, tampered and mismatched-original cases. For high-stakes use,
  run the CLI.
* **Pin field** — optional 64-hex ledger public key; the CLI requires
  `--public-key` for `ok`. Without it the page reports `anchored-unpinned` and is
  explicitly not a pass. A pin copied from the same document is not an
  independent trust anchor; obtain it out-of-band.
* **Safety/UI** — receipt content is rendered with `textContent`, never as HTML;
  files are read with `File.arrayBuffer()` and never uploaded. A 32 MB per-file
  cap applies. All assets are relative, so the folder works at a domain root or
  under a subpath.

---

## 4. Samples, CLI usage and regeneration

Demo data included with the page (no secrets; demo ledger key only):

| File | Purpose |
| --- | --- |
| `docs/wasm/sample.qat-proof` | signed original (7 records), existing sample |
| `docs/assets/verify-receipt/sample.redacted.json` | valid `qat.redacted-proof/1` projection of that original |
| `docs/assets/verify-receipt/sample-tampered.redacted.json` | same projection with one opening value changed on purpose (commitment mismatch) |
| `docs/wasm/sample-tampered.qat-proof` | existing tampered signed proof, for the invalid-WASM path |
| `docs/assets/verify-receipt/samples.js` | embedded texts used by “Try a clean sample” / “Try a tampered projection” (zero network after load) |
| `docs/assets/verify-receipt/build-samples.mjs` | regenerates `samples.js` from the files above |

The sample projection was generated with the real CLI:

```powershell
target\debug\qat.exe proof redact `
  --proof docs\wasm\sample.qat-proof `
  --out docs\assets\verify-receipt\sample.redacted.json `
  --fields /snapshot/records/0/node/label,/snapshot/records/2/node/attributes/path,/snapshot/records/0/node/attributes/note `
  --reveal /snapshot/records/0/node/label,/snapshot/records/2/node/attributes/path
```

That produced 6 redactions (mirrors expanded), 4 openings and 2 hidden
redactions. The tampered copy was produced by changing the opening value for
`/snapshot/records/0/node/label` from `"Agent - workspace assistant"` to
`"Agent - workspace adversary"` while leaving salt and commitments untouched.

CLI reference for the same sample:

```powershell
# full pass (what the page calls verified-against-original)
target\debug\qat.exe proof verify-redacted docs\assets\verify-receipt\sample.redacted.json `
  --original docs\wasm\sample.qat-proof `
  --public-key 4d140bbc2c081e3e59bd6eb1a0199c52b717d8ecc0123c648b029bc60cdb92d2

# tampered projection: rejected, computed ad2ddc53… for the altered opening
target\debug\qat.exe proof verify-redacted docs\assets\verify-receipt\sample-tampered.redacted.json `
  --original docs\wasm\sample.qat-proof `
  --public-key 4d140bbc2c081e3e59bd6eb1a0199c52b717d8ecc0123c648b029bc60cdb92d2
```

Try in the page: **Try a clean sample** → verdict `anchored-unpinned`; paste the
demo key into the pin field → `verified-against-original`; toggle openings;
**Try a tampered projection** → `rejected` (the original still shows `VALID`);
or drop `docs/wasm/sample-tampered.qat-proof` for `proof-invalid`. Dropping a
`.qat-proof` and a projection together pairs them; the original is used as the
anchor. Use **Clear receipts** to start over without reloading.

Regenerate the embedded samples after changing any sample file:

```powershell
node docs\assets\verify-receipt\build-samples.mjs
```

---

## 5. Deployment

**Prepared static files** (all under `docs/`):

```text
docs/verify-receipt.html
docs/verify-receipt.js
docs/assets/verify-receipt/samples.js
docs/assets/verify-receipt/sample.redacted.json
docs/assets/verify-receipt/sample-tampered.redacted.json
docs/assets/verify-receipt/build-samples.mjs
docs/assets/verify-receipt/screenshot-desktop.jpg   (test artifact)
docs/assets/verify-receipt/screenshot-mobile.jpg    (test artifact)
```

It reuses, read-only: `docs/wasm/qat_verify.wasm`, `docs/wasm/verify_shim.js`,
`docs/wasm/sample.qat-proof`, `docs/wasm/sample-tampered.qat-proof`,
`docs/assets/brand/favicon-32.png`.

Run locally (WASM fetch is blocked on `file://` in Chromium, so serve over HTTP):

```powershell
python -m http.server 8000 --directory docs
# http://127.0.0.1:8000/verify-receipt.html
```

On `file://` the projection-only checks can still run (the page embeds the
samples and BLAKE3/SHA-256 are pure JS), but the WASM original check will report
a load error — do not present that as a pass.

### `verify.steadywrk.app` vs a GitHub Pages path

* **Custom domain:** `verify.steadywrk.app` does **not resolve** today, and this
  environment has no DNS access, hosting credentials or deployment permission.
  Making it live requires adding a DNS `A`/`AAAA` or `CNAME` record for the
  subdomain pointing at the static host and configuring that host (for GitHub
  Pages: the repository’s Pages custom domain + HTTPS certificate). This was
  **not** done: no external deployment or network upload was performed.
* **GitHub Pages path (no DNS needed):** publish the contents of `docs/` (for
  example Pages source = `docs/`, or copy them to the Pages branch). The page
  then lives at `https://<owner>.github.io/<repo>/verify-receipt.html`, and the
  existing signed-proof page at `.../verify.html`. Every asset path in the new
  page is relative, so the subpath works unchanged.
* The new page links to `verify.html`, but **`verify.html` was not edited** to
  link back: upstream `main` recently changed `docs/verify.html` and
  `docs/wasm/qat_verify.wasm`, and this work was kept self-contained to avoid
  conflicts. Add a link to `verify-receipt.html` from `verify.html` once upstream
  work is merged (or from the site navigation).
* Upstream may advance `qat_verify.wasm` / `verify_shim.js` again. This page
  relies only on `window.QatVerifyWasm.run(url, text)` from the shim and the
  report fields `ok`, `records`, `head`, `bundle_hash`, `ledger_public_key`,
  `issued_at_us`, `first_invalid`, `checks`. Re-run the tests after any change to
  those files.

---

## 6. Tests

```powershell
$env:PLAYWRIGHT_MODULE='<path-to-node_modules>\playwright-core'
node tests\verify_receipt_browser.mjs

# core/Node checks only:
node tests\verify_receipt_browser.mjs --no-browser
```

Requires Node 26 and Playwright (`playwright-core`); the test discovers a
Chromium binary from `CHROMIUM_EXECUTABLE` or `%LOCALAPPDATA%\ms-playwright`
(headless shell or full Chromium). It starts a local HTTP server bound to
`127.0.0.1:0`, so no external network is used.

**Measured result of the last run on this machine (Windows, headless Chromium
via Playwright, 2026-12-26): 22 passed, 0 failed, 0 skipped** — 10 core/Node
checks and 12 browser checks. Measured in the final run: WASM 12.20 ms · BLAKE3
1.90 ms · full projection evaluation 9.10 ms (WASM + evaluate = 21.30 ms).
Timings vary by machine/run; the page always displays the live measured values
and never a fixed “<1ms” claim. Other runs here measured WASM 12.2–17.9 ms,
BLAKE3 1.1–3.0 ms and WASM + evaluate 21.3–47.7 ms.

Coverage:

* **Core (10):** BLAKE3 official vectors (0, 1, 64, 1025, 16384, 102400 bytes,
  including multi-chunk tree mode) and “abc”; SHA-256 vs Node crypto across block
  boundaries; field commitments for every opening and hidden redaction against
  the Rust manifest; tampered computed hash equals the Rust CLI value; WASM via
  the Node shim on clean and tampered proofs; `evaluateRedacted` on
  valid+pinned → `verified-against-original`, unpinned → `anchored-unpinned`,
  no original → `self-consistent-only`, tampered → `rejected`, mismatched
  original → `rejected`; recipe/marker/extra-field tampering; differential
  against `target/debug/qat proof verify-redacted` for valid, tampered and
  unpinned cases (skipped only if the CLI binary is absent).
* **Browser (12):** load + WASM preload; all requests same-origin; in-page BLAKE3
  vectors and Rust commitment match; clean sample verdict and scoreboard;
  measured timing regex; pin → full pass; opening hide (value and salt removed
  from DOM, live tally and “Openings in view” update, verdict unchanged, mirror
  copy remains visible) and reveal (live BLAKE3 recompute shows match); tampered
  projection rejected with the same computed hash while the original stays
  `VALID`; projection-only is not a pass (reference rows `UNVERIFIED`); valid
  proof upload (`proof-verified`, 7 records, head/bundle hash, timing); tampered
  proof upload (`proof-invalid`, failing checks); drag-and-drop of both files
  together then pin → verified; zero network requests after load and no
  external/third-party hosts; no console/page errors, no failed/4xx requests;
  responsive at 390 px with no horizontal overflow. Screenshots are written to
  `docs/assets/verify-receipt/screenshot-desktop.jpg` and
  `screenshot-mobile.jpg`.

Claims check (run from `python/`, so `qat_bench` is importable):

```powershell
cd python
python -m qat_bench claims check
# claims check: OK (6 claim(s), max level L1)
# scanned: … docs/verify-receipt.html … ; site baseline: 123 pre-existing violation(s) unchanged
```

The static HTML contains no numeric performance claims (the recipe summary says
“ten steps”, not “10 steps”); timings are measured at runtime and rendered by
JavaScript. No shared tracked files were modified for this feature, so
`tests/aegis_browser.mjs` and the `qat-verify-wasm` Rust tests were not re-run;
the new suite exercises `qat_verify.wasm` + `verify_shim.js` directly.

---

## 7. Exact limits and non-goals

* **The projection is not signed.** `verified-against-original` means the
  original verified and the projection was recomputed against it. It never means
  an Ed25519 signature covers the projection.
* **No full pass without the original and a pin.** Missing original →
  `self-consistent-only`; missing pin → `anchored-unpinned`. Both are explicit
  non-passes. The page does not discover keys; a pin from the same document is
  not out-of-band.
* **Commitments are not encryption.** Public salts allow guessing low-entropy
  hidden values; hidden content may remain visible through structure, hashes,
  ids, mirrors or the original proof. Toggling in the UI hides values only from
  the screen — not from the files, memory, or the original.
* **Numeric canonicalisation.** Commitments for values containing integers
  outside JS’s safe range or non-round-trippable numbers are reported as
  `unsupported`, not judged. Use the CLI for such documents.
* **Independent reimplementation.** The browser mirrors the Rust recipe and was
  differentially tested on the sample, tampered and mismatched cases; it is not
  a compiled copy of the Rust verifier and does not establish equivalence for
  arbitrary documents. The official
  `qat proof verify-redacted <file> --original <original> --public-key <key>`
  remains the reference.
* **No timestamp/anchor/transparency-log check, no revocation, no key
  discovery, no hardware attestation, no audit of the producer’s honesty or
  custody.** WASM verifies the file it is given with the key embedded in it
  unless an out-of-band pin is supplied.
* **Trust in the page itself.** The browser runs JavaScript and WASM served by
  whoever hosts the page; a compromised site could alter the verifier. This
  static bundle is not a reproducible-build or code-signing attestation. Use a
  copy you trust and compare against the CLI.
* **Transport/hosting.** WASM needs an HTTP(S) static server (or a browser
  willing to fetch wasm from `file://`); there is no service worker/offline
  cache. The custom domain `verify.steadywrk.app` remains unresolved.

---

## 8. Files

Added (untracked, exclusive scope):

* `docs/verify-receipt.html` — the standalone page (inline CSS, no CDN).
* `docs/verify-receipt.js` — pure-JS BLAKE3/SHA-256/canonical JSON, public
  `window.QatReceipt` API, the projection verifier and the UI.
* `docs/assets/verify-receipt/sample.redacted.json` — valid CLI-generated
  projection.
* `docs/assets/verify-receipt/sample-tampered.redacted.json` — tampered opening.
* `docs/assets/verify-receipt/samples.js` — embedded demo texts.
* `docs/assets/verify-receipt/build-samples.mjs` — regeneration script.
* `docs/assets/verify-receipt/screenshot-desktop.jpg`, `screenshot-mobile.jpg` —
  test artifacts.
* `tests/verify_receipt_browser.mjs` — Node + Playwright test suite.
* `docs/VERIFY_RECEIPT.md` — this file.

Not modified: `docs/verify.html`, `docs/wasm/qat_verify.wasm`,
`docs/wasm/verify_shim.js`, `docs/wasm/sample*.qat-proof`,
`crates/**`, `Cargo.toml`, `Cargo.lock`, evidence files, and any existing
docs page. No git commit or push, no external deployment.
