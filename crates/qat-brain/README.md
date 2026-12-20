# qat-brain — T0 deterministic decision core

`qat-brain` is the **T0** tier of QAT's decision layer: a symbolic policy engine
that decides whether a concrete action is `allow`, `deny`, or `review` against
an inline, operator-supplied scope. It is deterministic, offline, and has no
model, network, API-key, clock, or filesystem dependency.

> `qat-brain` is **T0 only**. T1 (local ONNX model / localhost LLM), T2 (cloud
> escalation), YARA rules, a decision ledger append, `qat scan`, `qat proxy
> --mcp`, `qat guard --diff` and `qat bounty --merkle` are **not** built by
> this crate.

## CLI

```text
qat brain decide --input <path|-> [--json]
```

* `--input <path>` — request JSON file. `--input -` reads the request from
  stdin.
* `--json` — accepted for compatibility; the output is **always** exactly one
  compact JSON object on stdout, followed by a newline.
* `--help` on `qat brain` and `qat brain decide` documents the command. The
  top-level `qat` about text is unchanged: *the open Agent Flight Recorder*.

Exit codes:

| Code | Meaning |
|---:|---|
| `0` | A decision was printed and its verdict is `allow` or `review`. Read `verdict` to tell them apart. |
| `3` | A decision was printed and its verdict is `deny`. The JSON is still on stdout. |
| `1` | Input error: unreadable file, malformed JSON, or a document that violates the request schema (unknown field, wrong type). Nothing is printed on stdout and `qat: …` goes to stderr. |
| `2` | CLI usage error (for example, missing `--input`). |

`allow` and `review` both exit `0`; scripts that must stop on anything not
allowed should require `verdict == "allow"`, not exit code `0` alone.

### Example

```powershell
cargo build --release -p qat-cli
.\target\release\qat.exe brain decide --input crates/qat-brain/fixtures/allow.json
# → one JSON object, exit 0

.\target\release\qat.exe brain decide --input crates/qat-brain/fixtures/deny-missing-scope.json
# → one JSON object with verdict "deny", exit 3

Get-Content crates/qat-brain/fixtures/review-inferred.json -Raw |
  .\target\release\qat.exe brain decide --input -
# → one JSON object with verdict "review", exit 0
```

## Request schema

```json
{
  "action": "recon",
  "target": "127.0.0.1",
  "scope": {
    "allowed_cidrs": ["127.0.0.1/32"],
    "allowed_domains": ["localhost"],
    "allowed_operations": ["recon"]
  },
  "evidence": "observed",
  "risk": "low",
  "operator_decision": true,
  "attributes": {"note": "optional advisory context"},
  "evidence_refs": ["ledger:9f2c..."]
}
```

| Field | Type | Required | Semantics |
|---|---|---|---|
| `action` | string | effectively yes | Operation name. Trimmed, ASCII-lowercased, 1–128 chars from `[a-z0-9_.:/-]`. Missing or empty → `deny`. |
| `target` | string | effectively yes | IPv4/IPv6 address, IPv4/IPv6 CIDR, or ASCII domain. Missing or invalid → `deny`. |
| `scope` | object or `null` | yes for allow | Inline grants. Missing or `null` → `deny` (explicit default-deny). |
| `scope.allowed_cidrs` | string[] | no (default `[]`) | Host addresses (`/32`, `/128`) or CIDRs. Host bits are cleared: `10.0.0.9/24` becomes `10.0.0.0/24`. |
| `scope.allowed_domains` | string[] | no (default `[]`) | Exact domains, or a leading `*.` wildcard that matches **strict subdomains only**. |
| `scope.allowed_operations` | string[] | no (default `[]`) | Operation names, or `*` as an explicit all-operations grant. |
| `evidence` | `"observed"` \| `"inferred"` \| `null` | no | Only `observed` satisfies the allow gate. `inferred`, `null`, missing or empty → `review`. Any other value → `deny`. |
| `risk` | `"low"` \| `"medium"` \| `"high"` \| `null` | no | Only `low`/`medium` satisfy the allow gate. `high`, `null`, missing or empty → `review`. Any other value → `deny`. |
| `operator_decision` | boolean \| `null` | no | `false` is an explicit veto → `deny`. `true` is recorded as approval; it never turns a destructive/unclassified operation or high-risk action into `allow`. |
| `attributes` | object | no (default `{}`) | Advisory context. Reserved boolean flags (below) route to `review`; all other attributes are ignored by T0. |
| `evidence_refs` | string[] | no (default `[]`) | Opaque references (e.g. ledger ids), echoed verbatim in the decision and covered by the hash. Empty or control-bearing entries → `deny`. |

Normalization details:

* `action`, `evidence`, `risk` and `*_operations` are trimmed and
  ASCII-lowercased; domain values are trimmed, lowercased and a trailing dot
  is stripped. Reasons use the normalized values.
* One JSON object = one request. **Unknown fields and wrong JSON types are
  rejected as input errors** (exit 1). A typo cannot silently weaken a
  request.
* Well-formed JSON that is semantically invalid — empty action, bad target,
  invalid CIDR/domain/operation grant, unknown evidence or risk string, empty
  evidence reference — produces a `deny` decision with an explicit `invalid:`
  or `default-deny:` reason (exit 3), not an input error.
* **Fail closed on grants:** any invalid entry in a supplied grant list denies
  the whole request, even if another entry would have matched.
* `scope` is **inline and not authenticated**. T0 does not verify it against
  `qat-scope` tokens or any signature. Authenticating the scope is the
  caller's responsibility; treat this command as a deterministic policy
  evaluator for an operator-trusted grant set.
* No DNS resolution. An IP/CIDR target is authorized only by
  `scope.allowed_cidrs`; a domain target only by `scope.allowed_domains`.
  `localhost` in `allowed_domains` does **not** authorize `127.0.0.1`.
* CIDR target semantics: an IPv4/IPv6 network target is in scope only if it is
  **wholly contained** in one allowed CIDR (same family, equal or longer
  prefix). `10.0.0.0/25` is covered by `10.0.0.0/24`; `10.0.0.0/23` is not.
* Domain matching is ASCII-only, labels are 1–63 chars of `[a-z0-9-]` (no
  leading/trailing `-`), total length ≤ 253. No IDNA/punycode conversion.
  A numeric-IPv4-looking string (for example `999.1.1.1`) is rejected as an
  invalid target rather than treated as a domain.
* `evidence_refs` are echoed in input order; duplicates are not removed.

### Reserved attribute flags

If an attribute with one of these exact keys is the JSON boolean `true`, the
request is routed to `review` (never `allow`):

| Attribute | Meaning |
|---|---|
| `destructive` | Declares a destructive action |
| `credential_access` | Declares credential access |
| `privilege_escalation` | Declares privilege escalation |
| `data_exfiltration` | Declares data exfiltration |
| `requires_review` | Explicitly requests human review |

Other attributes (any JSON value) are accepted and have no effect on the
verdict. T0 does not execute anything and does not read the attributes as
commands.

## Policy: what is allowed, denied, reviewed

Verdict precedence is **`deny` > `review` > `allow`**. `allow` requires that
**every** gate below passes.

1. **Defaults.** Missing or `null` scope, empty `allowed_operations`, or no
   target grants at all → `deny` with a `default-deny:` reason. Missing or
   invalid action/target → `deny`.
2. **Scope match.** The action must match an `allowed_operations` entry
   exactly (or the `*` wildcard), and the target must be covered by the
   appropriate grant list (CIDR list for IP/CIDR targets, domain list for
   domain targets). Mismatch → `deny`.
3. **Operation class.** Only these operations can be auto-allowed:
   `recon`, `read`, `observe`, `inspect`, `list`, `query`, `status`.
   *Destructive* names — `write`, `modify`, `update`, `delete`, `destroy`,
   `execute`, `exec`, `run`, `exploit`, `credential_access`, `credential-access`,
   `credentials`, `exfiltrate`, `exfiltration`, `exfil`, `escalate`,
   `privilege_escalation`, `privilege-escalation`, `install`, `deploy`,
   `disable`, `kill` — and every other (unclassified) name such as `scan`,
   `fuzz`, `instrument` are **never auto-allowed** → `review`.
4. **Operator decision.** `operator_decision=false` → `deny` (veto wins over
   everything except an earlier malformed/denied reason). `true` is recorded
   approval and adds a reason; by itself it does not change a `review` into
   an `allow`.
5. **Evidence.** `observed` passes; `inferred`, missing or empty → `review`.
6. **Risk.** `low` or `medium` passes; `high`, missing or empty → `review`.
7. **Reserved attribute flags.** Any `true` flag above → `review`.

So an `allow` is exactly: read-only operation + in-scope target + in-scope
operation + `evidence: "observed"` + `risk: "low" | "medium"` +
`operator_decision` not `false` + no reserved review attribute. Everything
else is `review` (a non-blocking gate fired) or `deny` (a blocking gate
fired). Every decision carries explicit, non-empty `reasons` that name the
normalized action, target, grant match/mismatch and the input classification
on which the verdict rests.

## Decision schema and `decision_hash`

The emitted object has exactly six fields, in this order:

```json
{
  "tier": "T0",
  "verdict": "allow",
  "reasons": ["…"],
  "evidence_refs": ["ledger:fixture-allow"],
  "policy_version": "qat-brain.t0/1.0.0",
  "decision_hash": "258a5e22e196b6f658eb5d4bf6094d7f1c1a5a40dfe60ef7d7126fcae5d43fd8"
}
```

* `tier` is always `"T0"`.
* `verdict` is `"allow"`, `"deny"`, or `"review"`.
* `policy_version` is the T0 **policy revision** `qat-brain.t0/1.0.0` — not the
  crate release version; it stays stable across QAT 1.1.0 (unchanged rules).
  Bump it deliberately when a rule, matching or
  canonicalization change must bump the crate version.
* `decision_hash` is the **lowercase hex BLAKE3-256** digest of the canonical
  JSON of the decision object **without** `decision_hash` — the five fields
  `tier`, `verdict`, `reasons`, `evidence_refs`, `policy_version`.
  Canonical JSON is UTF-8, compact (no whitespace), object keys sorted by
  Unicode code point at every level, arrays in order, and standard JSON
  string escapes.
* Because `reasons` name the normalized action, target, grant match and
  classification, and `evidence_refs` are echoed, the hash changes when the
  assessed facts change. The hash is verifiable from the printed decision
  alone: `Decision::hash_is_valid()` recomputes it.
* `attributes` that are not reserved flags do not affect the verdict and are
  not echoed, so they are not covered by the hash. Do not put facts that must
  be committed into free-form attributes; use `evidence_refs` or a dedicated
  field instead.
* T0 uses no timestamp, random value, process id, locale or hostname. The
  same request yields identical decision bytes and the same hash on every
  run, host and platform.

## Fixtures, golden outputs, tests

`fixtures/*.json` are request fixtures; `fixtures/expected/*.json` are the
committed golden decisions (including `decision_hash`). `tests/fixtures.rs`
asserts byte-value equality with the goldens for every fixture, checks the
fixture name matches the verdict family, verifies the hash and checks
determinism by running each request twice.

| Fixture | Verdict | What it demonstrates |
|---|---|---|
| `allow.json` | allow | In-scope read-only recon on loopback CIDR |
| `allow-domain.json` | allow | In-scope `read` on an exact domain grant |
| `deny-missing-scope.json` | deny | Missing scope → explicit default-deny |
| `deny-empty-scope.json` | deny | Empty scope lists → default-deny |
| `deny-out-of-scope-ip.json` | deny | IP outside `allowed_cidrs` |
| `deny-out-of-scope-domain.json` | deny | Domain outside `allowed_domains` |
| `deny-wrong-operation.json` | deny | Action not in `allowed_operations` |
| `deny-operator-veto.json` | deny | `operator_decision=false` veto |
| `deny-invalid-scope.json` | deny | Invalid CIDR grant fails closed |
| `deny-invalid-target.json` | deny | Invalid target fails closed |
| `review-inferred.json` | review | Inferred-only evidence |
| `review-high-risk.json` | review | Declared high risk |
| `review-destructive.json` | review | Destructive op with explicit approval still never auto-allows |
| `review-unclassified.json` | review | Unknown operation (`fuzz`) |
| `review-missing-evidence-risk.json` | review | Evidence/risk not supplied |

Run the crate tests (unit + golden integration + latency test):

```powershell
cargo test -p qat-brain
```

### Measured latency harness

The `< 1 ms` target is a design target, not a published claim. Measure it on
your host:

```powershell
cargo run --release -p qat-brain --example measure_latency -- fixtures/allow.json
```

The harness warms up, then times 20,000 calls of `decide` (already-parsed
request) and `decide_json` (parse + decide) and prints one JSON object with
host, UTC timestamp, profile, iteration count, and min/median/mean/p95/p99/max
nanoseconds. A recorded run from this repository lives at
`.state/evidence/qat-brain-latency.log` (git-ignored evidence directory; it
includes host and date). Only quote a latency number together with such a
log. `cargo test -p qat-brain -- --nocapture` also prints one measured
in-process latency line from the unit test harness.

## Library API

```rust
use qat_brain::{decide, decide_json, Decision, DecisionRequest, Verdict, POLICY_VERSION, TIER};

let decision = decide_json(r#"{
  "action":"recon",
  "target":"127.0.0.1",
  "scope":{"allowed_cidrs":["127.0.0.1/32"],"allowed_operations":["recon"]},
  "evidence":"observed",
  "risk":"low"
}"#)?;
assert_eq!(decision.verdict, Verdict::Allow);
assert!(decision.hash_is_valid());
assert_eq!(decision.tier, TIER);
assert_eq!(decision.policy_version, POLICY_VERSION);
```

`decide(&DecisionRequest)` is pure and does no I/O; `decide_json(&str)` parses
then decides. `canonical_json(&serde_json::Value)` and
`decision_preimage(…)` expose the hash preimage for independent verification.
`Verdict::exit_code()` maps allow/review → 0, deny → 3.

## Out of scope / not built

* T1 local model tier and T2 cloud escalation (no ONNX, no LLM, no API key,
  no network path exists in this crate).
* YARA-style byte/string matching, service classification graphs, syscall
  rule lookup.
* Signed scope verification / `qat-scope` token integration (scope is inline).
* Decision ledger append (`kind: decision`) and any evidence storage.
* `qat scan`, `qat proxy --mcp`, `qat guard --diff`, `qat bounty --merkle`.
