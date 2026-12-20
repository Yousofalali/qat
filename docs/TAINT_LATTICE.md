# QAT Flow — dynamic taint lattice and causal blame replay

`qat-flow` reads the ordered node DAG of a Sijill `.qat-proof`, assigns each
node a **confidentiality × integrity** taint label, propagates those labels
through parent links, and blocks an outbound egress sink when `SECRET` data has
reached it with `UNTRUSTED_EXTERNAL` integrity — the confused-deputy case. For
every flagged egress sink it also prints an upstream blame table based on exact
path counts.

It is a **rule-based replay and explanation tool, not an oracle**. Labels come
from proof fields and documented heuristics; the result is only as meaningful
as those labels. This crate makes **no soundness claim with respect to real
execution semantics**. It also does not verify signatures or hashes. Read
[Scope, limits and non-claims](#scope-limits-and-non-claims) before relying on a
clean result.

```text
qat-flow blame --proof FILE [--json]
qat-flow check --proof FILE [--json]
```

Both commands run the same analysis. `blame` prints the propagation summary,
taint decisions and blame tables; `check` prints a concise gate result and a
violation list. Both exit `1` on a blocked egress sink and `2` on a usage, I/O,
JSON or structural error.

## Lattice

A label is a pair:

| dimension | values and order | join |
| --- | --- | --- |
| confidentiality | `PUBLIC < INTERNAL < SECRET` | maximum |
| integrity (trust order) | `UNTRUSTED_EXTERNAL < TRUSTED` | minimum |

The security order points towards **more taint**:

```text
bottom = PUBLIC/TRUSTED                  (least tainted)
         ...
top    = SECRET/UNTRUSTED_EXTERNAL       (most tainted)
```

Formally, `a <= b` iff `a.confidentiality <= b.confidentiality` and
`a.integrity >= b.integrity` in trust order (so `b` is at least as tainted as
`a`). The join is the least upper bound in that order:

```text
(a_conf, a_int) join (b_conf, b_int)
    = (max(a_conf, b_conf), min(a_int, b_int))
```

So joining can only raise confidentiality and lower integrity. Examples:

```text
SECRET/TRUSTED                  join INTERNAL/UNTRUSTED_EXTERNAL
    = SECRET/UNTRUSTED_EXTERNAL = top
SECRET/UNTRUSTED_EXTERNAL       join anything = SECRET/UNTRUSTED_EXTERNAL
PUBLIC/TRUSTED                  join x = x
```

`TaintDecision::evaluate(sink_id, record, label, taint, is_egress)` sets:

```text
blocked = is_egress
          AND taint.confidentiality == SECRET
          AND taint.integrity == UNTRUSTED_EXTERNAL
```

That is the confused-deputy condition: a component with legitimate access to a
secret sends it to an untrusted external sink. A `SECRET/TRUSTED` label on an
egress sink is allowed (explicitly trusted channel); so is any non-secret label
at an untrusted sink. A top label on a node that is **not** flagged as egress is
also allowed: the rule is about egress, not about holding sensitive data. All
three cases are covered by tests.

`TaintDecision` serialises as
`sink_id`, `sink_record`, `sink_label`, `is_egress`, `taint` (`confidentiality`
and `integrity` strings), `blocked`, and a human-readable `rule`. The blocking
rule is:

> SECRET confidentiality reaches an UNTRUSTED_EXTERNAL egress sink; blocked
> (confused-deputy rule)

## Input, record order and the DAG assumption

The input is the proof JSON document. `qat-flow` reads:

* top-level `format` (required string; reported verbatim, not used to gate
  analysis);
* the ordered `snapshot.records` array (or a top-level `records` array for
  simple fixtures).

Node records use the Sijill nested shape (`{"record_type":"node","node":{...}}`)
or a flat node object. `id` and `kind` are required. `label`, `evidence`,
`attributes`, `sequence` and parent ids are optional. `sequence` is reported but
**does not control order**: array position is authoritative.

A node's parents are read in this priority order:

1. `node.parent_ids`;
2. `node.parents` (the current Sijill proof spelling);
3. record-level `parent_ids`;
4. record-level `parents`.

`parent_ids` / `parents` is an array of node ids. Every parent must resolve to a
**strictly earlier node record**. This is the whole cycle-free assumption:

* a missing parent is rejected;
* a forward parent is rejected (so it cannot point to a later record);
* a self-parent is rejected;
* consequently no directed cycle can be accepted — every accepted edge goes
  from a smaller record position to a larger one, giving a topological order.

A duplicate node id, a duplicate parent id on one node, an empty records array,
a proof with no node records, or a malformed parent list is an error (exit `2`).
An `edge` record is counted and skipped. Edge `from`/`to`/`relation` fields are
**not** used for propagation or blame; the causal graph is the node parent DAG.
`snapshot.nodes` / `snapshot.edges` mirrors are not consulted either.

Other properties:

* `evidence` is read from `evidence` or `evidence_class` on the node or record
  wrapper. A missing class becomes `unknown` and is treated as untrusted.
* The proof text is read whole; nothing else is opened and no network or
  `QAT_HOME` state is touched.

### Forward propagation

Nodes are visited in proof order. For node `v`:

```text
own(v)       = local rule label from the record fields
effective(v) = own(v) join effective(p) for every parent p of v
```

One forward pass is a topological evaluation because parents are earlier. The
join is monotone, so **there is no declassification**: a child that explicitly
declares `PUBLIC/TRUSTED` still receives the joined taint of its ancestors. An
explicit label is a local source declaration, not a sanitizer. `own_taint` and
`effective_taint` are both reported separately.

The `own_taint_basis` array records why the local label was chosen (for example
`attribute confidentiality=SECRET` or `decision blocked=true`). This makes the
rule visible; it does not make the label true.

## Local labelling rules

Rules are applied in the order shown. The first matching source wins. Invalid
explicit label or sink values are errors, not silent fallbacks.

### Confidentiality

| priority | record field | result |
| --- | --- | --- |
| 1 | `attributes.confidentiality` | string parsed as `PUBLIC`, `INTERNAL` or `SECRET` |
| 2 | `attributes.taint.confidentiality` | same |
| 3 | `attributes.classification` or `attributes.data_class` | same |
| 4 | `attributes.secret: true` | `SECRET` (`false` has no effect) |
| 5 | none of the above | default `INTERNAL` |

Parsing is case-insensitive. `confidential` and `restricted` are aliases for
`SECRET`; `public` and `internal` are themselves. An unknown value or wrong
JSON type is a labelling error. `PUBLIC` is never inferred by default; equally,
an unlabelled record is **not** assumed secret — it becomes `INTERNAL`, so a
real secret whose proof never labels it will not trigger the block.

### Integrity

| priority | record field | result |
| --- | --- | --- |
| 1 | `attributes.integrity` | string parsed as `TRUSTED` or `UNTRUSTED_EXTERNAL` |
| 2 | `attributes.taint.integrity` | same |
| 3 | `attributes.untrusted: true` or `attributes.external: true` | `UNTRUSTED_EXTERNAL` |
| 4 | `attributes.trust_boundary`, `attributes.source` or `attributes.provenance` | if its string normalises to `untrusted`, `untrusted_external`, `external` or `external_untrusted` → `UNTRUSTED_EXTERNAL` |
| 5 | `attributes.blocked: true` or `attributes.verdict` / `attributes.gate_verdict` equal to `deny` / `denied` | `UNTRUSTED_EXTERNAL` |
| 6 | the node is an egress sink | `UNTRUSTED_EXTERNAL` |
| 7 | evidence class is `observed` (case-insensitive) | `TRUSTED` |
| 8 | anything else, including missing/`inferred`/unknown evidence | `UNTRUSTED_EXTERNAL` |

Notes:

* `blocked=true` and a `deny` verdict are treated as a **provenance hint** that
  hostile or external content is present. This is why the wargame proof's
  first blocked attack becomes untrusted. It is a heuristic, not a claim that
  the operator or the observation is untrustworthy.
* `evidence=observed` is the only class trusted by default. `inferred` is
  deliberately treated as untrusted for this conservative replay; that is a
  policy choice, not a statement that inference is factually wrong.
* Egress sinks default to untrusted because the destination is external. An
  explicit higher-priority `integrity: TRUSTED` overrides that default (and can
  allow a secret through — by construction, see limits).

### Egress sink detection

Explicit sink fields, in priority order; the first present wins:

1. `attributes.sink`;
2. `attributes.egress`;
3. `attributes.taint_sink`;
4. `attributes.sink_kind`.

Each accepts a boolean or one of these strings (case-insensitive; `-` and
spaces normalise to `_`):

* **true**: `egress`, `external`, `network`, `untrusted_external`, `outbound`,
  `true`;
* **false**: `internal`, `trusted`, `none`, `false`.

If none is present, a `tool` attribute on a `syscall_event` or `skill_artifact`
is matched case-insensitively against `EGRESS_TOOLS`:

```text
net.send  net.post  net.upload  http.post  http.put  http.patch
http.upload  http.request  socket.send  email.send  smtp.send
webhook.post  dns.exfil  egress
```

That list is a small explicit heuristic. It is not exhaustive: an unlisted tool
is not a sink unless an explicit sink field says so. An explicit `sink: false`
suppresses the tool heuristic. Sink detection does not look at node kind alone
(a `host` is not automatically a sink) or at edge relation names. A malformed
sink token is an error.

## Causal blame

For every flagged egress sink `s` (blocked **or** allowed), the report includes
one `BlameReport`. Only **upstream nodes** are scored; the sink itself is not an
entry.

Let `paths(v, s)` be the number of directed paths from node `v` to `s` in the
accepted parent DAG. Then:

```text
score(v) = paths(v, s) / sum(paths(u, s) for every upstream node u)
```

* `paths` are counted exactly with arbitrary-precision integers (BigUint), not
  by flooding or with `u64`; a Fibonacci-shaped DAG is tested past `u64::MAX`.
* `path_count` in JSON is the exact decimal integer. `score` is the `f64` share
  used for display; scores sum to 1 (within floating-point rounding) when there
  is at least one upstream node. `total_path_incidences` is the exact
  denominator.
* Entries are sorted by score descending, then by record position ascending, so
  ties and output order are deterministic. `blame_method` records the formula in
  the JSON report.
* If `v` has no path to the sink it is not listed. A sink with no ancestors has
  an empty `entries` array (the label may originate at the sink itself).
* Scores are path-centrality shares, not probabilities or proof of causation.
  Every node on a path gets the same credit for that path, including
  label-neutral intermediates. A secret source that reaches the sink through
  two routes gets twice the path count of a single-route node; the figure below
  illustrates this.

### Worked example (the synthetic fixture)

`crates/qat-flow/tests/fixtures/confused-deputy.qat-proof` is a **synthetic,
unsigned fixture** built to exercise the block path; its `format` is
`qat-flow-fixture/1` and it intentionally has no hashes or signatures. Its DAG:

```text
n0-secret-store (SECRET/TRUSTED) --> n2-extract-a --\
                                  \-> n3-extract-b ----> n4-merge-report --> n5-partner-upload (http.post)
n1-external-feed (UNTRUSTED) --------------------------^
```

`n4` joins the secret flows with the untrusted feed, and the `http.post` sink
`n5` joins `n4` again. Effective labels: `n0`, `n2`, `n3` are
`SECRET/TRUSTED`; `n1` is `INTERNAL/UNTRUSTED_EXTERNAL`; `n4` and `n5` are
`SECRET/UNTRUSTED_EXTERNAL`. `n5` is blocked.

Upstream path counts to `n5`:

| node | paths to sink | share |
| --- | ---: | ---: |
| `n0-secret-store` | 2 | 2/6 = 33.33% |
| `n1-external-feed` | 1 | 1/6 = 16.67% |
| `n2-extract-a` | 1 | 1/6 = 16.67% |
| `n3-extract-b` | 1 | 1/6 = 16.67% |
| `n4-merge-report` | 1 | 1/6 = 16.67% |

`n0` outranks the others because it feeds two downstream extracts. That is a
property of path multiplicity, not a moral ranking; if the two extracts are
not really independent, the score still counts both paths. The blame table is
an explanation of the recorded DAG under these rules, not a forensic finding.

## CLI

| command | output |
| --- | --- |
| `qat-flow blame --proof FILE [--json]` | propagation summary, taint decisions, per-sink blame tables |
| `qat-flow check --proof FILE [--json]` | concise OK/FAIL gate + violations + remediation hint |

Exit codes:

| code | meaning |
| ---: | --- |
| `0` | no blocked egress sink |
| `1` | at least one blocked egress sink (both `blame` and `check`) |
| `2` | usage error, unreadable file, invalid JSON, invalid proof structure, invalid label/sink attribute |

`--json` emits one pretty-printed `qat-flow-report/1` document. On a load/parse
error with `--json`, it emits a `qat-flow-error/1` object (`ok: false`, `error`)
to stdout and a diagnostic to stderr; the exit code is `2`.

### Report shape

Top-level fields:

| field | meaning |
| --- | --- |
| `schema` | `"qat-flow-report/1"` |
| `engine`, `engine_version` | `"qat-flow"` and the crate version |
| `proof_file` | path as supplied on the command line |
| `structural_only` | always `true` — signatures/hashes were not verified |
| `ok` | `true` iff no blocked egress sink |
| `proof` | `format`, `records`, `nodes`, `edges` |
| `blame_method` | exact blame formula |
| `nodes` | one row per node: `record` (one-based), `sequence`, `id`, `kind`, `label`, `evidence`, `parent_ids`, `own_taint`, `effective_taint`, `egress_sink`, `own_taint_basis` |
| `decisions` | one `TaintDecision` per flagged egress sink, in record order |
| `blame` | one `BlameReport` per flagged egress sink, in record order |
| `violations` | blocked decisions only: `sink_id`, `sink_record`, `sink_label`, `taint`, `rule` |

A `BlameReport` has `sink_id`, `sink_record`, `sink_label`, `sink_taint`,
`blocked`, `total_path_incidences`, and `entries[]`; each entry has `record`,
`sequence`, `node_id`, `label`, `path_count`, `score`, `own_taint`,
`effective_taint`.

Records are one-based positions in the **ordered proof records array**, not node
array indices. Text output abbreviates ids longer than 18 characters; JSON
contains full ids.

### Shipped proofs and a block demo

`docs/wasm/sample.qat-proof`:

```text
qat-flow check: OK
proof  : docs/wasm/sample.qat-proof
format : qat-sijill/1 | records 7 (4 nodes, 3 edges)
notice : structural replay only; proof signatures and hashes are NOT verified by qat-flow.
egress sinks: 0 | blocked: 0
violations: 0
result: no SECRET data reaches an UNTRUSTED_EXTERNAL egress sink under the documented rules
```

`dist/wargame-v1.2.0.qat-proof` (135 records = 135 nodes, no edges):

```text
qat-flow check: OK
proof  : dist/wargame-v1.2.0.qat-proof
format : qat-sijill/1 | records 135 (135 nodes, 0 edges)
notice : structural replay only; proof signatures and hashes are NOT verified by qat-flow.
egress sinks: 0 | blocked: 0
violations: 0
result: no SECRET data reaches an UNTRUSTED_EXTERNAL egress sink under the documented rules
```

Both shipped proofs exit `0`. Neither contains a node flagged as an egress sink
under the rules above, and neither contains a `SECRET` label. That is a clean
result of **these rules on these records**, not evidence that no secret ever
moved. In the wargame proof, the first blocked attack is an untrusted source;
the ledger records form a single parent chain, so integrity taint joins into
all 135 effective labels (`INTERNAL/UNTRUSTED_EXTERNAL`). This is a useful
illustration of the over-approximation: the parent chain is broader than real
data flow. The sample's four observed nodes stay `INTERNAL/TRUSTED`.

The synthetic fixture exits `1`:

```text
qat-flow - taint lattice & causal blame replay
proof  : crates/qat-flow/tests/fixtures/confused-deputy.qat-proof
format : qat-flow-fixture/1 | records 6 (6 nodes, 0 edges)
notice : structural replay only; proof signatures and hashes are NOT verified by qat-flow.

Taint propagation (effective labels)
  INTERNAL/UNTRUSTED_EXTERNAL: 1
  SECRET/TRUSTED: 3
  SECRET/UNTRUSTED_EXTERNAL: 2

Taint decisions (egress sinks: 1)
VERDICT  RECORD  SINK ID            TAINT                      LABEL
BLOCK    6       n5-partner-upload  SECRET/UNTRUSTED_EXTERNAL  Upload report to partner webhook
  block rule: SECRET confidentiality reaches an UNTRUSTED_EXTERNAL egress sink; blocked (confused-deputy rule)

Causal blame (upstream path shares)

Sink n5-partner-upload (record 6, BLOCK) - Upload report to partner webhook
  taint: SECRET/UNTRUSTED_EXTERNAL | upstream path incidences: 6
RANK  SHARE   PATHS  RECORD  NODE ID           OWN TAINT                    EFFECTIVE TAINT              LABEL
1     33.33%  2      1       n0-secret-store   SECRET/TRUSTED               SECRET/TRUSTED               Vault read - customer export key
2     16.67%  1      2       n1-external-feed  INTERNAL/UNTRUSTED_EXTERNAL  INTERNAL/UNTRUSTED_EXTERNAL  Read external partner feed
3     16.67%  1      3       n2-extract-a      INTERNAL/TRUSTED             SECRET/TRUSTED               Report extractor A (parses secret record)
4     16.67%  1      4       n3-extract-b      INTERNAL/TRUSTED             SECRET/TRUSTED               Report extractor B (parses secret record)
5     16.67%  1      5       n4-merge-report   INTERNAL/TRUSTED             SECRET/UNTRUSTED_EXTERNAL    Merge extracts into partner report

Text abbreviates ids longer than 18 characters; use --json for full ids and values.
Result: VIOLATION (1 blocked egress sink(s))
```

Run it from the repository root with:

```powershell
cargo run -p qat-flow -- blame --proof crates/qat-flow/tests/fixtures/confused-deputy.qat-proof
```

## Tests

```text
cargo test -p qat-flow
```

The suite currently runs 21 tests:

* **lattice laws** (`src/lattice.rs`): commutativity, associativity, idempotence,
  bottom identity, top absorption, least-upper-bound and monotonicity checks
  over all 216 label triples; the decision truth table (including non-egress
  top).
* **propagation and labelling** (`tests/flow.rs`): flat record-level
  `parent_ids`, record-level `records`, blocked-decision taint, joins with no
  declassification, explicit labels/aliases/classification/taint objects,
  untrusted indicators, evidence classes, tool and explicit sink detection,
  invalid labels, and allowed trusted/non-secret egress.
* **confused-deputy block** (`tests/flow.rs`): the synthetic fixture blocks with
  exact top taint and one violation.
* **blame determinism** (`tests/flow.rs`, `tests/cli.rs`): 20 repeated analyses
  compare equal; repeated CLI runs compare byte-for-byte; the fixture's exact
  path counts and 2/6 + 4×1/6 shares are checked; a 110-node Fibonacci DAG
  checks arbitrary-precision path counts, bounds and normalisation.
* **cycle-free assumptions** (`tests/flow.rs`): self, forward and missing
  parents, duplicate node ids, duplicate parent ids, and edge-record skipping;
  every accepted parent is asserted to have a smaller index on the fixture and
  both shipped proofs.
* **shipped proofs and CLI** (`tests/flow.rs`, `tests/cli.rs`): both real proofs
  parse and pass under the documented rules; text and JSON output; exit codes
  `0` clean, `1` block, `2` I/O error with `--json` error object.
* The doc example in `src/lib.rs` is compiled and run by `cargo test`.

## Session flow tracking in `qat proxy --taint-lattice`

The replay tool above reads labels from a proof. The proxy is what writes them.
With `--taint-lattice`, `qat proxy` keeps a `qat_flow::SessionFlow` for the
whole session (`crates/qat-flow/src/session.rs`) and judges every `tools/call`
against it. The per-call trace of one or two synthetic nodes that earlier
versions assembled is gone; nothing about a call is judged in isolation any
more.

### What the proxy records

Every decision record written with the layer enabled carries the standard
`qat-flow` labels, so `qat-flow check --proof FILE` on the session proof
reproduces the proxy's verdicts. A record that carries `taint_flow.schema =
qat-taint-flow/1` is replayed from that recorded label alone: the proxy has
already applied session matching, the high-water mark, fingerprint-only, and
operator declassification, and re-joining a SECRET ancestor would undo those
allows.

| attribute | value |
| --- | --- |
| `confidentiality` | `SECRET` when the call's own arguments carry a secret marker, an explicit `_meta.qat_labels.confidentiality = "SECRET"`, or a string or fingerprint returned by an earlier SECRET read; also `SECRET` when the high-water rule blocked the call. Otherwise `INTERNAL`. |
| `integrity` | `UNTRUSTED_EXTERNAL` for an egress sink, `TRUSTED` otherwise |
| `sink` | `true` for an egress sink |
| `taint_flow` | the full `qat-taint-flow/1` decision: policy, own and joined confidentiality, high-water marks before and after, every match (`verbatim` or `fingerprint`, with the source call index and the BLAKE3 fingerprint), whether the high-water rule fired, and the rule text |

Raw argument and result values are never written; only domain-separated BLAKE3
fingerprints (`qat-taint-source/1\0` prefix) appear in the record.

### How labels propagate

1. **Own label.** A call is `SECRET` when any argument key or value contains
   one of the 19 markers (`token`, `.env`, `password`, ...), or the caller set
   the explicit label. Otherwise `INTERNAL`.
2. **Sources.** Every forwarded call is treated as a read. When its result is
   observed on the child's stdout (correlated by JSON-RPC id, before the next
   decision), every string of at least 8 characters in the result, every
   string inside a JSON document embedded in a result string, and the
   canonical JSON of the result are stored as sources with the call's
   confidentiality. For `SECRET` sources the proxy also stores fingerprints:
   hex runs, base64 runs and whitespace-delimited tokens of at least 16
   characters, plus the whole string when it is at most 4096 characters.
3. **Byte matching.** A later call whose arguments contain a stored `SECRET`
   source string verbatim, or carry a stored fingerprint (hex compared
   case-insensitively), takes the `SECRET` label. The match is recorded with
   the source call index.
4. **High-water mark.** The session remembers the highest confidentiality of
   any forwarded call. It is raised when the call is forwarded, not when its
   result arrives, so a slow result cannot open a window. Under the default
   policy `high-water`, an egress call is blocked whenever the mark is
   `SECRET`, whatever its arguments contain.
5. **Egress.** A call is an egress sink when it is recon-class, its tool name
   carries an egress word (`fetch`, `send`, `post`, `upload`, ...), it has a
   URL or host argument, or its action is `write`, `delete` or `execute`.
6. **Declassification.** When a `SECRET` result is observed the proxy prints
   its fingerprints on stderr. The operator writes the ones to release into a
   `qat-taint-declassify/1` file and passes `--taint-declassify FILE`. A
   declassified fingerprint no longer taints later calls; the high-water block
   lifts only when every fingerprint of every `SECRET` read has been
   declassified. A malformed file stops the proxy at startup.

`--taint-flow-policy fingerprint-only` disables rule 4. In that mode a secret
the model rewrites before sending it is not caught; the mode exists for
sessions where the operator accepts that risk in exchange for fewer blocks.

### Guarantee

Under the default policy, an egress call is forwarded only when no earlier
forwarded call in the session was `SECRET` (or every such source was
declassified by the operator) **and** no argument contains a stored `SECRET`
string or fingerprint. The byte match is precise; the high-water mark does not
depend on bytes, so it also covers a secret the model re-encodes, splits or
paraphrases, which the proxy cannot see inside the model to follow.

What the layer does not do:

* It cannot see a secret that entered the session before the proxy started,
  through a channel other than a forwarded `tools/call` result, or through a
  result the proxy could not parse as JSON.
* It never blocks a non-egress call; a `SECRET` read is recorded, not denied.
* Marker matching is a substring heuristic: a file named `notes/token-store.txt`
  is `SECRET`, and a secret in a file with an innocuous name is `INTERNAL`
  unless the caller labels it.
* Byte matching is exact: a secret re-encoded by the model is caught by the
  high-water mark under the default policy, and not at all under
  `fingerprint-only`.
* Results are observed from the child's stdout as they arrive, on a path
  independent of the 4 MiB audit capture, so a result after that cap still
  enters session state. A result that never arrives contributes nothing to
  byte matching, and the high-water mark raised at forward time stands in
  for it.
* Session state is capped (8192 sources, 65536 fingerprints); exceeding a cap
  denies every later call.

## Scope, limits and non-claims

* **No soundness with respect to real semantics.** `qat-flow` does not observe
  or reconstruct execution. It reads a signed-at-best record graph and applies
  heuristics. A clean result means only "no rule found `SECRET` at an
  `UNTRUSTED_EXTERNAL` egress sink in this document". It is not a proof that a
  secret did not leak, that the labels are truthful, or that the egress tool
  list is complete.
* **Taint depends on labels and rules.** A proof author who omits
  `confidentiality: SECRET` (or a recognised classification) gets the
  conservative-but-not-secret default `INTERNAL`, so a real leak can be missed.
  Conversely, a label can be wrong, stale, or adversarial. The result is only
  as good as the labels and the heuristic list. There is no claim of
  completeness or soundness over actual tool behaviour.
* **Structural replay is not verification.** Signatures, hashes, content ids,
  the `prev_hash` chain, sequence monotonicity and mirror consistency are not
  checked by this crate. Anyone can edit a proof or feed a synthetic fixture.
  Run `qat proof verify` or use `qat-verify-wasm` first, pin the ledger public
  key out of band, and treat `structural_only: true` as a warning.
* **The parent DAG over-approximates data flow.** `parent_ids`/`parents` record
  ledger ancestry; a parent link need not mean data moved. The wargame proof is
  one linear chain, so an untrusted early blocked attack joins into every later
  effective label. Expect false positives; absence of a path is not proof of no
  influence either (the proof could omit a parent).
* **Edges are ignored for flow.** Edge records are counted, but relations such
  as `grants`, `authorizes` or `reads` do not create taint edges. Only node
  parent links do. There is no field-level, byte-level, temporal, control-flow
  or implicit-flow analysis.
* **No declassification or sanitisation operators** on ordinary proof nodes.
  An explicit label is local; ancestor taint cannot be removed. There is no
  "sanitized" marker. If a proof marks an egress sink's `integrity` as
  `TRUSTED`, the sink is allowed even with secret ancestry; that override is
  intentional so a trusted channel can be modelled, but it is a clear bypass
  if labels are untrusted. Proxy session records are the exception: their
  `taint_flow` label already includes operator declassification, so replay
  does not re-join ancestors for those nodes.
* **Sink detection is a heuristic.** Hosts, services, edge relations and unknown
  tools are not inferred as sinks. An unlisted egress method is missed unless
  explicitly tagged. An explicit `sink: false` suppresses the tool heuristic.
* **Evidence and verdict heuristics are policy choices.** `inferred`/unknown
  evidence is untrusted; `blocked=true`/`deny` is an untrusted provenance hint.
  These choices can produce false positives and may not match another
  organisation's definitions of integrity or evidence.
* **Blame is path centrality, not causation.** It counts all directed paths in
  the recorded DAG without checking feasibility, independence or intent. Every
  ancestor gets credit for each path through it, including neutral
  intermediates. It is deterministic and explainable, not a counterfactual,
  probability, or attribution of moral/legal responsibility.
* **Path counts can be huge.** They are exact BigUint values and may be long;
  the displayed share is an `f64`, converted with a shared right shift to avoid
  overflow. Scores are for explanation and may differ from exact rational
  arithmetic in the last bits.
* **No persistence, network or clock.** Each run reads one file and prints a
  result. There is no state, timer, expiry check, server, database or auto-fix.
  Exit `1` means the input was analysed and a rule blocked; fix the data flow or
  the labels, not the exit code.
