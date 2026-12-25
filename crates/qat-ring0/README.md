# qat-ring0 — kernel-enforcement policy & active deception (PROJECT QAT)

`qat-ring0` is the host-neutral orchestration crate for QAT's Ring-0 layer. It
combines a BPF-LSM policy compiler/evaluator (from the `qat-ring0-ebpf`
workspace member), a real user-space UDP DNS sinkhole, a real loopback HTTP
decoy mesh, and ledger/bus wiring through `Ring0Engine`.

> **Truthfulness:** kernel enforcement requires Linux BPF-LSM. On Windows the
> capability probe is `Unsupported`, every `PolicyDecision` reports
> `enforced = false` / `backend = "advisory"`, and the aya loader is not even
> compiled (`#[cfg(target_os = "linux")]`). There is no WSL2/Linux host in the
> development environment, so the Linux loader and BPF object build are
> **type-checked only** (`cargo check --target x86_64-unknown-linux-gnu
> -p qat-ring0-ebpf`) and **runtime-unverified**.

## Modules

| Module | Contents |
|---|---|
| `policy` (re-export of `qat-ring0-ebpf`) | `BpfLsmPolicy`, `BpfRule`, `LsmHook`, `BpfAction`, deterministic SHA-256 `policy_id`, validation, `policy_for_binary`, `render_ebpf_source`, `PolicyEvaluator`, `PolicyRequest`, `PolicyDecision`, `EnforcementCapability`, `probe` |
| `dns` | RFC 1035 wire codec, `DnsSinkPolicy`, `CompiledDnsPolicy`, `DnsFeatures`, `DnsVerdict`, `DnsHit`, `DnsSinkhole` UDP server, `parse_query` / `build_query` / response builders |
| `decoy` | `DecoyPolicy` (lures, adaptive flag), `Honeytoken`, `TrapHit`, `TrapSeverity`, `DecoyTemplate`, HTTP/1.x codec, `DecoyMesh` listener (`DecoyManager` alias) |
| `engine` | `Ring0Engine`, `PolicyAnnouncement`, `TrapAnnouncement`, topic constants |
| `error` | `Ring0Error`, `DnsError`, `DecoyError` (all `thiserror`) |

## API at a glance

### BPF-LSM policy / evaluator (`qat_ring0_ebpf`, re-exported by `qat_ring0`)

```rust
let policy = BpfLsmPolicy::for_binary(sha256, "fuzz-target.exe", "C:\\fuzz\\")?
    .compile()?;                                // idempotent; SHA-256 content id
let source = render_ebpf_source(&policy);       // clean-room eBPF-LSM C
assert!(source.contains("return -EPERM;"));
let evaluator = PolicyEvaluator::with_capability(policy.clone(), probe())?;
let decision = evaluator.evaluate(&PolicyRequest::new(LsmHook::FileOpen, "openat")
    .process("fuzz-target.exe")
    .path("C:\\fuzz\\target.exe")
    .binary_sha256(sha256));
// PolicyDecision { allowed, action, rule_id, backend, enforced }
```

* `BpfLsmPolicy::new(rules, revision, created_at_us, expires_at_us)`,
  `.compile() -> Result<Self, PolicyError>`, `.validate()`,
  `.verify_policy_id()`, `.canonical_json()`, `.computed_policy_id()`,
  `.is_active(now_us)`, `.configured_hooks()`, `.effective_action(hook)`,
  `.from_json()`, `.to_json_pretty()`.
* `BpfRule::new(id, hook, action).syscall(..).process(..).path_prefix(..).binary_sha256(..)`.
* Free functions: `policy_for_binary`, `render_ebpf_source(&BpfLsmPolicy) -> String`,
  `try_render_ebpf_source`, `rendered_source_sha256`, `probe()`, `probe_report()`.
* `LsmHook`: `FileOpen` (`file_open`), `SocketConnect` (`socket_connect`),
  `BprmCheck` (`bprm_check_security`), `TaskKill` (`task_kill`).
* `BpfAction`: `DenyEperm`, `Audit`. `EnforcementCapability`: `Full`, `AuditOnly`,
  `Disabled`, `Unsupported`.
* `render_ebpf_source` emits `SEC("lsm/<hook>")` chapters only for configured
  hooks, a `qat_hook_actions` array map (0 unset / 1 allow / 2 deny / 3 audit), a
  `qat_events` ring buffer, compiled `DenyEperm` defaults and `return -EPERM;`.
  Selector matching (`process`, `path_prefix`, `binary_sha256`) is the
  host-neutral evaluator's job; the BPF program enforces the hook-level union
  (any `DenyEperm` rule on a hook denies that hook) — stated in its header.

### DNS sinkhole

```rust
let policy = DnsSinkPolicy::new().block_suffix("exfil.example"); // NXDOMAIN default
let sinkhole = DnsSinkhole::bind("127.0.0.1:0".parse()?, policy)?
    .start();                                    // or try_start() -> Result
let (query, response) = udp_dns_exchange(sinkhole.local_addr(), 0x1234,
    "a3f9...a6c9.exfil.example", TYPE_A, Duration::from_secs(2)).await?.unwrap();
assert_eq!(response_rcode(&response), Some(3));  // NXDOMAIN + SOA TTL
let hits = sinkhole.hits();                      // Vec<DnsHit>
sinkhole.stop().await?;                          // graceful, idempotent
```

* `DnsSinkhole::bind(addr, policy)`, `bind_with_recorder(addr, policy, Arc<dyn Fn(&DnsHit)+Send+Sync>)`,
  `start()` (panics outside a Tokio runtime, per interface) / `try_start()`,
  `local_addr() -> SocketAddr`, `hits()`, `stop().await`, `stats()`.
* Default block response is NXDOMAIN with an SOA carrying the TTL. Opt in to
  `A 127.0.0.1` with `.sinkhole(Ipv4Addr::LOCALHOST, ttl)`; `BlockResponse::Drop`
  sends nothing; `.audit_only(true)` records `Audit` and lets the query through.
* Order: explicit allowlist → explicit block suffix → lexical heuristics
  (label count > 9, label > 40, per-label entropy ≥ 3.6 for labels ≥ 16, hex /
  base32 payload labels) → allow. Allow without `upstream` is answered REFUSED
  (not an open resolver); with `upstream` set it is forwarded over UDP.
* Wire helpers: `parse_query`, `parse_name`, `build_query`, `encode_name`,
  `qtype_code`, `qtype_name`, `build_nxdomain_response`, `build_sinkhole_response`,
  `build_error_response_from_packet`, `build_refused_response`,
  `build_servfail_response`, `build_notimp_response`.

### HTTP decoy mesh

```rust
let mesh = DecoyMesh::bind("127.0.0.1:0".parse()?, runtime.clone())?.start();
// GET /env → 200 text/plain with honeytokens; GET /admin/config → JSON tokens
let hits = mesh.hits();     // Vec<TrapHit>
let tokens = mesh.tokens(); // 3 Honeytokens (api_key, aws_access_key, session_cookie)
mesh.stop().await?;
```

* Bind is loopback-only unless `DecoyPolicy::allow_non_loopback = true`.
* Lures: `/admin`, `/admin/login`, `/admin/config`, `/env`, `/.env`, `/actuator`,
  `/actuator/health`, `/actuator/env`, `/actuator/configprops`.
* `TrapHit { source, path, method, headers, ts, token, severity, query, template,
  response_source, policy_revision }`; `severity` escalates for repeat source
  IPs and is forced `Critical` when a honeytoken value appears in path/query/
  headers/body; `token` is the matched token id. Credential header values and
  credential query values are replaced with a fixed placeholder before the hit
  is stored.
* Adaptive: with `adaptive = true`, repeats escalate and 404s become a login
  lure; when `HybridRouter::route()` says cloud, the router may pick one of the
  fixed personas (`legacy-admin`, `staging-env`, `ci-runner`, `internal-portal`)
  — bodies stay deterministic local templates and `response_source` records
  `local-template`, `local-template+repeat-escalation` or
  `cloud-router:<model>`. A failed cloud call keeps `local-template`; no model
  is claimed and no model text is echoed.
* `DecoyMesh` alias: `DecoyManager`.
* HTTP helpers: `parse_request_head`, `read_request`, `normalize_path`,
  `build_response`, `response_status`, `HttpError`. Strict framing (no chunked,
  duplicate `Content-Length` rejected), percent-decoding + dot-segment
  normalisation, header/body limits.

### Ring0Engine (ledger + bus)

```rust
let engine = Ring0Engine::new(runtime.clone());     // probes capability
let policy = engine.generate_policy_for_crash(sha256, "fuzz-target.exe", "C:\\fuzz\\")?;
let node = engine.emit_policy(&policy)?;           // SyscallEvent, Inferred
let _decision = engine.evaluate(&policy, &request)?; // default-deny, enforced=false on Windows
let sinkhole = engine.start_dns_sinkhole("127.0.0.1:0".parse()?)?; // auto-records hits
let mesh = engine.start_decoy_mesh("127.0.0.1:0".parse()?)?;      // auto-records hits
```

* `emit_policy(&policy) -> Result<LedgerNode, Ring0Error>` — `NodeKind::SyscallEvent`,
  `EvidenceClass::Inferred`, attributes: `policy_id`, `revision`, `rules`,
  `rule_count`, `ebpf_source_sha256`, `capability`, `enforced`, `advisory`,
  `backend`; publishes `PolicyAnnouncement` on `qat.ring0.policy`.
* `record_dns_hit(&DnsHit)` / `record_trap_hit(&TrapHit)` — `NodeKind::DecoyNode`,
  `EvidenceClass::Observed`, parented to the most recent emitted policy node;
  publish `TrapAnnouncement` on `qat.ring0.trap` plus `qat.ring0.trap.dns` /
  `qat.ring0.trap.http`. Batch variants: `record_dns_hits`, `record_trap_hits`.
* `start_dns_sinkhole`/`start_dns_sinkhole_with` and
  `start_decoy_mesh`/`start_decoy_mesh_with` attach a synchronous recorder, so
  the ledger node and bus frame exist before the client receives the response.
* Also: `capability()`, `capability_report()`, `enforced()`,
  `generate_policy_for_binary`, `last_policy_node_id()`, `last_record_error()`.
* Topic constants: `TOPIC_POLICY = "qat.ring0.policy"`, `TOPIC_TRAP =
  "qat.ring0.trap"`, `TOPIC_TRAP_DNS`, `TOPIC_TRAP_HTTP`,
  `RING0_SCHEMA_VERSION = "qat.ring0.event/1"`.

## Ledger note (upstream float canonicalisation)

`qat-ledger`'s canonical attribute writer uses `serde_json::Number::to_string`,
which is not idempotent with the parsed representation for some f64 values.
A DNS hit's `entropy: f32` attribute therefore failed the ledger's
"attributes are not in canonical JSON form" replay check. `record_dns_hit`
stores entropy as a fixed 3-decimal string plus an integer `entropy_millibits`
field so ledger attributes never contain a float. The bus payload keeps the
numeric `entropy` from `DnsHit`. The ledger's float canonicalisation should be
fixed upstream separately.

## Tests (Windows host)

```
cargo test -p qat-ring0 -p qat-ring0-ebpf
```

Result: **87 passed, 0 failed** — 55 `qat-ring0` unit tests, 3 end-to-end
integration tests (policy→ledger/bus, real UDP DNS query/response→ledger/bus,
real HTTP decoy hit + honeytoken replay→ledger/bus), 22 `qat-ring0-ebpf` unit
tests and 7 `qat-ring0-ebpf` contract tests.

Linux-gated code was additionally type-checked (not run) with:

```
cargo check --target x86_64-unknown-linux-gnu -p qat-ring0-ebpf
```

No Linux kernel was available (WSL2 is not installed); no BPF object was built,
loaded or attached, and no Linux runtime claim is made.

## License carve-out

The Rust host code in `qat-ring0` and `qat-ring0-ebpf` is Apache-2.0. The eBPF
kernel program source — `qat-ring0-ebpf/bpf/qat_lsm.bpf.c`, objects compiled
from it, and the C source emitted by `render_ebpf_source` — is
**GPL-2.0-only** (kernel license string `"GPL"`). See
`qat-ring0-ebpf/bpf/README.md` and `bpf/LICENSE.GPL-2.0`.
