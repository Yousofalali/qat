# DNSObelisk-security — Ring-0 Triage

- Source root: `raw/DNSObelisk-security/DNSObelisk-security` (inspected read-only; no build or live test).
- Verdict: the reference for DNS sinkhole and DNS-exfiltration telemetry, but Linux-kernel-heavy and experimental. Its PowerDNS Lua path gives a real NXDOMAIN sinkhole; its eBPF path gives DPI, attribution and redirect/drop logic. **AGPL-3.0**: use as a behavioral reference only; clean-room the Rust implementation.

## Purpose

DNS data-exfiltration security framework ("KEDS"): eBPF programs across TC, XDP, cgroup/socket layers and LSM inspect DNS at the kernel boundary; a Go node agent, ONNX inference service, Kafka and a Spring control plane detect or redirect suspicious DNS traffic. A PowerDNS Recursor Lua hook adds an NXDOMAIN domain sinkhole and TCP ML inspection (`README.md:6-29`, `README.md:47-84`).

## Languages / build

- Go 1.23.2 module for the node agent (`go.mod:1-3`), Cilium eBPF, Kafka, netlink/conntrack and gRPC; Go 1.24 controller module and Java/Spring Boot control plane (`controller/pom.xml`; `controller/cmd/go.mod:1-3`).
- eBPF C compiled on Linux with Clang against kernel headers (plus generated `vmlinux.h` via bpftool); `kernel/Makefile:1-20`, `63-94`. Build orchestration is in `Makefile:58-83`: `compile-kernel-bpf`, `compile-node-agent`, `infer-build`.
- ONNX C++ gRPC inference server (`model/rpc_onnx/Makefile`), Python training/inference scripts (`model/`), Lua/PostgreSQL for PowerDNS (`infrastructure/pdns/scripts/block.lua`).
- Prebuilt binaries are committed under `cmd/main`, `node_agent/main`, `node_agent/ebpf/*.o` and `model/infer/consts`; rebuild from source rather than trusting them. Requires root/Linux capabilities, kernel headers, BPF/BTF, TC/XDP; Windows is not supported.

## Top 8 reusable assets

| # | Asset | Evidence (under the source root) | What to reuse |
|---|---|---|---|
| 1 | DNS wire-format parser model | `kernel/hdrs/dns.h:80-196`, `208-242`, `246-260` | Header/flag masks, `dns_header`/`dns_header_tcp`, `dns_query_section`, `dns_answer_section`, qtypes and record-limit struct. Confirms DNS-over-UDP/TCP parse layout; a clean-room Rust codec should validate compressed-name pointers, which these simple readers mostly avoid. |
| 2 | In-kernel QNAME/label classifier | `kernel/dns_tc.bpf.c:567-595`, `598-878` | Bounded label walk, C2-prone record-type heuristics (MX/TXT/CNAME length thresholds), priority bitset of violated min/max features (label count, per-label length, total/subdomain length) loaded from `exfil_security_egress_dns_limites`; returns `BENIGN` / `SUSPICIOUS` / `MALICIOUS`. Good source for a deterministic pre-filter and feature schema. |
| 3 | Verdict-to-action state machine and TC egress pipeline | `kernel/dns_tc.bpf.c:1673-1699`, `2073-2259`, `444-461` | `BENIGN -> forward`; `SUSPICIOUS/MALICIOUS -> bridge redirect` for userspace deep DPI; `MALICIOUS` is first DNATed to the malicious bridge address and counted as a drop; malformed packets may return `TC_DROP`. Default/unknown verdicts become "deep-scan mirror" (fail-suspicious). This is the policy→action mapping to mirror. |
| 4 | Process attribution at cgroup/socket layer | `kernel/dns_sock_ops.bpf.c:65-101`, `130-197`; `kernel/hdrs/sockpin.h:11-24` | `cgroup_skb/egress` maps UDP source port to `{pid, threadId, dport}` in the pinned `exfil_sock_udp_conn_map`, keyed so TC can attribute a packet to a process. Not a block hook; useful for joining DNS verdicts to QAT process evidence. |
| 5 | PowerDNS NXDOMAIN sinkhole + SLD trie | `infrastructure/pdns/scripts/block.lua:223-260`, `295-338`; `pkg/utils/cache.go:28-58`, `75-122` | `preresolve` checks a `newDS()` suffix trie by second-level domain and sets `dq.rcode = pdns.NXDOMAIN`; TCP path runs ML first and inserts malicious domains; egress cache is a nested TTL LRU (SLD→FQDN) and read-through benign cache. This is the closest thing to a true sinkhole in the group. |
| 6 | DNS lexical feature vector + inference contract | `infrastructure/pdns/scripts/block.lua:40-112`, `115-134`, `160-220`; `exfil_sec_api/proto/exfil_sec_inference.proto:8-32` | Eight features per QNAME (total chars, subdomain chars, digit count, uppercase count, entropy, subdomain periods, longest label, average label length) sent over a Unix-socket HTTP inference call; protobuf defines `DnsFeatures`, `DnsInferenceRequest`, ingress/egress responses. Use the feature names and request shape; reimplement parsing robustly. |
| 7 | Pinned-map ABI and event DTOs | `kernel/hdrs/pinmaps.h:14-39`, `66-105`; `pkg/events/maps.go:8-59`; `pkg/events/events.go:16-25`, `91-110` | Pinned LRU maps for per-process malicious counts and per-process/dport counts, LPM trie for malicious remote IPv6, bridge redirect config, and the Go structs/name constants matching kernel layout. Useful as a user/kernel contract and Windows-side event schema. |
| 8 | Controller gRPC contract (signatures/keyrings/limits) | `exfil_sec_api/proto/exfil_sec_controller.proto:32-77` | `ExfilDomains`, `ElfSignatureRequest/Response`, keyring command enums, length-limit exchange and both service definitions. Candidate schema for Linux agent enrollment/signing; the kernel LSM that would enforce it is incomplete (see caveats). |

## License

**AGPL-3.0** at repository level (`LICENSE:1-8`; `kernel/Makefile:1`; Go files carry `SPDX-License-Identifier: AGPL-3.0`). Several kernel files also contain a permissive MIT-style text block while declaring an AGPL SPDX tag, and `kernel/dns_sock_ops.bpf.c` ends with `char _license[] = "MIT / GPL"` (`kernel/dns_sock_ops.bpf.c:1-24`, `197`). This is a file-level inconsistency, not a safe permissive grant: treat the repo as AGPL-3.0, do not copy code into QAT without legal review, and keep QAT's Rust implementation clean-room. AGPL network-use obligations would reach a distributed QAT service if code were derived from it.

## Integration plan into qat-ring0

1. **Build a host-neutral `qat-ring0-dns` crate**: `DnsQuery`, `DnsVerdict`, `DnsSinkPolicy`, `SinkholeResponse`, `DomainSuffixTrie`, `TtlLru`, and a `DnsSinkBackend` trait. Default sinkhole response should be an explicit NXDOMAIN (with TTL), matching the Lua path; do not forge an A record unless a later policy selects a sinkhole IP.
2. **Port only behavior/structures, clean-room**: header parsing, label-length/entropy feature extraction, SLD suffix matching, `BENIGN`/`SUSPICIOUS`/`MALICIOUS` decisions, TTL cache. Keep the eight feature names stable for a Rust feature extractor; add tests for compression pointers, loops, trailing dot, case folding and 63-byte/255-byte limits.
3. **Windows implementation**: run a user-space DNS sinkhole (UDP+TCP listener or local resolver adapter) that applies QAT policy and emits `DnsObservation` events; it must identify itself as user-space, not eBPF. Process attribution on Windows may be unavailable; use `Option<ProcessId>` rather than faking it.
4. **Linux implementation in `qat-ring0-linux` only**: optional TC/XDP or cgroup backend, capability-probed and `cfg(target_os="linux")` + explicit feature. Reuse DNSObelisk's pipeline only after a Rust/PowerDNS adapter pass; do not let a Windows build require Clang/bpftool/kernel headers. PowerDNS Lua is optional for deployments that actually run PowerDNS.
5. **Policy precedence**: explicit allowlist/out-of-scope first, then deterministic label rules before ML; never make the ONNX model the sole blocker. Record model version, feature vector hash and verdict alongside raw observed fields so inference is distinguishable from fact.
6. **Telemetry contract**: join `{qname, qtype, transaction_id, src/dst, pid (optional), verdict, backend, policy_revision}`; add UTC timestamp and SHA-256 of the canonical event. Feed DNS verdicts into the decoy/attack-graph loop as events, not as proof of compromise.
7. **Do not port hardcoded infrastructure**: `infrastructure/pdns/scripts/block.lua:230-241` contains a Postgres password and controller broker host; replace with QAT config/secret handling. Do not ship committed binaries or generated `vmlinux.h`.

## Truthfulness notes

- README calls this "under heavy development" and warns of bugs (`README.md:132-134`); README's own future-work list includes TCP DNS enforcement improvements (`README.md:78-100`). In the TC path, TCP returns `TC_FORWARD` (`kernel/dns_tc.bpf.c:2303-2304`); the Lua/PowerDNS path carries TCP ML instead.
- The classifier passes `query_class` (normally QCLASS `IN`) to `check_for_c2c_health_process` at `kernel/dns_tc.bpf.c:766`, although that helper compares its argument to QTYPE values (`kernel/dns_tc.bpf.c:567-595`). The MX/TXT/CNAME branch therefore appears not to fire as intended; treat these heuristics as untested source material.
- Rate limiting is compiled off: flags default `false` (`kernel/hdrs/consts.h:85-86`), the fixed-window path is guarded by `DNS_RATE_LIMIT_VOLUME` (`kernel/dns_tc.bpf.c:1702-1741`), and the token-bucket function is marked TODO (lines 1744-1820).
- The LSM signing hook is a partial stub: it looks up maps and bounds-checks, then logs and returns 0; keyring verification is commented out and a TODO says integration remains (`kernel/lsm.bpf.c:44-107`). Do not advertise signed-eBPF enforcement from this checkout.
- The kernel classifier has hand-maintained limits and heuristic thresholds; its 120 KB logic is tightly coupled to one kernel version. Treat it as a source of test cases and semantics, not code to copy wholesale.
