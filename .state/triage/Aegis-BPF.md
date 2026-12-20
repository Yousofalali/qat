# Aegis-BPF — Ring-0 Triage

- Source root: `raw/Aegis-BPF` (inspected read-only; no build or runtime test performed).
- Verdict: the primary reference for `qat-ring0` policy and Linux enforcement semantics. It is Linux-only; on Windows it must be an optional Linux adapter, never part of the default build or a simulated success path.

## Purpose

AegisBPF is a Linux eBPF/LSM enforcement daemon plus policy tooling: it blocks matching file opens (default) and network operations with `-EPERM`, supports audit-only observation when BPF LSM is unavailable, cgroup allowlists, survival allowlists, IMA/exec-identity verification, signed policy bundles, event export and a Kubernetes operator (`README.md:113-147`, `README.md:462-510`).

## Languages / build

- C++20 userspace daemon and C11 BPF programs (`CMakeLists.txt:2-8`), built with CMake + Ninja, Clang and bpftool/libbpf; eBPF C lives under `bpf/`.
- An optional Rust `aegis-parser` crate exists (`rust/aegis-parser/Cargo.toml`; edition 2021): policy, signed-bundle and event decoders. All three say they are **not wired into the production path** (`rust/aegis-parser/src/policy.rs:6-8`, `rust/aegis-parser/src/bundle.rs:10-13`, `rust/aegis-parser/src/event.rs:16-20`).
- Go Kubernetes operator (`operator/go.mod`), Helm, systemd, Docker and release/evidence tooling are auxiliary.
- Build: `cmake -S . -B build -G Ninja && cmake --build build`; `-DSKIP_BPF_BUILD=ON` exists for cross-compilation without bpftool. Requires Linux kernel 5.8+ with BTF; enforce mode needs BPF LSM enabled and cgroup v2 (`README.md:585-610`, `README.md:1167-1181`, `CMakeLists.txt:27-38`).

## Top 8 reusable assets

| # | Asset | Evidence (all under `raw/Aegis-BPF/`) | What to reuse |
|---|---|---|---|
| 1 | `file_open` LSM deny chain | `bpf/aegis_file.bpf.h:12-167`; maps at `bpf/aegis_common.h:486-502` | Reads one active policy slot, resolves `(dev, ino)` plus cgroup; applies cgroup-scope deny, global inode deny, survival allowlist, allow-cgroup bypass and verified-exec exemption; audit emits ring-buffer events, enforce returns `-EPERM` (lines 136-167). This ordered allow/deny precedence is the best reference for QAT policy decisions. |
| 2 | Network LSM enforcement + LPM maps | `bpf/aegis_net.bpf.h:40-301`; `bpf/aegis_common.h:748-885` | Exact IPv4/IPv6, CIDR LPM trie, port and IP-port rules, plus cgroup-scoped network denies (net hook lines 187-196). Fail-open on address parse errors is explicit (lines 69-75). |
| 3 | Atomic two-slot policy generation | `src/policy_slots.cpp:243-348`; contract at `src/policy_slots.hpp:46-65` | Stage all inner maps into the inactive slot, refuse an incomplete set, stamp generation, flip one shared `active_slot` with one map update, retire the old slot. This is the model for revisioned reloads with no mixed-generation hook reads. |
| 4 | Rust policy model, parser and conflict checks | `rust/aegis-parser/src/policy.rs:24-80`, `361-830` | Typed flags, deny paths/inodes/IPs/CIDRs/ports, binary hashes, trusted exec hashes, cgroup-scoped lists, network/cgroup toggles. Conflict checks are lint-only warnings (lines 788-830). Reuse the schema and error/dedup semantics as a Rust port reference, not blindly as production code. |
| 5 | Signed policy bundle protocol | `src/crypto.cpp:198-291`, `293-373`; `src/bpf_signing.hpp:13-27`; `rust/aegis-parser/src/bundle.rs:26-57` | `AEGIS-POLICY-BUNDLE-V1`, header fields, first `---` separator, expiry, SHA-256 policy binding, signer key and Ed25519 signature over SHA-256 + policy version + timestamp + expiry, trusted-key lookup, root-only key-file checks. BPF object signing uses a separate signature structure (`src/bpf_signing.hpp:13-27`). |
| 6 | Capability preflight / degradation gate | `src/kernel_features.cpp:257-332`; `src/kernel_features.hpp:17-55` | Builds `KernelFeatures` (BTF, BPF syscall, cgroup v2, ring buffer, BPF LSM, tracepoints, IMA, etc.) and yields `Full`, `AuditOnly` or `Disabled`. This is the exact gate QAT should mirror before claiming enforcement is active. |
| 7 | Bounded event/state primitives | `src/event_dedup.hpp:34-96`; `src/ttl_registry.hpp:24-65` | Event deduper coalesces per key/window, reports suppressed counts and evictions, and is off at window 0. TTL deny registry persists `<expiry> <verb> <arg>`, upserts, partitions expired entries and reaps through a caller-supplied delete function. |
| 8 | Bounds-checked ring-buffer event decoder | `rust/aegis-parser/src/event.rs:69-100`, `114-150`, `169-230` | Wire contract: 344-byte `Event` envelope (payload at offset 8) except 104-byte bare forensic records; little-endian readers, NUL-limited strings, explicit short-buffer errors. Useful as a Rust event schema/decoder reference for a Linux backend. |

## License

Apache-2.0 for userspace, operator and Rust code (`LICENSE`, `README.md:1251-1260`). `NOTICE` requires attribution and lists third-party components: vendored TweetNaCl (public domain), libbpf (LGPL-2.1-only OR BSD-2-Clause), and BPF programs carrying the dual `BSD/GPL` license string required by the kernel. Preserve `NOTICE` and per-file notices when porting; this is compatible with QAT's reuse provided attribution is retained.

## Integration plan into qat-ring0

1. **Create a host-neutral `qat-ring0-policy` crate** for the canonical policy document, rule entities, signed-envelope validation, SHA-256 policy identity, conflict linting, revision/generation numbers, event dedupe and TTL registry. Use Aegis-BPF's field set and precedence, but do not copy its parser without a Rust-native parity test.
2. **Model apply as a two-phase generation**: compile and validate -> compute digest -> stage immutable snapshot -> flip active generation -> emit an audit record carrying backend, generation, policy digest, timestamp and capability. Preserve the "incomplete set never flips" invariant from item 3.
3. **Put all Linux-specific code in a separate `qat-ring0-linux` crate/binary** guarded by `cfg(target_os = "linux")` plus an explicit `linux-bpf` feature. Its build may invoke Clang/libbpf/bpftool only on Linux. The default Windows workspace must not include that crate, and no Windows `build.rs` may require those tools.
4. **Expose a backend trait** with capability probing (`Full` / `AuditOnly` / `Disabled`, plus `Unsupported` on Windows), generation apply/rollback, and event subscription. At startup, report the actual capability; if BPF LSM is absent, only audit is allowed, matching `determine_capability`. On Windows, or with no Linux sidecar, run policy evaluation but mark decisions **advisory / not enforced**; never emit a synthetic "blocked" event.
5. **Use Aegis-BPF's bundle/auth semantics for the Linux sidecar only.** On Windows, signed policy envelopes can still be validated and displayed as verification evidence, but they do not grant kernel enforcement.
6. **Order**: port the policy model + dedupe + TTL + capability vocabulary first (Windows-testable); then the Linux build and preflight; then the enforcement adapter. Port the event decoder only with the Linux event path. Keep the daemon-side signed-object checks as a separate hardening task.

## Truthfulness notes

- Linux only; the README explicitly lists path-based TOCTOU as detection-grade, verifier/complexity limits, root-by-default, and no third-party audit (`README.md:541-583`).
- The Rust parser/decoder is a parity target, **not** the shipped loader (`rust/aegis-parser/src/policy.rs:6-8`, `rust/aegis-parser/src/event.rs:16-20`).
- Cleanup, metrics and tests were not executed during this triage; no build claim is made.
