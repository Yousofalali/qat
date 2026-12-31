//! # qat-ring0-ebpf — host-neutral BPF-LSM policy compiler for PROJECT QAT
//!
//! This crate is a **workspace member that builds on Windows**. It contains
//! the host-neutral parts of QAT's kernel-enforcement layer plus a
//! `cfg(target_os = "linux")`-gated aya loader:
//!
//! * [`policy`] — [`BpfLsmPolicy`], [`BpfRule`], [`LsmHook`], [`BpfAction`]:
//!   validation, canonical ordering and a deterministic SHA-256 content id;
//! * [`codegen`] — [`render_ebpf_source`] turns a compiled policy into a
//!   clean-room BPF-LSM C program with `SEC("lsm/<hook>")` chapters that
//!   return `-EPERM` for configured deny hooks;
//! * [`evaluator`] — [`PolicyEvaluator`] gives default-deny,
//!   selector-aware decisions with an honest `enforced` flag;
//! * [`capability`] — [`EnforcementCapability`] (`Full`, `AuditOnly`,
//!   `Disabled`, `Unsupported`) and [`probe`]; on Windows `probe()` returns
//!   `Unsupported` and decisions carry `enforced = false`;
//! * `linux` (Linux only) — aya loading/attachment of the rendered object,
//!   with `bpf_lsm_<hook>` BTF id resolution and the action map.
//!
//! ## Truthfulness
//!
//! The Linux loader and the generated eBPF program are **not runtime-verified
//! in this repository's build environment** (the development host is Windows
//! with no WSL2 and no clang/libbpf). They are compiled only under
//! `cfg(target_os = "linux")` and gated behind the [`probe`] capability; on
//! Windows nothing here claims kernel enforcement. The host-neutral compiler,
//! evaluator, generated-source markers and the DNS/HTTP user-space servers in
//! the companion `qat-ring0` crate are exercised by the test suite.
//!
//! The clean-room BPF-LSM policy vocabulary follows the Aegis-BPF policy model
//! (Apache-2.0); no upstream source was copied.
//!
//! ## License carve-out
//!
//! The Rust host code and policy compiler in `src/**` are **Apache-2.0**, like
//! the rest of the workspace. The eBPF kernel program source — the static
//! `bpf/qat_lsm.bpf.c`, any object compiled from it, and the C source emitted
//! by `codegen::render_ebpf_source` — is **GPL-2.0-only**
//! (`SPDX-License-Identifier: GPL-2.0-only`, kernel license string `"GPL"`).
//! See `bpf/README.md` and `bpf/LICENSE.GPL-2.0` for the full scope notice.

#![forbid(unsafe_code)]

pub mod capability;
pub mod codegen;
pub mod evaluator;
pub mod policy;

#[cfg(target_os = "linux")]
pub mod linux;

pub use capability::{probe, probe_report, CapabilityReport, EnforcementCapability};
pub use codegen::{
    render_ebpf_source, rendered_source_sha256, try_render_ebpf_source, STATIC_BPF_SOURCE,
};
pub use evaluator::{now_unix_us, EvaluatorError, PolicyDecision, PolicyEvaluator, PolicyRequest};
pub use policy::{
    is_absolute_path_prefix, is_sha256_hex, policy_for_binary, sha256_hex, BpfAction, BpfLsmPolicy,
    BpfRule, LsmHook, PolicyError, MAX_RULES, POLICY_SCHEMA_VERSION, SUPPORTED_POLICY_VERSION,
};
