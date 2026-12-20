//! Linux-only aya loader for QAT BPF-LSM policies.
//!
//! This module is compiled **only** when `target_os = "linux"` (see
//! `lib.rs`); the aya dependency is declared under the same target gate in
//! `Cargo.toml`. Windows builds never resolve, compile or link any of it.
//!
//! # What is real here
//!
//! * [`probe_report`] inspects `/sys/kernel/security/lsm`,
//!   `/sys/kernel/btf/vmlinux` and the effective uid to decide between
//!   `Full`, `AuditOnly`, `Disabled` (and `Unsupported` is never returned on
//!   Linux).
//! * [`compile_program`] writes the rendered policy source and invokes
//!   `clang -target bpf` with a `vmlinux.h` when one is available. This
//!   requires clang, libbpf headers and kernel BTF headers on the Linux host.
//! * [`load_policy`] loads the object with aya, writes the per-hook action
//!   map, resolves each `bpf_lsm_<hook>` BTF id and attaches the program via
//!   `BPF_LSM_MAC`.
//!
//! # What is not claimed
//!
//! These paths have **not** been exercised on a Linux kernel in this build
//! environment (no Linux host/WSL2 available): they are compiled only when a
//! Linux target is checked. A successful load returns a live [`LoadedPolicy`]
//! that keeps the aya `Ebpf` handle (and therefore the links) alive until it
//! is dropped or [`LoadedPolicy::detach`] is called. Dropping the handle
//! detaches the hooks; do not assume enforcement persists afterwards.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aya::maps::Array;
use aya::programs::Lsm;
use aya::{Btf, Ebpf};

use crate::capability::{CapabilityReport, EnforcementCapability};
use crate::codegen::rendered_source_sha256;
use crate::policy::{BpfAction, BpfLsmPolicy, LsmHook, PolicyError};

/// Environment variable pointing at a directory that contains `vmlinux.h`.
pub const VMLINUX_DIR_ENV: &str = "QAT_RING0_VMLINUX_DIR";
/// Environment variable pointing at a prebuilt BPF object to load instead of
/// compiling the policy source on this host.
pub const OBJECT_ENV: &str = "QAT_RING0_BPF_OBJECT";
/// Environment variable that overrides the scratch directory for compiled
/// objects.
pub const WORK_DIR_ENV: &str = "QAT_RING0_BPF_WORKDIR";

/// Errors from the Linux BPF-LSM loader.
#[derive(Debug, thiserror::Error)]
pub enum LinuxError {
    /// Policy validation/compilation failed.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    /// Filesystem operation failed.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// The rendered source could not be compiled to a BPF object.
    #[error("eBPF compilation failed: {0}")]
    Compile(String),
    /// aya could not load a map/program or attach the LSM hook.
    #[error("eBPF load/attach failed: {0}")]
    Aya(String),
    /// The host is not capable of enforcing BPF-LSM (no kernel support or no
    /// privilege). Loading is refused instead of pretending to enforce.
    #[error("BPF-LSM enforcement unavailable: {0}")]
    Unavailable(String),
}

/// The target arch macro required by libbpf's `bpf_tracing.h`.
#[cfg(target_arch = "x86_64")]
const TARGET_ARCH_FLAG: &str = "-D__TARGET_ARCH_x86";
#[cfg(target_arch = "aarch64")]
const TARGET_ARCH_FLAG: &str = "-D__TARGET_ARCH_arm64";
#[cfg(target_arch = "riscv64")]
const TARGET_ARCH_FLAG: &str = "-D__TARGET_ARCH_riscv";
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
const TARGET_ARCH_FLAG: &str = "";

/// Probe the Linux host for BPF-LSM support.
///
/// `Full` requires the `bpf` LSM in `/sys/kernel/security/lsm`, BTF at
/// `/sys/kernel/btf/vmlinux` and euid 0. Without root the capability is
/// `AuditOnly`; without BPF-LSM or BTF it is `Disabled`.
pub fn probe_report() -> CapabilityReport {
    let lsm_list = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let kernel_bpf_lsm = lsm_list.split(',').any(|entry| entry.trim() == "bpf");
    let btf_available = Path::new("/sys/kernel/btf/vmlinux").is_file();
    let privileged = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self")
            .ok()
            .map(|metadata| metadata.uid() == 0)
    };
    let clang_available = Command::new("clang")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);

    let capability = if !kernel_bpf_lsm || !btf_available {
        EnforcementCapability::Disabled
    } else if privileged == Some(true) {
        EnforcementCapability::Full
    } else {
        EnforcementCapability::AuditOnly
    };

    let lsm_summary = if lsm_list.trim().is_empty() {
        "unreadable".to_string()
    } else {
        lsm_list.trim().to_string()
    };
    let detail = format!(
        "lsm=[{lsm_summary}] bpf_lsm={kernel_bpf_lsm} btf={btf_available} euid0={} clang={clang_available}",
        privileged.map(|value| value.to_string()).unwrap_or_else(|| "unknown".to_string())
    );

    CapabilityReport {
        capability,
        platform: "linux".to_string(),
        kernel_bpf_lsm,
        btf_available,
        privileged,
        clang_available,
        detail,
    }
}

/// Probe and return only the capability verdict.
pub fn probe() -> EnforcementCapability {
    probe_report().capability
}

/// A rendered source plus the compiled BPF object on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledProgram {
    /// Path of the deterministic `.bpf.c` source written for this policy.
    pub source_path: PathBuf,
    /// Path of the compiled `.bpf.o` object.
    pub object_path: PathBuf,
    /// SHA-256 of the rendered source.
    pub source_sha256: String,
    /// The compiled policy id that was rendered.
    pub policy_id: String,
}

fn vmlinux_include_dir() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os(VMLINUX_DIR_ENV).map(PathBuf::from),
        Some(PathBuf::from("/usr/include/bpf")),
        Some(PathBuf::from("/usr/local/include/bpf")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|directory| directory.join("vmlinux.h").is_file())
}

fn work_root() -> PathBuf {
    if let Some(explicit) = std::env::var_os(WORK_DIR_ENV) {
        return PathBuf::from(explicit);
    }
    std::env::temp_dir().join("qat-ring0-ebpf")
}

/// Render and compile `policy` into a BPF object with `clang -target bpf`.
///
/// The source is written as `<output_dir>/qat_lsm_<policy prefix>.bpf.c` and
/// the object as the matching `.bpf.o`. A `vmlinux.h` is located via
/// `QAT_RING0_VMLINUX_DIR`, `/usr/include/bpf` or `/usr/local/include/bpf`;
/// when absent the forward-declaration fallback in the generated source is
/// used (the verifier will reject it on kernels that require typed BTF args).
pub fn compile_program(
    policy: &BpfLsmPolicy,
    output_dir: &Path,
) -> Result<CompiledProgram, LinuxError> {
    let compiled = policy.compile()?;
    let source = crate::codegen::render_ebpf_source(&compiled);
    let source_sha256 = rendered_source_sha256(&compiled)?;

    fs::create_dir_all(output_dir)?;
    let prefix: String = compiled.policy_id.chars().take(16).collect();
    let source_path = output_dir.join(format!("qat_lsm_{prefix}.bpf.c"));
    let object_path = output_dir.join(format!("qat_lsm_{prefix}.bpf.o"));
    fs::write(&source_path, source.as_bytes())?;

    let mut command = Command::new("clang");
    command
        .arg("-O2")
        .arg("-g")
        .arg("-target")
        .arg("bpf")
        .arg("-Wall")
        .arg("-Werror")
        .arg(TARGET_ARCH_FLAG);

    for directory in [
        "/usr/include",
        "/usr/include/bpf",
        "/usr/include/x86_64-linux-gnu",
        "/usr/include/aarch64-linux-gnu",
    ] {
        if Path::new(directory).is_dir() {
            command.arg("-I").arg(directory);
        }
    }
    if let Some(vmlinux_dir) = vmlinux_include_dir() {
        command.arg("-I").arg(&vmlinux_dir);
        command.arg("-DQAT_USE_VMLINUX");
    }
    command
        .arg("-c")
        .arg(&source_path)
        .arg("-o")
        .arg(&object_path);

    let output = command.output().map_err(|error| {
        LinuxError::Compile(format!(
            "could not execute clang (install clang/libbpf headers): {error}"
        ))
    })?;
    if !output.status.success() {
        return Err(LinuxError::Compile(format!(
            "clang exited with {status}: {stderr}",
            status = output.status,
            stderr = String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    Ok(CompiledProgram {
        source_path,
        object_path,
        source_sha256,
        policy_id: compiled.policy_id,
    })
}

/// A policy that has been loaded and attached through aya.
///
/// Holds the aya [`Ebpf`] handle; dropping it unloads the programs and
/// detaches the LSM links. Use [`detach`](Self::detach) for an explicit,
/// await-free teardown.
pub struct LoadedPolicy {
    ebpf: Ebpf,
    policy_id: String,
    object_path: PathBuf,
    hooks: Vec<LsmHook>,
}

impl LoadedPolicy {
    /// The content id of the policy that was loaded.
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// The object file that was loaded.
    pub fn object_path(&self) -> &Path {
        &self.object_path
    }

    /// Hooks whose programs were successfully attached.
    pub fn attached_hooks(&self) -> &[LsmHook] {
        &self.hooks
    }

    /// True while this handle keeps at least one LSM link alive.
    pub fn is_attached(&self) -> bool {
        !self.hooks.is_empty()
    }

    /// Explicitly unload and detach, consuming the handle.
    pub fn detach(self) {
        // Moving the handle out of scope drops the aya `Ebpf` handle, which
        // unloads programs and detaches tracked links.
        drop(self.ebpf);
    }
}

fn map_action_value(action: Option<BpfAction>) -> u32 {
    match action {
        Some(BpfAction::DenyEperm) => 2,
        Some(BpfAction::Audit) => 3,
        None => 1,
    }
}

/// Load and attach a policy object, populating the hook action map.
///
/// Refuses to run unless the probe reports [`EnforcementCapability::Full`].
/// The object must define the `qat_hook_actions` array and the
/// `qat_lsm_<hook>` programs for every configured hook (the output of
/// [`compile_program`] or the static `bpf/qat_lsm.bpf.c` satisfy this).
pub fn load_object(policy: &BpfLsmPolicy, object_path: &Path) -> Result<LoadedPolicy, LinuxError> {
    let compiled = policy.compile()?;
    let report = probe_report();
    if report.capability != EnforcementCapability::Full {
        return Err(LinuxError::Unavailable(format!(
            "capability={} ({})",
            report.capability, report.detail
        )));
    }

    let bytes = fs::read(object_path)?;
    let mut ebpf = Ebpf::load(&bytes).map_err(|error| LinuxError::Aya(error.to_string()))?;
    let btf = Btf::from_sys_fs()
        .map_err(|error| LinuxError::Aya(format!("could not read kernel BTF: {error}")))?;

    {
        let action_map = ebpf
            .map_mut("qat_hook_actions")
            .ok_or_else(|| LinuxError::Aya("object is missing the qat_hook_actions map".into()))?;
        let mut actions: Array<_, u32> = Array::try_from(action_map).map_err(|error| {
            LinuxError::Aya(format!("qat_hook_actions has wrong type: {error}"))
        })?;
        for hook in LsmHook::ALL {
            let value = map_action_value(compiled.effective_action(hook));
            actions
                .set(hook.index(), &value, 0)
                .map_err(|error| LinuxError::Aya(format!("could not set hook action: {error}")))?;
        }
    }

    let mut hooks = Vec::new();
    for hook in compiled.configured_hooks() {
        let program = ebpf.program_mut(hook.program_name()).ok_or_else(|| {
            LinuxError::Aya(format!(
                "object is missing program `{}`",
                hook.program_name()
            ))
        })?;
        let lsm: &mut Lsm = program
            .try_into()
            .map_err(|error: aya::programs::ProgramError| {
                LinuxError::Aya(format!(
                    "program `{}` is not an LSM program: {error}",
                    hook.program_name()
                ))
            })?;
        lsm.load(hook.btf_name(), &btf)
            .map_err(|error| LinuxError::Aya(format!("load {}: {error}", hook.btf_name())))?;
        lsm.attach()
            .map_err(|error| LinuxError::Aya(format!("attach {}: {error}", hook.btf_name())))?;
        hooks.push(hook);
    }

    Ok(LoadedPolicy {
        ebpf,
        policy_id: compiled.policy_id,
        object_path: object_path.to_path_buf(),
        hooks,
    })
}

/// Resolve a BPF object for `policy`: `QAT_RING0_BPF_OBJECT` when set,
/// otherwise compile the rendered source into the scratch directory.
pub fn resolve_object(policy: &BpfLsmPolicy) -> Result<(PathBuf, Option<String>), LinuxError> {
    if let Some(explicit) = std::env::var_os(OBJECT_ENV) {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok((path, None));
        }
        return Err(LinuxError::Compile(format!(
            "{OBJECT_ENV} points to `{}`, which is not a readable file",
            path.display()
        )));
    }
    let compiled = policy.compile()?;
    let prefix: String = compiled.policy_id.chars().take(16).collect();
    let output_dir = work_root().join(prefix);
    let program = compile_program(&compiled, &output_dir)?;
    Ok((program.object_path, Some(program.source_sha256)))
}

/// Compile (or take from `QAT_RING0_BPF_OBJECT`) and load `policy` with aya.
pub fn load_policy(policy: &BpfLsmPolicy) -> Result<LoadedPolicy, LinuxError> {
    let report = probe_report();
    if report.capability != EnforcementCapability::Full {
        return Err(LinuxError::Unavailable(format!(
            "capability={} ({})",
            report.capability, report.detail
        )));
    }
    let compiled = policy.compile()?;
    let (object_path, _) = resolve_object(&compiled)?;
    load_object(&compiled, &object_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_never_claims_unsupported_on_linux() {
        let report = probe_report();
        assert_eq!(report.platform, "linux");
        assert_ne!(report.capability, EnforcementCapability::Unsupported);
    }

    #[test]
    fn map_values_match_generated_constants() {
        assert_eq!(map_action_value(None), 1);
        assert_eq!(map_action_value(Some(BpfAction::DenyEperm)), 2);
        assert_eq!(map_action_value(Some(BpfAction::Audit)), 3);
    }
}
