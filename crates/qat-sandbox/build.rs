//! Compiles `bpf/qat_sandbox.bpf.c` to `bpf/qat_sandbox.bpf.o` when the host
//! is Linux and has clang, libbpf headers and a `vmlinux.h` (generated with
//! `bpftool btf dump file /sys/kernel/btf/vmlinux format c`, or pointed to by
//! `QAT_VMLINUX_H`). Without them the crate still builds and the privileged
//! backend reports itself unavailable.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(qat_sandbox_bpf_object)");
    println!("cargo::rerun-if-changed=bpf/qat_sandbox.bpf.c");
    println!("cargo::rerun-if-env-changed=QAT_VMLINUX_H");
    println!("cargo::rerun-if-env-changed=QAT_SANDBOX_SKIP_BPF_BUILD");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    if std::env::var_os("QAT_SANDBOX_SKIP_BPF_BUILD").is_some() {
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let source = manifest.join("bpf/qat_sandbox.bpf.c");
    let object = manifest.join("bpf/qat_sandbox.bpf.o");

    let Some(vmlinux) = find_vmlinux(&manifest) else {
        println!("cargo::warning=qat-sandbox: no vmlinux.h (set QAT_VMLINUX_H or install bpftool); falling back to the checked-in object if present");
        enable_checked_in_object(&object);
        return;
    };
    if !Path::new("/usr/include/bpf/bpf_helpers.h").is_file() {
        println!("cargo::warning=qat-sandbox: libbpf headers missing; falling back to the checked-in object if present");
        enable_checked_in_object(&object);
        return;
    }
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "-D__TARGET_ARCH_x86",
        Ok("aarch64") => "-D__TARGET_ARCH_arm64",
        Ok("riscv64") => "-D__TARGET_ARCH_riscv",
        _ => return,
    };
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("qat_sandbox.bpf.o");
    let output = Command::new("clang")
        .args(["-O2", "-g", "-target", "bpf", "-Wall", "-Werror", arch])
        .arg("-I")
        .arg(vmlinux.parent().unwrap())
        .arg("-I/usr/include")
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&out)
        .output();
    match output {
        Ok(output) if output.status.success() => {
            // Keep the checked-in object in sync when the source changed.
            let fresh = std::fs::read(&out).unwrap_or_default();
            if std::fs::read(&object).ok().as_deref() != Some(fresh.as_slice()) {
                let _ = std::fs::write(&object, &fresh);
            }
            println!("cargo::rustc-cfg=qat_sandbox_bpf_object");
            println!("cargo::rerun-if-changed={}", object.display());
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.lines().next().unwrap_or("no stderr");
            println!(
                "cargo::warning=qat-sandbox: clang failed ({}); {detail}; falling back to the checked-in object if present",
                output.status
            );
            enable_checked_in_object(&object);
        }
        Err(error) => {
            println!("cargo::warning=qat-sandbox: clang not runnable ({error}); falling back to the checked-in object if present");
            enable_checked_in_object(&object);
        }
    }
}

fn enable_checked_in_object(object: &Path) {
    if object.is_file() {
        println!("cargo::rustc-cfg=qat_sandbox_bpf_object");
        println!("cargo::rerun-if-changed={}", object.display());
    } else {
        println!(
            "cargo::warning=qat-sandbox: no BPF object; privileged backend disabled in this build"
        );
    }
}

fn find_vmlinux(manifest: &Path) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("QAT_VMLINUX_H") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let local = manifest.join("bpf/vmlinux.h");
    if local.is_file() {
        return Some(local);
    }
    // Generate from the running kernel's BTF when bpftool is installed.
    if !Path::new("/sys/kernel/btf/vmlinux").is_file() {
        return None;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").ok()?);
    let generated = out_dir.join("vmlinux.h");
    for tool in ["bpftool", "/usr/lib/linux-tools/6.8.0-155-generic/bpftool"] {
        if let Ok(output) = Command::new(tool)
            .args([
                "btf",
                "dump",
                "file",
                "/sys/kernel/btf/vmlinux",
                "format",
                "c",
            ])
            .output()
        {
            if output.status.success() && output.stdout.len() > 1024 {
                if std::fs::write(&generated, &output.stdout).is_ok() {
                    return Some(generated);
                }
            }
        }
    }
    None
}
