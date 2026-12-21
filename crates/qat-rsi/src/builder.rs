//! Build pipeline: materialize the standalone Rust tool template in an
//! isolated directory and compile it with `cargo build --target wasm32-wasip2
//! --release`.
//!
//! The template sources are embedded with `include_str!` from
//! `qat/rsi-tool-template/**` at compile time, so the build is independent of
//! the process working directory and of whether the template checkout is still
//! on disk. `qat/rsi-tool-template` remains the editable canonical copy and a
//! unit test asserts the embedded and on-disk copies are byte-identical.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::error::RsiError;
use crate::operations::{validate_tool_name, validate_version};
use crate::util::{blake3_hex, sha256_hex};

/// Marker in the template guest source where `qat-rsi` inserts generated code.
pub const TOOL_BODY_BEGIN: &str = "// ==== QAT:TOOL-BODY:BEGIN ====";
/// Closing marker for the generated code region.
pub const TOOL_BODY_END: &str = "// ==== QAT:TOOL-BODY:END ====";

/// Embedded copy of `rsi-tool-template/Cargo.toml`.
pub const TEMPLATE_CARGO_TOML: &str = include_str!("../../../rsi-tool-template/Cargo.toml");
/// Embedded copy of `rsi-tool-template/Cargo.lock`.
pub const TEMPLATE_CARGO_LOCK: &str = include_str!("../../../rsi-tool-template/Cargo.lock");
/// Embedded copy of `rsi-tool-template/wit/tool.wit`.
pub const TEMPLATE_WIT: &str = include_str!("../../../rsi-tool-template/wit/tool.wit");
/// Embedded copy of `rsi-tool-template/src/lib.rs`.
pub const TEMPLATE_LIB_RS: &str = include_str!("../../../rsi-tool-template/src/lib.rs");

/// Host-side copy of the WIT world. Must equal [`TEMPLATE_WIT`].
pub const HOST_WIT: &str = include_str!("../wit/tool.wit");

/// Largest accepted generated source in bytes.
pub const MAX_GENERATED_SOURCE_BYTES: usize = 512 * 1024;

/// Guest builds share one isolated `CARGO_HOME` per process. Concurrent cargo
/// invocations against that home can corrupt the registry, so builds run one
/// at a time.
static GUEST_BUILD_LOCK: Mutex<()> = Mutex::new(());

/// Default time to wait for one `cargo build` subprocess.
pub const DEFAULT_BUILD_TIMEOUT: Duration = Duration::from_secs(600);

/// A successfully compiled tool component and its provenance digests.
#[derive(Debug, Clone)]
pub struct BuiltTool {
    /// Tool name from the request.
    pub tool_name: String,
    /// Tool version from the request.
    pub version: String,
    /// Cargo package name used for the isolated build.
    pub package: String,
    /// Cargo lib target name (determines the `.wasm` filename).
    pub lib_name: String,
    /// Path of the compiled component inside the build target directory.
    pub wasm_path: PathBuf,
    /// Compiled component bytes.
    pub wasm: Vec<u8>,
    /// Exact Rust source that was compiled.
    pub source: String,
    /// SHA-256 of `source`.
    pub source_sha256: String,
    /// SHA-256 of the compiled component.
    pub wasm_sha256: String,
    /// BLAKE3 of the compiled component.
    pub wasm_blake3: String,
    /// Wall-clock duration of the cargo invocation.
    pub build_elapsed_ms: u64,
}

/// Compiles guest sources to Wasm components using a shared Cargo target
/// directory for fast incremental rebuilds.
#[derive(Debug, Clone)]
pub struct ToolBuilder {
    target_dir: PathBuf,
    build_timeout: Duration,
}

impl ToolBuilder {
    /// Create a builder that writes Cargo artifacts under `target_dir`.
    pub fn new(target_dir: impl Into<PathBuf>) -> Self {
        let target_dir = target_dir.into();
        let target_dir = std::path::absolute(&target_dir).unwrap_or(target_dir);
        Self {
            target_dir,
            build_timeout: DEFAULT_BUILD_TIMEOUT,
        }
    }

    /// Override the cargo subprocess timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.build_timeout = timeout;
        self
    }

    /// Directory holding `wasm32-wasip2/release` artifacts.
    pub fn target_dir(&self) -> &Path {
        &self.target_dir
    }

    /// Deterministic Cargo package and lib names for one source revision.
    ///
    /// The content hash suffix lets two versions of the same tool share a
    /// target directory without colliding artifacts, and keeps the build
    /// package name a valid identifier.
    pub fn package_identity(tool_name: &str, version: &str, source: &str) -> (String, String) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(tool_name.as_bytes());
        hasher.update(b"\0");
        hasher.update(version.as_bytes());
        hasher.update(b"\0");
        hasher.update(source.as_bytes());
        let digest = hasher.finalize().to_hex().to_string();
        let short_hash = &digest[..12];
        let safe: String = tool_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(24)
            .collect();
        let package = format!("qat-rsi-tool-{safe}-{short_hash}");
        let lib_name = format!("qat_rsi_tool_{safe}_{short_hash}");
        (package, lib_name)
    }

    /// Write a complete standalone Cargo project for `source` into
    /// `project_dir`. The WIT is copied from the embedded template, never read
    /// relative to the process working directory.
    pub fn materialize(
        &self,
        project_dir: &Path,
        package: &str,
        lib_name: &str,
        source: &str,
    ) -> Result<(), RsiError> {
        validate_guest_source(source)?;
        let cargo_toml = TEMPLATE_CARGO_TOML
            .replacen("name = \"rsi-tool\"", &format!("name = \"{package}\""), 1)
            .replacen("name = \"rsi_tool\"", &format!("name = \"{lib_name}\""), 1);
        if cargo_toml == TEMPLATE_CARGO_TOML {
            return Err(RsiError::Build(
                "embedded template Cargo.toml no longer contains the expected package/lib names"
                    .to_string(),
            ));
        }
        let cargo_lock = TEMPLATE_CARGO_LOCK.replacen(
            "name = \"rsi-tool\"",
            &format!("name = \"{package}\""),
            1,
        );

        fs::create_dir_all(project_dir.join("src"))?;
        fs::create_dir_all(project_dir.join("wit"))?;
        fs::write(project_dir.join("Cargo.toml"), cargo_toml)?;
        fs::write(project_dir.join("Cargo.lock"), cargo_lock)?;
        fs::write(project_dir.join("wit").join("tool.wit"), TEMPLATE_WIT)?;
        fs::write(project_dir.join("src").join("lib.rs"), source)?;
        Ok(())
    }

    /// Compile `source` as a fresh `wasm32-wasip2` component.
    ///
    /// The staging project is created in a unique temporary directory and the
    /// cargo target directory is shared, so dependency crates are compiled
    /// once and later tool builds take roughly a second.
    pub fn build_source(
        &self,
        tool_name: &str,
        version: &str,
        source: &str,
    ) -> Result<BuiltTool, RsiError> {
        validate_tool_name(tool_name)?;
        validate_version(version)?;
        validate_guest_source(source)?;

        let (package, lib_name) = Self::package_identity(tool_name, version, source);
        let staging = tempfile::Builder::new()
            .prefix("qat-rsi-tool-")
            .tempdir()
            .map_err(|error| {
                RsiError::Build(format!("cannot create staging directory: {error}"))
            })?;
        self.materialize(staging.path(), &package, &lib_name, source)?;
        fs::create_dir_all(&self.target_dir)?;

        let stdout_path = staging.path().join("cargo.stdout.log");
        let stderr_path = staging.path().join("cargo.stderr.log");
        let stdout_file = fs::File::create(&stdout_path)?;
        let stderr_file = fs::File::create(&stderr_path)?;

        let manifest_path = staging.path().join("Cargo.toml");
        let mut command = Command::new(cargo_program());
        command
            .current_dir(staging.path())
            .arg("build")
            .arg("--release")
            .arg("--target")
            .arg("wasm32-wasip2")
            .arg("--target-dir")
            .arg(&self.target_dir)
            .arg("--manifest-path")
            .arg(&manifest_path)
            .arg("--locked")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));
        apply_confined_build_env(&mut command);

        let _build_guard = GUEST_BUILD_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let started = Instant::now();
        let mut child = command.spawn().map_err(|error| {
            RsiError::Build(format!(
                "failed to spawn cargo ({:?}): {error}",
                cargo_program()
            ))
        })?;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None => {
                    if started.elapsed() >= self.build_timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
                        return Err(RsiError::BuildTimeout {
                            seconds: self.build_timeout.as_secs(),
                            message: tail_text(&stderr, 4000),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
        let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
        if !status.success() {
            return Err(RsiError::Build(format!(
                "cargo build failed for tool `{tool_name}` version `{version}` with {status}\n--- stderr ---\n{}\n--- stdout ---\n{}",
                tail_text(&stderr, 6000),
                tail_text(&stdout, 2000)
            )));
        }

        let wasm_path = self
            .target_dir
            .join("wasm32-wasip2")
            .join("release")
            .join(format!("{lib_name}.wasm"));
        let wasm = fs::read(&wasm_path).map_err(|error| {
            RsiError::Build(format!(
                "cargo reported success but the expected artifact {} is unreadable: {error}\n--- stderr ---\n{}",
                wasm_path.display(),
                tail_text(&stderr, 2000)
            ))
        })?;
        if wasm.len() < 8 || &wasm[..4] != b"\0asm" {
            return Err(RsiError::Build(format!(
                "artifact {} is not a WebAssembly binary",
                wasm_path.display()
            )));
        }

        Ok(BuiltTool {
            tool_name: tool_name.to_string(),
            version: version.to_string(),
            package,
            lib_name,
            wasm_path,
            wasm_sha256: sha256_hex(&wasm),
            wasm_blake3: blake3_hex(&wasm),
            wasm,
            source_sha256: sha256_hex(source.as_bytes()),
            source: source.to_string(),
            build_elapsed_ms: elapsed_ms,
        })
    }
}

/// Locate the cargo executable: the `CARGO` variable set by cargo itself when
/// running under `cargo test`, else `cargo` from `PATH`.
fn cargo_program() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

fn tail_text(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let skip = count - max_chars;
    let mut tail = String::from("…");
    tail.extend(text.chars().skip(skip));
    tail
}

/// Environment variables the host Cargo build may inherit. Everything else is
/// cleared so a synthesis request cannot read the operator's ambient secrets.
/// Windows MSVC linker variables are included because host build scripts need
/// `link.exe`; they are toolchain paths, not operator secrets.
pub const BUILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "CARGO",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "SYSTEMROOT",
    "SystemRoot",
    "PATHEXT",
    "COMSPEC",
    "APPDATA",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "LIB",
    "INCLUDE",
    "LIBPATH",
    "VCToolsInstallDir",
    "VCINSTALLDIR",
    "VSINSTALLDIR",
    "WindowsSdkDir",
    "WindowsSDKVersion",
    "UniversalCRTSdkDir",
    "UCRTVersion",
    "WindowsLibPath",
    "VCToolsVersion",
    // rustc locates vswhere.exe under these directories when vcvars is not set.
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
];

/// Drop the inherited environment and restore only [`BUILD_ENV_ALLOWLIST`].
///
/// `CARGO_HOME` is replaced with an isolated directory that reuses the registry
/// cache and does not copy the operator `config.toml`, so a `[env]` secret
/// cannot be injected into rustc.
pub fn apply_confined_build_env(command: &mut Command) {
    command.env_clear();
    for key in BUILD_ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    if let Some(path) = confined_path() {
        command.env("PATH", path);
    }
    #[cfg(windows)]
    apply_msvc_library_env(command);
    if let Ok(cargo_home) = isolated_cargo_home() {
        command.env("CARGO_HOME", cargo_home);
    }
    command.env("CARGO_TERM_COLOR", "never");
}

fn confined_path() -> Option<OsString> {
    let current = std::env::var_os("PATH")?;
    let Some(link) = find_msvc_link_exe() else {
        return Some(current);
    };
    let Some(linker_dir) = link.parent() else {
        return Some(current);
    };
    let mut paths = vec![linker_dir.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    std::env::join_paths(paths).ok()
}

/// GitHub Actions does not run vcvars, so `LIB`/`INCLUDE` are usually unset.
/// rustc adds SDK `/LIBPATH` only when it discovers the toolchain itself; a
/// PATH-resolved `link.exe` still needs these search paths to find `kernel32.lib`.
#[cfg(windows)]
fn apply_msvc_library_env(command: &mut Command) {
    if std::env::var_os("LIB").is_some() && std::env::var_os("INCLUDE").is_some() {
        return;
    }
    let Some(link) = find_msvc_link_exe() else {
        return;
    };
    let Some(tools) = msvc_tools_dir_from_link(&link) else {
        return;
    };
    let Some(arch) = msvc_target_arch_dir() else {
        return;
    };
    if std::env::var_os("LIB").is_none() {
        let mut libs = vec![tools.join("lib").join(arch)];
        libs.extend(windows_sdk_dirs("Lib", arch, "kernel32.lib"));
        if let Ok(joined) = std::env::join_paths(libs.into_iter().filter(|path| path.is_dir())) {
            command.env("LIB", joined);
        }
    }
    if std::env::var_os("INCLUDE").is_none() {
        let mut includes = vec![tools.join("include")];
        includes.extend(windows_sdk_dirs("Include", arch, ""));
        if let Ok(joined) = std::env::join_paths(includes.into_iter().filter(|path| path.is_dir()))
        {
            command.env("INCLUDE", joined);
        }
    }
}

#[cfg(windows)]
fn msvc_tools_dir_from_link(link: &Path) -> Option<PathBuf> {
    // .../MSVC/<ver>/bin/Hostx64/x64/link.exe
    Some(link.parent()?.parent()?.parent()?.parent()?.to_path_buf())
}

#[cfg(windows)]
fn msvc_target_arch_dir() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        "x86" => Some("x86"),
        _ => None,
    }
}

#[cfg(windows)]
fn windows_sdk_dirs(kind: &str, arch: &str, required_file: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"] {
        if let Some(program_files) = std::env::var_os(key) {
            roots.push(
                PathBuf::from(program_files)
                    .join("Windows Kits")
                    .join("10")
                    .join(kind),
            );
        }
    }
    let Some(version_dir) = roots
        .into_iter()
        .find_map(|root| latest_sdk_version_dir(&root, kind, arch, required_file))
    else {
        return Vec::new();
    };
    if kind == "Lib" {
        ["ucrt", "um", "ucrt_enclave"]
            .into_iter()
            .map(|part| version_dir.join(part).join(arch))
            .collect()
    } else {
        ["ucrt", "um", "shared", "winrt", "cppwinrt"]
            .into_iter()
            .map(|part| version_dir.join(part))
            .collect()
    }
}

#[cfg(windows)]
fn latest_sdk_version_dir(
    root: &Path,
    kind: &str,
    arch: &str,
    required_file: &str,
) -> Option<PathBuf> {
    let mut versions: Vec<PathBuf> = fs::read_dir(root)
        .ok()?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir())
        .collect();
    versions.sort();
    versions.into_iter().rev().find(|version| {
        if required_file.is_empty() {
            version.join("um").is_dir()
        } else if kind == "Lib" {
            version.join("um").join(arch).join(required_file).is_file()
        } else {
            version.join("um").is_dir()
        }
    })
}

fn find_msvc_link_exe() -> Option<PathBuf> {
    #[cfg(not(windows))]
    {
        None
    }
    #[cfg(windows)]
    {
        linker_from_vc_tools_dir().or_else(linker_from_vswhere)
    }
}

#[cfg(windows)]
fn linker_from_vc_tools_dir() -> Option<PathBuf> {
    let tools = PathBuf::from(std::env::var_os("VCToolsInstallDir")?);
    link_exe_in_tools_dir(&tools)
}

#[cfg(windows)]
fn linker_from_vswhere() -> Option<PathBuf> {
    let program_files = std::env::var_os("ProgramFiles(x86)")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .or_else(|| std::env::var_os("ProgramW6432"))?;
    let vswhere = PathBuf::from(program_files)
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    if !vswhere.is_file() {
        return None;
    }
    let output = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let install = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if install.is_empty() {
        return None;
    }
    latest_link_exe_under_vs(Path::new(&install))
}

#[cfg(windows)]
fn latest_link_exe_under_vs(vs_install: &Path) -> Option<PathBuf> {
    let msvc_root = vs_install.join("VC").join("Tools").join("MSVC");
    let mut versions: Vec<PathBuf> = fs::read_dir(msvc_root)
        .ok()?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir())
        .collect();
    versions.sort();
    versions
        .into_iter()
        .rev()
        .find_map(|version| link_exe_in_tools_dir(&version))
}

#[cfg(windows)]
fn link_exe_in_tools_dir(tools: &Path) -> Option<PathBuf> {
    let (host, target) = match std::env::consts::ARCH {
        "x86_64" => ("Hostx64", "x64"),
        "aarch64" => ("Hostarm64", "arm64"),
        "x86" => ("Hostx86", "x86"),
        _ => return None,
    };
    let preferred = tools.join("bin").join(host).join(target).join("link.exe");
    if preferred.is_file() {
        return Some(preferred);
    }
    for host_dir in ["Hostx64", "Hostarm64", "Hostx86"] {
        for target_dir in ["x64", "arm64", "x86"] {
            let candidate = tools
                .join("bin")
                .join(host_dir)
                .join(target_dir)
                .join("link.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn isolated_cargo_home() -> Result<PathBuf, RsiError> {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    if let Some(existing) = HOME.get() {
        return Ok(existing.clone());
    }
    let isolated = std::env::temp_dir().join(format!("qat-rsi-cargo-home-{}", std::process::id()));
    fs::create_dir_all(&isolated)?;
    if let Some(real) = real_cargo_home() {
        for name in ["registry", "git"] {
            let source = real.join(name);
            let dest = isolated.join(name);
            if source.is_dir() && !dest.exists() {
                link_or_copy_dir(&source, &dest)?;
            }
        }
    }
    fs::write(
        isolated.join("config.toml"),
        "# Isolated qat-rsi Cargo home. Operator config.toml is not copied.\n",
    )?;
    let _ = HOME.set(isolated.clone());
    Ok(HOME.get().cloned().unwrap_or(isolated))
}

fn real_cargo_home() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("CARGO_HOME") {
        if !explicit.is_empty() {
            return Some(PathBuf::from(explicit));
        }
    }
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".cargo"))
}

fn link_or_copy_dir(source: &Path, dest: &Path) -> Result<(), RsiError> {
    #[cfg(unix)]
    if std::os::unix::fs::symlink(source, dest).is_ok() {
        return Ok(());
    }
    #[cfg(windows)]
    if std::os::windows::fs::symlink_dir(source, dest).is_ok() {
        return Ok(());
    }
    copy_dir(source, dest)
}

fn copy_dir(source: &Path, dest: &Path) -> Result<(), RsiError> {
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = dest.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Required guest scaffold. Each entry must appear in the source.
const REQUIRED_GUEST_MARKERS: &[&str] = &[
    "#![no_std]",
    "wit_bindgen::generate!",
    "world: \"tool\"",
    "impl Guest for",
    "fn run(",
    "export!(",
];

/// Host-capability constructs a guest must not contain. The template uses
/// `core`/`alloc` only; `std` and process/fs/net APIs are rejected.
const FORBIDDEN_GUEST_MARKERS: &[&str] = &[
    "std::",
    "extern crate std",
    "include!",
    "include_str!",
    "include_bytes!",
    "env!",
    "option_env!",
    "asm!",
    "global_asm!",
    "libc::",
    "std::process",
    "std::fs",
    "std::net",
    "#[link",
];

/// Allowlist check of a generated guest before invoking Cargo.
///
/// The source must contain the WIT/`no_std` scaffold and must not contain
/// host-capability constructs. Compilation plus sandbox tests remain the
/// runtime proof.
pub fn validate_guest_source(source: &str) -> Result<(), RsiError> {
    if source.trim().is_empty() {
        return Err(RsiError::Synthesis("generated source is empty".to_string()));
    }
    if source.len() > MAX_GENERATED_SOURCE_BYTES {
        return Err(RsiError::Synthesis(format!(
            "generated source is {} bytes, limit is {MAX_GENERATED_SOURCE_BYTES}",
            source.len()
        )));
    }
    for needle in REQUIRED_GUEST_MARKERS {
        if !source.contains(needle) {
            return Err(RsiError::Synthesis(format!(
                "generated source is missing required element `{needle}`"
            )));
        }
    }
    let compact = compact_guest_source(source);
    for needle in FORBIDDEN_GUEST_MARKERS {
        if source.contains(needle) || compact.contains(needle) {
            return Err(RsiError::Synthesis(format!(
                "generated source contains forbidden host construct `{needle}`"
            )));
        }
    }
    Ok(())
}

/// Drop comments and whitespace so `include_bytes ! (` cannot bypass the
/// substring allowlist.
fn compact_guest_source(source: &str) -> String {
    let mut stripped = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for next in chars.by_ref() {
                if next == '\n' {
                    break;
                }
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = '\0';
            for next in chars.by_ref() {
                if prev == '*' && next == '/' {
                    break;
                }
                prev = next;
            }
            continue;
        }
        stripped.push(ch);
    }
    stripped.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Length of the shared template marker region, used by tests.
pub fn template_body_span() -> Result<(usize, usize), RsiError> {
    let start = TEMPLATE_LIB_RS
        .find(TOOL_BODY_BEGIN)
        .ok_or_else(|| RsiError::Build("template is missing QAT:TOOL-BODY:BEGIN".to_string()))?;
    let end = TEMPLATE_LIB_RS
        .find(TOOL_BODY_END)
        .ok_or_else(|| RsiError::Build("template is missing QAT:TOOL-BODY:END".to_string()))?;
    if end < start {
        return Err(RsiError::Build(
            "template tool-body markers are out of order".to_string(),
        ));
    }
    Ok((start, end + TOOL_BODY_END.len()))
}
