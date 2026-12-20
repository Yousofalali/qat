//! Artifact detection, the leanrea routing matrix, tool discovery, and
//! argv-safe external tool invocation.
//!
//! Every external process is started through [`crate::process::run_bounded`]:
//! an explicit program, an argument vector validated against a per-tool
//! allowlist, no shell, and a wall-clock deadline.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use qat_core_lib::scope::ScopeTarget;
use qat_core_lib::QatRuntime;

use crate::error::ReError;
use crate::process;

/// Default deadline for a single external tool invocation.
pub const DEFAULT_TOOL_TIMEOUT: Duration = Duration::from_secs(120);
/// Default hard cap on captured stdout/stderr per stream.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

const HEAD_BYTES: usize = 64 * 1024;

/// The artifact families covered by the leanrea routing matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// Portable Executable (native).
    Pe,
    /// ELF executable, shared object, or relocatable object.
    Elf,
    /// Thin, universal, or fat Mach-O image.
    #[serde(rename = "macho")]
    MachO,
    /// Core WebAssembly module.
    Wasm,
    /// Android application package (ZIP with manifest / DEX members).
    Apk,
    /// Electron ASAR archive.
    Asar,
    /// Managed PE image with a COM descriptor.
    #[serde(rename = "dotnet")]
    DotNet,
    /// libpcap or pcapng capture.
    Pcap,
    /// Raw firmware image or known firmware container.
    Firmware,
    /// Electron application directory or launcher binary.
    Electron,
    /// A format no loaded route recognises.
    Unknown,
}

impl ArtifactKind {
    /// Stable, lowercase name used in plans, ledger attributes, and reports.
    pub fn as_str(&self) -> &'static str {
        match self {
            ArtifactKind::Pe => "pe",
            ArtifactKind::Elf => "elf",
            ArtifactKind::MachO => "macho",
            ArtifactKind::Wasm => "wasm",
            ArtifactKind::Apk => "apk",
            ArtifactKind::Asar => "asar",
            ArtifactKind::DotNet => "dotnet",
            ArtifactKind::Pcap => "pcap",
            ArtifactKind::Firmware => "firmware",
            ArtifactKind::Electron => "electron",
            ArtifactKind::Unknown => "unknown",
        }
    }

    /// True for formats zword can analyze as native code.
    pub fn is_native(&self) -> bool {
        matches!(
            self,
            ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO | ArtifactKind::DotNet
        )
    }
}

impl std::fmt::Display for ArtifactKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// External tools in the routing matrix, in the canonical discovery order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    /// zword v0.2.3 typed-C decompiler (primary engine).
    Zword,
    /// GNU binutils objdump.
    Objdump,
    /// JADX Android decompiler.
    Jadx,
    /// ILSpy command-line .NET decompiler.
    Ilspycmd,
    /// Electron ASAR archive utility.
    Asar,
    /// Wireshark tshark.
    Tshark,
    /// Binwalk firmware signature scanner.
    Binwalk,
    /// Frida dynamic instrumentation CLI.
    Frida,
    /// Rizin reverse-engineering CLI.
    Rizin,
}

impl Tool {
    /// All tools, in discovery order.
    pub const ALL: [Tool; 9] = [
        Tool::Zword,
        Tool::Objdump,
        Tool::Jadx,
        Tool::Ilspycmd,
        Tool::Asar,
        Tool::Tshark,
        Tool::Binwalk,
        Tool::Frida,
        Tool::Rizin,
    ];

    /// Canonical lowercase tool name (also the program name searched on `PATH`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Tool::Zword => "zword",
            Tool::Objdump => "objdump",
            Tool::Jadx => "jadx",
            Tool::Ilspycmd => "ilspycmd",
            Tool::Asar => "asar",
            Tool::Tshark => "tshark",
            Tool::Binwalk => "binwalk",
            Tool::Frida => "frida",
            Tool::Rizin => "rizin",
        }
    }

    /// Environment variable that pins this tool to an explicit executable.
    pub fn env_var(&self) -> &'static str {
        match self {
            Tool::Zword => "QAT_ZWORD_BIN",
            Tool::Objdump => "QAT_OBJDUMP_BIN",
            Tool::Jadx => "QAT_JADX_BIN",
            Tool::Ilspycmd => "QAT_ILSPYCMD_BIN",
            Tool::Asar => "QAT_ASAR_BIN",
            Tool::Tshark => "QAT_TSHARK_BIN",
            Tool::Binwalk => "QAT_BINWALK_BIN",
            Tool::Frida => "QAT_FRIDA_BIN",
            Tool::Rizin => "QAT_RIZIN_BIN",
        }
    }

    /// Installation guidance shown when the tool is absent.
    pub fn install_hint(&self) -> &'static str {
        match self {
            Tool::Zword => {
                "build Apache-2.0 zword v0.2.3+, place it at <repo>/tools/zword.exe (or <exe_dir>/tools/zword.exe), or set QAT_ZWORD_BIN"
            }
            Tool::Objdump => "install GNU binutils (objdump) and add it to PATH, or set QAT_OBJDUMP_BIN",
            Tool::Jadx => "install JADX and add its launcher to PATH, or set QAT_JADX_BIN",
            Tool::Ilspycmd => {
                "run `dotnet tool install -g ilspycmd`, add the dotnet tools directory to PATH, or set QAT_ILSPYCMD_BIN"
            }
            Tool::Asar => {
                "run `npm install -g @electron/asar`; set QAT_ASAR_BIN to a directly executable entry point (.cmd shims are not launched without a shell)"
            }
            Tool::Tshark => {
                "install Wireshark/tshark and add its installation directory to PATH, or set QAT_TSHARK_BIN"
            }
            Tool::Binwalk => {
                "install binwalk and add it to PATH, or set QAT_BINWALK_BIN"
            }
            Tool::Frida => {
                "run `pip install frida-tools` and add the scripts directory to PATH, or set QAT_FRIDA_BIN"
            }
            Tool::Rizin => "install rizin and add it to PATH, or set QAT_RIZIN_BIN",
        }
    }
}

impl std::fmt::Display for Tool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Availability of one tool in the routing matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolStatus {
    /// Tool identity.
    pub tool: Tool,
    /// Canonical name.
    pub name: String,
    /// Whether an executable was located.
    pub available: bool,
    /// Resolved executable path when available.
    pub path: Option<PathBuf>,
    /// First line of `--version`, when the tool answers within the probe deadline.
    pub version: Option<String>,
    /// Installation guidance for the operator.
    pub install_hint: String,
}

/// One step of an artifact analysis plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    /// Tool to run.
    pub tool: Tool,
    /// Why this tool is planned for the artifact kind.
    pub purpose: String,
    /// Suggested extra arguments for [`ArtifactRouter::run_tool`].
    pub args: Vec<String>,
    /// True when the route cannot cover the kind without this tool.
    pub required: bool,
    /// Whether the tool was found on this host at plan time.
    pub available: bool,
}

/// Leanrea-style analysis plan for one artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPlan {
    /// Detected artifact family.
    pub kind: ArtifactKind,
    /// Input path as supplied.
    pub path: String,
    /// First planned tool that is actually available.
    pub primary: Option<Tool>,
    /// Ordered steps for the artifact kind.
    pub steps: Vec<PlanStep>,
    /// Availability status of every tool.
    pub tools: Vec<ToolStatus>,
    /// Route notes and next actions.
    pub notes: Vec<String>,
}

/// Captured result of one external tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolOutput {
    /// Tool identity.
    pub tool: Tool,
    /// Program path followed by the exact argument vector that was executed.
    pub command: Vec<String>,
    /// Bounded stdout text.
    pub stdout: String,
    /// Bounded stderr text.
    pub stderr: String,
    /// Exit code when the process terminated normally.
    pub exit_code: Option<i32>,
    /// True when the deadline expired and the child was killed.
    pub timed_out: bool,
    /// True when either stream exceeded the output cap.
    pub truncated: bool,
    /// Wall-clock milliseconds.
    pub elapsed_ms: u64,
}

impl ToolOutput {
    /// True when the process exited 0 without hitting its deadline.
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

/// Stateless router and tool-execution surface.
pub struct ArtifactRouter;

impl ArtifactRouter {
    /// Detect the artifact family from content, with extension fallbacks.
    pub fn detect(path: &Path) -> Result<ArtifactKind, ReError> {
        let metadata = std::fs::metadata(path)
            .map_err(|error| ReError::PathRejected(format!("{}: {error}", path.display())))?;
        if metadata.is_dir() {
            return Ok(if directory_is_electron(path) {
                ArtifactKind::Electron
            } else {
                ArtifactKind::Unknown
            });
        }
        if !metadata.is_file() {
            return Err(ReError::PathRejected(format!(
                "{} is neither a regular file nor a directory",
                path.display()
            )));
        }
        let head = read_head(path)?;
        detect_from_head(path, &head, metadata.len())
    }

    /// Build the routing plan for `path`.
    pub fn plan(path: &Path) -> Result<ArtifactPlan, ReError> {
        let kind = Self::detect(path)?;
        let statuses = Self::available_tools();
        let rows = matrix(kind);
        let mut steps = Vec::new();
        for row in &rows {
            let available = statuses
                .iter()
                .find(|status| status.tool == row.tool)
                .map(|status| status.available)
                .unwrap_or(false);
            steps.push(PlanStep {
                tool: row.tool,
                purpose: row.purpose.to_string(),
                args: row.args.iter().map(|arg| arg.to_string()).collect(),
                required: row.required,
                available,
            });
        }
        let primary = steps
            .iter()
            .find(|step| step.available && step.required)
            .or_else(|| steps.iter().find(|step| step.available))
            .map(|step| step.tool);
        let mut notes = route_notes(kind, &steps);
        for step in &steps {
            if !step.available && step.required {
                notes.push(format!(
                    "`{}` is required for {} but was not found: {}",
                    step.tool,
                    kind,
                    step.tool.install_hint()
                ));
            }
        }
        Ok(ArtifactPlan {
            kind,
            path: path.to_string_lossy().into_owned(),
            primary,
            steps,
            tools: statuses,
            notes,
        })
    }

    /// Probe all nine tools, including version where it can be read cheaply.
    pub fn available_tools() -> Vec<ToolStatus> {
        Tool::ALL.iter().map(|tool| tool_status(*tool)).collect()
    }

    /// Run a tool through its allowlisted argument policy.
    ///
    /// Arguments are validated before any process is spawned. Paths are made
    /// absolute and checked as regular files; a leading `-` is rejected. No
    /// shell is involved. A missing tool yields [`ReError::ToolUnavailable`]
    /// with the installer hint; a timeout is reported in [`ToolOutput`].
    pub fn run_tool(
        runtime: &QatRuntime,
        tool: Tool,
        path: &Path,
        extra_args: &[String],
        timeout: Duration,
    ) -> Result<ToolOutput, ReError> {
        validate_tool_args(tool, extra_args)?;
        let absolute = process::validate_input_file(path)?;
        let (sha256, _) = crate::util::sha256_file(&absolute)?;
        runtime.authorize("analyze", ScopeTarget::BinarySha256(sha256))?;
        let program = locate_tool(tool).ok_or_else(|| ReError::ToolUnavailable {
            tool: tool.as_str().to_string(),
            hint: tool.install_hint().to_string(),
        })?;
        let argv = build_argv(tool, &absolute, extra_args)?;
        let arguments: Vec<OsString> = argv.iter().map(OsString::from).collect();
        let output = process::run_bounded(
            tool.as_str(),
            &program,
            &arguments,
            None,
            timeout,
            DEFAULT_MAX_OUTPUT_BYTES,
        )?;
        let mut command = vec![program.to_string_lossy().into_owned()];
        command.extend(argv);
        Ok(ToolOutput {
            tool,
            command,
            stdout: output.stdout_lossy(),
            stderr: output.stderr_lossy(),
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            truncated: output.truncated,
            elapsed_ms: output.elapsed_ms,
        })
    }
}

/// Free-function alias for [`ArtifactRouter::detect`].
pub fn detect_artifact(path: &Path) -> Result<ArtifactKind, ReError> {
    ArtifactRouter::detect(path)
}

/// Free-function alias for [`ArtifactRouter::plan`].
pub fn plan_artifact(path: &Path) -> Result<ArtifactPlan, ReError> {
    ArtifactRouter::plan(path)
}

/// Free-function alias for [`ArtifactRouter::available_tools`].
pub fn available_tools() -> Vec<ToolStatus> {
    ArtifactRouter::available_tools()
}

/// Resolve a tool executable from its environment override or `PATH`.
pub fn locate_tool(tool: Tool) -> Option<PathBuf> {
    if tool == Tool::Zword {
        return crate::zword::locate_zword().ok();
    }
    if let Some(overridden) = process::resolve_env_override(tool.env_var()) {
        return overridden.ok();
    }
    process::find_in_path(tool.as_str())
}

/// Mutable status probe used by `available_tools`.
fn tool_status(tool: Tool) -> ToolStatus {
    let located = locate_tool(tool);
    let version = located
        .as_deref()
        .and_then(|program| probe_version(tool, program));
    ToolStatus {
        tool,
        name: tool.as_str().to_string(),
        available: located.is_some(),
        path: located,
        version,
        install_hint: tool.install_hint().to_string(),
    }
}

fn probe_version(tool: Tool, program: &Path) -> Option<String> {
    let args = [OsString::from("--version")];
    let output = process::run_bounded(
        tool.as_str(),
        program,
        &args,
        None,
        Duration::from_secs(3),
        16 * 1024,
    )
    .ok()?;
    if output.timed_out {
        return None;
    }
    let text = if output.stdout.iter().any(|byte| !byte.is_ascii_whitespace()) {
        output.stdout_lossy()
    } else {
        output.stderr_lossy()
    };
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    Some(crate::util::excerpt(line, 160))
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

fn read_head(path: &Path) -> Result<Vec<u8>, ReError> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0u8; HEAD_BYTES];
    let mut filled = 0usize;
    loop {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => {
                filled += read;
                if filled == buffer.len() {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(ReError::Io(error)),
        }
    }
    buffer.truncate(filled);
    Ok(buffer)
}

fn extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .unwrap_or_default()
}

fn detect_from_head(path: &Path, head: &[u8], file_len: u64) -> Result<ArtifactKind, ReError> {
    let extension = extension_lower(path);
    let electron = is_electron_launcher(path, head);

    if head.starts_with(b"\x7fELF") {
        return Ok(if electron {
            ArtifactKind::Electron
        } else {
            ArtifactKind::Elf
        });
    }
    if is_macho(head) {
        return Ok(if electron {
            ArtifactKind::Electron
        } else {
            ArtifactKind::MachO
        });
    }
    if let Some(dotnet) = pe_kind(head) {
        return Ok(if electron {
            ArtifactKind::Electron
        } else if dotnet {
            ArtifactKind::DotNet
        } else {
            ArtifactKind::Pe
        });
    }
    if head.len() >= 8 && &head[..4] == b"\0asm" && head[4..8] == [1, 0, 0, 0] {
        return Ok(ArtifactKind::Wasm);
    }
    if is_pcap(head) {
        return Ok(ArtifactKind::Pcap);
    }
    if is_asar(head, file_len) {
        return Ok(ArtifactKind::Asar);
    }
    if is_zip(head) && (zip_has_apk_markers(path) || extension == "apk") {
        return Ok(ArtifactKind::Apk);
    }
    if is_firmware_magic(head) || firmware_extension(&extension) {
        return Ok(ArtifactKind::Firmware);
    }
    match extension.as_str() {
        "asar" => Ok(ArtifactKind::Asar),
        "apk" => Ok(ArtifactKind::Apk),
        "pcap" | "pcapng" | "cap" => Ok(ArtifactKind::Pcap),
        "wasm" => Ok(ArtifactKind::Wasm),
        _ => Ok(ArtifactKind::Unknown),
    }
}

fn directory_is_electron(path: &Path) -> bool {
    let candidates = [
        path.join("resources").join("app.asar"),
        path.join("Contents").join("Resources").join("app.asar"),
        path.join("resources").join("app"),
    ];
    candidates.iter().any(|candidate| candidate.exists())
}

fn is_electron_launcher(path: &Path, head: &[u8]) -> bool {
    if head.windows(8).any(|window| window == b"app.asar") {
        return true;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    parent.join("resources").join("app.asar").is_file()
        || parent
            .join("..")
            .join("Resources")
            .join("app.asar")
            .is_file()
}

fn is_macho(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    match &head[..4] {
        [0xfe, 0xed, 0xfa, 0xce]
        | [0xce, 0xfa, 0xed, 0xfe]
        | [0xfe, 0xed, 0xfa, 0xcf]
        | [0xcf, 0xfa, 0xed, 0xfe] => true,
        [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca] => {
            // A Java class file shares 0xCAFEBABE. A Mach-O fat header has a
            // small architecture count followed by matching arch records.
            if head.len() < 8 {
                return false;
            }
            let count = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
            (1..=0x40).contains(&count) && head.len() >= 8usize.saturating_add(count as usize * 20)
        }
        _ => false,
    }
}

/// `Some(true)` for a managed PE (COM descriptor present), `Some(false)` for a
/// native PE, `None` when the bytes are not a PE image.
fn pe_kind(head: &[u8]) -> Option<bool> {
    if head.len() < 0x40 || &head[..2] != b"MZ" {
        return None;
    }
    let pe_offset = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
    let signature_end = pe_offset.checked_add(24)?;
    if signature_end > head.len() || &head[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return None;
    }
    let optional = pe_offset + 24;
    if optional + 2 > head.len() {
        return Some(false);
    }
    let magic = u16::from_le_bytes([head[optional], head[optional + 1]]);
    let (data_directories_offset, count_offset) = match magic {
        0x10b => (optional + 96, optional + 92),
        0x20b => (optional + 112, optional + 108),
        _ => return Some(false),
    };
    if count_offset + 4 > head.len() {
        return Some(false);
    }
    let count = u32::from_le_bytes([
        head[count_offset],
        head[count_offset + 1],
        head[count_offset + 2],
        head[count_offset + 3],
    ]);
    let com_descriptor = data_directories_offset + 14 * 8;
    if count > 14 && com_descriptor + 8 <= head.len() {
        let rva = u32::from_le_bytes([
            head[com_descriptor],
            head[com_descriptor + 1],
            head[com_descriptor + 2],
            head[com_descriptor + 3],
        ]);
        let size = u32::from_le_bytes([
            head[com_descriptor + 4],
            head[com_descriptor + 5],
            head[com_descriptor + 6],
            head[com_descriptor + 7],
        ]);
        if rva != 0 && size != 0 {
            return Some(true);
        }
    }
    Some(false)
}

fn is_pcap(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    matches!(
        &head[..4],
        [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d]
            | [0x0a, 0x0d, 0x0d, 0x0a]
    )
}

fn is_asar(head: &[u8], file_len: u64) -> bool {
    if head.len() < 17 {
        return false;
    }
    let size_pickle = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let header_size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let payload_size = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
    let json_length = u32::from_le_bytes([head[12], head[13], head[14], head[15]]);
    size_pickle == 4
        && header_size >= 16
        && payload_size == header_size.saturating_sub(4)
        && json_length <= header_size.saturating_sub(8)
        && 8u64.saturating_add(u64::from(header_size)) <= file_len
        && head[16] == b'{'
}

fn is_zip(head: &[u8]) -> bool {
    head.len() >= 4
        && matches!(
            &head[..4],
            [0x50, 0x4b, 0x03, 0x04] | [0x50, 0x4b, 0x05, 0x06] | [0x50, 0x4b, 0x07, 0x08]
        )
}

/// Read the ZIP central directory (bounded) and look for Android markers.
fn zip_has_apk_markers(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    let file_len = metadata.len();
    if file_len < 22 {
        return false;
    }
    let tail_len = file_len.min(66 * 1024) as usize;
    let mut tail = vec![0u8; tail_len];
    if file
        .seek(SeekFrom::Start(file_len - tail_len as u64))
        .is_err()
        || file.read_exact(&mut tail).is_err()
    {
        return false;
    }
    let Some(eocd) = tail
        .windows(4)
        .rposition(|window| window == [0x50, 0x4b, 0x05, 0x06])
    else {
        return false;
    };
    if eocd + 20 > tail.len() {
        return false;
    }
    let entry_count = u16::from_le_bytes([tail[eocd + 10], tail[eocd + 11]]) as usize;
    let directory_size = u32::from_le_bytes([
        tail[eocd + 12],
        tail[eocd + 13],
        tail[eocd + 14],
        tail[eocd + 15],
    ]) as usize;
    let directory_offset = u32::from_le_bytes([
        tail[eocd + 16],
        tail[eocd + 17],
        tail[eocd + 18],
        tail[eocd + 19],
    ]) as usize;
    if directory_offset == 0xffff_ffff || entry_count == 0 || directory_size == 0 {
        return false;
    }
    let read_len = directory_size.min(4 * 1024 * 1024);
    if directory_offset as u64 + read_len as u64 > file_len {
        return false;
    }
    let mut directory = vec![0u8; read_len];
    if file.seek(SeekFrom::Start(directory_offset as u64)).is_err()
        || file.read_exact(&mut directory).is_err()
    {
        return false;
    }
    let mut cursor = 0usize;
    let mut seen = 0usize;
    while cursor + 46 <= directory.len() && seen < entry_count {
        if directory[cursor..cursor + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let name_len =
            u16::from_le_bytes([directory[cursor + 28], directory[cursor + 29]]) as usize;
        let extra_len =
            u16::from_le_bytes([directory[cursor + 30], directory[cursor + 31]]) as usize;
        let comment_len =
            u16::from_le_bytes([directory[cursor + 32], directory[cursor + 33]]) as usize;
        let name_start = cursor + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > directory.len() {
            break;
        }
        let name = String::from_utf8_lossy(&directory[name_start..name_end]);
        if name.ends_with("AndroidManifest.xml") || name.ends_with("classes.dex") {
            return true;
        }
        cursor = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        seen += 1;
    }
    false
}

fn is_firmware_magic(head: &[u8]) -> bool {
    head.starts_with(b"IMG4")
        || head.starts_with(b"IM4P")
        || head.starts_with(b"ANDROID!")
        || head.starts_with(&[0x27, 0x05, 0x19, 0x56])
        || head.starts_with(&[0x55, 0x46, 0x32, 0x0a])
}

fn firmware_extension(extension: &str) -> bool {
    matches!(
        extension,
        "bin" | "fw" | "img" | "rom" | "hex" | "ihex" | "uf2" | "fd" | "fv" | "rbf" | "bit"
    )
}

// ---------------------------------------------------------------------------
// Routing matrix
// ---------------------------------------------------------------------------

struct MatrixRow {
    tool: Tool,
    purpose: &'static str,
    required: bool,
    args: &'static [&'static str],
}

fn row(
    tool: Tool,
    purpose: &'static str,
    required: bool,
    args: &'static [&'static str],
) -> MatrixRow {
    MatrixRow {
        tool,
        purpose,
        required,
        args,
    }
}

fn matrix(kind: ArtifactKind) -> Vec<MatrixRow> {
    match kind {
        ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO => vec![
            row(
                Tool::Zword,
                "native analysis: inspect metadata, then decompile typed-C functions and CFG/call graph",
                true,
                &["inspect"],
            ),
            row(
                Tool::Objdump,
                "independent headers/symbols and linear disassembly for cross-checking",
                false,
                &["-d"],
            ),
            row(
                Tool::Rizin,
                "function inventory and disassembly with `aaa; aflj`",
                false,
                &["aaa; aflj"],
            ),
        ],
        ArtifactKind::Wasm => vec![
            row(
                Tool::Zword,
                "wasm-decompile and wasm-function/wasm-sweep structured pseudocode",
                true,
                &["inspect"],
            ),
            row(
                Tool::Binwalk,
                "confirm module boundaries and embedded payloads",
                false,
                &["-B"],
            ),
        ],
        ArtifactKind::Apk => vec![
            row(
                Tool::Jadx,
                "decompile Java/Kotlin classes and list manifest components",
                true,
                &["--no-res", "-d", "jadx-out"],
            ),
            row(
                Tool::Zword,
                "DEX bytecode and native ELF members inside the APK",
                true,
                &["inspect"],
            ),
            row(
                Tool::Rizin,
                "inspect extracted native libraries under lib/<abi>/",
                false,
                &["aaa; aflj"],
            ),
        ],
        ArtifactKind::Asar => vec![
            row(
                Tool::Asar,
                "list the archive, then extract it to a working directory",
                true,
                &["list"],
            ),
            row(
                Tool::Binwalk,
                "carve embedded archives or blobs",
                false,
                &["-B"],
            ),
        ],
        ArtifactKind::DotNet => vec![
            row(
                Tool::Ilspycmd,
                "decompile managed assemblies to C#",
                true,
                &["-o", "ilspy-out"],
            ),
            row(
                Tool::Zword,
                "CIL method inventory and cil-decompile pseudocode",
                true,
                &["inspect"],
            ),
            row(
                Tool::Objdump,
                "native PE headers and any mixed-mode stubs",
                false,
                &["-d"],
            ),
        ],
        ArtifactKind::Pcap => vec![
            row(
                Tool::Tshark,
                "protocol hierarchy, conversations, and field extraction",
                true,
                &["-n"],
            ),
            row(
                Tool::Binwalk,
                "recover embedded objects from capture payloads",
                false,
                &["-B"],
            ),
        ],
        ArtifactKind::Firmware => vec![
            row(
                Tool::Binwalk,
                "signature scan for filesystems, compression, and boot containers",
                true,
                &["-B"],
            ),
            row(
                Tool::Zword,
                "firmware inspect/select, then architecture-aware disassembly and pseudocode",
                true,
                &["inspect"],
            ),
            row(
                Tool::Objdump,
                "raw disassembly with an explicit architecture and base address",
                false,
                &["-d"],
            ),
        ],
        ArtifactKind::Electron => vec![
            row(
                Tool::Asar,
                "extract resources/app.asar, then route JavaScript and packaged binaries",
                true,
                &["list"],
            ),
            row(
                Tool::Zword,
                "inspect the Electron launcher binary and native modules",
                true,
                &["inspect"],
            ),
            row(
                Tool::Binwalk,
                "carve nested archives or packaged native payloads",
                false,
                &["-B"],
            ),
        ],
        ArtifactKind::Unknown => vec![
            row(
                Tool::Binwalk,
                "signature scan before choosing a specialised route",
                true,
                &["-B"],
            ),
            row(
                Tool::Zword,
                "attempt generic artifact inspection",
                false,
                &["inspect"],
            ),
            row(
                Tool::Objdump,
                "attempt generic binary disassembly",
                false,
                &["-d"],
            ),
        ],
    }
}

fn route_notes(kind: ArtifactKind, steps: &[PlanStep]) -> Vec<String> {
    let mut notes = Vec::new();
    let available = |tool: Tool| -> bool {
        steps
            .iter()
            .find(|step| step.tool == tool)
            .map(|step| step.available)
            .unwrap_or(false)
    };
    match kind {
        ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO => {
            notes.push(
                "Start with zword inspect, then zword decompile <path> <name-or-0xaddr>; the typed-C text, CFG, and call graph are analytic inferences, not observed source."
                    .to_string(),
            );
            if !available(Tool::Zword) {
                notes.push(
                    "zword is the primary native route; objdump/rizin only cover headers and disassembly."
                        .to_string(),
                );
            }
        }
        ArtifactKind::Wasm => notes.push(
            "Use zword wasm-* commands for validated operators and structured pseudocode; binwalk is only a boundary check."
                .to_string(),
        ),
        ArtifactKind::Apk => notes.push(
            "Run jadx for Java/Kotlin, then zword inspect on the APK for DEX members; materialize lib/<abi>/*.so and decompile it natively."
                .to_string(),
        ),
        ArtifactKind::Asar => notes.push(
            "List with asar, extract with `asar extract <archive> <dir>`, then inspect package.json, main entry, preload scripts, and unpacked native modules."
                .to_string(),
        ),
        ArtifactKind::DotNet => notes.push(
            "Use ilspycmd for C# and zword cil-* commands for CIL-level evidence; check the CLI header before treating a PE as native."
                .to_string(),
        ),
        ArtifactKind::Pcap => notes.push(
            "Use tshark `-r <capture>` with bounded `-Y` filters and `-T fields`; extract streams before inspecting payload binaries."
                .to_string(),
        ),
        ArtifactKind::Firmware => notes.push(
            "Run binwalk first; then use zword firmware inspect/select with the load base and architecture, followed by decompile at entry."
                .to_string(),
        ),
        ArtifactKind::Electron => notes.push(
            "Extract resources/app.asar, review package.json main/preload, then route unpacked native modules through PE/ELF/Mach-O analysis."
                .to_string(),
        ),
        ArtifactKind::Unknown => {
            notes.push("Unrecognised format: run binwalk -B, then inspect the head with a hex viewer and add a route when identified.".to_string())
        }
    }
    if available(Tool::Frida) {
        notes.push(
            "Dynamic tracing/interception is available through qat_re::DynamicBridge::run_frida and is scope-gated on operation `instrument`."
                .to_string(),
        );
    }
    notes
}

// ---------------------------------------------------------------------------
// Allowlists and argv construction
// ---------------------------------------------------------------------------

const ZWORD_SAFE_SUBCOMMANDS: &[&str] = &[
    "inspect",
    "decompile",
    "decompile-id",
    "find-function",
    "function-at",
    "callers",
    "callees",
    "xrefs",
    "functions",
    "function-coverage",
    "prepare",
    "import",
    "analyze",
    "analyze-id",
    "read-decompilation",
    "instructions-at",
    "strings",
    "symbols",
    "pe-imports",
    "pe-exports",
];

const ZWORD_SAFE_FLAGS: &[&str] = &[
    "--store",
    "--entry",
    "--detail",
    "--max-bytes",
    "--budget-ms",
    "--offset",
    "--limit",
    "--text",
    "--evidence",
    "--assume-entry",
    "--export",
    "--view",
    "--query",
    "--ignore-case",
    "--contains",
    "--no-pdb",
    "--no-types",
    "--image",
    "--kext",
    "--max-input-bytes",
];

const ZWORD_VALUE_FLAGS: &[&str] = &[
    "--store",
    "--detail",
    "--max-bytes",
    "--budget-ms",
    "--offset",
    "--limit",
    "--export",
    "--view",
    "--query",
    "--image",
    "--kext",
    "--max-input-bytes",
];

const OBJDUMP_FLAGS: &[&str] = &[
    "-d",
    "-D",
    "-t",
    "-T",
    "-x",
    "-h",
    "-p",
    "-f",
    "-s",
    "-C",
    "-l",
    "-r",
    "-w",
    "--disassemble",
    "--disassemble-all",
    "--syms",
    "--dynamic-syms",
    "--all-headers",
    "--file-headers",
    "--private-headers",
    "--full-contents",
    "--section-headers",
    "--demangle",
    "--wide",
];

const OBJDUMP_VALUE_FLAGS: &[&str] = &["-j", "-M", "-b", "-m", "--section"];

const JADX_FLAGS: &[&str] = &[
    "--no-res",
    "--no-src",
    "--show-bad-code",
    "--no-imports",
    "--deobf",
    "--no-debug-info",
    "--escape-unicode",
    "--version",
    "--help",
];

const JADX_VALUE_FLAGS: &[&str] = &[
    "-d",
    "--output-dir",
    "--comments-level",
    "--log-level",
    "--threads-count",
];

const ILSPY_FLAGS: &[&str] = &[
    "--no-dead-code",
    "--disable-updatecheck",
    "--ilcode",
    "--il-sequence-points",
    "--nested-directories",
    "--version",
];

const ILSPY_VALUE_FLAGS: &[&str] = &["-o", "--outputdir", "-t", "--type", "-r", "--referencepath"];

const TSHARK_FLAGS: &[&str] = &["-n", "-q", "-V", "-x"];

const TSHARK_VALUE_FLAGS: &[&str] = &["-T", "-e", "-Y", "-c", "-t", "-E", "-z", "-d"];

const BINWALK_FLAGS: &[&str] = &[
    "-B",
    "--signature",
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "-A",
    "--opcodes",
    "-E",
    "--entropy",
];

const BINWALK_VALUE_FLAGS: &[&str] = &[
    "-l",
    "--length",
    "-Y",
    "--entropy",
    "-n",
    "--name",
    "-k",
    "--block",
    "-M",
    "--magic",
    "-O",
    "--offset",
];

const FRIDA_FLAGS: &[&str] = &[
    "--no-pause",
    "-U",
    "--version",
    "--quiet",
    "--exit-on-detach",
];

const FRIDA_VALUE_FLAGS: &[&str] = &["-p", "-f", "-l", "-n", "--runtime", "-D", "-o"];

const RIZIN_SAFE_COMMANDS: &[&str] = &[
    "aaa", "aa", "afl", "aflj", "afli", "aflm", "aflt", "afls", "afi", "afij", "afn", "afbj",
    "afv", "afvj", "afvl", "afvd", "pdf", "pdfj", "pdc", "pdg", "pd", "pD", "px", "p8", "ps", "pS",
    "iz", "izj", "izz", "izzj", "ii", "iij", "ie", "iej", "iI", "iIj", "is", "isj", "s", "sr", "?",
    "?e", "?v", "q", "Q", "ax", "axj", "axt", "axtj", "axf",
];

/// Validate `extra_args` against the tool's allowlist without spawning anything.
pub fn validate_tool_args(tool: Tool, extra_args: &[String]) -> Result<(), ReError> {
    match tool {
        Tool::Zword => validate_zword_args(extra_args),
        Tool::Asar => validate_asar_args(extra_args),
        Tool::Rizin => validate_rizin_commands(extra_args),
        Tool::Objdump => validate_flagged(tool, extra_args, OBJDUMP_FLAGS, OBJDUMP_VALUE_FLAGS),
        Tool::Jadx => validate_flagged(tool, extra_args, JADX_FLAGS, JADX_VALUE_FLAGS),
        Tool::Ilspycmd => validate_flagged(tool, extra_args, ILSPY_FLAGS, ILSPY_VALUE_FLAGS),
        Tool::Tshark => validate_flagged(tool, extra_args, TSHARK_FLAGS, TSHARK_VALUE_FLAGS),
        Tool::Binwalk => validate_flagged(tool, extra_args, BINWALK_FLAGS, BINWALK_VALUE_FLAGS),
        Tool::Frida => validate_flagged(tool, extra_args, FRIDA_FLAGS, FRIDA_VALUE_FLAGS),
    }
}

fn invalid_argument(tool: Tool, message: impl AsRef<str>) -> ReError {
    ReError::InvalidArgument(format!("`{}`: {}", tool.as_str(), message.as_ref()))
}

fn validate_zword_args(args: &[String]) -> Result<(), ReError> {
    let Some(subcommand) = args.first() else {
        return Err(invalid_argument(
            Tool::Zword,
            "a safe subcommand (for example `inspect` or `decompile`) must be the first extra argument",
        ));
    };
    if !ZWORD_SAFE_SUBCOMMANDS.contains(&subcommand.as_str()) {
        return Err(invalid_argument(
            Tool::Zword,
            format!("subcommand `{subcommand}` is not on the read-only analysis allowlist"),
        ));
    }
    let mut index = 1usize;
    let mut positionals = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg.is_empty() || arg.chars().any(char::is_control) {
            return Err(invalid_argument(
                Tool::Zword,
                "empty or control-bearing argument",
            ));
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if !ZWORD_SAFE_FLAGS.contains(&flag) {
                return Err(invalid_argument(
                    Tool::Zword,
                    format!("flag `{flag}` is not allowed"),
                ));
            }
            validate_value(Tool::Zword, flag, value)?;
            index += 1;
            continue;
        }
        if arg.starts_with("--") {
            if !ZWORD_SAFE_FLAGS.contains(&arg.as_str()) {
                return Err(invalid_argument(
                    Tool::Zword,
                    format!("flag `{arg}` is not allowed"),
                ));
            }
            if ZWORD_VALUE_FLAGS.contains(&arg.as_str()) {
                let Some(value) = args.get(index + 1) else {
                    return Err(invalid_argument(
                        Tool::Zword,
                        format!("flag `{arg}` requires a value"),
                    ));
                };
                validate_value(Tool::Zword, arg, value)?;
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(invalid_argument(
                Tool::Zword,
                format!("short flag `{arg}` is not allowed"),
            ));
        }
        positionals += 1;
        if positionals > 2 || arg.len() > 512 {
            return Err(invalid_argument(
                Tool::Zword,
                "too many or overlong positional arguments",
            ));
        }
        index += 1;
    }
    Ok(())
}

fn validate_asar_args(args: &[String]) -> Result<(), ReError> {
    match args.first().map(String::as_str) {
        None => Ok(()),
        Some("list") => {
            if args.len() == 1 {
                Ok(())
            } else {
                Err(invalid_argument(
                    Tool::Asar,
                    "`list` accepts no additional arguments here",
                ))
            }
        }
        Some("extract") => {
            if args.len() != 2 {
                return Err(invalid_argument(
                    Tool::Asar,
                    "`extract` requires exactly one destination directory after it",
                ));
            }
            let destination = &args[1];
            if destination.is_empty()
                || destination.len() > 1024
                || destination.starts_with('-')
                || destination.chars().any(char::is_control)
            {
                return Err(invalid_argument(
                    Tool::Asar,
                    "destination directory is not an acceptable path token",
                ));
            }
            Ok(())
        }
        Some(other) => Err(invalid_argument(
            Tool::Asar,
            format!("subcommand `{other}` is not allowed; use `list` or `extract`"),
        )),
    }
}

/// Validate rizin command strings against a read-only command allowlist.
///
/// Shell escapes (`!`), command substitution, redirects, backgrounding, and
/// rizin macro delimiters are rejected outright.
pub fn validate_rizin_commands(commands: &[String]) -> Result<(), ReError> {
    for command in commands {
        if command.is_empty() || command.len() > 4096 {
            return Err(invalid_argument(
                Tool::Rizin,
                "each command string must be 1..=4096 bytes",
            ));
        }
        if command.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '!' | '`' | '$' | '>' | '<' | '|' | '&' | '#' | '(' | ')'
                )
        }) {
            return Err(invalid_argument(
                Tool::Rizin,
                format!(
                    "command `{command}` contains a disallowed shell/metaprogramming character"
                ),
            ));
        }
        for segment in command.split(';') {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let word = segment.split_whitespace().next().unwrap_or("");
            if !RIZIN_SAFE_COMMANDS.contains(&word) {
                return Err(invalid_argument(
                    Tool::Rizin,
                    format!("rizin command `{word}` is not on the read-only allowlist"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_flagged(
    tool: Tool,
    args: &[String],
    flags: &[&str],
    value_flags: &[&str],
) -> Result<(), ReError> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg.is_empty() || arg.chars().any(char::is_control) {
            return Err(invalid_argument(tool, "empty or control-bearing argument"));
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if !flags.contains(&flag) && !value_flags.contains(&flag) {
                return Err(invalid_argument(
                    tool,
                    format!("flag `{flag}` is not allowed"),
                ));
            }
            validate_value(tool, flag, value)?;
            index += 1;
            continue;
        }
        if value_flags.contains(&arg.as_str()) {
            let Some(value) = args.get(index + 1) else {
                return Err(invalid_argument(
                    tool,
                    format!("flag `{arg}` requires a value"),
                ));
            };
            validate_value(tool, arg, value)?;
            index += 2;
            continue;
        }
        if flags.contains(&arg.as_str()) {
            index += 1;
            continue;
        }
        return Err(invalid_argument(
            tool,
            format!("argument `{arg}` is not on the allowlist"),
        ));
    }
    Ok(())
}

fn validate_value(tool: Tool, flag: &str, value: &str) -> Result<(), ReError> {
    if value.is_empty()
        || value.len() > 2048
        || value.starts_with('-')
        || value.chars().any(char::is_control)
    {
        return Err(invalid_argument(
            tool,
            format!("value for `{flag}` is not an acceptable token"),
        ));
    }
    let allowed = match (tool, flag) {
        (
            Tool::Zword,
            "--max-bytes" | "--budget-ms" | "--offset" | "--limit" | "--max-input-bytes",
        ) => value.chars().all(|character| character.is_ascii_digit()),
        (Tool::Zword, "--detail") => matches!(value, "brief" | "full"),
        (Tool::Zword, "--view") => {
            matches!(value, "all" | "static" | "dynamic" | "imports" | "exports")
        }
        (Tool::Objdump, "-j") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_.$@-".contains(character)),
        (Tool::Objdump, "-M") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ",_+-".contains(character)),
        (Tool::Objdump, "-b" | "-m") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_-".contains(character)),
        (Tool::Tshark, "-T") => {
            matches!(
                value,
                "fields" | "json" | "pdml" | "psml" | "ek" | "text" | "tabs"
            )
        }
        (Tool::Tshark, "-c") => value.chars().all(|character| character.is_ascii_digit()),
        (Tool::Tshark, "-e") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_.-".contains(character)),
        (Tool::Tshark, "-t") => value
            .chars()
            .all(|character| character.is_ascii_lowercase()),
        (Tool::Tshark, "-E" | "-d" | "-z") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_,=.:/-".contains(character)),
        (Tool::Tshark, "-Y") => value.len() <= 1024,
        (Tool::Jadx, "--threads-count") => {
            value.chars().all(|character| character.is_ascii_digit())
        }
        (Tool::Jadx, "--comments-level") => {
            matches!(value, "none" | "simple" | "all")
        }
        (Tool::Jadx, "--log-level") => {
            matches!(value, "error" | "warn" | "info" | "debug" | "trace")
        }
        (Tool::Binwalk, "-l" | "--length" | "-k" | "--block" | "-O" | "--offset") => {
            value.chars().all(|character| character.is_ascii_digit())
        }
        (Tool::Binwalk, "-Y" | "--entropy") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_-".contains(character)),
        (Tool::Binwalk, "-n" | "--name" | "-M" | "--magic") => value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_.:-,/".contains(character)),
        (Tool::Frida, "-p") => value.chars().all(|character| character.is_ascii_digit()),
        (Tool::Frida, "--runtime") => matches!(value, "qjs" | "v8"),
        _ => true,
    };
    if allowed {
        Ok(())
    } else {
        Err(invalid_argument(
            tool,
            format!("value `{value}` is not allowed for flag `{flag}`"),
        ))
    }
}

fn build_argv(tool: Tool, path: &Path, extra_args: &[String]) -> Result<Vec<String>, ReError> {
    let path_text = path.to_string_lossy().into_owned();
    let mut argv: Vec<String> = Vec::new();
    match tool {
        Tool::Zword => {
            let subcommand = extra_args
                .first()
                .ok_or_else(|| invalid_argument(Tool::Zword, "missing subcommand"))?;
            argv.push(subcommand.clone());
            argv.push(path_text);
            argv.extend(extra_args[1..].iter().cloned());
            let has_store = extra_args
                .iter()
                .any(|arg| arg == "--store" || arg.starts_with("--store="));
            if subcommand != "inspect" && !has_store {
                argv.push("--store".to_string());
                argv.push(
                    crate::zword::default_store_dir()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        Tool::Asar => match extra_args.first().map(String::as_str) {
            None | Some("list") => {
                argv.push("list".to_string());
                argv.push(path_text);
            }
            Some("extract") => {
                argv.push("extract".to_string());
                argv.push(path_text);
                argv.push(extra_args[1].clone());
            }
            Some(other) => {
                return Err(invalid_argument(
                    Tool::Asar,
                    format!("unsupported subcommand `{other}`"),
                ))
            }
        },
        Tool::Rizin => {
            argv.push("-q".to_string());
            argv.push("-e".to_string());
            argv.push("scr.color=false".to_string());
            for command in extra_args {
                argv.push("-c".to_string());
                argv.push(command.clone());
            }
            argv.push(path_text);
        }
        Tool::Tshark => {
            argv.extend(extra_args.iter().cloned());
            argv.push("-r".to_string());
            argv.push(path_text);
        }
        Tool::Objdump | Tool::Jadx | Tool::Ilspycmd | Tool::Binwalk | Tool::Frida => {
            argv.extend(extra_args.iter().cloned());
            argv.push(path_text);
        }
    }
    Ok(argv)
}
