//! Fail-closed debugger bridge for cdb, WinDbg and x64dbg.
//!
//! Only a small read-only inspection vocabulary is accepted. Any chaining
//! separator, quote, redirection, assignment or unknown verb is rejected before
//! a process is ever spawned. `execute` runs the detected debugger as a
//! subprocess with a hard timeout and bounded stdout/stderr capture.
//!
//! The allowlist covers: `lm`, the `k*` stack family, `~*k` thread selectors,
//! `r`, `u`, `db`, `dq`, `.lastevent`, `!analyze -v` and the `q` quit family.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::HudError;

/// Largest command accepted by the validator (characters).
pub const MAX_DEBUG_COMMAND_CHARS: usize = 4096;
/// Per-stream byte budget for captured debugger output.
pub const MAX_DEBUG_OUTPUT_BYTES: usize = 24_000;

/// Characters that can chain, quote, redirect or evaluate outside the
/// allowlisted verb. Their presence rejects the command outright.
const FORBIDDEN_CHARS: &[char] = &[
    ';', '|', '&', '<', '>', '(', ')', '{', '}', '[', ']', '"', '\'', '$', '\\', ',', '%', '^',
    '=', '/',
];

/// Debugger command-line backends understood by the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum DebugBackend {
    /// Windows SDK console debugger (`cdb.exe`).
    Cdb,
    /// WinDbg (classic `windbg.exe` or the `WinDbgX` package alias).
    WinDbg,
    /// x64dbg (2025.08+ `-pid` / `-c` command-line options).
    X64Dbg,
}

impl DebugBackend {
    /// Stable lower-case backend name.
    pub fn as_str(&self) -> &'static str {
        match self {
            DebugBackend::Cdb => "cdb",
            DebugBackend::WinDbg => "windbg",
            DebugBackend::X64Dbg => "x64dbg",
        }
    }

    /// Executable names probed for this backend, in preference order.
    pub fn executable_names(&self) -> &'static [&'static str] {
        match self {
            DebugBackend::Cdb => &["cdb.exe"],
            DebugBackend::WinDbg => &["windbg.exe", "windbgx.exe"],
            DebugBackend::X64Dbg => &["x64dbg.exe"],
        }
    }
}

impl fmt::Display for DebugBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for DebugBackend {
    type Err = HudError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cdb" => Ok(DebugBackend::Cdb),
            "windbg" | "windbgx" => Ok(DebugBackend::WinDbg),
            "x64dbg" => Ok(DebugBackend::X64Dbg),
            other => Err(HudError::InvalidArgument(format!(
                "unknown debugger backend `{other}` (expected cdb, windbg or x64dbg)"
            ))),
        }
    }
}

/// A debugger executable found on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebuggerInstallation {
    /// Which backend this executable is.
    pub backend: DebugBackend,
    /// Absolute path to the executable.
    pub path: PathBuf,
}

/// What `execute` should attach to or launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DebugTarget {
    /// Attach to a running process by pid.
    Attach {
        /// Process id.
        pid: u32,
    },
    /// Launch an executable under the debugger.
    Launch {
        /// Resolved absolute path to the executable.
        exe: PathBuf,
    },
}

impl DebugTarget {
    /// Parse the `pid_or_exe` argument: all-digits means attach, anything else
    /// names an executable (path, bare name on PATH, or `name.exe`).
    pub fn parse(pid_or_exe: &str) -> Result<Self, HudError> {
        let trimmed = pid_or_exe.trim();
        if trimmed.is_empty() {
            return Err(HudError::InvalidArgument(
                "debugger target must be a pid or an executable path".to_string(),
            ));
        }
        if trimmed.chars().all(|character| character.is_ascii_digit()) {
            let pid: u32 = trimmed.parse().map_err(|_| {
                HudError::InvalidArgument(format!("`{trimmed}` is not a valid process id"))
            })?;
            if pid == 0 {
                return Err(HudError::InvalidArgument(
                    "process id 0 cannot be debugged".to_string(),
                ));
            }
            return Ok(DebugTarget::Attach { pid });
        }
        if trimmed.contains('\0')
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || trimmed.contains('"')
        {
            return Err(HudError::InvalidArgument(
                "executable path contains an invalid character".to_string(),
            ));
        }
        let exe = resolve_executable(trimmed).ok_or_else(|| {
            HudError::NotFound(format!(
                "executable `{trimmed}` was not found as a path or on PATH"
            ))
        })?;
        Ok(DebugTarget::Launch { exe })
    }
}

/// Result of one debugger command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugOutput {
    /// Backend that ran the command (`cdb`, `windbg` or `x64dbg`).
    pub backend: String,
    /// The validated, whitespace-normalized command.
    pub command: String,
    /// Captured standard output (UTF-8 lossy, bounded).
    pub stdout: String,
    /// Captured standard error (UTF-8 lossy, bounded).
    pub stderr: String,
    /// Process exit code, or `-1` when no code was available.
    pub exit_code: i32,
    /// True when either stream exceeded [`MAX_DEBUG_OUTPUT_BYTES`].
    pub truncated: bool,
}

/// A detected set of debugger installations, in preference order
/// (`cdb`, then WinDbg, then x64dbg).
#[derive(Debug, Clone, Default)]
pub struct DebugBridge {
    installations: Vec<DebuggerInstallation>,
}

impl DebugBridge {
    /// Probe the host for cdb, WinDbg and x64dbg installations.
    pub fn detect() -> Self {
        Self {
            installations: detect_debuggers(),
        }
    }

    /// Same as [`DebugBridge::detect`].
    pub fn new() -> Self {
        Self::detect()
    }

    /// The detected installations in preference order.
    pub fn installations(&self) -> &[DebuggerInstallation] {
        &self.installations
    }

    /// Backends available on this host, in preference order.
    pub fn available(&self) -> Vec<DebugBackend> {
        self.installations
            .iter()
            .map(|installation| installation.backend)
            .collect()
    }

    /// True when at least one debugger was detected.
    pub fn is_available(&self) -> bool {
        !self.installations.is_empty()
    }

    /// Path of the detected installation for `backend`.
    pub fn path_for(&self, backend: DebugBackend) -> Option<&Path> {
        self.installations
            .iter()
            .find(|installation| installation.backend == backend)
            .map(|installation| installation.path.as_path())
    }

    /// Validate a command against the allowlist.
    pub fn validate_command(&self, command: &str) -> Result<(), HudError> {
        validate_command(command)
    }

    /// Spawn the most preferred detected debugger with `command` against
    /// `pid_or_exe`. The command is validated first, so a dangerous or unknown
    /// command is rejected even on a host without a debugger.
    ///
    /// Returns [`HudError::NoDebugger`] when nothing was detected and
    /// [`HudError::DebuggerTimeout`] when `timeout` elapses (the debugger is
    /// killed and any partial output is discarded).
    pub fn execute(
        &self,
        pid_or_exe: &str,
        command: &str,
        timeout: Duration,
    ) -> Result<DebugOutput, HudError> {
        let normalized = normalized_command(command)?;
        let target = DebugTarget::parse(pid_or_exe)?;
        let installation = self.installations.first().ok_or(HudError::NoDebugger)?;
        run_installation(installation, &target, &normalized, timeout)
    }

    /// Like [`DebugBridge::execute`] but forces a specific backend.
    pub fn execute_with(
        &self,
        backend: DebugBackend,
        pid_or_exe: &str,
        command: &str,
        timeout: Duration,
    ) -> Result<DebugOutput, HudError> {
        let normalized = normalized_command(command)?;
        let target = DebugTarget::parse(pid_or_exe)?;
        let installation = self
            .installations
            .iter()
            .find(|installation| installation.backend == backend)
            .ok_or(HudError::NoDebugger)?;
        run_installation(installation, &target, &normalized, timeout)
    }
}

/// Detect cdb, WinDbg and x64dbg installations on this host.
///
/// Search order per backend: `QAT_CDB_BIN` / `QAT_WINDBG_BIN` /
/// `QAT_X64DBG_BIN` override, `PATH`, then the standard Windows SDK and x64dbg
/// install directories. Only existing files are returned, one per backend.
pub fn detect_debuggers() -> Vec<DebuggerInstallation> {
    let mut found = Vec::new();
    for backend in [
        DebugBackend::Cdb,
        DebugBackend::WinDbg,
        DebugBackend::X64Dbg,
    ] {
        if let Some(path) = candidate_paths(backend)
            .into_iter()
            .find(|candidate| candidate.is_file())
        {
            found.push(DebuggerInstallation { backend, path });
        }
    }
    found
}

/// Backends detected on this host (shorthand for the detection pass).
pub fn detect_backends() -> Vec<DebugBackend> {
    detect_debuggers()
        .into_iter()
        .map(|installation| installation.backend)
        .collect()
}

/// Build the argv passed to `backend` for `target` and a validated `command`.
///
/// cdb and WinDbg receive `-c "<command>; q"` so they execute and exit.
/// x64dbg uses its 2025.08+ `-pid`/`-c` options and receives the command as-is.
pub fn build_debugger_args(
    backend: DebugBackend,
    target: &DebugTarget,
    command: &str,
) -> Vec<String> {
    let command = command.trim();
    match backend {
        DebugBackend::Cdb | DebugBackend::WinDbg => {
            let first = command
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let chain = if is_quit_command(&first) {
                command.to_string()
            } else {
                format!("{command}; q")
            };
            match target {
                DebugTarget::Attach { pid } => {
                    vec!["-p".to_string(), pid.to_string(), "-c".to_string(), chain]
                }
                DebugTarget::Launch { exe } => {
                    vec!["-c".to_string(), chain, exe.to_string_lossy().into_owned()]
                }
            }
        }
        DebugBackend::X64Dbg => match target {
            DebugTarget::Attach { pid } => vec![
                "-pid".to_string(),
                pid.to_string(),
                "-c".to_string(),
                command.to_string(),
            ],
            DebugTarget::Launch { exe } => vec![
                "-c".to_string(),
                command.to_string(),
                exe.to_string_lossy().into_owned(),
            ],
        },
    }
}

/// Validate `command` against the fail-closed allowlist.
pub fn validate_command(command: &str) -> Result<(), HudError> {
    normalized_command(command).map(|_| ())
}

/// Validate `command` and return it with runs of spaces collapsed and outer
/// whitespace removed.
pub fn normalized_command(command: &str) -> Result<String, HudError> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(rejected("command is empty"));
    }
    if trimmed.chars().count() > MAX_DEBUG_COMMAND_CHARS {
        return Err(rejected(format!(
            "command is longer than {MAX_DEBUG_COMMAND_CHARS} characters"
        )));
    }
    for character in trimmed.chars() {
        if character == ' ' {
            continue;
        }
        if !character.is_ascii_graphic() {
            return Err(rejected(format!(
                "non-printable character U+{:04X} is not allowed",
                character as u32
            )));
        }
        if FORBIDDEN_CHARS.contains(&character) {
            return Err(rejected(format!(
                "chaining, quoting or evaluation character `{character}` is not allowed"
            )));
        }
    }
    let tokens: Vec<&str> = trimmed
        .split(' ')
        .filter(|token| !token.is_empty())
        .collect();
    validate_tokens(&tokens)?;
    Ok(tokens.join(" "))
}

fn rejected(message: impl Into<String>) -> HudError {
    HudError::DebugCommandRejected(message.into())
}

fn validate_tokens(tokens: &[&str]) -> Result<(), HudError> {
    let raw_name = tokens[0];
    let name = raw_name.to_ascii_lowercase();
    let args = &tokens[1..];

    if name == "!analyze" {
        return if args.len() == 1 && args[0].eq_ignore_ascii_case("-v") {
            Ok(())
        } else {
            Err(rejected("only `!analyze -v` is allowed"))
        };
    }
    if name == ".lastevent" {
        return if args.is_empty() {
            Ok(())
        } else {
            Err(rejected("`.lastevent` takes no arguments"))
        };
    }
    if is_quit_command(&name) {
        return if args.is_empty() {
            Ok(())
        } else {
            Err(rejected("the quit family takes no arguments"))
        };
    }
    if is_stack_command(&name) {
        return validate_optional_count(&name, args);
    }
    if is_thread_command(&name) {
        return validate_optional_count(&name, args);
    }
    match name.as_str() {
        "lm" => validate_lm(args),
        "r" => validate_register(args),
        "u" | "db" | "dq" => validate_read_only(&name, args),
        _ => Err(rejected(format!(
            "command `{raw_name}` is not in the debugger allowlist"
        ))),
    }
}

/// `k`, `kb`, `kn`, `kvn`, ...: the stack-trace family whose suffixes never
/// turn it into a writer.
fn is_stack_command(name: &str) -> bool {
    let mut characters = name.chars();
    match characters.next() {
        Some('k') => characters.all(|character| "bcdfklmnpv".contains(character)),
        _ => false,
    }
}

/// Thread selectors: `~`, `~*`, `~.`, `~#`, `~0`, `~0s`, `~*k`, `~0kn`, ...
fn is_thread_command(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('~') else {
        return false;
    };
    let specifier_len = if rest.starts_with('*') || rest.starts_with('.') || rest.starts_with('#') {
        1
    } else {
        rest.chars()
            .take_while(|character| character.is_ascii_digit())
            .count()
    };
    let suffix = &rest[specifier_len..];
    if specifier_len == 0 {
        return suffix.is_empty();
    }
    suffix.is_empty() || suffix == "s" || is_stack_command(suffix)
}

/// The `q` family: `q`, `qq`, `qqq`, `qd`, `qqd`, `qqqd`.
fn is_quit_command(name: &str) -> bool {
    let Some(body) = name.strip_prefix('q') else {
        return false;
    };
    let tail = body.strip_suffix('d').unwrap_or(body);
    let q_count = 1 + tail.len();
    q_count <= 3 && tail.chars().all(|character| character == 'q')
}

fn is_count_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 10
        && token
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
        && token.chars().any(|character| character.is_ascii_digit())
}

fn validate_optional_count(name: &str, args: &[&str]) -> Result<(), HudError> {
    if args.len() > 1 {
        return Err(rejected(format!(
            "`{name}` takes at most one frame-count argument"
        )));
    }
    if let Some(count) = args.first() {
        if !is_count_token(count) {
            return Err(rejected(format!(
                "`{name}` argument `{count}` is not a frame count"
            )));
        }
    }
    Ok(())
}

fn validate_lm(args: &[&str]) -> Result<(), HudError> {
    if args.len() > 3 {
        return Err(rejected("`lm` takes at most three arguments"));
    }
    for arg in args {
        if !is_safe_arg_token(arg) {
            return Err(rejected(format!(
                "`lm` argument `{arg}` contains unsupported characters"
            )));
        }
    }
    Ok(())
}

fn validate_register(args: &[&str]) -> Result<(), HudError> {
    if args.len() > 1 {
        return Err(rejected("`r` takes at most one register name"));
    }
    if let Some(register) = args.first() {
        let body = register.strip_prefix('@').unwrap_or(register);
        let mut characters = body.chars();
        let valid = matches!(characters.next(), Some(first) if first.is_ascii_alphabetic())
            && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
            && body.len() <= 32;
        if !valid {
            return Err(rejected(format!(
                "`r` argument `{register}` is not a register name"
            )));
        }
    }
    Ok(())
}

fn validate_read_only(name: &str, args: &[&str]) -> Result<(), HudError> {
    if args.len() > 4 {
        return Err(rejected(format!("`{name}` takes at most four arguments")));
    }
    for arg in args {
        if !is_safe_address_token(arg) {
            return Err(rejected(format!(
                "`{name}` argument `{arg}` contains unsupported characters"
            )));
        }
    }
    Ok(())
}

/// Safe argument token: module/symbol names and wildcard patterns. Assignment
/// and side-effect operators are not in this alphabet.
fn is_safe_arg_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 128 && token.chars().all(is_safe_arg_char)
}

/// Address/symbol token for read-only memory and disassembly commands. Adds
/// the backtick used as the 64-bit address group separator.
fn is_safe_address_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .chars()
            .all(|character| is_safe_arg_char(character) || character == '`')
}

fn is_safe_arg_char(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '_' | '@' | '!' | '.' | '+' | '-' | ':' | '*' | '?'
        )
}

fn candidate_paths(backend: DebugBackend) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let override_key = match backend {
        DebugBackend::Cdb => "QAT_CDB_BIN",
        DebugBackend::WinDbg => "QAT_WINDBG_BIN",
        DebugBackend::X64Dbg => "QAT_X64DBG_BIN",
    };
    if let Some(value) = std::env::var_os(override_key) {
        if !value.is_empty() {
            candidates.push(PathBuf::from(value));
        }
    }
    let names = backend.executable_names();
    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            if directory.as_os_str().is_empty() {
                continue;
            }
            for name in names {
                candidates.push(directory.join(name));
            }
        }
    }

    let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let program_files_x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let program_w6432 = std::env::var_os("ProgramW6432").map(PathBuf::from);
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);

    let sdk_roots: Vec<PathBuf> = [program_files, program_files_x86, program_w6432]
        .into_iter()
        .flatten()
        .collect();
    match backend {
        DebugBackend::Cdb | DebugBackend::WinDbg => {
            for root in &sdk_roots {
                for architecture in ["x64", "x86"] {
                    let debuggers = root
                        .join("Windows Kits")
                        .join("10")
                        .join("Debuggers")
                        .join(architecture);
                    for name in names {
                        candidates.push(debuggers.join(name));
                    }
                }
            }
            if let Some(local) = &local_app_data {
                let apps = local.join("Microsoft").join("WindowsApps");
                for name in names {
                    candidates.push(apps.join(name));
                }
            }
        }
        DebugBackend::X64Dbg => {
            for root in sdk_roots
                .iter()
                .cloned()
                .chain(local_app_data.iter().cloned())
            {
                candidates.push(
                    root.join("x64dbg")
                        .join("release")
                        .join("x64")
                        .join("x64dbg.exe"),
                );
                candidates.push(
                    root.join("Programs")
                        .join("x64dbg")
                        .join("release")
                        .join("x64")
                        .join("x64dbg.exe"),
                );
            }
            for root in [
                PathBuf::from(r"C:\Tools\x64dbg"),
                PathBuf::from(r"C:\x64dbg"),
                PathBuf::from(r"C:\Tools\x64dbg\x64dbg"),
            ] {
                candidates.push(root.join("release").join("x64").join("x64dbg.exe"));
            }
        }
    }
    candidates
}

fn resolve_executable(name: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(name);
    if direct.is_file() {
        return Some(std::path::absolute(&direct).unwrap_or(direct));
    }
    let mut names = Vec::new();
    if Path::new(name).extension().is_none() {
        names.push(format!("{name}.exe"));
    }
    names.push(name.to_string());
    if let Ok(current) = std::env::current_dir() {
        for candidate in &names {
            let path = current.join(candidate);
            if path.is_file() {
                return Some(std::path::absolute(&path).unwrap_or(path));
            }
        }
    }
    let path_variable = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path_variable) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        for candidate in &names {
            let path = directory.join(candidate);
            if path.is_file() {
                return Some(std::path::absolute(&path).unwrap_or(path));
            }
        }
    }
    None
}

fn run_installation(
    installation: &DebuggerInstallation,
    target: &DebugTarget,
    normalized: &str,
    timeout: Duration,
) -> Result<DebugOutput, HudError> {
    let args = build_debugger_args(installation.backend, target, normalized);
    let raw = run_capture(&installation.path, &args, timeout)?;
    Ok(DebugOutput {
        backend: installation.backend.as_str().to_string(),
        command: normalized.to_string(),
        stdout: raw.stdout,
        stderr: raw.stderr,
        exit_code: raw.exit_code,
        truncated: raw.truncated,
    })
}

struct RawOutput {
    stdout: String,
    stderr: String,
    exit_code: i32,
    truncated: bool,
}

fn run_capture(program: &Path, args: &[String], timeout: Duration) -> Result<RawOutput, HudError> {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let stdout_file = tempfile::NamedTempFile::new().map_err(|error| {
        HudError::DebuggerFailed(format!("could not create stdout capture file: {error}"))
    })?;
    let stderr_file = tempfile::NamedTempFile::new().map_err(|error| {
        HudError::DebuggerFailed(format!("could not create stderr capture file: {error}"))
    })?;
    let stdout_handle = stdout_file.reopen().map_err(|error| {
        HudError::DebuggerFailed(format!("could not open stdout capture file: {error}"))
    })?;
    let stderr_handle = stderr_file.reopen().map_err(|error| {
        HudError::DebuggerFailed(format!("could not open stderr capture file: {error}"))
    })?;

    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_handle))
        .stderr(Stdio::from(stderr_handle));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: never flash a console window for a HUD-initiated run.
        command.creation_flags(0x0800_0000);
    }
    let mut child = command.spawn().map_err(|error| {
        HudError::DebuggerFailed(format!("could not start `{}`: {error}", program.display()))
    })?;

    let deadline = Instant::now().checked_add(timeout);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                let expired = deadline.is_none_or(|deadline| Instant::now() >= deadline);
                if expired {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                let remaining = deadline
                    .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::ZERO);
                std::thread::sleep(remaining.min(Duration::from_millis(20)));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HudError::DebuggerFailed(format!(
                    "waiting for debugger process failed: {error}"
                )));
            }
        }
    };

    let (stdout, stdout_truncated) = read_capped(stdout_file.path(), MAX_DEBUG_OUTPUT_BYTES)?;
    let (stderr, stderr_truncated) = read_capped(stderr_file.path(), MAX_DEBUG_OUTPUT_BYTES)?;
    if timed_out {
        return Err(HudError::DebuggerTimeout(
            timeout.as_millis().min(u64::MAX as u128) as u64,
        ));
    }
    Ok(RawOutput {
        stdout,
        stderr,
        exit_code: status.and_then(|status| status.code()).unwrap_or(-1),
        truncated: stdout_truncated || stderr_truncated,
    })
}

fn read_capped(path: &Path, limit: usize) -> Result<(String, bool), HudError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| {
        HudError::DebuggerFailed(format!("could not read debugger capture: {error}"))
    })?;
    let mut buffer = Vec::with_capacity(limit.min(64 * 1024));
    let mut reader = file.take((limit as u64).saturating_add(1));
    reader.read_to_end(&mut buffer).map_err(|error| {
        HudError::DebuggerFailed(format!("could not read debugger capture: {error}"))
    })?;
    let truncated = buffer.len() > limit;
    if truncated {
        buffer.truncate(limit);
    }
    Ok((String::from_utf8_lossy(&buffer).into_owned(), truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(command: &str) {
        validate_command(command)
            .unwrap_or_else(|error| panic!("`{command}` should be allowed: {error}"));
    }

    fn rejected_command(command: &str) {
        assert!(
            matches!(
                validate_command(command),
                Err(HudError::DebugCommandRejected(_))
            ),
            "`{command}` must be rejected"
        );
    }

    #[test]
    fn allowlisted_inspection_commands_are_accepted() {
        for command in [
            "lm",
            "lm m nt*",
            "lm k",
            "k",
            "kb",
            "kn 8",
            "kvn 0x10",
            "~*k",
            "~0k",
            "~0s",
            "r",
            "r rip",
            "r @rax",
            "u 0x401000",
            "u 0x401000 L 20",
            "u nt!NtCreateFile",
            "u 00007ff7`00000000 L10",
            "db 0x1000",
            "db 0x1000 L 64",
            "dq 00000001`40001000 L4",
            ".lastevent",
            "!analyze -v",
            "!ANALYZE -V",
            "q",
            "qq",
            "qqq",
            "qd",
            "qqd",
            "LM",
            "  lm   m   nt*  ",
        ] {
            allowed(command);
        }
    }

    #[test]
    fn chained_and_dangerous_commands_are_rejected() {
        for command in [
            "lm; .shell calc",
            "lm; r",
            "lm | r",
            "lm && calc",
            "lm & calc",
            "lm > out.txt",
            "lm < in.txt",
            "lm\n.shell calc",
            "lm\r\nr",
            "lm\t r",
            "k;q",
            "!analyze -v; lm",
            "!analyze -v; .shell calc",
            "r rax = 0",
            "u 0x401000; .shell calc",
            "db 0x1000 @$t0",
            ".shell calc",
            ".load evil.dll",
            ".scriptrun evil.js",
            ".create notepad",
            ".kill",
            "sxe ld evil.dll",
            "bp 0x401000",
            "bu 0x401000",
            "ba w 4 0x401000",
            "g",
            "p",
            "t",
            "?? 1+1",
            "? 1+1",
            "dx @$curprocess",
            "x nt!*",
            "dps 0x1000",
            "e 0x401000 90",
            "!process 0 0",
            "!analyze",
            "!analyze -v -hang",
            ".lastevent extra",
            "~*e .shell calc",
            "~*k; .shell calc",
            "lm extra1 extra2 extra3 extra4",
            "q extra",
            "q; r",
            "",
            "   ",
            "r rax, rbx",
            "u (0x401000)",
            r#"u "0x401000""#,
            "lm `calc`",
        ] {
            rejected_command(command);
        }
    }

    #[test]
    fn overlong_commands_are_rejected() {
        let long = format!("lm {}", "a".repeat(MAX_DEBUG_COMMAND_CHARS + 1));
        rejected_command(&long);
    }

    #[test]
    fn normalization_collapses_spaces_and_preserves_case() {
        assert_eq!(
            normalized_command("  lm   m  NT*  ").expect("valid"),
            "lm m NT*"
        );
        assert_eq!(
            normalized_command("!analyze -v").expect("valid"),
            "!analyze -v"
        );
    }

    #[test]
    fn cdb_attach_command_line_appends_quit() {
        let target = DebugTarget::Attach { pid: 4321 };
        let args = build_debugger_args(DebugBackend::Cdb, &target, "lm");
        assert_eq!(args, vec!["-p", "4321", "-c", "lm; q"]);
        let args = build_debugger_args(DebugBackend::Cdb, &target, "!analyze -v");
        assert_eq!(args[3], "!analyze -v; q");
    }

    #[test]
    fn cdb_launch_command_line_places_exe_last() {
        let target = DebugTarget::Launch {
            exe: PathBuf::from(r"C:\Windows\System32\notepad.exe"),
        };
        let args = build_debugger_args(DebugBackend::Cdb, &target, "k");
        assert_eq!(args, vec!["-c", "k; q", r"C:\Windows\System32\notepad.exe"]);
    }

    #[test]
    fn quit_commands_are_not_followed_by_another_quit() {
        let target = DebugTarget::Attach { pid: 7 };
        assert_eq!(build_debugger_args(DebugBackend::Cdb, &target, "q")[3], "q");
        assert_eq!(
            build_debugger_args(DebugBackend::Cdb, &target, "qd")[3],
            "qd"
        );
        assert_eq!(
            build_debugger_args(DebugBackend::WinDbg, &target, "qq")[3],
            "qq"
        );
    }

    #[test]
    fn windbg_and_x64dbg_argument_shapes() {
        let attach = DebugTarget::Attach { pid: 99 };
        assert_eq!(
            build_debugger_args(DebugBackend::WinDbg, &attach, "r rip"),
            vec!["-p", "99", "-c", "r rip; q"]
        );
        assert_eq!(
            build_debugger_args(DebugBackend::X64Dbg, &attach, "r rip"),
            vec!["-pid", "99", "-c", "r rip"]
        );
        let launch = DebugTarget::Launch {
            exe: PathBuf::from(r"C:\bin\target.exe"),
        };
        assert_eq!(
            build_debugger_args(DebugBackend::X64Dbg, &launch, "r rip"),
            vec!["-c", "r rip", r"C:\bin\target.exe"]
        );
    }

    #[test]
    fn target_parsing_distinguishes_pid_from_executable() {
        assert_eq!(
            DebugTarget::parse("1234").expect("pid"),
            DebugTarget::Attach { pid: 1234 }
        );
        assert!(matches!(
            DebugTarget::parse("0"),
            Err(HudError::InvalidArgument(_))
        ));
        assert!(matches!(
            DebugTarget::parse("999999999999999999999999"),
            Err(HudError::InvalidArgument(_))
        ));
        assert!(matches!(
            DebugTarget::parse(r"C:\qat-no-such-dir\no-such.exe"),
            Err(HudError::NotFound(_))
        ));
        assert!(matches!(
            DebugTarget::parse(""),
            Err(HudError::InvalidArgument(_))
        ));
        let current = std::env::current_exe().expect("current exe");
        let target = DebugTarget::parse(&current.to_string_lossy()).expect("current exe target");
        match target {
            DebugTarget::Launch { exe } => {
                assert!(exe.is_file());
                assert!(exe.is_absolute());
            }
            other => panic!("unexpected target {other:?}"),
        }
    }

    #[test]
    fn backend_names_round_trip() {
        for backend in [
            DebugBackend::Cdb,
            DebugBackend::WinDbg,
            DebugBackend::X64Dbg,
        ] {
            assert_eq!(
                backend.as_str().parse::<DebugBackend>().expect("parse"),
                backend
            );
            assert_eq!(
                serde_json::to_string(&backend).expect("serialize"),
                format!("\"{}\"", backend.as_str())
            );
        }
        assert!("gdb".parse::<DebugBackend>().is_err());
    }

    #[test]
    fn detection_is_consistent_and_never_panics() {
        let bridge = DebugBridge::detect();
        assert_eq!(bridge.available().len(), bridge.installations().len());
        for backend in bridge.available() {
            assert!(bridge.path_for(backend).is_some_and(|path| path.is_file()));
        }
        assert_eq!(bridge.is_available(), !bridge.installations().is_empty());
    }

    #[test]
    fn invalid_commands_are_rejected_even_without_a_debugger() {
        let bridge = DebugBridge::detect();
        let outcome = bridge.execute("1234", "lm; .shell calc", Duration::from_secs(1));
        assert!(matches!(outcome, Err(HudError::DebugCommandRejected(_))));
        let outcome = bridge.execute("1234", "q", Duration::from_secs(1));
        if !bridge.is_available() {
            assert!(matches!(outcome, Err(HudError::NoDebugger)));
        }
    }

    #[test]
    fn read_capped_reports_truncation() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(&[b'x'; 100]).expect("write");
        file.flush().expect("flush");
        let (text, truncated) = read_capped(file.path(), 10).expect("read");
        assert!(truncated);
        assert_eq!(text.len(), 10);
        let (text, truncated) = read_capped(file.path(), 1000).expect("read");
        assert!(!truncated);
        assert_eq!(text.len(), 100);
    }

    #[cfg(windows)]
    #[test]
    fn output_capture_runs_a_real_subprocess() {
        let comspec =
            std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".to_string());
        let program = PathBuf::from(comspec);
        if !program.is_file() {
            return;
        }
        let raw = run_capture(
            &program,
            &["/C".to_string(), "echo hello-out".to_string()],
            Duration::from_secs(15),
        )
        .expect("run cmd");
        assert_eq!(raw.exit_code, 0);
        assert!(raw.stdout.to_ascii_lowercase().contains("hello-out"));
        assert!(!raw.truncated);

        let raw = run_capture(
            &program,
            &["/C".to_string(), "echo bad-news 1>&2".to_string()],
            Duration::from_secs(15),
        )
        .expect("run cmd stderr");
        assert!(raw.stderr.to_ascii_lowercase().contains("bad-news"));
    }

    #[cfg(windows)]
    #[test]
    fn output_capture_enforces_the_timeout() {
        let ping = debug_bridge_test_ping();
        let Some(ping) = ping else { return };
        let started = std::time::Instant::now();
        let outcome = run_capture(
            &ping,
            &["-n".to_string(), "30".to_string(), "127.0.0.1".to_string()],
            Duration::from_millis(200),
        );
        assert!(matches!(outcome, Err(HudError::DebuggerTimeout(_))));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(windows)]
    fn debug_bridge_test_ping() -> Option<PathBuf> {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from)?;
        let ping = root.join("System32").join("ping.exe");
        ping.is_file().then_some(ping)
    }
}
