//! Bounded, argv-safe child-process execution shared by the RE tool bridges.
//!
//! No invocation in this crate passes through a shell. Every process is started
//! with an explicit program path and argument vector, has stdin attached to the
//! null device, has its stdout/stderr drained with a hard cap, and is killed
//! when its deadline expires.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::ReError;

/// Result of a bounded child process. `timed_out` is reported instead of being
/// turned into an error so callers can decide whether partial diagnostics matter.
#[derive(Debug, Clone)]
pub struct ProcessOutput {
    /// Bytes written to stdout, capped at the requested limit.
    pub stdout: Vec<u8>,
    /// Bytes written to stderr, capped at the requested limit.
    pub stderr: Vec<u8>,
    /// Exit code when the process terminated normally.
    pub exit_code: Option<i32>,
    /// True when the deadline expired and the child was killed.
    pub timed_out: bool,
    /// True when either stream exceeded the output cap.
    pub truncated: bool,
    /// Wall-clock elapsed time in milliseconds.
    pub elapsed_ms: u64,
}

impl ProcessOutput {
    /// Lossy UTF-8 view of stdout.
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Lossy UTF-8 view of stderr.
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

struct Capture {
    bytes: Vec<u8>,
    truncated: bool,
}

fn spawn_reader<R: Read + Send + 'static>(mut reader: R, cap: usize) -> Receiver<Capture> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if kept.len() < cap {
                        let take = read.min(cap - kept.len());
                        kept.extend_from_slice(&buffer[..take]);
                    }
                    if kept.len() >= cap {
                        truncated = true;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = sender.send(Capture {
            bytes: kept,
            truncated,
        });
    });
    receiver
}

/// Run `program` with an explicit argument vector under a wall-clock deadline.
///
/// On Unix and Windows `Command` invokes the executable directly; no shell is
/// involved, so quoting characters in arguments have no special meaning. The
/// child is killed when `timeout` elapses. Pipes are drained on helper threads
/// so a chatty child can never deadlock on a full pipe buffer.
pub fn run_bounded(
    tool: &str,
    program: &Path,
    args: &[OsString],
    current_dir: Option<&Path>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<ProcessOutput, ReError> {
    let mut command = Command::new(program);
    command.args(args);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }

    let started = Instant::now();
    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ReError::ToolUnavailable {
                tool: tool.to_string(),
                hint: format!("could not execute `{}`", program.display()),
            }
        } else {
            ReError::Io(error)
        }
    })?;

    let stdout_rx = child
        .stdout
        .take()
        .map(|pipe| spawn_reader(pipe, max_output_bytes));
    let stderr_rx = child
        .stderr
        .take()
        .map(|pipe| spawn_reader(pipe, max_output_bytes));

    let mut exit_code = None;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ReError::Io(error));
            }
        }
    }

    let wait_for_reader = |receiver: Option<Receiver<Capture>>| -> Capture {
        let Some(receiver) = receiver else {
            return Capture {
                bytes: Vec::new(),
                truncated: false,
            };
        };
        let grace = if timed_out {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(10)
        };
        match receiver.recv_timeout(grace) {
            Ok(capture) => capture,
            Err(_) => Capture {
                bytes: Vec::new(),
                truncated: false,
            },
        }
    };

    let stdout = wait_for_reader(stdout_rx);
    let stderr = wait_for_reader(stderr_rx);
    let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

    Ok(ProcessOutput {
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        exit_code,
        timed_out,
        truncated: stdout.truncated || stderr.truncated,
        elapsed_ms,
    })
}

/// Resolve an executable by bare name on `PATH`.
///
/// Windows only considers directly executable extensions (`.exe`, `.com`) plus
/// an exact name; `.cmd`/`.bat` shims are deliberately not treated as tools
/// because this crate never invokes a command interpreter.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let direct = PathBuf::from(name);
    if name.contains('/') || name.contains('\\') {
        return direct.is_file().then_some(direct);
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if cfg!(windows) {
            let lower = name.to_ascii_lowercase();
            let mut candidates = Vec::new();
            if lower.ends_with(".exe")
                || lower.ends_with(".com")
                || lower.ends_with(".cmd")
                || lower.ends_with(".bat")
            {
                candidates.push(dir.join(name));
            } else {
                candidates.push(dir.join(format!("{name}.exe")));
                candidates.push(dir.join(format!("{name}.com")));
            }
            for candidate in candidates {
                if candidate.is_file() {
                    let lower_ext = candidate
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext.to_ascii_lowercase());
                    if matches!(lower_ext.as_deref(), Some("cmd") | Some("bat")) {
                        continue;
                    }
                    return Some(candidate);
                }
            }
        } else {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Interpret a `QAT_<TOOL>_BIN` override.
///
/// Returns `None` when the variable is unset or empty. A set variable is
/// authoritative: a bad value produces `Some(Err(reason))` and no `PATH`
/// fallback is attempted, so explicit operator intent can never be skipped.
pub fn resolve_env_override(env_key: &str) -> Option<Result<PathBuf, String>> {
    let raw = std::env::var_os(env_key)?;
    if raw.is_empty() {
        return None;
    }
    let text = raw.to_string_lossy().into_owned();
    let path = PathBuf::from(&raw);
    if path.is_file() {
        #[cfg(windows)]
        {
            let extension = path
                .extension()
                .and_then(|extension| extension.to_str())
                .map(|extension| extension.to_ascii_lowercase());
            if matches!(
                extension.as_deref(),
                Some("cmd") | Some("bat") | Some("ps1")
            ) {
                return Some(Err(format!(
                    "{env_key} points to `{}`, a script shim that is not launched without a shell; point it at a directly executable entry point",
                    path.display()
                )));
            }
        }
        return Some(Ok(path));
    }
    if let Some(found) = find_in_path(&text) {
        return Some(Ok(found));
    }
    Some(Err(format!(
        "{env_key} is set to `{text}`, which is not an executable file"
    )))
}

/// Turn a caller-supplied path into an absolute, regular-file path that is safe
/// to place at the end of an argument vector.
pub fn validate_input_file(path: &Path) -> Result<PathBuf, ReError> {
    if path.as_os_str().is_empty() {
        return Err(ReError::PathRejected("empty input path".to_string()));
    }
    let absolute = std::path::absolute(path)
        .map_err(|error| ReError::PathRejected(format!("{}: {error}", path.display())))?;
    let metadata = std::fs::metadata(&absolute)
        .map_err(|error| ReError::PathRejected(format!("{}: {error}", absolute.display())))?;
    if !metadata.is_file() {
        return Err(ReError::PathRejected(format!(
            "{} is not a regular file",
            absolute.display()
        )));
    }
    let text = absolute.to_string_lossy();
    if text.contains('\0') {
        return Err(ReError::PathRejected(
            "input path contains a NUL byte".to_string(),
        ));
    }
    if text.starts_with('-') {
        return Err(ReError::PathRejected(format!(
            "input path `{text}` would be interpreted as an option"
        )));
    }
    Ok(absolute)
}

/// Copy selected environment variables into a child command (used for tests of
/// tool overrides); never used to interpolate a shell command.
pub fn arg_os(value: impl AsRef<std::ffi::OsStr>) -> OsString {
    value.as_ref().to_os_string()
}
