//! Bounded child-process execution with a wall-clock timeout and captured
//! stdout/stderr. Used by both the fuzz campaign runner and the patch
//! verifier so timeouts, exit codes and output hashing behave identically.

use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::ForgeError;

/// Upper bound on the bytes retained from either output stream. The reader
/// keeps draining the pipe after this point so the child can never block on a
/// full pipe; only the captured prefix is kept.
pub(crate) const OUTPUT_CAPTURE_LIMIT: usize = 256 * 1024;

/// Result of one bounded child-process execution.
#[derive(Debug, Clone)]
pub(crate) struct ProcessOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed_ms: u64,
}

impl ProcessOutput {
    /// A run counts as a crash when it timed out or exited non-zero. `None`
    /// (terminated by a signal / killed) also counts as non-zero.
    pub(crate) fn crashed(&self) -> bool {
        self.timed_out || self.exit_code != Some(0)
    }
}

/// Spawn `program`, optionally feed `stdin`, wait at most `timeout`, and
/// return the exit code plus captured output.
///
/// The child is killed when the timeout expires. Standard streams are drained
/// on helper threads so large outputs cannot deadlock the wait loop.
pub(crate) fn run_process(
    program: &Path,
    args: &[OsString],
    cwd: Option<&Path>,
    env: &[(String, String)],
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<ProcessOutput, ForgeError> {
    let mut command = Command::new(program);
    command.args(args);
    if let Some(directory) = cwd {
        command.current_dir(directory);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    command
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command.spawn().map_err(|error| {
        ForgeError::TargetLaunch(format!("failed to launch {}: {error}", program.display()))
    })?;

    let stdin_handle = child.stdin.take();
    let input = stdin.map(|bytes| bytes.to_vec());
    let writer = thread::spawn(move || {
        if let (Some(mut pipe), Some(bytes)) = (stdin_handle, input) {
            use std::io::Write;
            let _ = pipe.write_all(&bytes);
            let _ = pipe.flush();
        }
    });

    let stdout_handle = child.stdout.take();
    let stderr_handle = child.stderr.take();
    let stdout_reader = thread::spawn(move || capture(stdout_handle));
    let stderr_reader = thread::spawn(move || capture(stderr_handle));

    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(ForgeError::TargetLaunch(format!(
                    "failed while waiting for {}: {error}",
                    program.display()
                )));
            }
        }
    };

    let _ = writer.join();
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();

    Ok(ProcessOutput {
        exit_code: status.and_then(|code| code.code()),
        timed_out,
        stdout,
        stderr,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Read a stream to EOF while retaining at most [`OUTPUT_CAPTURE_LIMIT`]
/// bytes. The remainder is drained and discarded.
fn capture<R: Read>(reader: Option<R>) -> Vec<u8> {
    let Some(mut stream) = reader else {
        return Vec::new();
    };
    let mut captured = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if captured.len() < OUTPUT_CAPTURE_LIMIT {
                    let remaining = OUTPUT_CAPTURE_LIMIT - captured.len();
                    let take = read.min(remaining);
                    captured.extend_from_slice(&buffer[..take]);
                }
            }
            Err(_) => break,
        }
    }
    captured
}
