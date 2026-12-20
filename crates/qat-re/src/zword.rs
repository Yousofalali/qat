//! Robust CLI wrapper around the Apache-2.0 zword v0.2.3 decompiler.
//!
//! zword is invoked as an external process with an explicit argument vector and
//! a writable content-addressed store. Its JSON answers and statuses are
//! carried through verbatim: this module never invents pseudocode, coverage,
//! or an artifact id. Location order for the executable is:
//! `QAT_ZWORD_BIN`, `<exe_dir>/tools/zword.exe` (and ancestor tool directories),
//! the crate-relative `tools/zword.exe`, then `PATH`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cfg::{CallGraph, Cfg};
use crate::error::ReError;
use crate::process;

/// Default overall deadline for a zword decompile request (including retries).
pub const ZWORD_DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Deadline for `inspect`.
pub const ZWORD_INSPECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap on captured stdout/stderr per stream.
pub const ZWORD_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// Largest pseudocode page requested from zword per call.
pub const ZWORD_DECOMPILE_MAX_BYTES: u32 = 512 * 1024;
/// Index-preparation budget passed to a single `decompile` call.
const ZWORD_BUDGET_MS: u64 = 20_000;
/// Upper bound on retries while zword reports `preparing` / `busy`.
const MAX_DECOMPILE_ATTEMPTS: u32 = 40;

/// Default zword store for this crate: `QAT_RE_ZWORD_STORE`, else
/// `<qat data dir>/re/zword-store` (`QAT_HOME` aware).
pub fn default_store_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_RE_ZWORD_STORE") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    qat_core_lib::data_dir().join("re").join("zword-store")
}

/// Locate the zword executable.
///
/// Order: `QAT_ZWORD_BIN` (authoritative when set), `<exe_dir>/tools/zword`,
/// ancestor `tools/` directories, crate-relative `../../tools/zword`,
/// `<cwd>/tools/zword`, then `PATH`.
pub fn locate_zword() -> Result<PathBuf, ReError> {
    if let Some(overridden) = process::resolve_env_override("QAT_ZWORD_BIN") {
        return overridden.map_err(|reason| ReError::ToolUnavailable {
            tool: "zword".to_string(),
            hint: reason,
        });
    }
    let exe_name = if cfg!(windows) { "zword.exe" } else { "zword" };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(current) = std::env::current_exe() {
        if let Some(directory) = current.parent() {
            candidates.push(directory.join("tools").join(exe_name));
            let mut ancestor = directory;
            for _ in 0..5 {
                if let Some(parent) = ancestor.parent() {
                    candidates.push(parent.join("tools").join(exe_name));
                    ancestor = parent;
                } else {
                    break;
                }
            }
        }
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest.join("..").join("..").join("tools").join(exe_name));
    candidates.push(manifest.join("..").join("tools").join(exe_name));
    candidates.push(manifest.join("tools").join(exe_name));
    if let Ok(current_dir) = std::env::current_dir() {
        candidates.push(current_dir.join("tools").join(exe_name));
    }
    if let Some(found) = candidates.into_iter().find(|candidate| candidate.is_file()) {
        return Ok(found);
    }
    if let Some(found) = process::find_in_path("zword") {
        return Ok(found);
    }
    Err(ReError::ToolUnavailable {
        tool: "zword".to_string(),
        hint: "zword was not found; set QAT_ZWORD_BIN, place it at <exe_dir>/tools/zword.exe, or keep the built binary at <repo>/tools/zword.exe".to_string(),
    })
}

/// An entry point reported by zword `inspect`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryPoint {
    /// Address as printed by zword (for example `0x180001050`).
    pub address: String,
    /// Symbol or role name, when zword observed or inferred one.
    pub name: Option<String>,
    /// `image_entry`, `user_entry`, ... when reported.
    pub role: Option<String>,
    /// How the entry was identified (`crt_pattern`, `subsystem_derived`, ...).
    pub basis: Option<String>,
}

/// One segment from zword's image summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SegmentSummary {
    /// Segment or section name.
    pub name: String,
    /// Virtual address when reported.
    pub address: Option<String>,
    /// File offset.
    pub file_offset: u64,
    /// File-backed size in bytes.
    pub file_size: u64,
    /// Whether the segment is executable.
    pub executable: bool,
}

/// Parsed, status-preserving view of `zword inspect <path>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZwordInspect {
    /// Top-level status when zword reports one (for example `unsupported`).
    pub status: Option<String>,
    /// Error or diagnostic message when present.
    pub message: Option<String>,
    /// Container kind reported by zword (`pe`, `elf`, `macho`, ...).
    pub kind: Option<String>,
    /// Image format (`pe`, `elf`, `macho`, ...).
    pub format: Option<String>,
    /// Architecture (`x86_64`, `aarch64`, ...).
    pub architecture: Option<String>,
    /// Primary entry address when the image has one.
    pub entry: Option<String>,
    /// File size reported by zword.
    pub size: Option<u64>,
    /// Entry points (`image_entry`, `user_entry`, PE `entry_points`, ...).
    pub entries: Vec<EntryPoint>,
    /// Segments/sections from the image summary.
    pub segments: Vec<SegmentSummary>,
    /// PDB identity block when the file is an image with a CodeView record.
    pub pdb: Option<Value>,
}

/// Verbatim decompilation answer plus graphs derived from its pseudocode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decompilation {
    /// SHA-256 content id reported by zword (file digest fallback when absent).
    pub binary_id: String,
    /// Function name when zword resolved one.
    pub function: Option<String>,
    /// Function or image entry address.
    pub address: Option<String>,
    /// Top-level zword answer status, carried verbatim (`complete`, `partial`,
    /// `not_found`, `unsupported`, `failed`, `preparing`, `busy`, ...).
    pub status: String,
    /// Typed-C pseudocode text exactly as zword returned it.
    pub pseudocode: String,
    /// zword's saved decompilation artifact id (content-addressed pin).
    pub artifact_id: Option<String>,
    /// Line count reported by zword (computed from text only when absent).
    pub line_count: usize,
    /// zword confidence object preserved verbatim.
    pub confidence: Option<Value>,
    /// True when the answer itself or its coverage reports `partial`.
    pub partial: bool,
    /// Provenance line assembled only from fields zword returned.
    pub evidence: String,
    /// Pseudocode coverage status from `decompilation.status`.
    pub pseudocode_status: Option<String>,
    /// Lifted IR status from `decompilation.ir_status`.
    pub ir_status: Option<String>,
    /// Graph status from `graph.status`.
    pub graph_status: Option<String>,
    /// Native analysis status from `analysis_status`.
    pub analysis_status: Option<String>,
    /// Saved graph artifact id from `graph.artifact_id`.
    pub graph_artifact_id: Option<String>,
    /// Set when the pseudocode answer is paged.
    pub next_offset: Option<u64>,
    /// zword message for `not_found` / `unsupported` / `failed` / `busy`.
    pub message: Option<String>,
    /// CFG derived from labels/gotos in the pseudocode.
    pub cfg: Cfg,
    /// Call graph derived from calls in the pseudocode.
    pub call_graph: CallGraph,
}

/// Result of `zword import` for a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZwordImport {
    /// Content id assigned by zword (SHA-256 of the bytes).
    pub binary_id: String,
    /// Imported size.
    pub size: u64,
    /// `status` from zword's reply.
    pub status: String,
}

/// Bounded import listing obtained from `pe-imports` or `symbols --view imports`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportListing {
    /// `status` from zword's reply.
    pub status: String,
    /// Import names (`library!name` for PE, plain symbol for ELF/Mach-O).
    pub names: Vec<String>,
    /// True when zword reported more rows.
    pub truncated: bool,
}

/// One caller/callee row from zword.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighborCall {
    /// Name when resolved.
    pub name: Option<String>,
    /// Address when resolved.
    pub address: Option<String>,
    /// How the call reaches the subject (`call`, `tail_jump`, ...).
    pub via: Option<String>,
    /// Call-site addresses reported by zword.
    pub call_sites: Vec<String>,
}

/// Status-preserving caller/callee listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallNeighbors {
    /// `callers` or `callees`.
    pub direction: String,
    /// Subject function name when zword resolved one.
    pub subject: Option<String>,
    /// `status` from zword's reply.
    pub status: String,
    /// True when zword reported partial coverage.
    pub partial: bool,
    /// Rows in zword order.
    pub calls: Vec<NeighborCall>,
    /// Provenance line assembled from zword fields.
    pub evidence: String,
    /// Diagnostic message when present.
    pub message: Option<String>,
}

impl CallNeighbors {
    /// Convert the zword rows into a [`CallGraph`] with `inferred` set when
    /// the transfer is not a direct `call` (`tail_jump`, `conditional_branch`, ...).
    pub fn to_call_graph(&self) -> CallGraph {
        let mut graph = CallGraph::default();
        let subject = self
            .subject
            .clone()
            .unwrap_or_else(|| "subject".to_string());
        let label = |row: &NeighborCall| -> String {
            row.name
                .clone()
                .or_else(|| row.address.clone())
                .unwrap_or_else(|| "unknown".to_string())
        };
        if self.direction == "callers" {
            for row in &self.calls {
                graph.add_edge(&label(row), &subject, row.via.as_deref() != Some("call"));
            }
        } else {
            for row in &self.calls {
                graph.add_edge(&subject, &label(row), row.via.as_deref() != Some("call"));
            }
        }
        graph
    }
}

/// The zword CLI wrapper. All methods are blocking; callers run them on a
/// worker thread when integrating with async code.
#[derive(Debug, Clone)]
pub struct ZwordAnalyzer {
    binary: PathBuf,
    store: PathBuf,
    timeout: Duration,
    max_output_bytes: usize,
    version: String,
}

impl ZwordAnalyzer {
    /// Locate zword and prepare a store at `store_dir`.
    pub fn new(store_dir: impl AsRef<Path>) -> Result<Self, ReError> {
        let binary = locate_zword()?;
        Self::with_binary(store_dir, binary)
    }

    /// Use an explicit zword executable (verified by a bounded `--version` probe).
    pub fn with_binary(
        store_dir: impl AsRef<Path>,
        binary: impl Into<PathBuf>,
    ) -> Result<Self, ReError> {
        let binary = binary.into();
        if !binary.is_file() {
            return Err(ReError::ToolUnavailable {
                tool: "zword".to_string(),
                hint: format!("`{}` is not a file", binary.display()),
            });
        }
        let store = store_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&store)?;
        let mut analyzer = ZwordAnalyzer {
            binary,
            store,
            timeout: ZWORD_DEFAULT_TIMEOUT,
            max_output_bytes: ZWORD_MAX_OUTPUT_BYTES,
            version: String::new(),
        };
        let version = analyzer.probe_version()?;
        analyzer.version = version;
        Ok(analyzer)
    }

    /// Locate zword and use the default data-dir store (falling back to a temp
    /// store only when the preferred directory cannot be created).
    pub fn discover() -> Result<Self, ReError> {
        let preferred = default_store_dir();
        match Self::new(&preferred) {
            Err(ReError::Io(_)) => Self::new(std::env::temp_dir().join("qat-re-zword-store")),
            other => other,
        }
    }

    /// Alias for [`ZwordAnalyzer::discover`].
    pub fn from_env() -> Result<Self, ReError> {
        Self::discover()
    }

    /// Executable in use.
    pub fn binary_path(&self) -> &Path {
        &self.binary
    }

    /// Writable zword store in use.
    pub fn store_dir(&self) -> &Path {
        &self.store
    }

    /// Version line captured at construction.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Overall decompile deadline.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Override the overall decompile deadline.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the stdout/stderr capture cap.
    pub fn with_output_limit(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    fn exec(&self, args: &[String], timeout: Duration) -> Result<process::ProcessOutput, ReError> {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        process::run_bounded(
            "zword",
            &self.binary,
            &os_args,
            Some(&self.store),
            timeout,
            self.max_output_bytes,
        )
    }

    fn timeout_error(&self) -> ReError {
        ReError::Timeout {
            tool: "zword".to_string(),
            timeout_ms: self.timeout.as_millis().min(u128::from(u64::MAX)) as u64,
        }
    }

    fn probe_version(&self) -> Result<String, ReError> {
        let output = self.exec(&["--version".to_string()], Duration::from_secs(5))?;
        if output.timed_out {
            return Err(ReError::Timeout {
                tool: "zword".to_string(),
                timeout_ms: 5_000,
            });
        }
        let text = output.stdout_lossy();
        let line = text.lines().map(str::trim).find(|line| !line.is_empty());
        match line {
            Some(line) => Ok(line.to_string()),
            None => Err(ReError::InvalidOutput {
                tool: "zword".to_string(),
                message: format!(
                    "`--version` printed no version line (exit {:?}): {}",
                    output.exit_code,
                    crate::util::excerpt(output.stderr_lossy().trim(), 300)
                ),
            }),
        }
    }

    /// Run `zword inspect <path>` and parse its metadata summary.
    pub fn inspect(&self, path: &Path) -> Result<ZwordInspect, ReError> {
        let absolute = process::validate_input_file(path)?;
        let args = vec![
            "inspect".to_string(),
            absolute.to_string_lossy().into_owned(),
        ];
        let output = self.exec(&args, ZWORD_INSPECT_TIMEOUT.min(self.timeout))?;
        if output.timed_out {
            return Err(ReError::Timeout {
                tool: "zword".to_string(),
                timeout_ms: ZWORD_INSPECT_TIMEOUT.min(self.timeout).as_millis() as u64,
            });
        }
        let stdout = output.stdout_lossy();
        match serde_json::from_str::<Value>(stdout.trim()) {
            Ok(raw) => Ok(parse_inspect(&raw)),
            Err(error) => {
                let stderr = output.stderr_lossy();
                if output.exit_code != Some(0) {
                    Err(ReError::ProcessFailed {
                        tool: "zword".to_string(),
                        exit_code: output.exit_code,
                        stderr: crate::util::excerpt(stderr.trim(), 500),
                    })
                } else {
                    Err(ReError::InvalidOutput {
                        tool: "zword".to_string(),
                        message: format!(
                            "inspect JSON: {error}; stderr={}",
                            crate::util::excerpt(stderr.trim(), 200)
                        ),
                    })
                }
            }
        }
    }

    /// Decompile one function (`Some(name-or-0xaddr)`) or the image entry
    /// (`None`, passed as `--entry`).
    ///
    /// `preparing` and `busy` answers are retried under the overall deadline;
    /// the final status is returned verbatim if the deadline or retry cap ends
    /// the loop. A process-level timeout is a [`ReError::Timeout`].
    pub fn decompile(&self, path: &Path, function: Option<&str>) -> Result<Decompilation, ReError> {
        let absolute = process::validate_input_file(path)?;
        let selector = match function {
            Some(raw) => {
                validate_selector(raw)?;
                raw.trim().to_string()
            }
            None => String::new(),
        };
        let absolute_text = absolute.to_string_lossy().into_owned();
        let store_text = self.store.to_string_lossy().into_owned();
        let deadline = Instant::now() + self.timeout;
        let mut attempts = 0u32;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(self.timeout_error());
            }
            attempts += 1;
            let budget = remaining
                .as_millis()
                .min(u128::from(ZWORD_BUDGET_MS))
                .max(500) as u64;
            let mut args = vec!["decompile".to_string(), absolute_text.clone()];
            if selector.is_empty() {
                args.push("--entry".to_string());
            } else {
                args.push(selector.clone());
            }
            args.extend([
                "--store".to_string(),
                store_text.clone(),
                "--detail".to_string(),
                "full".to_string(),
                "--max-bytes".to_string(),
                ZWORD_DECOMPILE_MAX_BYTES.to_string(),
                "--budget-ms".to_string(),
                budget.to_string(),
            ]);
            let output = self.exec(&args, remaining)?;
            if output.timed_out {
                return Err(self.timeout_error());
            }
            let stdout = output.stdout_lossy();
            let raw: Value = match serde_json::from_str(stdout.trim()) {
                Ok(value) => value,
                Err(error) => {
                    let stderr = output.stderr_lossy();
                    if output.exit_code != Some(0) {
                        return Err(ReError::ProcessFailed {
                            tool: "zword".to_string(),
                            exit_code: output.exit_code,
                            stderr: crate::util::excerpt(stderr.trim(), 500),
                        });
                    }
                    return Err(ReError::InvalidOutput {
                        tool: "zword".to_string(),
                        message: format!(
                            "decompile JSON: {error}; stderr={}",
                            crate::util::excerpt(stderr.trim(), 200)
                        ),
                    });
                }
            };
            let status = raw
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if status.is_empty() {
                return Err(ReError::InvalidOutput {
                    tool: "zword".to_string(),
                    message: "decompile reply has no top-level `status` field".to_string(),
                });
            }
            if status == "preparing" || status == "busy" {
                let exhausted = attempts >= MAX_DECOMPILE_ATTEMPTS || Instant::now() >= deadline;
                if exhausted {
                    return self.build_decompilation(&raw, &absolute, &selector, output.exit_code);
                }
                let wait = raw
                    .get("retry_after_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(200)
                    .clamp(50, 2_000);
                std::thread::sleep(Duration::from_millis(wait));
                continue;
            }
            return self.build_decompilation(&raw, &absolute, &selector, output.exit_code);
        }
    }

    fn build_decompilation(
        &self,
        raw: &Value,
        absolute: &Path,
        selector: &str,
        exit_code: Option<i32>,
    ) -> Result<Decompilation, ReError> {
        let status = raw
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if status.is_empty() {
            return Err(ReError::InvalidOutput {
                tool: "zword".to_string(),
                message: "decompile reply has no top-level `status` field".to_string(),
            });
        }
        let binary_id = match raw.get("binary_id").and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None => crate::util::sha256_file(absolute)?.0,
        };
        let decompilation = raw.get("decompilation");
        let pseudocode = raw
            .get("pseudocode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let function = raw
            .get("function")
            .and_then(|value| value.get("name"))
            .and_then(Value::as_str)
            .or_else(|| raw.get("function").and_then(Value::as_str))
            .map(str::to_string);
        let address = match raw.get("address") {
            Some(Value::String(text)) => Some(text.clone()),
            Some(Value::Number(number)) => number.as_u64().map(|value| format!("0x{value:x}")),
            _ => raw
                .get("function")
                .and_then(|value| value.get("address"))
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        let artifact_id = decompilation
            .and_then(|value| value.get("artifact_id"))
            .and_then(Value::as_str)
            .or_else(|| raw.get("artifact_id").and_then(Value::as_str))
            .map(str::to_string);
        let line_count = decompilation
            .and_then(|value| value.get("line_count"))
            .and_then(Value::as_u64)
            .map(|value| value as usize)
            .unwrap_or_else(|| {
                if pseudocode.trim().is_empty() {
                    0
                } else {
                    pseudocode.lines().count()
                }
            });
        let confidence = decompilation
            .and_then(|value| value.get("confidence"))
            .filter(|value| !value.is_null())
            .cloned();
        let pseudocode_status = decompilation
            .and_then(|value| value.get("status"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let ir_status = decompilation
            .and_then(|value| value.get("ir_status"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let analysis_status = raw
            .get("analysis_status")
            .and_then(Value::as_str)
            .map(str::to_string);
        let graph = raw.get("graph");
        let graph_status = graph
            .and_then(|value| value.get("status"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let graph_artifact_id = graph
            .and_then(|value| value.get("artifact_id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let next_offset = raw.get("next_offset").and_then(Value::as_u64);
        let message = raw
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string);
        let partial = status == "partial"
            || pseudocode_status.as_deref() == Some("partial")
            || graph_status.as_deref() == Some("partial")
            || ir_status.as_deref() == Some("partial")
            || raw
                .get("partial")
                .and_then(Value::as_array)
                .map(|values| !values.is_empty())
                .unwrap_or(false);

        let caller = function
            .clone()
            .or_else(|| {
                address.as_deref().map(|value| {
                    format!(
                        "sub_{}",
                        value.trim_start_matches("0x").to_ascii_lowercase()
                    )
                })
            })
            .unwrap_or_else(|| "entry".to_string());
        let (cfg, call_graph) = if pseudocode.trim().is_empty() {
            (Cfg::default(), CallGraph::default())
        } else {
            (
                Cfg::from_pseudocode(&pseudocode, address.as_deref()),
                CallGraph::from_pseudocode(&pseudocode, &caller),
            )
        };

        let mut evidence = vec![
            format!("tool=zword {}", self.version),
            format!("binary_id={binary_id}"),
            format!(
                "selector={}",
                if selector.is_empty() {
                    "--entry"
                } else {
                    selector
                }
            ),
        ];
        if let Some(name) = &function {
            evidence.push(format!("function={name}"));
        }
        if let Some(value) = &address {
            evidence.push(format!("address={value}"));
        }
        evidence.push(format!("status={status}"));
        if let Some(value) = &pseudocode_status {
            evidence.push(format!("decompilation_status={value}"));
        }
        if let Some(value) = &ir_status {
            evidence.push(format!("ir_status={value}"));
        }
        if let Some(value) = &graph_status {
            evidence.push(format!("graph_status={value}"));
        }
        if let Some(value) = &artifact_id {
            evidence.push(format!("artifact_id={value}"));
        }
        evidence.push(format!("line_count={line_count}"));
        evidence.push(format!("partial={partial}"));
        if !pseudocode.is_empty() {
            evidence.push(format!(
                "pseudocode_sha256={}",
                crate::util::sha256_hex(pseudocode.as_bytes())
            ));
        }
        if let Some(value) = &message {
            evidence.push(format!("message={}", crate::util::excerpt(value, 240)));
        }
        evidence.push(format!(
            "exit_code={}",
            exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "none".to_string())
        ));

        Ok(Decompilation {
            binary_id,
            function,
            address,
            status,
            pseudocode,
            artifact_id,
            line_count,
            confidence,
            partial,
            evidence: evidence.join("; "),
            pseudocode_status,
            ir_status,
            graph_status,
            analysis_status,
            graph_artifact_id,
            next_offset,
            message,
            cfg,
            call_graph,
        })
    }

    /// Import a file into the zword store (`zword import`).
    pub fn import_file(&self, path: &Path) -> Result<ZwordImport, ReError> {
        let absolute = process::validate_input_file(path)?;
        let args = vec![
            "import".to_string(),
            absolute.to_string_lossy().into_owned(),
            "--store".to_string(),
            self.store.to_string_lossy().into_owned(),
        ];
        let output = self.exec(&args, self.timeout)?;
        if output.timed_out {
            return Err(self.timeout_error());
        }
        let raw = parse_json_reply(&output, "import")?;
        let status = raw
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let binary_id = raw
            .get("binary_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| ReError::InvalidOutput {
                tool: "zword".to_string(),
                message: format!(
                    "import reply carried no binary_id (status `{status}`): {}",
                    reply_message(&raw)
                ),
            })?;
        Ok(ZwordImport {
            binary_id,
            size: raw.get("size").and_then(Value::as_u64).unwrap_or(0),
            status,
        })
    }

    /// Page PE/DotNet imports for an imported binary id.
    pub fn pe_imports(&self, binary_id: &str, limit: usize) -> Result<ImportListing, ReError> {
        let id = validate_binary_id(binary_id)?;
        let args = vec![
            "pe-imports".to_string(),
            id,
            "--store".to_string(),
            self.store.to_string_lossy().into_owned(),
            "--limit".to_string(),
            limit.max(1).to_string(),
        ];
        let output = self.exec(&args, self.timeout.min(Duration::from_secs(60)))?;
        if output.timed_out {
            return Err(self.timeout_error());
        }
        let raw = parse_json_reply(&output, "pe-imports")?;
        let status = reply_status(&raw, "pe-imports")?;
        if status == "error" || status == "failed" {
            return Err(ReError::InvalidOutput {
                tool: "zword".to_string(),
                message: format!("pe-imports status `{status}`: {}", reply_message(&raw)),
            });
        }
        let mut names: Vec<String> = Vec::new();
        if let Some(records) = raw.get("records").and_then(Value::as_array) {
            for record in records {
                let name = record
                    .get("name")
                    .and_then(|value| value.get("text"))
                    .and_then(Value::as_str);
                let library = record
                    .get("library")
                    .and_then(|value| value.get("text"))
                    .and_then(Value::as_str);
                let ordinal = record.get("ordinal").and_then(Value::as_u64);
                let display = match (name, library, ordinal) {
                    (Some(name), Some(library), _) => format!("{library}!{name}"),
                    (Some(name), None, _) => name.to_string(),
                    (None, Some(library), Some(ordinal)) => format!("{library}#{ordinal}"),
                    (None, None, Some(ordinal)) => format!("#{ordinal}"),
                    _ => continue,
                };
                if !names.contains(&display) {
                    names.push(display);
                }
            }
        }
        Ok(ImportListing {
            status,
            names,
            truncated: raw.get("next_offset").and_then(Value::as_u64).is_some(),
        })
    }

    /// Page import symbols for an imported ELF/Mach-O binary id.
    pub fn import_symbols(&self, binary_id: &str, limit: usize) -> Result<ImportListing, ReError> {
        let id = validate_binary_id(binary_id)?;
        let args = vec![
            "symbols".to_string(),
            id,
            "--store".to_string(),
            self.store.to_string_lossy().into_owned(),
            "--view".to_string(),
            "imports".to_string(),
            "--limit".to_string(),
            limit.max(1).to_string(),
        ];
        let output = self.exec(&args, self.timeout.min(Duration::from_secs(60)))?;
        if output.timed_out {
            return Err(self.timeout_error());
        }
        let raw = parse_json_reply(&output, "symbols")?;
        let status = reply_status(&raw, "symbols")?;
        if status == "error" || status == "failed" {
            return Err(ReError::InvalidOutput {
                tool: "zword".to_string(),
                message: format!("symbols status `{status}`: {}", reply_message(&raw)),
            });
        }
        let mut names: Vec<String> = Vec::new();
        if let Some(rows) = raw.get("symbols").and_then(Value::as_array) {
            for row in rows {
                if let Some(name) = row.get("name").and_then(Value::as_str) {
                    if !names.iter().any(|existing| existing == name) {
                        names.push(name.to_string());
                    }
                }
            }
        }
        Ok(ImportListing {
            status,
            names,
            truncated: raw.get("next_offset").and_then(Value::as_u64).is_some(),
        })
    }

    /// Direct callers of `function` as resolved by zword (`callers`).
    pub fn callers(&self, path: &Path, function: &str) -> Result<CallNeighbors, ReError> {
        self.neighbors(path, function, true)
    }

    /// Direct callees of `function` as resolved by zword (`callees`).
    pub fn callees(&self, path: &Path, function: &str) -> Result<CallNeighbors, ReError> {
        self.neighbors(path, function, false)
    }

    fn neighbors(
        &self,
        path: &Path,
        function: &str,
        callers: bool,
    ) -> Result<CallNeighbors, ReError> {
        let absolute = process::validate_input_file(path)?;
        validate_selector(function)?;
        let direction = if callers { "callers" } else { "callees" };
        let args = vec![
            direction.to_string(),
            absolute.to_string_lossy().into_owned(),
            function.trim().to_string(),
            "--store".to_string(),
            self.store.to_string_lossy().into_owned(),
            "--detail".to_string(),
            "brief".to_string(),
        ];
        let output = self.exec(&args, self.timeout)?;
        if output.timed_out {
            return Err(self.timeout_error());
        }
        let raw = parse_json_reply(&output, direction)?;
        let status = reply_status(&raw, direction)?;
        let key = if callers { "callers" } else { "callees" };
        let subject = raw
            .get("subject")
            .and_then(|value| value.get("function"))
            .and_then(|value| value.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut calls = Vec::new();
        if let Some(rows) = raw.get(key).and_then(Value::as_array) {
            for row in rows {
                calls.push(NeighborCall {
                    name: row.get("name").and_then(Value::as_str).map(str::to_string),
                    address: row
                        .get("address")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    via: row.get("via").and_then(Value::as_str).map(str::to_string),
                    call_sites: row
                        .get("call_sites")
                        .and_then(Value::as_array)
                        .map(|sites| {
                            sites
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default(),
                });
            }
        }
        let partial = status == "partial"
            || raw
                .get("partial")
                .and_then(Value::as_array)
                .map(|values| !values.is_empty())
                .unwrap_or(false);
        let message = raw
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut evidence = vec![
            format!("tool=zword {}", self.version),
            format!("direction={direction}"),
            format!("selector={}", function.trim()),
            format!("status={status}"),
            format!("rows={}", calls.len()),
            format!("partial={partial}"),
        ];
        if let Some(name) = &subject {
            evidence.push(format!("subject={name}"));
        }
        if let Some(id) = raw.get("binary_id").and_then(Value::as_str) {
            evidence.push(format!("binary_id={id}"));
        }
        Ok(CallNeighbors {
            direction: direction.to_string(),
            subject,
            status,
            partial,
            calls,
            evidence: evidence.join("; "),
            message,
        })
    }
}

fn validate_selector(raw: &str) -> Result<(), ReError> {
    let selector = raw.trim();
    if selector.is_empty() {
        return Err(ReError::InvalidArgument(
            "function selector is empty; supply None to decompile the image entry".to_string(),
        ));
    }
    if selector.len() > 512 || selector.starts_with('-') || selector.chars().any(char::is_control) {
        return Err(ReError::InvalidArgument(format!(
            "function selector `{}` is not acceptable",
            crate::util::excerpt(selector, 80)
        )));
    }
    Ok(())
}

fn validate_binary_id(binary_id: &str) -> Result<String, ReError> {
    let lowercase = binary_id.trim().to_ascii_lowercase();
    if lowercase.len() != 64
        || !lowercase
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(ReError::InvalidArgument(format!(
            "`{}` is not a 64-character SHA-256 binary id",
            crate::util::excerpt(binary_id, 80)
        )));
    }
    Ok(lowercase)
}

fn parse_json_reply(output: &process::ProcessOutput, operation: &str) -> Result<Value, ReError> {
    let stdout = output.stdout_lossy();
    match serde_json::from_str::<Value>(stdout.trim()) {
        Ok(value) => Ok(value),
        Err(error) => {
            let stderr = output.stderr_lossy();
            if output.exit_code != Some(0) {
                Err(ReError::ProcessFailed {
                    tool: "zword".to_string(),
                    exit_code: output.exit_code,
                    stderr: crate::util::excerpt(stderr.trim(), 500),
                })
            } else {
                Err(ReError::InvalidOutput {
                    tool: "zword".to_string(),
                    message: format!(
                        "{operation} JSON: {error}; stderr={}",
                        crate::util::excerpt(stderr.trim(), 200)
                    ),
                })
            }
        }
    }
}

fn reply_status(raw: &Value, operation: &str) -> Result<String, ReError> {
    raw.get("status")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ReError::InvalidOutput {
            tool: "zword".to_string(),
            message: format!("{operation} reply has no top-level `status` field"),
        })
}

fn reply_message(raw: &Value) -> String {
    raw.get("message")
        .and_then(Value::as_str)
        .map(|message| crate::util::excerpt(message, 300))
        .unwrap_or_else(|| "no message".to_string())
}

fn parse_inspect(raw: &Value) -> ZwordInspect {
    let image = raw.get("image");
    let string_at = |value: &Value, key: &str| -> Option<String> {
        value.get(key).and_then(Value::as_str).map(str::to_string)
    };
    let mut entries: Vec<EntryPoint> = Vec::new();

    let mut push_entries = |value: &Value| {
        if let Some(rows) = value.get("entry_points").and_then(Value::as_array) {
            for row in rows {
                let Some(address) = row.get("address").and_then(Value::as_str) else {
                    continue;
                };
                let entry = EntryPoint {
                    address: address.to_string(),
                    name: row.get("name").and_then(Value::as_str).map(str::to_string),
                    role: row.get("role").and_then(Value::as_str).map(str::to_string),
                    basis: row.get("basis").and_then(Value::as_str).map(str::to_string),
                };
                if !entries.iter().any(|existing| existing == &entry) {
                    entries.push(entry);
                }
            }
        }
    };
    if let Some(object) = raw.as_object() {
        for (key, value) in object {
            if key.ends_with("_header") || key == "image" {
                push_entries(value);
            }
        }
    }
    let entry = image.and_then(|value| string_at(value, "entry"));
    if let Some(entry_address) = &entry {
        if !entries
            .iter()
            .any(|existing| &existing.address == entry_address)
        {
            entries.insert(
                0,
                EntryPoint {
                    address: entry_address.clone(),
                    name: None,
                    role: Some("image_entry".to_string()),
                    basis: None,
                },
            );
        }
    }

    let mut segments = Vec::new();
    if let Some(rows) = image
        .and_then(|value| value.get("segments"))
        .and_then(Value::as_array)
    {
        for row in rows {
            segments.push(SegmentSummary {
                name: row
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                address: row
                    .get("address")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                file_offset: row.get("file_offset").and_then(Value::as_u64).unwrap_or(0),
                file_size: row.get("file_size").and_then(Value::as_u64).unwrap_or(0),
                executable: row
                    .get("executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
    }

    ZwordInspect {
        status: raw
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string),
        message: raw
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string),
        kind: raw.get("kind").and_then(Value::as_str).map(str::to_string),
        format: image.and_then(|value| string_at(value, "format")),
        architecture: image.and_then(|value| string_at(value, "architecture")),
        entry,
        size: raw.get("size").and_then(Value::as_u64),
        entries,
        segments,
        pdb: raw.get("pdb").filter(|value| !value.is_null()).cloned(),
    }
}
