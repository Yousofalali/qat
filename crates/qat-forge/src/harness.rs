//! Deterministic libFuzzer harness generation and C compiler discovery.
//!
//! [`FuzzHarnessGenerator`] emits a self-contained C translation unit with the
//! standard `LLVMFuzzerTestOneInput` entry point that forwards bytes to a
//! target function of the conventional shape
//! `int target(const uint8_t *data, size_t size)`.
//!
//! The same source also contains a standalone driver guarded by
//! `QAT_STANDALONE`: it reads either stdin or an input file path and calls the
//! entry point directly, which lets the fuzz campaign execute the harness
//! without a libFuzzer runtime. [`HarnessCompiler`] locates clang/gcc on
//! `PATH` or in common install locations, and MSVC through `vswhere` plus the
//! environment produced by `vcvars64.bat`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::ForgeError;
use crate::patch::ToolCommand;
use crate::process::run_process;
use crate::util::{sha256_hex, truncate_chars};

/// Largest input the generated harness will accept, in bytes.
pub const MAX_HARNESS_LEN: usize = 16 * 1024 * 1024;

/// How the standalone driver receives its input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InputMode {
    /// Read the input from standard input (default).
    #[default]
    Stdin,
    /// Read the input from a file path passed as the final argument.
    FileArg,
}

impl InputMode {
    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            InputMode::Stdin => "stdin",
            InputMode::FileArg => "file_arg",
        }
    }
}

/// Parameters for one generated harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSpec {
    /// C identifier of the target entry point:
    /// `int target(const uint8_t *data, size_t size)`.
    pub target_name: String,
    /// Input delivery used by the standalone driver.
    pub input_mode: InputMode,
    /// Maximum input length the harness forwards to the target.
    pub max_len: usize,
    /// Optional libFuzzer dictionary tokens (deterministic order).
    #[serde(default)]
    pub dictionary: Vec<String>,
}

/// Generated harness source plus its companion dictionary text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedHarness {
    /// Specification this harness was generated from.
    pub spec: HarnessSpec,
    /// Complete C translation unit.
    pub source: String,
    /// Lowercase SHA-256 of [`GeneratedHarness::source`].
    pub source_sha256: String,
    /// libFuzzer dictionary text (empty-token comment when no tokens exist).
    pub dictionary: String,
    /// Extra C/object inputs linked with the harness by [`HarnessCompiler`].
    #[serde(default)]
    pub target_sources: Vec<PathBuf>,
}

impl GeneratedHarness {
    /// The generated C source.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The generated dictionary text.
    pub fn dictionary_text(&self) -> &str {
        &self.dictionary
    }

    /// Attach one target source file to be compiled and linked with the
    /// harness.
    pub fn with_target_source(mut self, path: impl Into<PathBuf>) -> Self {
        self.target_sources.push(path.into());
        self
    }

    /// Attach several target inputs (sources or object files).
    pub fn with_target_sources(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        self.target_sources.extend(paths);
        self
    }
}

impl std::ops::Deref for GeneratedHarness {
    type Target = str;

    fn deref(&self) -> &str {
        &self.source
    }
}

impl AsRef<str> for GeneratedHarness {
    fn as_ref(&self) -> &str {
        &self.source
    }
}

impl std::fmt::Display for GeneratedHarness {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.source)
    }
}

/// Stateless harness generator.
#[derive(Debug, Clone, Copy, Default)]
pub struct FuzzHarnessGenerator;

impl FuzzHarnessGenerator {
    /// Generate a harness for `spec`.
    ///
    /// The output depends only on `spec`: the same specification always
    /// produces byte-identical source and dictionary text.
    pub fn generate(spec: &HarnessSpec) -> Result<GeneratedHarness, ForgeError> {
        validate_spec(spec)?;
        let file_arg = match spec.input_mode {
            InputMode::Stdin => "0",
            InputMode::FileArg => "1",
        };
        let source = HARNESS_TEMPLATE
            .replace("@TARGET@", &spec.target_name)
            .replace("@MAX_LEN@", &spec.max_len.to_string())
            .replace("@FILE_ARG@", file_arg)
            .replace("@MODE@", spec.input_mode.as_str());
        let dictionary = Self::dictionary_text(spec)?;
        Ok(GeneratedHarness {
            source_sha256: sha256_hex(source.as_bytes()),
            spec: spec.clone(),
            source,
            dictionary,
            target_sources: Vec::new(),
        })
    }

    /// Render the libFuzzer dictionary text for `spec`.
    pub fn dictionary_text(spec: &HarnessSpec) -> Result<String, ForgeError> {
        validate_spec(spec)?;
        let mut text = String::from("# qat-forge libFuzzer dictionary (deterministic order)\n");
        if spec.dictionary.is_empty() {
            text.push_str("# no dictionary tokens were supplied\n");
            return Ok(text);
        }
        for token in &spec.dictionary {
            text.push_str(&escape_dictionary_token(token));
            text.push('\n');
        }
        Ok(text)
    }
}

fn validate_spec(spec: &HarnessSpec) -> Result<(), ForgeError> {
    let name = spec.target_name.as_str();
    let mut chars = name.chars();
    let valid_start = chars
        .next()
        .map(|ch| ch == '_' || ch.is_ascii_alphabetic())
        .unwrap_or(false);
    let valid_rest = chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric());
    if !valid_start || !valid_rest {
        return Err(ForgeError::InvalidHarness(format!(
            "target_name {name:?} is not a C identifier"
        )));
    }
    if is_reserved_identifier(name) {
        return Err(ForgeError::InvalidHarness(format!(
            "target_name {name:?} is a reserved identifier for a harness"
        )));
    }
    if spec.max_len == 0 {
        return Err(ForgeError::InvalidHarness(
            "max_len must be at least one byte".to_string(),
        ));
    }
    if spec.max_len > MAX_HARNESS_LEN {
        return Err(ForgeError::InvalidHarness(format!(
            "max_len {} exceeds the {} byte ceiling",
            spec.max_len, MAX_HARNESS_LEN
        )));
    }
    for (index, token) in spec.dictionary.iter().enumerate() {
        if token.is_empty() {
            return Err(ForgeError::InvalidHarness(format!(
                "dictionary token {index} is empty"
            )));
        }
        if token.len() > 4096 {
            return Err(ForgeError::InvalidHarness(format!(
                "dictionary token {index} is longer than 4096 bytes"
            )));
        }
    }
    Ok(())
}

fn is_reserved_identifier(name: &str) -> bool {
    matches!(
        name,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "_Bool"
            | "main"
            | "LLVMFuzzerTestOneInput"
            | "qat_harness_read"
    )
}

fn escape_dictionary_token(token: &str) -> String {
    let mut escaped = String::from("\"");
    for byte in token.as_bytes() {
        match *byte {
            b'\\' => escaped.push_str("\\\\"),
            b'"' => escaped.push_str("\\\""),
            0x20..=0x7e => escaped.push(*byte as char),
            other => escaped.push_str(&format!("\\x{other:02x}")),
        }
    }
    escaped.push('"');
    escaped
}

/// The generated C translation unit. `@TARGET@`, `@MAX_LEN@`, `@FILE_ARG@` and
/// `@MODE@` are replaced textually so the C braces stay literal.
const HARNESS_TEMPLATE: &str = r#"/* qat-forge generated libFuzzer harness.
 * target entrypoint: int @TARGET@(const uint8_t *data, size_t size)
 * standalone input mode: @MODE@; maximum input length: @MAX_LEN@ bytes.
 * Build with clang -fsanitize=fuzzer, or define QAT_STANDALONE (the harness
 * compiler does this for a standalone driver).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QAT_HARNESS_MAX_LEN ((size_t)@MAX_LEN@u)
#define QAT_HARNESS_FILE_ARG @FILE_ARG@

#if defined(QAT_TARGET_HEADER)
#include QAT_TARGET_HEADER
#else
extern int @TARGET@(const uint8_t *data, size_t size);
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL) {
        return 0;
    }
    if (size > QAT_HARNESS_MAX_LEN) {
        return 0;
    }
    (void)@TARGET@(data, size);
    return 0;
}

#if defined(QAT_STANDALONE)
static uint8_t *qat_harness_read(FILE *stream, size_t *out_len) {
    uint8_t *buffer = (uint8_t *)malloc(QAT_HARNESS_MAX_LEN + 1u);
    size_t used = 0u;
    if (buffer == NULL) {
        return NULL;
    }
    while (used < QAT_HARNESS_MAX_LEN) {
        size_t got = fread(buffer + used, 1u, QAT_HARNESS_MAX_LEN - used, stream);
        if (got == 0u) {
            break;
        }
        used += got;
    }
    *out_len = used;
    return buffer;
}

int main(int argc, char **argv) {
    uint8_t *data = NULL;
    size_t size = 0u;
#if QAT_HARNESS_FILE_ARG
    FILE *input = NULL;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
        return 2;
    }
    input = fopen(argv[1], "rb");
    if (input == NULL) {
        fprintf(stderr, "qat harness: cannot open %s\n", argv[1]);
        return 2;
    }
    data = qat_harness_read(input, &size);
    fclose(input);
#else
    (void)argc;
    (void)argv;
    data = qat_harness_read(stdin, &size);
#endif
    if (data == NULL) {
        fprintf(stderr, "qat harness: allocation failed\n");
        return 2;
    }
    LLVMFuzzerTestOneInput(data, size);
    free(data);
    return 0;
}
#endif
"#;

/// C compiler family detected by [`HarnessCompiler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilerKind {
    /// clang / clang-cl style driver.
    Clang,
    /// GCC or a GCC-compatible driver (MinGW, cc).
    Gcc,
    /// Microsoft Visual C++ `cl.exe`.
    Msvc,
}

impl CompilerKind {
    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            CompilerKind::Clang => "clang",
            CompilerKind::Gcc => "gcc",
            CompilerKind::Msvc => "msvc",
        }
    }
}

/// A located C compiler with the environment needed to run it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessCompiler {
    kind: CompilerKind,
    program: PathBuf,
    env: Vec<(String, String)>,
    version: Option<String>,
}

impl HarnessCompiler {
    /// Compiler family.
    pub fn kind(&self) -> CompilerKind {
        self.kind
    }

    /// Absolute or PATH-resolved compiler executable.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Environment overrides captured for this compiler (MSVC vcvars, or a
    /// PATH prefix so MinGW's driver can find its own binutils).
    pub fn env(&self) -> &[(String, String)] {
        &self.env
    }

    /// Version banner captured at detection time, when available.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// True when the compiler can link a libFuzzer runtime directly.
    pub fn supports_libfuzzer(&self) -> bool {
        self.kind == CompilerKind::Clang
    }

    /// Locate a usable C compiler, preferring `QAT_CC`, then clang, gcc and
    /// finally MSVC via VS Build Tools.
    pub fn detect() -> Option<HarnessCompiler> {
        if let Some(explicit) = std::env::var_os("QAT_CC") {
            if !explicit.is_empty() {
                let path = PathBuf::from(explicit);
                if path.is_file() {
                    if let Some(kind) = kind_from_program(&path) {
                        return Some(Self::finish(kind, path, kind == CompilerKind::Msvc));
                    }
                }
            }
        }
        let search_dirs = compiler_search_dirs();
        for (kind, names) in [
            (CompilerKind::Clang, ["clang.exe", "clang"]),
            (CompilerKind::Gcc, ["gcc.exe", "gcc"]),
        ] {
            if let Some(program) = find_program(&search_dirs, &names) {
                return Some(Self::finish(kind, program, false));
            }
        }
        detect_msvc()
    }

    /// Locate every compiler family available on this host.
    pub fn detect_all() -> Vec<HarnessCompiler> {
        let mut found: Vec<HarnessCompiler> = Vec::new();
        let search_dirs = compiler_search_dirs();
        for (kind, names) in [
            (CompilerKind::Clang, ["clang.exe", "clang"]),
            (CompilerKind::Gcc, ["gcc.exe", "gcc"]),
        ] {
            if let Some(program) = find_program(&search_dirs, &names) {
                found.push(Self::finish(kind, program, false));
            }
        }
        if let Some(msvc) = detect_msvc() {
            found.push(msvc);
        }
        found
    }

    fn finish(kind: CompilerKind, program: PathBuf, prefer_vcvars: bool) -> HarnessCompiler {
        if kind == CompilerKind::Msvc {
            if prefer_vcvars {
                if let Some(mut detected) = detect_msvc() {
                    if detected.program == program || program.is_file() {
                        detected.program = program;
                        return detected;
                    }
                }
            }
            return HarnessCompiler {
                kind,
                program,
                env: Vec::new(),
                version: None,
            };
        }
        let env = compiler_path_env(&program);
        let version = probe_version(&program);
        HarnessCompiler {
            kind,
            program,
            env,
            version,
        }
    }

    /// Compile `harness` (plus any attached `target_sources`) into a
    /// standalone executable at `output`.
    pub fn compile(
        &self,
        harness: &GeneratedHarness,
        output: &Path,
    ) -> Result<CompiledHarness, ForgeError> {
        self.compile_with_targets(harness, &harness.target_sources, output, false)
    }

    /// Compile a libFuzzer binary (clang only). The harness keeps its
    /// `LLVMFuzzerTestOneInput` entry point without the standalone driver.
    pub fn compile_libfuzzer(
        &self,
        harness: &GeneratedHarness,
        output: &Path,
    ) -> Result<CompiledHarness, ForgeError> {
        if !self.supports_libfuzzer() {
            return Err(ForgeError::CompilerUnavailable(format!(
                "libFuzzer runtime linking requires clang; detected {} at {}",
                self.kind.as_str(),
                self.program.display()
            )));
        }
        self.compile_with_targets(harness, &harness.target_sources, output, true)
    }

    /// Compile with an explicit target input list.
    pub fn compile_with_targets(
        &self,
        harness: &GeneratedHarness,
        target_sources: &[PathBuf],
        output: &Path,
        libfuzzer: bool,
    ) -> Result<CompiledHarness, ForgeError> {
        if libfuzzer && !self.supports_libfuzzer() {
            return Err(ForgeError::CompilerUnavailable(format!(
                "libFuzzer runtime linking requires clang; detected {}",
                self.kind.as_str()
            )));
        }
        if let Some(parent) = output.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let workdir = tempfile::tempdir()?;
        let source_path = workdir.path().join("qat_harness.c");
        std::fs::write(&source_path, &harness.source)?;
        let binary_name = if cfg!(windows) {
            "qat_harness.exe"
        } else {
            "qat_harness"
        };
        let binary_path = workdir.path().join(binary_name);
        let mut args = self.compile_arguments(&source_path, target_sources, binary_name, libfuzzer);
        let program_args: Vec<OsString> = std::mem::take(&mut args)
            .into_iter()
            .map(OsString::from)
            .collect();
        let run = run_process(
            &self.program,
            &program_args,
            Some(workdir.path()),
            &self.env,
            None,
            Duration::from_secs(120),
        )
        .map_err(|error| {
            ForgeError::CompilationFailed(format!("compiler launch failed: {error}"))
        })?;
        let stdout = String::from_utf8_lossy(&run.stdout).to_string();
        let stderr = String::from_utf8_lossy(&run.stderr).to_string();
        if run.timed_out {
            return Err(ForgeError::CompilationFailed(format!(
                "compiler timed out after 120 seconds\n{}",
                truncate_chars(&stderr, 4096)
            )));
        }
        if run.exit_code != Some(0) || !binary_path.is_file() {
            return Err(ForgeError::CompilationFailed(format!(
                "{} exited with {:?}\nstdout:\n{}\nstderr:\n{}",
                self.kind.as_str(),
                run.exit_code,
                truncate_chars(&stdout, 4096),
                truncate_chars(&stderr, 8192)
            )));
        }
        std::fs::copy(&binary_path, output)?;
        Ok(CompiledHarness {
            path: output.to_path_buf(),
            compiler: self.kind,
            stdout,
            stderr,
        })
    }

    fn compile_arguments(
        &self,
        source: &Path,
        targets: &[PathBuf],
        binary_name: &str,
        libfuzzer: bool,
    ) -> Vec<String> {
        let mut args: Vec<String> = Vec::new();
        match self.kind {
            CompilerKind::Clang | CompilerKind::Gcc => {
                args.push("-O1".to_string());
                args.push("-g".to_string());
                if libfuzzer {
                    args.push("-fsanitize=fuzzer,address".to_string());
                } else {
                    args.push("-DQAT_STANDALONE".to_string());
                }
                args.push("-o".to_string());
                args.push(binary_name.to_string());
            }
            CompilerKind::Msvc => {
                args.push("/nologo".to_string());
                args.push("/W3".to_string());
                args.push("/O1".to_string());
                args.push("/std:c11".to_string());
                args.push("/DQAT_STANDALONE".to_string());
                args.push(format!("/Fe:{binary_name}"));
            }
        }
        args.push(source.to_string_lossy().to_string());
        for target in targets {
            args.push(target.to_string_lossy().to_string());
        }
        args
    }

    /// Build a [`ToolCommand`] that compiles one source file with this
    /// compiler, using `{source}` and `{output}` substitution markers.
    pub fn tool_command(&self, source_marker: &str, output_marker: &str) -> ToolCommand {
        match self.kind {
            CompilerKind::Clang | CompilerKind::Gcc => ToolCommand {
                program: self.program.to_string_lossy().to_string(),
                args: vec![
                    "-O0".to_string(),
                    "-g".to_string(),
                    "-o".to_string(),
                    output_marker.to_string(),
                    source_marker.to_string(),
                ],
                env: self.env.clone(),
            },
            CompilerKind::Msvc => ToolCommand {
                program: self.program.to_string_lossy().to_string(),
                args: vec![
                    "/nologo".to_string(),
                    "/W3".to_string(),
                    "/Od".to_string(),
                    format!("/Fe:{output_marker}"),
                    source_marker.to_string(),
                ],
                env: self.env.clone(),
            },
        }
    }
}

/// Artifact produced by a successful [`HarnessCompiler::compile`] call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledHarness {
    /// Path of the compiled executable (the requested output path).
    pub path: PathBuf,
    /// Compiler family used.
    pub compiler: CompilerKind,
    /// Captured compiler stdout.
    pub stdout: String,
    /// Captured compiler stderr (warnings, notes).
    pub stderr: String,
}

fn kind_from_program(program: &Path) -> Option<CompilerKind> {
    let stem = program
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if stem.contains("clang") {
        Some(CompilerKind::Clang)
    } else if stem.contains("gcc") || stem == "cc" || stem.contains("mingw") {
        Some(CompilerKind::Gcc)
    } else if stem == "cl" || stem == "clang-cl" {
        if stem == "clang-cl" {
            Some(CompilerKind::Clang)
        } else {
            Some(CompilerKind::Msvc)
        }
    } else {
        None
    }
}

fn compiler_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    let common = [
        r"C:\msys64\ucrt64\bin",
        r"C:\msys64\mingw64\bin",
        r"C:\Program Files\LLVM\bin",
        r"C:\TDM-GCC-64\bin",
        r"C:\mingw64\bin",
        "/usr/bin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
    ];
    for entry in common {
        let path = PathBuf::from(entry);
        if !dirs.contains(&path) {
            dirs.push(path);
        }
    }
    dirs
}

fn find_program(dirs: &[PathBuf], names: &[&str]) -> Option<PathBuf> {
    for directory in dirs {
        for name in names {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            #[cfg(windows)]
            {
                if !name.contains('.') {
                    for extension in ["exe", "cmd", "bat"] {
                        let with_extension = directory.join(format!("{name}.{extension}"));
                        if with_extension.is_file() {
                            return Some(with_extension);
                        }
                    }
                }
            }
        }
    }
    None
}

fn compiler_path_env(program: &Path) -> Vec<(String, String)> {
    let Some(directory) = program.parent() else {
        return Vec::new();
    };
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths: Vec<PathBuf> = vec![directory.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    match std::env::join_paths(paths) {
        Ok(joined) => vec![("PATH".to_string(), joined.to_string_lossy().to_string())],
        Err(_) => Vec::new(),
    }
}

fn probe_version(program: &Path) -> Option<String> {
    let output = Command::new(program).arg("--version").output().ok()?;
    let text = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr).to_string()
    } else {
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate_chars(line, 200))
}

fn detect_msvc() -> Option<HarnessCompiler> {
    let mut vswhere_candidates: Vec<PathBuf> = Vec::new();
    if let Some(program_files) = std::env::var_os("ProgramFiles(x86)") {
        vswhere_candidates.push(
            PathBuf::from(program_files)
                .join("Microsoft Visual Studio")
                .join("Installer")
                .join("vswhere.exe"),
        );
    }
    vswhere_candidates.push(PathBuf::from(
        r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe",
    ));
    let vswhere = vswhere_candidates.into_iter().find(|path| path.is_file())?;
    let where_output = Command::new(&vswhere)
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
    let installation = String::from_utf8_lossy(&where_output.stdout)
        .trim()
        .to_string();
    if installation.is_empty() {
        return None;
    }
    let vcvars = PathBuf::from(&installation)
        .join("VC")
        .join("Auxiliary")
        .join("Build")
        .join("vcvars64.bat");
    if !vcvars.is_file() {
        return None;
    }
    // cmd.exe requires the whole /C payload to be wrapped in an extra pair of
    // quotes when the first token is itself quoted (`""C:\...\vcvars64.bat"
    // >nul && set"`). `raw_arg` passes that text verbatim; the ordinary
    // argument path would backslash-escape the inner quotes and cmd would
    // reject the script path.
    let command_text = format!("\"\"{}\" >nul && set\"", vcvars.display());
    let mut command = Command::new("cmd");
    command.args(["/D", "/S", "/C"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.raw_arg(command_text);
    }
    #[cfg(not(windows))]
    {
        command.arg(command_text);
    }
    let env_output = command.output().ok()?;
    if !env_output.status.success() {
        return None;
    }
    let env_text = String::from_utf8_lossy(&env_output.stdout);
    let env = parse_env_block(&env_text);
    let path_value = env
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value.clone())?;
    let mut cl_program: Option<PathBuf> = None;
    for entry in path_value.split(';') {
        let trimmed = entry.trim().trim_matches('"');
        if trimmed.is_empty() {
            continue;
        }
        let candidate = PathBuf::from(trimmed).join("cl.exe");
        if candidate.is_file() {
            cl_program = Some(candidate);
            break;
        }
    }
    let program = cl_program?;
    Some(HarnessCompiler {
        kind: CompilerKind::Msvc,
        program,
        env,
        version: None,
    })
}

fn parse_env_block(text: &str) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        if let Some(existing) = entries
            .iter_mut()
            .find(|(existing_key, _)| existing_key.eq_ignore_ascii_case(key))
        {
            existing.1 = value.to_string();
        } else {
            entries.push((key.to_string(), value.to_string()));
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(mode: InputMode) -> HarnessSpec {
        HarnessSpec {
            target_name: "qat_parse_packet".to_string(),
            input_mode: mode,
            max_len: 512,
            dictionary: vec!["QAT".to_string(), "magic\\x00\"".to_string()],
        }
    }

    #[test]
    fn generated_source_has_libfuzzer_and_standalone_shape() {
        let generated = FuzzHarnessGenerator::generate(&spec(InputMode::Stdin)).expect("generate");
        let source = &generated.source;
        assert!(source.contains("int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)"));
        assert!(source.contains("extern int qat_parse_packet(const uint8_t *data, size_t size);"));
        assert!(source.contains("#define QAT_HARNESS_MAX_LEN ((size_t)512u)"));
        assert!(source.contains("#define QAT_HARNESS_FILE_ARG 0"));
        assert!(source.contains("#if defined(QAT_STANDALONE)"));
        assert!(source.contains("qat_harness_read(stdin, &size)"));
        assert!(source.contains("(void)qat_parse_packet(data, size);"));
        assert!(!source.contains("@TARGET@"));
        assert!(!source.contains("@MAX_LEN@"));
        assert_eq!(generated.source_sha256.len(), 64);
        assert_eq!(generated.source_sha256, sha256_hex(source.as_bytes()));
    }

    #[test]
    fn file_arg_mode_sets_the_driver_flag() {
        let generated =
            FuzzHarnessGenerator::generate(&spec(InputMode::FileArg)).expect("generate");
        assert!(generated.source.contains("#define QAT_HARNESS_FILE_ARG 1"));
        assert!(generated.source.contains("fopen(argv[1], \"rb\")"));
        assert!(generated.source.contains("standalone input mode: file_arg"));
        assert_eq!(generated.spec.input_mode, InputMode::FileArg);
    }

    #[test]
    fn generation_is_byte_deterministic_and_dictionary_is_escaped() {
        let first = FuzzHarnessGenerator::generate(&spec(InputMode::Stdin)).expect("first");
        let second = FuzzHarnessGenerator::generate(&spec(InputMode::Stdin)).expect("second");
        assert_eq!(first, second);
        assert!(first.dictionary.contains("\"QAT\""));
        assert!(first.dictionary.contains("\"magic\\\\x00\\\"\""));
        assert_eq!(first.dictionary_text(), first.dictionary.as_str());
    }

    #[test]
    fn invalid_harness_specs_are_rejected() {
        let mut bad_target = spec(InputMode::Stdin);
        bad_target.target_name = "bad name;".to_string();
        assert!(matches!(
            FuzzHarnessGenerator::generate(&bad_target),
            Err(ForgeError::InvalidHarness(_))
        ));

        let mut reserved = spec(InputMode::Stdin);
        reserved.target_name = "LLVMFuzzerTestOneInput".to_string();
        assert!(matches!(
            FuzzHarnessGenerator::generate(&reserved),
            Err(ForgeError::InvalidHarness(_))
        ));

        let mut zero_len = spec(InputMode::Stdin);
        zero_len.max_len = 0;
        assert!(matches!(
            FuzzHarnessGenerator::generate(&zero_len),
            Err(ForgeError::InvalidHarness(_))
        ));

        let mut empty_token = spec(InputMode::Stdin);
        empty_token.dictionary = vec![String::new()];
        assert!(matches!(
            FuzzHarnessGenerator::generate(&empty_token),
            Err(ForgeError::InvalidHarness(_))
        ));
    }

    #[test]
    fn detection_returns_a_real_compiler_when_present() {
        if let Some(compiler) = HarnessCompiler::detect() {
            assert!(
                compiler.program().is_file(),
                "{}",
                compiler.program().display()
            );
            assert!(matches!(
                compiler.kind(),
                CompilerKind::Clang | CompilerKind::Gcc | CompilerKind::Msvc
            ));
            let command = compiler.tool_command("{source}", "{output}");
            assert!(command
                .args
                .iter()
                .any(|argument| argument.contains("{source}")));
        }
    }
}
