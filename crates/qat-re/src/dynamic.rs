//! Dynamic instrumentation bridges: Frida script generation and invocation,
//! and rizin command-line analysis.
//!
//! Both bridges are active operations and therefore require a capability
//! authorized for operation `instrument` on the target process name before a
//! single external process is started. The bridges never use a shell and
//! validate every rizin command against a read-only allowlist.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qat_core_lib::QatRuntime;
use qat_scope::ScopeTarget;
use serde::{Deserialize, Serialize};

use crate::artifact::{locate_tool, validate_rizin_commands, Tool, DEFAULT_MAX_OUTPUT_BYTES};
use crate::error::ReError;
use crate::process;

const MAX_FRIDA_SCRIPT_BYTES: usize = 1024 * 1024;

/// What the generated Frida hook should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FridaMode {
    /// Attach and report arguments and return values.
    #[default]
    Trace,
    /// Attach, report, and mark the event stream as an interception hook.
    Intercept,
}

/// Target and mode for a generated Frida script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaRequest {
    /// Optional module name used to scope `Module.findExportByName`.
    pub module: Option<String>,
    /// Export/symbol name to resolve at run time.
    pub function: Option<String>,
    /// Absolute address (`0x...`) to hook when the symbol is not resolvable.
    pub address: Option<String>,
    /// Trace or interception behaviour.
    pub mode: FridaMode,
}

impl FridaRequest {
    /// Trace a symbol by name.
    pub fn trace(function: impl Into<String>) -> Self {
        FridaRequest {
            module: None,
            function: Some(function.into()),
            address: None,
            mode: FridaMode::Trace,
        }
    }

    /// Intercept a symbol by name.
    pub fn intercept(function: impl Into<String>) -> Self {
        FridaRequest {
            module: None,
            function: Some(function.into()),
            address: None,
            mode: FridaMode::Intercept,
        }
    }

    /// Hook a known absolute address.
    pub fn at_address(address: impl Into<String>, mode: FridaMode) -> Self {
        FridaRequest {
            module: None,
            function: None,
            address: Some(address.into()),
            mode,
        }
    }

    /// Restrict symbol lookup to one module.
    pub fn with_module(mut self, module: impl Into<String>) -> Self {
        self.module = Some(module.into());
        self
    }

    /// Generate the Frida JavaScript for this request.
    pub fn script(&self) -> Result<String, ReError> {
        script_for(self)
    }
}

/// Captured output from a Frida or rizin invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicOutput {
    /// `frida` or `rizin`.
    pub backend: String,
    /// Program path followed by the exact argument vector executed.
    pub command: Vec<String>,
    /// Bounded stdout text.
    pub stdout: String,
    /// Bounded stderr text.
    pub stderr: String,
    /// Exit code when the process terminated normally.
    pub exit_code: Option<i32>,
    /// True when the deadline expired and the child was killed.
    pub timed_out: bool,
    /// True when output exceeded the capture cap.
    pub truncated: bool,
    /// Wall-clock milliseconds.
    pub elapsed_ms: u64,
}

impl DynamicOutput {
    /// True when the process exited 0 without hitting its deadline.
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

/// Generate real Frida JavaScript that resolves and attaches to the requested
/// function and emits structured `enter` / `leave` events.
pub fn script_for(request: &FridaRequest) -> Result<String, ReError> {
    let function = request
        .function
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let address = request
        .address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if function.is_none() && address.is_none() {
        return Err(ReError::InvalidArgument(
            "FridaRequest needs a function name or an absolute address".to_string(),
        ));
    }
    if let Some(name) = function {
        validate_frida_token("function", name, 512, false)?;
    }
    if let Some(module) = request.module.as_deref() {
        let module = module.trim();
        if module.is_empty() {
            return Err(ReError::InvalidArgument(
                "FridaRequest module is empty".to_string(),
            ));
        }
        validate_frida_token("module", module, 256, false)?;
    }
    if let Some(value) = address {
        let hex = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .ok_or_else(|| {
                ReError::InvalidArgument(format!(
                    "Frida address `{value}` must be written with a 0x prefix"
                ))
            })?;
        if hex.is_empty()
            || hex.len() > 16
            || !hex.chars().all(|character| character.is_ascii_hexdigit())
        {
            return Err(ReError::InvalidArgument(format!(
                "Frida address `{value}` is not a valid 64-bit hexadecimal address"
            )));
        }
    }
    let module_json = json_string(request.module.as_deref().map(str::trim))?;
    let function_json = json_string(function)?;
    let address_json = json_string(address)?;
    let mode = match request.mode {
        FridaMode::Trace => "trace",
        FridaMode::Intercept => "intercept",
    };

    let script = format!(
        "'use strict';\n\
// QAT qat-re DynamicBridge hook (mode: {mode}).\n\
// Generated locally; pins are not embedded. Attach with `frida -l qat-script.js`.\n\
const QAT_REQUEST = {{ mode: {mode_json}, module: {module_json}, function: {function_json}, address: {address_json} }};\n\
\n\
function qatResolve() {{\n\
    if (QAT_REQUEST.address !== null) {{\n\
        return ptr(QAT_REQUEST.address);\n\
    }}\n\
    let resolved = Module.findExportByName(QAT_REQUEST.module, QAT_REQUEST.function);\n\
    if (resolved === null) {{\n\
        try {{\n\
            const symbol = DebugSymbol.fromName(QAT_REQUEST.function);\n\
            if (symbol !== null && symbol.address !== null) {{\n\
                resolved = symbol.address;\n\
            }}\n\
        }} catch (error) {{\n\
            resolved = null;\n\
        }}\n\
    }}\n\
    if (resolved === null && QAT_REQUEST.module !== null) {{\n\
        try {{\n\
            const module = Process.findModuleByName(QAT_REQUEST.module);\n\
            if (module !== null) {{\n\
                resolved = module.findExportByName(QAT_REQUEST.function);\n\
            }}\n\
        }} catch (error) {{\n\
            resolved = null;\n\
        }}\n\
    }}\n\
    return resolved;\n\
}}\n\
\n\
const qatTarget = qatResolve();\n\
if (qatTarget === null) {{\n\
    send({{ qat: 're.frida', event: 'unresolved', request: QAT_REQUEST, pid: Process.id }});\n\
    console.log('[qat-re] target unresolved: ' + JSON.stringify(QAT_REQUEST));\n\
}} else {{\n\
    send({{ qat: 're.frida', event: 'attached', target: qatTarget.toString(), request: QAT_REQUEST, pid: Process.id }});\n\
    console.log('[qat-re] attached to ' + qatTarget.toString() + ' (mode ' + QAT_REQUEST.mode + ')');\n\
    Interceptor.attach(qatTarget, {{\n\
        onEnter(args) {{\n\
            const qatArgs = [];\n\
            for (let index = 0; index < 8; index++) {{\n\
                try {{ qatArgs.push(args[index].toString()); }} catch (error) {{ qatArgs.push('unreadable'); }}\n\
            }}\n\
            const event = {{ qat: 're.frida', event: 'enter', mode: QAT_REQUEST.mode, target: qatTarget.toString(), args: qatArgs, thread: Process.getCurrentThreadId(), ts: Date.now() }};\n\
            send(event);\n\
            console.log('[qat-re] enter ' + JSON.stringify(event));\n\
        }},\n\
        onLeave(retval) {{\n\
            let value = 'unreadable';\n\
            try {{ value = retval.toString(); }} catch (error) {{ value = 'unreadable'; }}\n\
            const event = {{ qat: 're.frida', event: 'leave', mode: QAT_REQUEST.mode, target: qatTarget.toString(), retval: value, thread: Process.getCurrentThreadId(), ts: Date.now() }};\n\
            send(event);\n\
            console.log('[qat-re] leave ' + JSON.stringify(event));\n\
        }}\n\
    }});\n\
}}\n",
        mode = mode,
        mode_json = serde_json::to_string(mode).map_err(ReError::Json)?,
        module_json = module_json,
        function_json = function_json,
        address_json = address_json,
    );
    Ok(script)
}

/// Scope-gated dynamic instrumentation bridge.
#[derive(Clone)]
pub struct DynamicBridge {
    runtime: Arc<QatRuntime>,
}

impl DynamicBridge {
    /// Bind the bridge to a QAT runtime (scope, ledger, bus, data dir).
    pub fn new(runtime: Arc<QatRuntime>) -> Self {
        DynamicBridge { runtime }
    }

    /// The runtime whose scope engine gates every active call.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Generate a Frida script (no runtime access needed).
    pub fn script_for(request: &FridaRequest) -> Result<String, ReError> {
        script_for(request)
    }

    /// Attach Frida to a process id or spawn a binary path with `script`.
    ///
    /// Scope: `instrument` on `ScopeTarget::Process(<name>)`, where `<name>` is
    /// the numeric pid for a pid target or the executable file name for a path.
    pub fn run_frida(
        &self,
        pid_or_path: &str,
        script: &str,
        timeout: Duration,
    ) -> Result<DynamicOutput, ReError> {
        let target = pid_or_path.trim();
        if target.is_empty() {
            return Err(ReError::InvalidArgument(
                "run_frida needs a pid or an executable path".to_string(),
            ));
        }
        let numeric = target.chars().all(|character| character.is_ascii_digit())
            && target.parse::<u32>().is_ok();
        let (process_name, mut target_args, spawn_path): (String, Vec<String>, Option<PathBuf>) =
            if numeric {
                (
                    target.to_string(),
                    vec!["-p".to_string(), target.to_string()],
                    None,
                )
            } else {
                let absolute = process::validate_input_file(Path::new(target))?;
                let file_name = absolute
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .filter(|name| !name.is_empty())
                    .ok_or_else(|| {
                        ReError::InvalidArgument(format!("`{target}` has no executable file name"))
                    })?;
                (
                    file_name,
                    vec!["-f".to_string(), absolute.to_string_lossy().into_owned()],
                    Some(absolute),
                )
            };

        // Scope check comes before tool discovery or file writes.
        self.runtime
            .authorize("instrument", ScopeTarget::Process(process_name.clone()))?;

        if script.trim().is_empty() {
            return Err(ReError::InvalidArgument(
                "run_frida needs a non-empty JavaScript script".to_string(),
            ));
        }
        if script.len() > MAX_FRIDA_SCRIPT_BYTES {
            return Err(ReError::InvalidArgument(format!(
                "Frida script is {} bytes; the limit is {MAX_FRIDA_SCRIPT_BYTES}",
                script.len()
            )));
        }
        if script.contains('\0') {
            return Err(ReError::InvalidArgument(
                "Frida script contains a NUL byte".to_string(),
            ));
        }

        let program = locate_tool(Tool::Frida).ok_or_else(|| ReError::ToolUnavailable {
            tool: "frida".to_string(),
            hint: Tool::Frida.install_hint().to_string(),
        })?;

        let scripts_dir = self.runtime.data_dir.join("re").join("scripts");
        std::fs::create_dir_all(&scripts_dir)?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let script_path = scripts_dir.join(format!("qat-frida-{}-{nonce}.js", std::process::id()));
        std::fs::write(&script_path, script.as_bytes())?;

        target_args.push("-l".to_string());
        target_args.push(script_path.to_string_lossy().into_owned());
        target_args.push("--no-pause".to_string());

        let os_args: Vec<std::ffi::OsString> =
            target_args.iter().map(std::ffi::OsString::from).collect();
        let cwd = spawn_path
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_path_buf);
        let result = process::run_bounded(
            "frida",
            &program,
            &os_args,
            cwd.as_deref(),
            timeout,
            DEFAULT_MAX_OUTPUT_BYTES,
        );
        let _ = std::fs::remove_file(&script_path);
        let output = result?;

        let mut command = vec![program.to_string_lossy().into_owned()];
        command.extend(target_args);
        Ok(DynamicOutput {
            backend: "frida".to_string(),
            command,
            stdout: output.stdout_lossy(),
            stderr: output.stderr_lossy(),
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            truncated: output.truncated,
            elapsed_ms: output.elapsed_ms,
        })
    }

    /// Run rizin in quiescent mode with allowlisted commands.
    ///
    /// Scope: `instrument` on `ScopeTarget::Process(<file name>)`.
    pub fn run_rizin(
        &self,
        path: &Path,
        commands: &[String],
        timeout: Duration,
    ) -> Result<DynamicOutput, ReError> {
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                ReError::InvalidArgument(format!("`{}` has no file name", path.display()))
            })?;

        // Scope check comes before validation of the command list or tool lookup
        // so a denied caller learns nothing about installed tooling.
        self.runtime
            .authorize("instrument", ScopeTarget::Process(file_name))?;
        validate_rizin_commands(commands)?;
        let program = locate_tool(Tool::Rizin).ok_or_else(|| ReError::ToolUnavailable {
            tool: "rizin".to_string(),
            hint: Tool::Rizin.install_hint().to_string(),
        })?;
        let absolute = process::validate_input_file(path)?;
        let mut argv: Vec<String> = vec![
            "-q".to_string(),
            "-e".to_string(),
            "scr.color=false".to_string(),
        ];
        for command in commands {
            argv.push("-c".to_string());
            argv.push(command.clone());
        }
        argv.push(absolute.to_string_lossy().into_owned());
        let os_args: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
        let output = process::run_bounded(
            "rizin",
            &program,
            &os_args,
            None,
            timeout,
            DEFAULT_MAX_OUTPUT_BYTES,
        )?;
        let mut command = vec![program.to_string_lossy().into_owned()];
        command.extend(argv);
        Ok(DynamicOutput {
            backend: "rizin".to_string(),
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

fn json_string(value: Option<&str>) -> Result<String, ReError> {
    match value {
        Some(text) => serde_json::to_string(text).map_err(ReError::Json),
        None => Ok("null".to_string()),
    }
}

fn validate_frida_token(
    kind: &str,
    value: &str,
    max_len: usize,
    allow_space: bool,
) -> Result<(), ReError> {
    if value.is_empty() || value.len() > max_len {
        return Err(ReError::InvalidArgument(format!(
            "Frida {kind} must be 1..={max_len} bytes"
        )));
    }
    if value.chars().any(|character| {
        character.is_control()
            || matches!(character, '"' | '\'' | '`' | '\\' | '\0')
            || (!allow_space && character.is_whitespace())
    }) {
        return Err(ReError::InvalidArgument(format!(
            "Frida {kind} `{}` contains characters that cannot be used in a symbol or module name",
            crate::util::excerpt(value, 80)
        )));
    }
    Ok(())
}
