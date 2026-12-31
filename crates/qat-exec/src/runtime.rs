//! The WebAssembly execution kernel.
//!
//! A run compiles one core Wasm module and executes it in a fresh Wasmtime
//! store. The WASI preview1 context is built empty:
//!
//! * no preopened directories,
//! * no inherited environment,
//! * no arguments,
//! * stdin closed, stdout/stderr discard sinks (not the host streams),
//! * TCP, UDP and DNS explicitly disabled.
//!
//! The only non-WASI imports are `qat:cap.constant` and `qat:cap.now`; both
//! call [`CapabilityGate::authorize`] before producing a value. Denials are
//! returned to the guest as negative codes and recorded in the report.
//!
//! Defense in depth for the guest: fuel metering, an epoch-deadline watchdog,
//! and store limits on memory, tables and instance counts.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wasmtime::{
    Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
};
use wasmtime_wasi::preview1::{self, WasiP1Ctx};
use wasmtime_wasi::{WasiCtxBuilder, WasiCtxView, WasiView};

use crate::cert::{module_sha256_hex, parse_verifying_key_hex};
use crate::error::ExecError;
use crate::gate::{CapabilityGate, DenyCode};

/// Value returned by the gated `constant` capability (`0x5154`, "QT").
pub const CAP_CONSTANT: i32 = 0x5154;
/// Capability action name authorized for `qat:cap.constant`.
pub const ACTION_CONSTANT: &str = "constant";
/// Capability action name authorized for `qat:cap.now`.
pub const ACTION_NOW: &str = "now";

/// Maximum number of capability events kept in [`ExecReport::capabilities`].
/// Beyond this the host still enforces/returns the decision but stops
/// appending evidence. This is a reporting cap, not a security boundary.
pub const MAX_CAPABILITY_EVENTS: usize = 1024;

/// Resource limits applied to one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecLimits {
    /// Wasmtime fuel granted to instantiation plus the guest call (must be > 0).
    pub fuel: u64,
    /// Wall-clock epoch-deadline timeout in milliseconds (must be > 0).
    pub wall_timeout_ms: u64,
    /// Maximum linear memory size in bytes (must be >= 1 MiB).
    pub max_memory_bytes: usize,
    /// Maximum table elements.
    pub max_table_elements: usize,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            fuel: 50_000_000,
            wall_timeout_ms: 5_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_table_elements: 100_000,
        }
    }
}

impl ExecLimits {
    /// Reject limits that would silently disable a sandbox layer.
    pub fn validate(&self) -> Result<(), ExecError> {
        if self.fuel == 0 {
            return Err(ExecError::InvalidArgument(
                "fuel limit must be greater than zero".to_string(),
            ));
        }
        if self.wall_timeout_ms == 0 {
            return Err(ExecError::InvalidArgument(
                "wall timeout must be greater than zero".to_string(),
            ));
        }
        if self.max_memory_bytes < 1024 * 1024 {
            return Err(ExecError::InvalidArgument(
                "memory limit must be at least 1 MiB".to_string(),
            ));
        }
        if self.max_table_elements == 0 {
            return Err(ExecError::InvalidArgument(
                "table element limit must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// How the guest finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunOutcome {
    /// The guest exported `run() -> i64` and returned this value.
    Return {
        /// The value returned by the guest's `run` export.
        result: i64,
    },
    /// The guest exported `_start() -> ()`; `code` is 0, or the value passed
    /// to WASI `proc_exit`.
    Exit {
        /// WASI exit code reported by the guest (0..126).
        code: i32,
    },
}

/// One gated capability invocation, allowed or denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEvent {
    /// Capability action name, e.g. `constant` or `now`.
    pub action: String,
    /// Integer argument bound into the request hash (0 for no-arg actions).
    pub arg: i64,
    /// Whether the gate authorized the call.
    pub allowed: bool,
    /// The denial code when `allowed` is false (serialized as snake_case).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_code: Option<DenyCode>,
    /// The exact value returned to the guest (capability value, or the
    /// negative denial code).
    pub returned: i64,
}

/// Result of one completed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecReport {
    /// Lowercase hex SHA-256 of the module bytes.
    pub module_sha256: String,
    /// Gate-level certificate state: `"valid"`, `"missing_cert"`,
    /// `"invalid_cert"`, `"untrusted_issuer"`, `"bad_signature"`,
    /// `"not_yet_valid"` or `"expired"`.
    pub certificate: String,
    /// Guest outcome (return value or WASI exit code).
    pub outcome: RunOutcome,
    /// Fuel consumed by instantiation plus the guest call.
    pub fuel_consumed: u64,
    /// Wall-clock duration of the run, microseconds.
    pub elapsed_us: u64,
    /// Gated capability calls in invocation order (capped at
    /// [`MAX_CAPABILITY_EVENTS`]).
    pub capabilities: Vec<CapabilityEvent>,
}

struct ExecState {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
    gate: CapabilityGate,
    now_us: i64,
    capabilities: Vec<CapabilityEvent>,
}

impl WasiView for ExecState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        self.wasi.ctx()
    }
}

/// Current Unix time in microseconds (saturating to 0 before the epoch).
pub fn now_unix_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_micros() as i64)
        .unwrap_or(0)
}

/// Run one module with the current host clock as the run-start timestamp.
///
/// `cert` is the raw certificate file content; `trusted_issuer_hex` is the
/// pinned Ed25519 issuer public key (64 hex characters). With no issuer key,
/// every gated capability is denied with [`DenyCode::UntrustedIssuer`].
pub fn execute(
    module_bytes: &[u8],
    cert: Option<&[u8]>,
    trusted_issuer_hex: Option<&str>,
    limits: &ExecLimits,
) -> Result<ExecReport, ExecError> {
    execute_at(
        module_bytes,
        cert,
        trusted_issuer_hex,
        now_unix_us(),
        limits,
    )
}

/// Run one module with an explicit run-start timestamp (Unix microseconds).
///
/// Deterministic entry point for tests: certificate validity is checked
/// against `now_us` for every gated call, and `qat:cap.now` returns
/// `now_us / 1_000_000` seconds.
///
/// The module may be binary Wasm or WAT text (Wasmtime's `wat` feature is
/// enabled). It must export either `_start() -> ()` (WASI command) or
/// `run() -> i64` (qat-exec tool ABI); `_start` takes precedence.
pub fn execute_at(
    module_bytes: &[u8],
    cert: Option<&[u8]>,
    trusted_issuer_hex: Option<&str>,
    now_us: i64,
    limits: &ExecLimits,
) -> Result<ExecReport, ExecError> {
    limits.validate()?;
    let module_sha256 = module_sha256_hex(module_bytes);
    let trusted_issuer = match trusted_issuer_hex {
        Some(text) => Some(parse_verifying_key_hex(text)?),
        None => None,
    };
    let gate = CapabilityGate::new(trusted_issuer, cert, module_sha256.clone(), now_us);
    let certificate_state = gate.certificate_state().to_string();

    let mut config = Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.wasm_backtrace(false);
    let engine = Engine::new(&config)?;
    let module = Module::new(&engine, module_bytes)?;

    let mut linker: Linker<ExecState> = Linker::new(&engine);
    preview1::add_to_linker_sync(&mut linker, |state: &mut ExecState| &mut state.wasi)?;
    install_capability_imports(&mut linker)?;

    // WASI defaults are already empty: no args, no env, no preopens, stdin
    // closed, stdout/stderr discard sinks. Sockets are disabled explicitly.
    let mut wasi_builder = WasiCtxBuilder::new();
    wasi_builder
        .allow_tcp(false)
        .allow_udp(false)
        .allow_ip_name_lookup(false);
    let wasi = wasi_builder.build_p1();

    let store_limits = StoreLimitsBuilder::new()
        .memory_size(limits.max_memory_bytes)
        .table_elements(limits.max_table_elements)
        .instances(16)
        .tables(16)
        .memories(4)
        .build();
    let mut store = Store::new(
        &engine,
        ExecState {
            wasi,
            limits: store_limits,
            gate,
            now_us,
            capabilities: Vec::new(),
        },
    );
    store.limiter(|state| &mut state.limits);
    store.set_fuel(limits.fuel)?;
    store.set_epoch_deadline(1);

    let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
    let watchdog_engine = engine.clone();
    let timeout = Duration::from_millis(limits.wall_timeout_ms);
    let watchdog = std::thread::Builder::new()
        .name("qat-exec-epoch-watchdog".to_string())
        .spawn(move || {
            if matches!(
                cancel_rx.recv_timeout(timeout),
                Err(RecvTimeoutError::Timeout)
            ) {
                watchdog_engine.increment_epoch();
            }
        })?;

    let started = Instant::now();
    let outcome = (|| -> Result<RunOutcome, ExecError> {
        let instance = linker.instantiate(&mut store, &module)?;
        if let Some(func) = instance.get_func(&mut store, "_start") {
            let entry = func.typed::<(), ()>(&store).map_err(|error| {
                ExecError::InvalidArgument(format!(
                    "`_start` export has the wrong signature (expected () -> ()): {error}"
                ))
            })?;
            return match entry.call(&mut store, ()) {
                Ok(()) => Ok(RunOutcome::Exit { code: 0 }),
                Err(error) => match i32_exit(&error) {
                    Some(code) => Ok(RunOutcome::Exit { code }),
                    None => Err(ExecError::Wasm(error)),
                },
            };
        }
        if let Some(func) = instance.get_func(&mut store, "run") {
            let entry = func.typed::<(), i64>(&store).map_err(|error| {
                ExecError::InvalidArgument(format!(
                    "`run` export has the wrong signature (expected () -> i64): {error}"
                ))
            })?;
            return entry
                .call(&mut store, ())
                .map(|result| RunOutcome::Return { result })
                .map_err(ExecError::Wasm);
        }
        Err(ExecError::MissingEntryPoint)
    })();
    let elapsed = started.elapsed();
    let _ = cancel_tx.send(());
    let _ = watchdog.join();

    let remaining = store.get_fuel().unwrap_or(0);
    let fuel_consumed = limits.fuel.saturating_sub(remaining);
    let capabilities = std::mem::take(&mut store.data_mut().capabilities);

    match outcome {
        Ok(outcome) => Ok(ExecReport {
            module_sha256,
            certificate: certificate_state,
            outcome,
            fuel_consumed,
            elapsed_us: elapsed.as_micros() as u64,
            capabilities,
        }),
        Err(ExecError::Wasm(error)) => Err(classify_wasm_error(error, fuel_consumed, elapsed)),
        Err(other) => Err(other),
    }
}

fn install_capability_imports(linker: &mut Linker<ExecState>) -> Result<(), ExecError> {
    linker.func_wrap(
        "qat:cap",
        "constant",
        |mut caller: Caller<'_, ExecState>| -> i32 {
            host_capability(&mut caller, ACTION_CONSTANT, 0, |_| CAP_CONSTANT as i64) as i32
        },
    )?;
    linker.func_wrap(
        "qat:cap",
        "now",
        |mut caller: Caller<'_, ExecState>| -> i64 {
            host_capability(&mut caller, ACTION_NOW, 0, |state| {
                state.now_us.div_euclid(1_000_000)
            })
        },
    )?;
    Ok(())
}

/// Gate one host capability call, produce its value only after authorization,
/// record the event, and return the value (or negative denial code) to the guest.
fn host_capability(
    caller: &mut Caller<'_, ExecState>,
    action: &str,
    arg: i64,
    value: impl FnOnce(&ExecState) -> i64,
) -> i64 {
    let verdict = caller.data().gate.authorize(action, arg);
    let (allowed, deny_code, returned) = match verdict {
        Ok(()) => (true, None, value(caller.data())),
        Err(code) => (false, Some(code), code.as_i32() as i64),
    };
    let state = caller.data_mut();
    if state.capabilities.len() < MAX_CAPABILITY_EVENTS {
        state.capabilities.push(CapabilityEvent {
            action: action.to_string(),
            arg,
            allowed,
            deny_code,
            returned,
        });
    }
    returned
}

fn i32_exit(error: &wasmtime::Error) -> Option<i32> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<wasmtime_wasi::I32Exit>())
        .map(|exit| exit.0)
}

fn classify_wasm_error(error: wasmtime::Error, fuel_consumed: u64, elapsed: Duration) -> ExecError {
    match error.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => ExecError::Limit(format!(
            "fuel exhausted after consuming {fuel_consumed} units"
        )),
        Some(Trap::Interrupt) => ExecError::Limit(format!(
            "wall-clock timeout after {} ms (epoch interruption)",
            elapsed.as_millis()
        )),
        Some(trap) => ExecError::Trap(format!("{trap:?}")),
        None => ExecError::Wasm(error),
    }
}
