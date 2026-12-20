//! Deterministic Wasm component sandbox.
//!
//! Every tool is compiled from `qat:tool/tool` WIT and exports exactly
//! `run: func(input: string) -> string`. The guest imports nothing (the
//! template is `#![no_std]`), so the linker is deliberately empty: there is no
//! WASI context, no filesystem, no network, no clock, no environment.
//!
//! Defense in depth for a hostile or buggy generated guest:
//!
//! * **fuel** — deterministic instruction budget enforced by Wasmtime
//!   (`Config::consume_fuel`); exhaustion is a sandbox violation.
//! * **epoch deadline** — a watchdog thread bumps the engine epoch after
//!   `wall_timeout_ms`, which interrupts an infinite loop even if fuel were
//!   misconfigured (`Trap::Interrupt`).
//! * **store limits** — caps linear memory, tables and instance counts.
//! * **input / output caps** — checked in the host before and after the call.
//! * **trap isolation** — every call uses a fresh `Store` and fresh instance;
//!   a trap can never poison a later invocation.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder, Trap};

use crate::abi;
use crate::error::RsiError;

/// Resource limits applied to every tool invocation and sandbox test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Wasmtime fuel granted per invocation (must be > 0).
    pub fuel: u64,
    /// Maximum input string size in bytes.
    pub max_input_bytes: usize,
    /// Maximum output string size in bytes.
    pub max_output_bytes: usize,
    /// Maximum linear memory size in bytes (store limiter).
    pub max_memory_bytes: usize,
    /// Maximum table elements (store limiter).
    pub max_table_elements: usize,
    /// Wall-clock epoch timeout in milliseconds (must be > 0).
    pub wall_timeout_ms: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            fuel: 250_000_000,
            max_input_bytes: 128 * 1024,
            max_output_bytes: 8 * 1024 * 1024,
            max_memory_bytes: 64 * 1024 * 1024,
            max_table_elements: 100_000,
            wall_timeout_ms: 5_000,
        }
    }
}

impl SandboxConfig {
    /// Reject limits that would silently disable a sandbox layer.
    pub fn validate(&self) -> Result<(), RsiError> {
        if self.fuel == 0 {
            return Err(RsiError::Sandbox(
                "fuel limit must be greater than zero".to_string(),
            ));
        }
        if self.wall_timeout_ms == 0 {
            return Err(RsiError::Sandbox(
                "wall timeout must be greater than zero".to_string(),
            ));
        }
        if self.max_input_bytes == 0 || self.max_output_bytes == 0 {
            return Err(RsiError::Sandbox(
                "input and output limits must be greater than zero".to_string(),
            ));
        }
        if self.max_memory_bytes < 1024 * 1024 {
            return Err(RsiError::Sandbox(
                "memory limit must be at least 1 MiB to fit the guest heap".to_string(),
            ));
        }
        if self.max_table_elements == 0 {
            return Err(RsiError::Sandbox(
                "table element limit must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// Store data: only the Wasmtime [`StoreLimits`] handle.
struct ToolStore {
    limits: StoreLimits,
}

/// Result of one sandboxed invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationReport {
    /// The value returned by the guest's `run` export.
    pub output: String,
    /// Fuel budget granted to this call.
    pub fuel_limit: u64,
    /// Fuel consumed by instantiation and the call.
    pub fuel_consumed: u64,
    /// Fuel left when the call returned.
    pub fuel_remaining: u64,
    /// Wall-clock duration of instantiation plus the call, microseconds.
    pub elapsed_us: u64,
    /// Input size in bytes.
    pub input_bytes: usize,
    /// Output size in bytes.
    pub output_bytes: usize,
}

/// An `Engine` configured for deterministic, interruptible component calls.
///
/// The runtime is cheap to share: compilation happens once at mount time and
/// each invocation creates a fresh instance with fresh limits.
pub struct WasmToolRuntime {
    engine: Engine,
    config: SandboxConfig,
}

impl WasmToolRuntime {
    /// Build an engine with fuel metering and epoch interruption enabled.
    pub fn new(config: SandboxConfig) -> Result<Self, RsiError> {
        config.validate()?;
        let mut engine_config = Config::new();
        engine_config.consume_fuel(true);
        engine_config.epoch_interruption(true);
        engine_config.wasm_component_model(true);
        engine_config.wasm_backtrace(false);
        let engine = Engine::new(&engine_config)?;
        Ok(Self { engine, config })
    }

    /// The underlying Wasmtime engine.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// The sandbox limits used by [`WasmToolRuntime::invoke`].
    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// Validate and compile a component once, at mount time.
    ///
    /// A component that imports anything (WASI included) is rejected by
    /// instantiation later because the host linker is empty; compilation here
    /// also rejects malformed binaries and unexpected export signatures.
    pub fn compile(&self, wasm: &[u8]) -> Result<Component, RsiError> {
        Component::new(&self.engine, wasm).map_err(RsiError::Component)
    }

    /// Invoke a compiled component with the runtime's configured limits.
    pub fn invoke(&self, component: &Component, input: &str) -> Result<InvocationReport, RsiError> {
        self.invoke_with_config(component, input, &self.config)
    }

    /// Invoke a compiled component with explicit limits (used by tests and by
    /// custom pipelines that need a stricter budget for a particular tool).
    pub fn invoke_with_config(
        &self,
        component: &Component,
        input: &str,
        config: &SandboxConfig,
    ) -> Result<InvocationReport, RsiError> {
        config.validate()?;
        if input.len() > config.max_input_bytes {
            return Err(RsiError::Sandbox(format!(
                "input is {} bytes, limit is {} bytes",
                input.len(),
                config.max_input_bytes
            )));
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(config.max_memory_bytes)
            .table_elements(config.max_table_elements)
            .instances(16)
            .tables(16)
            .memories(4)
            .build();
        let mut store = Store::new(&self.engine, ToolStore { limits });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(config.fuel)?;
        // One epoch tick beyond the current engine epoch is the wall deadline.
        store.set_epoch_deadline(1);

        let linker: Linker<ToolStore> = Linker::new(&self.engine);
        let engine = self.engine.clone();
        let timeout = Duration::from_millis(config.wall_timeout_ms);
        let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
        let watchdog = std::thread::Builder::new()
            .name("qat-rsi-epoch-watchdog".to_string())
            .spawn(move || {
                if matches!(
                    cancel_rx.recv_timeout(timeout),
                    Err(RecvTimeoutError::Timeout)
                ) {
                    engine.increment_epoch();
                }
            })?;

        let started = Instant::now();
        let outcome = (|| -> Result<String, wasmtime::Error> {
            let bindings = abi::Tool::instantiate(&mut store, component, &linker)?;
            bindings.call_run(&mut store, input)
        })();
        let elapsed = started.elapsed();
        // Releasing the channel wakes a sleeping watchdog immediately; if the
        // timeout already fired, joining waits only for the epoch increment.
        let _ = cancel_tx.send(());
        let _ = watchdog.join();

        let remaining = store.get_fuel().unwrap_or(0);
        let consumed = config.fuel.saturating_sub(remaining);
        match outcome {
            Ok(output) => {
                if output.len() > config.max_output_bytes {
                    return Err(RsiError::Sandbox(format!(
                        "output is {} bytes, limit is {} bytes",
                        output.len(),
                        config.max_output_bytes
                    )));
                }
                Ok(InvocationReport {
                    output_bytes: output.len(),
                    output,
                    fuel_limit: config.fuel,
                    fuel_consumed: consumed,
                    fuel_remaining: remaining,
                    elapsed_us: elapsed.as_micros() as u64,
                    input_bytes: input.len(),
                })
            }
            Err(error) => Err(classify_call_error(error, consumed, elapsed)),
        }
    }
}

/// Map a Wasmtime call error to a typed sandbox / trap error.
fn classify_call_error(error: wasmtime::Error, consumed: u64, elapsed: Duration) -> RsiError {
    match error.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => RsiError::Sandbox(format!(
            "fuel exhausted after consuming {consumed} units (limit reached)"
        )),
        Some(Trap::Interrupt) => RsiError::Sandbox(format!(
            "wall-clock timeout after {} ms (epoch interruption)",
            elapsed.as_millis()
        )),
        Some(trap) => RsiError::Trap(format!("{trap:?}")),
        None => RsiError::Component(error),
    }
}
