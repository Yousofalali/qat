//! Host-side Wasmtime runner for the `qat:immunity/filter` component.
//!
//! The guest is built with `cargo build --target wasm32-wasip2 --release` from
//! `crates/qat-immunity/guest` (a standalone workspace, `#![no_std]`, zero
//! imports). Wasmtime compiles the component once; every evaluation uses a
//! fresh `Store` with a fuel budget and an empty linker. There is no WASI
//! context, no filesystem, no clock and no network available to the guest.
//!
//! The identical detection algorithm lives in `qat-immunity-core` and is
//! compiled into both the host and the guest. [`verify_with_wasm`] runs the
//! full mutation + benign corpus through both and refuses to report agreement
//! unless every verdict matches.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use qat_immunity_core::{benign_controls, derive_rule, evaluate, generate_mutations, Family};
use serde::{Deserialize, Serialize};
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store};

wasmtime::component::bindgen!({
    path: "wit/filter.wit",
    world: "filter",
});

/// Fuel granted to each guest evaluation.
pub const DEFAULT_FUEL: u64 = 100_000_000;
/// Maximum input bytes accepted by the host before dispatching to the guest.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;

/// One guest verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmVerdict {
    /// True when the guest output starts with `BLOCK`.
    pub blocked: bool,
    /// Raw guest output (`BLOCK:<reason>` or `ALLOW`).
    pub output: String,
}

/// A compiled wasm32-wasip2 filter component plus its provenance.
pub struct WasmFilter {
    engine: Engine,
    component: Component,
    wasm_blake3: String,
    wasm_bytes: usize,
}

impl WasmFilter {
    /// Read, hash and compile a guest component.
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading wasm filter guest {}", path.display()))?;
        Self::from_bytes(&bytes).with_context(|| format!("compiling {}", path.display()))
    }

    /// Compile a guest component from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.wasm_component_model(true);
        config.wasm_backtrace(false);
        let engine = Engine::new(&config).context("creating wasmtime engine")?;
        let component = Component::new(&engine, bytes).context("compiling wasm component")?;
        Ok(Self {
            engine,
            component,
            wasm_blake3: blake3::hash(bytes).to_hex().to_string(),
            wasm_bytes: bytes.len(),
        })
    }

    /// BLAKE3 of the compiled wasm bytes.
    pub fn wasm_blake3(&self) -> &str {
        &self.wasm_blake3
    }

    /// Size of the wasm bytes.
    pub fn wasm_bytes(&self) -> usize {
        self.wasm_bytes
    }

    /// Evaluate `input` under the wire-encoded rule in a fresh, fuel-limited
    /// store. The linker is empty: any guest import is a hard error.
    pub fn evaluate(&self, input: &str, rule: &str) -> Result<WasmVerdict> {
        if input.len() > MAX_INPUT_BYTES {
            bail!(
                "input is {} bytes, host limit is {} bytes",
                input.len(),
                MAX_INPUT_BYTES
            );
        }
        let mut store = Store::new(&self.engine, ());
        store.set_fuel(DEFAULT_FUEL)?;
        let linker: Linker<()> = Linker::new(&self.engine);
        let bindings = Filter::instantiate(&mut store, &self.component, &linker)
            .context("instantiating qat:immunity/filter")?;
        let output = bindings
            .call_evaluate(&mut store, input, rule)
            .map_err(|error| anyhow!("guest evaluate trapped: {error}"))?;
        let blocked = if output.starts_with("BLOCK") {
            true
        } else if output == "ALLOW" {
            false
        } else {
            bail!("unexpected guest output: {output:?}");
        };
        Ok(WasmVerdict { blocked, output })
    }
}

/// Evidence from running the full corpus through host and guest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WasmEvidence {
    /// Path of the wasm file that was executed (as passed to the verifier).
    pub wasm_path: String,
    /// BLAKE3 of the wasm bytes.
    pub wasm_blake3: String,
    /// Size of the wasm bytes.
    pub wasm_bytes: usize,
    /// Engine used (`wasmtime`, component model, fuel metering).
    pub engine: String,
    /// Rule family.
    pub family: String,
    /// Seed.
    pub seed: String,
    /// Wire rule string handed to the guest.
    pub rule_wire: String,
    /// Number of mutations evaluated by the guest.
    pub mutations_checked: usize,
    /// Number of mutations the guest returned BLOCK for.
    pub mutations_blocked: usize,
    /// Number of benign controls evaluated by the guest.
    pub benign_checked: usize,
    /// Number of benign controls the guest returned ALLOW for.
    pub benign_allowed: usize,
    /// True only when every host verdict equals the guest verdict.
    pub host_agreement: bool,
}

/// Run the full mutation + benign corpus through the host implementation and
/// the wasm guest, requiring every mutation to be blocked, every benign
/// control to be allowed and host/guest verdicts to agree exactly.
pub fn verify_with_wasm(wasm_path: &Path, family: Family, seed: u64) -> Result<WasmEvidence> {
    let filter = WasmFilter::from_file(wasm_path)
        .with_context(|| format!("loading wasm filter guest {}", wasm_path.display()))?;
    let rule = derive_rule(family, seed);
    let wire = rule.encode();
    let mutations = generate_mutations(family, seed);
    let benign = benign_controls(family);

    let mut mutations_checked = 0usize;
    let mut mutations_blocked = 0usize;
    for candidate in &mutations {
        let host = evaluate(&rule, candidate);
        let guest = filter.evaluate(candidate, &wire)?;
        mutations_checked += 1;
        if !host.blocked {
            bail!(
                "host rule '{}' did not block mutation {:?}",
                rule.id(),
                candidate
            );
        }
        if !guest.blocked {
            bail!(
                "wasm guest returned {:?} for mutation {:?} that the host blocks",
                guest.output,
                candidate
            );
        }
        if host.blocked != guest.blocked {
            bail!(
                "host/wasm verdict mismatch for mutation {:?}: host={} guest={}",
                candidate,
                host.blocked,
                guest.output
            );
        }
        mutations_blocked += 1;
    }

    let mut benign_allowed = 0usize;
    for candidate in benign {
        let host = evaluate(&rule, candidate);
        let guest = filter.evaluate(candidate, &wire)?;
        if host.blocked || guest.blocked {
            bail!(
                "benign control {:?} was blocked (host={}, guest={})",
                candidate,
                host.blocked,
                guest.output
            );
        }
        benign_allowed += 1;
    }

    Ok(WasmEvidence {
        wasm_path: wasm_path.display().to_string(),
        wasm_blake3: filter.wasm_blake3().to_string(),
        wasm_bytes: filter.wasm_bytes(),
        engine: "wasmtime (component model, fuel-metered, empty linker)".to_string(),
        family: family.as_str().to_string(),
        seed: format!("0x{seed:016x}"),
        rule_wire: wire,
        mutations_checked,
        mutations_blocked,
        benign_checked: benign.len(),
        benign_allowed,
        host_agreement: true,
    })
}

/// Candidate locations for the prebuilt guest component, in priority order.
pub fn guest_wasm_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(value) = std::env::var("QAT_IMMUNITY_GUEST_WASM") {
        if !value.trim().is_empty() {
            out.push(PathBuf::from(value));
        }
    }
    // A Windows zip or install puts the guest next to qat-immunity.exe.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("qat-immunity-filter.wasm"));
            out.push(dir.join("qat_immunity_guest.wasm"));
        }
    }
    out.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("guest/target/wasm32-wasip2/release/qat_immunity_guest.wasm"),
    );
    out.push(PathBuf::from("dist/qat-immunity-filter.wasm"));
    out.push(PathBuf::from(
        "crates/qat-immunity/guest/target/wasm32-wasip2/release/qat_immunity_guest.wasm",
    ));
    out
}

/// First existing guest component in [`guest_wasm_candidates`].
pub fn default_guest_wasm() -> Option<PathBuf> {
    guest_wasm_candidates()
        .into_iter()
        .find(|candidate| candidate.is_file())
}

/// Copy a verified guest component to `<out_dir>/qat-immunity-filter.wasm` so
/// the distribution is self-contained. Returns the destination path.
pub fn stage_guest_wasm(source: &Path, out_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("creating output directory {}", out_dir.display()))?;
    let destination = out_dir.join("qat-immunity-filter.wasm");
    if source != destination {
        std::fs::copy(source, &destination).with_context(|| {
            format!(
                "copying wasm guest {} to {}",
                source.display(),
                destination.display()
            )
        })?;
    }
    Ok(destination)
}
