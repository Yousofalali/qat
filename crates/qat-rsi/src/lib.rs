//! # qat-rsi — recursive self-improvement for PROJECT QAT
//!
//! `qat-rsi` turns an observed gap into a verified, hot-swappable tool and then
//! into a signed procedural skill:
//!
//! 1. **Synthesis** — [`Synthesizer`] workers (`DeepSeekSynthesizer` via
//!    `HybridRouter::complete`, deterministic [`TemplateSynthesizer`], and
//!    [`AutoSynthesizer`] which prefers the former and honestly reports a
//!    fallback).
//! 2. **Build** — [`ToolBuilder`] materializes the embedded standalone
//!    `rsi-tool-template` project and compiles it with
//!    `cargo build --target wasm32-wasip2 --release --locked`.
//! 3. **Sandbox** — [`WasmToolRuntime`] runs the `qat:tool/tool` WIT component
//!    with fuel, epoch, memory, input and output limits; the guest imports
//!    nothing and the linker is empty.
//! 4. **Hot registry** — [`HotToolRegistry`] compiles, sandbox-tests and then
//!    atomically mounts or hot-swaps the tool by name. Invocations never hold
//!    the registry lock and immediately see the new version.
//! 5. **Skill distillation** — [`SkillDistiller`] turns an [`Episode`] plus the
//!    verified Wasm artifact into an Ed25519-signed `~/.agents/skills/<name>/`
//!    bundle (`SKILL.md`, `tool.wasm`, `source.rs`, `skill.json`, `skill.sig`)
//!    with hash + signature verification and tamper detection.
//! 6. **Integration** — [`RsiEngine`] wires the stages together, records
//!    observed `SkillArtifact` nodes in the shared ledger and publishes
//!    [`TOPIC_TOOL_MOUNTED`] / [`TOPIC_SKILL_DISTILLED`] onto the local bus.
//!
//! ## Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use qat_core_lib::QatRuntime;
//! use qat_rsi::{RsiEngine, RsiEngineConfig, SynthesisRequest, TemplateSynthesizer, ToolOperation};
//!
//! # async fn demo() -> Result<(), qat_rsi::RsiError> {
//! let runtime = Arc::new(QatRuntime::open_default().map_err(|e| qat_rsi::RsiError::InvalidRequest(e.to_string()))?);
//! let engine = RsiEngine::with_config(
//!     runtime,
//!     RsiEngineConfig::new().with_synthesizer(Arc::new(TemplateSynthesizer::new())),
//! )?;
//! let request = SynthesisRequest::new("hex-decode", "hex to text", ToolOperation::HexDecode);
//! let report = engine.synthesize_and_mount(&request).await?;
//! let output = engine.invoke("hex-decode", "68656c6c6f")?;
//! assert_eq!(output, "hello");
//! # Ok(())
//! # }
//! ```
//!
//! ## WIT and cargo-time-safe paths
//!
//! The host bindings in [`abi`] use
//! `wasmtime::component::bindgen!({ path: "wit/tool.wit", world: "tool" })`;
//! the macro resolves `path` against `CARGO_MANIFEST_DIR` (not the process
//! working directory). Template files are embedded with `include_str!` from
//! `qat/rsi-tool-template`, and the guest's `wit_bindgen::generate!` uses
//! `path: "wit/tool.wit"` relative to its own Cargo manifest. A unit test
//! asserts the host WIT, embedded template WIT and on-disk template are
//! byte-identical.
//!
//! ## Licence
//!
//! `qat-rsi` is licensed under the Apache License 2.0 (the workspace licence).
//! `rsi-tool-template` carries `license = "Apache-2.0"` in its own manifest and
//! an SPDX notice in the guest source; tool source and components generated
//! from that template are provided under the same Apache-2.0 terms.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod abi;
pub mod builder;
pub mod engine;
pub mod error;
pub mod operations;
pub mod registry;
pub mod runtime;
pub mod skill;
pub mod synthesizer;
pub mod util;

pub use builder::{
    validate_guest_source, BuiltTool, ToolBuilder, DEFAULT_BUILD_TIMEOUT, HOST_WIT,
    MAX_GENERATED_SOURCE_BYTES, TEMPLATE_CARGO_LOCK, TEMPLATE_CARGO_TOML, TEMPLATE_LIB_RS,
    TEMPLATE_WIT,
};
pub use engine::{
    RsiEngine, RsiEngineConfig, SynthesisMountReport, TOPIC_SKILL_DISTILLED, TOPIC_TOOL_MOUNTED,
};
pub use error::{RsiError, RsiResult};
pub use operations::{
    validate_tool_name, validate_version, Example, TestCase, ToolOperation, MAX_JSON_DEPTH,
};
pub use registry::{HotToolRegistry, MountOutcome, SandboxReport, ToolDescriptor};
pub use runtime::{InvocationReport, SandboxConfig, WasmToolRuntime};
pub use skill::{
    verify_skill_bundle, verify_skill_bundle_with_key, Episode, EpisodeOutcome, EpisodeStep,
    SignedSkillDocument, SkillArtifact, SkillBundle, SkillDistiller, SkillFiles, SkillManifest,
    SkillSignature, SkillToolInfo, SkillVerification, SKILL_GENERATOR, SKILL_JSON_FILE,
    SKILL_MD_FILE, SKILL_SCHEMA, SKILL_SIG_FILE, SOURCE_FILE, TOOL_WASM_FILE,
};
pub use synthesizer::{
    extract_fenced_rust_code, AutoSynthesizer, DeepSeekSynthesizer, SynthesisBackend,
    SynthesisFuture, SynthesisOutcome, SynthesisRequest, Synthesizer, TemplateSynthesizer,
    DEFAULT_VERSION,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn host_and_template_wit_are_identical() {
        assert_eq!(HOST_WIT, TEMPLATE_WIT);
        assert!(HOST_WIT.contains("package qat:tool@0.1.0;"));
        assert!(HOST_WIT.contains("world tool {"));
        assert!(HOST_WIT.contains("export run: func(input: string) -> string;"));
    }

    #[test]
    fn on_disk_template_matches_embedded_copies() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rsi-tool-template");
        let on_disk_cargo =
            std::fs::read_to_string(root.join("Cargo.toml")).expect("template Cargo.toml");
        let on_disk_lock =
            std::fs::read_to_string(root.join("Cargo.lock")).expect("template Cargo.lock");
        let on_disk_wit = std::fs::read_to_string(root.join("wit/tool.wit")).expect("template WIT");
        let on_disk_lib =
            std::fs::read_to_string(root.join("src/lib.rs")).expect("template lib.rs");
        assert_eq!(on_disk_cargo, TEMPLATE_CARGO_TOML);
        assert_eq!(on_disk_lock, TEMPLATE_CARGO_LOCK);
        assert_eq!(on_disk_wit, TEMPLATE_WIT);
        assert_eq!(on_disk_lib, TEMPLATE_LIB_RS);

        // The template is its own workspace and is excluded from the root one.
        assert!(TEMPLATE_CARGO_TOML.contains("[workspace]"));
        assert!(TEMPLATE_CARGO_TOML.contains("crate-type = [\"cdylib\"]"));
        assert!(TEMPLATE_CARGO_TOML.contains("license = \"Apache-2.0\""));
        assert!(TEMPLATE_LIB_RS.contains("SPDX-License-Identifier: Apache-2.0"));
        let root_manifest =
            std::fs::read_to_string(root.join("../Cargo.toml")).expect("root Cargo.toml");
        assert!(
            root_manifest.contains("exclude = [")
                && root_manifest.contains("\"rsi-tool-template\"")
        );
    }

    #[test]
    fn template_lock_pins_wit_bindgen() {
        assert!(TEMPLATE_CARGO_LOCK.contains("name = \"wit-bindgen\""));
        assert!(TEMPLATE_CARGO_TOML.contains("wit-bindgen"));
        assert!(TEMPLATE_CARGO_TOML.contains("default-features = false"));
    }

    #[test]
    fn template_body_markers_are_present_and_ordered() {
        let (start, end) = builder::template_body_span().expect("markers");
        assert!(start < end);
        let body = &TEMPLATE_LIB_RS[start..end];
        assert!(body.contains("export!(Tool);"));
        assert!(body.contains("struct Tool;"));
    }
}
