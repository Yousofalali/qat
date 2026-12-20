//! Host-side bindings for the `qat:tool/tool` WIT world.
//!
//! `path` is resolved by the bindgen macro against `CARGO_MANIFEST_DIR`, never
//! the process working directory, so `cargo test` and downstream builds can
//! run from anywhere. The guest template embeds the identical WIT file; a unit
//! test asserts the two copies cannot drift.

wasmtime::component::bindgen!({
    path: "wit/tool.wit",
    world: "tool",
});
