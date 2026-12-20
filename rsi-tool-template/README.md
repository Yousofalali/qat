# rsi-tool-template

Standalone `[workspace]` template for QAT recursive-self-improvement tools. It is
excluded from the root `qat` workspace (`exclude = ["rsi-tool-template", ...]`)
and is copied into an isolated Cargo project by `qat_rsi::ToolBuilder`.

## Contract

* WIT world: `qat:tool@0.1.0`, `world tool { export run: func(input: string) -> string; }`
  (`wit/tool.wit`).
* Guest: `#![no_std]`, `#![no_main]`, `wit_bindgen::generate!` with
  `path: "wit/tool.wit"`, `world: "tool"`.
* Target: `wasm32-wasip2`, crate-type `cdylib`, built with
  `cargo build --target wasm32-wasip2 --release --locked`.
* The guest imports nothing. The QAT host instantiates it with an empty
  linker, so there is no WASI filesystem, network, environment, clock or
  randomness access.
* `src/lib.rs` provides a bump allocator, `cabi_realloc`, a trapping panic
  handler and the memory intrinsics (`memcpy`, `memmove`, `memset`, `memcmp`,
  `bcmp`) that LLVM can emit for a `no_std` wasm target. The marked
  `QAT:TOOL-BODY` region is replaced by `qat_rsi::TemplateSynthesizer`.

## Build and licence

```powershell
cargo build --manifest-path rsi-tool-template/Cargo.toml --target wasm32-wasip2 --release
```

The template, and the tool components generated from it, are licensed under the
**Apache License 2.0** (`license = "Apache-2.0"` in `Cargo.toml`; the parent QAT
project uses the same licence). Keep the `SPDX-License-Identifier` and the
`license` field in generated projects.
