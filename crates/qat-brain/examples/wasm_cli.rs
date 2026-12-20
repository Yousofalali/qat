//! Minimal stdin/stdout wrapper around the T0 decision core, used to build a
//! `wasm32-wasip2` artefact for the browser/benchmark playground.
//!
//!   cargo build -p qat-brain --example wasm_cli --target wasm32-wasip2 --release
//!   echo '<request json>' | wasmtime target/wasm32-wasip2/release/examples/wasm_cli.wasm
//!
//! It prints exactly one JSON Decision on stdout (exit 0), or an error on
//! stderr (exit 1). Same semantics as `qat brain decide`.

use std::io::Read;

fn main() {
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("qat-brain wasm: cannot read stdin: {e}");
        std::process::exit(1);
    }
    match qat_brain::decide_json(&input) {
        Ok(decision) => match serde_json::to_string(&decision) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("qat-brain wasm: serialize error: {e}");
                std::process::exit(1);
            }
        },
        Err(e) => {
            eprintln!("qat-brain wasm: {e}");
            std::process::exit(1);
        }
    }
}
