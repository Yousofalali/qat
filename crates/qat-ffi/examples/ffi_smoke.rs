//! End-to-end smoke for the exact service layer embedded in the Flutter HUD.
//!
//! Run with:
//! `cargo run -p qat-ffi --example ffi_smoke -- <writable-home-dir>`

use std::path::PathBuf;

use serde_json::Value;

fn parse(label: &str, raw: String) -> Value {
    let value: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|error| panic!("{label}: invalid JSON: {error}\n{raw}"));
    if value["ok"] != true {
        panic!("{label}: service returned an error: {raw}");
    }
    value
}

fn main() {
    let home: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("qat-ffi-smoke"));
    std::env::set_var("QAT_HOME", &home);
    std::env::set_var("QAT_FORCE_LOCAL", "1");

    let init = parse(
        "qat_init",
        qat_ffi::qat_init(Some(home.display().to_string())),
    );
    println!(
        "init: nodes={} records={} route={}",
        init["stats"]["nodes"], init["stats"]["records"], init["route_mode"]
    );

    let binary = std::env::current_exe().expect("current exe");
    let analyzed = parse(
        "qat_analyze",
        qat_ffi::qat_analyze(binary.display().to_string()),
    );
    let workbench = &analyzed["workbench"];
    println!(
        "analyze: status={} lines={} cfg_blocks={} call_nodes={} hex_preview={}",
        workbench["analysis_status"],
        workbench["line_count"],
        workbench["cfg_blocks"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        workbench["call_graph"]["nodes"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0),
        workbench["hex_preview"]
            .as_str()
            .map(|text| text.lines().count())
            .unwrap_or(0)
    );
    assert!(workbench["pseudocode"]
        .as_str()
        .map(|text| !text.is_empty())
        .unwrap_or(false));
    assert!(workbench["sha256"]
        .as_str()
        .map(|text| text.len() == 64)
        .unwrap_or(false));

    let synthesized = parse("qat_rsi_synthesize", qat_ffi::qat_rsi_synthesize());
    let rsi = &synthesized["rsi"];
    println!(
        "rsi: tools={} skills={} backend={} wasm={} output=\"{}\"",
        rsi["tools"].as_array().map(Vec::len).unwrap_or(0),
        rsi["skills"].as_array().map(Vec::len).unwrap_or(0),
        rsi["last"]["backend"],
        rsi["last"]["wasm_sha256"],
        rsi["last"]["output"]
    );
    assert_eq!(rsi["last"]["output"], "hello");

    eprintln!("arming kill switch");
    let armed = parse("qat_arm_kill_switch", qat_ffi::qat_arm_kill_switch());
    eprintln!("kill switch armed");
    println!(
        "kill_switch: armed={} generation={} triggered={}",
        armed["armed"], armed["generation"], armed["triggered"]
    );
    assert_eq!(armed["armed"], true);
    let reset = parse("qat_reset_kill_switch", qat_ffi::qat_reset_kill_switch());
    assert_eq!(reset["triggered"], false);

    let snapshot = parse("qat_snapshot", qat_ffi::qat_snapshot());
    println!(
        "snapshot: nodes={} records={} verified={} kill_armed={} rsi_tools={}",
        snapshot["stats"]["nodes"],
        snapshot["stats"]["records"],
        snapshot["evidence"]["verified"],
        snapshot["kill_switch"]["armed"],
        snapshot["rsi"]["tools"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0)
    );
    assert_eq!(snapshot["evidence"]["verified"], true);
    assert!(snapshot["workbench"]["pseudocode"]
        .as_str()
        .map(|text| !text.is_empty())
        .unwrap_or(false));

    let proof = parse(
        "qat_export_proof",
        qat_ffi::qat_export_proof(String::new(), "json".to_string()),
    );
    println!(
        "proof: path={} sha256={} verified={}",
        proof["data"]["path"], proof["data"]["sha256"], proof["data"]["verified"]
    );
    assert_eq!(proof["data"]["verified"], true);
    println!("FFI smoke passed");
    std::process::exit(0);
}
