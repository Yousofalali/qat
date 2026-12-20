//! wasm32-wasip2 execution test.
//!
//! This test actually compiles the guest with Wasmtime and evaluates the full
//! corpus only when a guest artifact is present. Build it first:
//!
//! ```text
//! cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release
//! cargo test -p qat-immunity --test wasm_filter -- --nocapture
//! ```
//!
//! If no artifact exists the test fails. A skip would let CI report success
//! without ever executing the guest.

use qat_immunity::{default_guest_wasm, verify_with_wasm, Family, WasmFilter, MUTATION_TARGET};

#[test]
fn wasm32_wasip2_guest_blocks_full_corpus_and_agrees_with_host() {
    let path = default_guest_wasm().unwrap_or_else(|| {
        panic!(
            "wasm32-wasip2 guest is missing. Build it first: cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release"
        )
    });
    eprintln!("executing wasm guest: {}", path.display());

    let mut total_mutations = 0usize;
    let mut total_benign = 0usize;
    for family in Family::ALL {
        for seed in [42u64, 0x51A7_1200, 7] {
            let evidence = verify_with_wasm(&path, family, seed).expect("wasm verification");
            assert_eq!(evidence.mutations_checked, MUTATION_TARGET);
            assert_eq!(evidence.mutations_blocked, MUTATION_TARGET);
            assert!(evidence.benign_checked >= 10);
            assert_eq!(evidence.benign_allowed, evidence.benign_checked);
            assert!(evidence.host_agreement);
            assert!(evidence.wasm_bytes > 0);
            assert_eq!(evidence.wasm_blake3.len(), 64);
            total_mutations += evidence.mutations_checked;
            total_benign += evidence.benign_checked;
            eprintln!(
                "wasm OK: family={} seed={} mutations={}/{} benign={}/{} wasm={} bytes",
                evidence.family,
                evidence.seed,
                evidence.mutations_blocked,
                evidence.mutations_checked,
                evidence.benign_allowed,
                evidence.benign_checked,
                evidence.wasm_bytes
            );
        }
    }
    eprintln!(
        "wasm corpus total: {total_mutations} mutations blocked, {total_benign} benign controls allowed across 3 families x 3 seeds"
    );
    assert_eq!(total_mutations, 9 * MUTATION_TARGET);
}

#[test]
fn missing_or_garbage_wasm_fails_loudly() {
    let temp = std::env::temp_dir().join(format!(
        "qat-immunity-not-a-component-{}.wasm",
        std::process::id()
    ));
    std::fs::write(&temp, b"not a wasm component").unwrap();
    let result = verify_with_wasm(&temp, Family::PathTraversal, 42);
    let _ = std::fs::remove_file(&temp);
    assert!(result.is_err(), "garbage wasm must fail, not silently pass");

    let missing = std::env::temp_dir().join("qat-immunity-definitely-missing.wasm");
    let result = verify_with_wasm(&missing, Family::Smuggling, 42);
    assert!(result.is_err(), "missing wasm must fail, not silently pass");
}

#[test]
fn pinned_load_refuses_a_mismatched_hash() {
    let path = default_guest_wasm().unwrap_or_else(|| {
        panic!(
            "wasm32-wasip2 guest is missing. Build it first: cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release"
        )
    });
    let wrong = "11".repeat(32);
    match WasmFilter::from_file_pinned(&path, &wrong) {
        Ok(_) => panic!("mismatched pin must refuse the guest"),
        Err(error) => {
            let message = format!("{error:#}");
            assert!(
                message.contains("does not match the pinned hash"),
                "unexpected error: {message}"
            );
        }
    }
    let actual = blake3::hash(&std::fs::read(&path).unwrap())
        .to_hex()
        .to_string();
    WasmFilter::from_file_pinned(&path, &actual).expect("matching pin loads");
}
