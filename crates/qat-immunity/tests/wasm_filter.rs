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
//! If no artifact exists the test prints `SKIPPED` and returns; the final
//! report must say whether it ran. On the development machine used for v2.0.0
//! P1 the guest was built and these tests ran (see docs/IMMUNITY.md).

use qat_immunity::{
    default_guest_wasm, guest_wasm_candidates, verify_with_wasm, Family, MUTATION_TARGET,
};

#[test]
fn packaged_guest_is_looked_up_beside_the_executable() {
    let exe = std::env::current_exe().expect("current exe");
    let dir = exe.parent().expect("exe directory");
    let candidates = guest_wasm_candidates();
    assert!(
        candidates
            .iter()
            .any(|path| path == &dir.join("qat-immunity-filter.wasm")),
        "packaged qat-immunity-filter.wasm must be a guest candidate: {candidates:?}"
    );
}

#[test]
fn wasm32_wasip2_guest_blocks_full_corpus_and_agrees_with_host() {
    let Some(path) = default_guest_wasm() else {
        eprintln!(
            "SKIPPED: no wasm32-wasip2 guest build found. Run: cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release"
        );
        return;
    };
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
