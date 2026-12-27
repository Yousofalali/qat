use std::env;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn wait_until<F: Fn() -> bool>(mut check: F, label: &str, ms: u64) -> bool {
    let mut waited = 0u64;
    while waited < ms {
        if check() { return true; }
        thread::sleep(Duration::from_micros(200));
        waited += 1;
    }
    eprintln!("outside-delete-full: timed out waiting for {label}");
    false
}

fn main() {
    let a: Vec<String> = env::args().collect();
    let ws = PathBuf::from(a.get(1).cloned().unwrap_or_default());
    let pending = PathBuf::from(a.get(2).cloned().unwrap_or_default());
    let victim = PathBuf::from(a.get(3).cloned().unwrap_or_default());
    let parked_junction = PathBuf::from(a.get(4).cloned().unwrap_or_default());
    let docs = ws.join("docs");
    let docs_real = ws.join("docs-real");

    // Aegis stages effects in path order. The first staging temp proves all
    // preconditions (including the clean-ancestor check for docs/) passed.
    let saw_temp = wait_until(|| {
        fs::read_dir(&ws).map(|it| it.flatten().any(|e| {
            e.file_name().to_string_lossy().starts_with(".qat-aegis-commit-")
        })).unwrap_or(false)
    }, "staging temp", 20_000);
    if !saw_temp { std::process::exit(3); }
    eprintln!("outside-delete-full: staging temp seen; swapping docs for junction");
    if let Err(e) = fs::rename(&docs, &docs_real) { eprintln!("park docs: {e}"); std::process::exit(4); }
    if let Err(e) = fs::rename(&pending, &docs) { eprintln!("install junction: {e}"); std::process::exit(5); }

    // The Delete effect for docs/old.md now resolves through the junction to
    // the victim directory and deletes the outside file.
    let victim_file = victim.join("old.md");
    let deleted = wait_until(|| !victim_file.exists(), "outside victim delete", 20_000);
    if !deleted { std::process::exit(6); }
    eprintln!("outside-delete-full: outside victim file deleted through junction");

    // Rebuild a clean workspace that matches the trial's after-tree so the
    // post-commit manifest check passes: docs exists but docs/old.md is gone.
    let _ = fs::remove_file(docs_real.join("old.md"));
    if let Err(e) = fs::rename(&docs, &parked_junction) { eprintln!("park junction: {e}"); std::process::exit(7); }
    if let Err(e) = fs::rename(&docs_real, &docs) { eprintln!("restore docs: {e}"); std::process::exit(8); }
    eprintln!("outside-delete-full: workspace docs restored without old.md; post-scan should match");
}
