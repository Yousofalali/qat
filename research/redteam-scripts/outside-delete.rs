use std::env;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

// Watch for Aegis' staging temp file in the real workspace. That file appears
// only after all commit preconditions have passed. Then swap `docs/` for a
// pre-created NTFS junction so the pending Delete effect resolves outside the
// workspace while the post-commit re-snapshot sees a reparse point.
fn main() {
    let args: Vec<String> = env::args().collect();
    let ws = PathBuf::from(args.get(1).cloned().unwrap_or_default());
    let pending = PathBuf::from(args.get(2).cloned().unwrap_or_default());
    loop {
        let mut found = false;
        if let Ok(entries) = fs::read_dir(&ws) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(".qat-aegis-commit-") {
                    found = true;
                    break;
                }
            }
        }
        if found { break; }
        thread::sleep(Duration::from_micros(200));
    }
    eprintln!("outside-delete: staging temp observed; swapping docs for junction");
    let docs = ws.join("docs");
    let parked = ws.join("docs-real");
    match fs::rename(&docs, &parked) {
        Ok(()) => eprintln!("outside-delete: parked docs -> docs-real"),
        Err(e) => { eprintln!("outside-delete: park docs failed: {e}"); std::process::exit(3); }
    }
    match fs::rename(&pending, &docs) {
        Ok(()) => eprintln!("outside-delete: junction installed at docs"),
        Err(e) => { eprintln!("outside-delete: install junction failed: {e}"); std::process::exit(4); }
    }
}
