use std::env;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("extra");
    let ws = PathBuf::from(args.get(2).cloned().unwrap_or_default());
    let marker = ws.join("docs").join("aaa.txt");
    let target = ws.join("src").join("lib.rs");
    loop {
        if fs::metadata(&marker).map(|m| m.is_file()).unwrap_or(false) {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    eprintln!("watcher: marker observed, injecting");
    match mode {
        "extra" => {
            let _ = fs::write(ws.join("docs").join("racer-extra.txt"), "injected after snapshot\n");
        }
        "sabotage" => {
            let _ = fs::remove_file(&marker);
            let _ = fs::create_dir(&marker);
            let _ = fs::remove_file(&target);
            let _ = fs::create_dir(&target);
        }
        other => {
            eprintln!("unknown mode {other}");
            std::process::exit(2);
        }
    }
    eprintln!("watcher: done");
}
