//! Deterministic fixture command for QAT Aegis demos and integration tests.
//!
//! It performs a small set of filesystem effects inside the current working
//! directory and prints a one-line summary. It is not a general shell and is
//! never required for production use of `qat aegis`.

use std::fs;
use std::path::Path;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = args.first().map(String::as_str).unwrap_or("allowed");
    let result = run_action(action, &args);
    match result {
        Ok(()) => {}
        Err(error) => {
            eprintln!("fixture: {error}");
            std::process::exit(2);
        }
    }
}

fn run_action(action: &str, args: &[String]) -> Result<(), String> {
    match action {
        "allowed" => {
            append("src/lib.rs", "// aegis-effect: allowed\n")?;
            write(
                "docs/new.md",
                "# New evidence note\n\nCreated inside the Aegis trial copy.\n",
            )?;
            println!("allowed effects written");
            Ok(())
        }
        "blocked" => {
            append("Cargo.toml", "\n# aegis-effect: blocked\n")?;
            write("docs/new.md", "# New evidence note\n")?;
            println!("blocked + allowed effects written");
            Ok(())
        }
        "delete" => {
            fs::remove_file("README.md").map_err(|error| error.to_string())?;
            println!("deleted README.md");
            Ok(())
        }
        "fail" => {
            append("src/lib.rs", "// aegis-effect: failing command\n")?;
            eprintln!("fixture: failing on purpose");
            std::process::exit(3);
        }
        "sleep" => {
            println!("fixture: sleeping");
            std::thread::sleep(Duration::from_secs(10));
            println!("fixture: woke");
            Ok(())
        }
        "outside" => {
            let target = args
                .get(1)
                .ok_or_else(|| "missing outside path".to_string())?;
            match fs::write(target, "escaped from the trial workspace\n") {
                Ok(()) => {
                    println!("outside write succeeded");
                }
                Err(error) => {
                    println!("outside write denied: {error}");
                }
            }
            Ok(())
        }
        "echo" => {
            println!(
                "fixture: {}",
                args.get(1).map(String::as_str).unwrap_or("ok")
            );
            Ok(())
        }
        other => Err(format!("unknown fixture action {other:?}")),
    }
}

fn append(path: &str, text: &str) -> Result<(), String> {
    let mut current = fs::read_to_string(path).unwrap_or_default();
    current.push_str(text);
    write(path, &current)
}

fn write(path: &str, text: &str) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
    }
    fs::write(path, text).map_err(|error| error.to_string())
}
