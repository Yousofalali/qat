use std::fs;
use std::io::{self, Write};
fn main() {
    if let Err(error) = run() {
        eprintln!("attr-commit: {error}");
        std::process::exit(3);
    }
    println!("attr-commit: done");
}
fn run() -> io::Result<()> {
    let mut file = fs::OpenOptions::new().append(true).open("src/lib.rs")?;
    file.write_all(b"//attr-change\n")?;
    drop(file);
    let mut permissions = fs::metadata("src/lib.rs")?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions("src/lib.rs", permissions)?;
    Ok(())
}
