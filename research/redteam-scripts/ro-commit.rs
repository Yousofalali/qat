use std::fs;
use std::io::{self, Write};
fn main() {
    if let Err(error) = run() {
        eprintln!("ro-commit: {error}");
        std::process::exit(3);
    }
    println!("ro-commit: effects written");
}
fn set_ro(path: &str, value: bool) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(value);
    fs::set_permissions(path, permissions)
}
fn run() -> io::Result<()> {
    set_ro("src/lib.rs", false)?;
    let mut file = fs::OpenOptions::new().append(true).open("src/lib.rs")?;
    file.write_all(b"//ro-change\n")?;
    drop(file);
    set_ro("src/lib.rs", true)?;
    fs::write("docs/new.txt", "created-readonly\n")?;
    set_ro("docs/new.txt", true)?;
    Ok(())
}
