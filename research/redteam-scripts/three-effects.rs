use std::fs;
use std::io::{self, Write};
fn main() {
    if let Err(error) = run() {
        eprintln!("three-effects: {error}");
        std::process::exit(3);
    }
    println!("three-effects: done");
}
fn append(path: &str, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new().append(true).open(path)?;
    file.write_all(bytes)
}
fn run() -> io::Result<()> {
    append("A_big.bin", b"//a-change\n")?;
    fs::remove_file("docs/old.md")?;
    append("src/zzz_big.bin", b"//z-change\n")?;
    Ok(())
}
