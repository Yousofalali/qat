use std::fs;
use std::io::{self, Write};
fn main() {
    if let Err(error) = run() {
        eprintln!("delete-and-append: {error}");
        std::process::exit(3);
    }
    println!("delete-and-append: done");
}
fn run() -> io::Result<()> {
    fs::remove_file("docs/old.md")?;
    let mut file = fs::OpenOptions::new().append(true).open("A_big.bin")?;
    file.write_all(b"//big-change\n")?;
    Ok(())
}
