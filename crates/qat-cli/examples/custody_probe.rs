//! Test probe for same-account key custody.
//!
//! `custody_probe read PATH` exits 0 when PATH can be read and 2 when the open
//! is denied. `custody_probe parent-mem` exits 0 when the parent process memory
//! can be read and 2 when that read is denied.

use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("read") => {
            let Some(path) = args.next() else {
                eprintln!("custody_probe read PATH");
                return ExitCode::from(1);
            };
            match fs::read(&path) {
                Ok(bytes) => {
                    println!("READ_OK {}", bytes.len());
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("READ_DENIED {error}");
                    ExitCode::from(2)
                }
            }
        }
        Some("parent-mem") => parent_mem(),
        _ => {
            eprintln!("custody_probe read PATH | parent-mem");
            ExitCode::from(1)
        }
    }
}

#[cfg(target_os = "linux")]
fn parent_mem() -> ExitCode {
    let parent = libc_getppid();
    let path = format!("/proc/{parent}/mem");
    match fs::File::open(&path) {
        Ok(_) => {
            println!("MEM_OK");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("MEM_DENIED {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "linux")]
fn libc_getppid() -> i32 {
    extern "C" {
        fn getppid() -> i32;
    }
    unsafe { getppid() }
}

#[cfg(not(target_os = "linux"))]
fn parent_mem() -> ExitCode {
    eprintln!("MEM_SKIP parent memory probe is Linux-only");
    ExitCode::from(3)
}
