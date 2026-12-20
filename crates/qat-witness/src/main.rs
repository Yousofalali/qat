//! Local witness commands. No network listener is started.
//!
//! ```text
//! qat-witness cosign --name <name> --seed <32-byte-hex> --log-vkey <vkey> --state state.json
//! qat-witness verify --log-vkey <vkey> --witness-vkey <vkey> <note>
//! ```
//!
//! `cosign` reads one add-checkpoint request from stdin and prints the
//! cosignature line. Exit 0 on success, 1 when the checkpoint is refused,
//! and 2 when the command line or the request cannot be used.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process;

use qat_witness::{verify_cosigned_note, Witness, WitnessError};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("cosign") => cosign(&args[1..]),
        Some("verify") => verify_note(&args[1..]),
        _ => {
            eprintln!(
                "usage: qat-witness cosign --name <name> --seed <hex> --log-vkey <vkey> --state path\n       qat-witness verify --log-vkey <vkey> --witness-vkey <vkey> <note>"
            );
            2
        }
    };
    process::exit(code);
}

fn cosign(args: &[String]) -> i32 {
    let mut name = None;
    let mut seed = None;
    let mut log_vkey = None;
    let mut state = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--name" => name = take(args, &mut index, "--name"),
            "--seed" => seed = take(args, &mut index, "--seed"),
            "--log-vkey" => log_vkey = take(args, &mut index, "--log-vkey"),
            "--state" => state = take(args, &mut index, "--state"),
            other => {
                eprintln!("unknown argument {other}");
                return 2;
            }
        }
        index += 1;
    }
    let (Some(name), Some(seed), Some(log_vkey), Some(state)) = (name, seed, log_vkey, state)
    else {
        eprintln!("cosign needs --name, --seed, --log-vkey, and --state");
        return 2;
    };
    let seed = match parse_seed(&seed) {
        Ok(seed) => seed,
        Err(detail) => {
            eprintln!("{detail}");
            return 2;
        }
    };
    let mut witness = Witness::new(&name, seed);
    if let Err(detail) = witness.add_log(&log_vkey) {
        eprintln!("{detail}");
        return 2;
    }
    let state_path = PathBuf::from(&state);
    let _lock = match StateLock::acquire(&state_path) {
        Ok(lock) => lock,
        Err(detail) => {
            eprintln!("{detail}");
            return 2;
        }
    };
    if let Err(detail) = witness.load_state(state_path.as_path()) {
        eprintln!("{detail}");
        return 2;
    }
    let mut request = Vec::new();
    if std::io::stdin().read_to_end(&mut request).is_err() {
        eprintln!("cannot read the add-checkpoint request");
        return 2;
    }
    match witness.add_checkpoint(&request) {
        Ok(line) => {
            if let Err(detail) = witness.save_state(state_path.as_path()) {
                eprintln!("{detail}");
                return 2;
            }
            let _ = std::io::stdout().write_all(line.as_bytes());
            0
        }
        Err(WitnessError::Conflict { stored_size }) => {
            eprintln!("{stored_size}");
            1
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn verify_note(args: &[String]) -> i32 {
    let mut log_vkey = None;
    let mut witness_vkey = None;
    let mut note_path = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--log-vkey" => log_vkey = take(args, &mut index, "--log-vkey"),
            "--witness-vkey" => witness_vkey = take(args, &mut index, "--witness-vkey"),
            flag if flag.starts_with('-') => {
                eprintln!("unknown argument {flag}");
                return 2;
            }
            path => note_path = Some(path.to_string()),
        }
        index += 1;
    }
    let (Some(log_vkey), Some(witness_vkey), Some(note_path)) = (log_vkey, witness_vkey, note_path)
    else {
        eprintln!("verify needs --log-vkey, --witness-vkey, and a note path");
        return 2;
    };
    let note = match fs::read(&note_path) {
        Ok(note) => note,
        Err(error) => {
            eprintln!("cannot read {note_path}: {error}");
            return 2;
        }
    };
    match verify_cosigned_note(&note, &log_vkey, &witness_vkey) {
        Ok(timestamp) => {
            println!("cosignature verifies at unix time {timestamp}");
            0
        }
        Err(detail) => {
            eprintln!("{detail}");
            1
        }
    }
}

fn take(args: &[String], index: &mut usize, flag: &str) -> Option<String> {
    *index += 1;
    match args.get(*index) {
        Some(value) => Some(value.clone()),
        None => {
            eprintln!("{flag} needs a value");
            None
        }
    }
}

struct StateLock {
    path: PathBuf,
}

impl StateLock {
    fn acquire(state: &std::path::Path) -> Result<Self, String> {
        let path = state.with_extension("lock");
        for _ in 0..100 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(error) => return Err(format!("cannot lock state: {error}")),
            }
        }
        Err("state file is locked by another cosign".to_string())
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn parse_seed(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text).map_err(|_| "seed is not hex".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "seed is not 32 bytes".to_string())
}
