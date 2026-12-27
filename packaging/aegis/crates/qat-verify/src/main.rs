//! `qat-verify` CLI: thin wrapper over the official `qat` binary.
//!
//! Verification is performed by `qat`; this program only builds argv, launches
//! the child with inherited stdio and exits with the child's code.

use std::ffi::OsString;

use qat_verify::{
    compose_args, execute, parse_args, proof_args, resolve_qat, verify_args, Cli, Error,
};

const USAGE: &str = "\
Usage: qat-verify <command> [options]

Commands:
  verify <bundle.aegis.json> [--public-key HEX] [--qat-bin PATH] [--json]
      Run `qat aegis verify --json` (exit 0 valid, 1 invalid).
  compose <bundle>... [--policy FILE] [--out FILE] [--qat-bin PATH] [--json]
      Run `qat aegis compose --json` (exit 0 allow, 2 block).
  proof <file.qat-proof> [--public-key HEX] [--qat-bin PATH] [--json]
      Run `qat proof verify` (exit 0 accepted, 1 rejected).

Options:
  -h, --help       Show this help
  -V, --version    Print qat-verify <version>

Binary resolution: --qat-bin / QAT_BIN -> target/{debug,release}/qat(.exe) in
ancestors of this crate (source checkout) -> qat on PATH. This wrapper never
downloads a binary and is not an independent verifier.
";

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = match run(args) {
        Ok(code) => code,
        Err(Error::InvalidArgument(message)) => {
            eprintln!("qat-verify: {message}\n\n{USAGE}");
            2
        }
        Err(error) => {
            eprintln!("qat-verify: {error}");
            1
        }
    };
    std::process::exit(code);
}

fn run(args: Vec<OsString>) -> Result<i32, Error> {
    match parse_args(args)? {
        Cli::Help => {
            print!("{USAGE}");
            Ok(0)
        }
        Cli::Version => {
            println!("qat-verify {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Cli::Verify {
            bundle,
            public_key,
            qat_bin,
        } => {
            let qat = resolve_qat(qat_bin)?;
            execute(&qat, &verify_args(&bundle, public_key.as_deref()))
        }
        Cli::Compose {
            bundles,
            policy,
            out,
            qat_bin,
        } => {
            let qat = resolve_qat(qat_bin)?;
            execute(
                &qat,
                &compose_args(&bundles, policy.as_deref(), out.as_deref()),
            )
        }
        Cli::Proof {
            proof,
            public_key,
            qat_bin,
        } => {
            let qat = resolve_qat(qat_bin)?;
            execute(&qat, &proof_args(&proof, public_key.as_deref()))
        }
    }
}
