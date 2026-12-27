//! Thin, dependency-free wrapper around the official `qat` binary for
//! verifying QAT Aegis bundles and Sijill proofs.
//!
//! This crate does not re-implement verification, policy, signing or
//! sandboxing. It builds an argv array, launches `qat`, inherits stdio and
//! preserves the child's exit code. Verification is performed by the signed
//! `qat` binary.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Environment variable that points at an existing `qat` binary.
pub const ENV_QAT_BIN: &str = "QAT_BIN";

/// Failure modes of the wrapper itself (not a rejected bundle/proof).
#[derive(Debug)]
pub enum Error {
    /// The `qat` binary could not be located or an explicit path is missing.
    QatNotFound(String),
    /// The command line could not be parsed.
    InvalidArgument(String),
    /// The process could not be started or waited on.
    Io {
        context: String,
        source: std::io::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::QatNotFound(message) => write!(f, "{message}"),
            Error::InvalidArgument(message) => write!(f, "{message}"),
            Error::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Locate the `qat` binary.
///
/// Order: `QAT_BIN` (must exist) -> `target/debug/qat(.exe)` and then
/// `target/release/qat(.exe)` in the ancestors of the compile-time crate
/// directory (useful when running from this checkout) -> `qat` on `PATH`.
/// No binary is downloaded and no shell is involved.
pub fn find_qat() -> Result<PathBuf, Error> {
    if let Some(value) = env::var_os(ENV_QAT_BIN) {
        let path = PathBuf::from(&value);
        if path.is_file() {
            return Ok(path);
        }
        return Err(Error::QatNotFound(format!(
            "QAT_BIN does not exist: {}",
            path.display()
        )));
    }
    let binary = if cfg!(windows) { "qat.exe" } else { "qat" };
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for ancestor in manifest_dir.ancestors() {
        for profile in ["debug", "release"] {
            let candidate = ancestor.join("target").join(profile).join(binary);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let path_var = env::var_os("PATH").unwrap_or_default();
    let names: &[&str] = if cfg!(windows) {
        &["qat.exe", "qat"]
    } else {
        &["qat"]
    };
    for dir in env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(Error::QatNotFound(
        "qat binary not found; install qat, put it on PATH, or set QAT_BIN".to_string(),
    ))
}

/// Arguments for `qat aegis verify --json`.
pub fn verify_args(bundle: &OsStr, public_key: Option<&str>) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("aegis"),
        OsString::from("verify"),
        OsString::from("--json"),
    ];
    if let Some(key) = public_key {
        args.push(OsString::from("--public-key"));
        args.push(OsString::from(key));
    }
    args.push(bundle.to_os_string());
    args
}

/// Arguments for `qat aegis compose --json`.
pub fn compose_args(
    bundles: &[OsString],
    policy: Option<&OsStr>,
    out: Option<&OsStr>,
) -> Vec<OsString> {
    let mut args = vec![OsString::from("aegis"), OsString::from("compose"), OsString::from("--json")];
    if let Some(policy) = policy {
        args.push(OsString::from("--policy"));
        args.push(policy.to_os_string());
    }
    if let Some(out) = out {
        args.push(OsString::from("--out"));
        args.push(out.to_os_string());
    }
    args.extend(bundles.iter().cloned());
    args
}

/// Arguments for `qat proof verify`.
pub fn proof_args(proof: &OsStr, public_key: Option<&str>) -> Vec<OsString> {
    let mut args = vec![OsString::from("proof"), OsString::from("verify")];
    if let Some(key) = public_key {
        args.push(OsString::from("--public-key"));
        args.push(OsString::from(key));
    }
    args.push(proof.to_os_string());
    args
}

/// Parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub enum Cli {
    Help,
    Version,
    Verify {
        bundle: OsString,
        public_key: Option<String>,
        qat_bin: Option<OsString>,
    },
    Compose {
        bundles: Vec<OsString>,
        policy: Option<OsString>,
        out: Option<OsString>,
        qat_bin: Option<OsString>,
    },
    Proof {
        proof: OsString,
        public_key: Option<String>,
        qat_bin: Option<OsString>,
    },
}

fn next_value(args: &[OsString], index: &mut usize, flag: &str) -> Result<OsString, Error> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| Error::InvalidArgument(format!("{flag} requires a value")))
}

/// Parse CLI arguments (without the program name).
pub fn parse_args(args: Vec<OsString>) -> Result<Cli, Error> {
    let Some(command) = args.first() else {
        return Ok(Cli::Help);
    };
    let command = command.to_string_lossy().into_owned();
    match command.as_str() {
        "-h" | "--help" | "help" => Ok(Cli::Help),
        "-V" | "--version" | "version" => Ok(Cli::Version),
        "verify" => {
            let mut public_key: Option<String> = None;
            let mut qat_bin: Option<OsString> = None;
            let mut bundle: Option<OsString> = None;
            let mut index = 1;
            while index < args.len() {
                let arg = args[index].to_string_lossy().into_owned();
                match arg.as_str() {
                    "-h" | "--help" => return Ok(Cli::Help),
                    "--json" => {}
                    "--public-key" => {
                        let value = next_value(&args, &mut index, "--public-key")?;
                        public_key = Some(
                            value
                                .into_string()
                                .map_err(|_| Error::InvalidArgument("--public-key must be UTF-8".into()))?,
                        );
                    }
                    "--qat-bin" => qat_bin = Some(next_value(&args, &mut index, "--qat-bin")?),
                    _ if arg.starts_with('-') => {
                        return Err(Error::InvalidArgument(format!("unknown option {arg}")));
                    }
                    _ => {
                        if bundle.is_some() {
                            return Err(Error::InvalidArgument(
                                "verify takes exactly one bundle path".into(),
                            ));
                        }
                        bundle = Some(args[index].clone());
                    }
                }
                index += 1;
            }
            let bundle = bundle
                .ok_or_else(|| Error::InvalidArgument("verify requires a bundle path".into()))?;
            Ok(Cli::Verify {
                bundle,
                public_key,
                qat_bin,
            })
        }
        "compose" => {
            let mut bundles: Vec<OsString> = Vec::new();
            let mut policy: Option<OsString> = None;
            let mut out: Option<OsString> = None;
            let mut qat_bin: Option<OsString> = None;
            let mut index = 1;
            let mut options_done = false;
            while index < args.len() {
                let arg = args[index].to_string_lossy().into_owned();
                if !options_done && arg == "--" {
                    options_done = true;
                    index += 1;
                    continue;
                }
                if !options_done && arg.starts_with('-') {
                    match arg.as_str() {
                        "-h" | "--help" => return Ok(Cli::Help),
                        "--json" => {}
                        "--policy" => policy = Some(next_value(&args, &mut index, "--policy")?),
                        "--out" => out = Some(next_value(&args, &mut index, "--out")?),
                        "--qat-bin" => qat_bin = Some(next_value(&args, &mut index, "--qat-bin")?),
                        _ => return Err(Error::InvalidArgument(format!("unknown option {arg}"))),
                    }
                } else {
                    bundles.push(args[index].clone());
                }
                index += 1;
            }
            if bundles.is_empty() {
                return Err(Error::InvalidArgument(
                    "compose requires at least one bundle path".into(),
                ));
            }
            Ok(Cli::Compose {
                bundles,
                policy,
                out,
                qat_bin,
            })
        }
        "proof" => {
            let mut public_key: Option<String> = None;
            let mut qat_bin: Option<OsString> = None;
            let mut proof: Option<OsString> = None;
            let mut index = 1;
            while index < args.len() {
                let arg = args[index].to_string_lossy().into_owned();
                match arg.as_str() {
                    "-h" | "--help" => return Ok(Cli::Help),
                    "--json" => {}
                    "--public-key" => {
                        let value = next_value(&args, &mut index, "--public-key")?;
                        public_key = Some(
                            value
                                .into_string()
                                .map_err(|_| Error::InvalidArgument("--public-key must be UTF-8".into()))?,
                        );
                    }
                    "--qat-bin" => qat_bin = Some(next_value(&args, &mut index, "--qat-bin")?),
                    _ if arg.starts_with('-') => {
                        return Err(Error::InvalidArgument(format!("unknown option {arg}")));
                    }
                    _ => {
                        if proof.is_some() {
                            return Err(Error::InvalidArgument(
                                "proof takes exactly one .qat-proof path".into(),
                            ));
                        }
                        proof = Some(args[index].clone());
                    }
                }
                index += 1;
            }
            let proof = proof
                .ok_or_else(|| Error::InvalidArgument("proof requires a .qat-proof path".into()))?;
            Ok(Cli::Proof {
                proof,
                public_key,
                qat_bin,
            })
        }
        other => Err(Error::InvalidArgument(format!("unknown command: {other}"))),
    }
}

/// Resolve an explicit `--qat-bin` or fall back to [`find_qat`].
pub fn resolve_qat(qat_bin: Option<OsString>) -> Result<PathBuf, Error> {
    match qat_bin {
        Some(value) => {
            let path = PathBuf::from(&value);
            if path.is_file() {
                Ok(path)
            } else {
                Err(Error::QatNotFound(format!(
                    "--qat-bin does not exist: {}",
                    path.display()
                )))
            }
        }
        None => find_qat(),
    }
}

/// Run `qat` with inherited stdio and return its exit code.
pub fn execute(qat: &Path, args: &[OsString]) -> Result<i32, Error> {
    let status = Command::new(qat)
        .args(args)
        .status()
        .map_err(|source| Error::Io {
            context: format!("could not run {}", qat.display()),
            source,
        })?;
    Ok(status.code().unwrap_or(1))
}

/// Run `qat` with captured output (for embedding/tests).
pub fn execute_captured(qat: &Path, args: &[OsString]) -> Result<Output, Error> {
    Command::new(qat)
        .args(args)
        .output()
        .map_err(|source| Error::Io {
            context: format!("could not run {}", qat.display()),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn verify_args_place_public_key_before_bundle() {
        let args = verify_args(OsStr::new("bundle.aegis.json"), Some("ab".into()));
        assert_eq!(
            args,
            os(&["aegis", "verify", "--json", "--public-key", "ab", "bundle.aegis.json"])
        );
        let args = verify_args(OsStr::new("bundle.aegis.json"), None);
        assert_eq!(args, os(&["aegis", "verify", "--json", "bundle.aegis.json"]));
    }

    #[test]
    fn compose_args_include_policy_out_and_bundles() {
        let bundles = os(&["a.json", "b.json"]);
        let args = compose_args(&bundles, Some(OsStr::new("p.json")), Some(OsStr::new("o.json")));
        assert_eq!(
            args,
            os(&[
                "aegis", "compose", "--json", "--policy", "p.json", "--out", "o.json", "a.json",
                "b.json"
            ])
        );
        let args = compose_args(&bundles, None, None);
        assert_eq!(
            args,
            os(&["aegis", "compose", "--json", "a.json", "b.json"])
        );
    }

    #[test]
    fn proof_args_match_qat_cli() {
        let args = proof_args(OsStr::new("x.qat-proof"), Some("cd".into()));
        assert_eq!(
            args,
            os(&["proof", "verify", "--public-key", "cd", "x.qat-proof"])
        );
        let args = proof_args(OsStr::new("x.qat-proof"), None);
        assert_eq!(args, os(&["proof", "verify", "x.qat-proof"]));
    }

    #[test]
    fn parse_verify() {
        let parsed = parse_args(os(&[
            "verify",
            "--public-key",
            "ab",
            "--qat-bin",
            "/opt/qat",
            "--json",
            "b.aegis.json",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            Cli::Verify {
                bundle: OsString::from("b.aegis.json"),
                public_key: Some("ab".into()),
                qat_bin: Some(OsString::from("/opt/qat")),
            }
        );
    }

    #[test]
    fn parse_compose_and_proof() {
        let parsed = parse_args(os(&["compose", "a.json", "b.json", "--policy", "p.json"])).unwrap();
        assert_eq!(
            parsed,
            Cli::Compose {
                bundles: os(&["a.json", "b.json"]),
                policy: Some(OsString::from("p.json")),
                out: None,
                qat_bin: None,
            }
        );
        let parsed = parse_args(os(&["proof", "x.qat-proof"])).unwrap();
        assert_eq!(
            parsed,
            Cli::Proof {
                proof: OsString::from("x.qat-proof"),
                public_key: None,
                qat_bin: None,
            }
        );
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse_args(vec![]).unwrap(), Cli::Help);
        assert_eq!(parse_args(os(&["--help"])).unwrap(), Cli::Help);
        assert_eq!(parse_args(os(&["--version"])).unwrap(), Cli::Version);
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        assert!(matches!(
            parse_args(os(&["verify"])),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_args(os(&["verify", "a", "b"])),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_args(os(&["compose", "--policy"])),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_args(os(&["verify", "--bogus", "a"])),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_args(os(&["frobnicate"])),
            Err(Error::InvalidArgument(_))
        ));
    }
}

