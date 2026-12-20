//! `qat evidence-room` — export a self-contained offline verification kit.
//!
//! The kit holds the proof, the pinned ledger public key, a copy of this
//! binary, the wasm verifier and its shim, a browser page that loads only
//! files inside the kit, checksums, and instructions. `verify` recomputes the
//! checksums and checks the proof against the pinned key. Neither command
//! uses the network.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use qat_core_lib::ledger::SijillBundle;
use sha2::{Digest, Sha256};

const KIT_README: &str = "QAT offline evidence room\n\
\n\
This directory is a self-contained kit. It does not need a network.\n\
\n\
1. Check the files:\n\
   sha256sum -c SHA256SUMS\n\
   On Windows: compare each file with the hash in SHA256SUMS.\n\
\n\
2. Verify the proof with the binary in this kit, pinning the key in keys/ledger.pub:\n\
   ./bin/qat proof verify proofs/session.qat-proof --public-key <contents of keys/ledger.pub>\n\
   On Windows use bin\\\\qat.exe.\n\
\n\
3. Or open verify.html from a local static server started inside this directory.\n\
   The page loads verify.html, wasm/verify_shim.js, wasm/qat_verify.wasm,\n\
   proofs/session.qat-proof and keys/ledger.pub. It does not load anything else.\n\
\n\
A passing check shows that the proof is intact and signed by the pinned key.\n\
It does not show that the recorded actions happened, or that the key belongs\n\
to a particular organisation, unless you obtained the key out of band.\n";

const KIT_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<title>QAT evidence room verifier</title>
<style>
body{font-family:sans-serif;margin:24px;line-height:1.45;color:#122}
code{font-family:monospace}
.ok{color:#0a6}
.bad{color:#a20}
</style>
<script src="wasm/verify_shim.js"></script>
</head>
<body>
<h1>QAT evidence room verifier</h1>
<p>This page loads only files from this kit. It checks the proof with the wasm verifier and compares the proof's ledger key with <code>keys/ledger.pub</code>.</p>
<pre id="out">loading…</pre>
<script>
(async function () {
  var out = document.getElementById('out');
  function show(text, ok) {
    out.textContent = text;
    out.className = ok ? 'ok' : 'bad';
  }
  try {
    var proofText = await (await fetch('proofs/session.qat-proof', {cache: 'no-store'})).text();
    var pinned = (await (await fetch('keys/ledger.pub', {cache: 'no-store'})).text()).trim().toLowerCase();
    var proof = JSON.parse(proofText);
    var report = await QatVerifyWasm.verify('wasm/qat_verify.wasm', proofText);
    var key = String(proof.ledger_public_key || '').toLowerCase();
    var keyOk = key === pinned && pinned.length === 64;
    var verdict = report && (report.verdict || report.status || '');
    var valid = report && (report.valid === true || verdict === 'valid' || verdict === 'verified' || report.ok === true);
    if (!valid && report && report.exit_code === 0) valid = true;
    var lines = [
      'wasm verdict: ' + JSON.stringify(report && (report.verdict || report.valid || report)),
      'pinned key match: ' + (keyOk ? 'yes' : 'no'),
      'ledger key: ' + key
    ];
    show(lines.join('\n'), Boolean(valid) && keyOk);
    document.documentElement.setAttribute('data-qat-kit', (Boolean(valid) && keyOk) ? 'pass' : 'fail');
  } catch (error) {
    show(String(error), false);
    document.documentElement.setAttribute('data-qat-kit', 'fail');
  }
})();
</script>
</body>
</html>
"##;

/// Evidence-room subcommands.
#[derive(Debug, Subcommand, Clone)]
pub enum EvidenceCommands {
    /// Write a self-contained kit for offline verification.
    Export(EvidenceExportArgs),
    /// Recompute kit checksums and verify the proof against the pinned key.
    Verify(EvidenceVerifyArgs),
}

#[derive(Debug, Args, Clone)]
pub struct EvidenceExportArgs {
    /// Signed `.qat-proof` to place in the kit.
    #[arg(long, value_name = "FILE")]
    pub proof: PathBuf,
    /// Ledger public key to pin (64 hex characters). Must match the proof.
    #[arg(long, value_name = "HEX")]
    pub public_key: String,
    /// Directory containing `qat_verify.wasm` and `verify_shim.js`.
    /// When omitted, the command looks in `docs/wasm`, then beside the
    /// running binary, then uses the verifier embedded in this build.
    #[arg(long, value_name = "DIR")]
    pub wasm_dir: Option<PathBuf>,
    /// Kit directory to create.
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,
}

#[derive(Debug, Args, Clone)]
pub struct EvidenceVerifyArgs {
    /// Kit directory written by `qat evidence-room export`.
    #[arg(long, value_name = "DIR")]
    pub kit: PathBuf,
}

const EMBEDDED_WASM: &[u8] = include_bytes!("../../../docs/wasm/qat_verify.wasm");
const EMBEDDED_SHIM: &[u8] = include_bytes!("../../../docs/wasm/verify_shim.js");

enum VerifierSource {
    Directory(PathBuf),
    Embedded,
}

fn directory_has_verifier(dir: &Path) -> bool {
    dir.join("qat_verify.wasm").is_file() && dir.join("verify_shim.js").is_file()
}

fn resolve_verifier(wasm_dir: Option<&Path>, exe: &Path) -> Result<VerifierSource> {
    if let Some(dir) = wasm_dir {
        if directory_has_verifier(dir) {
            return Ok(VerifierSource::Directory(dir.to_path_buf()));
        }
        bail!(
            "wasm verifier not found in {}; pass a directory that contains qat_verify.wasm and verify_shim.js",
            dir.display()
        );
    }
    let mut candidates = vec![PathBuf::from("docs/wasm")];
    if let Some(parent) = exe.parent() {
        candidates.push(parent.join("wasm"));
        candidates.push(parent.join("docs/wasm"));
    }
    for dir in candidates {
        if directory_has_verifier(&dir) {
            return Ok(VerifierSource::Directory(dir));
        }
    }
    if EMBEDDED_WASM.is_empty() || EMBEDDED_SHIM.is_empty() {
        bail!("wasm verifier is not embedded in this build; pass --wasm-dir");
    }
    Ok(VerifierSource::Embedded)
}

fn normalize_key(value: &str) -> Result<String> {
    let key = value.trim().to_ascii_lowercase();
    if key.len() != 64 || !key.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("public key must be 64 hexadecimal characters");
    }
    Ok(key)
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "qat.exe"
    } else {
        "qat"
    }
}

fn collect_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    fn walk(dir: &Path, root: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, files)?;
            } else if path.file_name().and_then(|name| name.to_str()) != Some("SHA256SUMS") {
                files.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
            }
        }
        Ok(())
    }
    walk(root, root, &mut files)?;
    files.sort();
    Ok(files)
}

fn relative_slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Run `qat evidence-room`.
pub fn run_evidence(command: &EvidenceCommands) -> Result<()> {
    match command {
        EvidenceCommands::Export(args) => export_kit(args),
        EvidenceCommands::Verify(args) => verify_kit(&args.kit),
    }
}

fn export_kit(args: &EvidenceExportArgs) -> Result<()> {
    let public_key = normalize_key(&args.public_key)?;
    let raw = std::fs::read_to_string(&args.proof)
        .with_context(|| format!("reading proof {}", args.proof.display()))?;
    let bundle = SijillBundle::verify_json(&raw).map_err(|error| anyhow!("{error}"))?;
    bundle
        .verify_with_public_key(&public_key)
        .map_err(|error| anyhow!("proof does not match the pinned key: {error}"))?;

    let exe = std::env::current_exe().context("locating the running qat binary")?;
    let verifier = resolve_verifier(args.wasm_dir.as_deref(), &exe)?;

    if args.out.exists() {
        bail!("kit directory {} already exists", args.out.display());
    }
    std::fs::create_dir_all(&args.out)?;
    write_file(&args.out.join("proofs/session.qat-proof"), raw.as_bytes())?;
    write_file(
        &args.out.join("keys/ledger.pub"),
        format!("{public_key}\n").as_bytes(),
    )?;
    std::fs::create_dir_all(args.out.join("bin"))?;
    std::fs::copy(&exe, args.out.join("bin").join(binary_name()))
        .context("copying the qat binary into the kit")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = args.out.join("bin").join(binary_name());
        let mut perms = std::fs::metadata(&bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin, perms)?;
    }
    std::fs::create_dir_all(args.out.join("wasm"))?;
    match verifier {
        VerifierSource::Directory(dir) => {
            std::fs::copy(
                dir.join("qat_verify.wasm"),
                args.out.join("wasm/qat_verify.wasm"),
            )?;
            std::fs::copy(
                dir.join("verify_shim.js"),
                args.out.join("wasm/verify_shim.js"),
            )?;
        }
        VerifierSource::Embedded => {
            write_file(&args.out.join("wasm/qat_verify.wasm"), EMBEDDED_WASM)?;
            write_file(&args.out.join("wasm/verify_shim.js"), EMBEDDED_SHIM)?;
        }
    }
    write_file(&args.out.join("verify.html"), KIT_HTML.as_bytes())?;
    write_file(&args.out.join("README.txt"), KIT_README.as_bytes())?;

    let mut sums = String::new();
    for relative in collect_files(&args.out)? {
        let hash = sha256_file(&args.out.join(&relative))?;
        sums.push_str(&format!("{hash}  {}\n", relative_slash(&relative)));
    }
    write_file(&args.out.join("SHA256SUMS"), sums.as_bytes())?;
    println!(
        "evidence-room: wrote {} (proof pinned to {public_key})",
        args.out.display()
    );
    Ok(())
}

fn verify_kit(kit: &Path) -> Result<()> {
    let sums_path = kit.join("SHA256SUMS");
    let sums = std::fs::read_to_string(&sums_path)
        .with_context(|| format!("reading {}", sums_path.display()))?;
    let mut checked = 0usize;
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| anyhow!("SHA256SUMS line is not 'hash  path': {line}"))?;
        let path = kit.join(name);
        let actual = sha256_file(&path)?;
        if actual != hash {
            bail!("checksum mismatch for {name}");
        }
        checked += 1;
    }
    if checked == 0 {
        bail!("SHA256SUMS is empty");
    }
    let pinned = normalize_key(&std::fs::read_to_string(kit.join("keys/ledger.pub"))?)?;
    let proof_path = kit.join("proofs/session.qat-proof");
    let raw = std::fs::read_to_string(&proof_path)?;
    let bundle = SijillBundle::verify_json(&raw).map_err(|error| anyhow!("{error}"))?;
    bundle
        .verify_with_public_key(&pinned)
        .map_err(|error| anyhow!("kit proof failed pinned verification: {error}"))?;

    let html = std::fs::read_to_string(kit.join("verify.html"))?;
    for forbidden in ["http://", "https://", "//cdn", "googleapis"] {
        if html.contains(forbidden) {
            bail!("kit verify.html contains {forbidden}");
        }
    }
    println!(
        "evidence-room verify: PASSED · {checked} checksum(s) · pinned key {pinned} · {} record(s)",
        bundle.snapshot.records.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kit_html_has_no_external_urls() {
        assert!(!KIT_HTML.contains("http://"));
        assert!(!KIT_HTML.contains("https://"));
        assert!(KIT_HTML.contains("wasm/verify_shim.js"));
        assert!(KIT_HTML.contains("wasm/qat_verify.wasm"));
        assert!(KIT_HTML.contains("default-src 'none'"));
    }

    #[test]
    fn readme_tells_the_reader_to_pin_the_key() {
        assert!(KIT_README.contains("--public-key"));
        assert!(KIT_README.contains("does not need a network"));
    }
}
