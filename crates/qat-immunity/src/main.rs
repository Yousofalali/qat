//! `qat-immunity` CLI: run, sign and verify the deterministic immunity loop.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use qat_immunity::{
    build_bundle, decode_and_fold, default_guest_wasm, demo_signing_key, deny_rules_store,
    derive_rule, format_seed, learn_from_incident, load_pinned_incident_bundle, load_signing_key,
    parse_seed, stage_guest_wasm, verify_bundle_file, verify_incident_bundle, verify_with_wasm,
    Family, WasmEvidence, DEMO_KEY_SOURCE, IMMUNITY_VERSION, KEY_FILE_SOURCE, MIN_MUTATION_COUNT,
};
use rand::RngCore;

#[derive(Parser)]
#[command(
    name = "qat-immunity",
    version = "2.0.0",
    about = "QAT self-healing WASI immunity loop: derive filter -> verify 500+ mutations -> Ed25519-sign -> wasmtime check"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the full loop for a seed (or attack description) and write signed artifacts.
    Demo(DemoArgs),
    /// Re-verify a signed bundle: signature, derived rule, digest, mutations and benign controls.
    Verify(VerifyArgs),
    /// Evaluate one target string against a rule derived from (family, seed).
    Evaluate(EvaluateArgs),
    /// Generate a random Ed25519 signing key (64 hex chars) for --key-file.
    Keygen(KeygenArgs),
    /// Learn a signed incident bundle from one blocked target string.
    Learn(LearnArgs),
    /// Verify an incident bundle and, with --issuer, require the pinned key.
    VerifyIncident(VerifyIncidentArgs),
}

#[derive(Args)]
struct DemoArgs {
    /// PRNG seed, decimal or 0x-prefixed hex.
    #[arg(long, default_value = "42")]
    seed: String,
    /// Force a filter family: path-traversal, homoglyph, smuggling.
    #[arg(long)]
    family: Option<String>,
    /// Novel attack description; keyword-classified into a vetted family.
    #[arg(long)]
    attack: Option<String>,
    /// Output directory for the bundle and deny-rule projection.
    #[arg(long, default_value = "dist", value_name = "DIR")]
    out: PathBuf,
    /// 32-byte hex Ed25519 seed file. Omit to use the reproducible demo key (NOT secret).
    #[arg(long, value_name = "FILE")]
    key_file: Option<PathBuf>,
    /// Prebuilt wasm32-wasip2 filter guest to execute under wasmtime.
    #[arg(long, value_name = "FILE")]
    wasm: Option<PathBuf>,
    /// Do not execute a wasm guest even if one is available.
    #[arg(long)]
    no_wasm: bool,
    /// Print a machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    /// Signed bundle written by `qat-immunity demo`.
    bundle: PathBuf,
    /// Prebuilt wasm32-wasip2 filter guest to execute under wasmtime.
    #[arg(long, value_name = "FILE")]
    wasm: Option<PathBuf>,
    /// Do not execute a wasm guest even if one is available.
    #[arg(long)]
    no_wasm: bool,
    /// Print a machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct EvaluateArgs {
    /// Filter family: path-traversal, homoglyph, smuggling.
    #[arg(long)]
    family: Option<String>,
    /// Seed used to derive the rule (and the protected label for homoglyph).
    #[arg(long, default_value = "42")]
    seed: String,
    /// Override the protected label for a homoglyph rule.
    #[arg(long)]
    protected: Option<String>,
    /// Target string to evaluate (for example a path, label or query value).
    #[arg(long)]
    target: String,
    /// Print JSON instead of one line.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct KeygenArgs {
    /// Destination for the 64-hex-character key seed.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// Overwrite an existing key file.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct LearnArgs {
    /// Blocked target string the rule is derived from.
    #[arg(long)]
    incident: String,
    /// Tool that was blocked, recorded in the bundle.
    #[arg(long, default_value = "")]
    tool: String,
    /// Destination for the signed `qat.immunity-incident/1` bundle.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// 32-byte hex Ed25519 seed file. Required: the public demo key is not
    /// accepted for incident bundles the proxy will enforce.
    #[arg(long, value_name = "FILE")]
    key_file: PathBuf,
    /// Print a machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyIncidentArgs {
    /// Signed incident bundle written by `qat-immunity learn`.
    bundle: PathBuf,
    /// Pinned issuer public key (64 hex characters).
    #[arg(long, value_name = "HEX")]
    issuer: Option<String>,
    /// Print a machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("qat-immunity: error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Demo(args) => run_demo(args),
        Command::Verify(args) => run_verify(args),
        Command::Evaluate(args) => run_evaluate(args),
        Command::Keygen(args) => run_keygen(args),
        Command::Learn(args) => run_learn(args),
        Command::VerifyIncident(args) => run_verify_incident(args),
    }
}

fn run_learn(args: LearnArgs) -> Result<()> {
    let signing = load_signing_key(&args.key_file)?;
    let (bundle, hash) =
        learn_from_incident(&args.incident, &args.tool, &signing, KEY_FILE_SOURCE)?;
    write_json(&args.out, &bundle)?;
    let issuer = hex::encode(signing.verifying_key().to_bytes());
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "path": args.out.display().to_string(),
                "bundle_hash": hash,
                "issuer_public_key": issuer,
                "family": bundle["family"],
                "rule_wire": bundle["rule_wire"],
            }))?
        );
    } else {
        println!(
            "incident bundle written: {} family={} issuer={} hash={}",
            args.out.display(),
            bundle["family"].as_str().unwrap_or(""),
            &issuer[..16],
            &hash[..16]
        );
    }
    Ok(())
}

fn run_verify_incident(args: VerifyIncidentArgs) -> Result<()> {
    let verified = if let Some(issuer) = &args.issuer {
        load_pinned_incident_bundle(&args.bundle, issuer)?
    } else {
        let raw = std::fs::read_to_string(&args.bundle)
            .with_context(|| format!("reading incident bundle {}", args.bundle.display()))?;
        let value: serde_json::Value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing incident bundle {}", args.bundle.display()))?;
        verify_incident_bundle(&value)?
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "incident": verified.incident,
                "family": verified.rule.family.as_str(),
                "rule_wire": verified.rule_wire,
                "issuer_public_key": verified.issuer_public_key,
                "bundle_hash": verified.bundle_hash,
                "issuer_pinned": args.issuer.is_some(),
            }))?
        );
    } else {
        println!(
            "incident bundle verified: family={} issuer={} hash={} pinned={}",
            verified.rule.family.as_str(),
            &verified.issuer_public_key[..16],
            &verified.bundle_hash[..16],
            args.issuer.is_some()
        );
    }
    Ok(())
}

/// Keyword-classify a free-form attack description into one of the vetted
/// families. Deliberately conservative: unknown or ambiguous descriptions are
/// refused rather than silently mapped to a rule.
fn classify_description(description: &str) -> Result<Family> {
    let lower = description.to_ascii_lowercase();
    let smuggling = [
        "smuggl",
        "crlf",
        "cr-lf",
        "%0d",
        "%0a",
        "header injection",
        "request splitting",
        "newline injection",
        "line break",
    ]
    .iter()
    .any(|keyword| lower.contains(keyword))
        || description.contains('\r')
        || description.contains('\n');
    let homoglyph = [
        "homoglyph",
        "confusable",
        "lookalike",
        "look-alike",
        "punycode",
        "typosquat",
        "spoof",
        "cyrillic",
        "greek",
    ]
    .iter()
    .any(|keyword| lower.contains(keyword));
    let path = [
        "traversal",
        "directory",
        "dot-dot",
        "dotdot",
        "parent path",
        "path escape",
        "escape the root",
    ]
    .iter()
    .any(|keyword| lower.contains(keyword))
        || lower.contains("..")
        || lower.contains("%2e")
        || description.contains('\\');

    let mut matched = Vec::new();
    if smuggling {
        matched.push(Family::Smuggling);
    }
    if homoglyph {
        matched.push(Family::Homoglyph);
    }
    if path {
        matched.push(Family::PathTraversal);
    }
    if matched.is_empty() && !description.is_ascii() {
        // Non-ASCII, otherwise unclassified: offer the homoglyph family.
        matched.push(Family::Homoglyph);
    }
    match matched.len() {
        0 => bail!(
            "attack description does not map to a vetted family (path_traversal, homoglyph, smuggling); refusing to invent a detector. Pass --family explicitly."
        ),
        1 => Ok(matched[0]),
        _ => bail!(
            "attack description matches multiple families ({:?}); pass --family explicitly",
            matched.iter().map(|family| family.as_str()).collect::<Vec<_>>()
        ),
    }
}

fn resolve_family(explicit: Option<&str>, attack: Option<&str>, seed: u64) -> Result<Family> {
    let classified = match attack {
        Some(description) => Some(classify_description(description)?),
        None => None,
    };
    if let Some(raw) = explicit {
        let family = Family::parse(raw).ok_or_else(|| {
            anyhow!("unknown family `{raw}`; expected path-traversal, homoglyph or smuggling")
        })?;
        if let Some(other) = classified {
            if other != family {
                bail!(
                    "--attack description classifies as `{}` but --family says `{}`; resolve the conflict",
                    other.as_str(),
                    family.as_str()
                );
            }
        }
        return Ok(family);
    }
    if let Some(family) = classified {
        return Ok(family);
    }
    Ok(Family::from_seed(seed))
}

fn write_json(path: &Path, value: &serde_json::Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn resolve_wasm(args_wasm: Option<&PathBuf>, no_wasm: bool) -> Option<PathBuf> {
    if no_wasm {
        return None;
    }
    match args_wasm {
        Some(path) => Some(path.clone()),
        None => default_guest_wasm(),
    }
}

fn run_demo(args: DemoArgs) -> Result<()> {
    let seed = parse_seed(&args.seed)?;
    let family = resolve_family(args.family.as_deref(), args.attack.as_deref(), seed)?;

    let (signing, key_source) = match &args.key_file {
        Some(path) => (load_signing_key(path)?, KEY_FILE_SOURCE),
        None => (demo_signing_key(seed), DEMO_KEY_SOURCE),
    };

    let built = build_bundle(seed, family, args.attack.as_deref(), &signing, key_source)?;
    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("creating output directory {}", args.out.display()))?;
    let short_id = &built.capsule_hash[..16];
    let capsule_path = args.out.join(format!("immunity-{short_id}.capsule.json"));
    write_json(&capsule_path, &built.value)?;
    let projection = deny_rules_store(&built.value, &built.capsule_hash)?;
    let rules_path = args
        .out
        .join(format!("immunity-{short_id}.deny-rules.json"));
    write_json(&rules_path, &projection)?;

    let mut wasm_evidence: Option<WasmEvidence> = None;
    let mut wasm_skipped: Option<String> = None;
    match resolve_wasm(args.wasm.as_ref(), args.no_wasm) {
        Some(source) => {
            let mut evidence = verify_with_wasm(&source, family, seed)
                .with_context(|| format!("verifying via wasmtime guest {}", source.display()))?;
            let staged = stage_guest_wasm(&source, &args.out)?;
            evidence.wasm_path = staged.display().to_string();
            wasm_evidence = Some(evidence);
        }
        None if !args.no_wasm => {
            wasm_skipped = Some(
                "no wasm32-wasip2 guest build found; build with: cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release"
                    .to_string(),
            );
        }
        None => {}
    }

    if args.json {
        let summary = serde_json::json!({
            "ok": true,
            "version": IMMUNITY_VERSION,
            "bundle_path": capsule_path.display().to_string(),
            "deny_rules_path": rules_path.display().to_string(),
            "capsule_hash": built.capsule_hash,
            "issuer_public_key": built.value.get("issuer_public_key").cloned().unwrap_or(serde_json::Value::Null),
            "key_source": key_source,
            "verification": built.report.to_json(),
            "wasm": wasm_evidence,
            "wasm_skipped": wasm_skipped,
            "honest_scope": "finite seeded corpus of 600 mutations per rule; zero escapes here is not a proof of universality",
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("qat-immunity {IMMUNITY_VERSION} — deterministic immunity loop");
        println!(
            "seed      {}  family {}  key {}",
            format_seed(seed),
            family.as_str(),
            key_source
        );
        println!("attack    {:?}", built.report.attack_target);
        println!(
            "rule      {} — {}",
            derive_rule(family, seed).id(),
            derive_rule(family, seed).describe()
        );
        println!(
            "verify    {}/{} mutations blocked; {}/{} benign controls allowed (floor {})",
            built.report.blocked,
            built.report.mutation_count,
            built.report.benign_allowed,
            built.report.benign_count,
            MIN_MUTATION_COUNT
        );
        println!("digest    {}", built.report.mutation_digest);
        println!(
            "bundle    {}  (Ed25519 issuer {}, hash {})",
            capsule_path.display(),
            built
                .value
                .get("issuer_public_key")
                .and_then(serde_json::Value::as_str)
                .map(|key| &key[..key.len().min(16)])
                .unwrap_or("?"),
            short_id
        );
        println!(
            "rules     {} (exact-target projection only; see docs/IMMUNITY.md)",
            rules_path.display()
        );
        if let Some(evidence) = &wasm_evidence {
            println!(
                "wasm      {} — {}/{} mutations blocked, {}/{} benign allowed, host agreement={} [{}]",
                evidence.wasm_path,
                evidence.mutations_blocked,
                evidence.mutations_checked,
                evidence.benign_allowed,
                evidence.benign_checked,
                evidence.host_agreement,
                evidence.engine
            );
        } else if let Some(reason) = &wasm_skipped {
            println!("wasm      SKIPPED — {reason}");
        } else {
            println!("wasm      skipped (--no-wasm)");
        }
        if key_source == DEMO_KEY_SOURCE {
            println!(
                "note      key is seed-derived and PUBLIC: demo plumbing only, not a trust anchor"
            );
        }
    }
    Ok(())
}

fn run_verify(args: VerifyArgs) -> Result<()> {
    let verified = verify_bundle_file(&args.bundle)?;
    let mut wasm_evidence: Option<WasmEvidence> = None;
    let mut wasm_skipped: Option<String> = None;
    match resolve_wasm(args.wasm.as_ref(), args.no_wasm) {
        Some(source) => {
            wasm_evidence = Some(verify_with_wasm(&source, verified.family, verified.seed)?);
        }
        None if !args.no_wasm => {
            wasm_skipped = Some(
                "no wasm32-wasip2 guest build found; build with: cargo build --manifest-path crates/qat-immunity/guest/Cargo.toml --target wasm32-wasip2 --release"
                    .to_string(),
            );
        }
        None => {}
    }

    if args.json {
        let summary = serde_json::json!({
            "ok": true,
            "bundle_path": args.bundle.display().to_string(),
            "family": verified.family.as_str(),
            "seed": format_seed(verified.seed),
            "rule_id": verified.rule.id(),
            "issuer_public_key": verified.issuer_public_key,
            "capsule_hash": verified.capsule_hash,
            "mutation_count": verified.mutation_count,
            "mutation_digest": verified.mutation_digest,
            "signature_verified": true,
            "rules_reverified": true,
            "wasm": wasm_evidence,
            "wasm_skipped": wasm_skipped,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "verified: {} — signature OK; rule {}; seed {}; {}/{} mutations blocked; benign controls allowed; digest {}",
            args.bundle.display(),
            verified.rule.id(),
            format_seed(verified.seed),
            verified.mutation_count,
            verified.mutation_count,
            verified.mutation_digest
        );
        println!(
            "issuer {}; hash {}",
            verified.issuer_public_key, verified.capsule_hash
        );
        if let Some(evidence) = &wasm_evidence {
            println!(
                "wasm: {} — {}/{} mutations blocked, {}/{} benign allowed, host agreement={}",
                evidence.wasm_path,
                evidence.mutations_blocked,
                evidence.mutations_checked,
                evidence.benign_allowed,
                evidence.benign_checked,
                evidence.host_agreement
            );
        } else if let Some(reason) = &wasm_skipped {
            println!("wasm: SKIPPED — {reason}");
        } else {
            println!("wasm: skipped (--no-wasm)");
        }
    }
    Ok(())
}

fn run_evaluate(args: EvaluateArgs) -> Result<()> {
    let seed = parse_seed(&args.seed)?;
    let family = match args.family.as_deref() {
        Some(raw) => Family::parse(raw).ok_or_else(|| {
            anyhow!("unknown family `{raw}`; expected path-traversal, homoglyph or smuggling")
        })?,
        None => Family::from_seed(seed),
    };
    let mut rule = derive_rule(family, seed);
    if family == Family::Homoglyph {
        if let Some(protected) = &args.protected {
            rule.protected = Some(protected.clone());
        }
    }
    let verdict = qat_immunity::evaluate(&rule, &args.target);
    if args.json {
        let summary = serde_json::json!({
            "blocked": verdict.blocked,
            "reason": verdict.reason,
            "family": family.as_str(),
            "rule_id": rule.id(),
            "rule_wire": rule.encode(),
            "target": args.target,
            "normalized": decode_and_fold(&args.target),
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "{} {}  (rule {}, normalized {:?})",
            if verdict.blocked { "BLOCK" } else { "ALLOW" },
            verdict.reason,
            rule.id(),
            decode_and_fold(&args.target)
        );
    }
    Ok(())
}

fn run_keygen(args: KeygenArgs) -> Result<()> {
    if args.out.exists() && !args.force {
        bail!(
            "{} already exists; pass --force to overwrite",
            args.out.display()
        );
    }
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let signing = SigningKey::from_bytes(&seed);
    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    std::fs::write(&args.out, format!("{}\n", hex::encode(seed)))
        .with_context(|| format!("writing key {}", args.out.display()))?;
    println!(
        "key generated: {} — issuer public key {}",
        args.out.display(),
        hex::encode(signing.verifying_key().to_bytes())
    );
    Ok(())
}
