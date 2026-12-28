//! `qat approve` — experimental local exact-call approval binding.
//!
//! **Status: experimental prototype.** This command wires the `qat-approval`
//! crate into the CLI for local use: build a canonical action envelope from
//! strict raw tool arguments, sign an Ed25519 ticket over its approval digest,
//! verify it, compare the actually-supplied payload and target state against
//! the approved digests, and consume the single-use id in a
//! durable on-disk registry.
//!
//! It is **not** the full `qat-exact-call.*` wire profile drafted in
//! `docs/EXACT_CALL_APPROVAL.md`: it does not implement RFC 8785 JCS, browser
//! registration ceremonies, credential discovery, remote target observation,
//! automatic gateway dispatch or signed Aegis receipt binding. The extra
//! `webauthn-verify` command checks a pinned-key WebAuthn `webauthn.get`
//! assertion (ES256/EdDSA, origin, RP hash, UP/UV flags, signature counter)
//! over an envelope digest; it is a verifier building block, not a full
//! relying party. A local secret-key signature proves possession of that key,
//! not a human's presence at an out-of-band authenticator. Local consume
//! records are experimental, not signed Aegis release receipts.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use clap::{Args, Subcommand, ValueEnum};
use qat_approval::{
    canonical_encode_json, digest_arguments_json, digest_target_state_json, generate_single_use_id,
    parse_verifying_key_hex, verify_and_consume, verify_webauthn_assertion, verifying_key_hex,
    ActionEnvelope, ApprovalContext, ApprovalTicket, Claim, CredentialRegistry, Digest,
    FileRegistry, SideEffectClass, SigningKey, SingleUseRegistry, WebAuthnAlgorithm,
    WebAuthnAssertion, WebAuthnExpectations, ACTION_ENVELOPE_SCHEMA, MAX_LIMITS_CANONICAL_BYTES,
};
use rand::{rngs::OsRng, RngCore};
use serde_json::json;

/// Arguments for `qat approve`.
#[derive(Debug, Args)]
pub struct ApproveArgs {
    #[command(subcommand)]
    pub command: ApproveCommands,
}

/// Experimental exact-call approval subcommands.
#[derive(Debug, Subcommand)]
pub enum ApproveCommands {
    /// Generate a local Ed25519 approver key; writes the secret hex file and `<out>.pub`.
    Keygen(ApproveKeygenArgs),
    /// Compute an action envelope and approval digest from strict raw call inputs.
    Request(ApproveRequestArgs),
    /// Sign one approval ticket over an envelope digest, nonce and expiry (local Ed25519 prototype).
    Sign(ApproveSignArgs),
    /// Verify a ticket, compare the required dispatched payload/target-state digests, then durably consume it.
    Verify(ApproveVerifyArgs),
    /// Experimental: verify a WebAuthn webauthn.get assertion (ES256 or EdDSA) over an envelope's approval digest.
    WebauthnVerify(ApproveWebauthnArgs),
    /// Experimental: authorize a credential by registry role/scope with audience bound to the signed envelope server, verify its WebAuthn assertion, consume its single-use id, and optionally persist the sign counter under a lock.
    RegistryVerify(ApproveRegistryVerifyArgs),
}

/// `qat approve registry-verify` — registry role policy + pinned WebAuthn verification.
#[derive(Debug, Args)]
pub struct ApproveRegistryVerifyArgs {
    /// Credential registry JSON file.
    #[arg(long)]
    pub registry: PathBuf,
    /// Optional pinned SHA-256 digest of the exact registry JSON file bytes (`sha256:` + 64 lowercase hex). Fails closed on mismatch; trust must come from outside this CLI.
    #[arg(long)]
    pub registry_digest: Option<String>,
    /// Durable single-use marker directory; every accepted assertion consumes the envelope's single-use id. Required.
    #[arg(long)]
    pub state_dir: PathBuf,
    /// Action envelope whose approval_digest the assertion must answer.
    #[arg(long)]
    pub envelope: PathBuf,
    /// WebAuthn assertion JSON file.
    #[arg(long)]
    pub assertion: PathBuf,
    /// Audience/gate identifier. Must exactly equal the signed envelope's `server` field; it is checked against the registry allowlist and bound through the signed approval digest.
    #[arg(long)]
    pub audience: String,
    #[arg(long)]
    pub rp_id: String,
    #[arg(long)]
    pub origin: String,
    /// Optional extra requirement that the registry role equal this value.
    #[arg(long)]
    pub require_role: Option<String>,
    /// Persist the incremented WebAuthn signature counter back to the registry after verification (cooperative `<registry>.lock` + atomic replace).
    #[arg(long)]
    pub update_registry: bool,
    /// Write local verification record JSON here.
    #[arg(long)]
    pub receipt_out: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// CLI spelling of the pinned WebAuthn assertion algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WebauthnAlgArg {
    /// ECDSA P-256 with SHA-256, ASN.1 DER signature.
    Es256,
    /// Ed25519 raw 64-byte signature.
    Eddsa,
}

impl From<WebauthnAlgArg> for WebAuthnAlgorithm {
    fn from(value: WebauthnAlgArg) -> Self {
        match value {
            WebauthnAlgArg::Es256 => WebAuthnAlgorithm::Es256,
            WebauthnAlgArg::Eddsa => WebAuthnAlgorithm::EdDsa,
        }
    }
}

/// `qat approve webauthn-verify` — pinned-key assertion verification building block.
#[derive(Debug, Args)]
pub struct ApproveWebauthnArgs {
    /// Action envelope whose approval_digest the assertion must answer.
    #[arg(long)]
    pub envelope: PathBuf,
    /// JSON file with credential_id_b64url, client_data_json_b64url, authenticator_data_b64url, signature_b64url.
    #[arg(long)]
    pub assertion: PathBuf,
    /// Pinned expected credential id, base64url without padding.
    #[arg(long)]
    pub credential_id_b64url: String,
    /// File containing the pinned public key as hex: 65-byte uncompressed SEC1 for ES256, 32 bytes for EdDSA.
    #[arg(long)]
    pub public_key_file: PathBuf,
    #[arg(long, value_enum)]
    pub algorithm: WebauthnAlgArg,
    /// Exact expected RP ID (hashed for authenticatorData comparison).
    #[arg(long)]
    pub rp_id: String,
    /// Exact expected clientDataJSON origin, e.g. https://gate.example.
    #[arg(long)]
    pub origin: String,
    /// Last accepted signature counter for this credential (0 if none/unsupported).
    #[arg(long, default_value_t = 0)]
    pub previous_sign_count: u32,
    /// Do not require the user-verified flag (user-present is still required).
    #[arg(long)]
    pub allow_unverified_user: bool,
    #[arg(long)]
    pub json: bool,
}

/// CLI spelling of the prototype side-effect class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SideEffectArg {
    /// No intended persistent effect.
    #[value(name = "read-only")]
    ReadOnly,
    /// Effect can be compensated.
    Reversible,
    /// Effect cannot be reliably undone.
    Irreversible,
}

impl From<SideEffectArg> for SideEffectClass {
    fn from(value: SideEffectArg) -> Self {
        match value {
            SideEffectArg::ReadOnly => SideEffectClass::ReadOnly,
            SideEffectArg::Reversible => SideEffectClass::Reversible,
            SideEffectArg::Irreversible => SideEffectClass::Irreversible,
        }
    }
}

/// `qat approve keygen`.
#[derive(Debug, Args)]
pub struct ApproveKeygenArgs {
    /// Secret key output path (32-byte Ed25519 seed as 64 lowercase hex chars). Never share it.
    #[arg(long)]
    pub out: PathBuf,
    /// Overwrite existing key files.
    #[arg(long)]
    pub force: bool,
    /// Emit machine-readable JSON (public key and paths only; never the secret).
    #[arg(long)]
    pub json: bool,
}

/// `qat approve request`.
#[derive(Debug, Args)]
pub struct ApproveRequestArgs {
    #[arg(long)]
    pub server: String,
    #[arg(long)]
    pub tool: String,
    #[arg(long)]
    pub operation: String,
    /// Raw JSON file with the exact tool arguments. Duplicate keys, floats and non-NFC text are rejected.
    #[arg(long)]
    pub arguments_file: PathBuf,
    /// Opaque target resource identifier (for example account:ops-17 or file:///srv/report).
    #[arg(long)]
    pub target: String,
    /// Raw JSON file with the observed target state bound into the approval.
    #[arg(long)]
    pub target_state_file: PathBuf,
    #[arg(long, value_enum)]
    pub side_effect: SideEffectArg,
    /// Optional intended recipient (must already be NFC).
    #[arg(long)]
    pub recipient: Option<String>,
    /// Optional raw JSON object of policy limits (integer-only, strict keys).
    #[arg(long)]
    pub limits_file: Option<PathBuf>,
    #[arg(long)]
    pub expected_postcondition: String,
    /// Policy snapshot digest, `sha256:` + 64 lowercase hex.
    #[arg(long)]
    pub policy_digest: String,
    /// Envelope lifetime in seconds (must stay within the prototype's maximum).
    #[arg(long, default_value_t = 600)]
    pub ttl_secs: i64,
    /// Optional explicit issue time (Unix seconds); defaults to the current clock.
    #[arg(long)]
    pub now: Option<i64>,
    /// Optional explicit single-use id; otherwise generated.
    #[arg(long)]
    pub single_use_id: Option<String>,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long)]
    pub json: bool,
}

/// `qat approve sign`.
#[derive(Debug, Args)]
pub struct ApproveSignArgs {
    #[arg(long)]
    pub envelope: PathBuf,
    #[arg(long)]
    pub approver_key_file: PathBuf,
    /// Challenge nonce generated by the gate/request side (16..=128 chars of A-Za-z0-9_-).
    #[arg(long)]
    pub nonce: String,
    /// Ticket lifetime in seconds; may not extend past the envelope expiry.
    #[arg(long, default_value_t = 300)]
    pub ttl_secs: i64,
    /// Optional explicit issue time (Unix seconds); defaults to the current clock.
    #[arg(long)]
    pub now: Option<i64>,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long)]
    pub json: bool,
}

/// `qat approve verify`.
#[derive(Debug, Args)]
pub struct ApproveVerifyArgs {
    #[arg(long)]
    pub envelope: PathBuf,
    #[arg(long)]
    pub ticket: PathBuf,
    #[arg(long)]
    pub public_key_file: PathBuf,
    #[arg(long)]
    pub nonce: String,
    /// Durable single-use marker directory (must be protected from rollback/copying).
    #[arg(long)]
    pub state_dir: PathBuf,
    /// Raw JSON file actually about to be dispatched; its digest must equal the approved one. Required.
    #[arg(long)]
    pub arguments_file: Option<PathBuf>,
    /// Raw JSON target state actually observed; requires --target and must equal the approved digest. Required.
    #[arg(long)]
    pub target_state_file: Option<PathBuf>,
    #[arg(long)]
    pub target: Option<String>,
    /// Optional path for a local JSON verification/consume record (not a signed release receipt).
    #[arg(long)]
    pub receipt_out: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

fn now_unix() -> Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system clock does not fit in i64")
}

fn read_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

fn is_symlink_or_reparse(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn hard_link_count(metadata: &fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        return Some(metadata.nlink());
    }
    #[cfg(not(unix))]
    {
        // As of Rust 1.101, std::os::windows::fs::MetadataExt::number_of_links
        // (and volume_serial_number/file_index) are still unstable under
        // `windows_by_handle`. We cannot reject a Windows hardlink target by
        // link count without unsafe/FFI, but atomic rename below replaces the
        // destination directory entry and never truncates the target inode, so
        // the other hardlink(s) keep their original bytes.
        let _ = metadata;
        None
    }
}

fn reject_unsafe_existing_target(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if is_symlink_or_reparse(&metadata) {
                bail!(
                    "refusing to replace {}: destination is a symlink/reparse point",
                    path.display()
                );
            }
            if metadata.is_dir() {
                bail!(
                    "refusing to replace {}: destination is a directory",
                    path.display()
                );
            }
            if !metadata.is_file() {
                bail!(
                    "refusing to replace {}: destination is not a regular file",
                    path.display()
                );
            }
            if let Some(links) = hard_link_count(&metadata) {
                if links > 1 {
                    bail!(
                        "refusing to replace {}: destination has {links} hard links (nlink > 1)",
                        path.display()
                    );
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("cannot inspect destination {}", path.display()))
        }
    }
}

fn create_unique_temp_file(parent: &Path) -> Result<(PathBuf, fs::File)> {
    for _ in 0..64 {
        let mut random = [0u8; 16];
        OsRng.fill_bytes(&mut random);
        let temp_path = parent.join(format!(
            ".qat-approval-tmp-{}-{}",
            std::process::id(),
            hex::encode(random)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temp_path) {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot create temporary file in {}", parent.display())
                });
            }
        }
    }
    bail!(
        "cannot allocate a unique temporary file in {}",
        parent.display()
    )
}

#[cfg(unix)]
fn sync_parent_directory(parent: &Path) -> Result<()> {
    let directory = fs::File::open(parent)
        .with_context(|| format!("cannot open {} for sync", parent.display()))?;
    directory
        .sync_all()
        .with_context(|| format!("cannot sync {}", parent.display()))
}

#[cfg(not(unix))]
fn sync_parent_directory(_parent: &Path) -> Result<()> {
    // std has no portable directory-fsync primitive on Windows; file contents
    // are synced before the atomic replace, and directory-entry durability is
    // left to the filesystem (documented residual limit).
    Ok(())
}

fn write_pretty<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut text = serde_json::to_string_pretty(value).context("serialize JSON artifact")?;
    text.push('\n');
    if path.file_name().is_none() {
        bail!("output path {} has no file name", path.display());
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    reject_unsafe_existing_target(path)?;
    let (temp_path, mut file) = create_unique_temp_file(parent)?;
    let result = (|| -> Result<()> {
        file.write_all(text.as_bytes())
            .with_context(|| format!("cannot write temporary file {}", temp_path.display()))?;
        file.flush()
            .with_context(|| format!("cannot flush temporary file {}", temp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot sync temporary file {}", temp_path.display()))?;
        // Re-check immediately before replace. On Unix this also rejects
        // nlink>1. The final rename is atomic and replaces the directory
        // entry itself, so it does not follow a symlink or truncate an
        // existing inode even if the target changes in the tiny race window.
        reject_unsafe_existing_target(path)?;
        fs::rename(&temp_path, path)
            .with_context(|| format!("cannot atomically replace {}", path.display()))?;
        sync_parent_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.flush()
        .with_context(|| format!("cannot flush {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot sync {}", path.display()))?;
    Ok(())
}

#[derive(Debug)]
struct RegistryLock {
    path: PathBuf,
}

impl Drop for RegistryLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn registry_lock_path(registry: &Path) -> PathBuf {
    let mut lock_name = registry.as_os_str().to_os_string();
    lock_name.push(".lock");
    PathBuf::from(lock_name)
}

fn acquire_registry_lock(registry: &Path) -> Result<RegistryLock> {
    acquire_registry_lock_with_wait(registry, Duration::from_secs(5))
}

fn acquire_registry_lock_with_wait(registry: &Path, wait: Duration) -> Result<RegistryLock> {
    let lock_path = registry_lock_path(registry);
    let deadline = Instant::now() + wait;
    loop {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&lock_path) {
            Ok(mut file) => {
                let contents = format!("pid={}\n", std::process::id());
                if let Err(error) = file
                    .write_all(contents.as_bytes())
                    .and_then(|_| file.flush())
                    .and_then(|_| file.sync_all())
                {
                    let _ = fs::remove_file(&lock_path);
                    return Err(error).with_context(|| {
                        format!("cannot write registry lock {}", lock_path.display())
                    });
                }
                return Ok(RegistryLock { path: lock_path });
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AlreadyExists
                        | std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if Instant::now() >= deadline {
                    bail!(
                        "credential registry is locked by another updater ({}; {error}); retry after it finishes, and remove the lock file only after confirming no updater is running",
                        lock_path.display()
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot acquire registry lock {}", lock_path.display())
                });
            }
        }
    }
}

fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let text = read_text(path)?;
    let bytes = hex::decode(text.trim()).context("approver key must be lowercase hex")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("approver secret key must decode to exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn read_verifying_key(path: &Path) -> Result<qat_approval::VerifyingKey> {
    let text = read_text(path)?;
    parse_verifying_key_hex(text.trim())
        .map_err(|error| anyhow!("invalid public key [{}]: {error}", error.code()))
}

fn run_keygen(args: &ApproveKeygenArgs) -> Result<()> {
    let mut public_path = args.out.as_os_str().to_os_string();
    public_path.push(".pub");
    let public_path = PathBuf::from(public_path);
    if !args.force {
        if args.out.exists() {
            bail!(
                "{} already exists; use --force to replace it",
                args.out.display()
            );
        }
        if public_path.exists() {
            bail!(
                "{} already exists; use --force to replace it",
                public_path.display()
            );
        }
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing = SigningKey::from_bytes(&seed);
    let public_hex = verifying_key_hex(&signing.verifying_key());
    let secret_hex = hex::encode(seed);
    if args.force {
        let _ = fs::remove_file(&args.out);
        let _ = fs::remove_file(&public_path);
    }
    write_new_file(&args.out, format!("{secret_hex}\n").as_bytes())?;
    write_new_file(&public_path, format!("{public_hex}\n").as_bytes())?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema": "qat-approval.local-keygen/1",
                "status": "experimental-prototype",
                "secret_key_path": args.out.display().to_string(),
                "public_key_path": public_path.display().to_string(),
                "public_key_hex": public_hex,
                "note": "Local Ed25519 key, not a WebAuthn/passkey credential. Keep the secret key private."
            }))?
        );
    } else {
        println!("experimental local approver key generated");
        println!("secret key : {} (keep private)", args.out.display());
        println!("public key : {} ({public_hex})", public_path.display());
    }
    Ok(())
}

fn run_request(args: &ApproveRequestArgs) -> Result<()> {
    let now = args.now.unwrap_or(now_unix()?);
    let expires = now
        .checked_add(args.ttl_secs)
        .ok_or_else(|| anyhow!("ttl_secs overflows i64"))?;
    let arguments_raw = read_text(&args.arguments_file)?;
    let arguments_digest = digest_arguments_json(&arguments_raw)
        .map_err(|error| anyhow!("arguments rejected [{}]: {error}", error.code()))?;
    let target_state_raw = read_text(&args.target_state_file)?;
    let target_state_digest = digest_target_state_json(&args.target, &target_state_raw)
        .map_err(|error| anyhow!("target state rejected [{}]: {error}", error.code()))?;
    let limits = if let Some(path) = &args.limits_file {
        let raw = read_text(path)?;
        // Strict raw scan first: duplicate keys do not survive serde_json parsing.
        canonical_encode_json("limits", &raw, MAX_LIMITS_CANONICAL_BYTES)
            .map_err(|error| anyhow!("limits rejected [{}]: {error}", error.code()))?;
        let value: serde_json::Value = serde_json::from_str(&raw).context("limits JSON")?;
        if !value.is_object() {
            bail!("limits must be a JSON object");
        }
        Some(value)
    } else {
        None
    };
    let policy_digest = qat_approval::Digest::parse(&args.policy_digest)
        .map_err(|error| anyhow!("policy digest rejected [{}]: {error}", error.code()))?;
    let envelope = ActionEnvelope {
        schema: ACTION_ENVELOPE_SCHEMA.to_string(),
        single_use_id: args
            .single_use_id
            .clone()
            .unwrap_or_else(generate_single_use_id),
        server: args.server.clone(),
        tool: args.tool.clone(),
        operation: args.operation.clone(),
        arguments_digest,
        target_state_digest,
        side_effect_class: args.side_effect.into(),
        recipient: args.recipient.clone(),
        limits,
        expected_postcondition: args.expected_postcondition.clone(),
        policy_digest,
        issued_at_unix: now,
        expires_at_unix: expires,
    };
    envelope
        .validate()
        .map_err(|error| anyhow!("envelope rejected [{}]: {error}", error.code()))?;
    let approval_digest = envelope
        .approval_digest()
        .map_err(|error| anyhow!("approval digest failed [{}]: {error}", error.code()))?;
    write_pretty(&args.out, &envelope)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema": "qat-approval.local-request/1",
                "status": "experimental-prototype",
                "envelope_path": args.out.display().to_string(),
                "action_envelope_schema": envelope.schema,
                "single_use_id": envelope.single_use_id,
                "approval_digest": approval_digest.to_string(),
                "arguments_digest": envelope.arguments_digest.to_string(),
                "target_state_digest": envelope.target_state_digest.to_string(),
                "issued_at_unix": now,
                "expires_at_unix": expires
            }))?
        );
    } else {
        println!(
            "experimental action envelope written: {}",
            args.out.display()
        );
        println!("single-use id  : {}", envelope.single_use_id);
        println!("approval digest: {approval_digest}");
        println!("valid window   : [{now}, {expires}) Unix seconds");
    }
    Ok(())
}

fn run_sign(args: &ApproveSignArgs) -> Result<()> {
    let now = args.now.unwrap_or(now_unix()?);
    let expires = now
        .checked_add(args.ttl_secs)
        .ok_or_else(|| anyhow!("ttl_secs overflows i64"))?;
    let raw = read_text(&args.envelope)?;
    let envelope = ActionEnvelope::from_json(&raw)
        .map_err(|error| anyhow!("envelope rejected [{}]: {error}", error.code()))?;
    let signing_key = read_signing_key(&args.approver_key_file)?;
    let ticket = ApprovalTicket::sign(&signing_key, &envelope, &args.nonce, now, expires)
        .map_err(|error| anyhow!("cannot sign ticket [{}]: {error}", error.code()))?;
    write_pretty(&args.out, &ticket)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema": "qat-approval.local-sign/1",
                "status": "experimental-prototype",
                "ticket_path": args.out.display().to_string(),
                "approval_digest": ticket.approval_digest.to_string(),
                "single_use_id": ticket.single_use_id,
                "nonce": ticket.nonce,
                "issued_at_unix": ticket.issued_at_unix,
                "expires_at_unix": ticket.expires_at_unix,
                "ceremony": "local-ed25519-prototype-not-webauthn"
            }))?
        );
    } else {
        println!(
            "experimental approval ticket written: {}",
            args.out.display()
        );
        println!("approval digest: {}", ticket.approval_digest);
        println!(
            "ticket window  : [{}, {}) Unix seconds",
            ticket.issued_at_unix, ticket.expires_at_unix
        );
        println!("ceremony       : local Ed25519 key (not WebAuthn/passkey)");
    }
    Ok(())
}

fn run_verify(args: &ApproveVerifyArgs) -> Result<()> {
    let now = now_unix()?;
    let raw_envelope = read_text(&args.envelope)?;
    let envelope = ActionEnvelope::from_json(&raw_envelope)
        .map_err(|error| anyhow!("envelope rejected [{}]: {error}", error.code()))?;
    let arguments_file = args.arguments_file.as_ref().ok_or_else(|| {
        anyhow!("--arguments-file is required: refusing to accept an unchecked dispatch")
    })?;
    let target_state_file = args.target_state_file.as_ref().ok_or_else(|| {
        anyhow!("--target-state-file is required: refusing to accept an unchecked target state")
    })?;
    let target = args.target.as_deref().ok_or_else(|| {
        anyhow!("--target is required: refusing to accept unchecked target state")
    })?;
    envelope
        .validate_at(now)
        .map_err(|error| anyhow!("envelope not currently valid [{}]: {error}", error.code()))?;
    let raw_ticket = read_text(&args.ticket)?;
    let ticket = ApprovalTicket::from_json(&raw_ticket)
        .map_err(|error| anyhow!("ticket rejected [{}]: {error}", error.code()))?;
    let verifying_key = read_verifying_key(&args.public_key_file)?;

    // Compare the actual outbound bytes / freshly observed state to the
    // approved commitments BEFORE consuming the single-use id. A mismatch must
    // not burn a legitimate approval, and the error names the exact digest.
    let raw = read_text(arguments_file)?;
    let actual = digest_arguments_json(&raw)
        .map_err(|error| anyhow!("dispatched arguments rejected [{}]: {error}", error.code()))?;
    if actual != envelope.arguments_digest {
        bail!(
            "dispatched payload mismatch: field `arguments_digest` approved={} observed={}",
            envelope.arguments_digest,
            actual
        );
    }
    let raw = read_text(target_state_file)?;
    let actual = digest_target_state_json(target, &raw)
        .map_err(|error| anyhow!("observed target state rejected [{}]: {error}", error.code()))?;
    if actual != envelope.target_state_digest {
        bail!(
            "observed post-state mismatch: field `target_state_digest` approved={} observed={}",
            envelope.target_state_digest,
            actual
        );
    }
    if let Some(path) = &args.receipt_out {
        reject_unsafe_existing_target(path).context("unsafe receipt target")?;
    }

    let registry = FileRegistry::open(&args.state_dir)
        .map_err(|error| anyhow!("durable registry error: {error}"))?;
    let verified = verify_and_consume(
        &envelope,
        &ticket,
        &verifying_key,
        &args.nonce,
        now,
        &registry,
    )
    .map_err(|error| anyhow!("approval rejected [{}]: {error}", error.code()))?;

    let record = json!({
        "schema": "qat-approval.local-consume/1",
        "status": "experimental-prototype",
        "single_use_id": verified.single_use_id,
        "approval_digest": verified.approval_digest.to_string(),
        "nonce": verified.nonce,
        "ticket_expires_at_unix": verified.ticket_expires_at_unix,
        "verified_at_unix": verified.verified_at_unix,
        "registry": "durable-file-registry",
        "arguments_digest_checked_against_dispatch": true,
        "target_state_digest_checked_against_observation": true,
        "ceremony": "local-ed25519-prototype-not-webauthn",
        "note": "Local prototype record, not a signed release receipt and not proof of human intent."
    });
    if let Some(path) = &args.receipt_out {
        write_pretty(path, &record)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("approval accepted and consumed");
        println!("single-use id  : {}", verified.single_use_id);
        println!("approval digest: {}", verified.approval_digest);
        println!("verified at    : {}", verified.verified_at_unix);
        println!("durable registry: {}", args.state_dir.display());
        if let Some(path) = &args.receipt_out {
            println!("local record   : {}", path.display());
        }
    }
    Ok(())
}

fn run_webauthn_verify(args: &ApproveWebauthnArgs) -> Result<()> {
    let now = now_unix()?;
    let raw_envelope = read_text(&args.envelope)?;
    let envelope = ActionEnvelope::from_json(&raw_envelope)
        .map_err(|error| anyhow!("envelope rejected [{}]: {error}", error.code()))?;
    envelope
        .validate_at(now)
        .map_err(|error| anyhow!("envelope not currently valid [{}]: {error}", error.code()))?;
    let digest = envelope
        .approval_digest()
        .map_err(|error| anyhow!("approval digest failed [{}]: {error}", error.code()))?;
    let raw_assertion = read_text(&args.assertion)?;
    let assertion: WebAuthnAssertion = serde_json::from_str(&raw_assertion)
        .context("assertion JSON is malformed or has unexpected fields")?;
    let credential_id = URL_SAFE_NO_PAD
        .decode(args.credential_id_b64url.trim())
        .context("--credential-id-b64url is not canonical base64url")?;
    let raw_key = read_text(&args.public_key_file)?;
    let public_key = hex::decode(raw_key.trim()).context("public key file must be hex")?;
    let verified = verify_webauthn_assertion(
        &assertion,
        &WebAuthnExpectations {
            approval_digest: &digest,
            rp_id: &args.rp_id,
            origin: &args.origin,
            credential_id: &credential_id,
            algorithm: args.algorithm.into(),
            public_key: &public_key,
            previous_sign_count: args.previous_sign_count,
            require_user_verification: !args.allow_unverified_user,
        },
    )
    .map_err(|error| anyhow!("WebAuthn assertion rejected: {error}"))?;
    let record = json!({
        "schema": "qat-approval.webauthn-verified/1",
        "status": "experimental-prototype",
        "algorithm": verified.algorithm,
        "approval_digest": verified.approval_digest,
        "credential_id_hex": verified.credential_id_hex,
        "sign_count": verified.sign_count,
        "user_present": verified.user_present,
        "user_verified": verified.user_verified,
        "counter_supported": verified.counter_supported,
        "rp_id": args.rp_id,
        "origin": args.origin,
        "note": "NON-GATING assertion check only: does not consume a single-use id and caller supplies previous counter. Use registry-verify with --state-dir for the gated route. Caller must bind execution + signed receipt. Not a full relying party."
    });
    if args.json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("WebAuthn assertion verified (experimental)");
        println!("approval digest: {}", verified.approval_digest);
        println!("sign count     : {}", verified.sign_count);
        println!("user verified  : {}", verified.user_verified);
    }
    Ok(())
}

fn run_registry_verify(args: &ApproveRegistryVerifyArgs) -> Result<()> {
    let now = now_unix()?;
    let raw_envelope = read_text(&args.envelope)?;
    let envelope = ActionEnvelope::from_json(&raw_envelope)
        .map_err(|error| anyhow!("envelope rejected [{}]: {error}", error.code()))?;
    envelope
        .validate_at(now)
        .map_err(|error| anyhow!("envelope not currently valid [{}]: {error}", error.code()))?;
    let digest = envelope
        .approval_digest()
        .map_err(|error| anyhow!("approval digest failed [{}]: {error}", error.code()))?;
    // The envelope has no separate audience field in schema v1. Bind the
    // WebAuthn/registry audience to the signed `server` field, which is part
    // of approval_digest, so one credential assertion cannot be replayed
    // against another audience/gate by only changing caller input.
    if args.audience != envelope.server {
        bail!(
            "audience binding mismatch: --audience {:?} must exactly equal signed envelope.server {:?}; audience is bound through the signed approval digest",
            args.audience,
            envelope.server
        );
    }
    let raw_assertion = read_text(&args.assertion)?;
    let assertion: WebAuthnAssertion = serde_json::from_str(&raw_assertion)
        .context("assertion JSON is malformed or has unexpected fields")?;
    let pinned_registry_digest = match &args.registry_digest {
        Some(text) => Some(
            Digest::parse(text)
                .map_err(|error| anyhow!("registry digest rejected [{}]: {error}", error.code()))?,
        ),
        None => None,
    };
    // Preflight paths before consuming the single-use id so obviously unsafe
    // links/reparse points fail without burning a legitimate approval.
    if args.update_registry {
        reject_unsafe_existing_target(&args.registry).context("unsafe registry update target")?;
    }
    if let Some(path) = &args.receipt_out {
        reject_unsafe_existing_target(path).context("unsafe receipt target")?;
    }
    let registry_lock = if args.update_registry {
        Some(acquire_registry_lock(&args.registry)?)
    } else {
        None
    };
    let raw_registry = read_text(&args.registry)?;
    let observed_registry_digest = Digest::sha256(raw_registry.as_bytes());
    if let Some(pinned) = &pinned_registry_digest {
        if pinned != &observed_registry_digest {
            bail!(
                "credential registry digest mismatch: pinned={pinned} observed={observed_registry_digest}"
            );
        }
    }
    let mut registry = CredentialRegistry::from_json(&raw_registry)
        .map_err(|error| anyhow!("credential registry rejected: {error}"))?;
    let ctx = ApprovalContext {
        audience: envelope.server.as_str(),
        rp_id: &args.rp_id,
        origin: &args.origin,
        operation: &envelope.operation,
        side_effect_class: envelope.side_effect_class,
        now_unix: now,
    };
    let entry = registry
        .authorize(&assertion.credential_id_b64url, &ctx)
        .map_err(|error| anyhow!("approver not authorized: {error}"))?
        .clone();
    if let Some(required) = &args.require_role {
        if &entry.approver_role != required {
            bail!(
                "approver role mismatch: required={required:?} registered={:?}",
                entry.approver_role
            );
        }
    }
    let credential_id = URL_SAFE_NO_PAD
        .decode(&entry.credential_id_b64url)
        .context("registered credential id is not canonical base64url")?;
    let public_key =
        hex::decode(&entry.public_key_hex).context("registered public key is not hex")?;
    let verified = verify_webauthn_assertion(
        &assertion,
        &WebAuthnExpectations {
            approval_digest: &digest,
            rp_id: &args.rp_id,
            origin: &args.origin,
            credential_id: &credential_id,
            algorithm: entry.algorithm,
            public_key: &public_key,
            previous_sign_count: entry.last_sign_count,
            require_user_verification: true,
        },
    )
    .map_err(|error| anyhow!("WebAuthn assertion rejected: {error}"))?;
    // Replay protection is explicit and durable: sign_count alone is not
    // sufficient (synced passkeys may always report zero). Claim the envelope
    // single-use id only after every authorization and signature check passed.
    let consumed = FileRegistry::open(&args.state_dir)
        .map_err(|error| anyhow!("durable registry error: {error}"))?;
    match consumed
        .claim(&envelope.single_use_id)
        .map_err(|error| anyhow!("durable registry error: {error}"))?
    {
        Claim::Fresh => {}
        Claim::Replay => bail!(
            "approval rejected [ticket_replayed]: single-use id {:?} was already consumed",
            envelope.single_use_id
        ),
    }
    if args.update_registry {
        registry
            .record_sign_count(&entry.credential_id_b64url, verified.sign_count)
            .map_err(|error| anyhow!("cannot persist sign counter: {error}"))?;
        write_pretty(&args.registry, &registry)?;
    }
    drop(registry_lock);
    let record = json!({
        "schema": "qat-approval.registry-verified/1",
        "status": "experimental-prototype",
        "approver_id": entry.approver_id,
        "approver_role": entry.approver_role,
        "audience": args.audience,
        "audience_binding": "must-equal-signed-envelope-server",
        "operation": envelope.operation,
        "side_effect_class": envelope.side_effect_class,
        "algorithm": verified.algorithm,
        "approval_digest": verified.approval_digest,
        "single_use_id": envelope.single_use_id,
        "single_use_consumed": true,
        "state_dir": args.state_dir.display().to_string(),
        "registry_digest": observed_registry_digest.to_string(),
        "registry_digest_pinned": pinned_registry_digest.is_some(),
        "registry_integrity": "unsigned-local-policy-optional-out-of-band-digest-pin",
        "credential_id_b64url": entry.credential_id_b64url,
        "sign_count": verified.sign_count,
        "previous_sign_count": entry.last_sign_count,
        "counter_supported": verified.counter_supported,
        "counter_persisted": args.update_registry,
        "rp_id": args.rp_id,
        "origin": args.origin,
        "verified_at_unix": now,
        "note": "Local experimental registry/role authorization and WebAuthn assertion verification. Audience must equal signed envelope.server. Registry is unsigned local policy; --registry-digest is an optional out-of-band pin. Not full relying party, gateway dispatch or signed Aegis receipt binding."
    });
    if let Some(path) = &args.receipt_out {
        write_pretty(path, &record)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("registry role authorized; WebAuthn assertion verified (experimental)");
        println!(
            "approver       : {} ({})",
            entry.approver_id, entry.approver_role
        );
        println!(
            "operation      : {} ({})",
            envelope.operation,
            envelope.side_effect_class.as_str()
        );
        println!(
            "sign count     : {} -> {}",
            entry.last_sign_count, verified.sign_count
        );
        println!("counter saved  : {}", args.update_registry);
    }
    Ok(())
}

/// Dispatch `qat approve`.
pub fn run_approve(args: ApproveArgs) -> Result<()> {
    match args.command {
        ApproveCommands::Keygen(args) => run_keygen(&args),
        ApproveCommands::Request(args) => run_request(&args),
        ApproveCommands::Sign(args) => run_sign(&args),
        ApproveCommands::Verify(args) => run_verify(&args),
        ApproveCommands::WebauthnVerify(args) => run_webauthn_verify(&args),
        ApproveCommands::RegistryVerify(args) => run_registry_verify(&args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use qat_approval::{
        generate_nonce, CredentialEntry, CredentialStatus, CREDENTIAL_REGISTRY_SCHEMA,
    };
    use sha2::{Digest as _, Sha256};
    use std::sync::{Arc, Barrier};

    fn now_secs() -> i64 {
        now_unix().unwrap()
    }

    fn fixture(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let args_path = dir.join("args.json");
        let state_path = dir.join("state.json");
        fs::write(
            &args_path,
            r#"{"to":"ops@example.test","amount":1250,"memo":"invoice 17"}"#,
        )
        .unwrap();
        fs::write(&state_path, r#"{"balance":5000,"pending":0}"#).unwrap();
        (args_path, state_path, dir.join("key.sec"))
    }

    fn request(dir: &Path, args_path: &Path, state_path: &Path) -> ApproveRequestArgs {
        ApproveRequestArgs {
            server: "mcp://payments.example".into(),
            tool: "transfer".into(),
            operation: "payments.transfer".into(),
            arguments_file: args_path.to_path_buf(),
            target: "account:ops-17".into(),
            target_state_file: state_path.to_path_buf(),
            side_effect: SideEffectArg::Irreversible,
            recipient: Some("ops@example.test".into()),
            limits_file: None,
            expected_postcondition:
                "recipient balance increases by 1250 and sender decreases by 1250".into(),
            policy_digest: format!("sha256:{}", "11".repeat(32)),
            ttl_secs: 600,
            now: Some(now_secs()),
            single_use_id: None,
            out: dir.join("envelope.json"),
            json: false,
        }
    }

    fn request_with_id(
        dir: &Path,
        single_use_id: &str,
        server: &str,
    ) -> (ApproveRequestArgs, ActionEnvelope) {
        let (args_path, state_path, _) = fixture(dir);
        let mut req = request(dir, &args_path, &state_path);
        req.server = server.into();
        req.single_use_id = Some(single_use_id.into());
        req.out = dir.join(format!("envelope-{single_use_id}.json"));
        run_request(&req).unwrap();
        let raw = fs::read_to_string(&req.out).unwrap();
        let envelope = ActionEnvelope::from_json(&raw).unwrap();
        (req, envelope)
    }

    struct WebAuthnFixture {
        assertion_json: String,
        credential_id_b64url: String,
        public_key_hex: String,
    }

    fn eddsa_assertion_fixture(
        envelope: &ActionEnvelope,
        rp_id: &str,
        origin: &str,
        sign_count: u32,
    ) -> WebAuthnFixture {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let credential_id = b"qat-cred-07";
        let digest = envelope.approval_digest().unwrap();
        let raw_digest = hex::decode(&digest.as_str()[7..]).unwrap();
        let challenge = URL_SAFE_NO_PAD.encode(raw_digest);
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        );
        let mut auth = Vec::new();
        auth.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth.push(0x05); // UP + UV
        auth.extend_from_slice(&sign_count.to_be_bytes());
        let mut message = auth.clone();
        message.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let signature = signing_key.sign(&message);
        let assertion = WebAuthnAssertion {
            credential_id_b64url: URL_SAFE_NO_PAD.encode(credential_id),
            client_data_json_b64url: URL_SAFE_NO_PAD.encode(client.as_bytes()),
            authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth),
            signature_b64url: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        };
        WebAuthnFixture {
            assertion_json: serde_json::to_string_pretty(&assertion).unwrap(),
            credential_id_b64url: assertion.credential_id_b64url,
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        }
    }

    fn credential_registry_fixture(
        credential_id_b64url: &str,
        public_key_hex: &str,
        allowed_audiences: Vec<String>,
        now: i64,
        last_sign_count: u32,
    ) -> CredentialRegistry {
        CredentialRegistry {
            schema: CREDENTIAL_REGISTRY_SCHEMA.into(),
            credentials: vec![CredentialEntry {
                credential_id_b64url: credential_id_b64url.into(),
                approver_id: "ops:payments-3".into(),
                approver_role: "payments-approver".into(),
                algorithm: WebAuthnAlgorithm::EdDsa,
                public_key_hex: public_key_hex.into(),
                allowed_audiences,
                allowed_rp_ids: vec!["gate.example".into()],
                allowed_origins: vec!["https://gate.example".into()],
                allowed_operations: vec!["payments.*".into()],
                allowed_side_effect_classes: vec![SideEffectClass::Irreversible],
                not_before_unix: now - 10,
                not_after_unix: now + 3600,
                status: CredentialStatus::Active,
                last_sign_count,
            }],
        }
    }

    fn registry_verify_args(
        envelope: PathBuf,
        assertion: PathBuf,
        registry: PathBuf,
        state_dir: PathBuf,
        audience: &str,
    ) -> ApproveRegistryVerifyArgs {
        ApproveRegistryVerifyArgs {
            registry,
            registry_digest: None,
            state_dir,
            envelope,
            assertion,
            audience: audience.into(),
            rp_id: "gate.example".into(),
            origin: "https://gate.example".into(),
            require_role: Some("payments-approver".into()),
            update_registry: false,
            receipt_out: None,
            json: false,
        }
    }

    #[test]
    fn full_local_flow_accepts_once_and_rejects_replay_after_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let (args_path, state_path, key_path) = fixture(dir);
        run_keygen(&ApproveKeygenArgs {
            out: key_path.clone(),
            force: false,
            json: false,
        })
        .unwrap();
        let req = request(dir, &args_path, &state_path);
        run_request(&req).unwrap();
        let nonce = generate_nonce();
        run_sign(&ApproveSignArgs {
            envelope: req.out.clone(),
            approver_key_file: key_path.clone(),
            nonce: nonce.clone(),
            ttl_secs: 300,
            now: Some(now_secs()),
            out: dir.join("ticket.json"),
            json: false,
        })
        .unwrap();
        let verify = ApproveVerifyArgs {
            envelope: req.out.clone(),
            ticket: dir.join("ticket.json"),
            public_key_file: PathBuf::from(format!("{}.pub", key_path.display())),
            nonce: nonce.clone(),
            state_dir: dir.join("state"),
            arguments_file: Some(args_path.clone()),
            target_state_file: Some(state_path.clone()),
            target: Some(req.target.clone()),
            receipt_out: Some(dir.join("consume.json")),
            json: false,
        };
        run_verify(&verify).unwrap();
        assert!(dir.join("consume.json").exists());
        assert_eq!(
            FileRegistry::open(dir.join("state"))
                .unwrap()
                .claimed_count()
                .unwrap(),
            1
        );

        // Same ticket + new registry instance models a process restart: replay is rejected.
        let err = run_verify(&verify).unwrap_err().to_string();
        assert!(
            err.contains("TicketReplayed")
                || err.contains("ticket_replayed")
                || err.contains("replay"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn mutated_dispatched_arguments_fail_with_named_digest_and_do_not_consume() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let (args_path, state_path, key_path) = fixture(dir);
        run_keygen(&ApproveKeygenArgs {
            out: key_path.clone(),
            force: false,
            json: false,
        })
        .unwrap();
        let req = request(dir, &args_path, &state_path);
        run_request(&req).unwrap();
        let nonce = generate_nonce();
        run_sign(&ApproveSignArgs {
            envelope: req.out.clone(),
            approver_key_file: key_path.clone(),
            nonce: nonce.clone(),
            ttl_secs: 300,
            now: Some(now_secs()),
            out: dir.join("ticket.json"),
            json: false,
        })
        .unwrap();
        let mutated = dir.join("mutated.json");
        fs::write(
            &mutated,
            r#"{"to":"ops@example.test","amount":1251,"memo":"invoice 17"}"#,
        )
        .unwrap();
        let err = run_verify(&ApproveVerifyArgs {
            envelope: req.out,
            ticket: dir.join("ticket.json"),
            public_key_file: PathBuf::from(format!("{}.pub", key_path.display())),
            nonce,
            state_dir: dir.join("state"),
            arguments_file: Some(mutated),
            target_state_file: Some(state_path),
            target: Some("account:ops-17".into()),
            receipt_out: None,
            json: false,
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("arguments_digest"),
            "error must name mismatched digest: {err}"
        );
        assert!(
            err.contains("approved="),
            "error must show approved digest: {err}"
        );
        assert!(
            err.contains("observed="),
            "error must show observed digest: {err}"
        );
        // A rejected dispatch must not burn the approval.
        assert_eq!(
            FileRegistry::open(dir.join("state"))
                .unwrap()
                .claimed_count()
                .unwrap(),
            0
        );
    }

    #[test]
    fn duplicate_json_keys_are_rejected_at_request_boundary() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let (args_path, state_path, _) = fixture(dir);
        let dup = dir.join("dup.json");
        fs::write(&dup, r#"{"amount":1250,"amount":9999}"#).unwrap();
        let mut req = request(dir, &args_path, &state_path);
        req.arguments_file = dup;
        let err = run_request(&req).unwrap_err().to_string();
        assert!(
            err.contains("duplicate") || err.contains("Duplicate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn write_pretty_replaces_regular_file_and_leaves_no_temp_files() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("artifact.json");
        fs::write(&path, "{\"old\":true}\n").unwrap();
        write_pretty(&path, &json!({"new": true, "value": 7})).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed, json!({"new": true, "value": 7}));
        let leftovers: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".qat-approval-tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn write_pretty_rejects_directory_destination() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("directory");
        fs::create_dir(&target).unwrap();
        let error = write_pretty(&target, &json!({"new": true}))
            .unwrap_err()
            .to_string();
        assert!(error.contains("directory"), "unexpected error: {error}");
    }

    #[cfg(unix)]
    #[test]
    fn write_pretty_rejects_hardlink_destination_and_preserves_victim() {
        let temp = tempfile::tempdir().unwrap();
        let victim = temp.path().join("victim.txt");
        let linked = temp.path().join("linked.json");
        fs::write(&victim, "ORIGINAL VICTIM CONTENT").unwrap();
        fs::hard_link(&victim, &linked).unwrap();
        let error = write_pretty(&linked, &json!({"replaced": true}))
            .unwrap_err()
            .to_string();
        assert!(error.contains("hard links"), "unexpected error: {error}");
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "ORIGINAL VICTIM CONTENT"
        );
        assert_eq!(
            fs::read_to_string(&linked).unwrap(),
            "ORIGINAL VICTIM CONTENT"
        );
    }

    #[cfg(windows)]
    #[test]
    fn write_pretty_atomic_replace_does_not_truncate_hardlink_victim() {
        let temp = tempfile::tempdir().unwrap();
        let victim = temp.path().join("victim.txt");
        let linked = temp.path().join("linked.json");
        fs::write(&victim, "ORIGINAL VICTIM CONTENT").unwrap();
        fs::hard_link(&victim, &linked).unwrap();
        // Stable std does not expose the Windows link count (windows_by_handle
        // is unstable), so the protection here is atomic rename: replace the
        // destination name without opening/truncating the original inode.
        write_pretty(&linked, &json!({"replaced": true})).unwrap();
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "ORIGINAL VICTIM CONTENT"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&linked).unwrap()).unwrap();
        assert_eq!(parsed, json!({"replaced": true}));
    }

    #[cfg(unix)]
    #[test]
    fn write_pretty_rejects_symlink_destination_and_preserves_victim() {
        let temp = tempfile::tempdir().unwrap();
        let victim = temp.path().join("victim.txt");
        let link = temp.path().join("link.json");
        fs::write(&victim, "ORIGINAL VICTIM CONTENT").unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let error = write_pretty(&link, &json!({"replaced": true}))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("symlink/reparse"),
            "unexpected error: {error}"
        );
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "ORIGINAL VICTIM CONTENT"
        );
    }

    #[cfg(windows)]
    #[test]
    fn write_pretty_rejects_windows_junction_destination() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target-dir");
        let junction = temp.path().join("junction-dir");
        fs::create_dir(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction)
            .arg(&target)
            .status();
        if !matches!(status, Ok(status) if status.success()) {
            eprintln!("skipping junction destination test: mklink /J was not permitted");
            return;
        }
        let error = write_pretty(&junction, &json!({"replaced": true}))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("symlink/reparse"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir(&junction);
    }

    #[test]
    fn registry_lock_is_exclusive_and_cleaned_up_on_drop() {
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry.json");
        let lock_path = registry_lock_path(&registry);
        let guard = acquire_registry_lock_with_wait(&registry, Duration::ZERO).unwrap();
        assert!(lock_path.exists());
        let error = acquire_registry_lock_with_wait(&registry, Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("locked by another updater"),
            "unexpected error: {error}"
        );
        drop(guard);
        assert!(!lock_path.exists());
        let guard = acquire_registry_lock_with_wait(&registry, Duration::ZERO).unwrap();
        drop(guard);
    }

    #[test]
    fn registry_verify_binds_audience_to_signed_envelope_server_and_consumes_once() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let now = now_secs();
        let server = "mcp://payments.example";
        let (req, envelope) = request_with_id(dir, "ec-audience-0001", server);
        let wf = eddsa_assertion_fixture(&envelope, "gate.example", "https://gate.example", 7);
        let assertion_path = dir.join("assertion.json");
        fs::write(&assertion_path, &wf.assertion_json).unwrap();
        let registry = credential_registry_fixture(
            &wf.credential_id_b64url,
            &wf.public_key_hex,
            vec![server.into(), "other-audience".into()],
            now,
            0,
        );
        let registry_path = dir.join("registry.json");
        write_pretty(&registry_path, &registry).unwrap();
        let state_dir = dir.join("state");

        // "other-audience" is allowlisted in the registry, but it is not the
        // signed envelope.server, so it must reject before consuming anything.
        let mut wrong = registry_verify_args(
            req.out.clone(),
            assertion_path.clone(),
            registry_path.clone(),
            state_dir.clone(),
            "other-audience",
        );
        wrong.update_registry = true;
        let error = run_registry_verify(&wrong).unwrap_err().to_string();
        assert!(
            error.contains("audience binding mismatch"),
            "unexpected error: {error}"
        );
        assert_eq!(
            FileRegistry::open(&state_dir)
                .unwrap()
                .claimed_count()
                .unwrap(),
            0
        );
        let unchanged =
            CredentialRegistry::from_json(&fs::read_to_string(&registry_path).unwrap()).unwrap();
        assert_eq!(unchanged.credentials[0].last_sign_count, 0);
        assert!(!registry_lock_path(&registry_path).exists());

        let mut accepted = registry_verify_args(
            req.out.clone(),
            assertion_path.clone(),
            registry_path.clone(),
            state_dir.clone(),
            server,
        );
        accepted.update_registry = true;
        run_registry_verify(&accepted).unwrap();
        assert_eq!(
            FileRegistry::open(&state_dir)
                .unwrap()
                .claimed_count()
                .unwrap(),
            1
        );
        let updated =
            CredentialRegistry::from_json(&fs::read_to_string(&registry_path).unwrap()).unwrap();
        assert_eq!(updated.credentials[0].last_sign_count, 7);
        assert!(!registry_lock_path(&registry_path).exists());

        // A fresh assertion with an advanced counter still cannot reuse the
        // same envelope: single-use consumption is independently enforced.
        let replay_wf =
            eddsa_assertion_fixture(&envelope, "gate.example", "https://gate.example", 8);
        let replay_assertion = dir.join("assertion-replay.json");
        fs::write(&replay_assertion, replay_wf.assertion_json).unwrap();
        let replay =
            registry_verify_args(req.out, replay_assertion, registry_path, state_dir, server);
        let error = run_registry_verify(&replay).unwrap_err().to_string();
        assert!(
            error.contains("already consumed") || error.contains("ticket_replayed"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn registry_digest_pin_detects_tampering_before_consumption_and_update() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let now = now_secs();
        let server = "mcp://payments.example";
        let (req, envelope) = request_with_id(dir, "ec-pin-0001", server);
        let wf = eddsa_assertion_fixture(&envelope, "gate.example", "https://gate.example", 7);
        let assertion_path = dir.join("assertion.json");
        fs::write(&assertion_path, &wf.assertion_json).unwrap();
        let registry = credential_registry_fixture(
            &wf.credential_id_b64url,
            &wf.public_key_hex,
            vec![server.into()],
            now,
            0,
        );
        let registry_path = dir.join("registry.json");
        write_pretty(&registry_path, &registry).unwrap();
        let pinned = Digest::sha256(&fs::read(&registry_path).unwrap());
        let state_dir = dir.join("state");

        let mut args = registry_verify_args(
            req.out,
            assertion_path,
            registry_path.clone(),
            state_dir.clone(),
            server,
        );
        args.update_registry = true;
        args.registry_digest = Some(Digest::sha256(b"tampered policy bytes").to_string());
        let error = run_registry_verify(&args).unwrap_err().to_string();
        assert!(
            error.contains("credential registry digest mismatch"),
            "unexpected error: {error}"
        );
        assert_eq!(
            FileRegistry::open(&state_dir)
                .unwrap()
                .claimed_count()
                .unwrap(),
            0
        );
        let unchanged =
            CredentialRegistry::from_json(&fs::read_to_string(&registry_path).unwrap()).unwrap();
        assert_eq!(unchanged.credentials[0].last_sign_count, 0);
        assert!(!registry_lock_path(&registry_path).exists());

        args.registry_digest = Some(pinned.to_string());
        run_registry_verify(&args).unwrap();
        assert_eq!(
            FileRegistry::open(&state_dir)
                .unwrap()
                .claimed_count()
                .unwrap(),
            1
        );
        let updated_bytes = fs::read(&registry_path).unwrap();
        let updated =
            CredentialRegistry::from_json(&String::from_utf8(updated_bytes.clone()).unwrap())
                .unwrap();
        assert_eq!(updated.credentials[0].last_sign_count, 7);
        // Updating the counter rewrites the registry atomically, so the
        // pre-update pin intentionally no longer matches the post-update bytes.
        assert_ne!(Digest::sha256(&updated_bytes), pinned);
    }

    #[test]
    fn concurrent_registry_updates_are_serialized_and_keep_highest_counter() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let now = now_secs();
        let server = "mcp://payments.example";
        let (req6, envelope6) = request_with_id(dir, "ec-race-0006", server);
        let (req7, envelope7) = request_with_id(dir, "ec-race-0007", server);
        let wf6 = eddsa_assertion_fixture(&envelope6, "gate.example", "https://gate.example", 6);
        let wf7 = eddsa_assertion_fixture(&envelope7, "gate.example", "https://gate.example", 7);
        let assertion6 = dir.join("assertion-6.json");
        let assertion7 = dir.join("assertion-7.json");
        fs::write(&assertion6, &wf6.assertion_json).unwrap();
        fs::write(&assertion7, &wf7.assertion_json).unwrap();
        let registry = credential_registry_fixture(
            &wf6.credential_id_b64url,
            &wf6.public_key_hex,
            vec![server.into()],
            now,
            0,
        );
        let registry_path = dir.join("registry.json");
        write_pretty(&registry_path, &registry).unwrap();
        let state_dir = dir.join("state");
        let barrier = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for (envelope_path, assertion_path) in [
            (req6.out.clone(), assertion6),
            (req7.out.clone(), assertion7),
        ] {
            let mut args = registry_verify_args(
                envelope_path,
                assertion_path,
                registry_path.clone(),
                state_dir.clone(),
                server,
            );
            args.update_registry = true;
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                run_registry_verify(&args)
            }));
        }
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert!(
            results.iter().any(Result::is_ok),
            "at least one concurrent update must succeed"
        );
        for result in &results {
            if let Err(error) = result {
                let text = error.to_string();
                assert!(
                    text.contains("signature counter") || text.contains("CounterRegression"),
                    "unexpected concurrent error: {text}"
                );
            }
        }
        let final_registry =
            CredentialRegistry::from_json(&fs::read_to_string(&registry_path).unwrap()).unwrap();
        assert_eq!(final_registry.credentials[0].last_sign_count, 7);
        assert!(!registry_lock_path(&registry_path).exists());
    }
}
