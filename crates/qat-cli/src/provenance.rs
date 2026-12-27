//! `qat provenance` — offline-verifiable provenance manifests for plugin,
//! skill and MCP directories.
//!
//! `keygen` creates an Ed25519 key pair, `sign` writes a `qat-provenance/1`
//! manifest over every included file and the extracted capability inventory,
//! `verify` rescans the directory under a caller-pinned public key and fails
//! closed, and `inspect` summarizes a manifest without verifying its
//! signature. Provenance proves that key K signed the exact listed bytes and
//! declared capabilities. It does not prove publisher identity, safety,
//! revocation, expiry, install-time enforcement or absence of TOCTOU.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use qat_provenance::{
    build_manifest, normalize_created_at, plugin_identity, read_manifest, verify_directory,
    Manifest, PinnedPublicKey, ProvenanceKey, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE,
};
use serde_json::{json, Value};

/// `qat provenance` subcommands.
#[derive(Debug, Args)]
pub struct ProvenanceArgs {
    #[command(subcommand)]
    pub command: ProvenanceCommands,
}

/// Provenance subcommands.
#[derive(Debug, Subcommand)]
pub enum ProvenanceCommands {
    /// Generate a new Ed25519 publisher key pair (`provenance.key` + `provenance.pub`).
    ///
    /// Writes the private key with mode 0600 on Unix, refuses to overwrite
    /// existing files, never prints the secret, and must be pointed at a
    /// directory outside any tree you intend to sign.
    Keygen {
        /// Directory that will receive provenance.key and provenance.pub.
        #[arg(long)]
        out: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Sign a directory and write a qat-provenance/1 manifest.
    ///
    /// Every regular file below <DIR> is hashed except files below `.git/` and
    /// `__pycache__/`. Symlinks and path escapes are refused. The manifest is
    /// deterministic for the same tree, key, name, version and created_at;
    /// pass --created-at (or SOURCE_DATE_EPOCH) for reproducible output,
    /// otherwise the current UTC time is used. The manifest must be written
    /// outside <DIR> so it does not become an extra file in its own inventory.
    Sign {
        /// Directory to sign.
        dir: PathBuf,
        /// Existing private key file (qat-provenance-key/1).
        #[arg(long)]
        key: PathBuf,
        /// Output manifest path (must be outside <DIR>).
        #[arg(long)]
        out: PathBuf,
        /// Artifact name (default: plugin.json name, else the directory name).
        #[arg(long)]
        name: Option<String>,
        /// Artifact version (default: plugin.json version).
        #[arg(long)]
        version: Option<String>,
        /// RFC3339 creation timestamp (default: SOURCE_DATE_EPOCH or now, UTC seconds).
        #[arg(long)]
        created_at: Option<String>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify a directory against a manifest using a pinned public key file.
    ///
    /// Checks the signature under the pinned key, every file hash and size,
    /// missing and extra files, root_sha256, file_count, and that declared
    /// capabilities equal the inventory re-extracted from the bytes on disk.
    Verify {
        /// Directory to rescan.
        dir: PathBuf,
        /// Manifest file to verify.
        #[arg(long)]
        manifest: PathBuf,
        /// Pin file: public key JSON (provenance.pub) or raw 64-char hex.
        /// There is no implicit trust in the key embedded in the manifest.
        #[arg(long)]
        public_key: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Summarize a manifest without verifying its signature.
    ///
    /// Inspect validates structure and prints declared metadata, files and
    /// capabilities. It always reports that verification was not performed;
    /// use `qat provenance verify` with a pinned public key.
    Inspect {
        /// Manifest file to inspect.
        manifest: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Run `qat provenance`.
pub fn run_provenance(args: &ProvenanceArgs) -> Result<()> {
    match &args.command {
        ProvenanceCommands::Keygen { out, json } => run_keygen(out, *json),
        ProvenanceCommands::Sign {
            dir,
            key,
            out,
            name,
            version,
            created_at,
            json,
        } => run_sign(
            dir,
            key,
            out,
            name.as_deref(),
            version.as_deref(),
            created_at.as_deref(),
            *json,
        ),
        ProvenanceCommands::Verify {
            dir,
            manifest,
            public_key,
            json,
        } => run_verify(dir, manifest, public_key, *json),
        ProvenanceCommands::Inspect { manifest, json } => run_inspect(manifest, *json),
    }
}

fn run_keygen(out: &Path, json_output: bool) -> Result<()> {
    let private_path = out.join(PRIVATE_KEY_FILE);
    let public_path = out.join(PUBLIC_KEY_FILE);
    if private_path.exists() || public_path.exists() {
        bail!(
            "refusing to overwrite an existing key file in {}; choose an empty --out directory",
            out.display()
        );
    }
    fs::create_dir_all(out)
        .with_context(|| format!("cannot create key directory {}", out.display()))?;
    let key = ProvenanceKey::generate();
    key.write_private(&private_path)
        .with_context(|| format!("cannot write {}", private_path.display()))?;
    if let Err(error) = key.write_public(&public_path) {
        let _ = fs::remove_file(&private_path);
        return Err(error).with_context(|| format!("cannot write {}", public_path.display()));
    }
    if json_output {
        let value = json!({
            "ok": true,
            "schema": "qat-provenance-key/1",
            "algorithm": "ed25519",
            "key_id": key.key_id(),
            "public_key": key.public_key_hex(),
            "private_key_path": private_path.display().to_string(),
            "public_key_path": public_path.display().to_string(),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("generated Ed25519 provenance key pair");
        println!("private key: {}", private_path.display());
        println!("public key:  {}", public_path.display());
        println!("key_id:      {}", key.key_id());
        println!("public_key:  {}", key.public_key_hex());
        println!("keep the private key outside the signed tree and never commit it");
    }
    Ok(())
}

fn resolve_created_at(explicit: Option<&str>) -> Result<String> {
    if let Some(text) = explicit {
        return Ok(normalize_created_at(text)?);
    }
    if let Ok(raw) = std::env::var("SOURCE_DATE_EPOCH") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let seconds: i64 = trimmed.parse().with_context(|| {
                format!("SOURCE_DATE_EPOCH must be an integer, got {trimmed:?}")
            })?;
            let stamp = chrono::DateTime::from_timestamp(seconds, 0)
                .ok_or_else(|| anyhow!("SOURCE_DATE_EPOCH {seconds} is out of range"))?;
            return Ok(stamp.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        }
    }
    Ok(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn canonical_output_path(out: &Path) -> Result<PathBuf> {
    if out.exists() {
        return Ok(fs::canonicalize(out)?);
    }
    let parent = out
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("cannot create output directory {}", parent.display()))?;
    let file_name = out
        .file_name()
        .ok_or_else(|| anyhow!("--out must name a manifest file"))?;
    Ok(fs::canonicalize(parent)?.join(file_name))
}

#[allow(clippy::too_many_arguments)]
fn run_sign(
    dir: &Path,
    key_path: &Path,
    out: &Path,
    name: Option<&str>,
    version: Option<&str>,
    created_at: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let root = fs::canonicalize(dir)
        .with_context(|| format!("cannot resolve signed directory {}", dir.display()))?;
    let metadata = fs::metadata(&root)?;
    if !metadata.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let out_abs = canonical_output_path(out)?;
    if out_abs.starts_with(&root) {
        bail!(
            "--out {} is inside the signed directory {}; write the manifest outside the tree so it is not included as a file",
            out.display(),
            dir.display()
        );
    }
    let key = ProvenanceKey::load_private(key_path)
        .with_context(|| format!("cannot load signing key {}", key_path.display()))?;
    let identity = plugin_identity(&root)?;
    let name = match name {
        Some(value) => value.to_string(),
        None => match &identity {
            Some((plugin_name, _)) => plugin_name.clone(),
            None => root
                .file_name()
                .and_then(|value| value.to_str())
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    anyhow!(
                        "cannot derive an artifact name; pass --name or use a UTF-8 directory name"
                    )
                })?
                .to_string(),
        },
    };
    let version = match version {
        Some(value) => value.to_string(),
        None => identity
            .and_then(|(_, plugin_version)| plugin_version)
            .ok_or_else(|| {
                anyhow!("no version found: pass --version or set a version in .claude-plugin/plugin.json")
            })?,
    };
    let created_at = resolve_created_at(created_at)?;
    let manifest = build_manifest(&root, &name, &version, &created_at, &key)?;
    let serialized = manifest.to_pretty_json()?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create output directory {}", parent.display()))?;
        }
    }
    fs::write(out, serialized)
        .with_context(|| format!("cannot write manifest {}", out.display()))?;

    if json_output {
        let mut value = serde_json::to_value(&manifest)?;
        if let Some(object) = value.as_object_mut() {
            object.insert("ok".to_string(), Value::Bool(true));
            object.insert(
                "manifest".to_string(),
                Value::String(out.display().to_string()),
            );
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("signed manifest: {}", out.display());
        println!("schema:          {}", manifest.schema);
        println!("name:            {}", manifest.name);
        println!("version:         {}", manifest.version);
        println!("created_at:      {}", manifest.created_at);
        println!("publisher key:   {}", manifest.publisher.key_id);
        println!("files:           {}", manifest.file_count);
        println!("root_sha256:     {}", manifest.root_sha256);
        println!("signature:       {}", manifest.signature.signature);
    }
    Ok(())
}

fn run_verify(
    dir: &Path,
    manifest_path: &Path,
    public_key: &Path,
    json_output: bool,
) -> Result<()> {
    let pinned = PinnedPublicKey::load(public_key)
        .with_context(|| format!("cannot load pinned public key {}", public_key.display()))?;
    let manifest = read_manifest(manifest_path)
        .with_context(|| format!("cannot read manifest {}", manifest_path.display()))?;
    let report = verify_directory(dir, &manifest, &pinned)?;
    if json_output {
        let value = json!({
            "ok": true,
            "verified": true,
            "schema": report.schema,
            "name": report.name,
            "version": report.version,
            "created_at": report.created_at,
            "publisher_key_id": report.publisher_key_id,
            "publisher_public_key": report.publisher_public_key,
            "root_sha256": report.root_sha256,
            "file_count": report.file_count,
            "signature": "valid_under_pinned_key",
            "capabilities": manifest.capabilities,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("VERIFIED");
        println!("schema:        {}", report.schema);
        println!("name:          {}", report.name);
        println!("version:       {}", report.version);
        println!("created_at:    {}", report.created_at);
        println!("publisher:     {}", report.publisher_key_id);
        println!("files:         {}", report.file_count);
        println!("root_sha256:   {}", report.root_sha256);
        println!("signature:     valid under the pinned public key");
        println!(
            "limit: this proves key {} signed these exact bytes and declared capabilities; it does not prove publisher identity, safety, revocation, expiry or install-time enforcement",
            report.publisher_key_id
        );
    }
    Ok(())
}

fn print_capabilities(manifest: &Manifest) {
    let capabilities = &manifest.capabilities;
    match &capabilities.plugin {
        Some(plugin) => println!(
            "  plugin:       {} {} ({})",
            plugin.name,
            plugin.version.as_deref().unwrap_or("(no version)"),
            plugin.path
        ),
        None => println!("  plugin:       none"),
    }
    if capabilities.skills.is_empty() {
        println!("  skills:       none");
    } else {
        let names: Vec<String> = capabilities
            .skills
            .iter()
            .map(|skill| format!("{} ({})", skill.name, skill.path))
            .collect();
        println!("  skills:       {}", names.join(", "));
    }
    println!("  commands:     {}", capabilities.commands.len());
    for path in &capabilities.commands {
        println!("    - {path}");
    }
    if capabilities.executables.is_empty() {
        println!("  executables:  none");
    } else {
        println!("  executables:  {}", capabilities.executables.join(", "));
    }
    if capabilities.mcp_servers.is_empty() {
        println!("  mcp_servers:  none");
    } else {
        for server in &capabilities.mcp_servers {
            let target = server
                .url
                .clone()
                .or_else(|| server.command.clone())
                .unwrap_or_else(|| "(no command or url)".to_string());
            println!(
                "  mcp_server:   {} via {} (source {}, kind {})",
                server.name,
                target,
                server.source,
                server.kind.as_deref().unwrap_or("unspecified")
            );
        }
    }
    match &capabilities.hooks {
        None => println!("  hooks:        none"),
        Some(hooks) => {
            for source in &hooks.sources {
                if source.entries.is_empty() {
                    println!("  hooks:        none declared in {}", source.path);
                }
                for entry in &source.entries {
                    println!(
                        "  hook:         {} matcher={} type={} command={} (source {})",
                        entry.event,
                        entry.matcher.as_deref().unwrap_or("*"),
                        entry.kind.as_deref().unwrap_or("unspecified"),
                        entry.command.as_deref().unwrap_or("(none)"),
                        source.path
                    );
                }
            }
        }
    }
}

fn run_inspect(manifest_path: &Path, json_output: bool) -> Result<()> {
    let manifest = read_manifest(manifest_path)
        .with_context(|| format!("cannot read manifest {}", manifest_path.display()))?;
    if json_output {
        let mut value = serde_json::to_value(&manifest)?;
        if let Some(object) = value.as_object_mut() {
            object.insert("verified".to_string(), Value::Bool(false));
            object.insert(
                "verification".to_string(),
                Value::String(
                    "not performed: inspect validates manifest structure without a pinned key; run `qat provenance verify --public-key` to verify the signature".to_string(),
                ),
            );
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("schema:            {}", manifest.schema);
        println!("name:              {}", manifest.name);
        println!("version:           {}", manifest.version);
        println!("created_at:        {}", manifest.created_at);
        println!("publisher.key_id:  {}", manifest.publisher.key_id);
        println!("publisher.public_key: {}", manifest.publisher.public_key);
        println!("root_sha256:       {}", manifest.root_sha256);
        println!("file_count:        {}", manifest.file_count);
        println!("files:");
        for file in &manifest.files {
            println!("  {}  {:>8}  {}", file.sha256, file.size, file.path);
        }
        println!("capabilities:");
        print_capabilities(&manifest);
        println!(
            "signature:         ed25519 {}",
            manifest.signature.signature
        );
        println!("verified:          false (inspect does not verify signatures; run `qat provenance verify --public-key <file>`)");
    }
    Ok(())
}
