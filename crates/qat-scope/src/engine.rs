//! Persistent default-deny capability engine backed by Ed25519 issuer keys.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use uuid::Uuid;

use crate::error::{ScopeDenied, ScopeError};
use crate::token::{
    canonical_token_signing_bytes, normalize_mint_grants, normalize_subject, ActionRequest,
    Authorization, CapabilityToken, MintRequest,
};
use crate::ttl::MICROS_PER_SECOND;

/// File name of the Ed25519 issuer seed inside `key_dir` (64 hex characters).
pub const ISSUER_KEY_FILE: &str = "scope.ed25519";

/// File name of the revocation tombstone list inside `key_dir`.
pub const REVOCATIONS_FILE: &str = "scope-revocations.json";

/// Extension of token files inside `scopes_dir`.
pub const TOKEN_FILE_EXTENSION: &str = "qat-scope";

/// Default-deny capability engine.
///
/// ## Storage layout
///
/// * `<key_dir>/scope.ed25519` — the 32-byte Ed25519 issuer seed as 64 hex
///   characters. Created on first [`ScopeEngine::open`] and loaded thereafter;
///   an unreadable or malformed key is an error and is never overwritten.
///   On Unix the file is created `0600` and a group- or other-accessible key
///   is refused on load. On Windows the file ACL is restricted to the current
///   account, and a key granted to Everyone, Users, Authenticated Users, or
///   Guests is refused on load.
/// * `<scopes_dir>/<token-id>.qat-scope` — one pretty-printed JSON
///   [`CapabilityToken`] per minted capability.
/// * `<key_dir>/scope-revocations.json` — tombstoned token identifiers written
///   by [`ScopeEngine::revoke`], so a revoked token cannot be re-enabled by
///   copying its old file back into `scopes_dir`.
///
/// ## Decision rules
///
/// Authorization is default-deny and deterministic for a fixed `now_us`:
///
/// * a token is authentic only when its `issuer_public_key` equals this
///   engine's key and its Ed25519 signature verifies over the canonical
///   signing payload;
/// * a token is active when `not_before_us <= now_us < expires_at_us`;
/// * revoked tokens (removed files or tombstoned ids) are never considered;
/// * the requested operation must equal an entry of `grants.operations` or
///   that list must contain `*`; an empty operation or empty list is denied;
/// * the target must match the grant category for its kind (see
///   [`crate::CapabilityGrant`]);
/// * when several tokens match, the one with the latest expiry wins, with
///   lexicographically smallest token id as the tie-breaker.
///
/// Tampered, unreadable, wrong-issuer, and revoked token files are ignored on
/// the authorization path. `tokens()` returns only authentic, non-revoked
/// tokens (expired ones remain listed because they are still stored tokens).
pub struct ScopeEngine {
    key_dir: PathBuf,
    scopes_dir: PathBuf,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    public_key_hex: String,
    write_lock: Mutex<()>,
}

impl fmt::Debug for ScopeEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeEngine")
            .field("key_dir", &self.key_dir)
            .field("scopes_dir", &self.scopes_dir)
            .field("public_key_hex", &self.public_key_hex)
            .finish_non_exhaustive()
    }
}

impl ScopeEngine {
    /// Open the scope engine rooted at `key_dir` and `scopes_dir`.
    ///
    /// Both directories are created when missing. The issuer key is loaded
    /// from `key_dir` if present, otherwise a fresh Ed25519 key is generated
    /// and persisted there. No tokens are ever created implicitly, so a newly
    /// opened engine denies every request until an operator mints a token.
    pub fn open(
        key_dir: impl AsRef<Path>,
        scopes_dir: impl AsRef<Path>,
    ) -> Result<ScopeEngine, ScopeError> {
        let key_dir = key_dir.as_ref().to_path_buf();
        let scopes_dir = scopes_dir.as_ref().to_path_buf();
        fs::create_dir_all(&key_dir)?;
        fs::create_dir_all(&scopes_dir)?;
        let signing_key = load_or_create_signing_key(&key_dir)?;
        let verifying_key = signing_key.verifying_key();
        let public_key_hex = hex::encode(verifying_key.to_bytes());
        Ok(ScopeEngine {
            key_dir,
            scopes_dir,
            signing_key,
            verifying_key,
            public_key_hex,
            write_lock: Mutex::new(()),
        })
    }

    /// Lowercase hex-encoded Ed25519 public key of this engine's issuer key.
    pub fn public_key_hex(&self) -> String {
        self.public_key_hex.clone()
    }

    /// Mint and persist a signed capability token using the current wall clock.
    ///
    /// Equivalent to `mint_at(request, now_us)` where `now_us` is the current
    /// Unix time in microseconds.
    pub fn mint(&self, request: MintRequest) -> Result<CapabilityToken, ScopeError> {
        self.mint_at(request, unix_now_us()?)
    }

    /// Mint and persist a signed capability token as of `now_us` (microseconds
    /// since the Unix epoch).
    ///
    /// `not_before_us` is set to `now_us` and `expires_at_us` to
    /// `now_us + ttl_secs * 1_000_000`. The token is written atomically as
    /// `<scopes_dir>/<id>.qat-scope`.
    pub fn mint_at(
        &self,
        request: MintRequest,
        now_us: i64,
    ) -> Result<CapabilityToken, ScopeError> {
        if request.ttl_secs <= 0 {
            return Err(ScopeError::InvalidMintRequest(
                "ttl_secs must be greater than zero".to_string(),
            ));
        }
        let subject = normalize_subject(&request.subject)?;
        let grants = normalize_mint_grants(&request)?;
        let ttl_micros = request
            .ttl_secs
            .checked_mul(MICROS_PER_SECOND)
            .ok_or(ScopeError::TimeOverflow)?;
        let expires_at_us = now_us
            .checked_add(ttl_micros)
            .ok_or(ScopeError::TimeOverflow)?;

        let _guard = self.lock_writes();

        let mut token = CapabilityToken {
            id: Uuid::new_v4().to_string(),
            subject,
            issuer_public_key: self.public_key_hex.clone(),
            grants,
            not_before_us: now_us,
            expires_at_us,
            signature: String::new(),
        };
        let payload = canonical_token_signing_bytes(&token)?;
        let signature = self.signing_key.sign(&payload);
        token.signature = hex::encode(signature.to_bytes());

        let path = self
            .scopes_dir
            .join(format!("{}.{TOKEN_FILE_EXTENSION}", token.id));
        let encoded = serde_json::to_vec_pretty(&token)?;
        write_atomic(&path, &encoded)?;
        Ok(token)
    }

    /// Authorize an action at the current wall clock.
    ///
    /// Returns a [`ScopeDenied`] (never a panic) when no authentic, active,
    /// unrevoked token covers both the operation and the target.
    pub fn authorize(&self, request: ActionRequest) -> Result<Authorization, ScopeDenied> {
        match unix_now_us() {
            Ok(now_us) => self.authorize_at(request, now_us),
            Err(error) => {
                let target = request.target.to_string();
                Err(ScopeDenied {
                    reason: format!("system clock is unavailable: {error}"),
                    operation: request.operation,
                    target,
                })
            }
        }
    }

    /// Deterministically authorize an action as of `now_us`.
    ///
    /// The wall clock is never consulted, so repeated calls with the same
    /// request and timestamp return identical decisions and, when authorized,
    /// the same [`Authorization`] including `token_id`.
    pub fn authorize_at(
        &self,
        request: ActionRequest,
        now_us: i64,
    ) -> Result<Authorization, ScopeDenied> {
        let target_text = request.target.to_string();
        let deny = |reason: String| ScopeDenied {
            reason,
            operation: request.operation.clone(),
            target: target_text.clone(),
        };

        if request.operation.trim().is_empty() {
            return Err(deny("operation must not be empty".to_string()));
        }

        let revoked = match self.load_revocations() {
            Ok(ids) => ids,
            Err(error) => return Err(deny(format!("revocation state is unavailable: {error}"))),
        };
        let paths = match self.token_paths() {
            Ok(paths) => paths,
            Err(error) => return Err(deny(format!("scope directory is unavailable: {error}"))),
        };

        let mut stats = AuthStats::default();
        let mut verified: Vec<CapabilityToken> = Vec::with_capacity(paths.len());
        for path in &paths {
            match self.read_verified_token(path) {
                Some(token) => verified.push(token),
                None => stats.unverified += 1,
            }
        }

        let mut best: Option<&CapabilityToken> = None;
        for token in &verified {
            if revoked.contains(&token.id) {
                stats.revoked += 1;
                continue;
            }
            stats.authentic += 1;
            if now_us < token.not_before_us {
                stats.not_yet_valid += 1;
                continue;
            }
            if now_us >= token.expires_at_us {
                stats.expired += 1;
                continue;
            }
            stats.active += 1;
            if !token.grants.permits_operation(&request.operation) {
                stats.operation_mismatch += 1;
                continue;
            }
            if !token.grants.permits_target(&request.target) {
                stats.target_mismatch += 1;
                continue;
            }
            let prefer = match best {
                None => true,
                Some(current) => {
                    token.expires_at_us > current.expires_at_us
                        || (token.expires_at_us == current.expires_at_us && token.id < current.id)
                }
            };
            if prefer {
                best = Some(token);
            }
        }

        match best {
            Some(token) => Ok(Authorization {
                token_id: token.id.clone(),
                operation: request.operation.clone(),
                target: request.target.clone(),
                expires_at_us: token.expires_at_us,
            }),
            None => Err(deny(denial_reason(&stats, &request, now_us))),
        }
    }

    /// List authentic, non-revoked capability tokens stored in `scopes_dir`,
    /// sorted by token id.
    ///
    /// Tampered, wrong-issuer, unreadable, and revoked token files are
    /// omitted. Expired but authentic tokens are still listed; use
    /// [`ScopeEngine::authorize_at`] to evaluate a validity window.
    pub fn tokens(&self) -> Result<Vec<CapabilityToken>, ScopeError> {
        let revoked = self.load_revocations()?;
        let paths = self.token_paths()?;
        let mut tokens: BTreeMap<String, CapabilityToken> = BTreeMap::new();
        for path in paths {
            if let Some(token) = self.read_verified_token(&path) {
                if !revoked.contains(&token.id) {
                    tokens.entry(token.id.clone()).or_insert(token);
                }
            }
        }
        Ok(tokens.into_values().collect())
    }

    /// Revoke the token with the given identifier.
    ///
    /// Removes every stored token file whose file stem or embedded `id` equals
    /// `token_id` and records a tombstone in `key_dir` so that a re-planted
    /// copy of the same token is still rejected. Returns `true` when at least
    /// one token file was present and removed, `false` when no stored token
    /// matched (including an already-revoked token or an unknown id).
    ///
    /// An empty id is rejected with [`ScopeError::InvalidTokenId`].
    pub fn revoke(&self, token_id: &str) -> Result<bool, ScopeError> {
        let token_id = token_id.trim();
        if token_id.is_empty() {
            return Err(ScopeError::InvalidTokenId(
                "token id must not be empty".to_string(),
            ));
        }

        let _guard = self.lock_writes();
        let paths = self.token_paths()?;
        let mut removed = false;
        for path in paths {
            let stem_matches = path.file_stem().and_then(|stem| stem.to_str()) == Some(token_id);
            let content_matches = !stem_matches
                && fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| serde_json::from_str::<CapabilityToken>(&text).ok())
                    .is_some_and(|token| token.id == token_id);
            if !stem_matches && !content_matches {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => removed = true,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(ScopeError::Io(error)),
            }
        }

        let mut revoked = self.load_revocations()?;
        if removed && !revoked.contains(token_id) {
            revoked.insert(token_id.to_string());
            self.save_revocations(&revoked)?;
        }
        Ok(removed)
    }

    // ---- internals -----------------------------------------------------

    fn lock_writes(&self) -> MutexGuard<'_, ()> {
        self.write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sorted paths of regular `*.qat-scope` files in `scopes_dir`.
    fn token_paths(&self) -> Result<Vec<PathBuf>, ScopeError> {
        let entries = match fs::read_dir(&self.scopes_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(ScopeError::Io(error)),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str())
                != Some(TOKEN_FILE_EXTENSION)
            {
                continue;
            }
            // Do not follow symlinks: tokens minted by this engine are always
            // regular files, and a link could point outside the scope store.
            if matches!(entry.file_type(), Ok(kind) if kind.is_file()) {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    /// Parse and authenticate one token file; `None` for any invalid token.
    fn read_verified_token(&self, path: &Path) -> Option<CapabilityToken> {
        let metadata = fs::metadata(path).ok()?;
        if metadata.len() > MAX_TOKEN_FILE_BYTES {
            return None;
        }
        let text = fs::read_to_string(path).ok()?;
        let token: CapabilityToken = serde_json::from_str(&text).ok()?;
        if self.verify_token(&token) {
            Some(token)
        } else {
            None
        }
    }

    /// Verify that a token was signed by this engine's issuer key.
    fn verify_token(&self, token: &CapabilityToken) -> bool {
        if token.id.is_empty() || token.subject.is_empty() {
            return false;
        }

        let Ok(issuer_bytes) = hex::decode(&token.issuer_public_key) else {
            return false;
        };
        if issuer_bytes.as_slice() != self.verifying_key.to_bytes().as_slice() {
            return false;
        }

        let Ok(signature_bytes) = hex::decode(&token.signature) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&signature_bytes) else {
            return false;
        };
        let Ok(payload) = canonical_token_signing_bytes(token) else {
            return false;
        };
        self.verifying_key
            .verify_strict(&payload, &signature)
            .is_ok()
    }

    fn load_revocations(&self) -> Result<BTreeSet<String>, ScopeError> {
        let path = self.key_dir.join(REVOCATIONS_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
            Err(error) => return Err(ScopeError::Io(error)),
        };
        if text.trim().is_empty() {
            return Ok(BTreeSet::new());
        }
        let ids: Vec<String> = serde_json::from_str(&text)?;
        Ok(ids.into_iter().collect())
    }

    fn save_revocations(&self, revoked: &BTreeSet<String>) -> Result<(), ScopeError> {
        let ids: Vec<&String> = revoked.iter().collect();
        let encoded = serde_json::to_vec_pretty(&ids)?;
        write_atomic(&self.key_dir.join(REVOCATIONS_FILE), &encoded)
    }
}

/// Upper bound on a single token file, so an oversized planted file cannot make
/// authorization allocate unbounded memory. Real tokens are a few kilobytes.
const MAX_TOKEN_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Diagnostic counters used to explain a denial.
#[derive(Debug, Default)]
struct AuthStats {
    unverified: usize,
    revoked: usize,
    authentic: usize,
    not_yet_valid: usize,
    expired: usize,
    active: usize,
    operation_mismatch: usize,
    target_mismatch: usize,
}

fn denial_reason(stats: &AuthStats, request: &ActionRequest, now_us: i64) -> String {
    let base = format!(
        "no valid capability token grants operation {:?} on target {:?}",
        request.operation,
        request.target.to_string()
    );
    if stats.authentic == 0 {
        if stats.unverified > 0 && stats.revoked > 0 {
            format!(
                "{base}: {} token file(s) failed issuer/signature verification and {} were revoked",
                stats.unverified, stats.revoked
            )
        } else if stats.unverified > 0 {
            format!(
                "{base}: {} token file(s) failed issuer/signature verification",
                stats.unverified
            )
        } else if stats.revoked > 0 {
            format!("{base}: {} token(s) have been revoked", stats.revoked)
        } else {
            format!("{base}: no authentic capability tokens are installed")
        }
    } else if stats.active == 0 {
        if stats.expired > 0 && stats.not_yet_valid > 0 {
            format!(
                "{base}: {} authentic token(s) are outside their validity window at {now_us} ({} expired, {} not yet valid)",
                stats.authentic, stats.expired, stats.not_yet_valid
            )
        } else if stats.expired > 0 {
            format!(
                "{base}: {} authentic token(s) expired before {now_us}",
                stats.expired
            )
        } else {
            format!(
                "{base}: {} authentic token(s) are not yet valid at {now_us}",
                stats.not_yet_valid
            )
        }
    } else {
        format!(
            "{base}: {} active authentic token(s) checked, {} lacked the operation and {} lacked the target",
            stats.active, stats.operation_mismatch, stats.target_mismatch
        )
    }
}

/// Current Unix time in microseconds.
pub(crate) fn unix_now_us() -> Result<i64, ScopeError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ScopeError::Clock)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| ScopeError::TimeOverflow)
}

/// Load the persisted issuer key, creating it atomically when absent.
///
/// A short retry loop lets a concurrent `open` finish creating the key before
/// we judge the file corrupt. A genuinely corrupt key file is reported, never
/// silently replaced (which would invalidate the whole token store).
fn load_or_create_signing_key(key_dir: &Path) -> Result<SigningKey, ScopeError> {
    let path = key_dir.join(ISSUER_KEY_FILE);
    let mut last_error: Option<ScopeError> = None;
    for attempt in 0..20u32 {
        match fs::read_to_string(&path) {
            Ok(text) => {
                refuse_insecure_key_permissions(&path)?;
                match parse_issuer_key(&text, &path) {
                    Ok(key) => return Ok(key),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(key) = try_create_issuer_key(&path)? {
                    return Ok(key);
                }
            }
            Err(error) => return Err(ScopeError::Io(error)),
        }
        if attempt < 19 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Err(last_error.unwrap_or_else(|| ScopeError::InvalidIssuerKey {
        path,
        reason: "issuer key could not be initialized".to_string(),
    }))
}

/// Try to create the issuer key file exclusively. `Ok(None)` means another
/// opener won the race and the caller should read the file instead.
fn try_create_issuer_key(path: &Path) -> Result<Option<SigningKey>, ScopeError> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let mut contents = hex::encode(signing_key.to_bytes());
    contents.push('\n');

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    match options.open(path) {
        Ok(mut file) => {
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            drop(file);
            qat_ledger::restrict_new_key_path(path).map_err(|reason| {
                ScopeError::InvalidIssuerKey {
                    path: path.to_path_buf(),
                    reason,
                }
            })?;
            Ok(Some(signing_key))
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(ScopeError::Io(error)),
    }
}

fn refuse_insecure_key_permissions(path: &Path) -> Result<(), ScopeError> {
    qat_ledger::refuse_insecure_key_file(path).map_err(|reason| ScopeError::InvalidIssuerKey {
        path: path.to_path_buf(),
        reason,
    })
}

fn parse_issuer_key(text: &str, path: &Path) -> Result<SigningKey, ScopeError> {
    let invalid = |reason: &str| ScopeError::InvalidIssuerKey {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("file is empty"));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| invalid("expected a 64-character hex-encoded Ed25519 seed"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid("expected a 32-byte Ed25519 seed (64 hex characters)"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Write `bytes` to `path` via a uniquely named temporary file in the same
/// directory, then rename over the destination (atomic on NTFS and POSIX).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ScopeError> {
    let parent = path.parent().ok_or_else(|| {
        ScopeError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path has no parent directory",
        ))
    })?;
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("scope-state");
    let temp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)
    })();

    if let Err(error) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(ScopeError::Io(error));
    }
    Ok(())
}
