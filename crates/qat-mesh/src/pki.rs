//! Persistent mesh PKI: a shared self-signed CA and one leaf certificate per node.
//!
//! The directory layout is:
//!
//! ```text
//! <pki_dir>/
//!   ca.cert.pem
//!   ca.key.pem
//!   nodes/
//!     <node_name>.cert.pem
//!     <node_name>.key.pem
//! ```
//!
//! The CA key is only needed when a leaf certificate must be issued. A node
//! whose files already exist can start from just `ca.cert.pem` and its own
//! certificate and key. Certificates and keys are fully staged before being
//! published, and an existing file is never overwritten, so concurrent binds
//! converge on one CA and one identity per node name.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::MeshError;

const CA_CERT_FILE: &str = "ca.cert.pem";
const CA_KEY_FILE: &str = "ca.key.pem";
const NODES_DIR: &str = "nodes";
const ORGANIZATION: &str = "QAT";
const CA_COMMON_NAME: &str = "QAT Mesh Root CA";
const NODE_COMMON_NAME_PREFIX: &str = "QAT Mesh Node ";
const SERVER_ALT_NAMES: [&str; 2] = ["localhost", "127.0.0.1"];
const CONVERGENCE_ATTEMPTS: usize = 40;
const CONVERGENCE_DELAY: Duration = Duration::from_millis(25);
const MAX_NODE_NAME_BYTES: usize = 64;

/// Serializes in-process PKI bootstrapping so concurrent binds converge on one CA.
static PKI_LOCK: Mutex<()> = Mutex::new(());

/// Distinguishes staged files created by concurrent writers in the same process.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Certificate and key material required to configure a mesh node's TLS stacks.
pub(crate) struct PkiIdentity {
    /// The shared mesh CA certificate used as the only trust anchor.
    pub(crate) ca_cert: CertificateDer<'static>,
    /// This node's CA-signed leaf certificate (valid for server and client auth).
    pub(crate) node_cert: CertificateDer<'static>,
    /// This node's private key, kept in lockstep with `node_cert`.
    pub(crate) node_key: PrivateKeyDer<'static>,
}

struct CaFiles {
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    key_pem: Option<String>,
}

/// Loads the shared CA and this node's identity, generating whichever files are missing.
pub(crate) fn load_or_create_identity(
    pki_dir: &Path,
    node_name: &str,
) -> Result<PkiIdentity, MeshError> {
    let _guard = PKI_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    validate_node_name(node_name)?;
    fs::create_dir_all(pki_dir).map_err(|source| {
        io_error(
            format!("creating mesh PKI directory {}", pki_dir.display()),
            source,
        )
    })?;
    let nodes_dir = pki_dir.join(NODES_DIR);
    fs::create_dir_all(&nodes_dir).map_err(|source| {
        io_error(
            format!(
                "creating mesh node identity directory {}",
                nodes_dir.display()
            ),
            source,
        )
    })?;
    let ca = ensure_ca(pki_dir)?;
    let (node_cert, node_key) = ensure_leaf(&nodes_dir, node_name, &ca)?;
    Ok(PkiIdentity {
        ca_cert: ca.cert_der,
        node_cert,
        node_key,
    })
}

/// Rejects node names that could escape the node identity directory.
fn validate_node_name(node_name: &str) -> Result<(), MeshError> {
    let valid_chars = node_name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'));
    let valid = !node_name.is_empty()
        && node_name.len() <= MAX_NODE_NAME_BYTES
        && valid_chars
        && !node_name.starts_with('.')
        && !node_name.ends_with('.')
        && !node_name.contains("..");
    if valid {
        Ok(())
    } else {
        Err(MeshError::InvalidNodeName(node_name.to_owned()))
    }
}

fn io_error(context: String, source: std::io::Error) -> MeshError {
    MeshError::Io { context, source }
}

fn certificate_error(context: &str, error: impl std::fmt::Display) -> MeshError {
    MeshError::Certificate(format!("{context}: {error}"))
}

fn read_text(path: &Path, what: &str) -> Result<String, MeshError> {
    fs::read_to_string(path)
        .map_err(|source| io_error(format!("{what} ({})", path.display()), source))
}

fn new_file_options(private: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    options
}

/// Creates a new file atomically, returning `false` when another writer won the race.
///
/// The contents are staged in a sibling temporary file and published with a
/// hard link, so readers never observe a partially written certificate or key.
fn write_new_file(path: &Path, contents: &[u8], what: &str) -> Result<bool, MeshError> {
    write_new_file_with_mode(path, contents, what, false)
}

/// Creates a new private key file atomically with owner-only permissions on Unix.
fn write_new_private_file(path: &Path, contents: &[u8], what: &str) -> Result<bool, MeshError> {
    write_new_file_with_mode(path, contents, what, true)
}

fn write_new_file_with_mode(
    path: &Path,
    contents: &[u8],
    what: &str,
    private: bool,
) -> Result<bool, MeshError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("qat-mesh-pki");
    let temp_path = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let staged = (|| -> std::io::Result<()> {
        let mut file = new_file_options(private).open(&temp_path)?;
        file.write_all(contents)?;
        file.sync_all()
    })();
    if let Err(source) = staged {
        let _ = fs::remove_file(&temp_path);
        return Err(io_error(format!("{what} ({})", path.display()), source));
    }
    let published = fs::hard_link(&temp_path, path);
    let _ = fs::remove_file(&temp_path);
    match published {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        // Some network and removable filesystems cannot create hard links.
        Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
            match new_file_options(private).open(path) {
                Ok(mut file) => {
                    if let Err(source) = file.write_all(contents).and_then(|_| file.sync_all()) {
                        drop(file);
                        let _ = fs::remove_file(path);
                        Err(io_error(format!("{what} ({})", path.display()), source))
                    } else {
                        Ok(true)
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(source) => Err(io_error(format!("{what} ({})", path.display()), source)),
            }
        }
        Err(source) => Err(io_error(format!("{what} ({})", path.display()), source)),
    }
}

fn generate_key(what: &str) -> Result<KeyPair, MeshError> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|error| certificate_error(&format!("generating {what} private key"), error))
}

fn ca_params() -> Result<CertificateParams, MeshError> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| certificate_error("building mesh CA parameters", error))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::OrganizationName, ORGANIZATION);
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    Ok(params)
}

fn certificate_from_pem(pem: &str, what: &str) -> Result<CertificateDer<'static>, MeshError> {
    CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|error| certificate_error(what, error))
}

/// Loads the shared CA, creating or repairing its certificate and key when needed.
fn ensure_ca(pki_dir: &Path) -> Result<CaFiles, MeshError> {
    let cert_path = pki_dir.join(CA_CERT_FILE);
    let key_path = pki_dir.join(CA_KEY_FILE);
    for attempt in 0..CONVERGENCE_ATTEMPTS {
        let cert_exists = cert_path.is_file();
        let key_exists = key_path.is_file();
        match (cert_exists, key_exists) {
            (true, true) => {
                let cert_pem = read_text(&cert_path, "reading mesh CA certificate")?;
                let key_pem = read_text(&key_path, "reading mesh CA private key")?;
                let cert_der = certificate_from_pem(&cert_pem, "parsing mesh CA certificate")?;
                return Ok(CaFiles {
                    cert_der,
                    cert_pem,
                    key_pem: Some(key_pem),
                });
            }
            (false, true) => {
                // The private key is the durable CA identity; rebuild a missing
                // self-signed certificate from it.
                let key_pem = read_text(&key_path, "reading mesh CA private key")?;
                let key = KeyPair::from_pem(&key_pem)
                    .map_err(|error| certificate_error("parsing mesh CA private key", error))?;
                let cert = ca_params()?
                    .self_signed(&key)
                    .map_err(|error| certificate_error("reissuing mesh CA certificate", error))?;
                write_new_file(
                    &cert_path,
                    cert.pem().as_bytes(),
                    "writing mesh CA certificate",
                )?;
            }
            (true, false) => {
                // A certificate-only CA can still trust its already-issued
                // leaves; leaf issuance reports an error if the key is needed.
                let cert_pem = read_text(&cert_path, "reading mesh CA certificate")?;
                let cert_der = certificate_from_pem(&cert_pem, "parsing mesh CA certificate")?;
                return Ok(CaFiles {
                    cert_der,
                    cert_pem,
                    key_pem: None,
                });
            }
            (false, false) => {
                let key = generate_key("mesh CA")?;
                let cert = ca_params()?
                    .self_signed(&key)
                    .map_err(|error| certificate_error("issuing mesh CA certificate", error))?;
                if write_new_private_file(
                    &key_path,
                    key.serialize_pem().as_bytes(),
                    "writing mesh CA private key",
                )? {
                    write_new_file(
                        &cert_path,
                        cert.pem().as_bytes(),
                        "writing mesh CA certificate",
                    )?;
                }
            }
        }
        if attempt + 1 < CONVERGENCE_ATTEMPTS {
            std::thread::sleep(CONVERGENCE_DELAY);
        }
    }
    Err(MeshError::IncompletePki(format!(
        "CA certificate and key in {} did not converge after {CONVERGENCE_ATTEMPTS} attempts",
        pki_dir.display()
    )))
}

fn leaf_params(node_name: &str) -> Result<CertificateParams, MeshError> {
    let alt_names: Vec<String> = SERVER_ALT_NAMES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let mut params = CertificateParams::new(alt_names)
        .map_err(|error| certificate_error("building node certificate parameters", error))?;
    params.is_ca = IsCa::NoCa;
    params
        .distinguished_name
        .push(DnType::OrganizationName, ORGANIZATION);
    params.distinguished_name.push(
        DnType::CommonName,
        format!("{NODE_COMMON_NAME_PREFIX}{node_name}"),
    );
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn issue_leaf(
    issuer: &Issuer<'static, KeyPair>,
    node_name: &str,
    leaf_key: &KeyPair,
) -> Result<rcgen::Certificate, MeshError> {
    let params = leaf_params(node_name)?;
    params
        .signed_by(leaf_key, issuer)
        .map_err(|error| certificate_error("signing node certificate", error))
}

/// Loads or creates this node's CA-signed certificate and private key.
fn ensure_leaf(
    nodes_dir: &Path,
    node_name: &str,
    ca: &CaFiles,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), MeshError> {
    let cert_path = nodes_dir.join(format!("{node_name}.cert.pem"));
    let key_path = nodes_dir.join(format!("{node_name}.key.pem"));
    for attempt in 0..CONVERGENCE_ATTEMPTS {
        let cert_exists = cert_path.is_file();
        let key_exists = key_path.is_file();
        if cert_exists && key_exists {
            let node_cert = CertificateDer::from_pem_file(&cert_path).map_err(|error| {
                certificate_error(
                    &format!("parsing node certificate {}", cert_path.display()),
                    error,
                )
            })?;
            let node_key = PrivateKeyDer::from_pem_file(&key_path).map_err(|error| {
                certificate_error(
                    &format!("parsing node private key {}", key_path.display()),
                    error,
                )
            })?;
            return Ok((node_cert, node_key));
        }
        if cert_exists && !key_exists {
            return Err(MeshError::IncompletePki(format!(
                "node certificate {} exists without the private key {}",
                cert_path.display(),
                key_path.display()
            )));
        }
        let ca_key_pem = ca.key_pem.as_deref().ok_or_else(|| {
            MeshError::IncompletePki(format!(
                "the mesh CA private key is absent, so a certificate for node {node_name:?} cannot be issued"
            ))
        })?;
        let ca_key = KeyPair::from_pem(ca_key_pem)
            .map_err(|error| certificate_error("parsing mesh CA private key", error))?;
        let issuer = Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key)
            .map_err(|error| certificate_error("loading mesh CA issuer", error))?;
        if key_exists {
            // Resume an interrupted issuance for an already persisted key.
            let key_pem = read_text(&key_path, "reading node private key")?;
            let leaf_key = KeyPair::from_pem(&key_pem).map_err(|error| {
                certificate_error(
                    &format!("parsing node private key {}", key_path.display()),
                    error,
                )
            })?;
            let cert = issue_leaf(&issuer, node_name, &leaf_key)?;
            write_new_file(
                &cert_path,
                cert.pem().as_bytes(),
                "writing node certificate",
            )?;
        } else {
            // A node certificate must always be paired with its own key. Write
            // the key first so a concurrent reader never sees a certificate
            // whose private key does not exist.
            let leaf_key = generate_key("node")?;
            let cert = issue_leaf(&issuer, node_name, &leaf_key)?;
            if write_new_private_file(
                &key_path,
                leaf_key.serialize_pem().as_bytes(),
                "writing node private key",
            )? {
                write_new_file(
                    &cert_path,
                    cert.pem().as_bytes(),
                    "writing node certificate",
                )?;
            }
        }
        if attempt + 1 < CONVERGENCE_ATTEMPTS {
            std::thread::sleep(CONVERGENCE_DELAY);
        }
    }
    Err(MeshError::IncompletePki(format!(
        "node identity for {node_name:?} in {} did not converge after {CONVERGENCE_ATTEMPTS} attempts",
        nodes_dir.display()
    )))
}
