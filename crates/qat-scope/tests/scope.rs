//! Integration tests for the `qat-scope` capability engine.
//!
//! These tests exercise only the public API, exactly as downstream QAT
//! engines and the CLI consume it.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qat_scope::{
    parse_scope_target, parse_ttl, ActionRequest, Authorization, CapabilityGrant, CapabilityToken,
    MintRequest, ScopeEngine, ScopeError, ScopeTarget, ISSUER_KEY_FILE, REVOCATIONS_FILE,
};
use serde_json::{json, Value};
use tempfile::TempDir;

/// Fixed reference instant: 2023-11-14T22:13:20Z in microseconds.
const T0: i64 = 1_700_000_000_000_000;

fn restrict_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

struct Fixture {
    _dir: TempDir,
    keys: PathBuf,
    scopes: PathBuf,
    engine: ScopeEngine,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create temp dir");
        let keys = dir.path().join("keys");
        let scopes = dir.path().join("scopes");
        let engine = ScopeEngine::open(&keys, &scopes).expect("open scope engine");
        Self {
            _dir: dir,
            keys,
            scopes,
            engine,
        }
    }

    fn reopen(&self) -> ScopeEngine {
        ScopeEngine::open(&self.keys, &self.scopes).expect("reopen scope engine")
    }

    fn token_files(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(&self.scopes)
            .expect("read scopes dir")
            .map(|entry| entry.expect("read dir entry").path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("qat-scope"))
            .collect();
        paths.sort();
        paths
    }

    fn only_token_file(&self) -> PathBuf {
        let files = self.token_files();
        assert_eq!(files.len(), 1, "expected exactly one token file: {files:?}");
        files.into_iter().next().expect("one token file")
    }
}

/// A minimal valid mint request: one operation, no targets, one hour TTL.
fn request(operation: &str) -> MintRequest {
    MintRequest {
        subject: "tester".to_string(),
        cidrs: Vec::new(),
        domains: Vec::new(),
        processes: Vec::new(),
        binary_sha256: Vec::new(),
        operations: vec![operation.to_string()],
        ttl_secs: 3_600,
    }
}

fn action(operation: &str, target: ScopeTarget) -> ActionRequest {
    ActionRequest {
        operation: operation.to_string(),
        target,
    }
}

fn domain(name: &str) -> ScopeTarget {
    ScopeTarget::Domain(name.to_string())
}

fn sha256(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}

fn tamper_token(path: &Path, mutate: impl FnOnce(&mut Value)) {
    let text = fs::read_to_string(path).expect("read token file");
    let mut value: Value = serde_json::from_str(&text).expect("token file is JSON");
    mutate(&mut value);
    fs::write(
        path,
        serde_json::to_vec_pretty(&value).expect("encode token"),
    )
    .expect("write tampered token");
}

// ---------------------------------------------------------------------------
// TTL parsing
// ---------------------------------------------------------------------------

#[test]
fn ttl_parses_every_supported_unit() {
    assert_eq!(parse_ttl("1s").expect("seconds"), 1);
    assert_eq!(parse_ttl("45S").expect("uppercase seconds"), 45);
    assert_eq!(parse_ttl("5m").expect("minutes"), 300);
    assert_eq!(parse_ttl("2h").expect("hours"), 7_200);
    assert_eq!(parse_ttl("2d").expect("days"), 172_800);
    assert_eq!(parse_ttl(" 15m ").expect("trimmed"), 900);
    assert_eq!(parse_ttl("90").expect("bare seconds"), 90);
}

#[test]
fn ttl_rejects_malformed_zero_and_overflowing_values() {
    for bad in [
        "",
        "   ",
        "s",
        "m",
        "10x",
        "1.5h",
        "1h30m",
        "1w",
        "1 2m",
        "abc",
        "0s",
        "0m",
        "0h",
        "0d",
        "-1s",
        "+5s",
        "10ms",
        "999999999999999999999999999999d",
        "9223372036854775807s",
    ] {
        let error = parse_ttl(bad).expect_err(&format!("{bad:?} must be rejected"));
        assert!(
            matches!(error, ScopeError::InvalidTtl { .. }),
            "{bad:?} produced unexpected error: {error}"
        );
        assert!(error.to_string().contains("TTL"), "{error}");
    }
}

// ---------------------------------------------------------------------------
// Target parsing
// ---------------------------------------------------------------------------

#[test]
fn target_parser_recognizes_ip_and_cidr_forms() {
    assert_eq!(
        parse_scope_target("10.0.0.5").expect("ipv4"),
        ScopeTarget::Ip("10.0.0.5".parse().expect("ip"))
    );
    assert_eq!(
        parse_scope_target(" 2001:db8::1 ").expect("ipv6"),
        ScopeTarget::Ip("2001:db8::1".parse().expect("ip"))
    );
    assert_eq!(
        parse_scope_target("10.0.0.0/24").expect("cidr"),
        ScopeTarget::Cidr("10.0.0.0/24".parse().expect("net"))
    );
    assert_eq!(
        parse_scope_target("2001:db8::/32").expect("cidr v6"),
        ScopeTarget::Cidr("2001:db8::/32".parse().expect("net"))
    );
    // Host bits are truncated rather than accepted verbatim.
    assert_eq!(
        parse_scope_target("10.0.0.9/24").expect("host bits"),
        ScopeTarget::Cidr("10.0.0.0/24".parse().expect("net"))
    );
}

#[test]
fn target_parser_recognizes_prefixed_and_bare_domains_processes_and_hashes() {
    assert_eq!(
        parse_scope_target("domain:Example.COM.").expect("domain prefix"),
        ScopeTarget::Domain("example.com".to_string())
    );
    assert_eq!(
        parse_scope_target("DOMAIN:example.com").expect("prefix case"),
        ScopeTarget::Domain("example.com".to_string())
    );
    assert_eq!(
        parse_scope_target("example.com").expect("bare domain"),
        ScopeTarget::Domain("example.com".to_string())
    );
    assert_eq!(
        parse_scope_target("localhost").expect("single label"),
        ScopeTarget::Domain("localhost".to_string())
    );
    assert_eq!(
        parse_scope_target("process:PowerShell.EXE").expect("process"),
        ScopeTarget::Process("PowerShell.EXE".to_string())
    );

    let upper = "AB".repeat(32);
    let lower = "ab".repeat(32);
    assert_eq!(
        parse_scope_target(&format!("sha256:{upper}")).expect("prefixed hash"),
        ScopeTarget::BinarySha256(lower.clone())
    );
    assert_eq!(
        parse_scope_target(&upper).expect("bare hash"),
        ScopeTarget::BinarySha256(lower)
    );
}

#[test]
fn target_parser_rejects_malformed_expressions() {
    let long_label = format!("{}.com", "a".repeat(64));
    let non_hex_64 = "z".repeat(64);
    let bad_inputs: Vec<String> = [
        "",
        "   ",
        "domain:",
        "process:",
        "sha256:",
        "sha256:xyz",
        "sha256:abcd",
        "domain:*.example.com",
        "process:*.exe",
        "10.0.0.0/33",
        "2001:db8::/129",
        "10.0.0.0/",
        "10.0.0.0/-1",
        "10.0.0.0/24/8",
        "999.1.1.1",
        "1.2.3",
        "http://example.com",
        "example.com:443",
        "not a domain",
        "bad_domain",
        "-bad.example.com",
        "bad-.example.com",
        "a..b",
    ]
    .into_iter()
    .map(str::to_string)
    .chain([long_label, non_hex_64])
    .collect();

    for bad in &bad_inputs {
        let error = parse_scope_target(bad).expect_err(&format!("{bad:?} must be rejected"));
        assert!(
            matches!(error, ScopeError::InvalidTarget { .. }),
            "{bad:?} produced unexpected error: {error}"
        );
        assert!(error.to_string().contains("scope target"), "{error}");
    }
}

#[test]
fn target_display_round_trips_through_parser_and_serde() {
    let upper = "CD".repeat(32);
    let targets = vec![
        ScopeTarget::Ip("192.0.2.7".parse().expect("ip")),
        ScopeTarget::Ip("2001:db8::7".parse().expect("ip")),
        ScopeTarget::Cidr("192.0.2.0/24".parse().expect("net")),
        ScopeTarget::Cidr("2001:db8::/32".parse().expect("net")),
        ScopeTarget::Domain("api.example.com".to_string()),
        ScopeTarget::Process("powershell.exe".to_string()),
        ScopeTarget::BinarySha256(upper.to_ascii_lowercase()),
    ];

    for target in &targets {
        let rendered = target.to_string();
        assert_eq!(
            parse_scope_target(&rendered).expect("display parses"),
            *target,
            "round trip failed for {rendered}"
        );
        assert_eq!(
            rendered.parse::<ScopeTarget>().expect("FromStr"),
            *target,
            "FromStr round trip failed for {rendered}"
        );
        let encoded = serde_json::to_string(target).expect("serialize target");
        assert_eq!(
            serde_json::from_str::<ScopeTarget>(&encoded).expect("deserialize target"),
            *target
        );
    }

    assert_eq!(domain("example.com").to_string(), "domain:example.com");
    assert_eq!(
        ScopeTarget::Process("cmd.exe".to_string()).to_string(),
        "process:cmd.exe"
    );
    assert_eq!(
        ScopeTarget::Ip("10.0.0.1".parse().expect("ip")).to_string(),
        "10.0.0.1"
    );
    assert_eq!(
        ScopeTarget::Cidr("10.0.0.0/8".parse().expect("net")).to_string(),
        "10.0.0.0/8"
    );
}

// ---------------------------------------------------------------------------
// Default deny
// ---------------------------------------------------------------------------

#[test]
fn fresh_engine_defaults_to_deny_for_every_target_kind() {
    let fx = Fixture::new();
    assert!(fx.engine.tokens().expect("list tokens").is_empty());
    assert!(fx.token_files().is_empty());

    let targets = [
        ScopeTarget::Ip("10.0.0.1".parse().expect("ip")),
        ScopeTarget::Cidr("10.0.0.0/24".parse().expect("net")),
        domain("example.com"),
        ScopeTarget::Process("powershell.exe".to_string()),
        ScopeTarget::BinarySha256(sha256('a')),
    ];
    for target in &targets {
        let denied = fx
            .engine
            .authorize_at(action("recon", target.clone()), T0)
            .expect_err("fresh engine must deny");
        assert_eq!(denied.operation, "recon");
        assert_eq!(denied.target, target.to_string());
        assert!(!denied.reason.is_empty());
        let rendered = denied.to_string();
        assert!(rendered.contains("denied"), "{rendered}");
        assert!(rendered.contains("recon"), "{rendered}");
        let _: &dyn std::error::Error = &denied;
    }
}

#[test]
fn empty_grants_and_empty_operation_lists_authorize_nothing() {
    let fx = Fixture::new();

    // `*` with no target lists authorizes no target of any kind.
    let mut wildcard_only = request("*");
    wildcard_only.ttl_secs = 60;
    fx.engine.mint_at(wildcard_only, T0).expect("mint");
    for target in [
        ScopeTarget::Ip("10.0.0.1".parse().expect("ip")),
        domain("example.com"),
        ScopeTarget::Process("cmd.exe".to_string()),
        ScopeTarget::BinarySha256(sha256('a')),
    ] {
        assert!(
            fx.engine.authorize_at(action("recon", target), T0).is_err(),
            "a grant with no targets must deny"
        );
    }

    // A fully empty grant (no operations either) is inert.
    let empty = MintRequest {
        subject: "empty".to_string(),
        ttl_secs: 60,
        ..MintRequest::default()
    };
    fx.engine.mint_at(empty, T0).expect("mint empty grant");
    assert!(fx
        .engine
        .authorize_at(action("recon", domain("example.com")), T0)
        .is_err());

    // Targets with an empty `operations` list still deny every operation.
    let other = Fixture::new();
    let mut targets_no_ops = request("*");
    targets_no_ops.operations.clear();
    targets_no_ops.domains = vec!["example.com".to_string()];
    other.engine.mint_at(targets_no_ops, T0).expect("mint");
    assert!(other
        .engine
        .authorize_at(action("recon", domain("example.com")), T0)
        .is_err());
    assert!(other
        .engine
        .authorize_at(action("anything", domain("example.com")), T0)
        .is_err());
}

#[test]
fn operations_are_exact_or_the_full_wildcard() {
    let fx = Fixture::new();
    let mut exact = request("recon");
    exact.domains = vec!["example.com".to_string()];
    fx.engine.mint_at(exact, T0).expect("mint exact");
    let target = domain("example.com");

    assert!(fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .is_ok());
    for wrong in ["exploit", "Recon", "recon ", "recon:deep", ""] {
        assert!(
            fx.engine
                .authorize_at(action(wrong, target.clone()), T0)
                .is_err(),
            "operation {wrong:?} must be denied by an exact `recon` grant"
        );
    }

    let other = Fixture::new();
    let mut wildcard = request("*");
    wildcard.domains = vec!["example.com".to_string()];
    wildcard.ttl_secs = 60;
    other.engine.mint_at(wildcard, T0).expect("mint wildcard");
    for allowed in ["recon", "exploit:deep", "anything", "a b c"] {
        assert!(
            other
                .engine
                .authorize_at(action(allowed, target.clone()), T0)
                .is_ok(),
            "wildcard grant must allow {allowed:?}"
        );
    }
    for denied in ["", "   "] {
        assert!(
            other
                .engine
                .authorize_at(action(denied, target.clone()), T0)
                .is_err(),
            "empty operations must be denied even under `*`"
        );
    }
}

// ---------------------------------------------------------------------------
// Target matching
// ---------------------------------------------------------------------------

#[test]
fn ip_targets_must_fall_inside_a_granted_cidr() {
    let fx = Fixture::new();
    let mut req = request("*");
    req.cidrs = vec![
        "10.0.0.0/24".to_string(),
        "192.168.1.10/32".to_string(),
        "2001:db8::/32".to_string(),
    ];
    fx.engine.mint_at(req, T0).expect("mint");

    for allowed in [
        "10.0.0.0",
        "10.0.0.1",
        "10.0.0.255",
        "192.168.1.10",
        "2001:db8::",
        "2001:db8::1",
        "2001:db8:ffff::1",
    ] {
        let target = parse_scope_target(allowed).expect("target");
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_ok(),
            "{allowed} should be allowed"
        );
    }

    for denied in [
        "10.0.1.0",
        "192.168.1.11",
        "192.168.1.9",
        "2001:db9::1",
        "::1",
        "8.8.8.8",
    ] {
        let target = parse_scope_target(denied).expect("target");
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_err(),
            "{denied} should be denied"
        );
    }
}

#[test]
fn cidr_targets_must_be_wholly_contained_in_a_granted_network() {
    let fx = Fixture::new();
    let mut req = request("*");
    req.cidrs = vec!["10.0.0.0/8".to_string(), "2001:db8::/32".to_string()];
    fx.engine.mint_at(req, T0).expect("mint");

    for allowed in [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.255.255.255/32",
        "2001:db8::/32",
        "2001:db8:1::/48",
    ] {
        let target = parse_scope_target(allowed).expect("target");
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_ok(),
            "{allowed} should be contained in the grant"
        );
    }

    for denied in [
        "10.0.0.0/7",
        "0.0.0.0/0",
        "11.0.0.0/8",
        "192.168.0.0/16",
        "2001:db9::/32",
        "2001:db8::/31",
    ] {
        let target = parse_scope_target(denied).expect("target");
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_err(),
            "{denied} should not be contained in the grant"
        );
    }

    // Hand-built (unparsed) targets with host bits set are truncated before
    // the containment check, so they evaluate as their network address.
    let direct = ScopeTarget::Cidr("10.1.2.3/16".parse().expect("net"));
    assert!(fx.engine.authorize_at(action("run", direct), T0).is_ok());
}

#[test]
fn exact_domains_are_case_insensitive_and_do_not_cover_subdomains() {
    let fx = Fixture::new();
    let mut req = request("*");
    req.domains = vec!["API.Example.COM.".to_string(), "bare.org".to_string()];
    let token = fx.engine.mint_at(req, T0).expect("mint");
    assert_eq!(
        token.grants.domains,
        vec!["api.example.com".to_string(), "bare.org".to_string()]
    );

    for target in [
        domain("api.example.com"),
        domain("API.EXAMPLE.COM"),
        domain("api.example.com."),
        domain("bare.org"),
    ] {
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_ok(),
            "exact domain should match"
        );
    }
    for target in [
        domain("sub.api.example.com"),
        domain("evilapi.example.com"),
        domain("api.example.com.evil.test"),
        domain("example.com"),
        domain("api.example.co"),
        domain("bare.org.evil"),
    ] {
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_err(),
            "non-exact domain should be denied"
        );
    }
}

#[test]
fn wildcard_domains_match_strict_subdomains_but_not_the_apex_or_lookalikes() {
    let fx = Fixture::new();
    let mut req = request("*");
    req.domains = vec!["*.example.com".to_string()];
    fx.engine.mint_at(req, T0).expect("mint");

    for target in [
        domain("api.example.com"),
        domain("a.b.example.com"),
        domain("API.Example.COM"),
        domain("deep.a.b.example.com"),
    ] {
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_ok(),
            "subdomain should match the wildcard"
        );
    }
    for target in [
        domain("example.com"),
        domain("evil-example.com"),
        domain("notexample.com"),
        domain("example.com.evil.test"),
        domain("api.example.org"),
        domain("example.com."),
    ] {
        // `example.com.` normalizes to the apex and therefore must not match.
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_err(),
            "wildcard must not match apex or lookalikes"
        );
    }
}

#[test]
fn processes_match_exact_names_with_windows_case_semantics() {
    let fx = Fixture::new();
    let mut req = request("*");
    req.processes = vec!["powershell.exe".to_string(), "notepad.exe".to_string()];
    fx.engine.mint_at(req, T0).expect("mint");

    for target in [
        ScopeTarget::Process("powershell.exe".to_string()),
        ScopeTarget::Process("notepad.exe".to_string()),
        ScopeTarget::Process(" powershell.exe ".to_string()),
    ] {
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_ok(),
            "exact process name should match"
        );
    }
    for target in [
        ScopeTarget::Process("cmd.exe".to_string()),
        ScopeTarget::Process("powershell".to_string()),
        ScopeTarget::Process("powershell.exe.bak".to_string()),
        ScopeTarget::Process("C:\\Windows\\System32\\powershell.exe".to_string()),
        ScopeTarget::Process("powershell.exe;".to_string()),
    ] {
        assert!(
            fx.engine.authorize_at(action("run", target), T0).is_err(),
            "non-exact process name should be denied"
        );
    }

    let upper = ScopeTarget::Process("POWERSHELL.EXE".to_string());
    let allowed = fx.engine.authorize_at(action("run", upper), T0).is_ok();
    assert_eq!(
        allowed,
        cfg!(windows),
        "process names are case-insensitive only on Windows"
    );
}

#[test]
fn binary_sha256_matches_the_exact_digest_only() {
    let fx = Fixture::new();
    let hash_a = sha256('a');
    let hash_b = sha256('b');
    let hash_c = sha256('c');
    let mut req = request("execute");
    req.binary_sha256 = vec![hash_a.clone(), format!("SHA256:{hash_c}")];
    let token = fx.engine.mint_at(req, T0).expect("mint");
    assert_eq!(
        token.grants.binary_sha256,
        vec![hash_a.clone(), hash_c.clone()]
    );

    for target in [
        ScopeTarget::BinarySha256(hash_a.clone()),
        ScopeTarget::BinarySha256(hash_a.to_uppercase()),
        parse_scope_target(&format!("sha256:{hash_c}")).expect("target"),
    ] {
        assert!(
            fx.engine
                .authorize_at(action("execute", target), T0)
                .is_ok(),
            "granted digest should match"
        );
    }
    for target in [
        ScopeTarget::BinarySha256(hash_b),
        ScopeTarget::BinarySha256("a".repeat(63)),
        ScopeTarget::BinarySha256("g".repeat(64)),
    ] {
        assert!(
            fx.engine
                .authorize_at(action("execute", target), T0)
                .is_err(),
            "ungranted or malformed digest must be denied"
        );
    }
}

#[test]
fn all_grant_categories_work_independently_and_do_not_cross_match() {
    let fx = Fixture::new();
    let hash = sha256('d');
    let req = MintRequest {
        subject: "matrix".to_string(),
        cidrs: vec!["203.0.113.0/24".to_string()],
        domains: vec!["matrix.example".to_string()],
        processes: vec!["matrix-tool.exe".to_string()],
        binary_sha256: vec![hash.clone()],
        operations: vec!["run".to_string()],
        ttl_secs: 120,
    };
    let token = fx.engine.mint_at(req, T0).expect("mint");

    let allowed = [
        ScopeTarget::Ip("203.0.113.9".parse().expect("ip")),
        parse_scope_target("203.0.113.128/25").expect("cidr"),
        domain("matrix.example"),
        ScopeTarget::Process("matrix-tool.exe".to_string()),
        ScopeTarget::BinarySha256(hash),
    ];
    for target in &allowed {
        let auth = fx
            .engine
            .authorize_at(action("run", target.clone()), T0)
            .expect("allowed target");
        assert_eq!(auth.token_id, token.id);
        assert_eq!(auth.operation, "run");
        assert_eq!(&auth.target, target);
        assert_eq!(auth.expires_at_us, token.expires_at_us);
    }

    let denied = [
        ScopeTarget::Ip("203.0.114.9".parse().expect("ip")),
        parse_scope_target("203.0.0.0/16").expect("cidr"),
        domain("other.example"),
        ScopeTarget::Process("other-tool.exe".to_string()),
        ScopeTarget::BinarySha256(sha256('e')),
    ];
    for target in &denied {
        assert!(
            fx.engine
                .authorize_at(action("run", target.clone()), T0)
                .is_err(),
            "{target} should not be authorized"
        );
        assert!(
            fx.engine
                .authorize_at(action("other", target.clone()), T0)
                .is_err(),
            "{target} with an ungranted operation should not be authorized"
        );
    }
    assert!(fx
        .engine
        .authorize_at(action("Run", allowed[2].clone()), T0)
        .is_err());
}

// ---------------------------------------------------------------------------
// Mint validation and normalization
// ---------------------------------------------------------------------------

#[test]
fn mint_normalizes_subject_and_grant_entries() {
    let fx = Fixture::new();
    let req = MintRequest {
        subject: "  operator  ".to_string(),
        cidrs: vec!["10.0.0.9/24".to_string(), "10.0.0.0/24".to_string()],
        domains: vec![
            "API.Example.COM.".to_string(),
            "*.Example.ORG".to_string(),
            "api.example.com".to_string(),
        ],
        processes: vec![" powershell.exe ".to_string(), "powershell.exe".to_string()],
        binary_sha256: vec!["AB".repeat(32), format!("sha256:{}", "ab".repeat(32))],
        operations: vec![" recon ".to_string(), "recon".to_string(), "*".to_string()],
        ttl_secs: 60,
    };
    let token = fx.engine.mint_at(req, T0).expect("mint");

    assert_eq!(token.subject, "operator");
    assert_eq!(token.grants.cidrs, vec!["10.0.0.0/24".to_string()]);
    assert_eq!(
        token.grants.domains,
        vec!["api.example.com".to_string(), "*.example.org".to_string()]
    );
    assert_eq!(token.grants.processes, vec!["powershell.exe".to_string()]);
    assert_eq!(token.grants.binary_sha256, vec!["ab".repeat(32)]);
    assert_eq!(
        token.grants.operations,
        vec!["recon".to_string(), "*".to_string()]
    );
}

#[test]
fn mint_rejects_invalid_requests_without_writing_token_files() {
    let fx = Fixture::new();

    let mut empty_subject = request("recon");
    empty_subject.subject = "   ".to_string();
    assert!(fx.engine.mint_at(empty_subject, T0).is_err());

    let mut zero_ttl = request("recon");
    zero_ttl.ttl_secs = 0;
    assert!(fx.engine.mint_at(zero_ttl, T0).is_err());

    let mut negative_ttl = request("recon");
    negative_ttl.ttl_secs = -10;
    assert!(fx.engine.mint_at(negative_ttl, T0).is_err());

    let mut huge_ttl = request("recon");
    huge_ttl.ttl_secs = i64::MAX;
    assert!(fx.engine.mint_at(huge_ttl, T0).is_err());

    let mut bad_cidr = request("recon");
    bad_cidr.cidrs = vec!["not-a-cidr".to_string()];
    assert!(fx.engine.mint_at(bad_cidr, T0).is_err());

    let mut bad_domain = request("recon");
    bad_domain.domains = vec!["bad domain".to_string()];
    assert!(fx.engine.mint_at(bad_domain, T0).is_err());

    let mut wildcard_domain = request("recon");
    wildcard_domain.domains = vec!["a.*.example.com".to_string()];
    assert!(fx.engine.mint_at(wildcard_domain, T0).is_err());

    let mut empty_process = request("recon");
    empty_process.processes = vec!["  ".to_string()];
    assert!(fx.engine.mint_at(empty_process, T0).is_err());

    let mut wildcard_process = request("recon");
    wildcard_process.processes = vec!["*".to_string()];
    assert!(fx.engine.mint_at(wildcard_process, T0).is_err());

    let mut bad_hash = request("recon");
    bad_hash.binary_sha256 = vec!["abc".to_string()];
    assert!(fx.engine.mint_at(bad_hash, T0).is_err());

    let mut bad_operation = request("recon");
    bad_operation.operations = vec!["   ".to_string()];
    assert!(fx.engine.mint_at(bad_operation, T0).is_err());

    // `now_us + ttl` overflowing i64 microseconds must be an error, not a wrap.
    let mut overflow_time = request("recon");
    overflow_time.ttl_secs = 3_600;
    assert!(fx.engine.mint_at(overflow_time, i64::MAX - 10).is_err());

    assert!(
        fx.token_files().is_empty(),
        "rejected mints must not leave token files behind"
    );
    assert!(fx.engine.tokens().expect("list").is_empty());
}

// ---------------------------------------------------------------------------
// Expiry and not-before
// ---------------------------------------------------------------------------

#[test]
fn validity_window_is_the_half_open_interval_between_not_before_and_expiry() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    req.ttl_secs = 60;
    let token = fx.engine.mint_at(req, T0).expect("mint");
    assert_eq!(token.not_before_us, T0);
    assert_eq!(token.expires_at_us, T0 + 60_000_000);

    let target = domain("example.com");
    let expires = token.expires_at_us;

    let auth = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect("valid at not-before");
    assert_eq!(auth.token_id, token.id);
    assert_eq!(auth.expires_at_us, expires);

    assert!(
        fx.engine
            .authorize_at(action("recon", target.clone()), T0 - 1)
            .is_err(),
        "not valid before not_before_us"
    );
    assert!(fx
        .engine
        .authorize_at(action("recon", target.clone()), expires - 1)
        .is_ok());
    let denied = fx
        .engine
        .authorize_at(action("recon", target.clone()), expires)
        .expect_err("expiry instant is exclusive");
    assert!(
        denied.reason.contains("expired"),
        "expiry denial should explain itself: {}",
        denied.reason
    );
    assert!(fx
        .engine
        .authorize_at(action("recon", target.clone()), expires + 1)
        .is_err());

    let early = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0 - 1)
        .expect_err("not yet valid");
    assert!(
        early.reason.contains("not yet valid"),
        "not-before denial should explain itself: {}",
        early.reason
    );
}

#[test]
fn parsed_ttl_drives_mint_expiry_and_wall_clock_authorize_works() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    req.ttl_secs = parse_ttl("15m").expect("ttl");
    let token = fx.engine.mint_at(req.clone(), T0).expect("mint");
    assert_eq!(token.expires_at_us, T0 + 900_000_000);

    // `mint` / `authorize` use the real clock and stay consistent with it.
    let live = fx.engine.mint(req).expect("wall clock mint");
    let now_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_micros() as i64;
    assert!(live.not_before_us <= now_us);
    assert!(live.expires_at_us > now_us);

    let target = domain("example.com");
    let auth = fx
        .engine
        .authorize(action("recon", target.clone()))
        .expect("wall clock authorize");

    // The T0 token is long expired relative to the wall clock, so the live
    // token is the only possible match.
    assert_eq!(auth.token_id, live.id);
    assert!(fx
        .engine
        .authorize_at(action("recon", target.clone()), live.expires_at_us)
        .is_err());
    assert!(fx
        .engine
        .authorize_at(action("recon", target), live.not_before_us - 1)
        .is_err());
}

// ---------------------------------------------------------------------------
// Tampering, wrong issuer, malformed files
// ---------------------------------------------------------------------------

#[test]
fn tampering_with_any_signed_token_field_is_rejected() {
    type Mutation = fn(&mut Value);
    let mutations: [(&str, Mutation); 8] = [
        ("expires_at_us", |value| {
            let old = value["expires_at_us"].as_i64().expect("expiry number");
            value["expires_at_us"] = json!(old + 60_000_000);
        }),
        ("not_before_us", |value| {
            let old = value["not_before_us"].as_i64().expect("not-before number");
            value["not_before_us"] = json!(old - 1_000_000);
        }),
        ("subject", |value| value["subject"] = json!("attacker")),
        ("id", |value| value["id"] = json!("forged-token-id")),
        ("grants.domains", |value| {
            value["grants"]["domains"] = json!(["example.com", "evil.example"]);
        }),
        ("grants.operations", |value| {
            value["grants"]["operations"] = json!(["*"]);
        }),
        ("signature", |value| {
            value["signature"] = json!("00".repeat(64));
        }),
        ("unknown field", |value| {
            value["escalate"] = json!(true);
        }),
    ];

    for (label, mutate) in mutations {
        let fx = Fixture::new();
        let mut req = request("recon");
        req.domains = vec!["example.com".to_string()];
        fx.engine.mint_at(req, T0).expect("mint");
        tamper_token(&fx.only_token_file(), mutate);

        let target = domain("example.com");
        let denied = fx
            .engine
            .authorize_at(action("recon", target), T0)
            .expect_err(&format!("{label}: tampered token must not authorize"));
        assert!(
            denied.reason.contains("verification"),
            "{label}: denial should mention verification: {}",
            denied.reason
        );
        assert!(
            fx.engine.tokens().expect("list").is_empty(),
            "{label}: tampered token must not be listed"
        );
        assert!(
            fx.engine
                .authorize_at(action("recon", domain("evil.example")), T0)
                .is_err(),
            "{label}: tampered grant must not authorize"
        );
    }
}

#[test]
fn malformed_token_files_are_ignored_without_panicking() {
    let fx = Fixture::new();
    fs::write(fx.scopes.join("garbage.qat-scope"), b"{ not json").expect("write");
    fs::write(fx.scopes.join("empty.qat-scope"), b"").expect("write");
    fs::write(fx.scopes.join("object.qat-scope"), b"{}").expect("write");
    fs::write(
        fx.scopes.join("binary.qat-scope"),
        [0xff_u8, 0xfe, 0x00, 0x80],
    )
    .expect("write");
    fs::write(fx.scopes.join("ignored.txt"), b"not a token").expect("write");

    let target = domain("example.com");
    let denied = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect_err("malformed tokens must not authorize");
    assert!(denied.reason.contains("verification"), "{}", denied.reason);
    assert!(fx.engine.tokens().expect("list").is_empty());

    // The engine remains usable; real tokens still work alongside junk.
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let token = fx.engine.mint_at(req, T0).expect("mint");
    let auth = fx
        .engine
        .authorize_at(action("recon", target), T0)
        .expect("valid token authorizes");
    assert_eq!(auth.token_id, token.id);
    assert_eq!(fx.engine.tokens().expect("list").len(), 1);
}

#[test]
fn a_tampered_copy_does_not_disable_an_authentic_token() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let token = fx.engine.mint_at(req, T0).expect("mint");
    let original = fx.only_token_file();
    let copy = fx.scopes.join("copy.qat-scope");
    fs::copy(&original, &copy).expect("copy token");
    tamper_token(&copy, |value| value["subject"] = json!("attacker"));

    let target = domain("example.com");
    let auth = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect("authentic token survives a rogue copy");
    assert_eq!(auth.token_id, token.id);
    let listed = fx.engine.tokens().expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, token.id);

    tamper_token(&original, |value| value["subject"] = json!("attacker"));
    assert!(fx.engine.authorize_at(action("recon", target), T0).is_err());
    assert!(fx.engine.tokens().expect("list").is_empty());
}

#[test]
fn tokens_from_another_issuer_or_under_another_key_are_rejected() {
    let a = Fixture::new();
    let b = Fixture::new();
    assert_ne!(a.engine.public_key_hex(), b.engine.public_key_hex());

    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let token = a.engine.mint_at(req, T0).expect("mint on A");
    let target = domain("example.com");

    // Copy A's authentic token file into B's scope store.
    let planted = b.scopes.join(format!("{}.qat-scope", token.id));
    fs::copy(a.only_token_file(), &planted).expect("plant token in B");
    let denied = b
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect_err("B must reject A's token");
    assert!(denied.reason.contains("verification"), "{}", denied.reason);
    assert!(b.engine.tokens().expect("list").is_empty());
    assert!(a
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .is_ok());

    // Forge the issuer field to name B while retaining A's signature.
    tamper_token(&planted, |value| {
        value["issuer_public_key"] = json!(b.engine.public_key_hex());
    });
    assert!(b
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .is_err());
    assert!(b.engine.tokens().expect("list").is_empty());

    // A third engine with a fresh issuer key cannot use A's scope directory.
    let c_keys = tempfile::tempdir().expect("temp dir");
    let c = ScopeEngine::open(c_keys.path().join("keys"), &a.scopes).expect("open C");
    assert_ne!(c.public_key_hex(), a.engine.public_key_hex());
    assert!(c.authorize_at(action("recon", target), T0).is_err());
    assert!(c.tokens().expect("list").is_empty());
}

// ---------------------------------------------------------------------------
// Issuer key persistence
// ---------------------------------------------------------------------------

#[test]
fn issuer_key_and_token_store_persist_across_reopen() {
    let fx = Fixture::new();
    let issuer = fx.engine.public_key_hex();
    assert_eq!(issuer.len(), 64);
    assert!(issuer
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
    let key_path = fx.keys.join(ISSUER_KEY_FILE);
    assert!(key_path.is_file(), "issuer key file must be persisted");
    let key_text = fs::read_to_string(&key_path).expect("read key");
    assert_eq!(key_text.trim().len(), 64);

    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let token = fx.engine.mint_at(req.clone(), T0).expect("mint");
    let target = domain("example.com");

    let reopened = fx.reopen();
    assert_eq!(reopened.public_key_hex(), issuer);
    let listed = reopened.tokens().expect("list after reopen");
    assert_eq!(listed, vec![token.clone()]);
    let auth = reopened
        .authorize_at(action("recon", target.clone()), T0)
        .expect("persisted token authorizes");
    assert_eq!(auth.token_id, token.id);

    // The reopened engine can mint further tokens under the same issuer key.
    let second = reopened
        .mint_at(req, T0 + 1_000_000)
        .expect("mint after reopen");
    assert_ne!(second.id, token.id);
    assert_eq!(second.issuer_public_key, issuer);
    assert_eq!(fx.token_files().len(), 2);

    // A second issuer in a different key directory is a different identity.
    let other = Fixture::new();
    assert_ne!(other.engine.public_key_hex(), issuer);
}

#[test]
fn corrupt_or_truncated_issuer_key_files_are_reported_and_never_replaced() {
    for contents in ["not a key\n", "abcd\n", "", "00"] {
        let dir = tempfile::tempdir().expect("temp dir");
        let keys = dir.path().join("keys");
        let scopes = dir.path().join("scopes");
        fs::create_dir_all(&keys).expect("create keys dir");
        let key_path = keys.join(ISSUER_KEY_FILE);
        fs::write(&key_path, contents).expect("write corrupt key");
        restrict_owner_only(&key_path);

        let error = ScopeEngine::open(&keys, &scopes).expect_err("corrupt key must fail");
        assert!(
            matches!(error, ScopeError::InvalidIssuerKey { .. }),
            "unexpected error: {error}"
        );
        assert_eq!(
            fs::read_to_string(&key_path).expect("key still readable"),
            contents,
            "a corrupt key file must not be overwritten"
        );
    }
}

#[cfg(unix)]
#[test]
fn world_readable_issuer_key_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let keys = dir.path().join("keys");
    let scopes = dir.path().join("scopes");
    let engine = ScopeEngine::open(&keys, &scopes).expect("open");
    let key_path = keys.join(ISSUER_KEY_FILE);
    let mode = fs::metadata(&key_path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    drop(engine);

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let error = ScopeEngine::open(&keys, &scopes).expect_err("world-readable issuer key");
    match error {
        ScopeError::InvalidIssuerKey { reason, .. } => {
            assert!(
                reason.contains("0600") || reason.contains("group or other"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
}

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------

#[test]
fn revoke_removes_the_token_and_makes_authorization_fail() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let token = fx.engine.mint_at(req, T0).expect("mint");
    let target = domain("example.com");

    let expected_path = fx.scopes.join(format!("{}.qat-scope", token.id));
    assert_eq!(fx.only_token_file(), expected_path);
    assert!(fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .is_ok());

    assert!(fx.engine.revoke(&token.id).expect("revoke"));
    assert!(fx.token_files().is_empty(), "token file must be removed");
    assert!(fx.engine.tokens().expect("list").is_empty());
    assert!(fx.keys.join(REVOCATIONS_FILE).is_file());
    assert!(fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .is_err());

    // Idempotent second call reports that nothing was left to remove.
    assert!(!fx.engine.revoke(&token.id).expect("second revoke"));
    assert!(!fx.engine.revoke("no-such-token-id").expect("unknown id"));
    assert!(matches!(
        fx.engine.revoke("   "),
        Err(ScopeError::InvalidTokenId { .. })
    ));

    // A path-like id must not escape the scope directory or touch the key.
    assert!(!fx
        .engine
        .revoke("../scope.ed25519")
        .expect("path-like id is simply unmatched"));
    assert!(fx.keys.join(ISSUER_KEY_FILE).is_file());

    let reopened = fx.reopen();
    assert!(reopened.tokens().expect("list").is_empty());
    assert!(reopened.authorize_at(action("recon", target), T0).is_err());
}

#[test]
fn revoke_only_removes_the_named_token() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let first = fx.engine.mint_at(req.clone(), T0).expect("mint first");
    let second = fx.engine.mint_at(req, T0).expect("mint second");
    assert_ne!(first.id, second.id);
    let target = domain("example.com");

    assert!(fx.engine.revoke(&first.id).expect("revoke first"));
    let auth = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect("second token still authorizes");
    assert_eq!(auth.token_id, second.id);
    let listed = fx.engine.tokens().expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, second.id);

    assert!(fx.engine.revoke(&second.id).expect("revoke second"));
    assert!(fx.engine.authorize_at(action("recon", target), T0).is_err());
}

#[test]
fn revoked_tokens_stay_revoked_when_replanted_or_reopened() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    let token = fx.engine.mint_at(req, T0).expect("mint");
    let path = fx.only_token_file();
    let saved = fs::read(&path).expect("read token bytes");
    let target = domain("example.com");

    assert!(fx.engine.revoke(&token.id).expect("revoke"));
    let tombstones = fs::read_to_string(fx.keys.join(REVOCATIONS_FILE)).expect("tombstone file");
    assert!(tombstones.contains(&token.id));

    // Re-planting the old, correctly signed token file must not revive it.
    fs::write(&path, &saved).expect("replant token");
    let denied = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect_err("replanted revoked token must stay denied");
    assert!(denied.reason.contains("revoked"), "{}", denied.reason);
    assert!(fx.engine.tokens().expect("list").is_empty());

    let reopened = fx.reopen();
    assert!(reopened.authorize_at(action("recon", target), T0).is_err());
    assert!(reopened.tokens().expect("list").is_empty());
    assert!(reopened.revoke(&token.id).expect("replanted file removed"));
    assert!(fx.token_files().is_empty());
}

// ---------------------------------------------------------------------------
// Deterministic authorize_at and token selection
// ---------------------------------------------------------------------------

#[test]
fn authorize_at_is_deterministic_and_prefers_the_latest_expiry() {
    let fx = Fixture::new();
    let mut base = request("recon");
    base.domains = vec!["example.com".to_string()];
    base.ttl_secs = 600;
    let target = domain("example.com");

    let mut short_req = base.clone();
    short_req.ttl_secs = 60;
    let short = fx.engine.mint_at(short_req, T0).expect("mint short");
    let long = fx.engine.mint_at(base.clone(), T0).expect("mint long");

    let first = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect("authorize");
    let second = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect("authorize again");
    assert_eq!(
        first, second,
        "fixed-time authorization must be deterministic"
    );
    assert_eq!(first.token_id, long.id);
    assert_eq!(first.expires_at_us, long.expires_at_us);
    assert_ne!(first.token_id, short.id);

    // A token minted later with a later expiry wins once it becomes valid.
    let mut late_req = base.clone();
    late_req.ttl_secs = 200;
    let late = fx
        .engine
        .mint_at(late_req, T0 + 500_000_000)
        .expect("mint late");
    assert_eq!(
        fx.engine
            .authorize_at(action("recon", target.clone()), T0 + 100_000_000)
            .expect("only the long token is active")
            .token_id,
        long.id
    );
    assert_eq!(
        fx.engine
            .authorize_at(action("recon", target.clone()), T0 + 550_000_000)
            .expect("late token has the latest expiry")
            .token_id,
        late.id
    );
    // Exactly when `long` expires, only `late` remains active.
    assert_eq!(
        fx.engine
            .authorize_at(action("recon", target), T0 + 600_000_000)
            .expect("late token remains")
            .token_id,
        late.id
    );
}

#[test]
fn equal_expiry_tokens_are_tie_broken_by_smallest_token_id() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    req.ttl_secs = 60;
    let first = fx.engine.mint_at(req.clone(), T0).expect("mint first");
    let second = fx.engine.mint_at(req, T0).expect("mint second");
    assert_eq!(first.expires_at_us, second.expires_at_us);
    let expected = if first.id < second.id {
        first.id.clone()
    } else {
        second.id.clone()
    };
    let target = domain("example.com");
    for _ in 0..3 {
        let auth = fx
            .engine
            .authorize_at(action("recon", target.clone()), T0)
            .expect("authorize");
        assert_eq!(auth.token_id, expected);
    }
}

// ---------------------------------------------------------------------------
// Serialization round trips and file layout
// ---------------------------------------------------------------------------

#[test]
fn token_files_use_contract_names_and_serialize_round_trip() {
    let fx = Fixture::new();
    let mut req = request("recon");
    req.cidrs = vec!["10.0.0.0/24".to_string()];
    req.domains = vec!["example.com".to_string()];
    req.ttl_secs = 90;
    let token = fx.engine.mint_at(req.clone(), T0).expect("mint");

    let path = fx.only_token_file();
    assert_eq!(path, fx.scopes.join(format!("{}.qat-scope", token.id)));
    let text = fs::read_to_string(&path).expect("read token file");
    let value: Value = serde_json::from_str(&text).expect("token file is JSON");
    for field in [
        "id",
        "subject",
        "issuer_public_key",
        "grants",
        "not_before_us",
        "expires_at_us",
        "signature",
    ] {
        assert!(value.get(field).is_some(), "token JSON missing {field}");
    }
    for field in [
        "cidrs",
        "domains",
        "processes",
        "binary_sha256",
        "operations",
    ] {
        assert!(
            value["grants"].get(field).is_some(),
            "grant JSON missing {field}"
        );
    }
    assert_eq!(value["id"], json!(token.id));
    assert_eq!(value["subject"], json!("tester"));
    assert_eq!(
        value["issuer_public_key"],
        json!(fx.engine.public_key_hex())
    );
    assert_eq!(value["not_before_us"], json!(T0));
    assert_eq!(value["expires_at_us"], json!(T0 + 90_000_000));

    assert_eq!(token.signature.len(), 128);
    assert!(token
        .signature
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
    assert_eq!(token.issuer_public_key, fx.engine.public_key_hex());

    let encoded = serde_json::to_string(&token).expect("serialize token");
    let decoded: CapabilityToken = serde_json::from_str(&encoded).expect("deserialize token");
    assert_eq!(decoded, token);
    assert_eq!(
        decoded.signing_payload().expect("payload"),
        token.signing_payload().expect("payload")
    );
    assert!(!decoded
        .signing_payload()
        .expect("payload")
        .windows(b"signature".len())
        .any(|window| window == b"signature"));

    // The persisted JSON round-trips to the same token as the mint result.
    let from_file: CapabilityToken = serde_json::from_str(&text).expect("file deserialize");
    assert_eq!(from_file, token);

    // Remaining public request/response types round-trip through serde.
    let action_request = action("recon", domain("example.com"));
    let decoded_action: ActionRequest =
        serde_json::from_str(&serde_json::to_string(&action_request).expect("encode action"))
            .expect("decode action");
    assert_eq!(decoded_action, action_request);

    let auth = fx
        .engine
        .authorize_at(action_request, T0)
        .expect("authorize");
    let decoded_auth: Authorization =
        serde_json::from_str(&serde_json::to_string(&auth).expect("encode auth"))
            .expect("decode auth");
    assert_eq!(decoded_auth, auth);

    let decoded_mint: MintRequest =
        serde_json::from_str(&serde_json::to_string(&req).expect("encode mint"))
            .expect("decode mint");
    assert_eq!(decoded_mint, req);

    let grant = CapabilityGrant {
        cidrs: vec!["10.0.0.0/24".to_string()],
        domains: vec!["example.com".to_string()],
        processes: vec!["cmd.exe".to_string()],
        binary_sha256: vec![sha256('a')],
        operations: vec!["recon".to_string()],
    };
    let decoded_grant: CapabilityGrant =
        serde_json::from_str(&serde_json::to_string(&grant).expect("encode grant"))
            .expect("decode grant");
    assert_eq!(decoded_grant, grant);
}

#[test]
fn deleted_scope_directory_is_tolerated_and_recreated_by_mint() {
    let fx = Fixture::new();
    fs::remove_dir_all(&fx.scopes).expect("delete scopes dir");
    let target = domain("example.com");

    let denied = fx
        .engine
        .authorize_at(action("recon", target.clone()), T0)
        .expect_err("no directory means no tokens");
    assert!(!denied.reason.is_empty());
    assert!(fx.engine.tokens().expect("list empty").is_empty());

    let mut req = request("recon");
    req.domains = vec!["example.com".to_string()];
    fx.engine.mint_at(req, T0).expect("mint recreates dir");
    assert!(fx.scopes.is_dir());
    assert!(fx.engine.authorize_at(action("recon", target), T0).is_ok());
}

// ---------------------------------------------------------------------------
// Concurrency and trait bounds
// ---------------------------------------------------------------------------

#[test]
fn concurrent_mints_are_all_persisted_and_authorizable() {
    let fx = Fixture::new();
    let engine = Arc::new(fx.engine);
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || {
                let mut req = request("recon");
                req.subject = format!("worker-{index}");
                req.domains = vec!["example.com".to_string()];
                engine.mint_at(req, T0).expect("concurrent mint")
            })
        })
        .collect();
    let ids: BTreeSet<String> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join mint thread").id)
        .collect();
    assert_eq!(ids.len(), 8);

    let listed = engine.tokens().expect("list");
    assert_eq!(listed.len(), 8);
    let auth = engine
        .authorize_at(action("recon", domain("example.com")), T0)
        .expect("authorize");
    assert!(ids.contains(&auth.token_id));
}

#[test]
fn engine_and_error_types_have_the_expected_trait_bounds() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_error<T: std::error::Error + Send + Sync + 'static>() {}

    assert_send_sync::<ScopeEngine>();
    assert_error::<ScopeError>();
    assert_error::<qat_scope::ScopeDenied>();

    let fx = Fixture::new();
    let debug = format!("{:?}", fx.engine);
    assert!(debug.contains("ScopeEngine"));
    assert!(debug.contains("public_key_hex"));
}
