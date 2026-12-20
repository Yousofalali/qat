//! Offline loopback recon tests: default-deny, minted allow, TCP scan, HTTP
//! title, DNS re-authorization and bounded CIDR expansion.

mod common;

use std::net::IpAddr;
use std::time::Duration;

use qat_core_lib::scope::{parse_scope_target, ScopeTarget};
use qat_strike::{HostSource, ReconConfig, ReconEngine, StrikeError};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_deny_blocks_recon_before_any_network_activity() {
    let (_dir, runtime) = common::test_runtime().await;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind local listener");
    let port = listener.local_addr().expect("local addr").port();
    let engine = ReconEngine::new(runtime.clone());

    let error = engine
        .scan_target(ScopeTarget::Ip("127.0.0.1".parse().expect("ip")), &[port])
        .await
        .expect_err("default deny must reject a scan with no capability");
    match error {
        StrikeError::ScopeDenied(denied) => {
            assert_eq!(denied.operation, "recon");
            assert_eq!(denied.target, "127.0.0.1");
        }
        other => panic!("expected scope denial, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "the denied scan must not open a single connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minted_allow_scans_local_tcp_service_and_closed_port() {
    let (_dir, runtime) = common::test_runtime().await;
    let (address, server) = common::spawn_banner_server("QAT-STRIKE-BANNER/1.0 ready\r\n").await;
    let port = address.port();
    let closed_port = common::closed_loopback_port();
    let engine = ReconEngine::new(runtime.clone());

    // A token for a different operation must not authorize recon.
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["fuzz"]);
    let denied = engine
        .scan_target(ScopeTarget::Ip("127.0.0.1".parse().expect("ip")), &[port])
        .await
        .expect_err("operation mismatch must be denied");
    assert!(matches!(denied, StrikeError::ScopeDenied(_)));

    let token = common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);
    let report = engine
        .scan_target(
            ScopeTarget::Ip("127.0.0.1".parse().expect("ip")),
            &[port, closed_port],
        )
        .await
        .expect("minted recon capability authorizes the scan");

    assert_eq!(
        report.target,
        ScopeTarget::Ip("127.0.0.1".parse().expect("ip"))
    );
    assert_eq!(report.hosts.len(), 1);
    assert_eq!(report.hosts[0].source, HostSource::Literal);
    assert_eq!(report.authorization.operation, "recon");
    assert_eq!(report.authorization.token_id, token.id);
    assert!(report.observed_utc.ends_with('Z'));
    assert!(report.report_sha256().expect("digest").len() == 64);

    let open = report
        .services
        .iter()
        .find(|service| service.port == port)
        .expect("probed open port is reported");
    assert!(open.open, "listening port must be observed open");
    assert_eq!(open.address, "127.0.0.1".parse::<IpAddr>().expect("ip"));
    assert!(
        open.banner
            .as_deref()
            .unwrap_or_default()
            .contains("QAT-STRIKE-BANNER"),
        "passive banner should be captured, got {:?}",
        open.banner
    );

    let closed = report
        .services
        .iter()
        .find(|service| service.port == closed_port)
        .expect("probed closed port is reported");
    assert!(!closed.open, "released port must be observed closed");
    assert_eq!(report.open_ports(), vec![port]);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_probe_extracts_status_server_and_title() {
    let (_dir, runtime) = common::test_runtime().await;
    let body =
        "<html><head><title>QAT Strike Test Console</title></head><body>ok — لوحة</body></html>";
    let (address, server) = common::spawn_http_server(body, "QAT-Test-HTTP/1.0").await;
    let port = address.port();
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);

    let engine = ReconEngine::new(runtime.clone());
    let report = engine
        .scan_target(ScopeTarget::Ip("127.0.0.1".parse().expect("ip")), &[port])
        .await
        .expect("authorized HTTP scan");

    let observation = report
        .http
        .iter()
        .find(|entry| entry.port == port)
        .expect("an HTTP observation was recorded");
    assert_eq!(observation.status, Some(200));
    assert_eq!(observation.server.as_deref(), Some("QAT-Test-HTTP/1.0"));
    assert_eq!(
        observation.title.as_deref(),
        Some("QAT Strike Test Console")
    );
    assert_eq!(observation.error, None);
    assert_eq!(observation.url, format!("http://127.0.0.1:{port}/"));
    assert!(observation.body_bytes > 0);
    assert_eq!(
        observation.content_type.as_deref(),
        Some("text/html; charset=utf-8")
    );

    let service = report
        .services
        .iter()
        .find(|entry| entry.port == port)
        .expect("service entry");
    assert!(service.open);
    let banner = service.banner.as_deref().unwrap_or_default();
    assert!(banner.contains("HTTP 200"), "banner: {banner}");
    assert!(
        banner.contains("title: QAT Strike Test Console"),
        "banner: {banner}"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_targets_reauthorize_every_resolved_address() {
    let (_dir, runtime) = common::test_runtime().await;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind local listener");
    let port = listener.local_addr().expect("local addr").port();
    let engine = ReconEngine::new(runtime.clone());

    // A domain-only grant authorizes the name but not the resolved IPv4
    // address, so nothing may be dialed.
    common::mint(&runtime, &[], &["localhost"], &["recon"]);
    let denied = engine
        .scan_target(ScopeTarget::Domain("localhost".to_string()), &[port])
        .await
        .expect_err("resolved IP must be authorized separately");
    match denied {
        StrikeError::ResolvedAddressDenied { host, .. } => assert_eq!(host, "localhost"),
        other => panic!("expected resolved-address denial, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "no socket may be opened when the resolved address is not authorized"
    );

    let accept_task = tokio::spawn(async move {
        loop {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.write_all(b"QAT-DOMAIN-BANNER/1.0\r\n").await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    });

    // Domain + IPv4 loopback grant: the domain resolves to 127.0.0.1 (and
    // possibly ::1, which is skipped because it is not authorized).
    common::mint(&runtime, &["127.0.0.1/32"], &["localhost"], &["recon"]);
    let report = engine
        .scan_target(ScopeTarget::Domain("localhost".to_string()), &[port])
        .await
        .expect("domain scan with resolved-address grant succeeds");
    assert!(!report.hosts.is_empty());
    assert!(report
        .hosts
        .iter()
        .all(|host| host.address == "127.0.0.1".parse::<IpAddr>().expect("ip")));
    assert_eq!(report.hosts[0].source, HostSource::Dns);
    assert_eq!(report.hosts[0].hostname.as_deref(), Some("localhost"));
    assert!(report
        .services
        .iter()
        .any(|service| service.port == port && service.open));
    accept_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cidr_targets_expand_and_respect_the_host_bound() {
    let (_dir, runtime) = common::test_runtime().await;
    let (address, server) = common::spawn_banner_server("QAT-CIDR-BANNER\r\n").await;
    let port = address.port();
    let config = ReconConfig {
        max_hosts: 8,
        ..ReconConfig::default()
    };
    let engine = ReconEngine::with_config(runtime.clone(), config);
    common::mint(&runtime, &["127.0.0.0/24"], &[], &["recon"]);

    let report = engine
        .scan_target(parse_scope_target("127.0.0.1/32").expect("target"), &[port])
        .await
        .expect("host-route CIDR is authorized");
    assert_eq!(report.hosts.len(), 1);
    assert_eq!(report.hosts[0].source, HostSource::Cidr);
    assert!(report
        .services
        .iter()
        .any(|service| service.port == port && service.open));

    let too_large = engine
        .scan_target(parse_scope_target("127.0.0.0/24").expect("target"), &[port])
        .await
        .expect_err("/24 exceeds the configured 8-host bound");
    assert!(matches!(
        too_large,
        StrikeError::TargetTooLarge { limit: 8 }
    ));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_targets_and_port_bounds_are_rejected() {
    let (_dir, runtime) = common::test_runtime().await;
    let engine = ReconEngine::with_config(
        runtime.clone(),
        ReconConfig {
            max_ports: 2,
            ..ReconConfig::default()
        },
    );
    common::mint(&runtime, &["127.0.0.1/32"], &[], &["recon"]);

    let unsupported = engine
        .scan_target(ScopeTarget::Process("powershell.exe".to_string()), &[80])
        .await
        .expect_err("process targets are not network recon targets");
    assert!(matches!(unsupported, StrikeError::UnsupportedTarget(_)));

    let empty = engine
        .scan_target(ScopeTarget::Ip("127.0.0.1".parse().expect("ip")), &[])
        .await
        .expect_err("an empty port list is invalid");
    assert!(matches!(empty, StrikeError::InvalidInput(_)));

    let too_many = engine
        .scan_target(
            ScopeTarget::Ip("127.0.0.1".parse().expect("ip")),
            &[80, 443, 8080],
        )
        .await
        .expect_err("three ports exceed max_ports=2");
    assert!(matches!(
        too_many,
        StrikeError::TooManyPorts {
            requested: 3,
            limit: 2
        }
    ));

    let other_host = engine
        .scan_target(ScopeTarget::Ip("127.0.0.2".parse().expect("ip")), &[80])
        .await
        .expect_err("target outside the granted CIDR must be denied");
    assert!(matches!(other_host, StrikeError::ScopeDenied(_)));
}
