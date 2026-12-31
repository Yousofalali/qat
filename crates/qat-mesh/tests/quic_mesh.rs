use std::net::SocketAddr;
use std::time::Duration;

use qat_mesh::{MeshError, MeshFrame, QuicMeshEndpoint};
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_TIMEOUT: Duration = Duration::from_secs(5);

fn loopback_any() -> SocketAddr {
    "127.0.0.1:0"
        .parse()
        .expect("valid loopback socket address")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_ca_loopback_send_recv_and_rpc() {
    let pki = tempfile::tempdir().expect("tempdir");
    let server =
        QuicMeshEndpoint::bind(loopback_any(), pki.path(), "server").expect("server binds");
    let client =
        QuicMeshEndpoint::bind(loopback_any(), pki.path(), "client").expect("client binds");
    assert_eq!(server.node_name(), "server");
    assert_eq!(client.node_name(), "client");
    assert_ne!(server.local_addr().port(), 0);
    assert_ne!(client.local_addr().port(), 0);
    assert!(server.local_addr().ip().is_loopback());

    let accept_task = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await }
    });
    let client_conn = timeout(TIMEOUT, client.connect(server.local_addr(), "localhost"))
        .await
        .expect("connect completes in time")
        .expect("same-CA client connects");
    let server_conn = timeout(TIMEOUT, accept_task)
        .await
        .expect("accept task completes in time")
        .expect("accept task joins")
        .expect("same-CA server accepts");
    assert_eq!(server_conn.remote_address(), client.local_addr());
    assert_eq!(
        client_conn.alpn_protocol().as_deref(),
        Some(b"qat-mesh/1".as_slice())
    );
    assert_eq!(
        server_conn.alpn_protocol().as_deref(),
        Some(b"qat-mesh/1".as_slice())
    );

    let ping = MeshFrame {
        topic: "qat/mesh/ping".to_owned(),
        sequence: 11,
        timestamp_us: 1_766_000_000_000_000,
        payload: b"ping".to_vec(),
    };
    client_conn.send(&ping).await.expect("client sends ping");
    let received = timeout(TIMEOUT, server_conn.recv())
        .await
        .expect("ping arrives in time")
        .expect("server receives ping");
    assert_eq!(received, ping);

    let pong = MeshFrame {
        topic: "qat/mesh/pong".to_owned(),
        sequence: 12,
        timestamp_us: ping.timestamp_us + 1,
        payload: b"pong".to_vec(),
    };
    server_conn.send(&pong).await.expect("server sends pong");
    let received_pong = timeout(TIMEOUT, client_conn.recv())
        .await
        .expect("pong arrives in time")
        .expect("client receives pong");
    assert_eq!(received_pong, pong);

    let request = MeshFrame::json("qat/mesh/rpc", &serde_json::json!({"op": "ping", "id": 7}))
        .expect("request frame builds");
    let rpc_server = tokio::spawn({
        let server_conn = server_conn.clone();
        async move {
            let call = server_conn.accept_rpc().await?;
            let request_json: serde_json::Value = call.frame.json_payload()?;
            let reply = MeshFrame::json(
                "qat/mesh/rpc/reply",
                &serde_json::json!({"ok": true, "id": request_json["id"]}),
            )?;
            call.respond(&reply).await?;
            Ok::<(), MeshError>(())
        }
    });
    let reply = timeout(TIMEOUT, client_conn.rpc(&request))
        .await
        .expect("RPC completes in time")
        .expect("RPC succeeds");
    assert_eq!(reply.topic, "qat/mesh/rpc/reply");
    let reply_json: serde_json::Value = reply.json_payload().expect("reply is JSON");
    assert_eq!(reply_json["ok"], true);
    assert_eq!(reply_json["id"], 7);
    timeout(TIMEOUT, rpc_server)
        .await
        .expect("RPC server finishes in time")
        .expect("RPC server task joins")
        .expect("RPC server handled the request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_rpc_streams_are_independent() {
    let pki = tempfile::tempdir().expect("tempdir");
    let server =
        QuicMeshEndpoint::bind(loopback_any(), pki.path(), "rpc-server").expect("server binds");
    let client =
        QuicMeshEndpoint::bind(loopback_any(), pki.path(), "rpc-client").expect("client binds");
    let accept_task = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await }
    });
    let client_conn = timeout(TIMEOUT, client.connect(server.local_addr(), "localhost"))
        .await
        .expect("connect completes in time")
        .expect("client connects");
    let server_conn = timeout(TIMEOUT, accept_task)
        .await
        .expect("accept task completes in time")
        .expect("accept task joins")
        .expect("server accepts");

    const CALLS: u64 = 8;
    let server_task = tokio::spawn({
        let server_conn = server_conn.clone();
        async move {
            let mut responders = Vec::new();
            for _ in 0..CALLS {
                let call = server_conn.accept_rpc().await.expect("accept RPC");
                responders.push(tokio::spawn(async move {
                    let reply = MeshFrame {
                        topic: "qat/mesh/rpc/reply".to_owned(),
                        sequence: call.frame.sequence,
                        timestamp_us: call.frame.timestamp_us,
                        payload: call.frame.payload.iter().map(|byte| byte ^ 0x5a).collect(),
                    };
                    call.respond(&reply).await.expect("respond");
                }));
            }
            for responder in responders {
                responder.await.expect("responder joins");
            }
        }
    });

    let mut clients = Vec::new();
    for index in 0..CALLS {
        let connection = client_conn.clone();
        clients.push(tokio::spawn(async move {
            let payload = vec![index as u8; 2048];
            let request = MeshFrame {
                topic: "qat/mesh/rpc".to_owned(),
                sequence: index,
                timestamp_us: 1_766_000_000_000_000 + index as i64,
                payload: payload.clone(),
            };
            let reply = connection.rpc(&request).await.expect("RPC succeeds");
            assert_eq!(reply.sequence, index);
            assert_eq!(reply.topic, "qat/mesh/rpc/reply");
            assert_eq!(
                reply.payload,
                payload
                    .into_iter()
                    .map(|byte| byte ^ 0x5a)
                    .collect::<Vec<u8>>()
            );
        }));
    }
    for call in clients {
        timeout(TIMEOUT, call)
            .await
            .expect("client RPC finishes in time")
            .expect("client task joins");
    }
    timeout(TIMEOUT, server_task)
        .await
        .expect("server finishes in time")
        .expect("server task joins");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn endpoint_bound_for_server_can_also_initiate_connections() {
    let pki = tempfile::tempdir().expect("tempdir");
    let alpha = QuicMeshEndpoint::bind(loopback_any(), pki.path(), "alpha").expect("alpha binds");
    let beta = QuicMeshEndpoint::bind(loopback_any(), pki.path(), "beta").expect("beta binds");

    let accept_task = tokio::spawn({
        let beta = beta.clone();
        async move { beta.accept().await }
    });
    let alpha_conn = timeout(TIMEOUT, alpha.connect(beta.local_addr(), "localhost"))
        .await
        .expect("connect completes in time")
        .expect("alpha connects to beta");
    let beta_conn = timeout(TIMEOUT, accept_task)
        .await
        .expect("accept task completes in time")
        .expect("accept task joins")
        .expect("beta accepts alpha");

    let frame = MeshFrame {
        topic: "qat/mesh/bidirectional".to_owned(),
        sequence: 3,
        timestamp_us: 1_766_000_000_000_003,
        payload: b"alpha -> beta".to_vec(),
    };
    alpha_conn.send(&frame).await.expect("alpha sends");
    let received = timeout(TIMEOUT, beta_conn.recv())
        .await
        .expect("frame arrives in time")
        .expect("beta receives");
    assert_eq!(received, frame);

    let reply = MeshFrame {
        topic: "qat/mesh/bidirectional/reply".to_owned(),
        sequence: 4,
        timestamp_us: 1_766_000_000_000_004,
        payload: b"beta -> alpha".to_vec(),
    };
    beta_conn.send(&reply).await.expect("beta sends");
    let received_reply = timeout(TIMEOUT, alpha_conn.recv())
        .await
        .expect("reply arrives in time")
        .expect("alpha receives");
    assert_eq!(received_reply, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pki_persists_shared_ca_and_distinct_leaf_identities() {
    let pki = tempfile::tempdir().expect("tempdir");
    let alpha = QuicMeshEndpoint::bind(loopback_any(), pki.path(), "alpha").expect("alpha binds");
    let beta = QuicMeshEndpoint::bind(loopback_any(), pki.path(), "beta").expect("beta binds");

    let ca_path = pki.path().join("ca.cert.pem");
    let ca_pem = std::fs::read(&ca_path).expect("CA certificate exists");
    assert!(ca_pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
    assert!(pki.path().join("ca.key.pem").is_file());

    let alpha_cert =
        std::fs::read(pki.path().join("nodes/alpha.cert.pem")).expect("alpha cert exists");
    let beta_cert =
        std::fs::read(pki.path().join("nodes/beta.cert.pem")).expect("beta cert exists");
    let alpha_key =
        std::fs::read(pki.path().join("nodes/alpha.key.pem")).expect("alpha key exists");
    let beta_key = std::fs::read(pki.path().join("nodes/beta.key.pem")).expect("beta key exists");
    assert_ne!(
        alpha_cert, beta_cert,
        "distinct node names must hold distinct certificates"
    );
    assert_ne!(
        alpha_key, beta_key,
        "distinct node names must hold distinct private keys"
    );

    let alpha_local = alpha.local_addr();
    let beta_local = beta.local_addr();
    drop(alpha);
    drop(beta);

    // Re-binding the same identity reuses the persisted CA and certificate.
    let alpha_again =
        QuicMeshEndpoint::bind(loopback_any(), pki.path(), "alpha").expect("alpha rebinds");
    assert_eq!(std::fs::read(&ca_path).expect("CA still exists"), ca_pem);
    assert_eq!(
        std::fs::read(pki.path().join("nodes/alpha.cert.pem")).expect("alpha cert still exists"),
        alpha_cert
    );
    let _ = (alpha_local, beta_local);
    drop(alpha_again);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_binds_converge_on_one_ca_and_distinct_leaves() {
    let pki = tempfile::tempdir().expect("tempdir");
    let root = pki.path().to_path_buf();
    let names = [
        "node-a", "node-b", "node-c", "node-d", "node-e", "node-f", "node-g", "node-h",
    ];

    let mut tasks = Vec::new();
    for name in names {
        let root = root.clone();
        tasks.push(tokio::task::spawn_blocking(move || {
            QuicMeshEndpoint::bind(loopback_any(), &root, name)
        }));
    }
    let mut endpoints = Vec::new();
    for task in tasks {
        let endpoint = timeout(TIMEOUT, task)
            .await
            .expect("concurrent bind finishes in time")
            .expect("concurrent bind task joins")
            .expect("concurrent bind succeeds");
        endpoints.push(endpoint);
    }

    let ca_pem = std::fs::read(pki.path().join("ca.cert.pem")).expect("CA certificate exists");
    let ca_key = std::fs::read(pki.path().join("ca.key.pem")).expect("CA key exists");
    assert!(!ca_pem.is_empty());
    assert!(!ca_key.is_empty());
    let mut certificates = std::collections::BTreeSet::new();
    for name in names {
        let cert = std::fs::read(pki.path().join(format!("nodes/{name}.cert.pem")))
            .unwrap_or_else(|error| panic!("certificate for {name} is readable: {error}"));
        assert!(
            certificates.insert(cert),
            "leaf certificate for {name} is not distinct"
        );
        assert!(
            pki.path().join(format!("nodes/{name}.key.pem")).is_file(),
            "private key for {name} exists"
        );
    }
    assert_eq!(certificates.len(), names.len());
    assert_eq!(
        std::fs::read(pki.path().join("ca.cert.pem")).expect("CA certificate is unchanged"),
        ca_pem
    );
    drop(endpoints);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_node_names_are_rejected_before_touching_the_pki_directory() {
    let pki = tempfile::tempdir().expect("tempdir");
    for invalid in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "..",
        ".hidden",
        "trailing.",
        "space name",
        "nul\0byte",
    ] {
        let result = QuicMeshEndpoint::bind(loopback_any(), pki.path(), invalid);
        assert!(
            matches!(result, Err(MeshError::InvalidNodeName(_))),
            "node name {invalid:?} should have been rejected"
        );
    }
    assert!(!pki.path().join("ca.cert.pem").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_client_signed_by_a_different_ca() {
    let server_pki = tempfile::tempdir().expect("server tempdir");
    let rogue_pki = tempfile::tempdir().expect("rogue tempdir");
    let server =
        QuicMeshEndpoint::bind(loopback_any(), server_pki.path(), "server").expect("server binds");
    let rogue = QuicMeshEndpoint::bind(loopback_any(), rogue_pki.path(), "rogue-client")
        .expect("rogue binds");
    assert_ne!(
        std::fs::read(server_pki.path().join("ca.cert.pem")).expect("server CA"),
        std::fs::read(rogue_pki.path().join("ca.cert.pem")).expect("rogue CA")
    );

    let accept_task = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await }
    });
    let client_outcome = timeout(
        REJECT_TIMEOUT,
        rogue.connect(server.local_addr(), "localhost"),
    )
    .await
    .expect("connect attempt settles in time");
    let server_outcome = timeout(REJECT_TIMEOUT, accept_task)
        .await
        .expect("server accept settles in time")
        .expect("server accept task joins");
    assert!(
        server_outcome.is_err(),
        "server accepted a client certificate signed by a different CA"
    );

    if let Ok(connection) = client_outcome {
        // A TLS 1.3 client can finish its local handshake state before the
        // server's rejection alert arrives. No application data may cross.
        let probe = MeshFrame::json("qat/rogue/probe", &serde_json::json!({"probe": true}))
            .expect("probe frame builds");
        match timeout(REJECT_TIMEOUT, connection.rpc(&probe)).await {
            Ok(Err(_)) | Err(_) => {}
            Ok(Ok(_)) => panic!("server answered an RPC from a client signed by a different CA"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_wrong_server_name_and_untrusted_server_certificate() {
    let shared_pki = tempfile::tempdir().expect("shared tempdir");
    let server =
        QuicMeshEndpoint::bind(loopback_any(), shared_pki.path(), "server").expect("server binds");
    let client =
        QuicMeshEndpoint::bind(loopback_any(), shared_pki.path(), "client").expect("client binds");

    // A syntactically invalid server name is rejected locally.
    match client.connect(server.local_addr(), "not a host name").await {
        Err(MeshError::InvalidServerName(_)) => {}
        other => panic!(
            "invalid server name was not rejected locally: {:?}",
            other.err()
        ),
    }

    // The same CA is trusted, but the certificate does not cover this name.
    let accept_task = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await }
    });
    let outcome = timeout(
        REJECT_TIMEOUT,
        client.connect(server.local_addr(), "wrong.example"),
    )
    .await
    .expect("connect attempt settles in time");
    assert!(
        outcome.is_err(),
        "certificate with a mismatched server name was accepted"
    );
    let server_outcome = timeout(REJECT_TIMEOUT, accept_task)
        .await
        .expect("server accept settles in time")
        .expect("server accept task joins");
    assert!(server_outcome.is_err());

    // A client from a different PKI does not trust this server certificate
    // even when the requested name matches the certificate SAN.
    let other_pki = tempfile::tempdir().expect("other tempdir");
    let other_client = QuicMeshEndpoint::bind(loopback_any(), other_pki.path(), "other-client")
        .expect("other client binds");
    let accept_task = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await }
    });
    let outcome = timeout(
        REJECT_TIMEOUT,
        other_client.connect(server.local_addr(), "localhost"),
    )
    .await
    .expect("connect attempt settles in time");
    assert!(
        outcome.is_err(),
        "server certificate from an unknown CA was accepted"
    );
    let server_outcome = timeout(REJECT_TIMEOUT, accept_task)
        .await
        .expect("server accept settles in time")
        .expect("server accept task joins");
    assert!(server_outcome.is_err());
}
