//! Mutual-TLS QUIC transport for mesh frames.
//!
//! Every endpoint uses the shared mesh CA for both directions: the server
//! requires and verifies a client certificate from that CA, and the client
//! verifies the server certificate and the requested server name against the
//! same CA. Each `send`, `recv`, `rpc` and `accept_rpc` operation uses one
//! bidirectional QUIC stream carrying one four-byte length-prefixed rkyv frame
//! (and, for RPC, one response frame in the reverse direction).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::ServerName;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::error::MeshError;
use crate::frame::{decode_frame, encode_frame, MeshFrame, FRAME_LENGTH_PREFIX_BYTES};
use crate::pki::{load_or_create_identity, PkiIdentity};

/// ALPN protocol identifier advertised by every mesh endpoint.
pub const ALPN_PROTOCOL: &[u8] = b"qat-mesh/1";

#[allow(deprecated)] // The workspace enables rustls' ring provider; quinn is built with rustls-ring.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn trust_store(identity: &PkiIdentity) -> Result<RootCertStore, MeshError> {
    let mut roots = RootCertStore::empty();
    roots.add(identity.ca_cert.clone()).map_err(|error| {
        MeshError::Certificate(format!("adding mesh CA to the trust store: {error}"))
    })?;
    Ok(roots)
}

fn build_server_tls(identity: &PkiIdentity) -> Result<ServerConfig, MeshError> {
    let provider = crypto_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(trust_store(identity)?),
        provider.clone(),
    )
    .build()
    .map_err(|error| MeshError::Tls(format!("building client certificate verifier: {error}")))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| MeshError::Tls(format!("selecting TLS protocol versions: {error}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![identity.node_cert.clone()],
            identity.node_key.clone_key(),
        )
        .map_err(|error| MeshError::Tls(format!("installing server certificate: {error}")))?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(config)
}

fn build_client_tls(identity: &PkiIdentity) -> Result<ClientConfig, MeshError> {
    let provider = crypto_provider();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| MeshError::Tls(format!("selecting TLS protocol versions: {error}")))?
        .with_root_certificates(trust_store(identity)?)
        .with_client_auth_cert(
            vec![identity.node_cert.clone()],
            identity.node_key.clone_key(),
        )
        .map_err(|error| MeshError::Tls(format!("installing client certificate: {error}")))?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(config)
}

/// A QUIC endpoint that authenticates peers with mutual TLS and can both accept
/// inbound connections and initiate outbound ones.
#[derive(Clone)]
pub struct QuicMeshEndpoint {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    client_config: quinn::ClientConfig,
    node_name: String,
}

impl std::fmt::Debug for QuicMeshEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QuicMeshEndpoint")
            .field("node_name", &self.node_name)
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl QuicMeshEndpoint {
    /// Binds a QUIC endpoint and loads or generates the shared CA and node identity.
    ///
    /// The endpoint is bound on `addr`; use port `0` to let the operating
    /// system choose a free UDP port and read it back with
    /// [`QuicMeshEndpoint::local_addr`]. The node certificate is valid for
    /// server and client authentication and covers the `localhost` and
    /// `127.0.0.1` names.
    ///
    /// This function must be called from within a Tokio runtime.
    pub fn bind(
        addr: SocketAddr,
        pki_dir: impl AsRef<Path>,
        node_name: &str,
    ) -> Result<Self, MeshError> {
        let identity = load_or_create_identity(pki_dir.as_ref(), node_name)?;
        let server_crypto = QuicServerConfig::try_from(build_server_tls(&identity)?)
            .map_err(|error| MeshError::Tls(format!("preparing QUIC server TLS: {error}")))?;
        let client_crypto = QuicClientConfig::try_from(build_client_tls(&identity)?)
            .map_err(|error| MeshError::Tls(format!("preparing QUIC client TLS: {error}")))?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        let client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
        let endpoint =
            quinn::Endpoint::server(server_config, addr).map_err(|source| MeshError::Io {
                context: format!("binding QUIC endpoint on {addr}"),
                source,
            })?;
        let local_addr = endpoint.local_addr().map_err(|source| MeshError::Io {
            context: "reading QUIC endpoint local address".to_owned(),
            source,
        })?;
        Ok(Self {
            endpoint,
            local_addr,
            client_config,
            node_name: node_name.to_owned(),
        })
    }

    /// Returns the UDP address this endpoint is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the node name whose certificate this endpoint presents.
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Waits for the next inbound connection to complete its mTLS handshake.
    pub async fn accept(&self) -> Result<MeshConnection, MeshError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or(MeshError::EndpointClosed)?;
        let connection = incoming.await.map_err(|error| {
            MeshError::Transport(format!("accepting a QUIC connection: {error}"))
        })?;
        Ok(MeshConnection { connection })
    }

    /// Connects to a peer and verifies its certificate against the mesh CA and `server_name`.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<MeshConnection, MeshError> {
        ServerName::try_from(server_name.to_owned())
            .map_err(|_| MeshError::InvalidServerName(server_name.to_owned()))?;
        let connecting = self
            .endpoint
            .connect_with(self.client_config.clone(), addr, server_name)
            .map_err(|error| {
                MeshError::Transport(format!(
                    "starting a QUIC connection to {addr} as {server_name:?}: {error}"
                ))
            })?;
        let connection = connecting.await.map_err(|error| {
            MeshError::Transport(format!(
                "completing a QUIC connection to {addr} as {server_name:?}: {error}"
            ))
        })?;
        Ok(MeshConnection { connection })
    }
}

/// An authenticated QUIC connection carrying length-prefixed rkyv mesh frames.
#[derive(Clone)]
pub struct MeshConnection {
    connection: quinn::Connection,
}

impl std::fmt::Debug for MeshConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshConnection")
            .field("remote_address", &self.connection.remote_address())
            .finish()
    }
}

impl MeshConnection {
    /// Returns the remote UDP address of this connection.
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Returns the ALPN protocol negotiated during the TLS handshake.
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let handshake = self.connection.handshake_data()?;
        handshake
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .ok()
            .and_then(|data| data.protocol)
    }

    /// Sends one frame on a fresh bidirectional stream without waiting for a reply.
    pub async fn send(&self, frame: &MeshFrame) -> Result<(), MeshError> {
        let wire = encode_frame(frame)?;
        let (mut send, recv) = self.connection.open_bi().await.map_err(|error| {
            MeshError::Transport(format!("opening a stream to send a mesh frame: {error}"))
        })?;
        write_wire(&mut send, &wire).await?;
        finish_send(&mut send)?;
        drop(recv);
        Ok(())
    }

    /// Receives the next frame sent by the peer.
    pub async fn recv(&self) -> Result<MeshFrame, MeshError> {
        let (mut send, mut recv) = self.connection.accept_bi().await.map_err(|error| {
            MeshError::Transport(format!("accepting a stream for a mesh frame: {error}"))
        })?;
        let wire = read_wire(&mut recv).await?;
        // A one-way frame has no reply; close our write half cleanly.
        finish_send(&mut send)?;
        decode_frame(&wire)
    }

    /// Sends a request frame and waits for the response on the same stream.
    pub async fn rpc(&self, request: &MeshFrame) -> Result<MeshFrame, MeshError> {
        let wire = encode_frame(request)?;
        let (mut send, mut recv) = self.connection.open_bi().await.map_err(|error| {
            MeshError::Transport(format!("opening a stream for an RPC request: {error}"))
        })?;
        write_wire(&mut send, &wire).await?;
        finish_send(&mut send)?;
        let response_wire = read_wire(&mut recv).await?;
        decode_frame(&response_wire)
    }

    /// Accepts the next RPC request and returns a handle for sending its response.
    pub async fn accept_rpc(&self) -> Result<MeshRpcRequest, MeshError> {
        let (send, mut recv) = self.connection.accept_bi().await.map_err(|error| {
            MeshError::Transport(format!("accepting a stream for an RPC request: {error}"))
        })?;
        let wire = read_wire(&mut recv).await?;
        let frame = decode_frame(&wire)?;
        Ok(MeshRpcRequest { frame, send, recv })
    }
}

/// A received RPC request whose reply stream is still open.
pub struct MeshRpcRequest {
    /// The decoded request frame.
    pub frame: MeshFrame,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl MeshRpcRequest {
    /// Sends the response frame on the request's stream and finishes it.
    ///
    /// Dropping the request without calling this method resets the stream, so
    /// the caller observes an error instead of an empty response.
    pub async fn respond(mut self, response: &MeshFrame) -> Result<(), MeshError> {
        let wire = encode_frame(response)?;
        write_wire(&mut self.send, &wire).await?;
        finish_send(&mut self.send)?;
        drop(self.recv);
        Ok(())
    }
}

async fn write_wire(send: &mut quinn::SendStream, wire: &[u8]) -> Result<(), MeshError> {
    send.write_all(wire)
        .await
        .map_err(|error| MeshError::Transport(format!("writing a mesh frame: {error}")))
}

fn finish_send(send: &mut quinn::SendStream) -> Result<(), MeshError> {
    send.finish()
        .map_err(|error| MeshError::Transport(format!("finishing a mesh stream: {error}")))
}

async fn read_wire(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, MeshError> {
    let mut prefix = [0u8; FRAME_LENGTH_PREFIX_BYTES];
    recv.read_exact(&mut prefix).await.map_err(|error| {
        MeshError::Transport(format!("reading a mesh frame length prefix: {error}"))
    })?;
    let declared = u32::from_be_bytes(prefix) as usize;
    if declared > crate::frame::MAX_FRAME_BYTES {
        return Err(MeshError::FrameTooLarge {
            length: declared,
            max: crate::frame::MAX_FRAME_BYTES,
        });
    }
    let mut wire = vec![0u8; FRAME_LENGTH_PREFIX_BYTES + declared];
    wire[..FRAME_LENGTH_PREFIX_BYTES].copy_from_slice(&prefix);
    recv.read_exact(&mut wire[FRAME_LENGTH_PREFIX_BYTES..])
        .await
        .map_err(|error| MeshError::Transport(format!("reading a mesh frame body: {error}")))?;
    Ok(wire)
}
