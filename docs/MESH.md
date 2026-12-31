# QAT mesh — one mTLS QUIC handshake

`qat mesh serve` and `qat mesh join` are a Labs preview of the `qat-mesh`
transport. They are not a federated network.

## What the commands do

1. Both sides load or create a local CA and a leaf certificate under
   `$QAT_HOME/mesh`. Every certificate names `localhost` and `127.0.0.1`.
2. `qat mesh serve --bind 127.0.0.1:4443 --once 1` listens on that address.
3. `qat mesh join 127.0.0.1:4443 --server-name localhost` opens one QUIC
   connection with mutual TLS, sends one JSON `mesh.join` frame, and prints
   the one JSON reply.
4. The listener answers that request and, with the default `--once 1`, exits.

Wrong CA or wrong server name is rejected by the crate tests. `--once N`
handles N sequential one-request connections, then exits.

## What they do not do

- No peer discovery, gossip, membership list, or HUD peer view.
- No long-lived session, streaming telemetry, or multi-hop routing.
- Certificates are not issued for arbitrary hostnames.
- The HUD does not call these commands and reports `peers: []`.

This is one authenticated request/response on a reachable address, usually
loopback. It is not a launch claim.
