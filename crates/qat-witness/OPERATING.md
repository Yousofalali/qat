# Operating a witness

This crate is a local witness. It is not registered with any public
network, and this repository does not stand up a public service.

## What the local witness does

1. Accept a C2SP `add-checkpoint` request: an old size, a consistency
   proof, and a signed checkpoint.
2. Verify the log signature with the configured log verifier key.
3. Require the old size to match the latest checkpoint already stored
   for that origin, or zero if the origin is new.
4. Verify the RFC 6962 consistency proof from that stored checkpoint
   to the new one.
5. Persist the new checkpoint to the `--state` file, then return a type 0x04 cosignature. `cosign` requires `--state`, locks that file for the check and the write, and refuses a later request whose old size does not match the stored checkpoint.
6. Verify a cosignature later from the note and the witness verifier
   key, with no network.

A cosignature shows that this witness saw an append-only extension of
the checkpoint it previously stored. It does not show that the log
entries are true, and it does not replace the log's own signature.

## What public operation would take

A public witness is an HTTPS service that speaks
`POST /add-checkpoint` as specified by c2sp.org/tlog-witness. Operators
publish an about page with the witness name, the type 0x04 verifier
key, the submission URL, and a contact.

The public key stays on a machine that does not also hold the log
signing key. Checkpoint state must survive restart, and the check of
the stored size plus the write of the new checkpoint must be atomic.
Otherwise two requests can roll the stored size backward.

Logs discover witnesses either by direct configuration or through a
shared list. The Witness Network, https://witness-network.org, keeps
separate testing, staging, and production lists. Production is not
open yet. The testing tier is the list for development and short-lived
logs.

Joining the testing tier as a log means a human sends a participation
request to the maintainers with the origin line, the log verifier key,
the expected `add-checkpoint` rate, the list name `testing`, and a
contact. Joining as a witness means publishing an about page, choosing
the testing list, and periodically copying newly listed logs into the
witness's own configuration. A later list must not remove a log the
witness already configured.

None of those steps have been taken. No participation request has been
sent, no about page has been published, and no public endpoint has
been started.

## Limits of this crate

- Cosignatures are Ed25519 type 0x04. ML-DSA-44 cosignatures are not
  produced.
- The optional `sign-subtree` call is not implemented.
- The witness does not fetch checkpoints from a log. The caller
  supplies the request.
- State is a local JSON file. It is not a transparency log.
