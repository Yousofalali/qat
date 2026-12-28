# Live RFC 3161 fixture — DigiCert, 2026-12-28

This directory records one **real external RFC 3161 timestamp token** captured
for offline verification tests. It is a timestamp over the raw bytes of
`checkpoint.json`, which was built from the signed
`examples/aegis-demo/allowed.qat-proof` Sijill bundle (tree size 4, source
`qat-sijill/1`).

## Capture

- `checkpoint.json` — `qat anchor checkpoint --input examples/aegis-demo/allowed.qat-proof`
  raw bytes SHA-256: `991042e98ba0f4b36d02f2eba7c70d4900205940a5dfb47bb1e1216b43c6266d`
- `request.tsq` — `qat anchor request --input checkpoint.json --nonce 1798471509212 --cert-req`
  raw bytes SHA-256: `c4e6b22894c546c36e74e9d4c312bc6e1dff042eaad6feb89a3f74604d24776e`
- HTTP POST to `http://timestamp.digicert.com` with
  `Content-Type: application/timestamp-query` and the 65-byte `request.tsq`.
  Response HTTP 200, 6003 bytes.
- `digicert-response.tsr` — raw TimeStampResp, SHA-256:
  `787103ef2cf9084aeb0da4b3afa8500e0298947a3e10e77445c8d28a40f9371f`
- `DigiCertTrustedRootG4.crt` — DER root fetched over HTTPS from
  `https://cacerts.digicert.com/DigiCertTrustedRootG4.crt` (1428 bytes,
  SHA-256 `552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988`).

The token's `TSTInfo` records:

- `gen_time`: `2026-12-28T15:26:02Z` (Unix `1798471562`)
- `policy_oid`: `2.16.840.1.114412.7.1`
- `serial_number`: `3f7479f791fd998879870729ef6665a8`
- `nonce`: `1798471509212` (DER integer `01a2bd4164dc`)
- signer: `C=US, O=DigiCert, Inc., CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1`
- certificate chain SHA-256 values: `2da09da7…`, `ca0b1554…`, `33846b54…`

## Offline verification

```powershell
qat anchor verify-timestamp `
  --token crates/qat-cli/tests/fixtures/tsa-live-digicert-20261228/digicert-response.tsr `
  --tsa-root crates/qat-cli/tests/fixtures/tsa-live-digicert-20261228/DigiCertTrustedRootG4.crt `
  --checkpoint crates/qat-cli/tests/fixtures/tsa-live-digicert-20261228/checkpoint.json `
  --nonce 1798471509212 `
  --now 1798471800
```

The live capture verified with exit 0; changing the nonce fails closed. This
proves interoperability of the narrow `qat anchor` profile with one real TSA
token and a caller-pinned root. It does **not** add revocation, OCSP/CRL,
general RFC 5280 validation, independent clock trust, transparency-log witness,
or automatic anchoring of every Aegis receipt.
