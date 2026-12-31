"""Independent stdlib verification of the committed TPM hardware-signature fixture.

The fixture was produced on 2026-12-28 by `tools/qat-tpm` against a real TPM 2.0
(Windows TBS): a TPM-resident RSA-2048 child key signed SHA-256 over
`examples/aegis-demo/allowed.aegis.json`. This test re-verifies the signature
with nothing but the Python standard library, so CI (which has no TPM) checks
the signature across implementations.

What this proves: the bytes were signed by the holder of the private key that
matches `child_public_pem`. What it does not prove by itself: that the key
really lives in a TPM or that the EK certificate chains to a vendor root — those
are the honest limits recorded in the fixture's `limits` field.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tools" / "qat-tpm" / "fixtures" / "attestation-allowed.aegis.json"
INPUT = ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"

SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)


def _read_tlv(data: bytes, offset: int = 0) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) for one DER TLV."""
    tag = data[offset]
    first = data[offset + 1]
    if first < 0x80:
        length = first
        start = offset + 2
    else:
        count = first & 0x7F
        length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
        start = offset + 2 + count
    end = start + length
    if end > len(data):
        raise ValueError("DER element overruns buffer")
    return tag, start, end


def _parse_rsa_spki(pem: str) -> tuple[int, int]:
    """Extract (modulus, exponent) from a PEM SubjectPublicKeyInfo."""
    lines = [line.strip() for line in pem.strip().splitlines() if "-----" not in line]
    der = base64.b64decode("".join(lines))
    tag, start, _ = _read_tlv(der)
    assert tag == 0x30  # outer SEQUENCE
    # Skip algorithm SEQUENCE, then read the BIT STRING.
    tag, _, end = _read_tlv(der, start)
    assert tag == 0x30
    tag, bs_start, _ = _read_tlv(der, end)
    assert tag == 0x03
    assert der[bs_start] == 0x00  # unused bits
    key_start = bs_start + 1
    tag, seq_start, _ = _read_tlv(der, key_start)
    assert tag == 0x30
    tag, n_start, n_end = _read_tlv(der, seq_start)
    assert tag == 0x02
    tag, e_start, e_end = _read_tlv(der, n_end)
    assert tag == 0x02
    modulus = int.from_bytes(der[n_start:n_end], "big")
    exponent = int.from_bytes(der[e_start:e_end], "big")
    return modulus, exponent


def _rsa_pkcs1v15_sha256_verify(n: int, e: int, message: bytes, signature: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    digest = hashlib.sha256(message).digest()
    tail = SHA256_DIGEST_INFO_PREFIX + digest
    pad_len = k - len(tail) - 3
    if pad_len < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * pad_len + b"\x00" + tail
    return em == expected


def _load():
    record = json.loads(FIXTURE.read_text(encoding="utf-8"))
    data = INPUT.read_bytes()
    return record, data, _parse_rsa_spki(record["child_public_pem"])


def test_fixture_is_well_formed_and_bound_to_the_demo_input():
    record, data, (n, e) = _load()
    assert record["schema"] == "qat-tpm.hardware-signature/1"
    assert record["signature_algorithm"] == "RSASSA-PKCS1-v1_5-SHA256"
    assert record["input_sha256"] == hashlib.sha256(data).hexdigest()
    assert record["input_bytes"] == len(data)
    assert n.bit_length() == 2048
    assert e == 65537
    assert hashlib.sha256(n.to_bytes(256, "big")).hexdigest() == record["child_modulus_sha256"]
    assert "no tpm quote" in record["limits"].lower()


def test_tpm_signature_verifies_in_stdlib_python():
    record, data, (n, e) = _load()
    signature = base64.b64decode(record["signature_b64"])
    assert len(signature) == 256
    assert _rsa_pkcs1v15_sha256_verify(n, e, data, signature)


def test_modified_input_is_rejected():
    record, data, (n, e) = _load()
    signature = base64.b64decode(record["signature_b64"])
    tampered = bytearray(data)
    tampered[10] ^= 0x01
    assert not _rsa_pkcs1v15_sha256_verify(n, e, bytes(tampered), signature)


def test_modified_signature_is_rejected():
    record, data, (n, e) = _load()
    signature = bytearray(base64.b64decode(record["signature_b64"]))
    signature[100] ^= 0x01
    assert not _rsa_pkcs1v15_sha256_verify(n, e, data, bytes(signature))


def test_a_different_2048_bit_key_do_not_verify():
    # A fresh key generated in-test must not validate the recorded signature.
    import random

    rng = random.Random(0xC0FFEE)
    other_n = (1 << 2047) | rng.getrandbits(2047) | 1
    record, data, _ = _load()
    signature = base64.b64decode(record["signature_b64"])
    assert not _rsa_pkcs1v15_sha256_verify(other_n, 65537, data, signature)
