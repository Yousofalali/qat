"""Pure-Python NIST P-256 primitives for the synthetic test authenticator.

Only the demo/tests use this module to generate synthetic ES256 registration
and assertion fixtures. The relying-party server does not sign anything; the
compiled QAT CLI verifies the resulting assertions.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)

Point = tuple[int, int] | None


def is_on_curve(x: int, y: int) -> bool:
    """Return True iff (x, y) is an affine point on NIST P-256."""
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(left: Point, right: Point) -> Point:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        slope = ((3 * x1 * x1 + A) * pow(2 * y1, -1, P)) % P
    else:
        slope = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return x3, y3


def scalar_mult(scalar: int, point: Point = G) -> Point:
    if scalar < 0:
        raise ValueError("scalar must be non-negative")
    result: Point = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


@dataclass(frozen=True)
class KeyPair:
    d: int
    x: int
    y: int

    @classmethod
    def generate(cls) -> "KeyPair":
        d = secrets.randbelow(N - 1) + 1
        point = scalar_mult(d)
        if point is None:
            raise RuntimeError("P-256 key generation failed")
        return cls(d=d, x=point[0], y=point[1])

    @classmethod
    def from_private_scalar(cls, d: int) -> "KeyPair":
        if not (1 <= d < N):
            raise ValueError("private scalar out of range")
        point = scalar_mult(d)
        if point is None:
            raise RuntimeError("point at infinity")
        return cls(d=d, x=point[0], y=point[1])

    def x_bytes(self) -> bytes:
        return self.x.to_bytes(32, "big")

    def y_bytes(self) -> bytes:
        return self.y.to_bytes(32, "big")

    def public_key_uncompressed(self) -> bytes:
        return b"\x04" + self.x_bytes() + self.y_bytes()


def _bits2int(raw: bytes) -> int:
    return int.from_bytes(raw, "big")


def _rfc6979_nonce(d: int, digest: bytes) -> int:
    """RFC 6979 deterministic ECDSA nonce for SHA-256 / P-256."""
    x = d.to_bytes(32, "big")
    h1_int = _bits2int(digest)
    h1_octets = (h1_int % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = _bits2int(v)
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def encode_der_signature(r: int, s: int) -> bytes:
    body = _der_integer(r) + _der_integer(s)
    return b"\x30" + bytes([len(body)]) + body


def decode_der_signature(signature: bytes) -> tuple[int, int]:
    if len(signature) < 8 or signature[0] != 0x30:
        raise ValueError("bad DER sequence")
    total_len = signature[1]
    if total_len != len(signature) - 2:
        raise ValueError("bad DER length")
    pos = 2
    values: list[int] = []
    for _ in range(2):
        if pos + 2 > len(signature) or signature[pos] != 0x02:
            raise ValueError("bad DER integer")
        length = signature[pos + 1]
        pos += 2
        if length == 0 or pos + length > len(signature):
            raise ValueError("bad DER integer length")
        values.append(int.from_bytes(signature[pos : pos + length], "big"))
        pos += length
    if pos != len(signature):
        raise ValueError("trailing DER data")
    return values[0], values[1]


def sign_sha256(message: bytes, private_scalar: int) -> bytes:
    """Return a low-S ASN.1 DER ECDSA-SHA256 signature."""
    digest = hashlib.sha256(message).digest()
    e = _bits2int(digest)
    counter = 0
    while True:
        nonce_material = digest if counter == 0 else hashlib.sha256(digest + counter.to_bytes(4, "big")).digest()
        k = _rfc6979_nonce(private_scalar, nonce_material)
        point = scalar_mult(k)
        if point is None:
            counter += 1
            continue
        r = point[0] % N
        if r == 0:
            counter += 1
            continue
        s = (pow(k, -1, N) * (e + r * private_scalar)) % N
        if s == 0:
            counter += 1
            continue
        if s > N // 2:
            s = N - s
        return encode_der_signature(r, s)


def verify_sha256(message: bytes, public_point: Point, signature: bytes) -> bool:
    """Verify an ASN.1 DER ECDSA-SHA256 signature (for tests/self-checks)."""
    if public_point is None:
        return False
    try:
        r, s = decode_der_signature(signature)
    except ValueError:
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = _bits2int(hashlib.sha256(message).digest())
    w = pow(s, -1, N)
    u1 = (e * w) % N
    u2 = (r * w) % N
    point = point_add(scalar_mult(u1), scalar_mult(u2, public_point))
    return point is not None and point[0] % N == r
