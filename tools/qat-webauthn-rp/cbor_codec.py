"""Minimal pure-Python CBOR codec for WebAuthn registration parsing.

Adapted from the deterministic-subset encoder/decoder in
``tools/qat-scitt/aegis_to_scitt.py``. This local copy intentionally relaxes
decoding to accept definite-length RFC 8949 items in any map key order, since
browser/authenticator CBOR is not guaranteed to be encoded in the exact
deterministic profile used by the SCITT bridge. Duplicate keys, trailing bytes,
indefinite-length items, floats/simple values, and excessive nesting are
rejected.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MAX_CBOR_DEPTH = 24
MAX_CBOR_BYTES = 512 * 1024


class CBORError(ValueError):
    """Malformed or unsupported CBOR input."""


@dataclass(frozen=True)
class CBORTag:
    tag: int
    value: Any


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _head(major: int, value: int) -> bytes:
    if not _is_int(value) or value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise CBORError("CBOR integer/length out of range")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    return bytes([prefix | 27]) + value.to_bytes(8, "big")


def _encode(value: Any, depth: int = 0) -> bytes:
    if depth > MAX_CBOR_DEPTH:
        raise CBORError("CBOR nesting depth limit exceeded")
    if isinstance(value, CBORTag):
        if not _is_int(value.tag) or value.tag < 0:
            raise CBORError("CBOR tag must be a non-negative integer")
        return _head(6, value.tag) + _encode(value.value, depth + 1)
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if _is_int(value):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _head(2, len(raw)) + raw
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CBORError("CBOR text contains an unpaired surrogate") from exc
        return _head(3, len(encoded)) + encoded
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(_encode(item, depth + 1) for item in value)
    if isinstance(value, dict):
        pairs: list[tuple[bytes, bytes]] = []
        for key, item in value.items():
            if isinstance(key, bool) or not isinstance(key, (int, str, bytes)):
                raise CBORError("CBOR map keys must be integers, text, or bytes")
            pairs.append((_encode(key, depth + 1), _encode(item, depth + 1)))
        pairs.sort(key=lambda pair: pair[0])
        previous: bytes | None = None
        for encoded_key, _ in pairs:
            if previous == encoded_key:
                raise CBORError("CBOR map contains a duplicate key")
            previous = encoded_key
        return _head(5, len(pairs)) + b"".join(key + item for key, item in pairs)
    raise CBORError(f"unsupported CBOR value type: {type(value).__name__}")


def dumps(value: Any) -> bytes:
    """Encode a value with definite lengths, minimal integers, sorted map keys."""
    return _encode(value)


class _Decoder:
    def __init__(self, data: bytes, offset: int, max_depth: int) -> None:
        self.data = data
        self.pos = offset
        self.max_depth = max_depth

    def _take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise CBORError("malformed CBOR: unexpected end of input")
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def _argument(self, ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 24:
            return self._take(1)[0]
        if ai == 25:
            return int.from_bytes(self._take(2), "big")
        if ai == 26:
            return int.from_bytes(self._take(4), "big")
        if ai == 27:
            return int.from_bytes(self._take(8), "big")
        if ai in (28, 29, 30):
            raise CBORError("malformed CBOR: reserved additional info")
        raise CBORError("malformed CBOR: indefinite-length items are not supported")

    def decode(self, depth: int = 0) -> Any:
        if depth > self.max_depth:
            raise CBORError("malformed CBOR: nesting depth limit exceeded")
        initial = self._take(1)[0]
        major = initial >> 5
        ai = initial & 0x1F

        if major in (0, 1):
            number = self._argument(ai)
            return number if major == 0 else -1 - number

        if major in (2, 3):
            length = self._argument(ai)
            raw = self._take(length)
            if major == 2:
                return raw
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CBORError("malformed CBOR: invalid UTF-8 text string") from exc

        if major == 4:
            length = self._argument(ai)
            return [self.decode(depth + 1) for _ in range(length)]

        if major == 5:
            length = self._argument(ai)
            result: dict[Any, Any] = {}
            for _ in range(length):
                key = self.decode(depth + 1)
                if isinstance(key, bool) or not isinstance(key, (int, str, bytes)):
                    raise CBORError(
                        "malformed CBOR: map keys in this profile must be integers, "
                        "text, or bytes"
                    )
                if key in result:
                    raise CBORError("malformed CBOR: duplicate map key")
                result[key] = self.decode(depth + 1)
            return result

        if major == 6:
            tag = self._argument(ai)
            return CBORTag(tag, self.decode(depth + 1))

        # major == 7: only false/true/null are supported.
        if ai == 20:
            return False
        if ai == 21:
            return True
        if ai == 22:
            return None
        raise CBORError(
            "malformed CBOR: unsupported simple value, float, break, or "
            "indefinite marker"
        )


def decode_from(
    data: bytes | bytearray,
    offset: int = 0,
    *,
    max_depth: int = MAX_CBOR_DEPTH,
) -> tuple[Any, int]:
    """Decode one CBOR item starting at ``offset``; return ``(value, end)``."""
    if not isinstance(data, (bytes, bytearray)):
        raise CBORError("CBOR input must be bytes")
    raw = bytes(data)
    if not _is_int(offset) or offset < 0 or offset >= len(raw):
        raise CBORError("malformed CBOR: offset out of range")
    decoder = _Decoder(raw, offset, max_depth)
    value = decoder.decode()
    return value, decoder.pos


def loads(
    raw: bytes | bytearray,
    *,
    max_bytes: int = MAX_CBOR_BYTES,
    max_depth: int = MAX_CBOR_DEPTH,
) -> Any:
    """Decode exactly one CBOR item and reject empty, oversized, or trailing input."""
    if not isinstance(raw, (bytes, bytearray)):
        raise CBORError("CBOR input must be bytes")
    data = bytes(raw)
    if not data:
        raise CBORError("malformed CBOR: empty input")
    if len(data) > max_bytes:
        raise CBORError(f"CBOR input exceeds {max_bytes} byte limit")
    value, end = decode_from(data, 0, max_depth=max_depth)
    if end != len(data):
        raise CBORError("malformed CBOR: trailing bytes after data item")
    return value
