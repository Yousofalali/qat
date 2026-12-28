"""QAT canonical JSON (RFC 8785-style subset) and strict JSON parsing.

Rules enforced:
  * object keys sorted by UTF-16 code units (RFC 8785 ordering);
  * no insignificant whitespace;
  * floating point numbers are rejected (integers only; QAT never hashes raw
    floats), as are NaN/Infinity and duplicate object keys on parse;
  * lone surrogates are rejected (strings must be encodable UTF-8).

Python's ``json.dumps(..., ensure_ascii=False)`` emits the same escapes RFC
8785 requires for quotes, backslash and control characters, and leaves other
Unicode literal; combined with the UTF-16 key sort above this matches the
subset QAT uses. This module is not claimed to be a full RFC 8785 implementation.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


class StrictJSONError(ValueError):
    pass


def _check_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogate
        raise StrictJSONError("lone surrogate in string") from exc
    return value


def _utf16_key(key: str) -> bytes:
    _check_string(key)
    return key.encode("utf-16-be")


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise StrictJSONError("floating point values are rejected by QAT canonical JSON")
    if isinstance(value, str):
        return json.dumps(_check_string(value), ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value.keys(), key=_utf16_key):
            if not isinstance(key, str):
                raise StrictJSONError("object keys must be strings")
            items.append(json.dumps(_check_string(key), ensure_ascii=False) + ":" + canonical_json(value[key]))
        return "{" + ",".join(items) + "}"
    raise StrictJSONError(f"unsupported type for canonical JSON: {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def sha256_canonical(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _reject_float(text: str) -> Any:
    raise StrictJSONError(f"floating point value rejected: {text}")


def _reject_constant(text: str) -> Any:
    raise StrictJSONError(f"non-finite constant rejected: {text}")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJSONError(f"duplicate key rejected: {key}")
        result[key] = value
    return result


def loads_strict(raw: str | bytes) -> Any:
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("invalid UTF-8") from exc
    return json.loads(
        raw,
        object_pairs_hook=_no_duplicates,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )
