"""A small structural JSON Schema 2020-12 subset validator (stdlib only).

This is deliberately *not* a full 2020-12 engine: it supports the keywords used
by the bench schemas (type, required, properties, additionalProperties, items,
enum, const, pattern, minItems/maxItems, minimum, oneOf/anyOf/allOf, local
$ref).  `format` is annotation-only.  The schemas themselves declare
`$schema: https://json-schema.org/draft/2020-12/schema`; full metaschema
validation with a conforming 2020-12 implementation is not part of v0.0 and is
not claimed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _resolve_ref(ref: str, root: dict[str, Any]) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"only local $ref values are supported, got {ref!r}")
    node: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[part]
    if not isinstance(node, dict):
        raise ValueError(f"$ref {ref!r} does not resolve to a schema object")
    return node


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise ValueError(f"unsupported JSON Schema type {expected!r}")


def validate(instance: Any, schema: dict[str, Any], root: dict[str, Any] | None = None, path: str = "$") -> list[str]:
    """Return a list of structural validation errors (empty means valid)."""
    root = root if root is not None else schema
    errors: list[str] = []

    if "$ref" in schema:
        try:
            resolved = _resolve_ref(schema["$ref"], root)
        except (KeyError, ValueError) as error:
            return [f"{path}: cannot resolve $ref: {error}"]
        return validate(instance, resolved, root, path)

    if "type" in schema:
        expected = schema["type"]
        allowed = expected if isinstance(expected, list) else [expected]
        if not any(_type_ok(instance, item) for item in allowed):
            return [f"{path}: expected type {allowed}, got {type(instance).__name__}"]

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']}")

    if isinstance(instance, str):
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: string {instance[:80]!r} does not match {schema['pattern']!r}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array has {len(instance)} items, minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: array has {len(instance)} items, maxItems {schema['maxItems']}")
        if "items" in schema:
            for index, item in enumerate(instance):
                errors.extend(validate(item, schema["items"], root, f"{path}[{index}]"))

    if isinstance(instance, dict):
        properties = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        for key, value in instance.items():
            if key in properties:
                errors.extend(validate(value, properties[key], root, f"{path}.{key}"))
                continue
            pattern_properties = schema.get("patternProperties", {})
            matched = False
            for pattern, subschema in pattern_properties.items():
                if re.search(pattern, key):
                    matched = True
                    errors.extend(validate(value, subschema, root, f"{path}.{key}"))
            if matched:
                continue
            extras = schema.get("additionalProperties", True)
            if extras is False:
                errors.append(f"{path}: additional property {key!r} is not allowed")
            elif isinstance(extras, dict):
                errors.extend(validate(value, extras, root, f"{path}.{key}"))

    for keyword in ("allOf", "anyOf", "oneOf"):
        if keyword not in schema:
            continue
        branches = schema[keyword]
        branch_errors = [validate(instance, branch, root, path) for branch in branches]
        if keyword == "allOf":
            for item in branch_errors:
                errors.extend(item)
        elif keyword == "anyOf":
            if not any(not item for item in branch_errors):
                errors.append(f"{path}: value matches none of anyOf")
        else:
            matching = sum(1 for item in branch_errors if not item)
            if matching != 1:
                errors.append(f"{path}: value matches {matching} oneOf branches (expected exactly 1)")

    if "not" in schema and not validate(instance, schema["not"], root, path):
        errors.append(f"{path}: value matches a 'not' schema")

    return errors


def load_schema(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def validate_instance(instance: Any, schema_path: Path) -> list[str]:
    schema = load_schema(schema_path)
    return validate(instance, schema, schema)
