"""Canonical JSON encoding, hashing and node shape validation.

A node id is the hex blake2b-256 digest of the UTF-8 canonical JSON of the node
body. The body is every field except `id` and `sig`, so signatures never feed
back into identifiers and ids are stable across processes and languages.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

NODE_VERSION = 1
NODE_TYPES = frozenset({"note", "message", "file", "merge"})
HASH_HEX_LEN = 64
SIGNATURE_HEX_LEN = 128
MAX_REFS = 64
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
# Well inside SQLite's signed 64-bit integer range, so a signed but absurd timestamp cannot
# overflow storage or transport arithmetic.
MAX_TIMESTAMP = 2**53

_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG_RE = re.compile(r"^[0-9a-f]{128}$")
_REQUIRED_FIELDS = ("v", "type", "payload", "refs", "author", "ts")


class CanonicalError(ValueError):
    """Raised when a value cannot be encoded as canonical JSON."""


def canonical_json(value: Any) -> str:
    """Render *value* as deterministic UTF-8 JSON text.

    Keys are sorted, whitespace is stripped and non-finite numbers, custom
    objects, byte strings and non-string mapping keys are rejected.
    """

    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:
        raise CanonicalError(f"value is not canonical JSON: {exc}") from exc


def canonical_bytes(value: Any) -> bytes:
    """Encode *value* as canonical UTF-8 bytes."""

    return canonical_json(value).encode("utf-8")


def blake2b_256_hex(data: bytes) -> str:
    """Return the hex blake2b-256 digest of *data*."""

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise CanonicalError("blake2b_256_hex expects a bytes-like value")
    return hashlib.blake2b(bytes(data), digest_size=32).hexdigest()


def is_node_id(value: Any) -> bool:
    """True when *value* looks like a blake2b-256 hex digest."""

    return isinstance(value, str) and bool(_HEX_RE.match(value))


def assert_canonical(value: Any) -> None:
    """Reject values that canonical JSON cannot represent losslessly."""

    encoded = canonical_json(value)
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise CanonicalError("payload exceeds the maximum node size")
    if json.loads(encoded) != value:
        raise CanonicalError("payload is not plain JSON data")


def node_body(node: Mapping[str, Any]) -> dict[str, Any]:
    """Return the signed portion of *node* (no id, no signature)."""

    if not isinstance(node, Mapping):
        raise CanonicalError("node must be a mapping")
    return {key: value for key, value in node.items() if key not in {"id", "sig"}}


def signing_bytes(node: Mapping[str, Any]) -> bytes:
    """Canonical bytes covered by a node signature and by its identifier."""

    return canonical_bytes(node_body(node))


def node_id(node: Mapping[str, Any]) -> str:
    """Derive the content address of *node*."""

    return blake2b_256_hex(signing_bytes(node))


def node_digest(node: Mapping[str, Any]) -> str:
    """Alias for :func:`node_id` kept for readability in call sites."""

    return node_id(node)


def validate_node_shape(node: Mapping[str, Any]) -> str:
    """Validate the structural contract of a node and return its id.

    The id is recomputed; if the node carries an `id` field it must match.
    Signature bytes are validated only when present.
    """

    if not isinstance(node, Mapping):
        raise CanonicalError("node must be a mapping")
    missing = [field for field in _REQUIRED_FIELDS if field not in node]
    if missing:
        raise CanonicalError(f"node is missing fields: {', '.join(missing)}")
    if node["v"] != NODE_VERSION or isinstance(node["v"], bool):
        raise CanonicalError(f"unsupported node version: {node['v']!r}")
    if not isinstance(node["type"], str) or node["type"] not in NODE_TYPES:
        raise CanonicalError(f"unknown node type: {node['type']!r}")
    payload = node["payload"]
    if not isinstance(payload, Mapping):
        raise CanonicalError("node payload must be a mapping")
    assert_canonical(payload)
    refs = node["refs"]
    if not isinstance(refs, list):
        raise CanonicalError("node refs must be a list")
    if len(refs) > MAX_REFS:
        raise CanonicalError("node has too many refs")
    if len(set(refs)) != len(refs):
        raise CanonicalError("node refs contain duplicates")
    for ref in refs:
        if not is_node_id(ref):
            raise CanonicalError(f"invalid parent reference: {ref!r}")
    author = node["author"]
    if not is_node_id(author):
        raise CanonicalError("node author must be an Ed25519 public key hex string")
    ts = node["ts"]
    if not isinstance(ts, int) or isinstance(ts, bool) or ts <= 0:
        raise CanonicalError("node timestamp must be a positive integer")
    if ts > MAX_TIMESTAMP:
        # A signed but absurd timestamp would overflow SQLite's integer range downstream, so it is
        # rejected at the shape boundary rather than at the first arithmetic that touches it.
        raise CanonicalError("node timestamp is outside the supported range")
    signature = node.get("sig")
    if signature is not None and not (isinstance(signature, str) and _SIG_RE.match(signature)):
        raise CanonicalError("node signature must be 128 lowercase hex characters")
    computed = node_id(node)
    declared = node.get("id")
    if declared is not None and declared != computed:
        raise CanonicalError(f"node id mismatch: declared {declared}, computed {computed}")
    return computed
