"""Content-addressed Merkle-DAG primitives.

The store is exposed lazily so importing `mesh.dag.canonical` (used by the
crypto package) never pulls in SQLite or the identity package in a cycle.
"""

from __future__ import annotations

from typing import Any

from .canonical import (
    CanonicalError,
    NODE_TYPES,
    NODE_VERSION,
    blake2b_256_hex,
    canonical_bytes,
    canonical_json,
    node_id,
    signing_bytes,
    validate_node_shape,
)

_LAZY = {
    "InvalidNodeError",
    "MerkleStore",
    "MissingParentError",
    "StoreError",
    "SyncSession",
    "UnknownNodeError",
    "build_node",
    "file_winner",
    "latest_node",
    "message_order",
    "sync_sessions",
}

__all__ = [
    "CanonicalError",
    "NODE_TYPES",
    "NODE_VERSION",
    "InvalidNodeError",
    "MerkleStore",
    "MissingParentError",
    "StoreError",
    "SyncSession",
    "UnknownNodeError",
    "blake2b_256_hex",
    "build_node",
    "canonical_bytes",
    "canonical_json",
    "file_winner",
    "latest_node",
    "message_order",
    "node_id",
    "signing_bytes",
    "sync_sessions",
    "validate_node_shape",
]


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        from . import merkle_store

        return getattr(merkle_store, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _LAZY)
