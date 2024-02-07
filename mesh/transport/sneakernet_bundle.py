"""Encrypted sneakernet bundles: scrypt key derivation and AES-256-GCM.

Wire format
-----------
```
magic       8 bytes   b"MESHSNK1"
salt       16 bytes   scrypt salt
nonce      12 bytes   AES-GCM nonce
header_len  4 bytes   big-endian manifest length
manifest    variable  canonical JSON (kdf params, heads, counts, digest)
ciphertext  variable  AES-256-GCM(gzip(JSONL nodes)), AAD = prefix + manifest
```

The manifest is authenticated as additional data, so editing any field makes
decryption fail. Import validates the complete node set and applies it in one
SQLite transaction: a bundle either lands whole or not at all.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import struct
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..crypto.identity import IdentityError, verify_node
from ..dag.canonical import (
    CanonicalError,
    blake2b_256_hex,
    canonical_bytes,
    canonical_json,
    is_node_id,
)
from ..dag.merkle_store import (
    InvalidNodeError,
    MerkleStore,
    MissingParentError,
)

__all__ = [
    "BundleAuthError",
    "BundleError",
    "BundleFormatError",
    "build_bundle_bytes",
    "export_bundle",
    "import_bundle",
    "inspect_bundle",
]

MAGIC = b"MESHSNK1"
SALT_SIZE = 16
NONCE_SIZE = 12
HEADER_LEN_SIZE = 4
FIXED_HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE + HEADER_LEN_SIZE
MIN_BUNDLE_SIZE = FIXED_HEADER_SIZE + 2 + 16
MAX_HEADER_SIZE = 65_535
MAX_BUNDLE_SIZE = 256 * 1024 * 1024
BUNDLE_VERSION = 1
KDF_N = 2 ** 15
KDF_R = 8
KDF_P = 1
KEY_SIZE = 32
SCRYPT_MAXMEM = 256 * 1024 * 1024
DEFAULT_EXTENSION = ".sneakernet"


class BundleError(Exception):
    """Base class for sneakernet failures."""


class BundleFormatError(BundleError, ValueError):
    """Raised for malformed, truncated or inconsistent bundles."""


class BundleAuthError(BundleError, ValueError):
    """Raised when authenticity fails: wrong passphrase or tampering."""


def _derive_key(passphrase: str, salt: bytes, params: Mapping[str, Any]) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise BundleAuthError("a non-empty passphrase is required")
    try:
        n = int(params["n"])
        r = int(params["r"])
        p = int(params["p"])
        dklen = int(params["dklen"])
    except (KeyError, TypeError, ValueError) as exc:
        raise BundleFormatError("invalid scrypt parameters in manifest") from exc
    if n < 2 ** 14 or n > 2 ** 17 or n & (n - 1) != 0:
        raise BundleFormatError("scrypt cost n is outside the accepted range")
    if not 1 <= r <= 16 or not 1 <= p <= 4 or dklen != KEY_SIZE:
        raise BundleFormatError("scrypt parameters are outside the accepted range")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=dklen,
        maxmem=SCRYPT_MAXMEM,
    )


def _serialise_nodes(nodes: Iterable[Mapping[str, Any]]) -> bytes:
    lines: list[str] = []
    for node in nodes:
        try:
            verify_node(node)
        except (IdentityError, CanonicalError) as exc:
            raise BundleFormatError(f"refusing to export an invalid node: {exc}") from exc
        lines.append(canonical_json(node))
    return "\n".join(lines).encode("utf-8")


def build_bundle_bytes(
    nodes: Iterable[Mapping[str, Any]],
    heads: Iterable[str],
    passphrase: str,
    *,
    created_at: int | None = None,
) -> bytes:
    """Produce an encrypted bundle image for *nodes* and *heads*."""

    node_list = [dict(node) for node in nodes]
    head_list = list(heads)
    for head in head_list:
        if not is_node_id(head):
            raise BundleFormatError(f"invalid head reference: {head!r}")
    if not isinstance(passphrase, str) or not passphrase:
        raise BundleFormatError("a non-empty passphrase is required")
    plaintext = _serialise_nodes(node_list)
    compressed = gzip.compress(plaintext, mtime=0)
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    kdf = {"name": "scrypt", "n": KDF_N, "r": KDF_R, "p": KDF_P, "dklen": KEY_SIZE}
    manifest = {
        "version": BUNDLE_VERSION,
        "created_at": int(time.time()) if created_at is None else int(created_at),
        "node_count": len(node_list),
        "heads": head_list,
        "kdf": kdf,
        "payload_digest": blake2b_256_hex(compressed),
        "ciphertext_len": len(compressed) + 16,
    }
    manifest_bytes = canonical_bytes(manifest)
    if len(manifest_bytes) > MAX_HEADER_SIZE:
        raise BundleFormatError("manifest exceeds the maximum header size")
    prefix = MAGIC + salt + nonce + struct.pack(">I", len(manifest_bytes))
    key = _derive_key(passphrase, salt, kdf)
    ciphertext = AESGCM(key).encrypt(nonce, compressed, prefix + manifest_bytes)
    image = prefix + manifest_bytes + ciphertext
    if len(image) > MAX_BUNDLE_SIZE:
        raise BundleFormatError("bundle exceeds the maximum supported size")
    return image


def export_bundle(
    store: MerkleStore,
    path: str | Path,
    passphrase: str,
    *,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Write every node reachable from the store heads to *path*."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    nodes = store.walk()
    heads = store.head_ids()
    image = build_bundle_bytes(nodes, heads, passphrase, created_at=created_at)
    target.write_bytes(image)
    return {
        "path": str(target),
        "nodes": len(nodes),
        "heads": heads,
        "bytes": len(image),
    }


def _parse_header(raw: bytes) -> tuple[dict[str, Any], bytes, bytes, bytes, bytes, bytes]:
    if len(raw) < MIN_BUNDLE_SIZE:
        raise BundleFormatError("bundle is truncated")
    if raw[: len(MAGIC)] != MAGIC:
        raise BundleFormatError("bad bundle magic")
    offset = len(MAGIC)
    salt = raw[offset : offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = raw[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    (header_len,) = struct.unpack(">I", raw[offset : offset + HEADER_LEN_SIZE])
    offset += HEADER_LEN_SIZE
    if header_len < 2 or header_len > MAX_HEADER_SIZE:
        raise BundleFormatError("manifest length is outside the accepted range")
    if offset + header_len > len(raw):
        raise BundleFormatError("bundle is truncated inside the manifest")
    manifest_bytes = raw[offset : offset + header_len]
    ciphertext = raw[offset + header_len :]
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleFormatError("manifest is not valid UTF-8 JSON") from exc
    if not isinstance(manifest, dict):
        raise BundleFormatError("manifest must be a JSON object")
    if manifest.get("version") != BUNDLE_VERSION:
        raise BundleFormatError("unsupported bundle version")
    if not isinstance(manifest.get("heads"), list):
        raise BundleFormatError("manifest heads must be a list")
    for head in manifest["heads"]:
        if not is_node_id(head):
            raise BundleFormatError(f"manifest contains an invalid head: {head!r}")
    if not isinstance(manifest.get("node_count"), int) or manifest["node_count"] < 0:
        raise BundleFormatError("manifest node_count must be a non-negative integer")
    if not isinstance(manifest.get("created_at"), int):
        raise BundleFormatError("manifest created_at must be an integer timestamp")
    if (
        not isinstance(manifest.get("ciphertext_len"), int)
        or manifest["ciphertext_len"] < 16
        or manifest["ciphertext_len"] > MAX_BUNDLE_SIZE
    ):
        raise BundleFormatError("manifest ciphertext_len is invalid")
    digest = manifest.get("payload_digest")
    if not is_node_id(digest):
        raise BundleFormatError("manifest payload digest is invalid")
    if not isinstance(manifest.get("kdf"), dict):
        raise BundleFormatError("manifest is missing scrypt parameters")
    return manifest, manifest_bytes, salt, nonce, ciphertext, raw[: offset]


def inspect_bundle(path: str | Path) -> dict[str, Any]:
    """Read the authenticated header without decrypting the payload."""

    raw = Path(path).read_bytes()
    manifest, manifest_bytes, salt, nonce, ciphertext, _ = _parse_header(raw)
    return {
        "manifest": manifest,
        "manifest_bytes": len(manifest_bytes),
        "ciphertext_bytes": len(ciphertext),
        "salt": salt.hex(),
        "nonce": nonce.hex(),
    }


def _load_nodes(blob: bytes) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError as exc:
        # The ciphertext authenticated, so this is a malformed bundle rather than a tampering
        # signal: report it as one and let the caller keep the store untouched.
        raise BundleFormatError(f"node stream is not valid UTF-8: {exc}") from exc
    if not text.strip():
        return nodes
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            node = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BundleFormatError(f"node line {lineno} is not valid JSON") from exc
        if not isinstance(node, dict):
            raise BundleFormatError(f"node line {lineno} is not an object")
        try:
            verify_node(node)
        except (IdentityError, CanonicalError) as exc:
            raise BundleFormatError(f"node line {lineno} failed verification: {exc}") from exc
        nodes.append(node)
    return nodes


def import_bundle(
    path: str | Path,
    store: MerkleStore,
    passphrase: str,
    *,
    verify_heads: bool = True,
) -> dict[str, Any]:
    """Verify and atomically merge a bundle into *store*."""

    raw = Path(path).read_bytes()
    manifest, manifest_bytes, salt, nonce, ciphertext, prefix = _parse_header(raw)
    if len(ciphertext) != manifest["ciphertext_len"]:
        raise BundleFormatError("bundle ciphertext length does not match the manifest")
    key = _derive_key(passphrase, salt, manifest["kdf"])
    aad = prefix + manifest_bytes
    try:
        compressed = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise BundleAuthError(
            "bundle authentication failed: wrong passphrase or modified header"
        ) from exc
    if blake2b_256_hex(compressed) != manifest["payload_digest"]:
        raise BundleFormatError("bundle payload digest does not match the manifest")
    try:
        blob = gzip.decompress(compressed)
    except (OSError, EOFError) as exc:
        raise BundleFormatError("bundle payload is not a valid gzip stream") from exc
    nodes = _load_nodes(blob)
    if len(nodes) != manifest["node_count"]:
        raise BundleFormatError(
            f"manifest declares {manifest['node_count']} nodes, payload holds {len(nodes)}"
        )
    try:
        inserted = store.import_nodes(
            nodes, require_heads=manifest["heads"] if verify_heads else ()
        )
    except (InvalidNodeError, MissingParentError, CanonicalError) as exc:
        raise BundleFormatError(str(exc)) from exc
    return {
        "path": str(path),
        "nodes": len(nodes),
        "imported": len(inserted),
        "heads": list(manifest["heads"]),
        "created_at": manifest["created_at"],
        "digest": store.digest(),
    }
