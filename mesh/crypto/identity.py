"""Ed25519 identities persisted as 32-byte seeds with owner-only permissions."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..dag.canonical import (
    CanonicalError,
    is_node_id,
    signing_bytes,
    validate_node_shape,
)

SEED_SIZE = 32
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64


class IdentityError(ValueError):
    """Raised for malformed key material or unverifiable nodes."""


class SignatureError(IdentityError):
    """Raised when a node signature does not match its author and body."""


def _check_seed(seed: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray, memoryview)):
        raise IdentityError("identity seed must be bytes")
    seed = bytes(seed)
    if len(seed) != SEED_SIZE:
        raise IdentityError(f"identity seed must be {SEED_SIZE} bytes")
    return seed


class Identity:
    """An Ed25519 signing key and its public fingerprint."""

    def __init__(self, seed: bytes) -> None:
        self._seed = _check_seed(seed)
        self._private = Ed25519PrivateKey.from_private_bytes(self._seed)
        self._public = self._private.public_key()
        self.public_bytes = self._public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_hex = self.public_bytes.hex()

    @classmethod
    def generate(cls) -> Identity:
        """Create a fresh identity from the operating system CSPRNG."""

        return cls(os.urandom(SEED_SIZE))

    @classmethod
    def from_seed(cls, seed: bytes) -> Identity:
        return cls(seed)

    @classmethod
    def load(cls, path: str | Path) -> Identity:
        """Load a raw seed from *path* without ever echoing it."""

        file_path = Path(path).expanduser()
        try:
            seed = file_path.read_bytes()
        except OSError as exc:
            raise IdentityError(f"cannot read identity file: {exc}") from exc
        return cls(seed)

    @classmethod
    def load_or_create(cls, path: str | Path) -> Identity:
        """Load the identity at *path*, generating and saving one if absent."""

        file_path = Path(path).expanduser()
        if file_path.is_file():
            return cls.load(file_path)
        identity = cls.generate()
        identity.save(file_path)
        return identity

    def save(self, path: str | Path) -> Path:
        """Persist the seed with mode 0600 using an atomic replace."""

        file_path = Path(path).expanduser()
        file_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = file_path.with_name(file_path.name + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        descriptor = os.open(temporary, flags, 0o600)
        try:
            os.write(descriptor, self._seed)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.chmod(temporary, 0o600)
        os.replace(temporary, file_path)
        os.chmod(file_path, 0o600)
        return file_path

    def sign(self, data: bytes) -> bytes:
        """Sign arbitrary bytes with the Ed25519 private key."""

        return self._private.sign(bytes(data))

    def sign_node(self, node: Mapping[str, Any]) -> str:
        """Return the hex signature over the canonical node body."""

        return self.sign(signing_bytes(node)).hex()

    @property
    def seed(self) -> bytes:
        """Raw seed, exposed for encrypted backup flows and tests."""

        return self._seed

    def __repr__(self) -> str:
        return f"Identity(public_hex={self.public_hex[:12]}...)"


def public_key_from_hex(author: str) -> Ed25519PublicKey:
    if not is_node_id(author):
        raise IdentityError("author must be a 64 character hex public key")
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(author))
    except ValueError as exc:
        raise IdentityError(f"invalid Ed25519 public key: {exc}") from exc


def verify_signature(author_hex: str, data: bytes, signature_hex: str) -> bool:
    """Constant-surface check of a detached signature."""

    if not isinstance(signature_hex, str) or len(signature_hex) != SIGNATURE_SIZE * 2:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    try:
        public_key_from_hex(author_hex).verify(signature, bytes(data))
    except (InvalidSignature, IdentityError, ValueError):
        return False
    return True


def verify_node(node: Mapping[str, Any]) -> str:
    """Verify shape, content address and signature; return the node id.

    Raises :class:`SignatureError` for a bad signature and
    :class:`CanonicalError` for a malformed body.
    """

    try:
        computed = validate_node_shape(node)
    except CanonicalError as exc:
        raise IdentityError(str(exc)) from exc
    signature = node.get("sig")
    if not isinstance(signature, str):
        raise SignatureError("node is missing a signature")
    if not verify_signature(node["author"], signing_bytes(node), signature):
        raise SignatureError(f"signature verification failed for node {computed}")
    return computed


def ensure_identity(path: str | Path) -> Identity:
    """Convenience wrapper around :meth:`Identity.load_or_create`."""

    return Identity.load_or_create(path)
