"""Shared fixtures for the mesh test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.config import load_settings  # noqa: E402
from mesh.crypto.identity import Identity  # noqa: E402
from mesh.dag.merkle_store import MerkleStore  # noqa: E402


@pytest.fixture
def alice() -> Identity:
    return Identity.from_seed(bytes(range(32)))


@pytest.fixture
def bob() -> Identity:
    return Identity.from_seed(bytes(range(32, 64)))


@pytest.fixture
def store(tmp_path: Path) -> MerkleStore:
    database = MerkleStore(tmp_path / "alice.sqlite3")
    yield database
    database.close()


@pytest.fixture
def other_store(tmp_path: Path) -> MerkleStore:
    database = MerkleStore(tmp_path / "bob.sqlite3")
    yield database
    database.close()


@pytest.fixture
def settings(tmp_path: Path):
    home = tmp_path / "home"
    return load_settings(
        {
            "MESH_HOME": str(home),
            "MESH_DB": str(home / "mesh.sqlite3"),
            "MESH_IDENTITY": str(home / "identity.key"),
            "MESH_BUNDLE_DIR": str(home / "bundles"),
            "MESH_PEER_NAME": "test-node",
            "MESH_MDNS": "0",
        }
    )


@pytest.fixture
def client(store: MerkleStore, alice: Identity, settings):
    from fastapi.testclient import TestClient

    from mesh.server.app import create_app

    application = create_app(store=store, identity=alice, settings=settings)
    with TestClient(application) as test_client:
        yield test_client
