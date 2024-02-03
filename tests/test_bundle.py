"""Sneakernet bundle format, authentication and atomic import."""

from __future__ import annotations

import pytest

from mesh.dag.merkle_store import MerkleStore, build_node
from mesh.transport.sneakernet_bundle import (
    BundleAuthError,
    BundleFormatError,
    build_bundle_bytes,
    export_bundle,
    import_bundle,
    inspect_bundle,
)


def make_chain(store: MerkleStore, identity, count: int = 5):
    refs: list[str] = []
    nodes = []
    for offset in range(count):
        node = build_node(
            "note",
            {"title": f"bundle-{offset}", "body": "payload"},
            refs,
            identity,
            ts=1_700_500_000_000 + offset,
        )
        store.put(node)
        nodes.append(node)
        refs = [node["id"]]
    return nodes


def test_export_import_roundtrip_preserves_the_dag(tmp_path, store, alice):
    nodes = make_chain(store, alice, 5)
    message = build_node("message", {"body": "crossing the gap"}, [nodes[-1]["id"]], alice, ts=1_700_600_000_000)
    store.put(message)
    target_path = tmp_path / "mesh.sneakernet"
    result = export_bundle(store, target_path, "correct horse battery staple")
    assert result["nodes"] == 6
    assert result["heads"] == store.head_ids()
    assert target_path.read_bytes().startswith(b"MESHSNK1")

    manifest = inspect_bundle(target_path)["manifest"]
    assert manifest["node_count"] == 6
    assert manifest["kdf"]["n"] == 2 ** 15
    assert manifest["kdf"]["r"] == 8

    restored = MerkleStore()
    try:
        outcome = import_bundle(target_path, restored, "correct horse battery staple")
        assert outcome["imported"] == 6
        assert restored.head_ids() == store.head_ids()
        assert restored.digest() == store.digest()
        assert {node["id"] for node in restored.walk()} == {node["id"] for node in store.walk()}
        assert restored.get(message["id"])["payload"]["body"] == "crossing the gap"
    finally:
        restored.close()


def test_wrong_passphrase_is_rejected_without_writing(tmp_path, store, alice):
    make_chain(store, alice, 2)
    target_path = tmp_path / "secret.sneakernet"
    export_bundle(store, target_path, "right passphrase")
    target = MerkleStore()
    try:
        with pytest.raises(BundleAuthError):
            import_bundle(target_path, target, "wrong passphrase")
        assert target.node_count() == 0
        assert target.head_ids() == []
    finally:
        target.close()


def test_truncation_corruption_and_manifest_tampering_raise(tmp_path, store, alice):
    make_chain(store, alice, 3)
    bundle = tmp_path / "bundle.sneakernet"
    export_bundle(store, bundle, "passphrase-123")
    raw = bundle.read_bytes()
    target = MerkleStore()
    try:
        truncated = tmp_path / "truncated.sneakernet"
        truncated.write_bytes(raw[:-10])
        with pytest.raises(BundleFormatError):
            import_bundle(truncated, target, "passphrase-123")

        corrupted = tmp_path / "corrupted.sneakernet"
        damaged = bytearray(raw)
        damaged[-1] ^= 0xFF
        corrupted.write_bytes(damaged)
        with pytest.raises(BundleAuthError):
            import_bundle(corrupted, target, "passphrase-123")

        tampered = tmp_path / "tampered.sneakernet"
        changed = bytearray(raw)
        marker = b'"node_count":3'
        offset = changed.index(marker) + len(marker) - 1
        changed[offset] = ord("4")
        tampered.write_bytes(changed)
        with pytest.raises(BundleAuthError):
            import_bundle(tampered, target, "passphrase-123")
        assert target.node_count() == 0
    finally:
        target.close()


def test_import_is_atomic_and_rejects_missing_heads(tmp_path, store, alice):
    nodes = make_chain(store, alice, 3)
    bundle = tmp_path / "missing-head.sneakernet"
    image = build_bundle_bytes([nodes[0]], [nodes[-1]["id"]], "passphrase-123")
    bundle.write_bytes(image)
    target = MerkleStore()
    try:
        with pytest.raises(BundleFormatError):
            import_bundle(bundle, target, "passphrase-123")
        assert target.node_count() == 0

        broken = dict(nodes[1])
        broken["payload"] = {"title": "not signed"}
        with pytest.raises(BundleFormatError):
            build_bundle_bytes([broken], [], "passphrase-123")

        bad_signature = dict(nodes[1])
        bad_signature["sig"] = "0" * 128
        with pytest.raises(BundleFormatError):
            build_bundle_bytes([bad_signature], [], "passphrase-123")
    finally:
        target.close()
