"""Tests for canonical ids, identities, storage and merge policy."""

from __future__ import annotations

import json

import pytest

from mesh.crypto.identity import Identity, SignatureError, verify_node
from mesh.dag.canonical import (
    CanonicalError,
    assert_canonical,
    canonical_json,
    node_id,
    validate_node_shape,
)
from mesh.dag.merkle_store import (
    InvalidNodeError,
    MerkleStore,
    MissingParentError,
    build_node,
    file_winner,
    latest_node,
    message_order,
)


def make_chain(store: MerkleStore, identity: Identity, count: int, *, start: int = 0):
    refs: list[str] = []
    nodes = []
    for offset in range(count):
        node = build_node(
            "note",
            {"title": f"note-{start + offset}", "body": "mesh body"},
            refs,
            identity,
            ts=1_700_000_000_000 + start + offset,
        )
        store.put(node)
        nodes.append(node)
        refs = [node["id"]]
    return nodes


def test_canonical_json_and_node_id_are_order_independent(alice):
    left = {"b": [2, 3], "a": 1, "nested": {"z": True, "y": None}}
    right = {"nested": {"y": None, "z": True}, "a": 1, "b": [2, 3]}
    assert canonical_json(left) == canonical_json(right)
    assert canonical_json(left) == '{"a":1,"b":[2,3],"nested":{"y":null,"z":true}}'

    node = build_node("note", left, [], alice, ts=1_700_000_000_000)
    variant = dict(node)
    variant["sig"] = "0" * 128
    variant["id"] = "f" * 64
    assert node_id(node) == node_id(variant) == node["id"]
    assert len(node["id"]) == 64
    assert int(node["id"], 16) >= 0


def test_canonical_json_rejects_non_json_values():
    with pytest.raises(CanonicalError):
        canonical_json({"bad": float("nan")})
    with pytest.raises(CanonicalError):
        assert_canonical({"bad": (1, 2)})
    with pytest.raises(CanonicalError):
        assert_canonical({"bad": {1, 2}})
    with pytest.raises(CanonicalError):
        assert_canonical({"bad": b"bytes"})
    with pytest.raises(CanonicalError):
        validate_node_shape({"v": 1})


def test_identity_signs_nodes_and_rejects_tampering(alice: Identity):
    node = build_node("message", {"body": "hello mesh"}, [], alice, ts=1_700_000_000_000)
    assert verify_node(node) == node["id"]
    assert validate_node_shape(node) == node["id"]

    tampered = dict(node)
    tampered["payload"] = {"body": "tampered"}
    tampered["id"] = node_id(tampered)
    with pytest.raises(SignatureError):
        verify_node(tampered)

    unsigned = dict(node)
    unsigned.pop("sig")
    with pytest.raises(SignatureError):
        verify_node(unsigned)

    unknown_version = dict(node)
    unknown_version["v"] = 2
    with pytest.raises((CanonicalError, ValueError)):
        validate_node_shape(unknown_version)

    other = Identity.from_seed(bytes(range(64, 96)))
    forged = build_node("message", {"body": "forged"}, [], other, ts=1)
    forged["author"] = alice.public_hex
    forged["id"] = node_id(forged)
    with pytest.raises(SignatureError):
        verify_node(forged)


def test_store_is_idempotent_and_tracks_heads_heights(alice: Identity):
    store = MerkleStore()
    try:
        nodes = make_chain(store, alice, 3)
        assert store.put(nodes[0]) == nodes[0]["id"]
        assert store.node_count() == 3
        assert store.head_ids() == [nodes[-1]["id"]]
        assert store.heads()[0]["height"] == 2
        walked = store.walk()
        assert [node["id"] for node in walked] == [node["id"] for node in nodes]
        assert [head["height"] for head in store.heads()] == [2]
        assert store.get(nodes[1]["id"])["payload"]["title"] == "note-1"
        assert store.get("0" * 64) is None
        ancestors = store.ancestors(nodes[-1]["id"])
        assert [node["id"] for node in ancestors] == [node["id"] for node in nodes]
        digest = store.digest()
        assert len(digest) == 64
        assert digest == store.digest()
    finally:
        store.close()


def test_store_rejects_tampered_nodes(alice: Identity):
    root = build_node("note", {"title": "root"}, [], alice, ts=1)
    child = build_node("note", {"title": "child"}, [root["id"]], alice, ts=2)
    store = MerkleStore()
    try:
        store.put(root)
        bad_id = dict(child)
        bad_id["id"] = "1" * 64
        with pytest.raises(InvalidNodeError):
            store.put(bad_id)
        bad_signature = dict(child)
        bad_signature["sig"] = "2" * 128
        with pytest.raises(InvalidNodeError):
            store.put(bad_signature)
        orphan = build_node("note", {"title": "orphan"}, ["3" * 64], alice, ts=3)
        with pytest.raises(MissingParentError):
            store.put(orphan)
        assert store.node_count() == 1
        json.dumps(store.get(root["id"]))
    finally:
        store.close()


def test_merge_heads_and_conflict_policy(alice: Identity, bob: Identity):
    store = MerkleStore()
    try:
        root = build_node("note", {"title": "root"}, [], alice, ts=100)
        store.put(root)
        left = build_node("note", {"title": "left"}, [root["id"]], alice, ts=200)
        right = build_node("note", {"title": "right"}, [root["id"]], bob, ts=300)
        store.put(left)
        store.put(right)
        assert len(store.head_ids()) == 2
        assert store.merge_heads(alice, ts=400) is not None
        assert len(store.head_ids()) == 1
        assert store.merge_heads(alice, ts=500) is None
        merge = store.get(store.head_ids()[0])
        assert merge["type"] == "merge"
        assert sorted(merge["refs"]) == sorted([left["id"], right["id"]])

        older = build_node("note", {"title": "older"}, [], alice, ts=10)
        newer = build_node("note", {"title": "newer"}, [], bob, ts=20)
        assert latest_node([newer, older])["id"] == newer["id"]
        messages = [
            build_node("message", {"body": "second"}, [], bob, ts=20),
            build_node("message", {"body": "first"}, [], alice, ts=10),
        ]
        assert [node["payload"]["body"] for node in message_order(messages)] == ["first", "second"]
        files = [
            build_node("file", {"sha256": "b" * 64, "name": "b"}, [], alice, ts=1),
            build_node("file", {"sha256": "c" * 64, "name": "c"}, [], bob, ts=2),
        ]
        assert file_winner(files)["payload"]["name"] == "c"
    finally:
        store.close()
