"""Sync protocol, atomic application and the server-rendered console."""

from __future__ import annotations

import pytest

from mesh.crypto.identity import Identity
from mesh.dag.merkle_store import (
    InvalidNodeError,
    MerkleStore,
    SyncSession,
    build_node,
    sync_sessions,
)


def shared_chain(store: MerkleStore, identity, count: int = 5):
    refs: list[str] = []
    nodes = []
    for offset in range(count):
        node = build_node(
            "note",
            {"title": f"shared-{offset}"},
            refs,
            identity,
            ts=1_700_100_000_000 + offset,
        )
        store.put(node)
        nodes.append(node)
        refs = [node["id"]]
    return nodes


def branch(store: MerkleStore, identity, parent: str, label: str, count: int = 15):
    refs = [parent]
    nodes = []
    for offset in range(count):
        node = build_node(
            "note",
            {"title": f"{label}-{offset}", "body": f"branch {label}"},
            refs,
            identity,
            ts=1_700_200_000_000 + offset,
        )
        store.put(node)
        nodes.append(node)
        refs = [node["id"]]
    return nodes


def test_unknown_peer_head_does_not_resend_the_shared_prefix(tmp_path):
    """A peer node we do not hold is anchored to a parent we do; prune behind that parent."""
    identity = Identity.from_seed(b"\x11" * 32)
    local = MerkleStore(tmp_path / "local.db")
    remote = MerkleStore(tmp_path / "remote.db")
    nodes = shared_chain(local, identity, count=200)
    for node in nodes:
        remote.put(node)

    local_session = SyncSession(local)
    remote_session = SyncSession(remote)
    hello = remote_session.hello()

    # No frontier: the head is unknown, so the whole prefix is offered.
    blind = local_session.diff(hello["heads"], hello["heights"])
    assert len(blind) == 0  # the shared head is known here, so nothing is owed either way

    peer_node = build_node(
        "note", {"title": "peer-only"}, [nodes[-1]["id"]], identity, ts=1_700_000_900_000
    )
    remote.put(peer_node)
    hello = remote_session.hello()
    assert len(local_session.diff(hello["heads"], hello["heights"], hello["frontier"])) == 0

    owed = remote_session.diff(
        local_session.hello()["heads"],
        local_session.hello()["heights"],
        local_session.hello()["frontier"],
    )
    assert [node["id"] for node in owed] == [peer_node["id"]]


def test_divergent_dag_sync_transfers_exactly_missing_nodes(store, other_store, alice, bob):
    common = shared_chain(store, alice, 5)
    shared_chain(other_store, alice, 5)
    branch(store, alice, common[-1]["id"], "alpha", 15)
    branch(other_store, bob, common[-1]["id"], "beta", 15)
    assert store.node_count() == 20
    assert other_store.node_count() == 20

    result = sync_sessions(SyncSession(store), SyncSession(other_store))
    assert result["sent"] == 15
    assert result["received"] == 15
    assert result["identical"] is True
    assert result["rounds"] == 2
    assert store.node_count() == other_store.node_count() == 35
    assert sorted(store.head_ids()) == sorted(other_store.head_ids())
    assert len(store.head_ids()) == 2
    assert store.digest() == other_store.digest()

    again = sync_sessions(SyncSession(store), SyncSession(other_store))
    assert again["sent"] == 0
    assert again["received"] == 0
    assert again["identical"] is True


def test_apply_is_idempotent_and_rejects_a_tampered_batch_atomically(store, alice):
    chain = shared_chain(store, alice, 3)
    valid = build_node("note", {"title": "valid"}, [chain[-1]["id"]], alice, ts=1_700_300_000_000)
    tampered = dict(valid)
    tampered["payload"] = {"title": "swapped"}
    tampered["id"] = build_node(
        "note", {"title": "other"}, [chain[-1]["id"]], alice, ts=1_700_300_000_001
    )["id"]

    session = SyncSession(store)
    with pytest.raises(InvalidNodeError):
        session.apply([valid, tampered])
    assert store.node_count() == 3

    assert session.apply([valid]) == [valid["id"]]
    assert session.apply([valid]) == []
    assert store.node_count() == 4
    assert store.get(valid["id"])["payload"]["title"] == "valid"


def test_diff_is_topological_unique_and_batched(store, alice):
    chain = shared_chain(store, alice, 12)
    session = SyncSession(store, batch_size=5)
    batches = list(session.diff_batches([]))
    assert [len(batch) for batch in batches] == [5, 5, 2]
    ordered = [node for batch in batches for node in batch]
    assert len({node["id"] for node in ordered}) == 12
    positions = {node["id"]: index for index, node in enumerate(ordered)}
    for index, node in enumerate(ordered):
        for ref in node["refs"]:
            assert positions[ref] < index
    assert session.diff(store.head_ids()) == []
    assert all(node["id"] in {item["id"] for item in chain} for node in ordered)


def test_sync_then_merge_concurrent_heads(store, other_store, alice, bob):
    common = shared_chain(store, alice, 2)
    shared_chain(other_store, alice, 2)
    branch(store, alice, common[-1]["id"], "left", 3)
    branch(other_store, bob, common[-1]["id"], "right", 3)
    sync_sessions(SyncSession(store), SyncSession(other_store))
    assert len(store.head_ids()) == 2
    merge = store.merge_heads(alice, ts=1_700_400_000_000)
    assert merge is not None
    assert sorted(merge["refs"]) == sorted(other_store.head_ids())
    assert len(store.head_ids()) == 1

    result = sync_sessions(SyncSession(store), SyncSession(other_store))
    assert result["identical"] is True
    assert store.digest() == other_store.digest()
    assert other_store.get(merge["id"]) is not None
    assert other_store.head_ids() == store.head_ids()


def test_server_rendered_console_shows_notes_peers_and_dag(client):
    response = client.post(
        "/api/notes",
        json={"title": "<script>alert(1)</script>", "body": "first line\nsecond line"},
    )
    assert response.status_code == 200
    note_id = response.json()["id"]

    page = client.get("/")
    assert page.status_code == 200
    body = page.text
    assert "mesh console" in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert "<script>alert(1)</script>" not in body
    assert "first line" in body and "second line" in body
    assert "DAG heads" in body
    assert note_id in client.get("/api/dag").text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["nodes"] == 1

    peer = client.post(
        "/api/peers",
        json={"name": "laptop", "host": "192.0.2.10", "port": 8422, "peer_id": "a" * 64},
    )
    assert peer.status_code == 200
    listing = client.get("/api/peers").json()["peers"]
    assert listing[0]["name"] == "laptop"
    page = client.get("/")
    assert "laptop" in page.text
    assert "192.0.2.10:8422" in page.text

    form = client.post(
        "/notes",
        content="title=from+form&body=form+body",
        headers={"content-type": "application/x-www-form-urlencoded"},
        follow_redirects=True,
    )
    assert form.status_code == 200
    assert "from form" in form.text
    assert client.get("/api/dag").json()["count"] == 2
    assert len(client.get("/api/dag").json()["heads"]) == 1
