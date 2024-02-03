"""LAN framing, loopback sync, protocol errors and optional mDNS."""

from __future__ import annotations

import asyncio
import struct

import pytest

from mesh.crypto.identity import Identity
from mesh.dag.merkle_store import MerkleStore, build_node
from mesh.transport import lan_mdns as lan


def test_frame_codec_roundtrip_and_limits():
    frame = lan.encode_frame({"type": "hello", "heads": [], "heights": {}})
    (length,) = struct.unpack(">I", frame[:4])
    assert length == len(frame) - 4
    assert lan.decode_frame(frame[4:])["type"] == "hello"

    with pytest.raises(lan.ProtocolError):
        lan.encode_frame({"type": "teleport"})
    with pytest.raises(lan.ProtocolError):
        lan.decode_frame(b'{"type":"teleport"}')
    with pytest.raises(lan.ProtocolError):
        lan.decode_frame(b"not json")
    with pytest.raises(lan.ProtocolError):
        lan.decode_frame(b"[]")
    with pytest.raises(lan.ProtocolError):
        lan.encode_frame({"type": "nodes", "padding": "x" * lan.MAX_FRAME_BYTES})


def test_loopback_sync_transfers_fifty_nodes():
    async def scenario():
        server_store = MerkleStore()
        client_store = MerkleStore()
        identity = Identity.generate()
        refs: list[str] = []
        for index in range(50):
            node = build_node(
                "note",
                {"title": f"node-{index}"},
                refs,
                identity,
                ts=1_700_700_000_000 + index,
            )
            server_store.put(node)
            refs = [node["id"]]
        server, port = await lan.start_peer_server(
            server_store, identity, "127.0.0.1", 0
        )
        try:
            result = await lan.sync_with_peer(
                "127.0.0.1", port, client_store, timeout=5.0
            )
            assert result["received"] == 50
            assert result["sent"] == 0
            assert result["rounds"] == 1
            assert client_store.node_count() == 50
            assert client_store.head_ids() == server_store.head_ids()
            assert client_store.digest() == server_store.digest()

            second = await lan.sync_with_peer(
                "127.0.0.1", port, client_store, timeout=5.0
            )
            assert second["sent"] == 0
            assert second["received"] == 0
        finally:
            server.close()
            await server.wait_closed()
            server_store.close()
            client_store.close()

    asyncio.run(scenario())


def test_peer_server_rejects_unknown_message_type():
    async def scenario():
        store = MerkleStore()
        identity = Identity.generate()
        server, port = await lan.start_peer_server(store, identity, "127.0.0.1", 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await lan.write_frame(
                writer, {"type": "hello", "heads": [], "heights": {}}
            )
            ack = await lan.read_frame(reader, timeout=5.0)
            assert ack["type"] == "hello_ack"
            while True:
                message = await lan.read_frame(reader, timeout=5.0)
                if message["type"] == "done":
                    break
            raw = b'{"type":"teleport"}'
            writer.write(struct.pack(">I", len(raw)) + raw)
            await writer.drain()
            reply = await lan.read_frame(reader, timeout=5.0)
            assert reply["type"] == "error"
            assert reply["code"] in {"unexpected_message", "protocol_error"}
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                writer.transport.abort()
            server.close()
            await server.wait_closed()
            store.close()

    asyncio.run(scenario())


def test_zeroconf_is_optional(monkeypatch):
    monkeypatch.setattr(lan, "ZEROCONF_AVAILABLE", False)
    advertiser = lan.PeerAdvertiser("test-node", 8422, peer_id="a" * 64)
    with pytest.raises(lan.LanUnavailable):
        advertiser.start()
    browser = lan.PeerBrowser()
    with pytest.raises(lan.LanUnavailable):
        browser.start()
    peer = lan.Peer(
        name="laptop",
        host="192.0.2.5",
        port=8422,
        txt={"id": "b" * 64, "proto": "mesh/1", "ver": "1"},
    )
    assert peer.as_dict()["peer_id"] == "b" * 64
    assert peer.as_dict()["protocol"] == "mesh/1"
    framed = lan.encode_frame({"type": "done"})
    assert lan.decode_frame(framed[4:])["type"] == "done"


def test_websocket_peer_channel_exchanges_nodes(client):
    created = client.post(
        "/api/notes", json={"title": "socket note", "body": "over the socket"}
    )
    assert created.status_code == 200
    node_id = created.json()["id"]
    with client.websocket_connect("/ws/peer") as websocket:
        websocket.send_json({"type": "hello", "heads": [], "heights": {}})
        ack = websocket.receive_json()
        assert ack["type"] == "hello_ack"
        received = []
        while True:
            message = websocket.receive_json()
            if message["type"] == "done":
                break
            assert message["type"] == "nodes"
            received.extend(message["nodes"])
        assert [node["id"] for node in received] == [node_id]
        websocket.send_json({"type": "done"})
        final = websocket.receive_json()
        assert final["type"] == "done"
        assert final["applied"] == 0
