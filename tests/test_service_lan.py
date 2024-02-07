"""The shipped service must actually listen for peers, not just the tests."""

from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import replace
from unittest.mock import AsyncMock, Mock

from fastapi.testclient import TestClient

from mesh.config import Settings
from mesh.server import app as server_app
from mesh.server.app import create_app


def _settings(tmp_path, *, lan_enabled=False) -> Settings:
    return Settings(
        home=tmp_path,
        db_path=tmp_path / "mesh.sqlite3",
        identity_path=tmp_path / "identity.key",
        lan_host="127.0.0.1",
        lan_port=0,
        lan_enabled=lan_enabled,
        mdns=False,
    )


def test_console_lifespan_starts_the_peer_listener(tmp_path) -> None:
    settings = _settings(tmp_path, lan_enabled=True)
    app = create_app(settings=settings)
    with TestClient(app):
        port = app.state.peer_port
        assert isinstance(port, int)
        assert port > 0, "the service must expose a peer listener for mesh sync to dial"
        assert app.state.peer_server is not None


def test_pwa_assets_are_served_under_the_app_base_path(tmp_path, monkeypatch) -> None:
    if not (server_app.WEB_DIST / "index.html").is_file():
        dist = tmp_path / "dist"
        dist.mkdir()
        (dist / "index.html").write_text('<script src="/app/main.js"></script>')
        (dist / "main.js").write_text('console.log("mesh");')
        monkeypatch.setattr(server_app, "WEB_DIST", dist)

    app = create_app(settings=_settings(tmp_path))
    with TestClient(app) as client:
        index = client.get("/app/")
        assert index.status_code == 200
        assets = re.findall(r'(?:src|href)="(/app/[^"]+)"', index.text)
        assert assets
        for asset in assets:
            assert client.get(asset).status_code == 200, asset


def test_mdns_advertises_the_bound_peer_address_and_port(tmp_path, monkeypatch) -> None:
    advertiser = Mock()
    monkeypatch.setattr(server_app, "PeerAdvertiser", advertiser)
    listener = Mock(sockets=[Mock(family=socket.AF_INET)])
    listener.sockets[0].getsockname.return_value = ("127.0.0.1", 45678)
    listener.wait_closed = AsyncMock()
    start_listener = AsyncMock(return_value=(listener, 45678))
    monkeypatch.setattr(server_app, "start_peer_server", start_listener)
    settings = replace(_settings(tmp_path, lan_enabled=True), lan_host="localhost", mdns=True)
    app = create_app(settings=settings)
    async def check_advertisement():
        async with app.router.lifespan_context(app):
            advertiser.assert_called_once()
            assert start_listener.await_args.args[2:4] == ("localhost", 0)
            assert advertiser.call_args.args[1] == app.state.peer_port == 45678
            assert advertiser.call_args.kwargs["address"] == "127.0.0.1"
            advertiser.return_value.start.assert_called_once()

    asyncio.run(check_advertisement())


def test_mdns_defaults_to_a_lan_reachable_listener() -> None:
    assert Settings.from_env({"MESH_MDNS": "1"}).lan_host == "0.0.0.0"
    assert Settings.from_env({"MESH_MDNS": "0"}).lan_host == "127.0.0.1"
    assert Settings.from_env({"MESH_LAN_HOST": "127.0.0.2"}).lan_host == "127.0.0.2"


def test_qr_endpoints_round_trip_a_payload(tmp_path) -> None:
    """The browser transmitter and camera receiver use these two endpoints."""
    import base64

    settings = _settings(tmp_path)
    app = create_app(settings=settings)
    payload = b"offline note via camera"
    with TestClient(app) as client:
        encoded = client.post(
            "/api/qr/encode", json={"payload_b64": base64.b64encode(payload).decode()}
        )
        assert encoded.status_code == 200
        body = encoded.json()
        assert body["frames"], "encoder returned no frames"
        assert len(body["session_id"]) == 16

        decoded = client.post("/api/qr/decode", json={"frames": body["frames"]})
        assert decoded.status_code == 200
        assert base64.b64decode(decoded.json()["payload_b64"]) == payload


def test_qr_decode_tolerates_a_corrupt_frame(tmp_path) -> None:
    import base64

    settings = _settings(tmp_path)
    app = create_app(settings=settings)
    payload = b"tolerate a bad frame"
    with TestClient(app) as client:
        frames = client.post(
            "/api/qr/encode", json={"payload_b64": base64.b64encode(payload).decode()}
        ).json()["frames"]
        raw = base64.urlsafe_b64decode(frames[0] + "=" * (-len(frames[0]) % 4))
        noisy = []
        for offset in (15, 16):  # Last byte of k and first byte of the seed.
            damaged = bytearray(raw)
            damaged[offset] ^= 0x02
            noisy.append(base64.urlsafe_b64encode(damaged).decode().rstrip("="))
        noisy = noisy + frames + ["not-a-frame", ""]
        decoded = client.post("/api/qr/decode", json={"frames": noisy})
        assert decoded.status_code == 200
        assert base64.b64decode(decoded.json()["payload_b64"]) == payload


def test_qr_endpoints_reject_bad_input(tmp_path) -> None:
    settings = _settings(tmp_path)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        assert client.post("/api/qr/encode", json={}).status_code == 422
        assert client.post("/api/qr/encode", json={"payload_b64": "!!!"}).status_code == 422
        assert client.post("/api/qr/decode", json={"frames": []}).status_code == 422
        assert client.post("/api/qr/decode", json={"frames": ["not-a-frame"]}).status_code == 422
        broken = client.post(
            "/api/qr/encode", content=b"{not json", headers={"content-type": "application/json"}
        )
        assert broken.status_code == 422
        listed = client.post("/api/qr/encode", json=[1, 2, 3])
        assert listed.status_code == 422
        for field in ("block_size", "overhead"):
            for invalid in (None, True, [], {}, "256"):
                response = client.post(
                    "/api/qr/encode", json={"payload_b64": "YQ==", field: invalid}
                )
                assert response.status_code == 422, (field, invalid)
        assert client.post(
            "/api/qr/encode", json={"payload_b64": "YQ==", "block_size": 64.5}
        ).status_code == 422


def test_peer_listener_binds_a_reachable_port(tmp_path) -> None:
    """The listener must answer a TCP handshake, not just report a number."""
    settings = _settings(tmp_path, lan_enabled=True)
    app = create_app(settings=settings)
    with TestClient(app):
        port = app.state.peer_port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
            connection.sendall(b"\x00\x00\x00\x02{}")
            assert connection.recv(1) != b""
