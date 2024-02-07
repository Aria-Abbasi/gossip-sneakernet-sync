"""FastAPI control plane and server-rendered mesh console.

There is intentionally no separate frontend build: the root route renders a
complete HTML page (mesh notes, peers and sync status) from the same SQLite
DAG the API exposes. JSON endpoints mirror the page for scripting.
"""

from __future__ import annotations

import base64
import binascii
import html
import logging
import os
import socket
import threading
import time
import urllib.parse
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, RedirectResponse

from ..config import Settings, load_settings
from ..crypto.identity import Identity, ensure_identity
from ..dag.merkle_store import (
    MerkleStore,
    SyncSession,
    build_node,
    latest_node,
    message_order,
)
from ..transport.lan_mdns import (
    MAX_INBOUND_NODES,
    LanUnavailable,
    PeerAdvertiser,
    local_ip,
    start_peer_server,
    sync_with_peer,
)
from ..transport.qr_fountain import decode_frames, encode_frames
from ..transport.sneakernet_bundle import export_bundle, import_bundle

__all__ = ["PeerRegistry", "create_app"]

LOGGER = logging.getLogger("mesh.server")

WEB_DIST = Path(__file__).resolve().parent.parent.parent / "web" / "dist"

MAX_TITLE = 120
MAX_QR_FRAMES = 2_000
MAX_BODY = 20_000
MAX_PEERS = 64


@dataclass
class PeerRecord:
    name: str
    host: str
    port: int
    peer_id: str = ""
    source: str = "manual"
    last_sync: float | None = None
    sent: int = 0
    received: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "peer_id": self.peer_id,
            "source": self.source,
            "last_sync": self.last_sync,
            "sent": self.sent,
            "received": self.received,
        }


class PeerRegistry:
    """In-memory peer book used by the console and the sync endpoint."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, PeerRecord] = {}

    def register(
        self,
        name: str,
        host: str,
        port: int,
        *,
        peer_id: str = "",
        source: str = "manual",
    ) -> PeerRecord:
        host = host.strip()
        name = name.strip() or host
        if not host or len(host) > 255:
            raise ValueError("peer host is required")
        if not 1 <= int(port) <= 65535:
            raise ValueError("peer port must be between 1 and 65535")
        if len(name) > 64:
            name = name[:64]
        with self._lock:
            if name not in self._records and len(self._records) >= MAX_PEERS:
                raise ValueError("peer book is full")
            record = self._records.get(name) or PeerRecord(name=name, host=host, port=int(port))
            record.host = host
            record.port = int(port)
            record.peer_id = peer_id or record.peer_id
            record.source = source
            self._records[name] = record
            return record

    def remove(self, name: str) -> bool:
        with self._lock:
            return self._records.pop(name, None) is not None

    def record_sync(self, name: str, host: str, port: int, result: dict[str, Any]) -> None:
        record = self.register(name, host, port, source="sync")
        record.last_sync = time.time()
        record.sent = int(result.get("sent", 0))
        record.received = int(result.get("received", 0))

    def peers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [record.as_dict() for record in sorted(self._records.values(), key=lambda r: r.name)]

    def get(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._records.get(name)
            return None if record is None else record.as_dict()


def _escaped(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _note_payload(title: str, body: str) -> dict[str, str]:
    title = (title or "").strip()
    body = (body or "").strip()
    if not title and not body:
        raise ValueError("a note needs a title or a body")
    if len(title) > MAX_TITLE:
        raise ValueError(f"title must be at most {MAX_TITLE} characters")
    if len(body) > MAX_BODY:
        raise ValueError(f"body must be at most {MAX_BODY} characters")
    return {"title": title, "body": body}


def _render_page(
    settings: Settings,
    identity: Identity,
    store: MerkleStore,
    registry: PeerRegistry,
    last_sync: dict[str, Any] | None,
) -> str:
    heads = store.heads()
    notes = message_order(
        [node for node in store.walk() if node["type"] == "note"]
    )
    peers = registry.peers()
    winner = latest_node(notes)
    if last_sync:
        sync_summary = (
            f"peer {_escaped(last_sync.get('peer', 'unknown'))} &middot; "
            f"sent {_escaped(last_sync.get('sent', 0))} &middot; "
            f"received {_escaped(last_sync.get('received', 0))} &middot; "
            f"rounds {_escaped(last_sync.get('rounds', 0))}"
        )
    else:
        sync_summary = "No sync has run from this node yet."
    note_rows = "".join(
        "<article class=\"note\">"
        f"<h3>{_escaped(node['payload'].get('title') or 'Untitled note')}</h3>"
        f"<p>{_escaped(node['payload'].get('body', '')).replace(chr(10), '<br>')}</p>"
        f"<footer><code>{_escaped(node['id'][:16])}</code>"
        f"<span>{_escaped(node['ts'])}</span></footer>"
        "</article>"
        for node in reversed(notes)
    ) or "<p class=\"empty\">The DAG is empty. Write the first note below.</p>"
    peer_rows = "".join(
        "<tr>"
        f"<td>{_escaped(peer['name'])}</td>"
        f"<td>{_escaped(peer['host'])}:{_escaped(peer['port'])}</td>"
        f"<td><code>{_escaped((peer['peer_id'] or 'unknown')[:16])}</code></td>"
        f"<td>{_escaped(peer['sent'])} / {_escaped(peer['received'])}</td>"
        "</tr>"
        for peer in peers
    ) or "<tr><td colspan=\"4\" class=\"empty\">No peers discovered or registered.</td></tr>"
    head_rows = "".join(
        "<li><code>%s</code><span>height %s</span></li>"  # noqa: UP031
        % (_escaped(head["id"][:20]), _escaped(head["height"]))
        for head in heads
    ) or "<li class=\"empty\">No heads yet.</li>"
    winner_line = (
        f"Latest note: <code>{_escaped(winner['id'][:16])}</code>"
        if winner is not None
        else "No note has won yet."
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_escaped(settings.peer_name)} - mesh console</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  background: #0e1116; color: #d7dde5; }}
main {{ max-width: 960px; margin: 0 auto; padding: 2rem 1rem 4rem; }}
h1, h2, h3 {{ font-weight: 600; }}
h1 {{ font-size: 1.5rem; margin: 0 0 .25rem; }}
.sub {{ color: #8b98a8; margin: 0 0 2rem; font-size: .85rem; }}
.grid {{ display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }}
.panel {{ background: #161b23; border: 1px solid #232b36; border-radius: 10px; padding: 1rem 1.1rem; }}
.panel h2 {{ font-size: .8rem; letter-spacing: .08em; text-transform: uppercase; color: #8b98a8; margin: 0 0 .75rem; }}
.stat {{ font-size: 1.4rem; }}
table {{ width: 100%; border-collapse: collapse; font-size: .85rem; }}
th, td {{ text-align: left; padding: .35rem .25rem; border-bottom: 1px solid #232b36; }}
th {{ color: #8b98a8; font-weight: 500; }}
form {{ display: grid; gap: .6rem; margin-top: .5rem; }}
input, textarea {{ background: #0e1116; color: #d7dde5; border: 1px solid #2c3644;
  border-radius: 6px; padding: .55rem .65rem; font: inherit; }}
button {{ background: #2f6feb; color: white; border: 0; border-radius: 6px;
  padding: .55rem .9rem; font: inherit; cursor: pointer; }}
button:hover {{ background: #3b7cf5; }}
.note {{ border: 1px solid #232b36; border-radius: 8px; padding: .75rem .9rem; margin: .6rem 0; }}
.note h3 {{ margin: 0 0 .35rem; font-size: .95rem; }}
.note p {{ margin: 0 0 .5rem; white-space: normal; color: #c3ccd8; }}
.note footer {{ display: flex; justify-content: space-between; color: #758395; font-size: .75rem; }}
ul.heads {{ list-style: none; padding: 0; margin: 0; }}
ul.heads li {{ display: flex; justify-content: space-between; padding: .3rem 0; font-size: .85rem; }}
code {{ color: #9ecbff; }}
.empty {{ color: #758395; }}
a {{ color: #9ecbff; }}
</style>
</head>
<body>
<main>
<h1>{_escaped(settings.peer_name)}</h1>
<p class="sub">offline-first mesh console &middot; protocol {_escaped(settings.protocol)} &middot;
mDNS {'on' if settings.mdns else 'off'} &middot; listening on {_escaped(settings.host)}:{_escaped(settings.port)}</p>
<section class="grid">
  <div class="panel"><h2>Mesh</h2><p class="stat">{store.node_count()} nodes</p>
    <p class="sub" style="margin:0">{_escaped(len(heads))} heads &middot; identity <code>{_escaped(identity.public_hex[:16])}</code></p></div>
  <div class="panel"><h2>Peers</h2><p class="stat">{len(peers)} known</p>
    <p class="sub" style="margin:0">Set MESH_MDNS=0 to run without discovery.</p></div>
  <div class="panel"><h2>Last sync</h2><p class="sub" style="margin:0">{sync_summary}</p></div>
</section>
<section class="panel" style="margin-top:1rem">
  <h2>Sync status</h2>
  <p class="sub" style="margin:0">{winner_line}</p>
</section>
<section class="panel" style="margin-top:1rem">
  <h2>Peers</h2>
  <table>
    <thead><tr><th>Name</th><th>Address</th><th>Peer id</th><th>Sent / received</th></tr></thead>
    <tbody>{peer_rows}</tbody>
  </table>
</section>
<section class="panel" style="margin-top:1rem">
  <h2>Compose</h2>
  <form method="post" action="/notes">
    <input name="title" maxlength="{MAX_TITLE}" placeholder="Note title" autocomplete="off">
    <textarea name="body" rows="4" maxlength="{MAX_BODY}" placeholder="Write into the mesh"></textarea>
    <button type="submit">Append signed note</button>
  </form>
</section>
<section class="panel" style="margin-top:1rem">
  <h2>Notes</h2>
  {note_rows}
</section>
<section class="panel" style="margin-top:1rem">
  <h2>DAG heads</h2>
  <ul class="heads">{head_rows}</ul>
</section>
</main>
</body>
</html>"""


async def _read_form(request: Request) -> dict[str, str]:
    body = await request.body()
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="form body must be UTF-8") from exc
    parsed = urllib.parse.parse_qs(text, keep_blank_values=True, max_num_fields=20)
    return {key: values[-1] for key, values in parsed.items()}


def create_app(
    store: MerkleStore | None = None,
    identity: Identity | None = None,
    settings: Settings | None = None,
) -> FastAPI:
    """Build the ASGI application; arguments override environment defaults."""

    runtime = settings or load_settings()
    if store is None:
        runtime.ensure_dirs()
        store = MerkleStore(runtime.db_path)
    if identity is None:
        runtime.ensure_dirs()
        identity = ensure_identity(runtime.identity_path)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        """Start the LAN peer listener next to the HTTP console.

        The TCP sync protocol is the part of "mesh" that makes peers converge, so the shipped
        service has to serve it; previously only the tests started it, which made the documented
        `mesh sync --port` flow fail with a protocol error against the console port.
        """
        server = None
        port = 0
        advertiser = None
        if runtime.lan_enabled:
            server, port = await start_peer_server(
                store,
                identity,
                runtime.lan_host,
                runtime.lan_port,
                idle_timeout=runtime.idle_timeout,
            )
            bound_ipv4 = next(
                (sock.getsockname() for sock in server.sockets if sock.family == socket.AF_INET),
                None,
            )
            if runtime.mdns and bound_ipv4:
                address, port = bound_ipv4
                try:
                    advertiser = PeerAdvertiser(
                        runtime.peer_name,
                        port,
                        peer_id=identity.public_hex[-16:],
                        service_type=runtime.service_type,
                        address=local_ip() if address == "0.0.0.0" else address,
                    )
                    advertiser.start()
                    LOGGER.info("advertising %s on port %d", runtime.service_type, port)
                except LanUnavailable as exc:
                    LOGGER.warning("mDNS advertising unavailable: %s", exc)
            LOGGER.info("peer listener on %s:%d", runtime.lan_host, port)
        application.state.peer_port = port
        application.state.peer_server = server
        application.state.advertiser = advertiser
        try:
            yield
        finally:
            if advertiser is not None:
                advertiser.stop()
            if server is not None:
                server.close()
                await server.wait_closed()

    app = FastAPI(
        title="gossip-sneakernet-sync",
        version="0.1.0",
        description="Offline-first mesh notebook with a signed Merkle-DAG.",
        lifespan=lifespan,
    )
    registry = PeerRegistry()
    app.state.store = store
    app.state.identity = identity
    app.state.settings = runtime
    app.state.registry = registry
    app.state.last_sync = None
    app.state.started_at = time.time()

    def append_note(title: str, body: str) -> dict[str, Any]:
        payload = _note_payload(title, body)
        refs = store.head_ids()
        node = build_node("note", payload, refs, identity)
        store.put(node)
        return node

    def build_status() -> dict[str, Any]:
        heads = store.heads()
        return {
            "peer_name": runtime.peer_name,
            "peer_id": identity.public_hex,
            "nodes": store.node_count(),
            "heads": heads,
            "mdns": runtime.mdns,
            "last_sync": app.state.last_sync,
            "peers": len(registry.peers()),
            "protocol": runtime.protocol,
        }

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(
            _render_page(runtime, identity, store, registry, app.state.last_sync)
        )

    @app.post("/notes")
    async def append_note_form(request: Request) -> RedirectResponse:
        values = await _read_form(request)
        try:
            append_note(values.get("title", ""), values.get("body", ""))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return RedirectResponse(url="/", status_code=303)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "0.1.0",
            "peer_name": runtime.peer_name,
            "nodes": store.node_count(),
            "heads": len(store.heads()),
            "mdns": runtime.mdns,
            "peer_port": getattr(app.state, "peer_port", 0),
            "peer_host": runtime.lan_host,
            "uptime": round(time.time() - app.state.started_at, 3),
        }

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        return build_status()

    @app.get("/api/notes")
    def list_notes() -> dict[str, Any]:
        notes = message_order(
            [node for node in store.walk() if node["type"] == "note"]
        )
        winner = latest_node(notes)
        return {
            "notes": [
                {
                    "id": node["id"],
                    "ts": node["ts"],
                    "title": node["payload"].get("title", ""),
                    "body": node["payload"].get("body", ""),
                    "refs": node["refs"],
                }
                for node in notes
            ],
            "winner": None if winner is None else winner["id"],
        }

    @app.post("/api/notes")
    async def append_note_json(request: Request) -> dict[str, Any]:
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="body must be JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")
        try:
            node = append_note(str(payload.get("title", "")), str(payload.get("body", "")))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"id": node["id"], "ts": node["ts"], "refs": node["refs"]}

    @app.get("/api/dag")
    def dag() -> dict[str, Any]:
        nodes = [
            {
                "id": node["id"],
                "type": node["type"],
                "ts": node["ts"],
                "author": node["author"],
                "refs": node["refs"],
            }
            for node in store.walk()
        ]
        return {"nodes": nodes, "heads": store.heads(), "count": len(nodes)}

    @app.get("/api/peers")
    def list_peers() -> dict[str, Any]:
        return {"peers": registry.peers()}

    @app.post("/api/peers")
    async def add_peer(request: Request) -> dict[str, Any]:
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="body must be JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")
        try:
            record = registry.register(
                str(payload.get("name", "")),
                str(payload.get("host", "")),
                int(payload.get("port", 0)),
                peer_id=str(payload.get("peer_id", "")),
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return record.as_dict()

    @app.delete("/api/peers/{name}")
    def drop_peer(name: str) -> dict[str, Any]:
        if not registry.remove(name):
            raise HTTPException(status_code=404, detail="peer not found")
        return {"removed": name}

    @app.post("/api/sync")
    async def sync_peer(request: Request) -> dict[str, Any]:
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="body must be JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")
        host = str(payload.get("host", "127.0.0.1"))
        try:
            port = int(payload.get("port", runtime.port))
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="port must be an integer") from exc
        name = str(payload.get("name", "") or host)
        try:
            result = await sync_with_peer(host, port, store, identity=identity)
        except Exception as exc:
            app.state.last_sync = {
                "peer": f"{host}:{port}",
                "error": str(exc),
                "at": time.time(),
            }
            raise HTTPException(status_code=502, detail=f"sync failed: {exc}") from exc
        result = dict(result)
        result["at"] = time.time()
        app.state.last_sync = result
        registry.record_sync(name, host, port, result)
        return result

    if WEB_DIST.is_dir():
        from fastapi.staticfiles import StaticFiles

        app.mount("/app", StaticFiles(directory=WEB_DIST, html=True), name="pwa")

    @app.post("/api/qr/encode")
    async def qr_encode(request: Request) -> dict[str, Any]:
        """Turn a payload into fountain-coded QR frames for the browser transmitter."""
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="body must be valid JSON") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=422, detail="body must be a JSON object")
        raw = body.get("payload_b64")
        if not isinstance(raw, str) or not raw:
            raise HTTPException(status_code=422, detail="payload_b64 must be a non-empty string")
        try:
            payload = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=422, detail="payload_b64 is not valid base64") from exc
        if len(payload) > 256 * 1024:
            raise HTTPException(status_code=413, detail="payload exceeds the 256 KiB QR ceiling")
        block_size = body.get("block_size", runtime.qr_block_size)
        overhead = body.get("overhead", runtime.qr_overhead)
        if type(block_size) is not int or not 16 <= block_size <= 1024:
            raise HTTPException(status_code=422, detail="block_size must be within [16, 1024]")
        if type(overhead) not in (int, float) or not 1.05 <= overhead <= 4.0:
            raise HTTPException(status_code=422, detail="overhead must be within [1.05, 4.0]")
        session_id = os.urandom(8)
        frames = encode_frames(
            payload, block_size=block_size, overhead=overhead, session_id=session_id
        )
        return {
            "frames": frames,
            "session_id": session_id.hex(),
            "bytes": len(payload),
            "fps": runtime.qr_fps,
        }

    @app.post("/api/qr/decode")
    async def qr_decode(request: Request) -> dict[str, Any]:
        """Decode frames collected by the browser camera into the original bytes."""
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="body must be valid JSON") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=422, detail="body must be a JSON object")
        frames = body.get("frames")
        if not isinstance(frames, list) or not frames:
            raise HTTPException(status_code=422, detail="frames must be a non-empty list")
        if len(frames) > MAX_QR_FRAMES:
            raise HTTPException(status_code=413, detail="too many frames in one request")
        texts = [frame for frame in frames if isinstance(frame, str)]
        if not texts:
            raise HTTPException(status_code=422, detail="frames must contain strings")
        try:
            payload = decode_frames(texts)
        except Exception as exc:  # noqa: BLE001 - every decoder failure is a client error
            raise HTTPException(status_code=422, detail=f"frames could not be decoded: {exc}") from exc
        return {"payload_b64": base64.b64encode(payload).decode("ascii"), "bytes": len(payload)}

    @app.post("/api/bundle/export")
    async def bundle_export(request: Request) -> dict[str, Any]:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")
        passphrase = str(payload.get("passphrase", "") or runtime.passphrase)
        if not passphrase:
            raise HTTPException(status_code=422, detail="a passphrase is required")
        runtime.ensure_dirs()
        target = Path(runtime.bundle_dir) / f"mesh-{int(time.time())}.sneakernet"
        try:
            result = export_bundle(store, target, passphrase)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return result

    @app.post("/api/bundle/import")
    async def bundle_import(request: Request) -> dict[str, Any]:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")
        path = Path(str(payload.get("path", ""))).expanduser()
        passphrase = str(payload.get("passphrase", "") or runtime.passphrase)
        if not path.is_file():
            raise HTTPException(status_code=422, detail="bundle path does not exist")
        try:
            return import_bundle(path, store, passphrase)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.websocket("/ws/peer")
    async def peer_channel(websocket: WebSocket) -> None:
        await websocket.accept()
        session = SyncSession(store)
        try:
            hello = await websocket.receive_json()
            if not isinstance(hello, dict) or hello.get("type") != "hello":
                await websocket.send_json(
                    {"type": "error", "code": "expected_hello", "detail": "first message must be hello"}
                )
                await websocket.close(code=1002)
                return
            heads = hello.get("heads", [])
            if not isinstance(heads, list):
                await websocket.send_json(
                    {"type": "error", "code": "bad_hello", "detail": "heads must be a list"}
                )
                await websocket.close(code=1002)
                return
            ack = session.hello()
            ack["type"] = "hello_ack"
            await websocket.send_json(ack)
            frontier = hello.get("frontier")
            if frontier is not None and (
                not isinstance(frontier, dict)
                or any(
                    not isinstance(key, str)
                    or not isinstance(value, list)
                    or any(not isinstance(item, str) for item in value)
                    for key, value in frontier.items()
                )
            ):
                await websocket.send_json(
                    {"type": "error", "code": "bad_hello", "detail": "frontier must map ids to id lists"}
                )
                await websocket.close(code=1002)
                return
            offered = session.diff(heads, hello.get("heights"), frontier)
            for offset in range(0, len(offered), session.batch_size):
                await websocket.send_json(
                    {"type": "nodes", "nodes": offered[offset : offset + session.batch_size]}
                )
            await websocket.send_json({"type": "done", "nodes": len(offered)})
            incoming: list[dict[str, Any]] = []
            while True:
                message = await websocket.receive_json()
                kind = message.get("type") if isinstance(message, dict) else None
                if kind == "nodes" and isinstance(message.get("nodes"), list):
                    incoming.extend(message["nodes"])
                    if len(incoming) > MAX_INBOUND_NODES:
                        await websocket.send_json(
                            {"type": "error", "code": "too_many_nodes", "detail": "batch too large"}
                        )
                        await websocket.close(code=1009)
                        return
                elif kind == "done":
                    break
                else:
                    await websocket.send_json(
                        {"type": "error", "code": "unexpected_message",
                         "detail": f"unexpected message type {kind!r}"}
                    )
                    await websocket.close(code=1002)
                    return
            applied = session.apply(incoming)
            await websocket.send_json({"type": "done", "applied": len(applied)})
        except WebSocketDisconnect:
            return
        except (ValueError, TypeError) as exc:
            with suppress(Exception):
                await websocket.send_json(
                    {"type": "error", "code": "protocol_error", "detail": str(exc)[:300]}
                )
        finally:
            with suppress(Exception):
                await websocket.close()

    return app
