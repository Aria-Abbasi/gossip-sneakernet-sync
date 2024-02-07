"""LAN peer discovery over mDNS plus a length-prefixed TCP sync protocol.

`zeroconf` is imported defensively: the package is optional, and every code
path used by the tests (frame codecs, the async peer server and
`sync_with_peer`) works with discovery disabled.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import struct
import threading
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

from ..crypto.identity import Identity
from ..dag.canonical import canonical_bytes
from ..dag.merkle_store import MerkleStore, SyncSession

try:  # pragma: no cover - exercised only when zeroconf is installed
    from zeroconf import ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf
except Exception:  # pragma: no cover - optional dependency or platform issue
    ServiceBrowser = None  # type: ignore[assignment]
    ServiceInfo = None  # type: ignore[assignment]
    ServiceListener = object  # type: ignore[assignment,misc]
    Zeroconf = None  # type: ignore[assignment]

__all__ = [
    "MAX_FRAME_BYTES",
    "ZEROCONF_AVAILABLE",
    "LanUnavailable",
    "Peer",
    "PeerAdvertiser",
    "PeerBrowser",
    "PeerServer",
    "ProtocolError",
    "decode_frame",
    "encode_frame",
    "read_frame",
    "start_peer_server",
    "sync_with_peer",
    "write_frame",
]

LOGGER = logging.getLogger(__name__)
MAX_FRAME_BYTES = 1_048_576
IDLE_TIMEOUT = 10.0
MESSAGE_TYPES = frozenset({"hello", "hello_ack", "want", "nodes", "done", "error"})
MAX_INBOUND_NODES = 50_000


class LanUnavailable(RuntimeError):
    """Raised when mDNS discovery is requested without a usable zeroconf."""


class ProtocolError(RuntimeError):
    """Raised for malformed, oversized or unexpected protocol frames."""


ZEROCONF_AVAILABLE = Zeroconf is not None


def _safe_label(value: str, fallback: str = "mesh-node") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9-]", "-", value).strip("-")
    return cleaned[:40] or fallback


def local_ip() -> str:
    """Best-effort primary IPv4 address without sending traffic."""

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


@dataclass(frozen=True)
class Peer:
    """A discovered or manually registered mesh peer."""

    name: str
    host: str
    port: int
    txt: dict[str, str] = field(default_factory=dict)
    peer_id: str = ""

    @property
    def protocol(self) -> str:
        return self.txt.get("proto", "")

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "peer_id": self.peer_id or self.txt.get("id", ""),
            "protocol": self.protocol,
            "version": self.txt.get("ver", ""),
        }


class PeerAdvertiser:
    """Advertise `_mesh._tcp.local.` with peer id, version and protocol."""

    def __init__(
        self,
        name: str,
        port: int,
        *,
        peer_id: str,
        version: str = "1",
        protocol: str = "mesh/1",
        service_type: str = "_mesh._tcp.local.",
        address: str | None = None,
    ) -> None:
        if not 1 <= int(port) <= 65535:
            raise ValueError("port must be between 1 and 65535")
        self.name = _safe_label(name)
        self.port = int(port)
        self.peer_id = peer_id
        self.version = version
        self.protocol = protocol
        self.service_type = service_type
        self.address = address or local_ip()
        self._zeroconf: Any = None
        self._info: Any = None

    @property
    def txt(self) -> dict[str, str]:
        return {"id": self.peer_id, "ver": self.version, "proto": self.protocol}

    def start(self) -> PeerAdvertiser:
        if not ZEROCONF_AVAILABLE:
            raise LanUnavailable(
                "zeroconf is not available; install the lan extra or run with MESH_MDNS=0"
            )
        try:
            info = ServiceInfo(
                self.service_type,
                f"{self.name}.{self.service_type}",
                addresses=[socket.inet_aton(self.address)],
                port=self.port,
                properties=self.txt,
                server=f"{self.name}.local.",
            )
        except (OSError, ValueError) as exc:
            raise LanUnavailable(f"cannot build mDNS service info: {exc}") from exc
        self._zeroconf = Zeroconf()
        self._zeroconf.register_service(info)
        self._info = info
        LOGGER.info("advertising %s on port %s", self.name, self.port)
        return self

    def stop(self) -> None:
        if self._zeroconf is not None and self._info is not None:
            with suppress(Exception):
                self._zeroconf.unregister_service(self._info)
        if self._zeroconf is not None:
            with suppress(Exception):
                self._zeroconf.close()
        self._zeroconf = None
        self._info = None

    def __enter__(self) -> PeerAdvertiser:
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()


class PeerBrowser(ServiceListener if ZEROCONF_AVAILABLE else object):  # type: ignore[misc]
    """Collect mesh peers from mDNS, de-duplicated by service instance name."""

    def __init__(self, service_type: str = "_mesh._tcp.local.") -> None:
        self.service_type = service_type
        self._peers: dict[str, Peer] = {}
        self._lock = threading.Lock()
        self._zeroconf: Any = None
        self._browser: Any = None

    def start(self) -> PeerBrowser:
        if not ZEROCONF_AVAILABLE:
            raise LanUnavailable(
                "zeroconf is not available; install the lan extra or run with MESH_MDNS=0"
            )
        self._zeroconf = Zeroconf()
        self._browser = ServiceBrowser(self._zeroconf, self.service_type, self)
        return self

    def stop(self) -> None:
        if self._browser is not None:
            with suppress(Exception):
                self._browser.cancel()
        if self._zeroconf is not None:
            with suppress(Exception):
                self._zeroconf.close()
        self._browser = None
        self._zeroconf = None

    def peers(self) -> list[Peer]:
        with self._lock:
            return sorted(self._peers.values(), key=lambda peer: (peer.name, peer.host))

    def _remember(self, info: Any) -> None:
        try:
            addresses = info.parsed_addresses()
        except Exception:  # noqa: BLE001 - an optional dependency may fail in any way
            addresses = []
        hosts = [address for address in addresses if ":" not in address] or addresses
        if not hosts:
            return
        name = str(info.name).split(".")[0]
        properties = {}
        for key, value in (info.properties or {}).items():
            if isinstance(key, bytes):
                key = key.decode("utf-8", "replace")
            if isinstance(value, bytes):
                value = value.decode("utf-8", "replace")
            properties[str(key)] = "" if value is None else str(value)
        peer = Peer(
            name=name,
            host=hosts[0],
            port=int(info.port or 0),
            txt=properties,
            peer_id=properties.get("id", ""),
        )
        with self._lock:
            self._peers[name] = peer

    # ServiceListener API
    def add_service(self, zc: Any, type_: str, name: str) -> None:
        with suppress(Exception):
            info = zc.get_service_info(type_, name, timeout=2000)
            if info is not None:
                self._remember(info)

    def update_service(self, zc: Any, type_: str, name: str) -> None:
        self.add_service(zc, type_, name)

    def remove_service(self, zc: Any, type_: str, name: str) -> None:
        short = str(name).split(".")[0]
        with self._lock:
            self._peers.pop(short, None)


# --------------------------------------------------------------------- framing
def encode_frame(message: Mapping[str, Any]) -> bytes:
    """Canonical JSON body prefixed with a 4-byte big-endian length."""

    if not isinstance(message, Mapping):
        raise ProtocolError("protocol message must be an object")
    kind = message.get("type")
    if kind not in MESSAGE_TYPES:
        raise ProtocolError(f"unknown message type: {kind!r}")
    payload = canonical_bytes(dict(message))
    if not payload:
        raise ProtocolError("protocol message is empty")
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("protocol message exceeds the 1 MiB frame limit")
    return struct.pack(">I", len(payload)) + payload


def decode_frame(payload: bytes) -> dict[str, Any]:
    """Parse and validate a frame body."""

    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise ProtocolError("frame payload must be bytes")
    payload = bytes(payload)
    if not payload:
        raise ProtocolError("frame payload is empty")
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("frame exceeds the 1 MiB limit")
    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"frame is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(message, dict):
        raise ProtocolError("frame must decode to an object")
    kind = message.get("type")
    if kind not in MESSAGE_TYPES:
        raise ProtocolError(f"unknown message type: {kind!r}")
    return message


async def read_frame(
    reader: asyncio.StreamReader, *, timeout: float = IDLE_TIMEOUT
) -> dict[str, Any]:
    """Read exactly one frame, timing out on an idle peer."""

    if timeout <= 0:
        raise ProtocolError("timeout must be positive")
    try:
        header = await asyncio.wait_for(reader.readexactly(4), timeout)
    except TimeoutError as exc:
        raise ProtocolError("timed out waiting for a frame") from exc
    except asyncio.IncompleteReadError as exc:
        raise ProtocolError("peer closed before sending a frame header") from exc
    (length,) = struct.unpack(">I", header)
    if length == 0:
        raise ProtocolError("peer sent an empty frame")
    if length > MAX_FRAME_BYTES:
        raise ProtocolError("peer announced a frame larger than 1 MiB")
    try:
        payload = await asyncio.wait_for(reader.readexactly(length), timeout)
    except TimeoutError as exc:
        raise ProtocolError("timed out waiting for a frame body") from exc
    except asyncio.IncompleteReadError as exc:
        raise ProtocolError("peer closed mid-frame") from exc
    return decode_frame(payload)


async def write_frame(writer: asyncio.StreamWriter, message: Mapping[str, Any]) -> None:
    if writer.is_closing():
        raise ProtocolError("connection is already closed")
    writer.write(encode_frame(message))
    await writer.drain()


def _chunks(items: Sequence[dict[str, Any]], size: int) -> Iterable[list[dict[str, Any]]]:
    for offset in range(0, len(items), max(1, size)):
        yield list(items[offset : offset + max(1, size)])


async def _send_outgoing(
    writer: asyncio.StreamWriter,
    session: SyncSession,
    peer_heads: Sequence[str],
    peer_heights: Mapping[str, int] | None,
    peer_frontier: Mapping[str, Sequence[str]] | None,
    batch_size: int,
) -> int:
    """Stream this side's missing nodes and terminate with a done frame.

    Runs as a task alongside the read loop so two large DAGs can exchange
    simultaneously without filling both socket buffers and deadlocking.
    """

    sent = 0
    for batch in session.diff_batches(peer_heads, peer_heights, peer_frontier):
        await write_frame(writer, {"type": "nodes", "nodes": batch})
        sent += len(batch)
    await write_frame(writer, {"type": "done", "nodes": sent})
    return sent


class PeerServer:
    """Accept one peer connection and exchange missing DAG nodes."""

    def __init__(
        self,
        store: MerkleStore,
        identity: Identity,
        *,
        batch_size: int = 200,
        idle_timeout: float = IDLE_TIMEOUT,
    ) -> None:
        self.store = store
        self.identity = identity
        self.batch_size = max(1, min(int(batch_size), 200))
        self.idle_timeout = idle_timeout

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        session = SyncSession(self.store, batch_size=self.batch_size)
        sender: asyncio.Task[int] | None = None
        try:
            hello = await read_frame(reader, timeout=self.idle_timeout)
            if hello.get("type") != "hello":
                await self._send_error(writer, "expected_hello", "first frame must be hello")
                return
            peer_heads = hello.get("heads", [])
            if not isinstance(peer_heads, list):
                await self._send_error(writer, "bad_hello", "heads must be a list")
                return
            ack = session.hello()
            ack["type"] = "hello_ack"
            await write_frame(writer, ack)
            sender = asyncio.create_task(
                _send_outgoing(
                    writer,
                    session,
                    peer_heads,
                    hello.get("heights"),
                    hello.get("frontier"),
                    self.batch_size,
                )
            )
            incoming: list[dict[str, Any]] = []
            while True:
                message = await read_frame(reader, timeout=self.idle_timeout)
                kind = message.get("type")
                if kind == "nodes":
                    batch = message.get("nodes")
                    if not isinstance(batch, list):
                        await self._send_error(writer, "bad_nodes", "nodes must be a list")
                        return
                    incoming.extend(batch)
                    if len(incoming) > MAX_INBOUND_NODES:
                        # A peer controls how many nodes it streams, so the ceiling has to be on the
                        # accumulated set rather than on a single frame.
                        await self._send_error(writer, "too_many_nodes", "batch too large")
                        return
                elif kind == "want":
                    await self._send_requested(writer, message.get("ids", []))
                elif kind == "done":
                    break
                else:
                    await self._send_error(
                        writer, "unexpected_message", f"unexpected message type {kind!r}"
                    )
                    return
            applied = session.apply(incoming)
            sent = await sender
            await write_frame(writer, {"type": "done", "applied": len(applied)})
            LOGGER.info("peer session sent=%s applied=%s", sent, len(applied))
        except ProtocolError as exc:
            LOGGER.warning("peer protocol error: %s", exc)
            with suppress(Exception):
                await self._send_error(writer, "protocol_error", str(exc))
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            LOGGER.warning("peer connection dropped")
        finally:
            if sender is not None:
                if not sender.done():
                    sender.cancel()
                with suppress(Exception):
                    await sender
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()

    async def _send_requested(
        self, writer: asyncio.StreamWriter, ids: Any
    ) -> None:
        if not isinstance(ids, list) or not all(isinstance(item, str) for item in ids):
            await self._send_error(writer, "bad_want", "ids must be a list of strings")
            return
        nodes: dict[str, dict[str, Any]] = {}
        for node_id_value in ids[: self.batch_size]:
            for node in self.store.walk([node_id_value]):
                nodes[node["id"]] = node
        for batch in _chunks(list(nodes.values()), self.batch_size):
            await write_frame(writer, {"type": "nodes", "nodes": batch})

    async def _send_error(
        self, writer: asyncio.StreamWriter, code: str, detail: str
    ) -> None:
        with suppress(Exception):
            await write_frame(writer, {"type": "error", "code": code, "detail": detail[:500]})


async def start_peer_server(
    store: MerkleStore,
    identity: Identity,
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    batch_size: int = 200,
    idle_timeout: float = IDLE_TIMEOUT,
) -> tuple[asyncio.AbstractServer, int]:
    """Start the TCP sync server and return it with its bound port."""

    server = await asyncio.start_server(
        PeerServer(
            store,
            identity,
            batch_size=batch_size,
            idle_timeout=idle_timeout,
        ).handle,
        host,
        port,
    )
    sockets = server.sockets or []
    if not sockets:
        raise ProtocolError("server failed to bind a socket")
    bound_port = int(sockets[0].getsockname()[1])
    return server, bound_port


async def sync_with_peer(
    host: str,
    port: int,
    store: MerkleStore,
    *,
    identity: Identity | None = None,
    batch_size: int = 200,
    timeout: float = IDLE_TIMEOUT,
) -> dict[str, Any]:
    """Run one full exchange against a peer and return transfer statistics."""

    if not 1 <= int(port) <= 65535:
        raise ProtocolError("port must be between 1 and 65535")
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, int(port)), timeout
        )
    except (TimeoutError, OSError) as exc:
        raise ProtocolError(f"cannot connect to {host}:{port}: {exc}") from exc
    session = SyncSession(store, batch_size=batch_size)
    sender: asyncio.Task[int] | None = None
    sent = 0
    received = 0
    try:
        await write_frame(writer, session.hello())
        ack = await read_frame(reader, timeout=timeout)
        if ack.get("type") == "error":
            raise ProtocolError(str(ack.get("detail", "peer rejected the session")))
        if ack.get("type") != "hello_ack":
            raise ProtocolError(f"expected hello_ack, received {ack.get('type')!r}")
        peer_heads = ack.get("heads", [])
        if not isinstance(peer_heads, list):
            raise ProtocolError("peer hello_ack contains invalid heads")
        sender = asyncio.create_task(
            _send_outgoing(
                writer,
                session,
                peer_heads,
                ack.get("heights"),
                ack.get("frontier"),
                session.batch_size,
            )
        )
        incoming: list[dict[str, Any]] = []
        while True:
            message = await read_frame(reader, timeout=timeout)
            kind = message.get("type")
            if kind == "nodes":
                batch = message.get("nodes")
                if not isinstance(batch, list):
                    raise ProtocolError("peer sent a malformed nodes frame")
                incoming.extend(batch)
            elif kind == "error":
                raise ProtocolError(str(message.get("detail", "peer reported an error")))
            elif kind == "want":
                ids = message.get("ids", [])
                if isinstance(ids, list):
                    wanted: dict[str, dict[str, Any]] = {}
                    for node_id_value in ids[:batch_size]:
                        if not isinstance(node_id_value, str):
                            continue
                        for node in store.walk([node_id_value]):
                            wanted[node["id"]] = node
                    for batch in _chunks(list(wanted.values()), batch_size):
                        await write_frame(writer, {"type": "nodes", "nodes": batch})
            elif kind == "done":
                break
            else:
                raise ProtocolError(f"unexpected message type {kind!r}")
        applied = session.apply(incoming)
        received = len(applied)
        sent = await sender
        with suppress(ConnectionError, ProtocolError):
            await write_frame(writer, {"type": "done", "applied": received})
        return {
            "peer": f"{host}:{int(port)}",
            "sent": sent,
            "received": received,
            "rounds": 1,
            "heads": session.store.head_ids(),
        }
    finally:
        if sender is not None:
            if not sender.done():
                sender.cancel()
            with suppress(Exception):
                await sender
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()
