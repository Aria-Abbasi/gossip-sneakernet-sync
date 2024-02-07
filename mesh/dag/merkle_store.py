"""SQLite-backed content-addressed Merkle-DAG store, merge policy and sync.

Nodes are immutable, signed and addressed by the blake2b-256 digest of their
canonical body. The store keeps a materialised `heads` set so peers can
reconcile by exchanging head ids instead of whole histories.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from ..crypto.identity import Identity, IdentityError, SignatureError, verify_node
from .canonical import (
    CanonicalError,
    canonical_bytes,
    canonical_json,
    node_id,
    validate_node_shape,
)

__all__ = [
    "InvalidNodeError",
    "MerkleStore",
    "MissingParentError",
    "StoreError",
    "SyncSession",
    "UnknownNodeError",
    "build_node",
    "file_winner",
    "latest_node",
    "message_order",
    "sync_sessions",
]

NODE_SQL = (
    "SELECT id, type, payload_json, refs_json, author, ts, sig, height "
    "FROM nodes WHERE id = ?"
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    refs_json TEXT NOT NULL,
    author TEXT NOT NULL,
    ts INTEGER NOT NULL,
    sig TEXT NOT NULL,
    height INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nodes_height_idx ON nodes(height);
CREATE INDEX IF NOT EXISTS nodes_type_idx ON nodes(type);
CREATE TABLE IF NOT EXISTS heads (
    id TEXT PRIMARY KEY,
    height INTEGER NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS heads_height_idx ON heads(height);
"""


class StoreError(RuntimeError):
    """Base class for storage failures."""


class InvalidNodeError(StoreError, ValueError):
    """Raised when a node is malformed, mis-addressed or badly signed."""


class MissingParentError(StoreError, ValueError):
    """Raised when a node references a parent that is not available."""


class UnknownNodeError(StoreError, KeyError):
    """Raised when a lookup names a node that is not in the store."""


def build_node(
    node_type: str,
    payload: Mapping[str, Any],
    refs: Iterable[str],
    identity: Identity,
    *,
    ts: int | None = None,
) -> dict[str, Any]:
    """Build, address and sign a node.

    The id covers the canonical body but not the signature, so independent
    implementations derive the same address for the same content.
    """

    if node_type not in {"note", "message", "file", "merge"}:
        raise InvalidNodeError(f"unknown node type: {node_type!r}")
    if not isinstance(identity, Identity):
        raise InvalidNodeError("identity must be an Identity instance")
    timestamp = int(time.time() * 1000) if ts is None else int(ts)
    body: dict[str, Any] = {
        "v": 1,
        "type": node_type,
        "payload": dict(payload),
        "refs": list(refs),
        "author": identity.public_hex,
        "ts": timestamp,
    }
    validate_node_shape(body)
    body["id"] = node_id(body)
    body["sig"] = identity.sign_node(body)
    return body


def _row_to_node(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "v": 1,
        "type": row["type"],
        "payload": json.loads(row["payload_json"]),
        "refs": json.loads(row["refs_json"]),
        "author": row["author"],
        "ts": int(row["ts"]),
        "id": row["id"],
        "sig": row["sig"],
    }


class MerkleStore:
    """Append-only DAG over SQLite, safe for concurrent HTTP handlers."""

    BATCH_SIZE = 200

    def __init__(self, path: str | Path = ":memory:", *, verify: bool = True) -> None:
        raw_path = str(path)
        self.verify = bool(verify)
        if raw_path == ":memory:":
            self.path = ":memory:"
        else:
            self.path = str(Path(raw_path).expanduser())
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        with self._conn:
            self._conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------ basics
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> MerkleStore:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _normalise(self, node: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(node, Mapping):
            raise InvalidNodeError("node must be a mapping")
        candidate = dict(node)
        try:
            computed = validate_node_shape(candidate)
            if self.verify:
                verify_node(candidate)
        except (CanonicalError, IdentityError, SignatureError) as exc:
            raise InvalidNodeError(str(exc)) from exc
        payload_json = canonical_json(candidate["payload"])
        return {
            "v": 1,
            "type": candidate["type"],
            "payload": json.loads(payload_json),
            "payload_json": payload_json,
            "refs": list(candidate["refs"]),
            "refs_json": canonical_json(list(candidate["refs"])),
            "author": candidate["author"],
            "ts": int(candidate["ts"]),
            "id": computed,
            "sig": candidate["sig"],
        }

    def _height_of(self, node_id_value: str) -> int | None:
        row = self._conn.execute(
            "SELECT height FROM nodes WHERE id = ?", (node_id_value,)
        ).fetchone()
        return None if row is None else int(row["height"])

    def contains(self, node_id_value: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM nodes WHERE id = ?", (node_id_value,)
            ).fetchone()
        return row is not None

    def node_count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM nodes").fetchone()
        return int(row["n"])

    def __len__(self) -> int:
        return self.node_count()

    # ------------------------------------------------------------------ writes
    def _insert_with_height(
        self, node: Mapping[str, Any], height: int, *, conn: sqlite3.Connection | None = None
    ) -> bool:
        connection = self._conn if conn is None else conn
        exists = connection.execute(
            "SELECT 1 FROM nodes WHERE id = ?", (node["id"],)
        ).fetchone()
        if exists is not None:
            return False
        connection.execute(
            "INSERT INTO nodes (id, type, payload_json, refs_json, author, ts, sig, height)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                node["id"],
                node["type"],
                node["payload_json"],
                node["refs_json"],
                node["author"],
                node["ts"],
                node["sig"],
                height,
            ),
        )
        refs = list(node["refs"])
        if refs:
            marks = ",".join("?" for _ in refs)
            connection.execute(f"DELETE FROM heads WHERE id IN ({marks})", refs)
        connection.execute(
            "INSERT OR REPLACE INTO heads (id, height, updated_at) VALUES (?, ?, ?)",
            (node["id"], height, time.time()),
        )
        return True

    def _insert(self, node: Mapping[str, Any]) -> bool:
        heights: list[int] = []
        for ref in node["refs"]:
            row = self._conn.execute(
                "SELECT height FROM nodes WHERE id = ?", (ref,)
            ).fetchone()
            if row is None:
                raise MissingParentError(
                    f"node {node['id']} references missing parent {ref}"
                )
            heights.append(int(row["height"]))
        height = max(heights) + 1 if heights else 0
        return self._insert_with_height(node, height)

    def put(self, node: Mapping[str, Any]) -> str:
        """Insert one node idempotently and return its content address."""

        prepared = self._normalise(node)
        with self._lock, self._conn:
            self._insert(prepared)
        return prepared["id"]

    def put_many(self, nodes: Iterable[Mapping[str, Any]]) -> list[str]:
        """Insert nodes atomically in topological order, returning new ids."""

        return self.import_nodes(nodes)

    def _prepare_import(
        self, nodes: Iterable[Mapping[str, Any]]
    ) -> list[tuple[dict[str, Any], int]]:
        prepared: dict[str, dict[str, Any]] = {}
        for node in nodes:
            normalised = self._normalise(node)
            prepared[normalised["id"]] = normalised
        heights: dict[str, int] = {}
        pending = dict(prepared)
        while pending:
            progressed = False
            for current_id in list(pending):
                node = pending[current_id]
                ref_heights: list[int] = []
                deferred = False
                for ref in node["refs"]:
                    if ref in heights:
                        ref_heights.append(heights[ref])
                        continue
                    if ref in prepared:
                        deferred = True
                        break
                    stored_height = self._height_of(ref)
                    if stored_height is None:
                        raise MissingParentError(
                            f"node {current_id} references missing parent {ref}"
                        )
                    ref_heights.append(stored_height)
                if deferred:
                    continue
                heights[current_id] = max(ref_heights) + 1 if ref_heights else 0
                del pending[current_id]
                progressed = True
            if not progressed:
                raise MissingParentError(
                    "node batch is cyclic or references nodes outside the batch"
                )
        ordered = sorted(
            prepared.values(), key=lambda item: (heights[item["id"]], item["id"])
        )
        return [(node, heights[node["id"]]) for node in ordered]

    def import_nodes(
        self,
        nodes: Iterable[Mapping[str, Any]],
        *,
        require_heads: Iterable[str] = (),
    ) -> list[str]:
        """Validate a complete node set, then write it in one transaction.

        Nothing is written when any node fails verification or a parent is
        absent, which gives sneakernet import its all-or-nothing semantics.
        """

        with self._lock:
            prepared = self._prepare_import(nodes)
            prepared_ids = {node["id"] for node, _ in prepared}
            for head in require_heads:
                if head in prepared_ids:
                    continue
                if self._height_of(head) is None:
                    raise MissingParentError(f"declared head {head} is missing")
            inserted: list[str] = []
            with self._conn:
                for node, height in prepared:
                    if self._insert_with_height(node, height):
                        inserted.append(node["id"])
        return inserted

    # ------------------------------------------------------------------- reads
    def get(self, node_id_value: str) -> dict[str, Any] | None:
        """Fetch one node, re-verifying its id and signature on load."""

        with self._lock:
            row = self._conn.execute(NODE_SQL, (node_id_value,)).fetchone()
        if row is None:
            return None
        node = _row_to_node(row)
        if self.verify:
            try:
                verify_node(node)
            except (IdentityError, SignatureError, CanonicalError) as exc:
                raise InvalidNodeError(f"stored node failed verification: {exc}") from exc
        return node

    def require(self, node_id_value: str) -> dict[str, Any]:
        node = self.get(node_id_value)
        if node is None:
            raise UnknownNodeError(node_id_value)
        return node

    def heads(self, limit: int | None = None) -> list[dict[str, Any]]:
        query = (
            "SELECT id, height FROM heads ORDER BY height DESC, id ASC"
            + (" LIMIT ?" if limit is not None else "")
        )
        params: tuple[Any, ...] = () if limit is None else (int(limit),)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [{"id": row["id"], "height": int(row["height"])} for row in rows]

    def head_ids(self) -> list[str]:
        return [head["id"] for head in self.heads()]

    def head_heights(self) -> dict[str, int]:
        return {head["id"]: head["height"] for head in self.heads()}

    def _rows_below(
        self, start_ids: Sequence[str], limit: int | None = None
    ) -> list[tuple[int, dict[str, Any]]]:
        visited: set[str] = set()
        queue: list[str] = [node for node in start_ids if node]
        collected: list[tuple[int, dict[str, Any]]] = []
        with self._lock:
            while queue and (limit is None or len(collected) < limit):
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                row = self._conn.execute(NODE_SQL, (current,)).fetchone()
                if row is None:
                    continue
                node = _row_to_node(row)
                if self.verify:
                    try:
                        verify_node(node)
                    except (IdentityError, SignatureError, CanonicalError) as exc:
                        raise InvalidNodeError(
                            f"stored node failed verification: {exc}"
                        ) from exc
                collected.append((int(row["height"]), node))
                queue.extend(node["refs"])
        collected.sort(key=lambda item: (item[0], item[1]["id"]))
        return collected

    def walk(
        self, from_ids: Iterable[str] | None = None, limit: int | None = None
    ) -> list[dict[str, Any]]:
        """Breadth-first traversal from heads (or *from_ids*), parents first."""

        starts = list(from_ids) if from_ids is not None else self.head_ids()
        return [node for _, node in self._rows_below(starts, limit)]

    def ancestors(self, node_id_value: str) -> list[dict[str, Any]]:
        """All nodes reachable backwards from *node_id_value*, including itself."""

        if not self.contains(node_id_value):
            raise UnknownNodeError(node_id_value)
        return self.walk([node_id_value])

    def digest(self) -> str:
        """Order-independent digest of the complete local graph."""

        with self._lock:
            rows = self._conn.execute(
                "SELECT id, type, payload_json, refs_json, author, ts, sig "
                "FROM nodes ORDER BY id ASC"
            ).fetchall()
        material = [
            [
                row["id"],
                row["type"],
                row["author"],
                int(row["ts"]),
                row["payload_json"],
                row["refs_json"],
                row["sig"],
            ]
            for row in rows
        ]
        from .canonical import blake2b_256_hex

        return blake2b_256_hex(canonical_bytes(material))

    # ------------------------------------------------------------------- merge
    def merge_heads(
        self,
        identity: Identity,
        *,
        payload: Mapping[str, Any] | None = None,
        ts: int | None = None,
    ) -> dict[str, Any] | None:
        """Create a merge node when two or more heads are concurrent."""

        heads = sorted(self.head_ids())
        if len(heads) < 2:
            return None
        body = {"strategy": "concurrent-heads", "parents": heads}
        if payload:
            body.update(dict(payload))
        node = build_node("merge", body, heads, identity, ts=ts)
        self.put(node)
        return node


def latest_node(nodes: Iterable[Mapping[str, Any]]) -> dict[str, Any] | None:
    """Last-writer-wins ordering by (timestamp, content address)."""

    candidates = list(nodes)
    if not candidates:
        return None
    return max(candidates, key=lambda node: (int(node["ts"]), node["id"]))


def message_order(nodes: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Total order for chat messages by (timestamp, id)."""

    return sorted((nodes), key=lambda node: (int(node["ts"]), node["id"]))


def file_winner(nodes: Iterable[Mapping[str, Any]]) -> dict[str, Any] | None:
    """Files converge on the greatest content hash, independent of arrival."""

    candidates = list(nodes)
    if not candidates:
        return None
    return max(
        candidates,
        key=lambda node: (str(node["payload"].get("sha256", "")), node["id"]),
    )


class SyncSession:
    """Deterministic set-reconciliation state machine for one peer link.

    The session does not touch sockets. A transport sends :meth:`hello`,
    streams :meth:`diff_batches` and feeds received batches to :meth:`apply`.
    Repeated rounds converge because each application only grows the local
    graph, the diff shrinks monotonically and an empty diff stays empty.
    """

    def __init__(self, store: MerkleStore, *, batch_size: int | None = None) -> None:
        self.store = store
        self.batch_size = max(1, min(int(batch_size or store.BATCH_SIZE), 2000))

    def hello(self) -> dict[str, Any]:
        heads = self.store.heads()
        return {
            "type": "hello",
            "heads": [head["id"] for head in heads],
            "heights": {head["id"]: head["height"] for head in heads},
            # Each head's parents, so a peer that does not hold the head itself can still prune
            # the history behind it instead of being sent the whole graph.
            "frontier": {
                head["id"]: list(self.store.get(head["id"])["refs"]) for head in heads
            },
            "count": self.store.node_count(),
        }

    def peer_known(
        self, have_heads: Iterable[str], have_frontier: Mapping[str, Sequence[str]] | None = None
    ) -> set[str]:
        """Ids the peer is known to hold.

        Head ids count as known even when this store cannot resolve them; for
        every resolvable head we also add its full ancestor closure, which lets
        the diff prune at the shared prefix without sending it.
        """

        known: set[str] = set()
        for head in have_heads:
            known.add(head)
        if have_frontier:
            # A peer node we do not hold is still anchored to parents we may; pruning their
            # ancestor closure is what stops a one-node delta from resending the whole prefix.
            for parents in have_frontier.values():
                for parent in parents:
                    if self.store.contains(parent):
                        for node in self.store.ancestors(parent):
                            known.add(node["id"])
        for head in have_heads:
            if not self.store.contains(head):
                continue
            for node in self.store.ancestors(head):
                known.add(node["id"])
        return known

    def diff(
        self,
        have_heads: Iterable[str],
        have_heights: Mapping[str, int] | None = None,
        have_frontier: Mapping[str, Sequence[str]] | None = None,
    ) -> list[dict[str, Any]]:
        """Nodes reachable from local heads that the peer does not hold.

        The result is ordered parents-first; transports may slice it into
        batches of at most 200 nodes. Pruning uses exact ids: the peer's heads,
        plus the ancestors of any parent those heads name. `have_heights` is
        accepted so a transport can carry the full peer summary, but it is not
        used to guess what the peer holds.
        """

        known = self.peer_known(list(have_heads), have_frontier)
        return [node for node in self.store.walk() if node["id"] not in known]

    def diff_batches(
        self,
        have_heads: Iterable[str],
        have_heights: Mapping[str, int] | None = None,
        have_frontier: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[list[dict[str, Any]]]:
        nodes = self.diff(have_heads, have_heights, have_frontier)
        for offset in range(0, len(nodes), self.batch_size):
            yield nodes[offset : offset + self.batch_size]

    def apply(self, nodes: Iterable[Mapping[str, Any]]) -> list[str]:
        """Verify and write received nodes atomically, returning new ids."""

        return self.store.import_nodes(list(nodes))


def sync_sessions(
    local: SyncSession, remote: SyncSession, *, max_rounds: int = 16
) -> dict[str, Any]:
    """Drive two sessions to quiescence and report transfer statistics."""

    if max_rounds < 1:
        raise ValueError("max_rounds must be positive")
    rounds = 0
    sent = 0
    received = 0
    for _ in range(max_rounds):
        rounds += 1
        local_hello = local.hello()
        remote_hello = remote.hello()
        to_remote = local.diff(
            remote_hello["heads"], remote_hello["heights"], remote_hello.get("frontier")
        )
        to_local = remote.diff(
            local_hello["heads"], local_hello["heights"], local_hello.get("frontier")
        )
        applied_remote = remote.apply(to_remote)
        applied_local = local.apply(to_local)
        sent += len(applied_remote)
        received += len(applied_local)
        if not applied_remote and not applied_local:
            break
    return {
        "sent": sent,
        "received": received,
        "rounds": rounds,
        "local_heads": sorted(local.store.head_ids()),
        "remote_heads": sorted(remote.store.head_ids()),
        "identical": (
            local.store.head_ids() == remote.store.head_ids()
            and local.store.digest() == remote.store.digest()
        ),
    }
