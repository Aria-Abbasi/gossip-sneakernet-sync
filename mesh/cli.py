"""Command line interface for the mesh node."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .config import Settings, load_settings
from .crypto.identity import Identity
from .dag.merkle_store import (
    MerkleStore,
    build_node,
    latest_node,
    message_order,
)
from .transport.lan_mdns import LanUnavailable, sync_with_peer
from .transport.qr_fountain import DEFAULT_OVERHEAD, encode_frames
from .transport.sneakernet_bundle import export_bundle, import_bundle, inspect_bundle

__all__ = ["build_parser", "main"]


def _open_store(settings: Settings) -> MerkleStore:
    settings.ensure_dirs()
    return MerkleStore(settings.db_path)


def _load_identity(settings: Settings) -> Identity:
    settings.ensure_dirs()
    return Identity.load_or_create(settings.identity_path)


def _cmd_identity(args: argparse.Namespace, settings: Settings) -> int:
    identity = _load_identity(settings)
    print(json.dumps({"public_key": identity.public_hex, "path": str(settings.identity_path)}))
    return 0


def _cmd_heads(args: argparse.Namespace, settings: Settings) -> int:
    with _open_store(settings) as store:
        print(json.dumps({"heads": store.heads(), "nodes": store.node_count()}, indent=2))
    return 0


def _cmd_add(args: argparse.Namespace, settings: Settings) -> int:
    identity = _load_identity(settings)
    with _open_store(settings) as store:
        payload: dict[str, Any] = {"title": args.title, "body": args.body}
        node_type = args.type
        if node_type == "message":
            payload = {"body": args.body}
        refs = store.head_ids()
        node = build_node(node_type, payload, refs, identity, ts=None)
        store.put(node)
        print(json.dumps({"id": node["id"], "type": node_type, "refs": refs}))
    return 0


def _cmd_list(args: argparse.Namespace, settings: Settings) -> int:
    with _open_store(settings) as store:
        nodes = store.walk()
        notes = message_order([node for node in nodes if node["type"] == "note"])
        winner = latest_node(notes)
        rows = [
            {
                "id": node["id"],
                "title": node["payload"].get("title", ""),
                "body": node["payload"].get("body", ""),
                "ts": node["ts"],
            }
            for node in notes
        ]
        print(json.dumps({"notes": rows, "winner": None if winner is None else winner["id"]}, indent=2))
    return 0


def _cmd_merge(args: argparse.Namespace, settings: Settings) -> int:
    identity = _load_identity(settings)
    with _open_store(settings) as store:
        node = store.merge_heads(identity)
        if node is None:
            print(json.dumps({"merged": False, "heads": store.head_ids()}))
            return 0
        print(json.dumps({"merged": True, "id": node["id"], "parents": node["refs"]}))
    return 0


def _cmd_sync(args: argparse.Namespace, settings: Settings) -> int:
    with _open_store(settings) as store:
        result = asyncio.run(
            sync_with_peer(args.host, args.port, store, timeout=args.timeout)
        )
        print(json.dumps(result, indent=2))
    return 0


def _cmd_bundle_export(args: argparse.Namespace, settings: Settings) -> int:
    passphrase = args.passphrase or settings.passphrase
    if not passphrase:
        print("a passphrase is required", file=sys.stderr)
        return 2
    with _open_store(settings) as store:
        target = Path(args.out).expanduser()
        print(json.dumps(export_bundle(store, target, passphrase), indent=2))
    return 0


def _cmd_bundle_import(args: argparse.Namespace, settings: Settings) -> int:
    passphrase = args.passphrase or settings.passphrase
    if not passphrase:
        print("a passphrase is required", file=sys.stderr)
        return 2
    with _open_store(settings) as store:
        print(json.dumps(import_bundle(args.path, store, passphrase), indent=2))
    return 0


def _cmd_bundle_inspect(args: argparse.Namespace, settings: Settings) -> int:
    print(json.dumps(inspect_bundle(args.path), indent=2))
    return 0


def _cmd_qr_encode(args: argparse.Namespace, settings: Settings) -> int:
    data = Path(args.file).read_bytes()
    frames = encode_frames(
        data,
        block_size=args.block_size,
        overhead=args.overhead,
        session_id=None,
    )
    if args.out:
        Path(args.out).write_text("\n".join(frames) + "\n", encoding="utf-8")
        print(json.dumps({"frames": len(frames), "out": args.out, "bytes": len(data)}))
    else:
        for frame in frames:
            print(frame)
    return 0


def _cmd_serve(args: argparse.Namespace, settings: Settings) -> int:
    import uvicorn

    uvicorn.run(
        "mesh.server.app:create_app",
        factory=True,
        host=args.host or settings.host,
        port=args.port or settings.port,
        log_level="info",
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mesh",
        description="Offline-first gossip mesh with Merkle-DAG sync and sneakernet transports.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    identity_parser = subparsers.add_parser("identity", help="print or create this node identity")
    identity_parser.set_defaults(func=_cmd_identity)

    heads_parser = subparsers.add_parser("heads", help="show current DAG heads")
    heads_parser.set_defaults(func=_cmd_heads)

    add_parser = subparsers.add_parser("add", help="append a signed note or message")
    add_parser.add_argument("--type", choices=("note", "message"), default="note")
    add_parser.add_argument("--title", default="")
    add_parser.add_argument("--body", required=True)
    add_parser.set_defaults(func=_cmd_add)

    list_parser = subparsers.add_parser("list", help="list notes in merge order")
    list_parser.set_defaults(func=_cmd_list)

    merge_parser = subparsers.add_parser("merge", help="merge concurrent heads")
    merge_parser.set_defaults(func=_cmd_merge)

    sync_parser = subparsers.add_parser("sync", help="sync with a LAN peer")
    sync_parser.add_argument("--host", required=True)
    sync_parser.add_argument("--port", type=int, default=8422)
    sync_parser.add_argument("--timeout", type=float, default=10.0)
    sync_parser.set_defaults(func=_cmd_sync)

    export_parser = subparsers.add_parser("bundle-export", help="write an encrypted bundle")
    export_parser.add_argument("--out", required=True)
    export_parser.add_argument("--passphrase", default="")
    export_parser.set_defaults(func=_cmd_bundle_export)

    import_parser = subparsers.add_parser("bundle-import", help="import an encrypted bundle")
    import_parser.add_argument("path")
    import_parser.add_argument("--passphrase", default="")
    import_parser.set_defaults(func=_cmd_bundle_import)

    inspect_parser = subparsers.add_parser("bundle-inspect", help="show a bundle manifest")
    inspect_parser.add_argument("path")
    inspect_parser.set_defaults(func=_cmd_bundle_inspect)

    qr_parser = subparsers.add_parser("qr-encode", help="encode a file as fountain QR frames")
    qr_parser.add_argument("file")
    qr_parser.add_argument("--block-size", type=int, default=256)
    qr_parser.add_argument("--overhead", type=float, default=DEFAULT_OVERHEAD)
    qr_parser.add_argument("--out", default="")
    qr_parser.set_defaults(func=_cmd_qr_encode)

    serve_parser = subparsers.add_parser("serve", help="run the HTTP console")
    serve_parser.add_argument("--host", default="")
    serve_parser.add_argument("--port", type=int, default=0)
    serve_parser.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    settings = load_settings()
    try:
        return int(args.func(args, settings))
    except (LanUnavailable, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
