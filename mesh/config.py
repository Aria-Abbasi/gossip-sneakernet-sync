"""Environment-driven settings shared by the CLI, server and transports."""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_PORT = 8422
DEFAULT_SERVICE_TYPE = "_mesh._tcp.local."
PROTOCOL_VERSION = "mesh/1"


def _env_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}


def _env_int(env: Mapping[str, str], key: str, default: int, minimum: int, maximum: int) -> int:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be an integer") from exc
    if not minimum <= parsed <= maximum:
        raise ValueError(f"{key} must be between {minimum} and {maximum}")
    return parsed


def _default_peer_name() -> str:
    hostname = socket.gethostname() or "mesh-node"
    cleaned = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in hostname)
    return cleaned.strip("-")[:40] or "mesh-node"


@dataclass(frozen=True)
class Settings:
    """Immutable runtime configuration."""

    home: Path
    db_path: Path
    identity_path: Path
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    peer_name: str = "mesh-node"
    mdns: bool = True
    service_type: str = DEFAULT_SERVICE_TYPE
    protocol: str = PROTOCOL_VERSION
    passphrase: str = ""
    bundle_dir: Path = field(default_factory=lambda: Path.cwd())
    qr_block_size: int = 256
    qr_overhead: float = 3.0
    qr_fps: int = 6
    max_frame_bytes: int = 1_048_576
    idle_timeout: float = 10.0
    sync_batch_size: int = 200
    # The peer listener is what `mesh sync` dials; it runs next to the HTTP console.
    lan_enabled: bool = True
    lan_host: str = "127.0.0.1"
    lan_port: int = 0

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        values = dict(os.environ if env is None else env)
        home = Path(values.get("MESH_HOME", "~/.local/share/gossip-sneakernet")).expanduser()
        db_path = Path(values.get("MESH_DB", str(home / "mesh.sqlite3"))).expanduser()
        identity_path = Path(
            values.get("MESH_IDENTITY", str(home / "identity.key"))
        ).expanduser()
        bundle_dir = Path(values.get("MESH_BUNDLE_DIR", str(home / "bundles"))).expanduser()
        overhead_raw = values.get("MESH_QR_OVERHEAD", "3.0")
        try:
            overhead = float(overhead_raw)
        except ValueError as exc:
            raise ValueError("MESH_QR_OVERHEAD must be a number") from exc
        if not 1.0 <= overhead <= 10.0:
            raise ValueError("MESH_QR_OVERHEAD must be between 1.0 and 10.0")
        block_size = _env_int(values, "MESH_QR_BLOCK_SIZE", 256, 32, 2048)
        idle_raw = values.get("MESH_IDLE_TIMEOUT", "10")
        try:
            idle_timeout = float(idle_raw)
        except ValueError as exc:
            raise ValueError("MESH_IDLE_TIMEOUT must be a number") from exc
        if not 1.0 <= idle_timeout <= 120.0:
            raise ValueError("MESH_IDLE_TIMEOUT must be between 1 and 120 seconds")
        mdns = _env_bool(values.get("MESH_MDNS"), True)
        settings = cls(
            home=home,
            db_path=db_path,
            identity_path=identity_path,
            host=values.get("MESH_HOST", "127.0.0.1"),
            port=_env_int(values, "MESH_PORT", DEFAULT_PORT, 1, 65535),
            peer_name=values.get("MESH_PEER_NAME", "") or _default_peer_name(),
            mdns=mdns,
            service_type=values.get("MESH_SERVICE_TYPE", DEFAULT_SERVICE_TYPE),
            passphrase=values.get("MESH_PASSPHRASE", ""),
            bundle_dir=bundle_dir,
            qr_block_size=block_size,
            qr_overhead=overhead,
            qr_fps=_env_int(values, "MESH_QR_FPS", 6, 1, 30),
            max_frame_bytes=_env_int(
                values, "MESH_MAX_FRAME_BYTES", 1_048_576, 1024, 8_388_608
            ),
            idle_timeout=idle_timeout,
            sync_batch_size=_env_int(values, "MESH_SYNC_BATCH", 200, 1, 200),
            lan_host=values.get(
                "MESH_LAN_HOST", "0.0.0.0" if mdns else values.get("MESH_HOST", "127.0.0.1")
            ),
            lan_port=_env_int(values, "MESH_LAN_PORT", 0, 0, 65535),
            lan_enabled=_env_bool(values.get("MESH_LAN_ENABLED"), True),
        )
        return settings

    def ensure_dirs(self) -> None:
        for directory in {self.home, self.db_path.parent, self.identity_path.parent, self.bundle_dir}:
            directory.mkdir(parents=True, exist_ok=True)

    def public_dict(self) -> dict[str, Any]:
        """Configuration safe to render in the console and health endpoint."""

        return {
            "host": self.host,
            "port": self.port,
            "peer_name": self.peer_name,
            "mdns": self.mdns,
            "service_type": self.service_type,
            "protocol": self.protocol,
            "db_path": str(self.db_path),
            "bundle_dir": str(self.bundle_dir),
            "qr_block_size": self.qr_block_size,
            "qr_overhead": self.qr_overhead,
            "qr_fps": self.qr_fps,
            "sync_batch_size": self.sync_batch_size,
        }


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Load and validate settings without touching the filesystem."""

    return Settings.from_env(env)
