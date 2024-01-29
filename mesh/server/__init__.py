"""HTTP control plane and server-rendered mesh console."""

from .app import PeerRegistry, create_app

__all__ = ["PeerRegistry", "create_app"]
