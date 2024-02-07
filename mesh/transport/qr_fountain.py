"""LT fountain codes for QR streams.

Frame layout (26 byte header + fragment), text is unpadded base64url:

```
magic 1  version 1  session_id 8  droplet_index 4
k 2  droplet_seed 4  payload_len 2  crc32 4  fragment
```

Droplets are XORs of source blocks selected by a robust-soliton degree
distribution. The decoder absorbs them with incremental GF(2) elimination, so
any full-rank set of droplets reconstructs the payload regardless of arrival
order; packet loss simply means collecting more frames.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
import random
import re
import struct
import zlib
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass

__all__ = [
    "DEFAULT_BLOCK_SIZE",
    "DEFAULT_OVERHEAD",
    "FountainDecoder",
    "FountainEncoder",
    "Frame",
    "FrameError",
    "IncompleteError",
    "decode_frames",
    "encode_frames",
    "parse_frame",
]

FRAME_MAGIC = 0x4D
FRAME_VERSION = 1
HEADER = struct.Struct(">BB8sIHIHI")
HEADER_SIZE = HEADER.size
CHECKSUM_OFFSET = HEADER_SIZE - struct.calcsize(">I")
MAX_BLOCKS = 65_535
MAX_FRAGMENT = 4096
DEFAULT_BLOCK_SIZE = 256
# Measured over 20 random 40% drops on a 4 KiB payload: 1.45 recovers 1/20, 2.0 recovers 14/20,
# 2.5 recovers 19/20 and 3.0 recovers 20/20. The documented guarantee is 40% loss, so the default
# is the overhead that actually meets it.
DEFAULT_OVERHEAD = 3.0
_B64_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class FrameError(ValueError):
    """Raised when a QR frame is malformed or corrupted."""


class IncompleteError(ValueError):
    """Raised when too few droplets have arrived to solve the payload."""

    def __init__(self, message: str, *, known: int = 0, total: int = 0) -> None:
        super().__init__(message)
        self.known = known
        self.total = total


@dataclass(frozen=True)
class Frame:
    session_id: bytes
    block_index: int
    k: int
    seed: int
    fragment: bytes
    crc32: int

    @property
    def payload_len(self) -> int:
        return len(self.fragment)


def _degree_cdf(k: int) -> list[float]:
    """Robust-soliton cumulative distribution over degrees 1..k."""

    if k <= 1:
        return [1.0]
    c = 0.1
    delta = 0.5
    rho = [0.0] * (k + 1)
    rho[1] = 1.0 / k
    for degree in range(2, k + 1):
        rho[degree] = 1.0 / (degree * (degree - 1))
    r = c * math.log(k / delta) * math.sqrt(k)
    tau = [0.0] * (k + 1)
    pivot = max(1, min(k, int(k / r)))
    for degree in range(1, pivot):
        tau[degree] = r / (degree * k)
    tau[pivot] += r * math.log(r / delta) / k
    weights = [rho[degree] + tau[degree] for degree in range(1, k + 1)]
    total = sum(weights)
    cumulative: list[float] = []
    running = 0.0
    for weight in weights:
        running += weight / total
        cumulative.append(running)
    cumulative[-1] = 1.0
    return cumulative


def _droplet_indices(seed: int, k: int) -> tuple[int, ...]:
    rng = random.Random(seed)
    cdf = _degree_cdf(k)
    degree = min(k, bisect_left(cdf, rng.random()) + 1)
    degree = max(1, degree)
    return tuple(rng.sample(range(k), degree))


def _seed_for(session_id: bytes, index: int) -> int:
    digest = hashlib.blake2b(
        session_id + index.to_bytes(4, "big"), digest_size=4
    ).digest()
    return int.from_bytes(digest, "big")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise FrameError("frame must be text")
    stripped = text.strip()
    if not stripped or not _B64_RE.match(stripped):
        raise FrameError("frame is not unpadded base64url")
    padding = "=" * (-len(stripped) % 4)
    try:
        return base64.urlsafe_b64decode(stripped + padding)
    except (binascii.Error, ValueError) as exc:
        raise FrameError(f"frame is not valid base64url: {exc}") from exc


def _frame_checksum(header: bytes, fragment: bytes) -> int:
    return zlib.crc32(fragment, zlib.crc32(header))


def parse_frame(text: str) -> Frame:
    """Decode and checksum one frame without touching decoder state."""

    raw = _b64decode(text)
    if len(raw) <= HEADER_SIZE:
        raise FrameError("frame is shorter than its header")
    magic, version, session_id, block_index, k, seed, payload_len, checksum = HEADER.unpack(
        raw[:HEADER_SIZE]
    )
    if magic != FRAME_MAGIC:
        raise FrameError("bad frame magic")
    if version != FRAME_VERSION:
        raise FrameError(f"unsupported frame version: {version}")
    if k < 1:
        raise FrameError("frame declares zero source blocks")
    fragment = raw[HEADER_SIZE:]
    if payload_len == 0 or payload_len != len(fragment):
        raise FrameError("frame payload length does not match its header")
    if len(fragment) > MAX_FRAGMENT:
        raise FrameError("frame fragment exceeds the maximum block size")
    if _frame_checksum(raw[:CHECKSUM_OFFSET], fragment) != checksum:
        raise FrameError("frame checksum mismatch")
    return Frame(
        session_id=session_id,
        block_index=block_index,
        k=k,
        seed=seed,
        fragment=fragment,
        crc32=checksum,
    )


class FountainEncoder:
    """Split a payload into source blocks and emit LT droplets as QR text."""

    def __init__(
        self,
        data: bytes,
        *,
        block_size: int = DEFAULT_BLOCK_SIZE,
        overhead: float = DEFAULT_OVERHEAD,
        session_id: bytes | None = None,
    ) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise FrameError("payload must be bytes")
        if not 16 <= int(block_size) <= MAX_FRAGMENT:
            raise FrameError("block_size must be between 16 and 4096 bytes")
        self.block_size = int(block_size)
        self.data = bytes(data)
        payload = struct.pack(">I", len(self.data)) + self.data
        self.k = max(1, math.ceil(len(payload) / self.block_size))
        if self.k > MAX_BLOCKS:
            raise FrameError("payload needs too many source blocks")
        padded = payload + b"\x00" * (self.k * self.block_size - len(payload))
        self.blocks = [
            padded[offset : offset + self.block_size]
            for offset in range(0, len(padded), self.block_size)
        ]
        if session_id is None:
            session_id = os.urandom(8)
        if not isinstance(session_id, bytes) or len(session_id) != 8:
            raise FrameError("session_id must be exactly 8 bytes")
        self.session_id = session_id
        self.overhead = max(1.0, float(overhead))
        self.droplet_count = max(self.k + 1, math.ceil(self.k * self.overhead))

    def droplet(self, index: int) -> bytes:
        if index < 0:
            raise FrameError("droplet index must be non-negative")
        seed = _seed_for(self.session_id, index)
        fragment = bytearray(self.block_size)
        for block_index in _droplet_indices(seed, self.k):
            block = self.blocks[block_index]
            for offset, value in enumerate(block):
                fragment[offset] ^= value
        return bytes(fragment)

    def frame(self, index: int) -> str:
        fragment = self.droplet(index)
        header = HEADER.pack(
            FRAME_MAGIC,
            FRAME_VERSION,
            self.session_id,
            index,
            self.k,
            _seed_for(self.session_id, index),
            len(fragment),
            0,
        )
        prefix = header[:CHECKSUM_OFFSET]
        checksum = struct.pack(">I", _frame_checksum(prefix, fragment))
        return _b64encode(prefix + checksum + fragment)

    def frames(self) -> list[str]:
        return [self.frame(index) for index in range(self.droplet_count)]


class FountainDecoder:
    """Incremental GF(2) solver for LT droplets."""

    def __init__(
        self,
        session_id: bytes | None = None,
        *,
        max_droplets: int = 8192,
    ) -> None:
        if session_id is not None and len(session_id) != 8:
            raise FrameError("session_id must be exactly 8 bytes")
        self.session_id = session_id
        self.max_droplets = max(1, int(max_droplets))
        self.k: int | None = None
        self.block_size: int | None = None
        self.droplets = 0
        self._rank = 0
        self._pivots: dict[int, tuple[int, bytearray]] = {}
        self._seen: set[tuple[int, int]] = set()

    @property
    def complete(self) -> bool:
        return self.k is not None and self._rank >= self.k

    @property
    def known_blocks(self) -> int:
        return self._rank

    def add_frame(self, text: str) -> bool:
        """Absorb one frame; return True when it adds a new independent row.

        Frames from another session are discarded (False) and duplicate frames
        are ignored (False). Corrupted frames raise :class:`FrameError`.
        """

        frame = parse_frame(text)
        if self.session_id is None:
            self.session_id = frame.session_id
        elif frame.session_id != self.session_id:
            return False
        if self.k is None:
            self.k = frame.k
            self.block_size = len(frame.fragment)
        else:
            if frame.k != self.k:
                raise FrameError("frame disagrees on the source block count")
            if len(frame.fragment) != self.block_size:
                raise FrameError("frame disagrees on the block size")
        key = (frame.block_index, frame.seed)
        if key in self._seen:
            return False
        if len(self._seen) >= self.max_droplets:
            raise FrameError("too many droplets for one session")
        self._seen.add(key)
        mask = 0
        for block_index in _droplet_indices(frame.seed, frame.k):
            mask |= 1 << block_index
        data = bytearray(frame.fragment)
        while mask:
            pivot_bit = mask & -mask
            bit = pivot_bit.bit_length() - 1
            existing = self._pivots.get(bit)
            if existing is None:
                self._pivots[bit] = (mask, data)
                self._rank += 1
                self.droplets += 1
                return True
            mask ^= existing[0]
            other = existing[1]
            for offset in range(len(data)):
                data[offset] ^= other[offset]
        if any(data):
            raise FrameError("droplet equations are inconsistent")
        return False

    def decode(self) -> bytes:
        if self.k is None:
            raise IncompleteError("no droplets received", known=0, total=0)
        if self._rank < self.k:
            raise IncompleteError(
                f"need more droplets: {self._rank} of {self.k} blocks known",
                known=self._rank,
                total=self.k,
            )
        solution: dict[int, bytearray] = {}
        for bit in sorted(self._pivots, reverse=True):
            mask, data = self._pivots[bit]
            result = bytearray(data)
            remaining = mask & ~(1 << bit)
            while remaining:
                low = remaining & -remaining
                other_bit = low.bit_length() - 1
                other = solution.get(other_bit)
                if other is None:
                    raise IncompleteError("droplet matrix is not fully reducible")
                for offset in range(len(result)):
                    result[offset] ^= other[offset]
                remaining &= remaining - 1
            solution[bit] = result
        blocks = [solution[index] for index in range(self.k)]
        blob = b"".join(bytes(block) for block in blocks)
        if len(blob) < 4:
            raise FrameError("decoded payload is missing its length prefix")
        (length,) = struct.unpack(">I", blob[:4])
        if length > len(blob) - 4:
            raise FrameError("decoded length prefix exceeds the payload")
        return blob[4 : 4 + length]


def encode_frames(
    data: bytes,
    block_size: int = DEFAULT_BLOCK_SIZE,
    overhead: float = DEFAULT_OVERHEAD,
    session_id: bytes | None = None,
) -> list[str]:
    """Encode *data* into QR-ready text frames."""

    return FountainEncoder(
        data,
        block_size=block_size,
        overhead=overhead,
        session_id=session_id,
    ).frames()


def decode_frames(frames: Iterable[str], session_id: bytes | None = None) -> bytes:
    """Decode frames, preferring the most represented session when unknown."""

    texts = list(frames)
    parsed = []
    kept: list[str] = []
    for text in texts:
        try:
            parsed.append(parse_frame(text))
        except Exception:  # noqa: BLE001 - a single unreadable frame is noise, not a failure
            continue
        kept.append(text)
    if not parsed:
        raise IncompleteError("no readable frames supplied", known=0, total=0)
    texts = kept
    if session_id is None:
        counts: dict[bytes, int] = {}
        for frame in parsed:
            counts[frame.session_id] = counts.get(frame.session_id, 0) + 1
        session_id = max(counts, key=lambda key: (counts[key], key))
    decoder = FountainDecoder(session_id=session_id)
    for text, frame in zip(texts, parsed):
        if frame.session_id != session_id:
            continue
        decoder.add_frame(text)
    return decoder.decode()
