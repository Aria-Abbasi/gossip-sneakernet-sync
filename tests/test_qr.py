"""QR fountain framing, loss tolerance and session isolation."""

from __future__ import annotations

import base64
import hashlib
import random

import pytest

from mesh.transport.qr_fountain import (
    FountainDecoder,
    FountainEncoder,
    FrameError,
    IncompleteError,
    decode_frames,
    encode_frames,
    parse_frame,
)


def test_fountain_roundtrip_with_duplicates_and_shuffle():
    payload = bytes(range(256)) * 8
    encoder = FountainEncoder(payload, block_size=128, overhead=2.0, session_id=b"session1")
    frames = encoder.frames()
    mixed = frames + frames[:5]
    random.Random(7).shuffle(mixed)
    assert decode_frames(mixed) == payload

    decoder = FountainDecoder(session_id=b"session1")
    first = frames[0]
    assert decoder.add_frame(first) is True
    assert decoder.add_frame(first) is False
    assert decode_frames(frames) == payload


def test_forty_percent_loss_with_foreign_session_frames():
    payload = bytes((index * 37) % 256 for index in range(4096))
    encoder = FountainEncoder(payload, block_size=256, session_id=b"primary1")
    frames = encoder.frames()
    dropped = {index for index in range(len(frames)) if index % 5 in {0, 1}}
    kept = [frame for index, frame in enumerate(frames) if index not in dropped]
    assert len(dropped) == pytest.approx(0.4 * len(frames), abs=1)

    foreign = encode_frames(b"other payload", block_size=64, overhead=2.0, session_id=b"foreign1")
    stream = kept + foreign + kept[:4]
    random.Random(11).shuffle(stream)
    assert decode_frames(stream) == payload

    decoder = FountainDecoder(session_id=b"primary1")
    for frame in foreign:
        assert decoder.add_frame(frame) is False
    assert decoder.add_frame(kept[0]) is True
    decoded = decode_frames(kept + foreign)
    assert decoded == payload


def test_corrupted_frames_are_rejected_by_crc():
    encoder = FountainEncoder(b"checksummed payload", block_size=64, session_id=b"crc00001")
    text = encoder.frame(0)
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    damaged = bytearray(raw)
    damaged[-1] ^= 0x01
    bad_text = base64.urlsafe_b64encode(damaged).decode("ascii").rstrip("=")
    with pytest.raises(FrameError):
        parse_frame(bad_text)
    decoder = FountainDecoder(session_id=b"crc00001")
    with pytest.raises(FrameError):
        decoder.add_frame(bad_text)
    with pytest.raises(FrameError):
        parse_frame("not base64 at all!!")


@pytest.mark.parametrize("offset", [15, 16], ids=["k", "seed"])
def test_corrupted_header_is_discarded_during_decode(offset):
    payload = bytes(range(128))
    frames = encode_frames(payload, block_size=64, session_id=b"header01")
    text = frames[0]
    damaged = bytearray(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    damaged[offset] ^= 0x02
    bad_text = base64.urlsafe_b64encode(damaged).decode("ascii").rstrip("=")
    with pytest.raises(FrameError, match="checksum mismatch"):
        parse_frame(bad_text)
    assert decode_frames([bad_text, *frames]) == payload


def test_frame_layout_session_filtering_and_incomplete_decode():
    payload = bytes(range(200))
    encoder = FountainEncoder(payload, block_size=64, overhead=2.0, session_id=b"layout01")
    frame = parse_frame(encoder.frame(0))
    assert frame.session_id == b"layout01"
    assert frame.block_index == 0
    assert frame.k == encoder.k
    assert frame.payload_len == 64
    expected_seed = int.from_bytes(
        hashlib.blake2b(b"layout01" + (0).to_bytes(4, "big"), digest_size=4).digest(),
        "big",
    )
    assert frame.seed == expected_seed
    text = encoder.frame(0)
    assert all(character.isalnum() or character in "-_" for character in text)

    other = encode_frames(b"a different transfer", block_size=64, overhead=2.0, session_id=b"other001")
    assert decode_frames(encoder.frames() + other) == payload

    decoder = FountainDecoder()
    with pytest.raises(IncompleteError):
        decoder.decode()
    decoder.add_frame(encoder.frame(0))
    assert decoder.complete is False
    with pytest.raises(IncompleteError) as incomplete:
        decoder.decode()
    assert incomplete.value.known >= 0
    assert incomplete.value.total == encoder.k
