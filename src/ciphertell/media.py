"""Looks inside videos and sound files.

Media files are compressed, so they look random from the first to the last byte. But all of them
are chains: each part says how long it is, and the next part must start exactly there.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from typing import BinaryIO

from ciphertell.randomness import random_share

# -- MP4 -------------------------------------------------------------------------------------------

FOLDERS = frozenset({b"moov", b"trak", b"mdia", b"minf", b"stbl"})
VIDEO_CODECS = (b"avc1", b"avc3", b"hvc1", b"hev1")
CODEC_OFFSET = 12
MAX_INDEX = 8 * 1024 * 1024
MAX_PIECES = 64
LONG_SIZE = 16
HEADER = 8


def mp4_boxes(stream: BinaryIO, size: int) -> list[tuple[bytes, int, int]] | None:
    """Return the name, start and length of each top-level box, or ``None`` if the chain breaks."""
    boxes, position = [], 0
    while position + HEADER <= size:
        stream.seek(position)
        header = stream.read(LONG_SIZE)
        length, name = struct.unpack_from(">I4s", header)
        if length == 1 and len(header) == LONG_SIZE:
            length = struct.unpack_from(">Q", header, HEADER)[0]
        elif length == 0:
            length = size - position
        if length < HEADER or not name.isascii() or not name.decode("ascii").isprintable():
            return None
        boxes.append((name, position, length))
        position += length
    return boxes


def broken_mp4_pieces(
    stream: BinaryIO, size: int, boxes: list[tuple[bytes, int, int]]
) -> tuple[int, int]:
    """Return how many of the checked video pieces are broken, and how many were checked.

    The box ``moov`` lists where the pieces of a video are stored. In the common codecs H.264 and
    H.265 every piece starts with its own length.
    """
    broken = checked = 0
    for name, start, length in boxes:
        if name != b"moov" or length > MAX_INDEX:
            continue
        stream.seek(start + HEADER)
        for offsets in _video_tracks(stream.read(length - HEADER)):
            for offset in offsets[:: max(1, len(offsets) // MAX_PIECES)]:
                stream.seek(offset)
                head = stream.read(5)
                if len(head) < 5:
                    continue
                checked += 1
                piece = struct.unpack_from(">I", head)[0]
                broken += not 0 < piece < size - offset or head[4] >= 0x80
    return broken, checked


def _video_tracks(index: bytes) -> Iterator[tuple[int, ...]]:
    """Yield the positions of the pieces of each H.264 or H.265 track."""
    codec: bytes | None = None
    for name, body in _walk(index):
        if name == b"trak":
            codec = None
        elif name == b"stsd":
            codec = body[CODEC_OFFSET : CODEC_OFFSET + 4]
        elif name in {b"stco", b"co64"} and codec in VIDEO_CODECS and len(body) >= HEADER:
            letter, width = ("I", 4) if name == b"stco" else ("Q", 8)
            count = min(struct.unpack_from(">I", body, 4)[0], (len(body) - HEADER) // width)
            yield struct.unpack_from(f">{count}{letter}", body, HEADER)


def _walk(data: bytes) -> Iterator[tuple[bytes, bytes]]:
    """Yield the name and content of each box, also of boxes inside of boxes."""
    position = 0
    while position + HEADER <= len(data):
        length, name = struct.unpack_from(">I4s", data, position)
        if length < HEADER:
            return
        body = data[position + HEADER : position + length]
        yield name, body
        if name in FOLDERS:
            yield from _walk(body)
        position += length


# -- RIFF: AVI, WAV and WebP -----------------------------------------------------------------------

RIFF_HEADER = 12
MAX_FRAMES = 4000
SOUND_SAMPLE = 512 * 1024
PLAIN_SOUND = 1
NOISE_LIMIT = 0.05
FRAME_NAME = re.compile(rb"\d\d[a-z]{2}|ix\d\d|LIST|JUNK|idx1", re.IGNORECASE)


def check_riff(stream: BinaryIO, size: int) -> tuple[bool, str]:
    """Follow the chunks of a RIFF file. Returns whether it is broken, and what was seen."""
    stream.seek(0)
    form = stream.read(RIFF_HEADER)[HEADER:]
    sound = False
    for name, start, length in _chunks(stream, RIFF_HEADER, size):
        if not name.isascii() or not name.decode("ascii").isprintable():
            return True, "The chain of media chunks is broken."
        if name == b"LIST":
            stream.seek(start)
            if stream.read(4) == b"movi":
                return _check_frames(stream, start + 4, min(start + length, size))
        elif name == b"fmt ":
            stream.seek(start)
            sound = stream.read(2) == struct.pack("<H", PLAIN_SOUND)
        elif name == b"data" and form == b"WAVE" and sound:
            stream.seek(start)
            if random_share(stream.read(min(length, SOUND_SAMPLE))) > NOISE_LIMIT:
                return True, "Parts of the sound are pure noise."
    return False, "The media chunks are intact."


def _chunks(stream: BinaryIO, position: int, end: int) -> Iterator[tuple[bytes, int, int]]:
    """Yield the name, start and length of each chunk. Chunks start at even positions."""
    while position + HEADER <= end:
        stream.seek(position)
        name, length = struct.unpack("<4sI", stream.read(HEADER))
        yield name, position + HEADER, length
        position += HEADER + length + length % 2


def _check_frames(stream: BinaryIO, start: int, end: int) -> tuple[bool, str]:
    count = 0
    for name, _, _ in _chunks(stream, start, end):
        if not FRAME_NAME.fullmatch(name):
            return True, f"The chain of video frames breaks after {count} frames."
        count += 1
        if count == MAX_FRAMES:
            break
    return False, f"The chain of {count} checked video frames is intact."


# -- MP3 -------------------------------------------------------------------------------------------

BITRATES = {
    (True, 1): (32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
    (True, 2): (32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
    (True, 3): (32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
    (False, 1): (32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
    (False, 2): (8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
    (False, 3): (8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
}
SAMPLE_RATES = (44100, 48000, 32000)
MP3_LIMIT = 2 * 1024 * 1024
LOST_LIMIT = 0.02
TAG_HEADER = 10


def lost_sound(data: bytes) -> float:
    """Return the share of an MP3 file that does not belong to its chain of sound frames.

    Every frame starts with a header that says how long the frame is, so the next header must
    follow at exactly that place.
    """
    start = _after_tag(data)
    end = min(len(data), start + MP3_LIMIT)
    if end - start < HEADER:
        return 1.0
    position, lost = start, 0
    while position + 4 <= end:
        length = _frame_length(data, position)
        if length and (position + length + 4 > end or _frame_length(data, position + length)):
            position += length
            continue
        if data[position : position + 3] == b"TAG" or data[position : position + 8] == b"APETAGEX":
            break
        following = data.find(b"\xff", position + 1, end)
        following = end if following < 0 else following
        lost += following - position
        position = following
    return lost / (end - start)


def _after_tag(data: bytes) -> int:
    """Return where the sound starts. The size of the tag in front is stored in 4 x 7 bits."""
    if not data.startswith(b"ID3") or len(data) < TAG_HEADER:
        return 0
    size = 0
    for value in data[6:TAG_HEADER]:
        size = size << 7 | value & 0x7F
    start = TAG_HEADER + size
    while start < len(data) and data[start] == 0:  # some programs add empty space
        start += 1
    return start


def _frame_length(data: bytes, position: int) -> int:
    """Return the length of the sound frame at a position, or 0 if there is none."""
    if data[position] != 0xFF or data[position + 1] & 0xE0 != 0xE0:
        return 0
    version, layer = data[position + 1] >> 3 & 3, 4 - (data[position + 1] >> 1 & 3)
    rate, frequency = data[position + 2] >> 4, data[position + 2] >> 2 & 3
    if version == 1 or layer == 4 or rate in {0, 15} or frequency == 3:
        return 0
    first = version == 3
    bits = BITRATES[first, layer][rate - 1] * 1000
    samples = SAMPLE_RATES[frequency] // {3: 1, 2: 2, 0: 4}[version]
    padding = data[position + 2] >> 1 & 1
    if layer == 1:
        return (12 * bits // samples + padding) * 4
    return (144 if first or layer == 2 else 72) * bits // samples + padding
