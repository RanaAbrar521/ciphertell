"""Turns the bytes of one file into a few numbers that show whether it was damaged."""

from __future__ import annotations

import base64
import binascii
import io
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from ciphertell.formats import (
    COMPRESSED_KINDS,
    FileSample,
    FormatCheck,
    Health,
    check_format,
    damaged_text_share,
    detect_kind,
)
from ciphertell.randomness import MIN_BLOCK, block_counts, entropy, looks_random

MAX_READ = 16 * 1024 * 1024
DECODE_LIMIT = 256 * 1024
ORDER_LIMIT = 64 * 1024
MIN_ORDER_SIZE = 1024
MIN_ORDER_BITS = 0.05
MAX_SAME_BYTE = 0.95
MOSTLY = 0.5

FEATURES: dict[str, str] = {
    "broken": "breaks the rules of its own format",
    "valid": "still works as its own format",
    "header_missing": "the first bytes do not fit the file name",
    "random_share": "share that looks like random bytes",
    "random_start": "the first block looks like random bytes",
    "mixed": "random and normal parts take turns",
    "entropy": "randomness of the whole file",
    "damaged_text": "share of blocks that cannot be text",
    "hidden_random": "text that hides random bytes, such as Base64",
    "no_order": "text whose letters follow each other by chance",
}


@dataclass(frozen=True)
class ContentReport:
    """Everything the tool measures about the content of one file."""

    name: str
    size: int
    check: FormatCheck
    entropy: float
    block_entropy: tuple[float, ...]
    block_random: tuple[bool, ...]
    encoding: str | None
    features: dict[str, float]


def inspect_file(path: Path) -> ContentReport:
    """Measure a file on disk. Large files are read only in part."""
    size = path.stat().st_size
    with path.open("rb") as stream:
        data = stream.read(MAX_READ)
        return inspect_sample(FileSample(path.name, data, max(size, len(data)), stream))


def inspect_bytes(name: str, data: bytes) -> ContentReport:
    """Measure a file that is already in memory."""
    return inspect_sample(FileSample(name, data[:MAX_READ], len(data), io.BytesIO(data)))


def inspect_sample(sample: FileSample) -> ContentReport:
    """Measure a file sample."""
    check = check_format(sample)
    counts = block_counts(sample.data)
    entropies = entropy(counts)
    random_blocks = looks_random(counts)
    whole = float(entropy(counts.sum(axis=0, keepdims=True))[0]) if len(counts) else 0.0
    hidden = find_hidden_content(sample.data)
    hides_known_file = hidden is not None and hidden.kind is not None
    hides_random = hidden is not None and hidden.random and hidden.kind is None
    # Randomness says nothing about a compressed format that starts right and cannot be checked.
    silent = check.health is Health.UNKNOWN and check.kind in COMPRESSED_KINDS
    share = float(random_blocks.mean()) if len(random_blocks) and not silent else 0.0
    text_like = check.kind in {"text", "unknown"}
    features = {
        "broken": float(check.health is Health.BROKEN),
        "valid": float(check.health is Health.VALID),
        "header_missing": float(check.header_missing),
        "random_share": share,
        "random_start": float(share > 0 and random_blocks[0]),
        "mixed": 4 * share * (1 - share),
        "entropy": whole / 8,
        "damaged_text": damaged_text_share(sample.data) if text_like else 0.0,
        "hidden_random": float(hides_random),
        "no_order": float(text_like and not hides_known_file and lacks_order(sample.data)),
    }
    return ContentReport(
        name=sample.name,
        size=sample.size,
        check=check,
        entropy=whole,
        block_entropy=tuple(round(float(value), 3) for value in entropies),
        block_random=tuple(bool(value) for value in random_blocks),
        encoding=hidden.encoding if hidden else None,
        features=features,
    )


def lacks_order(data: bytes) -> bool:
    """Tell whether neighbouring bytes of a text have nothing to do with each other.

    In every language, table or program some letters often follow others ("th", "00", "</").
    Encoded or format-preserving encryption loses this, even if each letter stays as common as
    before. The same bytes in shuffled order show how much order chance alone would give.
    """
    values = np.frombuffer(data[:ORDER_LIMIT], dtype=np.uint8)
    if values.size < MIN_ORDER_SIZE:
        return False
    shuffled = np.random.default_rng(0).permutation(values)
    if (values == values[0]).mean() > MAX_SAME_BYTE:
        return False
    return _neighbour_information(values) - _neighbour_information(shuffled) < MIN_ORDER_BITS


def _neighbour_information(values: np.ndarray) -> float:
    """Return how many bits one byte tells about the next one."""
    pairs = np.bincount(values[:-1].astype(np.int64) * 256 + values[1:], minlength=65536)
    table = pairs.reshape(256, 256)
    first, second = table.sum(axis=1), table.sum(axis=0)
    joint = entropy(pairs[None, :])[0]
    return float(entropy(first[None, :])[0] + entropy(second[None, :])[0] - joint)


HEX = re.compile(rb"[0-9A-Fa-f]+")
BASE32 = re.compile(rb"[A-Z2-7]+=*")
BASE64 = re.compile(rb"[A-Za-z0-9+/_-]+=*")
ASCII85 = re.compile(rb"[!-uz]+")
URL = re.compile(rb"(%[0-9A-Fa-f]{2}|[A-Za-z0-9_.~+-])+")


def _decode_url(text: bytes) -> bytes:
    return re.sub(rb"%([0-9A-Fa-f]{2})", lambda match: bytes.fromhex(match[1].decode()), text)


def _decode_base64(text: bytes) -> bytes:
    return base64.b64decode(text.translate(bytes.maketrans(b"-_", b"+/")))


# The lines that some programs put around encoded data.
ENVELOPE = re.compile(rb"\A(?:begin-base64 |-----BEGIN )[^\n]*\n|\n(?:====|-----END [^\n]*)\s*\Z")

DECODERS: tuple[tuple[str, re.Pattern[bytes], int, Callable[[bytes], bytes]], ...] = (
    ("hex", HEX, 2, binascii.unhexlify),
    ("Base32", BASE32, 8, base64.b32decode),
    ("Base64", BASE64, 4, _decode_base64),
    ("ASCII85", ASCII85, 5, base64.a85decode),
    ("URL encoding", URL, 1, _decode_url),
)


@dataclass(frozen=True)
class HiddenContent:
    """What a text contains if it is really an encoded file."""

    encoding: str
    random: bool
    kind: str | None


def find_hidden_content(data: bytes) -> HiddenContent | None:
    """Decode a text that uses a known encoding from start to end, or return ``None``.

    Ransomware can write its output as Base64 or similar text to look less random. Normal files
    use these encodings too, for example for a picture in an email. A decoded normal file starts
    like a known format. Decoded ransomware output does not, and looks random.
    """
    sample = data[:DECODE_LIMIT]
    if len(sample) < 2 * MIN_BLOCK or not sample.isascii():
        return None
    sample = ENVELOPE.sub(b"", sample)
    text = b"".join(sample.split()).removeprefix(b"<~").removesuffix(b"~>")
    if len(text) < len(sample) * 0.9:
        return None
    for name, alphabet, group, decode in DECODERS:
        if not alphabet.fullmatch(text):
            continue
        try:
            decoded = decode(text[: len(text) // group * group])
        except ValueError:
            continue
        kind = detect_kind(decoded)
        random_blocks = looks_random(block_counts(decoded))
        random = len(random_blocks) > 0 and random_blocks.mean() > MOSTLY
        if kind or random:
            return HiddenContent(name, bool(random), kind)
    return None
