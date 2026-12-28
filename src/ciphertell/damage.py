"""Ways in which ransomware leaves files behind, copied with random bytes only.

These functions exist to test the detector. They work on bytes in memory, contain no encryption
and cannot be undone. Strong encryption and random bytes look the same to anybody without the
key, so random bytes are a fair stand-in.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np

KILOBYTE = 1024


@dataclass(frozen=True)
class DamageMethod:
    """One way to damage a file, and why attackers would choose it."""

    name: str
    title: str
    idea: str
    apply: Callable[[bytes, np.random.Generator], bytes]


def _full(data: bytes, rng: np.random.Generator) -> bytes:
    return rng.bytes(len(data))


def _first_part(data: bytes, rng: np.random.Generator) -> bytes:
    length = min(len(data), 64 * KILOBYTE)
    return rng.bytes(length) + data[length:]


def _keep_header(data: bytes, rng: np.random.Generator) -> bytes:
    kept = min(4 * KILOBYTE, len(data) // 4)
    return data[:kept] + rng.bytes(len(data) - kept)


def _stripes(data: bytes, rng: np.random.Generator, damaged: int, period: int) -> bytes:
    output = bytearray(data)
    for start in range(0, len(data), period):
        end = min(start + damaged, len(data))
        output[start:end] = rng.bytes(end - start)
    return bytes(output)


def _skip_blocks(data: bytes, rng: np.random.Generator) -> bytes:
    return _stripes(data, rng, 16 * KILOBYTE, 32 * KILOBYTE)


def _thin_stripes(data: bytes, rng: np.random.Generator) -> bytes:
    return _stripes(data, rng, KILOBYTE, 16 * KILOBYTE)


def _base64_text(data: bytes, rng: np.random.Generator) -> bytes:
    return base64.b64encode(rng.bytes(len(data)))


def _base32_text(data: bytes, rng: np.random.Generator) -> bytes:
    return base64.b32encode(rng.bytes(len(data)))


def _padded(data: bytes, rng: np.random.Generator) -> bytes:
    noise = np.frombuffer(rng.bytes(len(data)), dtype=np.uint8)
    usable = noise[: noise.size // 8 * 8].reshape(-1, 8)
    padding = np.full_like(usable, ord("A"))
    return np.hstack([usable, padding]).tobytes() + noise[usable.size :].tobytes()


def _shuffled(data: bytes, rng: np.random.Generator) -> bytes:
    return rng.permutation(np.frombuffer(data, dtype=np.uint8)).tobytes()


METHODS: dict[str, DamageMethod] = {
    method.name: method
    for method in (
        DamageMethod("full", "Whole file", "The classic way: every byte is replaced.", _full),
        DamageMethod(
            "first-part",
            "First 64 KB only",
            "Fast. The rest of the file stays normal.",
            _first_part,
        ),
        DamageMethod(
            "keep-header",
            "All but the start",
            "Keeps the first bytes, so the file still looks like its type.",
            _keep_header,
        ),
        DamageMethod(
            "skip-blocks",
            "Every second 16 KB",
            "Intermittent encryption: half of the file stays normal.",
            _skip_blocks,
        ),
        DamageMethod(
            "thin-stripes",
            "1 KB in every 16 KB",
            "Very light intermittent encryption: 94% of the file stays normal.",
            _thin_stripes,
        ),
        DamageMethod(
            "base64",
            "Hidden as Base64 text",
            "Printable text has low entropy.",
            _base64_text,
        ),
        DamageMethod(
            "base32",
            "Hidden as Base32 text",
            "Even lower entropy than Base64.",
            _base32_text,
        ),
        DamageMethod(
            "padded",
            "Diluted with filler bytes",
            "Filler between the random bytes lowers the entropy.",
            _padded,
        ),
        DamageMethod(
            "shuffled",
            "Same bytes, wrong order",
            "The entropy stays exactly the same, as with format-preserving encryption.",
            _shuffled,
        ),
    )
}
