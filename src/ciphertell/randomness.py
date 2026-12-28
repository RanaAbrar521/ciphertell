"""Tells random-looking bytes from bytes with a structure."""

from __future__ import annotations

import numpy as np

BLOCK_SIZE = 4096
MIN_BLOCK = 256
RANDOM_CHI2 = (150.0, 370.0)


def block_counts(data: bytes) -> np.ndarray:
    """Count each byte value in each 4 KB block. A short last block is kept if it is useful."""
    values = np.frombuffer(data, dtype=np.uint8)
    full = values.size // BLOCK_SIZE
    rest = values[full * BLOCK_SIZE :]
    keys = values[: full * BLOCK_SIZE].astype(np.int64)
    keys += np.repeat(np.arange(full, dtype=np.int64), BLOCK_SIZE) * 256
    counts = np.bincount(keys, minlength=full * 256).reshape(full, 256)
    if rest.size and (rest.size >= MIN_BLOCK or full == 0):
        counts = np.vstack([counts, np.bincount(rest, minlength=256)])
    return counts


def entropy(counts: np.ndarray) -> np.ndarray:
    """Return the Shannon entropy of each row in bits per byte."""
    totals = np.maximum(counts.sum(axis=1, keepdims=True), 1)
    shares = counts / totals
    logs = np.log2(shares, out=np.zeros_like(shares), where=shares > 0)
    return -(shares * logs).sum(axis=1)


def whole_file_entropy(data: bytes) -> float:
    """Return the entropy of a whole file in bits per byte. Zero means one repeated byte."""
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    return float(entropy(counts[None, :])[0])


def looks_random(counts: np.ndarray) -> np.ndarray:
    """Test each block with chi-square: random bytes use all 256 values about equally often."""
    totals = counts.sum(axis=1)
    expected = np.maximum(totals, 1)[:, None] / 256
    chi2 = ((counts - expected) ** 2 / expected).sum(axis=1)
    low, high = RANDOM_CHI2
    return (totals >= MIN_BLOCK) & (chi2 > low) & (chi2 < high)


def random_share(data: bytes) -> float:
    """Return the share of blocks that look random."""
    found = looks_random(block_counts(data))
    return float(found.mean()) if len(found) else 0.0
