"""Statistics used to check that a vault looks like uniform noise."""

from __future__ import annotations

import math
from collections import Counter

from .vault import BLOCK_SIZE

_POP = [bin(i).count("1") for i in range(256)]


def noise_report(data: bytes) -> dict:
    """Return entropy, chi-square, bit balance and block-repeat statistics.

    ``chi2_z`` is the chi-square statistic standardised against its null
    distribution (255 degrees of freedom); for uniform data it is roughly
    N(0, 1), so |z| above about 4 is a red flag.
    """
    n = len(data)
    hist = Counter(data)
    counts = [hist.get(i, 0) for i in range(256)]
    expected = n / 256
    chi2 = sum((c - expected) ** 2 / expected for c in counts)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts if c)
    ones = sum(c * _POP[i] for i, c in enumerate(counts))
    blocks = [data[i : i + BLOCK_SIZE] for i in range(0, n - BLOCK_SIZE + 1, BLOCK_SIZE)]
    return {
        "bytes": n,
        "entropy_bits_per_byte": entropy,
        "chi2": chi2,
        "chi2_z": (chi2 - 255) / math.sqrt(2 * 255),
        "bit_balance": ones / (8 * n),
        "duplicate_blocks": len(blocks) - len(set(blocks)),
    }


def vault_report(path: str, sample_mb: float | None = None) -> dict:
    with open(path, "rb") as f:
        data = f.read() if sample_mb is None else f.read(int(sample_mb * 1024 * 1024))
    return noise_report(data)
