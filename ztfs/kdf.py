"""Password -> keys. Argon2id (RFC 9106) feeds HKDF-SHA256 for key separation."""

from __future__ import annotations

import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# The vault has no header, so the cost parameters cannot be stored in it. They
# are part of the format: pick a profile when creating a volume and use the
# same one when opening it. "standard" is the default everywhere.
PROFILES: dict[str, dict[str, int]] = {
    "standard": {"iterations": 3, "lanes": 4, "memory_cost": 65536},  # 64 MiB
    "paranoid": {"iterations": 4, "lanes": 4, "memory_cost": 262144},  # 256 MiB
    "fast": {"iterations": 1, "lanes": 1, "memory_cost": 1024},  # tests only
}


def _hkdf(master: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(master)


def derive_keys(password: str, salt: bytes, profile: str = "standard") -> tuple[bytes, bytes]:
    """Return (encryption_key, permutation_key) for a password and vault salt."""
    if profile not in PROFILES:
        raise ValueError(f"unknown KDF profile {profile!r}; choose from {sorted(PROFILES)}")
    secret = unicodedata.normalize("NFKC", password).encode("utf-8")
    master = Argon2id(salt=salt, length=64, secret=None, ad=None, **PROFILES[profile]).derive(secret)
    return _hkdf(master, b"ztfs/v1/enc"), _hkdf(master, b"ztfs/v1/perm")
