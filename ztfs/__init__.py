"""Zero-Trace FS: a deniable, encrypted block vault whose bytes look like noise."""

from .errors import (
    IntegrityError,
    VaultAuthError,
    VaultFullError,
    ZtfsError,
)
from .vault import BLOCK_SIZE, PAYLOAD, Volume, init_vault, wipe_vault

__version__ = "1.0.0"

__all__ = [
    "BLOCK_SIZE",
    "PAYLOAD",
    "IntegrityError",
    "VaultAuthError",
    "VaultFullError",
    "Volume",
    "ZtfsError",
    "init_vault",
    "wipe_vault",
    "__version__",
]
