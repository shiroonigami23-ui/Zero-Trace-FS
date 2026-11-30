class ZtfsError(Exception):
    """Base class for all Zero-Trace FS errors."""


class VaultAuthError(ZtfsError):
    """No volume could be opened with this password in this region.

    The message is deliberately identical for "wrong password" and "no such
    volume": the vault carries no information that would tell them apart.
    """


class IntegrityError(ZtfsError):
    """A data block failed authentication (corruption or tampering)."""


class VaultFullError(ZtfsError):
    """The volume's region has no free blocks left."""
