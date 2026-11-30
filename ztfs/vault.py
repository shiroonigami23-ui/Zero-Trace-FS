"""The vault format and the volume engine.

Layout of ``vault.bin`` (no header, no magic, every byte uniformly random):

* slot 0 holds the KDF salt in its first 32 bytes; the rest is noise.
* slots 1..N-1 are split into ``levels`` equal, contiguous *regions*. A volume
  lives in exactly one region, so volumes in different regions can never
  overwrite each other.
* Inside a region a volume owns a keyed pseudo-random permutation of the slots.
  Logical block ``j`` of the volume is stored in physical slot ``perm[j]``.
* Logical blocks grow from both ends: the encrypted index is written from
  logical block 0 upwards, file data is allocated from the last logical block
  downwards. A slot is one AES-256-GCM record: nonce | ciphertext | tag.

Unused slots are random bytes and used slots are AES-GCM output, so the two
are computationally indistinguishable without the key.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import posixpath
import threading
import time
import zlib
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import IntegrityError, VaultAuthError, VaultFullError
from .kdf import derive_keys

BLOCK_SIZE = 4096
NONCE_LEN = 12
TAG_LEN = 16
PAYLOAD = BLOCK_SIZE - NONCE_LEN - TAG_LEN  # 4068 plaintext bytes per block
SALT_LEN = 32
INDEX_SLACK = 4  # blocks kept in reserve between the index and the data
MIN_REGION_BLOCKS = 16


def _oserr(code: int, path: str = "") -> OSError:
    return OSError(code, os.strerror(code), path)


def init_vault(path: str, size_mb: float = 10, *, overwrite: bool = False) -> int:
    """Fill ``path`` with ``size_mb`` MiB of cryptographically random bytes."""
    if os.path.exists(path) and not overwrite:
        raise FileExistsError(path)
    blocks = max(int(size_mb * 1024 * 1024) // BLOCK_SIZE, 2)
    with open(path, "wb") as f:
        for _ in range(blocks):
            f.write(os.urandom(BLOCK_SIZE))
        f.flush()
        os.fsync(f.fileno())
    return blocks * BLOCK_SIZE


def wipe_vault(path: str) -> None:
    """Crypto-erase every volume by destroying the salt all keys depend on."""
    with open(path, "r+b") as f:
        f.seek(0)
        f.write(os.urandom(BLOCK_SIZE))
        f.flush()
        os.fsync(f.fileno())


def keyed_permutation(key: bytes, n: int) -> list[int]:
    """Fisher-Yates shuffle of ``range(n)`` driven by SHAKE-256 keyed with ``key``."""
    stream = hashlib.shake_256(b"ztfs/v1/perm" + key).digest(8 * n)
    perm = list(range(n))
    for i in range(n - 1, 0, -1):
        j = int.from_bytes(stream[8 * i : 8 * i + 8], "little") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def _norm(path: str) -> str:
    return posixpath.normpath("/" + path.lstrip("/")) if path else "/"


def _encode_runs(blocks: list[int]) -> list[list[int]]:
    """Run-length encode a block list as ``[start, count]`` descending runs."""
    runs: list[list[int]] = []
    for b in blocks:
        if runs and runs[-1][0] - runs[-1][1] == b:
            runs[-1][1] += 1
        else:
            runs.append([b, 1])
    return runs


def _decode_runs(runs: list[list[int]]) -> list[int]:
    out: list[int] = []
    for start, count in runs:
        out.extend(range(start, start - count, -1))
    return out


class Volume:
    """One password-protected volume inside a vault file."""

    def __init__(self) -> None:  # use Volume.create() / Volume.open()
        raise TypeError("use Volume.create() or Volume.open()")

    # ------------------------------------------------------------------ setup
    @classmethod
    def _bare(cls, path: str, password: str, region: int, levels: int, kdf: str) -> "Volume":
        self = object.__new__(cls)
        self.path = path
        self.region = region
        self.levels = levels
        self.kdf = kdf
        self.autocommit = True
        self._lock = threading.RLock()
        self._fh = open(path, "r+b")
        size = os.fstat(self._fh.fileno()).st_size
        total = size // BLOCK_SIZE
        if not 0 <= region < levels:
            raise ValueError(f"region must be in [0, {levels})")
        self._region_blocks = (total - 1) // levels
        if self._region_blocks < MIN_REGION_BLOCKS:
            self._fh.close()
            raise ValueError("vault too small for this many levels")
        self._region_start = 1 + region * self._region_blocks
        self._fh.seek(0)
        salt = self._fh.read(SALT_LEN)
        enc_key, perm_key = derive_keys(password, salt, kdf)
        self._aead = AESGCM(enc_key)
        self._perm = keyed_permutation(perm_key, self._region_blocks)
        self._index: dict = {}
        self._top = 0
        self._free: list[int] = []
        self._ib = 0
        self._pending_erase: set[int] = set()
        self._dirty = False
        return self

    @classmethod
    def create(cls, path: str, password: str, *, region: int = 0, levels: int = 2,
               kdf: str = "standard") -> "Volume":
        """Create an empty volume in ``region``. Refuses to clobber an existing one."""
        self = cls._bare(path, password, region, levels, kdf)
        try:
            self._load()
        except VaultAuthError:
            pass
        else:
            self.close()
            raise FileExistsError("a volume with this password already exists in this region")
        self._index = {"v": 1, "top": 0, "free": [], "dirs": {}, "files": {}}
        self._top, self._free = 0, []
        self._write_index()
        return self

    @classmethod
    def open(cls, path: str, password: str, *, region: int = 0, levels: int = 2,
             kdf: str = "standard") -> "Volume":
        """Open a volume. Raises :class:`VaultAuthError` if none matches."""
        self = cls._bare(path, password, region, levels, kdf)
        try:
            self._load()
        except Exception:
            self.close()
            raise
        return self

    def __enter__(self) -> "Volume":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if getattr(self, "_fh", None) and not self._fh.closed:
                try:
                    if self._dirty:
                        self.commit()
                finally:
                    self._fh.close()

    # --------------------------------------------------------------- raw I/O
    def _slot(self, logical: int) -> int:
        return self._region_start + self._perm[logical]

    @staticmethod
    def _aad(logical: int) -> bytes:
        return b"ztfs1" + logical.to_bytes(8, "big")

    def _write_block(self, logical: int, payload: bytes) -> None:
        if len(payload) > PAYLOAD:
            raise ValueError("payload larger than one block")
        payload = payload.ljust(PAYLOAD, b"\x00")
        nonce = os.urandom(NONCE_LEN)
        record = nonce + self._aead.encrypt(nonce, payload, self._aad(logical))
        self._fh.seek(self._slot(logical) * BLOCK_SIZE)
        self._fh.write(record)

    def _read_block(self, logical: int) -> bytes:
        self._fh.seek(self._slot(logical) * BLOCK_SIZE)
        raw = self._fh.read(BLOCK_SIZE)
        try:
            return self._aead.decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], self._aad(logical))
        except InvalidTag:
            raise IntegrityError(f"block {logical} failed authentication") from None

    def _noise_block(self, logical: int) -> None:
        self._fh.seek(self._slot(logical) * BLOCK_SIZE)
        self._fh.write(os.urandom(BLOCK_SIZE))

    # ----------------------------------------------------------------- index
    def _load(self) -> None:
        try:
            first = self._read_block(0)
        except IntegrityError:
            raise VaultAuthError("wrong password, or no volume exists here") from None
        length = int.from_bytes(first[:8], "big")
        if length > self._region_blocks * PAYLOAD:
            raise VaultAuthError("wrong password, or no volume exists here")
        raw = bytearray(first[8:])
        logical = 1
        while len(raw) < length:
            raw += self._read_block(logical)
            logical += 1
        self._index = json.loads(zlib.decompress(bytes(raw[:length])))
        for meta in self._index["files"].values():
            meta["blocks"] = _decode_runs(meta["blocks"])
        self._top = self._index["top"]
        self._free = list(self._index["free"])
        self._ib = logical
        self._dirty = False

    def _serialise(self) -> list[bytes]:
        idx = dict(self._index, top=self._top, free=sorted(self._free, reverse=True))
        idx["files"] = {
            p: dict(m, blocks=_encode_runs(m["blocks"])) for p, m in self._index["files"].items()
        }
        body = zlib.compress(json.dumps(idx, separators=(",", ":")).encode(), 6)
        blob = len(body).to_bytes(8, "big") + body
        return [blob[i : i + PAYLOAD] for i in range(0, len(blob), PAYLOAD)]

    def _write_index(self) -> None:
        chunks = self._serialise()
        if len(chunks) + self._top > self._region_blocks:
            raise VaultFullError("not enough room left for the index")
        for logical, chunk in enumerate(chunks):
            self._write_block(logical, chunk)
        self._ib = len(chunks)
        self._fh.flush()

    def commit(self) -> None:
        """Persist the index, then erase blocks freed since the last commit."""
        with self._lock:
            self._write_index()
            for logical in self._pending_erase:
                self._noise_block(logical)
            self._pending_erase.clear()
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._dirty = False

    def _touch(self) -> None:
        self._dirty = True
        if self.autocommit:
            self.commit()

    # ------------------------------------------------------------ allocation
    def _alloc(self) -> int:
        if self._free:
            logical = self._free.pop()
            self._pending_erase.discard(logical)  # reused: must not be wiped at commit
            return logical
        if self._top + self._ib + INDEX_SLACK >= self._region_blocks:
            raise VaultFullError("volume is full")
        logical = self._region_blocks - 1 - self._top
        self._top += 1
        return logical

    def _release(self, blocks: list[int]) -> None:
        self._free.extend(blocks)
        self._pending_erase.update(blocks)

    # ------------------------------------------------------------ path model
    def _entry(self, path: str) -> dict:
        p = _norm(path)
        if p in self._index["files"]:
            return self._index["files"][p]
        if p in self._index["dirs"] or p == "/":
            raise _oserr(errno.EISDIR, p)
        raise _oserr(errno.ENOENT, p)

    def _check_parent(self, p: str) -> None:
        parent = posixpath.dirname(p)
        if parent != "/" and parent not in self._index["dirs"]:
            if parent in self._index["files"]:
                raise _oserr(errno.ENOTDIR, p)
            raise _oserr(errno.ENOENT, p)

    def exists(self, path: str) -> bool:
        p = _norm(path)
        return p == "/" or p in self._index["files"] or p in self._index["dirs"]

    def is_dir(self, path: str) -> bool:
        p = _norm(path)
        return p == "/" or p in self._index["dirs"]

    def stat(self, path: str) -> dict:
        p = _norm(path)
        with self._lock:
            if self.is_dir(p):
                meta = self._index["dirs"].get(p, {"mtime": 0})
                return {"type": "dir", "size": 0, "mtime": meta["mtime"]}
            m = self._entry(p)
            return {"type": "file", "size": m["size"], "mtime": m["mtime"]}

    def ls(self, path: str = "/") -> list[dict]:
        p = _norm(path)
        with self._lock:
            if not self.is_dir(p):
                raise _oserr(errno.ENOTDIR if p in self._index["files"] else errno.ENOENT, p)
            out = []
            for coll, kind in ((self._index["dirs"], "dir"), (self._index["files"], "file")):
                for q, m in coll.items():
                    if posixpath.dirname(q) == p and q != "/":
                        out.append({"name": posixpath.basename(q), "type": kind,
                                    "size": m.get("size", 0), "mtime": m["mtime"]})
            return sorted(out, key=lambda e: (e["type"] != "dir", e["name"]))

    def walk(self) -> list[str]:
        with self._lock:
            return sorted(self._index["files"])

    def mkdir(self, path: str) -> None:
        p = _norm(path)
        with self._lock:
            if self.exists(p):
                raise _oserr(errno.EEXIST, p)
            self._check_parent(p)
            self._index["dirs"][p] = {"mtime": time.time()}
            self._touch()

    def rmdir(self, path: str) -> None:
        p = _norm(path)
        with self._lock:
            if p not in self._index["dirs"]:
                raise _oserr(errno.ENOENT if not self.exists(p) else errno.ENOTDIR, p)
            if self.ls(p):
                raise _oserr(errno.ENOTEMPTY, p)
            del self._index["dirs"][p]
            self._touch()

    def rename(self, src: str, dst: str) -> None:
        s, d = _norm(src), _norm(dst)
        with self._lock:
            if not self.exists(s):
                raise _oserr(errno.ENOENT, s)
            self._check_parent(d)
            if s in self._index["files"]:
                if d in self._index["dirs"]:
                    raise _oserr(errno.EISDIR, d)
                old = self._index["files"].pop(d, None)
                if old:
                    self._release(old["blocks"])
                self._index["files"][d] = self._index["files"].pop(s)
            else:
                if d == s or d.startswith(s + "/"):
                    raise _oserr(errno.EINVAL, d)
                if self.exists(d):
                    raise _oserr(errno.EEXIST, d)
                for coll in (self._index["dirs"], self._index["files"]):
                    for q in [q for q in coll if q == s or q.startswith(s + "/")]:
                        coll[d + q[len(s):]] = coll.pop(q)
            self._touch()

    # ------------------------------------------------------------- file data
    def put(self, path: str, data: bytes | BinaryIO) -> int:
        """Store ``data`` at ``path``, replacing any existing file."""
        p = _norm(path)
        stream: BinaryIO = io.BytesIO(data) if isinstance(data, (bytes, bytearray)) else data
        with self._lock:
            if p in self._index["dirs"] or p == "/":
                raise _oserr(errno.EISDIR, p)
            self._check_parent(p)
            blocks: list[int] = []
            size = 0
            try:
                while True:
                    chunk = stream.read(PAYLOAD)
                    if not chunk:
                        break
                    logical = self._alloc()
                    blocks.append(logical)
                    self._write_block(logical, chunk)
                    size += len(chunk)
            except BaseException:
                self._free.extend(blocks)  # nothing referenced them yet
                self._pending_erase.update(blocks)
                raise
            old = self._index["files"].get(p)
            self._index["files"][p] = {"size": size, "blocks": blocks, "mtime": time.time()}
            if old:
                self._release(old["blocks"])
            self._touch()
            return size

    def create_empty(self, path: str) -> None:
        p = _norm(path)
        with self._lock:
            if self.exists(p):
                raise _oserr(errno.EEXIST, p)
            self._check_parent(p)
            self._index["files"][p] = {"size": 0, "blocks": [], "mtime": time.time()}
            self._touch()

    def read(self, path: str, offset: int = 0, size: int = -1) -> bytes:
        with self._lock:
            m = self._entry(path)
            end = m["size"] if size < 0 else min(offset + size, m["size"])
            if offset >= end:
                return b""
            out = bytearray()
            for i in range(offset // PAYLOAD, (end - 1) // PAYLOAD + 1):
                block = self._read_block(m["blocks"][i])
                lo = max(offset - i * PAYLOAD, 0)
                hi = min(end - i * PAYLOAD, PAYLOAD)
                out += block[lo:hi]
            return bytes(out)

    def get(self, path: str) -> bytes:
        return self.read(path, 0, -1)

    def write(self, path: str, offset: int, data: bytes) -> int:
        """POSIX-style positional write; extends (zero-filling) as needed."""
        with self._lock:
            m = self._entry(path)
            end = offset + len(data)
            if end > m["size"]:
                self._resize(m, end)
            pos = 0
            while pos < len(data):
                cur = offset + pos
                i, lo = divmod(cur, PAYLOAD)
                take = min(PAYLOAD - lo, len(data) - pos)
                logical = m["blocks"][i]
                block = bytearray(self._read_block(logical)) if (lo or take < PAYLOAD) else bytearray(PAYLOAD)
                block[lo : lo + take] = data[pos : pos + take]
                self._write_block(logical, bytes(block))
                pos += take
            m["mtime"] = time.time()
            self._touch()
            return len(data)

    def truncate(self, path: str, size: int) -> None:
        with self._lock:
            m = self._entry(path)
            self._resize(m, size)
            m["mtime"] = time.time()
            self._touch()

    def _resize(self, m: dict, size: int) -> None:
        need = -(-size // PAYLOAD)
        if need > len(m["blocks"]):
            fresh: list[int] = []
            try:
                for _ in range(need - len(m["blocks"])):
                    logical = self._alloc()
                    fresh.append(logical)
                    self._write_block(logical, b"")
            except BaseException:
                self._free.extend(fresh)
                self._pending_erase.update(fresh)
                raise
            m["blocks"].extend(fresh)
        elif need < len(m["blocks"]):
            self._release(m["blocks"][need:])
            del m["blocks"][need:]
        if size < m["size"] and size % PAYLOAD:
            i = size // PAYLOAD
            block = bytearray(self._read_block(m["blocks"][i]))
            block[size % PAYLOAD :] = bytes(PAYLOAD - size % PAYLOAD)
            self._write_block(m["blocks"][i], bytes(block))
        m["size"] = size

    def rm(self, path: str) -> None:
        """Delete a file and overwrite its blocks with fresh noise."""
        p = _norm(path)
        with self._lock:
            m = self._entry(p)
            del self._index["files"][p]
            self._release(m["blocks"])
            self._touch()

    # ----------------------------------------------------------- maintenance
    def usage(self) -> dict:
        with self._lock:
            used = sum(len(m["blocks"]) for m in self._index["files"].values())
            return {
                "region_blocks": self._region_blocks,
                "index_blocks": self._ib,
                "data_blocks_used": used,
                "data_blocks_free": self._region_blocks - self._ib - used,
                "payload_bytes_per_block": PAYLOAD,
                "capacity_bytes": (self._region_blocks - self._ib - INDEX_SLACK) * PAYLOAD,
                "files": len(self._index["files"]),
                "dirs": len(self._index["dirs"]),
            }

    def scrub(self) -> int:
        """Overwrite every free slot of this region with fresh noise.

        Makes the region's write pattern uniform, so a later snapshot does not
        show that only used slots changed. Returns the number of slots rewritten.
        """
        with self._lock:
            if self._dirty:
                self.commit()
            live = set(range(self._ib))
            for m in self._index["files"].values():
                live.update(m["blocks"])
            count = 0
            for logical in range(self._region_blocks):
                if logical not in live:
                    self._noise_block(logical)
                    count += 1
            self._fh.flush()
            os.fsync(self._fh.fileno())
            return count
