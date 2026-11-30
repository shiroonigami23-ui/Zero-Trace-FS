"""POSIX operations over a :class:`Volume`, usable with fusepy.

The operations live in a plain class so they can be unit-tested without a FUSE
kernel module; :func:`mount` mixes them into ``fuse.Operations`` on demand.
"""

from __future__ import annotations

import errno
import os
import stat as st
import time

from .vault import PAYLOAD, Volume


class VolumeOperations:
    def __init__(self, volume: Volume):
        self.v = volume
        self.v.autocommit = False
        self._uid, self._gid = os.getuid(), os.getgid()

    # ---- metadata
    def getattr(self, path, fh=None):
        info = self.v.stat(path)
        if info["type"] == "dir":
            mode = st.S_IFDIR | 0o700
            nlink = 2
        else:
            mode = st.S_IFREG | 0o600
            nlink = 1
        t = info["mtime"] or time.time()
        return {"st_mode": mode, "st_nlink": nlink, "st_size": info["size"], "st_uid": self._uid,
                "st_gid": self._gid, "st_atime": t, "st_mtime": t, "st_ctime": t}

    def readdir(self, path, fh):
        return [".", ".."] + [e["name"] for e in self.v.ls(path)]

    def statfs(self, path):
        u = self.v.usage()
        return {"f_bsize": PAYLOAD, "f_frsize": PAYLOAD, "f_blocks": u["region_blocks"],
                "f_bfree": u["data_blocks_free"], "f_bavail": u["data_blocks_free"],
                "f_namemax": 255}

    def utimens(self, path, times=None):
        return 0

    def chmod(self, path, mode):
        return 0

    def chown(self, path, uid, gid):
        return 0

    # ---- namespace
    def mkdir(self, path, mode):
        self.v.mkdir(path)

    def rmdir(self, path):
        self.v.rmdir(path)

    def unlink(self, path):
        self.v.rm(path)

    def rename(self, old, new):
        self.v.rename(old, new)

    def create(self, path, mode, fi=None):
        self.v.create_empty(path)
        return 0

    def open(self, path, flags):
        self.v.stat(path)
        return 0

    # ---- data
    def read(self, path, size, offset, fh):
        return self.v.read(path, offset, size)

    def write(self, path, data, offset, fh):
        return self.v.write(path, offset, data)

    def truncate(self, path, length, fh=None):
        self.v.truncate(path, length)

    def flush(self, path, fh):
        self.v.commit()
        return 0

    fsync = lambda self, path, datasync, fh: self.flush(path, fh)  # noqa: E731

    def release(self, path, fh):
        self.v.commit()
        return 0

    def destroy(self, path):
        self.v.close()


def mount(volume: Volume, mountpoint: str, *, foreground: bool = True) -> None:
    """Mount ``volume`` at ``mountpoint`` (requires fusepy and libfuse)."""
    try:
        from fuse import FUSE, Operations
    except (ImportError, OSError) as exc:  # fusepy missing, or libfuse missing
        raise RuntimeError(
            "FUSE support needs the 'fusepy' package and libfuse (pip install 'zero-trace-fs[fuse]')"
        ) from exc
    ops = type("MountedVolume", (VolumeOperations, Operations), {})(volume)
    FUSE(ops, mountpoint, foreground=foreground, nothreads=False, fsname="ztfs")
