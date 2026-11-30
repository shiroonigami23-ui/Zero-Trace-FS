"""Real kernel mount; runs only where libfuse and /dev/fuse exist (e.g. CI)."""

import os
import shutil
import threading
import time

import pytest

from ztfs import Volume

fuse = pytest.importorskip("fuse", exc_type=(ImportError, OSError))
pytestmark = pytest.mark.skipif(
    not os.path.exists("/dev/fuse") or not shutil.which("fusermount3") and not shutil.which("fusermount"),
    reason="FUSE not available",
)


def test_mount_read_write_unmount(vault, tmp_path):
    from ztfs.fuseops import mount

    mnt = tmp_path / "mnt"
    mnt.mkdir()
    vol = Volume.create(vault, "pw", kdf="fast")
    t = threading.Thread(target=mount, args=(vol, str(mnt)), daemon=True)
    t.start()
    for _ in range(100):
        if os.path.ismount(mnt):
            break
        time.sleep(0.1)
    assert os.path.ismount(mnt)
    try:
        (mnt / "hello.txt").write_text("through the kernel")
        (mnt / "sub").mkdir()
        (mnt / "sub" / "blob").write_bytes(os.urandom(50_000))
        assert (mnt / "hello.txt").read_text() == "through the kernel"
        assert sorted(os.listdir(mnt)) == ["hello.txt", "sub"]
    finally:
        os.system(f"fusermount3 -u {mnt} || fusermount -u {mnt}")
        t.join(timeout=10)
    with Volume.open(vault, "pw", kdf="fast") as again:
        assert again.get("/hello.txt") == b"through the kernel"
        assert len(again.get("/sub/blob")) == 50_000
