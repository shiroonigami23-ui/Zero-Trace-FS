import errno
import os

import pytest

from ztfs import PAYLOAD, IntegrityError, VaultAuthError, VaultFullError, Volume
from ztfs.vault import BLOCK_SIZE, keyed_permutation

F = {"kdf": "fast"}


def sizes():
    return [0, 1, 17, PAYLOAD - 1, PAYLOAD, PAYLOAD + 1, 3 * PAYLOAD, 100_000]


@pytest.mark.parametrize("n", sizes())
def test_roundtrip(vault, n):
    data = os.urandom(n)
    with Volume.create(vault, "pw", **F) as v:
        assert v.put("/f.bin", data) == n
        assert v.get("/f.bin") == data
    with Volume.open(vault, "pw", **F) as v:  # survives reopen
        assert v.get("/f.bin") == data


def test_wrong_password_and_missing_volume_are_indistinguishable(vault):
    Volume.create(vault, "right", **F).close()
    with pytest.raises(VaultAuthError) as wrong:
        Volume.open(vault, "wrong", **F)
    with pytest.raises(VaultAuthError) as missing:
        Volume.open(vault, "anything", region=1, **F)  # nothing was ever created there
    assert str(wrong.value) == str(missing.value)


def test_create_refuses_to_clobber(vault):
    Volume.create(vault, "pw", **F).close()
    with pytest.raises(FileExistsError):
        Volume.create(vault, "pw", **F)


def test_replace_overwrite_frees_old_blocks(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.put("/f", os.urandom(50_000))
        before = v.usage()["data_blocks_used"]
        v.put("/f", b"tiny")
        assert v.usage()["data_blocks_used"] == 1 < before
        assert v.get("/f") == b"tiny"


def test_directories(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.mkdir("/docs")
        v.mkdir("/docs/a")
        v.put("/docs/a/x.txt", b"x")
        assert [e["name"] for e in v.ls("/docs")] == ["a"]
        with pytest.raises(OSError) as e:
            v.rmdir("/docs")
        assert e.value.errno == errno.ENOTEMPTY
        with pytest.raises(OSError) as e:
            v.put("/nope/x", b"1")
        assert e.value.errno == errno.ENOENT
        v.rename("/docs", "/papers")
        assert v.get("/papers/a/x.txt") == b"x"
        assert not v.exists("/docs")
        v.rm("/papers/a/x.txt")
        v.rmdir("/papers/a")
        v.rmdir("/papers")
        assert v.ls("/") == []


def test_path_traversal_is_confined(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.put("/../../escape.txt", b"x")
        assert v.walk() == ["/escape.txt"]  # ".." cannot climb above the volume root


def test_unicode_password_normalisation(vault):
    Volume.create(vault, "café", **F).close()  # precomposed
    Volume.open(vault, "café", **F).close()  # decomposed: same NFKC form


def test_positional_write_read_truncate(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.create_empty("/f")
        v.write("/f", 10, b"abc")
        assert v.get("/f") == bytes(10) + b"abc"  # hole is zero-filled
        v.write("/f", PAYLOAD - 1, b"XYZ")  # straddles a block boundary
        assert v.read("/f", PAYLOAD - 1, 3) == b"XYZ"
        v.truncate("/f", 5)
        assert v.get("/f") == bytes(5)
        v.truncate("/f", 20)  # re-extending must not resurrect old bytes
        assert v.get("/f") == bytes(20)


def test_streaming_put(vault, tmp_path):
    src = tmp_path / "big.bin"
    data = os.urandom(1_500_000)
    src.write_bytes(data)
    with Volume.create(vault, "pw", **F) as v, open(src, "rb") as f:
        v.put("/big", f)
        assert v.get("/big") == data


def test_volume_full_then_recovers(vault):
    with Volume.create(vault, "pw", **F) as v:
        cap = v.usage()["capacity_bytes"]
        with pytest.raises(VaultFullError):
            v.put("/huge", os.urandom(cap + PAYLOAD * 10))
        assert not v.exists("/huge")
        v.put("/ok", os.urandom(cap // 2))  # still usable after the failed put
        assert len(v.get("/ok")) == cap // 2


def test_data_block_tampering_is_detected(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.put("/f", b"secret" * 1000)
        slot = v._slot(v._index["files"]["/f"]["blocks"][0])
    with open(vault, "r+b") as f:
        f.seek(slot * BLOCK_SIZE + 100)
        b = f.read(1)
        f.seek(slot * BLOCK_SIZE + 100)
        f.write(bytes([b[0] ^ 1]))
    with Volume.open(vault, "pw", **F) as v:
        with pytest.raises(IntegrityError):
            v.get("/f")


def test_swapping_blocks_is_detected(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.put("/f", os.urandom(2 * PAYLOAD))
        a, b = (v._slot(x) for x in v._index["files"]["/f"]["blocks"])
    with open(vault, "r+b") as f:
        f.seek(a * BLOCK_SIZE); ra = f.read(BLOCK_SIZE)
        f.seek(b * BLOCK_SIZE); rb = f.read(BLOCK_SIZE)
        f.seek(a * BLOCK_SIZE); f.write(rb)
        f.seek(b * BLOCK_SIZE); f.write(ra)
    with Volume.open(vault, "pw", **F) as v:
        with pytest.raises(IntegrityError):
            v.get("/f")


def test_rm_overwrites_blocks_with_noise(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.put("/f", b"A" * 5000)
        blocks = list(v._index["files"]["/f"]["blocks"])
        slots = [v._slot(b) for b in blocks]
        with open(vault, "rb") as f:
            before = []
            for s in slots:
                f.seek(s * BLOCK_SIZE); before.append(f.read(BLOCK_SIZE))
        v.rm("/f")
    with open(vault, "rb") as f:
        for s, old in zip(slots, before):
            f.seek(s * BLOCK_SIZE)
            assert f.read(BLOCK_SIZE) != old


def test_block_reuse_after_delete_does_not_erase_live_data(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.autocommit = False
        v.put("/a", os.urandom(20_000))
        v.commit()
        v.rm("/a")  # frees blocks, erase deferred to commit
        data = os.urandom(20_000)
        v.put("/b", data)  # reuses the freed blocks before the commit
        v.commit()
        assert v.get("/b") == data


def test_plaintext_never_appears_in_vault(vault):
    marker = b"TOP-SECRET-MARKER-0123456789"
    with Volume.create(vault, "pw", **F) as v:
        v.put("/classified-name.txt", marker * 200)
    raw = open(vault, "rb").read()
    assert marker not in raw
    assert b"classified-name" not in raw


def test_permutation_is_a_keyed_bijection():
    p1, p2 = keyed_permutation(b"k" * 32, 500), keyed_permutation(b"j" * 32, 500)
    assert sorted(p1) == list(range(500))
    assert p1 != p2
    assert p1 == keyed_permutation(b"k" * 32, 500)


def test_scrub_rewrites_only_free_slots(vault):
    with Volume.create(vault, "pw", **F) as v:
        v.put("/f", os.urandom(30_000))
        data = v.get("/f")
        n = v.scrub()
        assert n == v.usage()["region_blocks"] - v.usage()["index_blocks"] - v.usage()["data_blocks_used"]
        assert v.get("/f") == data


def test_vault_too_small_for_levels(tmp_path):
    from ztfs import init_vault
    p = str(tmp_path / "tiny.bin")
    init_vault(p, 0.05)
    with pytest.raises(ValueError):
        Volume.create(p, "pw", **F)
