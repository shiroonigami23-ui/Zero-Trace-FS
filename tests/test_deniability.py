import os

import pytest

from ztfs import PAYLOAD, VaultAuthError, Volume, wipe_vault
from ztfs.analysis import noise_report, vault_report
from ztfs.vault import BLOCK_SIZE

F = {"kdf": "fast"}
# 5 sigma on a chi-square statistic with 255 d.o.f. (sd ~ 22.6): ~1e-6 false-alarm rate
Z_LIMIT = 5


def test_two_volumes_coexist_without_corruption(vault):
    outer_files = {f"/o{i}": os.urandom(40_000 + i) for i in range(6)}
    hidden_files = {f"/h{i}": os.urandom(30_000 + i) for i in range(6)}
    with Volume.create(vault, "outer-pw", region=0, **F) as o:
        for k, d in outer_files.items():
            o.put(k, d)
    with Volume.create(vault, "hidden-pw", region=1, **F) as h:
        for k, d in hidden_files.items():
            h.put(k, d)
    with Volume.open(vault, "outer-pw", region=0, **F) as o:  # written before hidden existed
        assert all(o.get(k) == d for k, d in outer_files.items())
        for i in range(6):  # keep writing the outer volume afterwards
            o.put(f"/more{i}", os.urandom(25_000))
    with Volume.open(vault, "hidden-pw", region=1, **F) as h:
        assert all(h.get(k) == d for k, d in hidden_files.items())


def test_outer_password_does_not_open_hidden_region(vault):
    Volume.create(vault, "outer-pw", region=0, **F).close()
    Volume.create(vault, "hidden-pw", region=1, **F).close()
    with pytest.raises(VaultAuthError):
        Volume.open(vault, "outer-pw", region=1, **F)
    with pytest.raises(VaultAuthError):
        Volume.open(vault, "hidden-pw", region=0, **F)


def test_fresh_and_populated_vaults_are_both_noise(vault):
    fresh = vault_report(vault)
    with Volume.create(vault, "o", region=0, **F) as o:
        o.put("/a", b"\x00" * 200_000)  # worst case: perfectly regular plaintext
        o.put("/b", b"A" * 200_000)
    with Volume.create(vault, "h", region=1, **F) as h:
        h.put("/c", bytes(range(256)) * 800)
    used = vault_report(vault)
    for rep in (fresh, used):
        assert abs(rep["chi2_z"]) < Z_LIMIT
        assert rep["entropy_bits_per_byte"] > 7.99
        assert abs(rep["bit_balance"] - 0.5) < 0.002
        assert rep["duplicate_blocks"] == 0


def test_used_and_unused_slots_are_statistically_alike(vault):
    with Volume.create(vault, "o", **F) as v:
        v.put("/a", b"\x00" * 600_000)
        live = {v._slot(b) for m in v._index["files"].values() for b in m["blocks"]}
        live |= {v._slot(b) for b in range(v._ib)}
        free = [s for s in range(v._region_start, v._region_start + v._region_blocks) if s not in live]
    raw = open(vault, "rb").read()
    used_bytes = b"".join(raw[s * BLOCK_SIZE : (s + 1) * BLOCK_SIZE] for s in sorted(live))
    free_bytes = b"".join(raw[s * BLOCK_SIZE : (s + 1) * BLOCK_SIZE] for s in free)
    for part in (used_bytes, free_bytes):
        assert len(part) > 200_000
        assert abs(noise_report(part)["chi2_z"]) < Z_LIMIT


def test_detector_catches_structured_data():
    rep = noise_report(b"\x00" * 100_000 + os.urandom(100_000))
    assert abs(rep["chi2_z"]) > Z_LIMIT


def test_ciphertext_never_repeats_for_identical_plaintext(vault):
    with Volume.create(vault, "o", **F) as v:
        v.put("/a", b"same" * 4000)
        v.put("/b", b"same" * 4000)
        slots = [v._slot(b) for m in v._index["files"].values() for b in m["blocks"]]
    raw = open(vault, "rb").read()
    records = [raw[s * BLOCK_SIZE : (s + 1) * BLOCK_SIZE] for s in slots]
    assert len(set(records)) == len(records)


def test_wipe_makes_every_volume_unrecoverable(vault):
    with Volume.create(vault, "o", **F) as v:
        v.put("/a", b"data")
    wipe_vault(vault)
    with pytest.raises(VaultAuthError):
        Volume.open(vault, "o", **F)


def test_different_vaults_derive_different_layouts(tmp_path):
    from ztfs import init_vault
    layouts = []
    for name in ("a.bin", "b.bin"):
        p = str(tmp_path / name)
        init_vault(p, 2)
        with Volume.create(p, "same-password", **F) as v:
            v.put("/f", os.urandom(40_000))
            layouts.append([v._slot(b) for b in v._index["files"]["/f"]["blocks"]])
    assert layouts[0] != layouts[1]  # per-vault salt separates identical passwords
