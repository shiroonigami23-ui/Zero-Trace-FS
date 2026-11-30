"""Reproduces every number and figure in the paper.

    python bench/run_eval.py            # writes bench/results.json and docs/figures/*.png
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from ztfs import PAYLOAD, Volume, init_vault
from ztfs.analysis import noise_report, vault_report
from ztfs.kdf import PROFILES
from ztfs.vault import BLOCK_SIZE

OUT = os.path.join(os.path.dirname(__file__), "..")
FIG = os.path.join(OUT, "docs", "figures")
os.makedirs(FIG, exist_ok=True)
plt.rcParams.update({"figure.dpi": 150, "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
results: dict = {}


def tmp_vault(mb: float) -> str:
    p = os.path.join(tempfile.mkdtemp(), "v.bin")
    init_vault(p, mb)
    return p


# 1. Noise statistics: fresh vs populated, across plaintext types -----------------
rows = []
for label, plain in (("fresh (never written)", None), ("zeros", b"\x00"), ("repeated text", b"the quick brown fox "),
                     ("counting bytes", bytes(range(256))), ("random", None)):
    p = tmp_vault(8)
    if label != "fresh (never written)":
        with Volume.create(p, "outer", kdf="fast") as o, Volume.create(p, "hidden", region=1, kdf="fast") as h:
            for vol in (o, h):
                data = os.urandom(1_500_000) if label == "random" else (plain * (1_500_000 // len(plain)))
                vol.put("/f", data)
    r = vault_report(p)
    rows.append({"plaintext": label, **r})
results["noise"] = rows

# 2. Used vs free slots: z-score distribution over many independent vaults --------
zu, zf = [], []
for _ in range(60):
    p = tmp_vault(3)
    with Volume.create(p, "o", kdf="fast") as v:
        v.put("/a", b"\x00" * 900_000)
        live = {v._slot(b) for m in v._index["files"].values() for b in m["blocks"]} | {v._slot(b) for b in range(v._ib)}
        free = [s for s in range(v._region_start, v._region_start + v._region_blocks) if s not in live]
    raw = open(p, "rb").read()
    cat = lambda slots: b"".join(raw[s * BLOCK_SIZE:(s + 1) * BLOCK_SIZE] for s in slots)
    zu.append(noise_report(cat(sorted(live)))["chi2_z"])
    zf.append(noise_report(cat(free))["chi2_z"])
results["used_vs_free"] = {"used_mean": statistics.mean(zu), "used_sd": statistics.pstdev(zu),
                           "free_mean": statistics.mean(zf), "free_sd": statistics.pstdev(zf), "trials": len(zu)}

fig, ax = plt.subplots(figsize=(5.2, 2.8))
ax.hist(zu, bins=14, alpha=0.7, label="slots holding ciphertext")
ax.hist(zf, bins=14, alpha=0.7, label="unused slots (random fill)")
ax.set_xlabel("standardised chi-square of byte histogram (z)")
ax.set_ylabel("vaults")
ax.legend(frameon=False)
fig.tight_layout()
fig.savefig(os.path.join(FIG, "used_vs_free.png"))
plt.close(fig)

# 3. Throughput ---------------------------------------------------------------------
thr = []
for mb in (0.1, 0.5, 2, 8):
    p = tmp_vault(40)
    data = os.urandom(int(mb * 1024 * 1024))
    with Volume.create(p, "pw", kdf="fast") as v:
        v.autocommit = False
        t0 = time.perf_counter(); v.put("/f", data); v.commit(); tw = time.perf_counter() - t0
        t0 = time.perf_counter(); v.get("/f"); tr = time.perf_counter() - t0
    thr.append({"mb": mb, "write_mb_s": mb / tw, "read_mb_s": mb / tr})
results["throughput"] = thr
fig, ax = plt.subplots(figsize=(5.2, 2.8))
xs = [t["mb"] for t in thr]
ax.plot(xs, [t["write_mb_s"] for t in thr], "o-", label="write (incl. index commit)")
ax.plot(xs, [t["read_mb_s"] for t in thr], "s-", label="read")
ax.set_xscale("log")
ax.set_xlabel("file size (MiB)")
ax.set_ylabel("MiB/s")
ax.set_ylim(bottom=0)
ax.legend(frameon=False)
fig.tight_layout()
fig.savefig(os.path.join(FIG, "throughput.png"))
plt.close(fig)

# 4. Unlock latency per KDF profile ---------------------------------------------------
lat = {}
for prof in PROFILES:
    q = tmp_vault(2)
    Volume.create(q, "pw", kdf=prof).close()
    ts = []
    for _ in range(3):
        t0 = time.perf_counter(); Volume.open(q, "pw", kdf=prof).close(); ts.append(time.perf_counter() - t0)
    lat[prof] = {**PROFILES[prof], "unlock_s": statistics.median(ts)}
results["unlock"] = lat

# 5. Capacity overhead -------------------------------------------------------------------
results["format"] = {"block_size": BLOCK_SIZE, "payload": PAYLOAD, "overhead_pct": 100 * (1 - PAYLOAD / BLOCK_SIZE)}

with open(os.path.join(os.path.dirname(__file__), "results.json"), "w") as f:
    json.dump(results, f, indent=2)
print(json.dumps(results, indent=2))
