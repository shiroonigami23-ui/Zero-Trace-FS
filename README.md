<div align="center">

<img src="assets/hero.png" alt="Zero-Trace FS — Phantom Vault" width="100%">

# 👻 Zero-Trace FS — Phantom Vault

### A deniable encrypted vault where every stored byte is indistinguishable from random noise

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white) ![AES-GCM](https://img.shields.io/badge/AES--256--GCM-222222?style=for-the-badge) ![Argon2id](https://img.shields.io/badge/Argon2id-5A2D82?style=for-the-badge) ![Quarto](https://img.shields.io/badge/Quarto-39729E?style=for-the-badge&logo=quarto&logoColor=white)

[![CI](https://img.shields.io/github/actions/workflow/status/shiroonigami23-ui/Zero-Trace-FS/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/shiroonigami23-ui/Zero-Trace-FS/actions) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE) ![Last commit](https://img.shields.io/github/last-commit/shiroonigami23-ui/Zero-Trace-FS?style=flat-square) ![Version](https://img.shields.io/badge/version-1.0.0-blueviolet?style=flat-square) ![Tests](https://img.shields.io/badge/tests-41-brightgreen?style=flat-square)

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/shiroonigami23-ui/Zero-Trace-FS?quickstart=1)

[**📄 Read the report**](https://shiroonigami23-ui.github.io/Zero-Trace-FS/) · [**Features**](#-features) · [**How it works**](#-how-it-works) · [**Quick start**](#-quick-start) · [**Results**](#-results) · [**Security**](#-security-model) · [**Roadmap**](#-roadmap)

</div>

---

## 📖 Overview

Encrypting a file hides its contents but not the fact that something is hidden. **Zero-Trace FS** is a single `vault.bin` of pure random bytes with **no header, no magic number and no cleartext index**. Files live in AES-256-GCM records scattered by a password-keyed permutation, and a second password can open a **hidden volume** in the same file. Without a password, a full vault, an empty vault and a vault with a hidden volume are statistically the same thing.

<p align="center"><img src="assets/paper_preview.png" alt="First page of the Zero-Trace FS report" width="46%"></p>

The full design, evaluation and limits are written up as a short paper, published as a website and PDF: **<https://shiroonigami23-ui.github.io/Zero-Trace-FS/>**.

## ✨ Features

| Feature | Detail |
|---|---|
| **No structure** | no header or signature; unused slots are random, used slots are AES-GCM output |
| **Hidden volumes** | outer and hidden password in one vault, in disjoint regions so neither can overwrite the other |
| **Authenticated** | per-record GCM tag, logical block number bound as associated data, tamper and swap detection |
| **Argon2id** | memory-hard key derivation (RFC 9106) with HKDF key separation; `standard`, `paranoid` profiles |
| **Real file system** | directories, rename, positional read/write, truncate, streaming `put` |
| **Secure delete** | freed blocks are overwritten with noise; `ztfs wipe` destroys the salt and every volume with it |
| **CLI + FUSE** | `ztfs put/get/ls/rm/mv/scrub/audit/mount` and a kernel mount through fusepy |
| **Noise auditor** | `ztfs audit` checks entropy, chi-square, bit balance and repeated blocks |
| **Streamlit UI** | store, list, download and delete files in the browser |

## 🔬 How it works

```mermaid
flowchart LR
  PW[password] --> KDF[Argon2id + vault salt] --> HK[HKDF-SHA256]
  HK --> KE[AES-256-GCM key]
  HK --> KP[permutation key]
  KP --> PERM[keyed permutation of the region's slots]
  F[file] --> REC[4 KiB records: nonce + ciphertext + tag]
  KE --> REC
  PERM --> V[(vault.bin: uniform noise)]
  REC --> V
```

```text
slot 0      salt + noise
region 0    volume A   (outer)
region 1    volume B   (hidden)
```

Index blocks grow up from logical block 0, data blocks grow down from the end of the region. Opening a volume means decrypting logical block 0: a failed tag gives the same error for "wrong password" and "no volume here". More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## 🚀 Quick start

```bash
git clone https://github.com/shiroonigami23-ui/Zero-Trace-FS.git
cd Zero-Trace-FS
pip install -e .            # add '.[fuse]' for mounting, '.[ui]' for the web app

ztfs init --size 64                      # 64 MiB of random bytes -> vault.bin
ztfs create                              # outer volume (prompts for a password)
ztfs create --level 1                    # hidden volume with a different password
ztfs put report.pdf                      # store a file
ztfs ls
ztfs get /report.pdf out.pdf
ztfs put --level 1 secret.txt            # same commands work on the hidden volume
ztfs audit                               # verify the file still looks like noise
ztfs mount ~/vault                       # needs fusepy and libfuse
```

Passwords come from a prompt, `--password-file`, or `ZTFS_PASSWORD`. The Argon2id profile (`--kdf`) and `--levels` are not stored in the vault, so use the same values each time.

Python API:

```python
from ztfs import Volume, init_vault

init_vault("vault.bin", size_mb=32)
with Volume.create("vault.bin", "outer password") as outer:
    outer.put("/notes.txt", b"nothing to see")
with Volume.create("vault.bin", "hidden password", region=1) as hidden:
    hidden.put("/plans.txt", b"the real data")
with Volume.open("vault.bin", "hidden password", region=1) as v:
    print(v.get("/plans.txt"))
```

Web app: `pip install -e '.[ui]' && streamlit run app.py`.

## 📊 Results

Produced by `python bench/run_eval.py` (raw numbers in [bench/results.json](bench/results.json)).

| Vault contents | Entropy (bits/byte) | chi-square z | repeated 4 KiB blocks |
|---|---|---|---|
| fresh, never written | 7.999979 | -0.53 | 0 |
| zeros stored in both volumes | 7.999973 | 2.42 | 0 |
| repeated text | 7.999980 | -0.90 | 0 |
| random data | 7.999975 | 1.69 | 0 |

<table>
<tr>
<td width="50%"><img src="docs/figures/used_vs_free.png" alt="Used versus unused slots"><br><sub>Used and unused slots follow the same distribution across 60 vaults.</sub></td>
<td width="50%"><img src="docs/figures/throughput.png" alt="Throughput"><br><sub>Read and write throughput (fast KDF profile, 2-core VM).</sub></td>
</tr>
</table>

Default Argon2id unlock takes about 0.1 s; the `paranoid` profile about 0.7 s on the same machine.

## 🛡 Security model

Protects against an adversary holding **one copy** of the vault and no password. It does **not** defend against adversaries comparing several snapshots, operating-system leakage (recent files, indexers), rollback to an older copy, or weak passwords, and it has had no independent audit. The full threat model and the self-review findings are in [SECURITY.md](SECURITY.md).

## 🗂 Project structure

```text
ztfs/        vault format, KDF, CLI, FUSE layer, analysis
tests/       41 tests (round trips, deniability, tampering, CLI, FUSE)
bench/       evaluation script and results.json
docs/        architecture, roadmap, figures
index.qmd    the report (Quarto) -> GitHub Pages
app.py       Streamlit interface
```

## 🗺 Roadmap

v0.1, v0.2 and v1.0 are complete: encrypted index, hidden volumes, CLI, FUSE, Argon2id, tests, security review and the published report. Next up: write-only ORAM mode, more than two levels, journalled index writes. Details in [docs/ROADMAP.md](docs/ROADMAP.md).

## 📜 Changelog · License · Author

See [CHANGELOG.md](CHANGELOG.md). Distributed under the **MIT** license ([LICENSE](LICENSE)). Citation metadata in [CITATION.cff](CITATION.cff).

**Aryan Singh Chandel** (Shiro) — [github.com/shiroonigami23-ui](https://github.com/shiroonigami23-ui)
