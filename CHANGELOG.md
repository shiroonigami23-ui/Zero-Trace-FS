# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-11-30

### Added
- `ztfs` package: header-less vault format, keyed slot permutations, AES-256-GCM records with block-bound associated data
- Encrypted index with directories, rename, positional read/write and truncate
- Hidden volumes through disjoint regions (outer and hidden password in one vault)
- Argon2id key derivation (RFC 9106) with HKDF key separation and `standard` / `paranoid` / `fast` profiles
- `ztfs` CLI: `init`, `create`, `put`, `get`, `ls`, `rm`, `mkdir`, `mv`, `df`, `scrub`, `audit`, `wipe`, `mount`
- FUSE operation layer and `ztfs mount`
- Noise-statistics auditor (`ztfs audit`) and reproducible evaluation (`bench/run_eval.py`)
- 41 automated tests (round trips, tamper detection, hidden-volume coexistence, statistical indistinguishability, CLI, FUSE)
- Quarto report published to GitHub Pages, `SECURITY.md` threat model, `CITATION.cff`
- CI on Python 3.10, 3.12 and 3.13 including a real FUSE mount test

### Changed
- Streamlit app rewritten on the new API (store, list, download, delete, audit)
- Replaced PBKDF2 with Argon2id
- Package layout `core/` replaced by `ztfs/`

### Fixed
- The prototype's plaintext `index.oni`, files overwriting each other, and unrecoverable per-call salts (see `SECURITY.md`)

## [0.1.0] - 2026-01-14

### Added
- Random vault initialisation, PBKDF2 key derivation, engine and indexer skeleton
