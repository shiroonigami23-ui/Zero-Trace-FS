# Roadmap

Back to the [README](../README.md).

## v0.1 Foundation (done)
- [x] Random vault initialisation, key derivation, engine and indexer skeleton

## v0.2 (done)
- [x] Store and retrieve files end to end with an encrypted index
- [x] Hidden volumes (two passwords, two volumes in one file)
- [x] CLI: `ztfs put/get/ls` and more

## v1.0 (done)
- [x] FUSE mount (operation layer unit-tested; real mount exercised in CI)
- [x] Argon2id KDF
- [x] Security review and tests (`SECURITY.md`, 41 tests, noise-statistics checks)
- [x] Paper-style report published with GitHub Pages

## Next
- [ ] Write-only ORAM mode for multi-snapshot resistance
- [ ] More than two levels with irregular region sizes
- [ ] Journalled index writes for crash safety
- [ ] Independent security review

## Vision

Plausibly deniable storage that anyone can audit.
