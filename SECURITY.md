# Security model and review

Zero-Trace FS v1.0 is a research-grade implementation. It has been reviewed by its author only and has **not** had an independent audit; do not rely on it for data whose loss or disclosure would cause serious harm.

## Guarantees (single-snapshot adversary, no password)

| Property | Mechanism |
|---|---|
| Vault bytes look uniformly random | no header; unused slots are `os.urandom`; used slots are AES-256-GCM output with a fresh random 96-bit nonce |
| Contents, names, sizes and directory tree are hidden | index is compressed JSON stored in encrypted blocks |
| Wrong password and "no volume" are the same | one exception type and message; no cleartext marker anywhere |
| Volumes cannot overwrite each other | disjoint regions; each volume only writes inside its region |
| Tampering and block swapping are detected | per-record GCM tag; the logical block number is authenticated data |
| Passwords are expensive to guess | Argon2id (RFC 9106) with a per-vault 32-byte salt, then HKDF-SHA-256 key separation |
| Deleted data is gone | blocks are overwritten with noise after the new index is committed; `wipe` destroys the salt |

## Not protected

1. **Multiple snapshots.** Comparing two copies of the vault shows which slots changed. `ztfs scrub` widens the change pattern but is not a defence.
2. **Host leakage.** Operating-system caches, recent-file lists, search indexers, swap and application logs can expose plaintext or file names outside the vault.
3. **Rollback.** An older, internally consistent copy of the vault is accepted.
4. **Compelled disclosure of the vault's format.** The region split is part of the format, so an adversary who knows it knows each volume's capacity share.
5. **Memory.** Keys are held in Python objects and are not zeroised.
6. **Side channels.** Timing and cache behaviour of Python and the `cryptography` library are out of scope.
7. **Crash consistency.** The index is rewritten in place; a power loss during an index write can corrupt the volume. Data blocks are written before the index and freed blocks are erased only after it, so the common failure leaves the previous index valid, but there is no journal.

## Self-review findings and how they were handled

| # | Finding | Status |
|---|---|---|
| 1 | The prototype stored its index as plaintext JSON (`index.oni`), revealing names, offsets and sizes | removed; the index is encrypted inside the vault |
| 2 | The prototype wrote files at random offsets, so files could overwrite each other and the vault | replaced by a keyed permutation with explicit allocation |
| 3 | A fresh random salt per call meant the key could not be re-derived to read files back | the salt now lives at a fixed position in slot 0 |
| 4 | PBKDF2 with 100,000 iterations is cheap on GPUs | replaced by Argon2id (64 MiB, t=3, 4 lanes by default) |
| 5 | A block freed and re-allocated before commit would have been wiped by the deferred erase | reallocation removes the block from the erase set (regression test `test_block_reuse_after_delete_does_not_erase_live_data`) |
| 6 | Identical passwords in two vaults must not share a layout | per-vault salt; tested |
| 7 | `..` path components could address outside the volume root | paths are normalised against `/`; tested |
| 8 | Random 96-bit GCM nonces carry a birthday bound | acceptable for the intended scale (far below 2^32 writes under one key); documented here |

## Reporting

Please open a GitHub issue for non-sensitive problems. For anything that would endanger users, contact the author at shiroonigami23@gmail.com.
