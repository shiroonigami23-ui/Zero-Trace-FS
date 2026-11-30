# Architecture

Back to the [README](../README.md). Formal description and evaluation: [the report](https://shiroonigami23-ui.github.io/Zero-Trace-FS/).

## Vault layout

```text
slot 0      salt (first 32 bytes) + noise
slots 1..R  region 0  (volume A, e.g. outer)
slots ..    region 1  (volume B, e.g. hidden)
```

No header, no magic, no cleartext index. `levels` (default 2) and the KDF profile are not stored; they are part of the format and supplied by the caller.

## Volume internals

```mermaid
flowchart LR
  PW[password] --> A[Argon2id + salt]
  A --> H[HKDF-SHA256]
  H --> KE[encryption key]
  H --> KP[permutation key]
  KP --> P[keyed permutation of region slots]
  KE --> G[AES-256-GCM per 4 KiB record]
  P --> S[(slot = start + perm of logical block)]
  G --> S
```

* Record = 12-byte random nonce | 4068-byte ciphertext | 16-byte tag. AAD binds the logical block number.
* Logical blocks `0..` hold the compressed JSON index (directories, files as run-length-encoded block lists, free list). File data is allocated from the last logical block downwards, so index and data grow towards each other.
* Opening a volume decrypts logical block 0; an authentication failure raises `VaultAuthError`, identical for "wrong password" and "no volume".

## Write path

1. allocate blocks (free list first, then from the top), write new data records
2. update the in-memory index and write it (`commit`)
3. overwrite blocks freed since the last commit with fresh noise
4. `fsync`

## Modules

| Module | Role |
|---|---|
| `ztfs/vault.py` | format, regions, permutation, index, file and directory API |
| `ztfs/kdf.py` | Argon2id profiles, HKDF key separation |
| `ztfs/fuseops.py` | POSIX operations; `mount()` plugs them into fusepy |
| `ztfs/cli.py` | `ztfs` command |
| `ztfs/analysis.py` | entropy, chi-square, bit balance, repeated-block checks |
| `app.py` | Streamlit front end |
| `bench/run_eval.py` | reproduces the paper's tables and figures |

## Design decisions

| Decision | Rationale |
|---|---|
| Disjoint regions per volume | removes the "outer writes destroy hidden data" hazard at the cost of capacity |
| Keyed permutation instead of random offsets | placement is deterministic per password, collision-free and needs no stored map |
| Index inside the same record format | nothing in the file distinguishes metadata from data |
| Random nonce per write | no counter state to store or leak |
| Argon2id with fixed profiles | no header to hold parameters |

Limits are listed in [SECURITY.md](../SECURITY.md).
