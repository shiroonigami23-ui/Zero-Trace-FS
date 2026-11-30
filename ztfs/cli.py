"""``ztfs`` command line interface."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time

from . import __version__
from .analysis import vault_report
from .errors import ZtfsError
from .kdf import PROFILES
from .vault import PAYLOAD, Volume, init_vault, wipe_vault


def _password(args, confirm: bool = False) -> str:
    if args.password_file:
        with open(args.password_file, encoding="utf-8") as f:
            return f.read().rstrip("\n")
    if os.environ.get("ZTFS_PASSWORD"):
        return os.environ["ZTFS_PASSWORD"]
    pw = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Repeat password: ") != pw:
        raise SystemExit("passwords do not match")
    return pw


def _open(args) -> Volume:
    return Volume.open(args.vault, _password(args), region=args.level, levels=args.levels, kdf=args.kdf)


def _human(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def cmd_init(args):
    size = init_vault(args.vault, args.size, overwrite=args.force)
    print(f"initialised {args.vault}: {_human(size)} of random bytes")


def cmd_create(args):
    with Volume.create(args.vault, _password(args, confirm=True), region=args.level,
                       levels=args.levels, kdf=args.kdf) as v:
        print(f"created volume in level {args.level} ({_human(v.usage()['capacity_bytes'])} usable)")


def cmd_put(args):
    with _open(args) as v:
        dest = args.dest or "/" + os.path.basename(args.src)
        with open(args.src, "rb") as f:
            n = v.put(dest, f)
        print(f"stored {dest} ({_human(n)})")


def cmd_get(args):
    with _open(args) as v:
        data = v.get(args.path)
        if args.out == "-":
            sys.stdout.buffer.write(data)
        else:
            with open(args.out or os.path.basename(args.path), "wb") as f:
                f.write(data)


def cmd_ls(args):
    with _open(args) as v:
        for e in v.ls(args.path):
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(e["mtime"]))
            print(f"{'d' if e['type'] == 'dir' else '-'} {e['size']:>12} {when}  {e['name']}")


def cmd_rm(args):
    with _open(args) as v:
        v.rm(args.path)


def cmd_mkdir(args):
    with _open(args) as v:
        v.mkdir(args.path)


def cmd_mv(args):
    with _open(args) as v:
        v.rename(args.src, args.dst)


def cmd_df(args):
    with _open(args) as v:
        u = v.usage()
        u["bytes_per_block"] = PAYLOAD
        print(json.dumps(u, indent=2))


def cmd_scrub(args):
    with _open(args) as v:
        print(f"rewrote {v.scrub()} free slots with fresh noise")


def cmd_audit(args):
    rep = vault_report(args.vault, args.sample)
    print(json.dumps(rep, indent=2))
    ok = abs(rep["chi2_z"]) < 4 and rep["entropy_bits_per_byte"] > 7.99 and rep["duplicate_blocks"] == 0
    print("verdict:", "indistinguishable from uniform noise" if ok else "SUSPICIOUS: structure detected")
    return 0 if ok else 1


def cmd_wipe(args):
    if not args.yes:
        raise SystemExit("this destroys access to every volume in the vault; re-run with --yes")
    wipe_vault(args.vault)
    print("salt destroyed; all volumes are now unrecoverable")


def cmd_mount(args):
    from .fuseops import mount

    v = _open(args)
    try:
        mount(v, args.mountpoint)
    finally:
        v.close()


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-V", "--vault", default="vault.bin", help="vault file (default: vault.bin)")
    common.add_argument("-l", "--level", type=int, default=0, help="region/level of the volume (0 = outer)")
    common.add_argument("--levels", type=int, default=2, help="number of regions the vault is split into")
    common.add_argument("--kdf", choices=sorted(PROFILES), default="standard", help="Argon2id cost profile")
    common.add_argument("--password-file", help="read the password from a file instead of prompting")

    p = argparse.ArgumentParser(prog="ztfs", description="Zero-Trace FS: a deniable encrypted vault")
    p.add_argument("--version", action="version", version=f"ztfs {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help, parents=(common,), **kw):
        sp = sub.add_parser(name, parents=list(parents), help=help)
        sp.set_defaults(fn=fn)
        return sp

    sp = add("init", cmd_init, "fill a new vault file with random bytes")
    sp.add_argument("--size", type=float, default=16, help="size in MiB (default 16)")
    sp.add_argument("--force", action="store_true", help="overwrite an existing file")
    add("create", cmd_create, "create a volume (outer or hidden) with a password")
    sp = add("put", cmd_put, "store a file")
    sp.add_argument("src")
    sp.add_argument("dest", nargs="?")
    sp = add("get", cmd_get, "retrieve a file")
    sp.add_argument("path")
    sp.add_argument("out", nargs="?", help="output file, or - for stdout")
    sp = add("ls", cmd_ls, "list a directory")
    sp.add_argument("path", nargs="?", default="/")
    sp = add("rm", cmd_rm, "delete a file and overwrite its blocks")
    sp.add_argument("path")
    sp = add("mkdir", cmd_mkdir, "create a directory")
    sp.add_argument("path")
    sp = add("mv", cmd_mv, "rename a file or directory")
    sp.add_argument("src")
    sp.add_argument("dst")
    add("df", cmd_df, "show volume usage")
    add("scrub", cmd_scrub, "overwrite this region's free slots with fresh noise")
    sp = add("audit", cmd_audit, "test the vault bytes for statistical structure", parents=())
    sp.add_argument("-V", "--vault", default="vault.bin")
    sp.add_argument("--sample", type=float, help="only analyse the first N MiB")
    sp = add("wipe", cmd_wipe, "destroy the salt (crypto-erase every volume)", parents=())
    sp.add_argument("-V", "--vault", default="vault.bin")
    sp.add_argument("--yes", action="store_true")
    sp = add("mount", cmd_mount, "mount the volume with FUSE")
    sp.add_argument("mountpoint")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args) or 0
    except (ZtfsError, OSError, ValueError) as exc:
        print(f"ztfs: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"ztfs: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
