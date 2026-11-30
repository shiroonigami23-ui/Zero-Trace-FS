import os

import pytest

from ztfs import Volume
from ztfs.cli import main
from ztfs.fuseops import VolumeOperations


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ZTFS_PASSWORD", "cli-pw")
    return tmp_path


def run(env, *args):
    return main([*args])


def test_cli_end_to_end(env, capsys):
    v = str(env / "v.bin")
    assert main(["init", "-V", v, "--size", "4"]) == 0
    assert main(["create", "-V", v, "--kdf", "fast"]) == 0
    src = env / "note.txt"
    src.write_text("hello zero trace")
    assert main(["put", "-V", v, "--kdf", "fast", str(src)]) == 0
    assert main(["ls", "-V", v, "--kdf", "fast"]) == 0
    assert "note.txt" in capsys.readouterr().out
    out = env / "out.txt"
    assert main(["get", "-V", v, "--kdf", "fast", "/note.txt", str(out)]) == 0
    assert out.read_text() == "hello zero trace"
    assert main(["mkdir", "-V", v, "--kdf", "fast", "/d"]) == 0
    assert main(["mv", "-V", v, "--kdf", "fast", "/note.txt", "/d/note.txt"]) == 0
    assert main(["rm", "-V", v, "--kdf", "fast", "/d/note.txt"]) == 0
    assert main(["df", "-V", v, "--kdf", "fast"]) == 0
    assert main(["scrub", "-V", v, "--kdf", "fast"]) == 0
    assert main(["audit", "-V", v]) == 0


def test_cli_hidden_level(env, monkeypatch):
    v = str(env / "v.bin")
    main(["init", "-V", v, "--size", "4"])
    main(["create", "-V", v, "--kdf", "fast"])
    monkeypatch.setenv("ZTFS_PASSWORD", "hidden")
    assert main(["create", "-V", v, "--kdf", "fast", "--level", "1"]) == 0
    assert main(["ls", "-V", v, "--kdf", "fast", "--level", "1"]) == 0
    monkeypatch.setenv("ZTFS_PASSWORD", "cli-pw")
    assert main(["ls", "-V", v, "--kdf", "fast", "--level", "1"]) == 2  # wrong password for that level


def test_cli_wipe_requires_confirmation(env):
    v = str(env / "v.bin")
    main(["init", "-V", v, "--size", "2"])
    with pytest.raises(SystemExit):
        main(["wipe", "-V", v])
    assert main(["wipe", "-V", v, "--yes"]) == 0


def test_cli_audit_flags_a_structured_file(env):
    v = str(env / "plain.bin")
    open(v, "wb").write(b"\x00" * 1_000_000)
    assert main(["audit", "-V", v]) == 1


def test_fuse_operations(vault):
    with Volume.create(vault, "pw", kdf="fast") as vol:
        ops = VolumeOperations(vol)
        ops.mkdir("/dir", 0o755)
        ops.create("/dir/f", 0o644)
        assert ops.write("/dir/f", b"hello world", 0, 0) == 11
        assert ops.read("/dir/f", 5, 6, 0) == b"world"
        assert ops.getattr("/dir/f")["st_size"] == 11
        assert ops.getattr("/dir")["st_mode"] & 0o40000
        assert sorted(ops.readdir("/dir", 0)) == [".", "..", "f"]
        ops.truncate("/dir/f", 5)
        assert ops.read("/dir/f", 99, 0, 0) == b"hello"
        ops.rename("/dir/f", "/dir/g")
        ops.flush("/dir/g", 0)
        assert ops.statfs("/")["f_bfree"] > 0
        ops.unlink("/dir/g")
        ops.rmdir("/dir")
        with pytest.raises(OSError) as e:
            ops.getattr("/dir")
        assert e.value.errno == 2


def test_fuse_mount_reports_missing_dependency(vault, monkeypatch):
    import builtins

    from ztfs.fuseops import mount

    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "fuse":
            raise ImportError("no fuse")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    with Volume.create(vault, "pw", kdf="fast") as vol:
        with pytest.raises(RuntimeError, match="fusepy"):
            mount(vol, "/tmp/nowhere")


def test_argon2id_profiles_are_deterministic_and_separated():
    from ztfs.kdf import derive_keys

    salt = os.urandom(32)
    a = derive_keys("pw", salt, "fast")
    assert a == derive_keys("pw", salt, "fast")
    assert a[0] != a[1]  # encryption and permutation keys are independent
    assert a != derive_keys("pw2", salt, "fast")
    assert a != derive_keys("pw", os.urandom(32), "fast")
    with pytest.raises(ValueError):
        derive_keys("pw", salt, "nope")
