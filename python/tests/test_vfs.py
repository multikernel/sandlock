# SPDX-License-Identifier: Apache-2.0
"""Read-only virtual filesystem mounts from Python."""

from __future__ import annotations

import errno
import gc
import os
import runpy
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from sandlock import MemVfs, Sandbox, Vfs, VfsAttr, VfsEntry, VfsKind, VfsNode
from sandlock import _vfs_ffi

# sys.prefix: the sandboxed python3 is whichever one is first on PATH, and
# its standard library has to be readable too.
READABLE = list(dict.fromkeys(["/usr", "/lib", "/lib64", "/etc", "/bin", sys.prefix]))
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _out(result) -> str:
    assert result.success, result.stderr.decode()
    return result.stdout.decode()


def _python(sb: Sandbox, script: str) -> str:
    return _out(sb.run(["python3", "-c", script]))


class File(VfsNode):
    def __init__(self, body: bytes, mode: int | None = None):
        self.body, self.mode = body, mode

    def attr(self):
        return VfsAttr(kind=VfsKind.FILE, size=len(self.body), mode=self.mode, mtime=1_700_000_000.5)

    def read(self):
        return self.body


class Dir(VfsNode):
    def __init__(self, entries):
        self.entries = entries

    def attr(self):
        return VfsAttr(kind=VfsKind.DIR)

    def readdir(self):
        return self.entries


class Link(VfsNode):
    def attr(self):
        return VfsAttr(kind=VfsKind.SYMLINK, size=len("data.bin"))

    def readlink(self):
        return "data.bin"


class Tree(Vfs):
    def __init__(self):
        self.calls = []
        self.lock = threading.Lock()

    def lookup(self, path):
        with self.lock:
            self.calls.append(path)
        if path == "":
            return Dir([VfsEntry("data.bin", VfsKind.FILE), ("sub", VfsKind.DIR), ("link", VfsKind.SYMLINK)])
        if path == "data.bin":
            return File(b"\x00\x01binary\xff", mode=0o640)
        if path == "sub":
            return Dir([("inner.txt", VfsKind.FILE)])
        if path == "sub/inner.txt":
            return File(b"inner\n")
        if path == "link":
            return Link()
        if path == "denied":
            raise PermissionError(errno.EACCES, "nope")
        if path == "broken":
            raise RuntimeError("backend bug")
        return None


def test_python_vfs_serves_reads_listings_and_metadata():
    tree = Tree()
    sb = Sandbox(fs_readable=READABLE).vfs_mount("/v", tree)
    out = _python(sb, r"""
import errno, os, stat
print(open("/v/data.bin", "rb").read())
print(sorted(os.listdir("/v")), os.listdir("/v/sub"))
st = os.stat("/v/data.bin")
print(oct(st.st_mode), st.st_size, st.st_mtime)
print(os.readlink("/v/link"), stat.S_ISLNK(os.lstat("/v/link").st_mode))
for path in ("/v/missing", "/v/denied", "/v/broken"):
    try:
        os.stat(path)
    except OSError as e:
        print(errno.errorcode[e.errno])
try:
    open("/v/data.bin", "wb")
except OSError as e:
    print(errno.errorcode[e.errno])
""")
    assert out.splitlines() == [
        r"b'\x00\x01binary\xff'",
        "['data.bin', 'link', 'sub'] ['inner.txt']",
        "0o100440 9 1700000000.5",
        "data.bin True",
        "ENOENT",
        "EACCES",
        "EIO",
        "EROFS",
    ]
    assert "" in tree.calls and "sub/inner.txt" not in tree.calls


def test_vfs_files_is_served_natively():
    sb = Sandbox(fs_readable=READABLE).vfs_files("/dev/sandlock-test", {"foo": b"contents\n", "a/b.txt": "text"})
    out = _out(sb.run(["sh", "-c", "cat /dev/sandlock-test/foo /dev/sandlock-test/a/b.txt; echo; ls /dev/sandlock-test"]))
    assert out == "contents\ntext\na\nfoo\n"


def test_mem_vfs_with_dirs_and_symlinks():
    sb = Sandbox(fs_readable=READABLE).vfs_mount(
        "/m", MemVfs({"x/y": b"1"}, dirs=["empty"], symlinks={"l": "x/y"})
    )
    assert _python(sb, "import os; print(sorted(os.listdir('/m')), os.readlink('/m/l'))") == (
        "['empty', 'l', 'x'] x/y\n"
    )


def test_nodes_and_registry_are_released():
    sb = Sandbox(fs_readable=READABLE).vfs_mount("/v", Tree())
    _out(sb.run(["cat", "/v/sub/inner.txt"]))
    sb.vfs_mounts.clear()
    sb._native = None
    gc.collect()
    assert _vfs_ffi._bridges == {}


def test_invalid_mounts_are_rejected():
    with pytest.raises(TypeError):
        Sandbox().vfs_mount("/v", object())
    with pytest.raises(ValueError):
        MemVfs({"../escape": b""})
    with pytest.raises(RuntimeError, match="vfs mount"):
        Sandbox(fs_readable=READABLE).vfs_files("relative", {"f": b""}).run(["true"])


def test_s3_example_lists_and_reads(monkeypatch, capfd):
    for argv, expected in [
        (["ls", "-R", "/s3"], "/s3:\ndocs\nhello.txt\n\n/s3/docs:\nreadme.md\n"),
        (["cat", "/s3/docs/readme.md"], "# readme\n\nnested key, no directory needed\n"),
    ]:
        monkeypatch.setattr(sys, "argv", ["s3_handlers.py", *argv])
        with pytest.raises(SystemExit) as exit_:
            runpy.run_path(str(EXAMPLES / "s3_handlers.py"), run_name="__main__")
        assert exit_.value.code == 0
        assert capfd.readouterr().out == expected


def test_sandbox_freed_after_module_teardown_does_not_crash():
    # At interpreter exit the final garbage collection can free a sandbox
    # after the bridge module's globals are cleared. Dropping its mount
    # then calls back into Python and must not touch freed callbacks.
    script = textwrap.dedent("""
        import gc
        from sandlock import Sandbox, Vfs, _vfs_ffi

        class Empty(Vfs):
            def lookup(self, path):
                return None

        sb = Sandbox(fs_readable=["/usr"]).vfs_mount("/v", Empty())
        sb._ensure_native()
        for name in [n for n in vars(_vfs_ffi) if not n.startswith("__")]:
            setattr(_vfs_ffi, name, None)
        gc.collect()
        del sb
        gc.collect()
        print("ok")
    """)
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert done.stdout == "ok\n"
