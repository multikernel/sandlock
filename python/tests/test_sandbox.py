# SPDX-License-Identifier: Apache-2.0
"""Tests for sandlock.Sandbox (ctypes FFI bindings)."""

from __future__ import annotations

import json
import os
import resource
import signal
import socket
import sys
import threading
import time

import pytest

from pathlib import Path

from sandlock import Sandbox, BranchAction, Change, Entry, renames


_PYTHON_READABLE = list(dict.fromkeys([
    "/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/dev",
    sys.prefix,
]))

def _policy(**overrides):
    """Minimal policy with standard readable paths."""
    defaults = {"fs_readable": _PYTHON_READABLE}
    defaults.update(overrides)
    return Sandbox(**defaults)


def _join_threads_or_fail(threads, timeout: float):
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.join(timeout=max(0.0, deadline - time.monotonic()))

    alive = [thread.name for thread in threads if thread.is_alive()]
    assert not alive, (
        f"threads did not finish within {timeout:g}s: {', '.join(alive)}"
    )


class TestSandboxRun:
    def test_simple_command(self):
        result = _policy().run(["echo", "hello"])
        assert result.success
        assert b"hello" in result.stdout

    def test_python_expression(self):
        result = _policy().run(["python3", "-c", "print(42)"])
        assert result.success
        assert result.stdout.strip() == b"42"

    def test_command_failure(self):
        result = _policy().run(["false"])
        assert not result.success
        assert result.exit_code != 0

    def test_command_not_found(self):
        result = _policy().run(["nonexistent_command_xyz"])
        assert not result.success

    def test_invalid_sandbox_name(self):
        with pytest.raises(ValueError, match="must not be empty"):
            _policy(name="")
        with pytest.raises(ValueError, match="NUL"):
            _policy(name="bad\0name")
        with pytest.raises(ValueError, match="64 bytes"):
            _policy(name="x" * 65)

    def test_stderr_captured(self):
        result = _policy().run(
            ["python3", "-c", "import sys; sys.stderr.write('err\\n')"]
        )
        assert b"err" in result.stderr

    def test_exit_code_preserved(self):
        result = _policy().run(["sh", "-c", "exit 42"])
        assert result.exit_code == 42

    def test_fs_denied_blocks_read(self, tmp_dir):
        secret = tmp_dir / "secret.txt"
        secret.write_text("top-secret")

        policy = _policy(
            fs_readable=[*_PYTHON_READABLE, str(tmp_dir)],
            fs_denied=[str(secret)],
        )
        result = policy.run(["cat", str(secret)])

        assert not result.success


class TestMaxMemoryExecReseed:
    def test_limit_not_charged_for_exec_heap_distance(self):
        """Regression: random KILLED-at-startup under an ample memory limit.

        When the parent's glibc main arena has no free slack at fork time
        (forced here by the hoard), the sandboxed child extends the
        inherited heap via brk before execve. The supervisor used to keep
        that pre-exec brk position as its accounting base across exec, so
        the new image's first brk was charged the ASLR distance between the
        two heaps: hundreds of MB of phantom memory, SIGKILLing the child
        during interpreter startup (reason KILLED, empty stdout). With the
        base reset on exec, a few-MB workload must always survive a 64 MiB
        limit.
        """
        hoard = [bytes(4096) for _ in range(3000)]
        try:
            for i in range(8):
                r = _policy(fs_writable=["/tmp"], max_memory="64M").run(
                    [sys.executable, "-c", "print('HELLO')"], timeout=15
                )
                assert r.success and b"HELLO" in r.stdout, (
                    f"iter {i}: reason={r.reason} signal={r.signal} "
                    f"stdout={r.stdout!r}"
                )
        finally:
            del hoard


class TestMaxMemoryReleasedOnExit:
    def test_hard_exiting_children_do_not_exhaust_the_budget(self):
        """A child that dies holding memory must return it to the budget.

        The limit is sandbox-wide, so a child that exits without
        unmapping (os._exit here, but equally a crash or a SIGKILL) used
        to leave its charge behind forever: three 64 MiB children were
        enough to exhaust a 256 MiB budget and every later child was
        killed, even though concurrent usage never exceeded ~64 MiB.
        """
        child = (
            "import os; b = bytearray(64 * 1024 * 1024); "
            "b[::4096] = b'\\x01' * (len(b) // 4096); "
            "print('OK', flush=True); os._exit(0)"
        )
        driver = (
            "import subprocess, sys\n"
            "for i in range(10):\n"
            f"    r = subprocess.run([sys.executable, '-c', {child!r}],"
            "        capture_output=True)\n"
            "    print(i, r.returncode, r.stdout.strip().decode(), flush=True)\n"
        )
        result = _policy(
            fs_writable=["/tmp"], max_memory="256M", max_processes=32
        ).run([sys.executable, "-c", driver], timeout=90)

        lines = [ln.split() for ln in result.stdout.decode().splitlines() if ln]
        assert len(lines) == 10, result.stdout
        for i, rc, *rest in lines:
            assert rc == "0" and rest == ["OK"], (
                f"child {i} died (rc={rc}) — freed memory was not credited back: "
                f"{result.stdout!r}"
            )


class TestMaxMemoryFileMappingLaundering:
    def test_file_map_unmap_cannot_launder_the_budget(self, tmp_dir):
        """Unmapping a file must not refund memory it never charged.

        Only anonymous mappings are charged, but every unmap used to be
        credited, so mapping and unmapping a large file zeroed the
        counter. Repeating that let a workload hold arbitrarily more
        anonymous memory than the limit: 200 MiB under a 128 MiB cap.
        """
        big = tmp_dir / "big.bin"
        with open(big, "wb") as f:
            f.truncate(100 * 1024 * 1024)

        prog = (
            "import mmap, sys\n"
            "held = bytearray(100 * 1024 * 1024)\n"
            "held[::4096] = b'\\x01' * (len(held) // 4096)\n"
            "print('anon-ok', flush=True)\n"
            f"f = open({str(big)!r}, 'r+b')\n"
            "for _ in range(6):\n"
            "    m = mmap.mmap(f.fileno(), 100 * 1024 * 1024, prot=mmap.PROT_READ)\n"
            "    m.close()\n"
            "more = bytearray(100 * 1024 * 1024)\n"
            "more[::4096] = b'\\x01' * (len(more) // 4096)\n"
            "print('LAUNDERED', flush=True)\n"
        )
        result = _policy(
            fs_readable=[*_PYTHON_READABLE, str(tmp_dir)],
            fs_writable=["/tmp", str(tmp_dir)],
            max_memory="128M",
        ).run([sys.executable, "-c", prog], timeout=60)

        assert b"anon-ok" in result.stdout, result.stdout
        assert b"LAUNDERED" not in result.stdout, (
            "held 200 MiB under a 128 MiB limit by laundering the counter "
            "with file mappings"
        )


class TestMaxMemoryKillsTheViolator:
    def test_grandchild_over_the_limit_is_killed(self):
        """The process that exceeds the limit must be the one that dies.

        The kill signalled the process *group* named by the violator's
        pid. That is only a real group for the top-level child, so a
        grandchild's allocation was never stopped: it got ENOMEM back
        and the run reported success. Worse, a same-user process group
        elsewhere on the host whose id collided with that pid would have
        been signalled instead.
        """
        prog = (
            "import subprocess, sys\n"
            "r = subprocess.run([sys.executable, '-c',\n"
            "    \"b = bytearray(400*1024*1024); \"\n"
            "    \"b[::4096] = b'\\\\x01' * (len(b) // 4096)\"],\n"
            "    capture_output=True)\n"
            "print('grandchild', r.returncode, flush=True)\n"
            "print('PARENT-ALIVE', flush=True)\n"
        )
        result = _policy(
            fs_writable=["/tmp"], max_memory="128M", max_processes=32
        ).run([sys.executable, "-c", prog], timeout=60)

        out = result.stdout.decode()
        assert "PARENT-ALIVE" in out, out
        assert f"grandchild {-signal.SIGKILL}" in out, (
            f"violator was not killed: {out!r}"
        )


class TestMaxMemoryIgnoresReservations:
    def test_prot_none_reservation_survives_a_small_limit(self):
        """Reserving address space must not spend the memory budget.

        Anonymous mmaps were charged by length regardless of protection,
        so a PROT_NONE reservation counted as if it were committed. The
        Go runtime reserves over a gigabyte that way at startup, which
        made every practical limit kill a Go program before main ran.
        Committed memory must still be judged: the writable allocation
        that follows is over the limit and must die.
        """
        prog = (
            "import mmap\n"
            "r = mmap.mmap(-1, 1 << 30, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=0)\n"
            "print('RESERVED', flush=True)\n"
            "b = bytearray(400 * 1024 * 1024)\n"
            "b[::4096] = b'\\x01' * (len(b) // 4096)\n"
            "print('COMMITTED', flush=True)\n"
        )
        result = _policy(fs_writable=["/tmp"], max_memory="128M").run(
            [sys.executable, "-c", prog], timeout=60
        )

        assert b"RESERVED" in result.stdout, (
            f"reservation was charged: reason={result.reason} "
            f"signal={result.signal} stdout={result.stdout!r}"
        )
        assert b"COMMITTED" not in result.stdout, (
            "a writable allocation over the limit was not stopped"
        )


class TestMaxMemoryMprotectCommit:
    def test_mprotect_of_a_reservation_is_judged(self):
        """Committing a reservation with mprotect must not escape the limit.

        Reservations are free, so a workload could reserve PROT_NONE,
        mprotect it writable, and touch it all without ever making the
        memory syscall that would have corrected the ledger. A small
        commit under the limit must still go through.
        """
        prog = (
            "import ctypes\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "libc.mmap.restype = ctypes.c_void_p\n"
            "libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,"
            " ctypes.c_int, ctypes.c_int, ctypes.c_long]\n"
            "libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]\n"
            "n = 512 << 20\n"
            "p = libc.mmap(None, n, 0, 0x22, -1, 0)\n"
            "print('RESERVED', flush=True)\n"
            "small = 16 << 20\n"
            "assert libc.mprotect(p, small, 3) == 0\n"
            "ctypes.memset(p, 1, small)\n"
            "print('SMALL-OK', flush=True)\n"
            "assert libc.mprotect(p + small, n - small, 3) == 0\n"
            "ctypes.memset(p + small, 1, n - small)\n"
            "print('COMMITTED', flush=True)\n"
        )
        result = _policy(fs_writable=["/tmp"], max_memory="128M").run(
            [sys.executable, "-c", prog], timeout=60
        )

        assert b"SMALL-OK" in result.stdout, (
            f"small commit was refused: reason={result.reason} "
            f"signal={result.signal} stdout={result.stdout!r} stderr={result.stderr!r}"
        )
        assert b"COMMITTED" not in result.stdout, (
            "mprotect committed 496 MiB under a 128 MiB limit"
        )


class TestMaxMemoryPrivateFileMapping:
    def test_writable_private_file_mapping_is_charged(self):
        """A writable MAP_PRIVATE file mapping must count like anonymous memory.

        Only MAP_ANONYMOUS was charged, so mapping /dev/zero private and
        writable gave a workload arbitrary anonymous memory the ledger
        never saw. A modest mapping under the limit must still work.
        """
        prog = (
            "import mmap\n"
            "f = open('/dev/zero', 'rb')\n"
            "rw = mmap.PROT_READ | mmap.PROT_WRITE\n"
            "m = mmap.mmap(f.fileno(), 8 << 20, flags=mmap.MAP_PRIVATE, prot=rw)\n"
            "m[::4096] = b'\\x01' * (len(m) // 4096)\n"
            "print('SMALL-OK', flush=True)\n"
            "big = mmap.mmap(f.fileno(), 400 << 20, flags=mmap.MAP_PRIVATE, prot=rw)\n"
            "big[::4096] = b'\\x01' * (len(big) // 4096)\n"
            "print('COMMITTED', flush=True)\n"
        )
        result = _policy(fs_writable=["/tmp"], max_memory="128M").run(
            [sys.executable, "-c", prog], timeout=60
        )

        assert b"SMALL-OK" in result.stdout, (
            f"small mapping was refused: reason={result.reason} "
            f"signal={result.signal} stdout={result.stdout!r} stderr={result.stderr!r}"
        )
        assert b"COMMITTED" not in result.stdout, (
            "wrote 400 MiB of private /dev/zero pages under a 128 MiB limit"
        )


class TestNetAllowDenyAll:
    """An empty `net_allow` denies all outbound — including when fs grants are
    present, which turn on the named-`AF_UNIX` connect gate (`has_unix_fs_gate`)
    and cause `connect()` to be trapped. Regression: the on-behalf connect path
    used to perform IP connects in the (unconfined) supervisor in that case,
    bypassing the child's Landlock `CONNECT_TCP` deny-all."""

    def test_empty_net_allow_denies_tcp_despite_fs_grants(self):
        # Live loopback listener: an *allowed* connect would succeed, so the
        # assertion discriminates a real Landlock deny (EACCES) from an
        # incidental ECONNREFUSED to a dead port.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        try:
            script = (
                "import socket\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.settimeout(3)\n"
                "try:\n"
                f"    s.connect(('127.0.0.1', {port}))\n"
                "    print('ALLOWED')\n"
                "except OSError as e:\n"
                "    print('ERR', e.errno)\n"
            )
            # _policy() grants system fs reads -> has_unix_fs_gate is on.
            # net_allow=[] -> deny all outbound.
            result = _policy(net_allow=[]).run([sys.executable, "-c", script])
            assert result.success, result.code()
            assert result.stdout.strip() == b"ERR 13", result.stdout
        finally:
            listener.close()


class TestNetDeny:
    """`net_deny` wired through the FFI: default-allow networking with an
    IP/CIDR/port denylist; denied destinations win over `net_allow`."""

    def test_net_deny_builds_and_runs(self):
        result = _policy(
            net_deny=["10.0.0.0/8", "169.254.169.254:80", "udp://*"]
        ).run(["echo", "ok"])
        assert result.success
        assert result.stdout.strip() == b"ok"

    def test_net_allow_and_net_deny_combine(self):
        result = _policy(
            net_allow=["127.0.0.1:443"], net_deny=["10.0.0.0/8"]
        ).run(["echo", "ok"])
        assert result.success
        assert result.stdout.strip() == b"ok"


class TestNetDenyBind:
    """`net_deny_bind` wired through the FFI: default-allow bind with a TCP
    port denylist; denied ports win over `net_allow_bind`."""

    def test_net_deny_bind_builds_and_runs(self):
        result = _policy(net_deny_bind=["8080,9000-9002", 443]).run(["echo", "ok"])
        assert result.success
        assert result.stdout.strip() == b"ok"

    def test_deny_bind_invalid_spec_rejected_at_build(self):
        # Spec validation happens in the native build, like net_allow/net_deny.
        with pytest.raises(RuntimeError):
            _policy(net_deny_bind=["9000-8000"]).run(["echo", "ok"])
        with pytest.raises(RuntimeError, match="wildcard"):
            _policy(net_deny_bind=["*"]).run(["echo", "ok"])

    def test_allow_bind_and_deny_bind_combine(self):
        result = _policy(net_allow_bind=[8080], net_deny_bind=[9090]).run(["echo", "ok"])
        assert result.success
        assert result.stdout.strip() == b"ok"


class TestNetAllowBindWildcard:
    """`net_allow_bind=["*"]` wired through the FFI: any TCP port may be
    bound while the other network protections stay active."""

    def test_wildcard_allows_bind(self):
        script = (
            "import socket\n"
            "s = socket.socket()\n"
            "s.bind(('127.0.0.1', 18462))\n"
            "s.close()\n"
            "print('BOUND')\n"
        )
        result = _policy(net_allow_bind=["*"]).run(["python3", "-c", script])
        assert result.success
        assert b"BOUND" in result.stdout

    def test_default_denies_bind(self):
        # Control for the wildcard test: with no allow-bind list the same
        # bind is denied by Landlock with EACCES.
        script = (
            "import socket\n"
            "s = socket.socket()\n"
            "try:\n"
            "  s.bind(('127.0.0.1', 18462))\n"
            "  print('BOUND')\n"
            "except PermissionError:\n"
            "  print('DENIED')\n"
        )
        result = _policy().run(["python3", "-c", script])
        assert result.success
        assert b"DENIED" in result.stdout

    def test_wildcard_mixed_with_ports_rejected(self):
        with pytest.raises(RuntimeError, match="wildcard"):
            _policy(net_allow_bind=["*", 8080]).run(["echo", "ok"])

    def test_repeated_bare_wildcard_is_idempotent(self):
        result = _policy(net_allow_bind=["*", "*"]).run(["echo", "ok"])
        assert result.success

    def test_wildcard_combines_with_deny_bind(self):
        result = _policy(net_allow_bind=["*"], net_deny_bind=[22]).run(["echo", "ok"])
        assert result.success
        assert result.stdout.strip() == b"ok"


class TestSandlockRunCAbiMultiThreaded:
    """Regression for issue #47 covering only the C ABI ``sandlock_run`` path.

    Tests here invoke ``_lib.sandlock_run`` directly through ctypes from
    multiple threads, then assert all calls succeed and produce the
    expected output. The Python ``Sandbox.run()`` user-facing path is
    covered by :class:`TestSandboxRunMultiThreaded` below; it uses
    ``sandlock_create_for_run`` so the parked handle still exposes
    PID/pause/resume during ``run()``.

    Note: these tests assert "concurrent multi-threaded callers do not
    deadlock or corrupt each other"; they are not red-on-pristine
    against a regression that re-introduces the eager multi-thread
    worker-spawn pattern, because glibc transparently falls back from
    ``clone3`` to ``clone(2)`` on an unrestricted dev box. The original
    failure mode requires a host with ``clone3`` blocked by seccomp
    (Kubernetes ``RuntimeDefault``).
    """

    @staticmethod
    def _run_via_c_abi(name: str, cmd):
        """Invoke ``sandlock_run`` directly, bypassing Python ``Sandbox.run``."""
        import ctypes
        from sandlock._sdk import _lib, _make_argv, _read_result_bytes, Result

        sb = Sandbox(name=name, fs_readable=_PYTHON_READABLE)
        native = sb._ensure_native()
        argv, argc = _make_argv(list(cmd))
        name_b = name.encode("utf-8") + b"\x00"

        result_p = _lib.sandlock_run(
            native.ptr, ctypes.c_char_p(name_b), argv, argc,
        )
        if not result_p:
            return Result(success=False, exit_code=-1, error="sandlock_run returned NULL")

        exit_code = _lib.sandlock_result_exit_code(result_p)
        success = _lib.sandlock_result_success(result_p)
        stdout = _read_result_bytes(result_p, _lib.sandlock_result_stdout_bytes)
        stderr = _read_result_bytes(result_p, _lib.sandlock_result_stderr_bytes)
        _lib.sandlock_result_free(result_p)
        return Result(
            success=bool(success), exit_code=exit_code,
            stdout=stdout, stderr=stderr,
        )

    def test_concurrent_sandlock_run_from_many_threads(self):
        N = 8
        results = [None] * N
        errors = [None] * N

        def worker(i: int):
            try:
                results[i] = self._run_via_c_abi(
                    f"issue47-cabi-{i}", ["echo", f"hello from thread {i}"],
                )
            except Exception as e:
                errors[i] = e

        threads = [
            threading.Thread(
                target=worker,
                args=(i,),
                name=f"issue47-cabi-{i}",
                daemon=True,
            )
            for i in range(N)
        ]
        for t in threads:
            t.start()
        _join_threads_or_fail(threads, timeout=30)

        for i in range(N):
            assert errors[i] is None, f"thread {i} raised: {errors[i]}"
            assert results[i] is not None, f"thread {i} produced no result"
            assert results[i].success, (
                f"thread {i}: success=False exit={results[i].exit_code} "
                f"error={results[i].error!r}"
            )
            assert f"hello from thread {i}".encode() in results[i].stdout


class TestSandboxRunMultiThreaded:
    """Regression for issue #47 on the Python user-facing ``Sandbox.run`` path."""

    def test_concurrent_run_from_many_threads(self):
        N = 8
        results = [None] * N
        errors = [None] * N

        def worker(i: int):
            try:
                sb = Sandbox(name=f"issue47-python-{i}", fs_readable=_PYTHON_READABLE)
                results[i] = sb.run(["echo", f"hello from thread {i}"])
            except Exception as e:
                errors[i] = e

        threads = [
            threading.Thread(
                target=worker,
                args=(i,),
                name=f"issue47-python-{i}",
                daemon=True,
            )
            for i in range(N)
        ]
        for t in threads:
            t.start()
        _join_threads_or_fail(threads, timeout=30)

        for i in range(N):
            assert errors[i] is None, f"thread {i} raised: {errors[i]}"
            assert results[i] is not None, f"thread {i} produced no result"
            assert results[i].success, (
                f"thread {i}: success=False exit={results[i].exit_code} "
                f"error={results[i].error!r}"
            )
            assert f"hello from thread {i}".encode() in results[i].stdout


class TestPortRemap:
    """Test transparent TCP port remapping."""

    def test_two_sandboxes_same_virtual_port(self):
        code = (
            "import socket; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); "
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('127.0.0.1', 8080)); "
            "print(s.getsockname()[1]); "
            "s.close()"
        )
        policy = _policy(port_remap=True, net_allow_bind=[8080])

        r1 = policy.run(["python3", "-c", code])
        r2 = policy.run(["python3", "-c", code])

        assert r1.success
        assert r2.success
        assert r1.stdout.strip() == b"8080"
        assert r2.stdout.strip() == b"8080"

    def test_getsockname_returns_virtual_port(self):
        code = (
            "import socket; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); "
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('127.0.0.1', 4000)); "
            "name = s.getsockname(); "
            "print(name[0], name[1]); "
            "s.close()"
        )
        policy = _policy(port_remap=True, net_allow_bind=[4000])
        result = policy.run(["python3", "-c", code])

        assert result.success
        parts = result.stdout.strip().split()
        assert parts[0] == b"127.0.0.1"
        assert parts[1] == b"4000"

    def test_ephemeral_port_not_remapped(self):
        code = (
            "import socket; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); "
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('127.0.0.1', 0)); "
            "print(s.getsockname()[1]); "
            "s.close()"
        )
        policy = _policy(port_remap=True, net_allow_bind=["*"])
        result = policy.run(["python3", "-c", code])

        assert result.success
        assert int(result.stdout.strip()) > 0

    def test_ipv6_bind_remapped(self):
        code = (
            "import socket; "
            "s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); "
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('::1', 5000)); "
            "print(s.getsockname()[1]); "
            "s.close()"
        )
        policy = _policy(port_remap=True, net_allow_bind=[5000])
        result = policy.run(["python3", "-c", code])

        assert result.success
        assert result.stdout.strip() == b"5000"

    def test_slow_path_host_holds_virtual_port(self):
        code = (
            "import socket; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); "
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('127.0.0.1', 8080)); "
            "print(s.getsockname()[1]); "
            "s.close()"
        )
        policy = _policy(port_remap=True, net_allow_bind=[8080])

        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(("127.0.0.1", 8080))
        try:
            result = policy.run(["python3", "-c", code])
        finally:
            holder.close()

        assert result.success, f"Sandbox failed: {result.stderr}"
        assert result.stdout.strip() == b"8080"

    def test_tcp_sendmsg_2mb_with_port_remap(self):
        code = (
            "import socket, select, json\n"
            "DATA_SIZE = 2 * 1024 * 1024\n"
            "server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "server.bind(('127.0.0.1', 7070))\n"
            "server.listen(1)\n"
            "server_port = server.getsockname()[1]\n"
            "client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "client.setblocking(False)\n"
            "try:\n"
            "    client.connect(('127.0.0.1', 7070))\n"
            "except BlockingIOError:\n"
            "    pass\n"
            "conn, _ = server.accept()\n"
            "conn.setblocking(False)\n"
            "select.select([], [client], [])\n"
            "payload = b'\\xab' * DATA_SIZE\n"
            "total_sent = 0\n"
            "received = bytearray()\n"
            "while total_sent < DATA_SIZE or len(received) < DATA_SIZE:\n"
            "    r_list = [conn] if len(received) < DATA_SIZE else []\n"
            "    w_list = [client] if total_sent < DATA_SIZE else []\n"
            "    readable, writable, _ = select.select(r_list, w_list, [], 10)\n"
            "    if client in writable and total_sent < DATA_SIZE:\n"
            "        chunk = payload[total_sent:total_sent + 262144]\n"
            "        try:\n"
            "            n = client.sendmsg([chunk])\n"
            "            total_sent += n\n"
            "        except BlockingIOError:\n"
            "            pass\n"
            "    if conn in readable:\n"
            "        try:\n"
            "            data = conn.recv(65536)\n"
            "            if data:\n"
            "                received.extend(data)\n"
            "            elif total_sent >= DATA_SIZE:\n"
            "                break\n"
            "        except BlockingIOError:\n"
            "            pass\n"
            "    if total_sent >= DATA_SIZE and client.fileno() != -1:\n"
            "        client.shutdown(socket.SHUT_WR)\n"
            "while len(received) < DATA_SIZE:\n"
            "    readable, _, _ = select.select([conn], [], [], 5)\n"
            "    if not readable:\n"
            "        break\n"
            "    data = conn.recv(65536)\n"
            "    if not data:\n"
            "        break\n"
            "    received.extend(data)\n"
            "conn.close()\n"
            "client.close()\n"
            "server.close()\n"
            "print(json.dumps({'server_port': server_port, 'sent': total_sent, "
            "'received': len(received), 'data_ok': bytes(received) == payload}))"
        )
        policy = _policy(port_remap=True, net_allow_bind=[7070], net_allow=["127.0.0.1:7070"])
        result = policy.run(["python3", "-c", code])

        assert result.success, f"Sandbox failed: {result}"
        data = json.loads(result.stdout.strip())
        assert data["server_port"] == 7070
        assert data["sent"] == data["received"]
        assert data["data_ok"] is True


class TestCpuThrottle:
    _BURN_CODE = (
        "total = 0\n"
        "for _ in range(20_000_000):\n"
        "    total += 1\n"
        "print(total)"
    )

    def test_throttle_halves_duty_cycle(self):
        # The throttle promises a duty cycle, not a wall-clock slowdown. A core
        # that idles every 50ms runs the awake half slower under frequency
        # scaling, so wall-clock ratios drift well past 2x on such hosts.
        def duty_cycle(**kwargs):
            r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
            t0 = time.monotonic()
            result = _policy(**kwargs).run(["python3", "-c", self._BURN_CODE])
            wall = time.monotonic() - t0
            r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
            assert result.success
            cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
            return cpu / wall

        unthrottled = duty_cycle()
        assert unthrottled > 0.8, f"unthrottled duty cycle {unthrottled:.2f}"

        throttled = duty_cycle(max_cpu=50)
        assert 0.35 <= throttled <= 0.65, (
            f"throttled duty cycle {throttled:.2f}, expected ~0.5"
        )

    def test_throttle_100_is_noop(self):
        result = _policy(max_cpu=100).run(["python3", "-c", self._BURN_CODE])
        assert result.success

    def test_throttle_result_correct(self):
        result = _policy(max_cpu=50).run(["python3", "-c", self._BURN_CODE])
        assert result.success
        assert result.stdout.strip() == b"20000000"


class TestPauseResume:
    def test_pause_resume(self):
        sb = _policy()
        sb.spawn(["python3", "-c",
            "import time\n"
            "for i in range(5):\n"
            "    print(i, flush=True)\n"
            "    time.sleep(0.1)\n"
        ])

        sb.pause()
        time.sleep(0.3)  # paused, should not progress
        sb.resume()
        sb.wait()

    def test_pid_available_during_run(self):
        sb = _policy()
        sb.spawn(["sleep", "1"])

        pid = sb.pid
        assert pid is not None
        assert pid > 0

        sb.wait()
        assert sb.pid is None, "an exited main's pid may already be reused"
        sb.shutdown()
        assert sb.pid is None

    def test_pause_not_running_raises(self):
        sb = _policy()
        with pytest.raises(RuntimeError):
            sb.pause()

    def test_resume_not_running_raises(self):
        sb = _policy()
        with pytest.raises(RuntimeError):
            sb.resume()


class TestBranchAction:
    """Every run reports its changes; DEFER hands the disposition to the caller."""

    def test_string_action_is_coerced(self):
        p = Sandbox(on_exit="abort", on_error="keep")
        assert (p.on_exit, p.on_error) == (BranchAction.ABORT, BranchAction.KEEP)

    @pytest.mark.parametrize("field", ["on_exit", "on_error"])
    def test_unknown_action_is_rejected(self, field):
        with pytest.raises(ValueError):
            Sandbox(**{field: "Abort"})

    def test_abort_reports_added_file_without_creating_it(self, tmp_path):
        workdir = tmp_path / "add"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["sh", "-c", f"touch {workdir}/new.txt"])
        assert result.success
        assert not (workdir / "new.txt").exists()
        assert ("A", "new.txt") in [(c.kind, c.path) for c in result.changes]

    def test_abort_reports_modified_file_without_changing_it(self, tmp_path):
        workdir = tmp_path / "mod"
        workdir.mkdir()
        (workdir / "data.txt").write_text("original")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["sh", "-c", f"echo changed > {workdir}/data.txt"])
        assert result.success
        assert (workdir / "data.txt").read_text() == "original"
        assert ("M", "data.txt") in [(c.kind, c.path) for c in result.changes]

    def test_abort_reports_deleted_file_without_removing_it(self, tmp_path):
        workdir = tmp_path / "del"
        workdir.mkdir()
        (workdir / "victim.txt").write_text("delete me")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["sh", "-c", f"rm {workdir}/victim.txt"])
        assert result.success
        assert (workdir / "victim.txt").exists()
        assert ("D", "victim.txt") in [(c.kind, c.path) for c in result.changes]

    def test_rename_over_an_existing_file_reports_modified(self, tmp_path):
        workdir = tmp_path / "rename-over"
        workdir.mkdir()
        (workdir / "data.txt").write_text("original")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["sh", "-c", f"cd {workdir} && echo changed > tmp && mv tmp data.txt"])
        assert result.success, result
        assert [(c.kind, c.path) for c in result.changes] == [("M", "data.txt")]

    def test_added_empty_directory_is_reported(self, tmp_path):
        workdir = tmp_path / "empty-dir"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["mkdir", str(workdir / "newdir")])
        assert result.success, result
        assert [(c.kind, c.path) for c in result.changes] == [("A", "newdir")]
        assert not (workdir / "newdir").exists()

    SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    def test_a_modified_file_carries_both_entries(self, tmp_path):
        workdir = tmp_path / "both-sides"
        workdir.mkdir()
        (workdir / "data.txt").write_text("abc")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["sh", "-c", f"echo xyz > {workdir}/data.txt"])
        assert result.success, result
        [c] = result.changes
        assert c.kind == "M" and c.path == "data.txt"
        assert isinstance(c.before, Entry) and isinstance(c.after, Entry)
        assert c.before.kind == "file" and c.before.size == 3
        assert c.before.digest.hex() == self.SHA256_ABC
        assert c.after.size == 4 and c.after.digest != c.before.digest
        assert not c.content_unchanged and not c.type_changed

    def test_touch_alone_is_modified_with_content_unchanged(self, tmp_path):
        workdir = tmp_path / "touch"
        workdir.mkdir()
        (workdir / "data.txt").write_text("abc")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["touch", str(workdir / "data.txt")])
        assert result.success, result
        [c] = result.changes
        assert c.kind == "M" and c.content_unchanged

    def test_a_deleted_symlink_reports_its_target(self, tmp_path):
        workdir = tmp_path / "symlink"
        workdir.mkdir()
        (workdir / "link").symlink_to("a")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["rm", str(workdir / "link")])
        assert result.success, result
        [c] = result.changes
        assert c.kind == "D" and c.after is None
        assert c.before.kind == "symlink" and c.before.target == "a" and c.before.digest is None

    def test_renames_pairs_moved_files_by_digest(self, tmp_path):
        workdir = tmp_path / "renames"
        workdir.mkdir()
        (workdir / "old.txt").write_text("abc")
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.ABORT)
        result = p.run(["mv", str(workdir / "old.txt"), str(workdir / "new.txt")])
        assert result.success, result
        assert renames(result.changes) == [("old.txt", "new.txt")]

    def test_commit_reports_the_changes_it_merged(self, tmp_path):
        workdir = tmp_path / "commit"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir))
        result = p.run(["sh", "-c", f"echo hi > {workdir}/out.txt"])
        assert result.success
        assert (workdir / "out.txt").read_text() == "hi\n"
        assert [c for c in result.changes if isinstance(c, Change)] == result.changes
        assert ("A", "out.txt") in [(c.kind, c.path) for c in result.changes]
        assert not p.pending

    def test_run_without_changes_reports_none(self, tmp_path):
        workdir = tmp_path / "noop"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir))
        result = p.run(["echo", "hello"])
        assert result.success
        assert result.changes == []

    def test_defer_holds_the_branch_until_commit(self, tmp_path):
        workdir = tmp_path / "defer-commit"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.DEFER)
        result = p.run(["sh", "-c", f"echo hi > {workdir}/out.txt"])
        assert result.success
        assert p.pending
        assert not (workdir / "out.txt").exists()
        assert (Path(p.upper_dir) / "out.txt").read_text() == "hi\n"

        p.commit()
        assert not p.pending
        assert p.upper_dir is None
        assert (workdir / "out.txt").read_text() == "hi\n"

    def test_defer_then_abort_discards(self, tmp_path):
        workdir = tmp_path / "defer-abort"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.DEFER)
        p.run(["sh", "-c", f"echo hi > {workdir}/out.txt"])
        assert p.pending
        p.abort()
        assert not p.pending
        assert not (workdir / "out.txt").exists()

    def test_defer_on_exit_still_aborts_a_failed_run(self, tmp_path):
        workdir = tmp_path / "defer-fail"
        workdir.mkdir()
        p = _policy(
            fs_writable=[str(workdir)], workdir=str(workdir),
            on_exit=BranchAction.DEFER, on_error=BranchAction.ABORT,
        )
        result = p.run(["sh", "-c", f"echo hi > {workdir}/out.txt; exit 3"])
        assert result.exit_code == 3
        assert ("A", "out.txt") in [(c.kind, c.path) for c in result.changes]
        assert not p.pending
        assert not (workdir / "out.txt").exists()

    def test_commit_and_abort_need_a_pending_branch(self, tmp_path):
        workdir = tmp_path / "not-pending"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir))
        with pytest.raises(RuntimeError):
            p.commit()
        with pytest.raises(RuntimeError):
            p.abort()
        p.run(["true"])
        with pytest.raises(RuntimeError):
            p.commit()

    def test_a_pending_sandbox_refuses_another_run(self, tmp_path):
        workdir = tmp_path / "busy"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.DEFER)
        p.run(["sh", "-c", f"echo hi > {workdir}/out.txt"])
        assert p.pending
        with pytest.raises(RuntimeError):
            p.run(["true"])
        p.abort()
        assert p.run(["true"]).success

    def test_leaving_the_context_releases_a_pending_branch(self, tmp_path):
        workdir = tmp_path / "ctx"
        workdir.mkdir()
        with _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.DEFER) as p:
            p.run(["sh", "-c", f"echo hi > {workdir}/out.txt"])
            assert p.pending
        assert not p.pending
        assert not (workdir / "out.txt").exists(), "an undecided branch is never published"

    def test_spawn_wait_defers_too(self, tmp_path):
        workdir = tmp_path / "spawn"
        workdir.mkdir()
        p = _policy(fs_writable=[str(workdir)], workdir=str(workdir), on_exit=BranchAction.DEFER)
        p.spawn(["sh", "-c", f"echo hi > {workdir}/out.txt"])
        assert p.wait().success
        assert not p.pending, "the branch settles at shutdown, not at main's exit"
        assert p.shutdown().success
        assert p.pending
        p.commit()
        assert (workdir / "out.txt").read_text() == "hi\n"


class TestNewPolicyFields:
    """Tests for newly wired FFI policy fields."""

    def test_time_start(self):
        from datetime import datetime, timezone
        # Freeze time to 2000-06-15
        t = datetime(2000, 6, 15, tzinfo=timezone.utc)
        p = _policy(time_start=t)
        result = p.run(["date", "+%Y"])
        assert result.success
        assert result.stdout.strip() == b"2000"

    def test_time_freeze(self):
        p = _policy(time_freeze="2000-06-15T00:00:00Z")
        result = p.run(["sh", "-c", "date +%s; sleep 1.2; date +%s"])
        assert result.success
        assert result.stdout.split() == [b"961027200", b"961027200"]

    def test_time_start_before_epoch(self):
        p = _policy(time_start="1969-07-20T20:17:00Z")
        result = p.run(["date", "-u", "+%Y"])
        assert result.success
        assert result.stdout.strip() == b"1969"

    def test_extra_deny_syscalls(self):
        p = _policy(extra_deny_syscalls=["mount"])
        result = p.run(["echo", "ok"])
        assert result.success
        assert result.stdout.strip() == b"ok"

    def test_max_open_files(self):
        # max_open_files lowers RLIMIT_NOFILE in the child, so the guest shell
        # reports the capped value instead of the (much larger) host default.
        p = _policy(max_open_files=64)
        result = p.run(["sh", "-c", "ulimit -n"])
        assert result.success
        assert result.stdout.strip() == b"64"



class TestGpuDevices:
    """Tests for gpu_devices FFI wiring."""

    def test_gpu_devices_accepted(self):
        p = _policy(gpu_devices=[0])
        result = p.run(["echo", "ok"])
        assert result.success

    def test_gpu_devices_empty_list(self):
        p = _policy(gpu_devices=[])
        result = p.run(["echo", "ok"])
        assert result.success


class TestNoCoredump:
    """Tests for no_coredump (RLIMIT_CORE=0)."""

    def test_no_coredump_rlimit_zero(self):
        """With no_coredump=True, RLIMIT_CORE should be 0."""
        code = (
            "import resource; "
            "soft, hard = resource.getrlimit(resource.RLIMIT_CORE); "
            "print(f'{soft} {hard}')"
        )
        p = _policy(no_coredump=True)
        result = p.run(["python3", "-c", code])
        assert result.success
        assert result.stdout.strip() == b"0 0"

    def test_no_coredump_default_off(self):
        """Without no_coredump, RLIMIT_CORE should be inherited (non-zero)."""
        code = (
            "import resource; "
            "soft, hard = resource.getrlimit(resource.RLIMIT_CORE); "
            "print(f'{soft} {hard}')"
        )
        p = _policy(no_coredump=False)
        result = p.run(["python3", "-c", code])
        assert result.success
        # Default RLIMIT_CORE is typically unlimited (very large number), not "0 0"
        assert result.stdout.strip() != b"0 0"


class TestUnwiredFieldWarning:
    """Test that setting an unknown/unwired Policy field raises a warning."""

    def test_warns_on_unwired_field(self):
        import warnings
        from sandlock._sdk import _NativePolicy

        # Temporarily remove a field from the handled set to simulate
        # a field that exists on the dataclass but was forgotten in FFI.
        _NativePolicy._HANDLED_FIELDS.discard("no_coredump")
        try:
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                p = _policy(no_coredump=True)
                p.run(["echo", "ok"])

            matched = [x for x in w if "no_coredump" in str(x.message)]
            assert len(matched) >= 1
            assert "not wired through FFI" in str(matched[0].message)
        finally:
            _NativePolicy._HANDLED_FIELDS.add("no_coredump")

    def test_sandbox_name_parameter(self):
        sb = _policy(name="test-host")
        assert sb.name == "test-host"

    def test_no_warning_on_default_values(self):
        import warnings
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            _policy().run(["echo", "ok"])

        unwired = [x for x in w if "not wired through FFI" in str(x.message)]
        assert unwired == []


class TestDiskQuota:
    """Tests for max_disk quota enforcement via seccomp COW.

    The quota is enforced at COW-copy time: when openat() triggers a copy
    from lower to upper, the copy is rejected with ENOSPC if it would
    exceed max_disk.  Subsequent write() syscalls to an already-open fd
    bypass the COW layer (the fd is injected directly), so the quota
    governs total COW-copy size, not total bytes written.
    """

    def test_cow_copy_within_quota(self, tmp_path):
        """COW-copying a small file under a generous quota succeeds."""
        workdir = tmp_path / "within"
        workdir.mkdir()
        (workdir / "small.txt").write_text("hello")  # 5 bytes
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            max_disk="1M",
        )
        # Opening for write triggers COW copy of the 5-byte file.
        result = p.run(
            ["sh", "-c", f"echo world >> {workdir}/small.txt"]
        )
        assert result.success

    def test_cow_copy_exceeds_quota(self, tmp_path):
        """COW-copying a file larger than max_disk returns ENOSPC."""
        workdir = tmp_path / "exceed"
        workdir.mkdir()
        # Create a 8 KiB file in the lower layer.
        (workdir / "big.bin").write_bytes(b"\x00" * 8192)
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            max_disk="1K",  # 1024 bytes — smaller than the 8 KiB file
        )
        # Trying to open big.bin for write triggers COW copy → ENOSPC.
        result = p.run(
            ["sh", "-c", f"echo x >> {workdir}/big.bin"]
        )
        assert not result.success

    def test_cumulative_cow_copies_exceed_quota(self, tmp_path):
        """Multiple COW copies that individually fit but together exceed."""
        workdir = tmp_path / "cumul"
        workdir.mkdir()
        # Two 600-byte files. Quota is 1000 bytes.
        (workdir / "a.bin").write_bytes(b"A" * 600)
        (workdir / "b.bin").write_bytes(b"B" * 600)
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            max_disk="1000",
        )
        # First open succeeds (600 <= 1000), second fails (600+600 > 1000).
        result = p.run(
            ["sh", "-c",
             f"echo x >> {workdir}/a.bin && echo x >> {workdir}/b.bin"]
        )
        assert not result.success

    def test_enospc_in_stderr(self, tmp_path):
        """The child process should see 'No space left on device'."""
        workdir = tmp_path / "enospc"
        workdir.mkdir()
        (workdir / "big.bin").write_bytes(b"\x00" * 4096)
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            max_disk="512",
        )
        result = p.run(
            ["sh", "-c", f"echo x >> {workdir}/big.bin 2>&1"]
        )
        assert not result.success
        combined = result.stdout + result.stderr
        assert b"No space" in combined or b"ENOSPC" in combined

    def test_quota_none_is_unlimited(self, tmp_path):
        """Without max_disk, COW copies are unrestricted."""
        workdir = tmp_path / "nolimit"
        workdir.mkdir()
        (workdir / "data.bin").write_bytes(b"\x00" * 8192)
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
        )
        result = p.run(
            ["sh", "-c", f"echo x >> {workdir}/data.bin"]
        )
        assert result.success

    def test_quota_enforced_on_an_aborting_run(self, tmp_path):
        """Quota applies whatever the branch action (COW is always active)."""
        workdir = tmp_path / "dryquota"
        workdir.mkdir()
        (workdir / "big.bin").write_bytes(b"\x00" * 8192)
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            max_disk="1K",
            on_exit=BranchAction.ABORT,
        )
        result = p.run(
            ["sh", "-c", f"echo x >> {workdir}/big.bin"]
        )
        assert not result.success

    def test_quota_accepts_various_units(self, tmp_path):
        """String sizes like '1G', '512M', '100K' are accepted."""
        workdir = tmp_path / "units"
        workdir.mkdir()
        for size in ("100K", "10M", "1G"):
            p = _policy(
                fs_writable=[str(workdir)],
                workdir=str(workdir),
                max_disk=size,
            )
            result = p.run(["echo", "ok"])
            assert result.success, f"max_disk={size!r} should be accepted"

    def test_read_does_not_consume_quota(self, tmp_path):
        """Reading a file should not trigger COW copy or consume quota."""
        workdir = tmp_path / "readonly"
        workdir.mkdir()
        (workdir / "big.bin").write_bytes(b"\x00" * 8192)
        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            max_disk="100",  # tiny quota
        )
        result = p.run(
            ["cat", f"{workdir}/big.bin"]
        )
        assert result.success

    def test_fs_storage_directs_cow_deltas(self, tmp_path):
        """fs_storage controls where COW upper directory is created."""
        workdir = tmp_path / "wd"
        workdir.mkdir()
        storage = tmp_path / "storage"
        storage.mkdir()
        (workdir / "file.txt").write_text("original")

        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            fs_storage=str(storage),
        )
        result = p.run(
            ["sh", "-c", f"echo modified > {workdir}/file.txt"]
        )
        assert result.success
        # The workdir should be updated (on_exit=commit by default).
        # This proves COW went through the custom fs_storage path and
        # committed back — the branch dir is cleaned up after commit.
        assert (workdir / "file.txt").read_text().strip() == "modified"

    def test_fs_storage_with_quota(self, tmp_path):
        """fs_storage + max_disk together: quota enforced on custom storage."""
        workdir = tmp_path / "wd2"
        workdir.mkdir()
        storage = tmp_path / "storage2"
        storage.mkdir()
        (workdir / "big.bin").write_bytes(b"\x00" * 4096)

        p = _policy(
            fs_writable=[str(workdir)],
            workdir=str(workdir),
            fs_storage=str(storage),
            max_disk="512",
        )
        result = p.run(
            ["sh", "-c", f"echo x >> {workdir}/big.bin"]
        )
        assert not result.success


class TestUname:
    def test_override_agrees_across_channels(self):
        result = _policy(uname={"release": "8.0.0", "machine": "riscv64"}).run(
            ["sh", "-c", "uname -r; uname -m; cat /proc/sys/kernel/osrelease"]
        )
        assert result.success, result.error
        assert result.stdout.decode().split() == ["8.0.0", "riscv64", "8.0.0"]

    def test_unknown_field_is_rejected(self):
        with pytest.raises(RuntimeError, match="unknown uname field"):
            _policy(uname={"kernel": "8.0.0"}).run(["true"])
