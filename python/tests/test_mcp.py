# SPDX-License-Identifier: Apache-2.0
"""Tests for sandlock.mcp — deny-by-default capability model."""

from __future__ import annotations

import pytest
from types import SimpleNamespace

from sandlock.sandbox import Sandbox
from sandlock.mcp._policy import policy_for_tool, capabilities_from_mcp_tool


class TestDenyByDefault:

    def test_no_capabilities(self):
        policy = policy_for_tool(workspace="/tmp/ws")
        assert policy.fs_writable == []
        assert "/tmp/ws" in policy.fs_readable
        assert policy.net_allow == []
        assert policy.net_allow_bind == []

    def test_empty_capabilities(self):
        policy = policy_for_tool(workspace="/tmp/ws", capabilities={})
        assert policy.fs_writable == []
        assert policy.net_allow == []


class TestCapabilities:

    def test_fs_writable(self):
        policy = policy_for_tool(
            workspace="/tmp/ws",
            capabilities={"fs_writable": ["/tmp/ws"]},
        )
        assert "/tmp/ws" in policy.fs_writable

    def test_net_allow(self):
        policy = policy_for_tool(
            workspace="/tmp/ws",
            capabilities={"net_allow": ["api.google.com:443"]},
        )
        assert "api.google.com:443" in policy.net_allow

    def test_max_memory(self):
        policy = policy_for_tool(
            workspace="/tmp/ws",
            capabilities={"max_memory": "512M"},
        )
        assert policy.max_memory == "512M"

    def test_multiple(self):
        policy = policy_for_tool(
            workspace="/tmp/ws",
            capabilities={
                "fs_writable": ["/data"],
                "net_allow": ["api.example.com:443", ":8080"],
                "max_memory": "256M",
            },
        )
        assert policy.fs_writable == ["/data"]
        assert "api.example.com:443" in policy.net_allow
        assert ":8080" in policy.net_allow
        assert policy.max_memory == "256M"

    def test_unknown_field_ignored(self):
        policy = policy_for_tool(
            workspace="/tmp/ws",
            capabilities={"not_a_real_field": True},
        )
        assert not hasattr(policy, "not_a_real_field")


class TestCapabilitiesFromMcpTool:

    def _tool(self, annotations=None, meta=None):
        t = SimpleNamespace(name="t", annotations=annotations)
        if meta is not None:
            t.meta = meta
        return t

    def test_from_annotations(self):
        tool = self._tool({"sandlock:net_allow": ["api.example.com:443"]})
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {"net_allow": ["api.example.com:443"]}

    def test_from_meta(self):
        tool = self._tool(meta={"sandlock:max_memory": "128M"})
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {"max_memory": "128M"}

    def test_standard_hints_ignored(self):
        tool = self._tool({"readOnlyHint": True, "openWorldHint": True})
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {}

    def test_unknown_sandlock_key_ignored(self):
        tool = self._tool({"sandlock:fake_field": True})
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {}

    def test_pydantic_model_annotations(self):
        class FakeAnn:
            def model_dump(self, exclude_none=False):
                return {"sandlock:fs_writable": ["/data"]}

        tool = self._tool(FakeAnn())
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {"fs_writable": ["/data"]}

    def test_none_annotations(self):
        tool = self._tool(None)
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {}

    def test_meta_overrides_annotations(self):
        """meta wins over annotations for same key."""
        tool = self._tool(
            {"sandlock:net_allow": ["foo.com:80"]},
            {"sandlock:net_allow": ["foo.com:443"]},
        )
        caps = capabilities_from_mcp_tool(tool)
        assert caps == {"net_allow": ["foo.com:443"]}


# ---------------------------------------------------------------------------
# sandlock-mcp server options (--timeout / --max-memory / --tools)
# ---------------------------------------------------------------------------

_ALL_TOOL_NAMES = ["shell", "python", "read_file", "write_file", "list_files"]


def _import_server():
    """Import sandlock.mcp.server, skipping when the ``mcp`` extra is missing."""
    pytest.importorskip("mcp")
    from sandlock.mcp import server
    return server


class TestShellBuiltin:

    def test_no_hardcoded_timeout(self, monkeypatch):
        """shell() must not impose its own timeout: the sandbox per-call
        timeout (server ``--timeout``) is the single authority, so raising
        it lets long-running commands finish."""
        import subprocess
        from types import SimpleNamespace

        from sandlock.mcp import _builtins

        calls = {}

        def fake_run(cmd, **kwargs):
            calls.update(kwargs)
            return SimpleNamespace(stdout="ok", stderr="", returncode=0)

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert _builtins.shell("echo hi") == "ok"
        assert "timeout" not in calls


class TestServerOptions:

    def test_help_lists_new_options(self, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        for opt in ("--timeout", "--max-memory", "--tools"):
            assert opt in out

    def test_timeout_default_unchanged(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path))
        assert sandbox._timeout == 30.0

    def test_timeout_override(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path), timeout=120.0)
        assert sandbox._timeout == 120.0

    def test_max_memory_default_unchanged(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path))
        assert sandbox.get_policy("python").max_memory == "256M"
        for name in ("shell", "read_file", "write_file", "list_files"):
            assert sandbox.get_policy(name).max_memory is None

    def test_max_memory_applied_to_every_tool(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path), max_memory="512M")
        for name in _ALL_TOOL_NAMES:
            assert sandbox.get_policy(name).max_memory == "512M"

    def test_tools_filter_registers_only_enabled(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(
            str(tmp_path), tools=["read_file", "list_files"],
        )
        assert set(sandbox.tools) == {"read_file", "list_files"}

    def test_disabled_tool_not_callable(self, tmp_path):
        import asyncio

        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path), tools=["read_file"])
        with pytest.raises(KeyError):
            asyncio.run(sandbox.call_tool("shell", {"command": "true"}))

    def test_resolve_tool_defs_default_all(self):
        server = _import_server()
        names = [td["name"] for td in server._resolve_tool_defs(None)]
        assert names == _ALL_TOOL_NAMES

    def test_unknown_tool_raises_lists_valid_names(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError) as exc:
            server.create_server(str(tmp_path), tools=["read_file", "nope"])
        msg = str(exc.value)
        assert "nope" in msg
        for name in _ALL_TOOL_NAMES:
            assert name in msg

    def test_main_unknown_tool_is_startup_error(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(
                ["--workspace", str(tmp_path), "--tools", "read_file,nope"],
            )
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "nope" in err
        assert "valid tools" in err
        for name in _ALL_TOOL_NAMES:
            assert name in err


class TestTimeoutValidation:

    def test_timeout_reject_bool(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="timeout must be a number"):
            server.create_server(str(tmp_path), timeout=True)
        with pytest.raises(ValueError, match="timeout must be a number"):
            server.create_server(str(tmp_path), timeout=False)

    def test_timeout_reject_nan(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="timeout must be finite"):
            server.create_server(str(tmp_path), timeout=float('nan'))

    def test_timeout_reject_inf(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="timeout must be finite"):
            server.create_server(str(tmp_path), timeout=float('inf'))
        with pytest.raises(ValueError, match="timeout must be finite"):
            server.create_server(str(tmp_path), timeout=float('-inf'))

    def test_timeout_reject_zero(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="timeout must be greater than zero"):
            server.create_server(str(tmp_path), timeout=0)

    def test_timeout_reject_negative(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="timeout must be greater than zero"):
            server.create_server(str(tmp_path), timeout=-1.5)

    def test_timeout_accept_valid_positive_number(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path), timeout=15.5)
        assert sandbox._timeout == 15.5

    def test_timeout_cli_reject_bool(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--workspace", str(tmp_path), "--timeout", "true"])
        assert exc.value.code == 2

    def test_timeout_cli_reject_nan(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--workspace", str(tmp_path), "--timeout", "nan"])
        assert exc.value.code == 2

    def test_timeout_cli_reject_zero(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--workspace", str(tmp_path), "--timeout", "0"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "greater than zero" in err

    def test_timeout_cli_reject_negative(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--workspace", str(tmp_path), "--timeout", "-5"])
        assert exc.value.code == 2


class TestMaxMemoryValidation:

    def test_max_memory_reject_non_string(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="max_memory must be a size string"):
            server.create_server(str(tmp_path), max_memory=512)
        with pytest.raises(ValueError, match="max_memory must be a size string"):
            server.create_server(str(tmp_path), max_memory=None)

    def test_max_memory_reject_empty_string(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="max_memory must not be empty"):
            server.create_server(str(tmp_path), max_memory="")
        with pytest.raises(ValueError, match="max_memory must not be empty"):
            server.create_server(str(tmp_path), max_memory="   ")

    def test_max_memory_reject_zero(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="must be greater than zero"):
            server.create_server(str(tmp_path), max_memory="0")
        with pytest.raises(ValueError, match="must be greater than zero"):
            server.create_server(str(tmp_path), max_memory="0M")

    def test_max_memory_reject_invalid_suffix(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="unknown suffix"):
            server.create_server(str(tmp_path), max_memory="512X")
        with pytest.raises(ValueError, match="unknown suffix"):
            server.create_server(str(tmp_path), max_memory="512B")

    def test_max_memory_reject_non_digit_body(self, tmp_path):
        server = _import_server()
        with pytest.raises(ValueError, match="expected a byte count"):
            server.create_server(str(tmp_path), max_memory="abc")
        with pytest.raises(ValueError, match="expected a byte count"):
            server.create_server(str(tmp_path), max_memory="512.5M")

    def test_max_memory_accept_plain_integer(self, tmp_path):
        server = _import_server()
        _, sandbox = server.create_server(str(tmp_path), max_memory="1024")
        assert sandbox.get_policy("shell").max_memory == "1024"

    def test_max_memory_accept_valid_suffixes(self, tmp_path):
        server = _import_server()
        for size in ("512K", "256M", "1G", "512k", "256m", "1g"):
            _, sandbox = server.create_server(str(tmp_path), max_memory=size)
            assert sandbox.get_policy("shell").max_memory == size

    def test_max_memory_cli_reject_zero(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--workspace", str(tmp_path), "--max-memory", "0"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "greater than zero" in err

    def test_max_memory_cli_reject_typo(self, tmp_path, capsys):
        server = _import_server()
        with pytest.raises(SystemExit) as exc:
            server.main(["--workspace", str(tmp_path), "--max-memory", "512X"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "unknown suffix" in err
