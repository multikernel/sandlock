# SPDX-License-Identifier: Apache-2.0
"""Standalone MCP server with sandboxed tool execution.

Provides shell, Python, and file tools — each running in a per-call
Landlock + seccomp sandbox.  No Docker required.

Local (stdio) usage::

    sandlock-mcp --workspace /tmp/sandbox

Remote (SSE) usage::

    sandlock-mcp --transport sse --host 0.0.0.0 --port 8080 --workspace /tmp/sandbox

Configure in Claude Desktop / Cursor:

Local::

    {
      "mcpServers": {
        "sandlock": {
          "command": "sandlock-mcp",
          "args": ["--workspace", "/tmp/sandbox"]
        }
      }
    }

Remote::

    {
      "mcpServers": {
        "sandlock": {
          "url": "http://remote-host:8080/sse"
        }
      }
    }
"""

from __future__ import annotations

import argparse
import asyncio
import math
import os
import tempfile

from mcp import types
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

from ._builtins import shell, python, read_file, write_file, list_files
from ._sandbox import McpSandbox

# ---------------------------------------------------------------------------
# Tool definitions (name -> schema + sandbox registration info)
# ---------------------------------------------------------------------------

_TOOL_DEFS: list[dict] = [
    {
        "name": "shell",
        "func": shell,
        "description": (
            "Run a shell command in a sandboxed environment. "
            "No network access. Read-only filesystem except workspace."
        ),
        "capabilities_extra": lambda ws: {"fs_writable": [ws]},
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command to execute",
                },
            },
            "required": ["command"],
        },
    },
    {
        "name": "python",
        "func": python,
        "description": (
            "Execute Python code and return stdout. "
            "No filesystem or network access."
        ),
        "capabilities_extra": lambda ws: {"max_memory": "256M"},
        "input_schema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Python code to execute",
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "read_file",
        "func": read_file,
        "description": "Read a file from the workspace. Path is relative to workspace root.",
        "capabilities_extra": lambda ws: {},
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file path",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "write_file",
        "func": write_file,
        "description": "Write content to a file in the workspace. Creates parent directories.",
        "capabilities_extra": lambda ws: {"fs_writable": [ws]},
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file path",
                },
                "content": {
                    "type": "string",
                    "description": "File content to write",
                },
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "list_files",
        "func": list_files,
        "description": "List files and directories in the workspace.",
        "capabilities_extra": lambda ws: {},
        "input_schema": {
            "type": "object",
            "properties": {
                "subdir": {
                    "type": "string",
                    "description": "Subdirectory to list (optional, default: workspace root)",
                    "default": "",
                },
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Server setup
# ---------------------------------------------------------------------------


def _resolve_tool_defs(tools: list[str] | None) -> list[dict]:
    """Filter ``_TOOL_DEFS`` down to the requested tools.

    ``tools=None`` (or empty) selects all tools.  Raises ValueError listing
    the valid names when an unknown tool is requested.
    """
    if not tools:
        return list(_TOOL_DEFS)
    valid = [td["name"] for td in _TOOL_DEFS]
    unknown = [name for name in tools if name not in valid]
    if unknown:
        raise ValueError(
            f"unknown tool(s): {', '.join(unknown)}; "
            f"valid tools: {', '.join(valid)}"
        )
    wanted = set(tools)
    return [td for td in _TOOL_DEFS if td["name"] in wanted]


_SIZE_SUFFIXES = frozenset("KMG")


def _validate_timeout(timeout: float) -> float:
    """Validate the per-call timeout, returning it as a float.

    Raises ValueError for booleans, non-numeric, non-finite (NaN/inf),
    or non-positive values.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"timeout must be a number of seconds, got {timeout!r}")
    if not math.isfinite(timeout):
        raise ValueError(f"timeout must be finite, got {timeout!r}")
    if timeout <= 0:
        raise ValueError(f"timeout must be greater than zero, got {timeout!r}")
    return float(timeout)


def _validate_max_memory(value: str) -> None:
    """Validate a ``max_memory`` size string at startup.

    The core parses the string only when a sandbox is built (per tool
    call), so a typo would otherwise surface deep in the sandbox
    machinery.  Mirrors the core's ``ByteSize::parse`` grammar: a byte
    count, optionally suffixed with K, M, or G (case-insensitive).
    Raises ValueError on anything else, including zero.
    """
    if not isinstance(value, str):
        raise ValueError(f"max_memory must be a size string like '512M', got {value!r}")
    s = value.strip()
    if not s:
        raise ValueError("max_memory must not be empty")
    body = s
    suffix = None
    if s[-1].isascii() and s[-1].isalpha():
        body, suffix = s[:-1].strip(), s[-1].upper()
    if not body.isascii() or not body.isdigit():
        raise ValueError(
            f"invalid max_memory {value!r}: expected a byte count or a size "
            "like '512M'"
        )
    if suffix is not None and suffix not in _SIZE_SUFFIXES:
        raise ValueError(
            f"invalid max_memory {value!r}: unknown suffix {s[-1]!r}; "
            "expected K, M, or G (e.g. '512M')"
        )
    if int(body) == 0:
        raise ValueError(f"invalid max_memory {value!r}: must be greater than zero")


def _register_tools(
    sandbox: McpSandbox,
    workspace: str,
    tool_defs: list[dict],
    max_memory: str | None = None,
) -> None:
    """Register the selected built-in tools on the McpSandbox."""
    for td in tool_defs:
        capabilities = td["capabilities_extra"](workspace)
        if max_memory is not None:
            capabilities = {**capabilities, "max_memory": max_memory}
        sandbox.add_tool(
            td["name"],
            td["func"],
            description=td["description"],
            capabilities=capabilities,
            input_schema=td["input_schema"],
        )


def create_server(
    workspace: str,
    *,
    timeout: float = 30.0,
    max_memory: str | None = None,
    tools: list[str] | None = None,
) -> tuple[Server, McpSandbox]:
    """Create and configure the MCP server.

    Args:
        workspace: Sandbox workspace directory.
        timeout: Time limit (seconds) per tool call.
        max_memory: Memory limit applied to every tool (e.g. ``"512M"``).
            When None, each tool keeps its built-in limit.
        tools: Names of the tools to enable; None enables all of them.
            Disabled tools are neither listed nor callable.

    Returns:
        (server, sandbox) tuple.
    """
    timeout = _validate_timeout(timeout)
    if max_memory is not None:
        _validate_max_memory(max_memory)
    os.makedirs(workspace, exist_ok=True)

    tool_defs = _resolve_tool_defs(tools)
    sandbox = McpSandbox(workspace=workspace, timeout=timeout)
    _register_tools(sandbox, workspace, tool_defs, max_memory=max_memory)

    server = Server(
        name="sandlock",
        instructions=(
            "Sandboxed tool execution server powered by sandlock. "
            "Each tool runs in an isolated Landlock + seccomp sandbox. "
            f"Workspace directory: {workspace}"
        ),
    )

    # -- list_tools handler --
    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name=td["name"],
                description=td["description"],
                inputSchema=td["input_schema"],
            )
            for td in tool_defs
        ]

    # -- call_tool handler --
    @server.call_tool()
    async def handle_call_tool(
        name: str, arguments: dict | None,
    ) -> list[types.TextContent]:
        try:
            result = await sandbox.call_tool(name, arguments)
            return [types.TextContent(type="text", text=result)]
        except KeyError:
            return [types.TextContent(
                type="text",
                text=f"Unknown tool: {name}",
            )]
        except Exception as e:
            return [types.TextContent(
                type="text",
                text=f"Error: {e}",
            )]

    return server, sandbox


async def _run_stdio(server: Server) -> None:
    """Run the server over stdio transport."""
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream, write_stream,
            server.create_initialization_options(),
        )


def _run_sse(server: Server, host: str, port: int) -> None:
    """Run the server over SSE transport (HTTP)."""
    try:
        from starlette.applications import Starlette
        from starlette.routing import Mount, Route
        import uvicorn
    except ImportError:
        raise SystemExit(
            "SSE transport requires extra dependencies.\n"
            "Install them with:  pip install 'sandlock[mcp-remote]'"
        )

    from mcp.server.sse import SseServerTransport

    sse = SseServerTransport("/messages/")

    async def handle_sse(request):
        async with sse.connect_sse(
            request.scope, request.receive, request._send,
        ) as (read_stream, write_stream):
            await server.run(
                read_stream, write_stream,
                server.create_initialization_options(),
            )

    app = Starlette(
        routes=[
            Route("/sse", endpoint=handle_sse),
            Mount("/messages/", app=sse.handle_post_message),
        ],
    )

    uvicorn.run(app, host=host, port=port)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Sandlock MCP server — sandboxed tool execution",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory (default: auto-created temp dir)",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse"],
        default="stdio",
        help="MCP transport (default: stdio)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to for SSE transport (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port to bind to for SSE transport (default: 8080)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        metavar="SECS",
        help="Time limit per tool call in seconds (default: 30)",
    )
    parser.add_argument(
        "--max-memory",
        default=None,
        metavar="SIZE",
        help="Memory limit applied to every tool, e.g. 512M "
        "(default: per-tool built-in limits)",
    )
    parser.add_argument(
        "--tools",
        default=None,
        metavar="LIST",
        help="Comma-separated tools to enable, e.g. read_file,list_files "
        "(default: all)",
    )
    args = parser.parse_args(argv)

    try:
        _validate_timeout(args.timeout)
    except ValueError as exc:
        parser.error(str(exc))
    if args.max_memory is not None:
        try:
            _validate_max_memory(args.max_memory)
        except ValueError as exc:
            parser.error(str(exc))

    tools = None
    if args.tools:
        tools = [name.strip() for name in args.tools.split(",") if name.strip()]
        try:
            _resolve_tool_defs(tools)
        except ValueError as exc:
            parser.error(str(exc))

    def run_with_workspace(workspace: str) -> None:
        server, _ = create_server(
            workspace,
            timeout=args.timeout,
            max_memory=args.max_memory,
            tools=tools,
        )
        if args.transport == "sse":
            _run_sse(server, args.host, args.port)
        else:
            asyncio.run(_run_stdio(server))

    if args.workspace:
        run_with_workspace(os.path.abspath(args.workspace))
    else:
        with tempfile.TemporaryDirectory(prefix="sandlock-mcp-") as workspace:
            run_with_workspace(workspace)


if __name__ == "__main__":
    main()
