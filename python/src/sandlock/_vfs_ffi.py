# SPDX-License-Identifier: Apache-2.0
"""ctypes glue between :mod:`sandlock.vfs` and the native VFS layer.

A Python :class:`~sandlock.vfs.Vfs` crosses the C ABI as one callback
answering four operations (lookup, read, readdir, readlink). Every VFS shares
one module-level trampoline; ``user_data`` is a registry key naming the
Python object, and each looked-up node is kept under an integer token until
the native side releases it. Calls arrive on supervisor worker threads.
"""

from __future__ import annotations

import ctypes
import errno
import itertools
import logging
import os
import threading

from . import _sdk
from .vfs import MemVfs, Vfs, VfsEntry, VfsKind

_lib = _sdk._lib
_logger = logging.getLogger("sandlock")

_LOOKUP, _READ, _READDIR, _READLINK = 0, 1, 2, 3
_DEFAULT_MODE = 0xFFFF_FFFF

_c_vfs_p = ctypes.c_void_p
_c_reply_p = ctypes.c_void_p

_VFS_FN_TYPE = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint64, _c_reply_p,
)
_VFS_NODE_DROP_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint64)
_VFS_UD_DROP_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p)

_lib.sandlock_vfs_new.restype = _c_vfs_p
_lib.sandlock_vfs_new.argtypes = [_VFS_FN_TYPE, _VFS_NODE_DROP_TYPE, ctypes.c_void_p, _VFS_UD_DROP_TYPE]
_lib.sandlock_vfs_mem_new.restype = _c_vfs_p
_lib.sandlock_vfs_mem_new.argtypes = []
_lib.sandlock_vfs_mem_file.restype = ctypes.c_int32
_lib.sandlock_vfs_mem_file.argtypes = [_c_vfs_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
_lib.sandlock_vfs_mem_dir.restype = ctypes.c_int32
_lib.sandlock_vfs_mem_dir.argtypes = [_c_vfs_p, ctypes.c_char_p]
_lib.sandlock_vfs_mem_symlink.restype = ctypes.c_int32
_lib.sandlock_vfs_mem_symlink.argtypes = [_c_vfs_p, ctypes.c_char_p, ctypes.c_char_p]
_lib.sandlock_vfs_free.restype = None
_lib.sandlock_vfs_free.argtypes = [_c_vfs_p]
_lib.sandlock_sandbox_builder_vfs_mount.restype = _sdk._c_builder_p
_lib.sandlock_sandbox_builder_vfs_mount.argtypes = [_sdk._c_builder_p, ctypes.c_char_p, _c_vfs_p]
_lib.sandlock_vfs_reply_attr.restype = ctypes.c_int32
_lib.sandlock_vfs_reply_attr.argtypes = [
    _c_reply_p, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint32,
    ctypes.c_int64, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64,
]
_lib.sandlock_vfs_reply_bytes.restype = ctypes.c_int32
_lib.sandlock_vfs_reply_bytes.argtypes = [_c_reply_p, ctypes.c_char_p, ctypes.c_size_t]
_lib.sandlock_vfs_reply_entry.restype = ctypes.c_int32
_lib.sandlock_vfs_reply_entry.argtypes = [_c_reply_p, ctypes.c_char_p, ctypes.c_uint32]


class _Bridge:
    """One mounted Python VFS and the nodes the native side still holds."""

    def __init__(self, vfs: Vfs):
        self.vfs = vfs
        self.nodes: dict[int, object] = {}
        self.tokens = itertools.count(1)
        self.lock = threading.Lock()

    def keep(self, node) -> int:
        with self.lock:
            token = next(self.tokens)
            self.nodes[token] = node
            return token

    def node(self, token: int):
        with self.lock:
            return self.nodes[token]

    def release(self, token: int) -> None:
        with self.lock:
            self.nodes.pop(token, None)


_bridges: dict[int, _Bridge] = {}
_bridges_lock = threading.Lock()
_keys = itertools.count(1)


def _bytes_of(value) -> bytes:
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, os.PathLike):
        return os.fsencode(value)
    return bytes(value)


def _answer(bridge: _Bridge, op: int, path: str, token: int, reply) -> int:
    if op == _LOOKUP:
        node = bridge.vfs.lookup(path)
        if node is None:
            return errno.ENOENT
        attr = node.attr()
        kind = int(VfsKind(attr.kind))
        mode = _DEFAULT_MODE if attr.mode is None else int(attr.mode) & 0o7777
        mtime = float(attr.mtime or 0.0)
        sec = int(mtime)
        nsec = min(int(round((mtime - sec) * 1e9)), 999_999_999)
        return _lib.sandlock_vfs_reply_attr(
            reply, kind, max(int(attr.size), 0), mode, sec, nsec, int(attr.ino or 0), bridge.keep(node),
        ) and errno.EIO
    node = bridge.node(token)
    if op == _READ:
        data = _bytes_of(node.read())
        return _lib.sandlock_vfs_reply_bytes(reply, data, len(data)) and errno.EIO
    if op == _READLINK:
        target = _bytes_of(node.readlink())
        return _lib.sandlock_vfs_reply_bytes(reply, target, len(target)) and errno.EIO
    if op == _READDIR:
        for entry in node.readdir():
            if isinstance(entry, VfsEntry):
                name, kind = entry.name, entry.kind
            else:
                name, kind = entry
            name = os.fsencode(name)
            if b"\0" in name:
                continue
            if _lib.sandlock_vfs_reply_entry(reply, name, int(VfsKind(kind))):
                return errno.EIO
        return 0
    return errno.EINVAL


def _call_impl(ud, op, path, token, reply) -> int:
    try:
        with _bridges_lock:
            bridge = _bridges[int(ud)]
        return _answer(bridge, op, os.fsdecode(path), token, reply)
    except OSError as e:
        return e.errno if e.errno and e.errno > 0 else errno.EIO
    except BaseException:
        _logger.exception("vfs: callback raised; failing the syscall with EIO")
        return errno.EIO


# The drop callbacks can run while the interpreter shuts down: a sandbox
# freed by the final garbage collection drops its mounts after this
# module's globals are gone. They therefore take what they use as default
# arguments rather than reading module globals.
def _node_drop_impl(ud, token, _bridges=_bridges, _lock=_bridges_lock) -> None:
    if ud is None:
        return
    with _lock:
        bridge = _bridges.get(int(ud))
    if bridge is not None:
        bridge.release(int(token))


def _ud_drop_impl(ud, _bridges=_bridges, _lock=_bridges_lock) -> None:
    if ud is None:
        return
    with _lock:
        _bridges.pop(int(ud), None)


# Shared by every VFS. The native side may call them for as long as any
# sandbox holds a mount, which can be after this module is torn down, so
# each one is given a reference that is never released.
_CALL = _VFS_FN_TYPE(_call_impl)
_NODE_DROP = _VFS_NODE_DROP_TYPE(_node_drop_impl)
_UD_DROP = _VFS_UD_DROP_TYPE(_ud_drop_impl)
for _fn in (_CALL, _NODE_DROP, _UD_DROP):
    ctypes.pythonapi.Py_IncRef(ctypes.py_object(_fn))
del _fn


def _native_mem(vfs: MemVfs):
    handle = _lib.sandlock_vfs_mem_new()
    try:
        for path, body in vfs.files.items():
            if _lib.sandlock_vfs_mem_file(handle, os.fsencode(path), body, len(body)):
                raise ValueError(f"invalid MemVfs file path {path!r}")
        for path in vfs.dirs:
            if _lib.sandlock_vfs_mem_dir(handle, os.fsencode(path)):
                raise ValueError(f"invalid MemVfs directory path {path!r}")
        for path, target in vfs.symlinks.items():
            if _lib.sandlock_vfs_mem_symlink(handle, os.fsencode(path), os.fsencode(target)):
                raise ValueError(f"invalid MemVfs symlink path {path!r}")
    except BaseException:
        _lib.sandlock_vfs_free(handle)
        raise
    return handle


def _native_callback(vfs: Vfs):
    key = next(_keys)
    with _bridges_lock:
        _bridges[key] = _Bridge(vfs)
    handle = _lib.sandlock_vfs_new(_CALL, _NODE_DROP, ctypes.c_void_p(key), _UD_DROP)
    if not handle:
        with _bridges_lock:
            _bridges.pop(key, None)
        raise MemoryError("sandlock_vfs_new failed")
    return handle


def mount_all(b, mounts):
    """Add every ``(path, vfs)`` mount to builder ``b``; returns the builder."""
    for path, vfs in mounts:
        if isinstance(vfs, MemVfs):
            handle = _native_mem(vfs)
        elif isinstance(vfs, Vfs):
            handle = _native_callback(vfs)
        else:
            raise TypeError(f"vfs mount {path!r}: expected a Vfs or MemVfs, got {type(vfs).__name__}")
        try:
            b = _lib.sandlock_sandbox_builder_vfs_mount(b, os.fsencode(str(path)), handle)
        finally:
            _lib.sandlock_vfs_free(handle)
    return b
