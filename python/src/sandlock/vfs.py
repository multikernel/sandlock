# SPDX-License-Identifier: Apache-2.0
"""Read-only virtual filesystems served to a sandbox.

Mount a :class:`Vfs` at a guest path and the sandbox sees a directory tree
there: ``open``/``read``, ``stat``, ``access``, ``readlink`` and directory
listings (``ls``, ``os.listdir``, ``os.walk``) are all answered by it. Nothing
is mounted in the kernel; the supervisor answers each syscall itself.

Paths given to :meth:`Vfs.lookup` are relative to the mount point (the mount
root itself is ``""``), so one implementation can be mounted anywhere::

    class Object(VfsNode):
        def __init__(self, body): self.body = body
        def attr(self): return VfsAttr(kind=VfsKind.FILE, size=len(self.body))
        def read(self): return self.body

    class S3Vfs(Vfs):
        def lookup(self, path):
            return Object(...) if ... else None   # None => ENOENT

    sb.vfs_mount("/s3", S3Vfs(backend))

For fixed content no class is needed::

    sb.vfs_files("/etc/app", {"config.toml": b"debug = true\\n"})

The layer is read-only: any write, create, truncate or delete under a mount
fails with ``EROFS``. Node methods are called from a supervisor worker thread,
never from the thread that started the sandbox, and may block. Raise an
``OSError`` to fail the guest's syscall with its ``errno``; any other
exception fails it with ``EIO``.
"""

from __future__ import annotations

import errno
from dataclasses import dataclass
from enum import IntEnum
from typing import Iterable, Mapping, Union

__all__ = ["Vfs", "VfsNode", "VfsAttr", "VfsEntry", "VfsKind", "MemVfs"]


class VfsKind(IntEnum):
    """What a node is."""

    FILE = 0
    DIR = 1
    SYMLINK = 2


@dataclass(frozen=True)
class VfsAttr:
    """A node's metadata, as ``stat`` reports it.

    ``size`` is a file's length, or a symlink's target length; it is ignored
    for a directory. ``mode`` holds permission bits and defaults to ``0o444``
    for a file, ``0o555`` for a directory and ``0o777`` for a symlink; write
    bits are always cleared. ``mtime`` is seconds since the epoch. ``ino``
    defaults to a stable number derived from the guest path.
    """

    kind: VfsKind
    size: int = 0
    mode: int | None = None
    mtime: float = 0.0
    ino: int | None = None


@dataclass(frozen=True)
class VfsEntry:
    """One name in a directory listing (``.`` and ``..`` are added for you)."""

    name: str
    kind: VfsKind


class VfsNode:
    """A file, directory or symlink. Override the methods that apply."""

    def attr(self) -> VfsAttr:
        raise NotImplementedError

    def read(self) -> bytes:
        """A file's whole content."""
        raise OSError(errno.EISDIR, "not a file")

    def readdir(self) -> Iterable[Union[VfsEntry, tuple]]:
        """A directory's entries: :class:`VfsEntry` or ``(name, kind)``."""
        raise OSError(errno.ENOTDIR, "not a directory")

    def readlink(self) -> str:
        """A symlink's target."""
        raise OSError(errno.EINVAL, "not a symlink")


class Vfs:
    """A read-only namespace. Override :meth:`lookup`."""

    def lookup(self, path: str) -> VfsNode | None:
        """Resolve ``path``, relative to the mount point. ``None`` is ENOENT.

        The path is normalized and never starts with ``/``; the mount root is
        ``""``.
        """
        raise NotImplementedError


class MemVfs:
    """A fixed tree of files, served natively without calling into Python.

    ``files`` maps paths relative to the mount point to their content;
    parent directories are created implicitly. ``dirs`` adds empty
    directories and ``symlinks`` maps link paths to their targets.
    """

    def __init__(
        self,
        files: Mapping[str, Union[bytes, str]] | None = None,
        dirs: Iterable[str] = (),
        symlinks: Mapping[str, str] | None = None,
    ):
        self.files = {
            str(path): body.encode() if isinstance(body, str) else bytes(body)
            for path, body in (files or {}).items()
        }
        self.dirs = [str(d) for d in dirs]
        self.symlinks = {str(k): str(v) for k, v in (symlinks or {}).items()}
        for path in [*self.files, *self.dirs, *self.symlinks]:
            if ".." in path.split("/"):
                raise ValueError(f"MemVfs path {path!r} contains '..'")
