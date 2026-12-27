#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Serve a read-only object store to a sandbox as a /s3 directory tree.

S3 keys are flat ("docs/readme.md" is one key), so directories are derived
from key prefixes: "docs" is a directory because some key starts with
"docs/". `cat`, `os.stat` and `ls /s3` all work; writes fail with EROFS.
Run it (objects are seeded below):

    python s3_handlers.py ls -R /s3
    python s3_handlers.py cat /s3/docs/readme.md

A real client (boto3, MinIO) replaces FakeS3 behind the same calls. Lookups
run on supervisor worker threads, so a slow backend never stalls the sandbox.
"""

import sys
import time

from sandlock import Sandbox, Vfs, VfsAttr, VfsKind, VfsNode


class FakeS3:
    """Flat key -> (body, last_modified). list() returns keys under a prefix."""

    def __init__(self, objects):
        self.objects = {k: (bytes(v), time.time()) for k, v in objects.items()}

    def get(self, key):
        return self.objects.get(key)

    def keys(self, prefix=""):
        return [k for k in self.objects if k.startswith(prefix)]


class Object(VfsNode):
    def __init__(self, s3, key, body, mtime):
        self.s3, self.key, self.size, self.mtime = s3, key, len(body), mtime

    def attr(self):
        return VfsAttr(kind=VfsKind.FILE, size=self.size, mtime=self.mtime)

    def read(self):
        return self.s3.get(self.key)[0]  # S3 GetObject, only on open


class Prefix(VfsNode):
    def __init__(self, s3, prefix):
        self.s3, self.prefix = s3, prefix

    def attr(self):
        return VfsAttr(kind=VfsKind.DIR)

    def readdir(self):  # S3 ListObjectsV2 with Delimiter="/"
        names = {k[len(self.prefix):].split("/")[0] for k in self.s3.keys(self.prefix)}
        nested = {n for n in names if self.s3.keys(f"{self.prefix}{n}/")}
        return [(n, VfsKind.DIR if n in nested else VfsKind.FILE) for n in sorted(names)]


class S3Vfs(Vfs):
    def __init__(self, s3):
        self.s3 = s3

    def lookup(self, path):
        if obj := self.s3.get(path):  # S3 HeadObject
            return Object(self.s3, path, *obj)
        prefix = f"{path}/" if path else ""
        return Prefix(self.s3, prefix) if self.s3.keys(prefix) else None


if __name__ == "__main__":
    s3 = FakeS3({
        "hello.txt": b"hello from the simulated object store\n",
        "docs/readme.md": b"# readme\n\nnested key, no directory needed\n",
    })
    sandbox = Sandbox(fs_readable=["/usr", "/lib", "/lib64", "/etc", "/bin"])
    sandbox.vfs_mount("/s3", S3Vfs(s3))
    result = sandbox.run(sys.argv[1:] or ["ls", "-lR", "/s3"])
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)
    sys.exit(result.exit_code)
