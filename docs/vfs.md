# Virtual Filesystems

A read-only virtual filesystem (VFS) serves a directory tree that exists only
in the supervisor. Mount one at a guest path and the sandbox can `open` and
`read` its files, `stat` and `access` them, `readlink` its symlinks, and list
its directories (`ls`, `os.listdir`, `os.walk`). Nothing is mounted in the
kernel: the supervisor answers each syscall before the kernel would run it.

Writes are refused: opening for write, creating, or truncating anything under
a mount fails with `EROFS`.

## Python

```python
from sandlock import Sandbox, Vfs, VfsNode, VfsAttr, VfsKind

class Object(VfsNode):
    def __init__(self, body): self.body = body
    def attr(self): return VfsAttr(kind=VfsKind.FILE, size=len(self.body))
    def read(self): return self.body

class Bucket(VfsNode):
    def __init__(self, names): self.names = names
    def attr(self): return VfsAttr(kind=VfsKind.DIR)
    def readdir(self): return [(n, VfsKind.FILE) for n in self.names]

class S3Vfs(Vfs):
    def __init__(self, objects): self.objects = objects
    def lookup(self, path):          # relative to the mount; root is ""
        if path == "":
            return Bucket(sorted(self.objects))
        body = self.objects.get(path)
        return Object(body) if body is not None else None   # None => ENOENT

sb = Sandbox(fs_readable=["/usr", "/lib", "/bin", "/etc"])
sb.vfs_mount("/s3", S3Vfs({"hello.txt": b"hi\n"}))
sb.run(["ls", "-l", "/s3"])
```

Fixed content needs no classes, and is served natively without calling back
into Python:

```python
sb.vfs_files("/etc/app", {"config.toml": b"debug = true\n", "certs/ca.pem": pem})
```

`MemVfs(files, dirs=[...], symlinks={...})` builds the same kind of tree with
empty directories and symlinks, for `vfs_mount`.

Node methods run on supervisor worker threads and may block, so a network
backend does not stall the sandbox. Raise an `OSError` to fail the guest's
syscall with its errno; any other exception fails it with `EIO`.

`examples/s3_handlers.py` maps an object store onto `/s3` this way.

## Rust

```rust
use std::sync::Arc;
use sandlock_core::vfs::{MemVfs, Vfs, VfsAttr, VfsNode};

let sandbox = Sandbox::builder()
    .fs_read("/usr")
    .vfs_mount("/s3", Arc::new(S3Vfs::new(backend)))
    .vfs_files("/etc/app", [("config.toml", b"debug = true\n".to_vec())])
    .build()?;
```

```rust
pub trait Vfs: Send + Sync + 'static {
    /// Resolve a path relative to the mount point. `None` => ENOENT.
    fn lookup(&self, path: &Path) -> Option<Arc<dyn VfsNode>>;
    /// Like `lookup`, able to fail with another errno. Defaults to `lookup`.
    fn try_lookup(&self, path: &Path) -> io::Result<Option<Arc<dyn VfsNode>>>;
}

pub trait VfsNode: Send + Sync + 'static {
    fn attr(&self) -> VfsAttr;
    fn read(&self) -> io::Result<Vec<u8>>;          // default: EISDIR
    fn readdir(&self) -> io::Result<Vec<VfsEntry>>; // default: ENOTDIR
    fn readlink(&self) -> io::Result<PathBuf>;      // default: EINVAL
}
```

## C

`sandlock_vfs_mem_new` and `sandlock_vfs_mem_{file,dir,symlink}` build an
in-memory tree. `sandlock_vfs_new` takes one callback that answers
`SANDLOCK_VFS_LOOKUP`, `_READ`, `_READDIR` and `_READLINK` for a path,
filling the reply with `sandlock_vfs_reply_attr`, `_bytes` and `_entry`, and
returning 0 or a positive errno. A lookup's reply carries a node token that is
passed to that node's later calls and released through `node_drop`. Mount
either kind with `sandlock_sandbox_builder_vfs_mount`. See the comments in
[`sandlock.h`](../crates/sandlock-ffi/include/sandlock.h).

## Semantics

- **Paths** given to `lookup` are relative to the mount point and lexically
  normalized; the mount root is the empty path. Where mounts nest, the
  innermost wins.
- **No grant needed.** The layer answers before the kernel, so Landlock is
  never consulted and the mount point needs no `fs_readable` grant. Whatever
  the host has at that path is not visible through it. `fs_denied` paths are
  still denied.
- **Directories** reach the guest as descriptors on empty *anchor* directories
  in a private `0700` tree the supervisor keeps (under `/dev/shm` when it
  exists) and removes when the sandbox ends. The listing cursor is the
  descriptor's file offset, so it survives `dup` and `fork`, and `lseek`/
  `rewinddir` work. Paths relative to such a descriptor (`openat`,
  `fstatat`, `os.listdir(fd)`) resolve inside the mount, and
  `readlink("/proc/self/fd/N")` shows the guest path, never the anchor.
- **Files** reach the guest as sealed memfds holding the whole content.
- **Metadata**: `stat` reports the node's `attr()`. Write permission bits are
  always cleared, the owner is the supervisor's user, and inode numbers are
  derived from the guest path unless the node supplies one.
- **Builtins first.** User mounts are answered after the `/proc`, `/etc/hosts`
  and CA-injection handlers, so a mount cannot displace sensitive-path
  blocking or PID filtering, and before chroot and COW handling.

## Security

A node returns bytes, never file descriptors, so a VFS cannot hand the guest a
host file the way a raw [extension handler](extension-handlers.md) can.
Everything the guest reads through a mount was produced by the operator's
implementation.

## Limits

- Each open allocates a fresh memfd of the file's full size; there are no
  ranged reads.
- `fstat` on an opened file or directory reports the memfd or the anchor,
  not `attr()`.
- Symlink nodes are reported by `lstat`, `readlink` and listings, but are not
  followed: opening or `stat`ing through one fails with `ELOOP`. A host
  symlink that points into a mount is resolved by the kernel, not the layer.
- `chdir` into a mount is not supported.
- A sandbox with VFS mounts cannot use `confine()` or `no_supervisor`; a
  mount is a live object and is never serialized into a profile or checkpoint.
