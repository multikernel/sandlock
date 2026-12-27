//! C ABI for read-only virtual filesystems (`sandlock_core::vfs`).
//!
//! A `sandlock_vfs_t` is either an in-memory tree, built with the
//! `sandlock_vfs_mem_*` calls and served without calling back into the
//! caller, or a callback VFS made by `sandlock_vfs_new`.
//!
//! A callback VFS is one function answering four operations. Each call gets
//! the path relative to the mount point and an opaque reply the callee fills
//! with `sandlock_vfs_reply_*`; it returns 0, or a positive errno to fail the
//! guest's syscall with it:
//!
//! - `SANDLOCK_VFS_LOOKUP`: reply with `sandlock_vfs_reply_attr`, or return
//!   `ENOENT`. The attr carries a node token of the callee's choosing, passed
//!   back to the node's later calls and released through `node_drop`.
//! - `SANDLOCK_VFS_READ`: a file's content, via `sandlock_vfs_reply_bytes`.
//! - `SANDLOCK_VFS_READDIR`: one `sandlock_vfs_reply_entry` per name.
//! - `SANDLOCK_VFS_READLINK`: a symlink's target, via
//!   `sandlock_vfs_reply_bytes`.
//!
//! Calls arrive on supervisor worker threads, possibly several at once, and
//! may block.

use std::ffi::{c_char, c_void, CStr, CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use sandlock_core::vfs::{MemVfs, Vfs, VfsAttr, VfsEntry, VfsKind, VfsNode};
use sandlock_core::SandboxBuilder;

/// Resolve a path to a node: reply with an attr, or fail with `ENOENT`.
pub const SANDLOCK_VFS_LOOKUP: u32 = 0;
/// A file's whole content.
pub const SANDLOCK_VFS_READ: u32 = 1;
/// A directory's entries, without `.` and `..`.
pub const SANDLOCK_VFS_READDIR: u32 = 2;
/// A symlink's target.
pub const SANDLOCK_VFS_READLINK: u32 = 3;

pub const SANDLOCK_VFS_FILE: u32 = 0;
pub const SANDLOCK_VFS_DIR: u32 = 1;
pub const SANDLOCK_VFS_SYMLINK: u32 = 2;

/// `mode` value asking for the kind's default permissions.
pub const SANDLOCK_VFS_DEFAULT_MODE: u32 = u32::MAX;

/// A virtual filesystem, ready to mount. Free with `sandlock_vfs_free`;
/// mounting keeps its own reference.
#[allow(non_camel_case_types)]
pub struct sandlock_vfs_t {
    inner: Inner,
}

enum Inner {
    Mem(MemVfs),
    Callback(Arc<dyn Vfs>),
}

impl sandlock_vfs_t {
    fn shared(&self) -> Arc<dyn Vfs> {
        match &self.inner {
            Inner::Mem(mem) => Arc::new(mem.clone()),
            Inner::Callback(vfs) => Arc::clone(vfs),
        }
    }
}

/// What one callback answered. Owned by sandlock; filled by the callee.
#[allow(non_camel_case_types)]
#[derive(Default)]
pub struct sandlock_vfs_reply_t {
    attr: Option<(VfsAttr, u64)>,
    bytes: Option<Vec<u8>>,
    entries: Vec<VfsEntry>,
    invalid: bool,
}

/// The callback of a callback VFS. Returns 0 or a positive errno.
#[allow(non_camel_case_types)]
pub type sandlock_vfs_fn_t = unsafe extern "C" fn(
    user_data: *mut c_void,
    op: u32,
    path: *const c_char,
    node: u64,
    reply: *mut sandlock_vfs_reply_t,
) -> i32;

/// Called once a node token is no longer used.
#[allow(non_camel_case_types)]
pub type sandlock_vfs_node_drop_t = unsafe extern "C" fn(user_data: *mut c_void, node: u64);

struct CallbackVfs {
    cb: sandlock_vfs_fn_t,
    node_drop: Option<sandlock_vfs_node_drop_t>,
    user_data: *mut c_void,
    user_data_drop: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
}

// SAFETY: `user_data` is opaque to Rust. The caller of `sandlock_vfs_new`
// promises it stays valid, and is safe to use from any thread, until
// `user_data_drop` runs. The function pointers are immutable.
unsafe impl Send for CallbackVfs {}
unsafe impl Sync for CallbackVfs {}

impl Drop for CallbackVfs {
    fn drop(&mut self) {
        if let Some(drop_fn) = self.user_data_drop {
            unsafe { drop_fn(self.user_data) };
        }
    }
}

impl CallbackVfs {
    fn call(&self, op: u32, path: &CStr, node: u64) -> io::Result<sandlock_vfs_reply_t> {
        let mut reply = sandlock_vfs_reply_t::default();
        let ret = unsafe { (self.cb)(self.user_data, op, path.as_ptr(), node, &mut reply) };
        match ret {
            0 if reply.invalid => Err(io::Error::from_raw_os_error(libc::EIO)),
            0 => Ok(reply),
            errno if errno > 0 => Err(io::Error::from_raw_os_error(errno)),
            // A negative return is not an errno; fail closed.
            _ => Err(io::Error::from_raw_os_error(libc::EIO)),
        }
    }
}

struct CallbackHandle(Arc<CallbackVfs>);

struct CallbackNode {
    vfs: Arc<CallbackVfs>,
    path: CString,
    token: u64,
    attr: VfsAttr,
}

impl Drop for CallbackNode {
    fn drop(&mut self) {
        if let Some(drop_fn) = self.vfs.node_drop {
            unsafe { drop_fn(self.vfs.user_data, self.token) };
        }
    }
}

impl Vfs for CallbackHandle {
    fn lookup(&self, path: &Path) -> Option<Arc<dyn VfsNode>> {
        self.try_lookup(path).ok().flatten()
    }

    fn try_lookup(&self, path: &Path) -> io::Result<Option<Arc<dyn VfsNode>>> {
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let reply = match self.0.call(SANDLOCK_VFS_LOOKUP, &path, 0) {
            Ok(reply) => reply,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some((attr, token)) = reply.attr else {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        };
        Ok(Some(Arc::new(CallbackNode {
            vfs: Arc::clone(&self.0),
            path,
            token,
            attr,
        })))
    }
}

impl VfsNode for CallbackNode {
    fn attr(&self) -> VfsAttr {
        self.attr.clone()
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        let reply = self.vfs.call(SANDLOCK_VFS_READ, &self.path, self.token)?;
        Ok(reply.bytes.unwrap_or_default())
    }

    fn readdir(&self) -> io::Result<Vec<VfsEntry>> {
        Ok(self
            .vfs
            .call(SANDLOCK_VFS_READDIR, &self.path, self.token)?
            .entries)
    }

    fn readlink(&self) -> io::Result<PathBuf> {
        let reply = self
            .vfs
            .call(SANDLOCK_VFS_READLINK, &self.path, self.token)?;
        let target = reply
            .bytes
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
        Ok(PathBuf::from(OsStr::from_bytes(&target)))
    }
}

fn kind_of(kind: u32) -> Option<VfsKind> {
    match kind {
        SANDLOCK_VFS_FILE => Some(VfsKind::File),
        SANDLOCK_VFS_DIR => Some(VfsKind::Dir),
        SANDLOCK_VFS_SYMLINK => Some(VfsKind::Symlink),
        _ => None,
    }
}

unsafe fn path_arg<'a>(path: *const c_char) -> Option<&'a Path> {
    if path.is_null() {
        return None;
    }
    let path = Path::new(OsStr::from_bytes(CStr::from_ptr(path).to_bytes()));
    // A tree path names nothing through "..".
    (!path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir)))
    .then_some(path)
}

// ----------------------------------------------------------------
// Construction
// ----------------------------------------------------------------

/// A callback VFS. `node_drop` and `user_data_drop` may be NULL.
///
/// # Safety
/// `user_data` must stay valid, and be safe to use from any thread, until
/// `user_data_drop` runs, which happens once the last reference (this handle
/// and every sandbox it was mounted in) is gone. The callbacks must not
/// unwind.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_new(
    cb: sandlock_vfs_fn_t,
    node_drop: Option<unsafe extern "C" fn(user_data: *mut c_void, node: u64)>,
    user_data: *mut c_void,
    user_data_drop: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
) -> *mut sandlock_vfs_t {
    let vfs = CallbackVfs {
        cb,
        node_drop,
        user_data,
        user_data_drop,
    };
    Box::into_raw(Box::new(sandlock_vfs_t {
        inner: Inner::Callback(Arc::new(CallbackHandle(Arc::new(vfs)))),
    }))
}

/// An empty in-memory tree.
#[no_mangle]
pub extern "C" fn sandlock_vfs_mem_new() -> *mut sandlock_vfs_t {
    Box::into_raw(Box::new(sandlock_vfs_t {
        inner: Inner::Mem(MemVfs::new()),
    }))
}

unsafe fn with_mem(vfs: *mut sandlock_vfs_t, add: impl FnOnce(MemVfs) -> MemVfs) -> i32 {
    let Some(vfs) = vfs.as_mut() else {
        return -1;
    };
    match &mut vfs.inner {
        Inner::Mem(mem) => {
            *mem = add(std::mem::take(mem));
            0
        }
        Inner::Callback(_) => -1,
    }
}

/// Add a file to an in-memory tree; parents are created. Returns 0, or -1
/// for a NULL or non-memory `vfs` or a path through `..`.
///
/// # Safety
/// `path` is a NUL-terminated string; `data` points to `len` bytes, or is
/// NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_mem_file(
    vfs: *mut sandlock_vfs_t,
    path: *const c_char,
    data: *const u8,
    len: usize,
) -> i32 {
    let Some(path) = path_arg(path) else {
        return -1;
    };
    if data.is_null() && len != 0 {
        return -1;
    }
    let body = if len == 0 {
        Vec::new()
    } else {
        std::slice::from_raw_parts(data, len).to_vec()
    };
    with_mem(vfs, |mem| mem.file(path, body))
}

/// Add an empty directory to an in-memory tree.
///
/// # Safety
/// `path` is a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_mem_dir(
    vfs: *mut sandlock_vfs_t,
    path: *const c_char,
) -> i32 {
    let Some(path) = path_arg(path) else {
        return -1;
    };
    with_mem(vfs, |mem| mem.dir(path))
}

/// Add a symlink to an in-memory tree. The target is stored as given.
///
/// # Safety
/// `path` and `target` are NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_mem_symlink(
    vfs: *mut sandlock_vfs_t,
    path: *const c_char,
    target: *const c_char,
) -> i32 {
    let Some(path) = path_arg(path) else {
        return -1;
    };
    if target.is_null() {
        return -1;
    }
    let target = PathBuf::from(OsStr::from_bytes(CStr::from_ptr(target).to_bytes()));
    with_mem(vfs, |mem| mem.symlink(path, target))
}

/// # Safety
/// `vfs` is NULL or a handle not yet freed.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_free(vfs: *mut sandlock_vfs_t) {
    if !vfs.is_null() {
        drop(Box::from_raw(vfs));
    }
}

/// Mount `vfs` at `path`, an absolute guest path. The builder keeps its own
/// reference; the caller still frees `vfs`. An in-memory tree is copied as
/// it stands. An invalid path fails `sandlock_sandbox_build`.
///
/// # Safety
/// `b` is a builder, `path` a NUL-terminated string, `vfs` a live handle.
#[no_mangle]
pub unsafe extern "C" fn sandlock_sandbox_builder_vfs_mount(
    b: *mut SandboxBuilder,
    path: *const c_char,
    vfs: *const sandlock_vfs_t,
) -> *mut SandboxBuilder {
    if b.is_null() || path.is_null() || vfs.is_null() {
        return b;
    }
    let path = PathBuf::from(OsStr::from_bytes(CStr::from_ptr(path).to_bytes()));
    let builder = *Box::from_raw(b);
    Box::into_raw(Box::new(builder.vfs_mount(path, (*vfs).shared())))
}

// ----------------------------------------------------------------
// Replies
// ----------------------------------------------------------------

/// Answer `SANDLOCK_VFS_LOOKUP`. `kind` is a `SANDLOCK_VFS_*` kind; `mode`
/// is permission bits or `SANDLOCK_VFS_DEFAULT_MODE`; `ino` 0 derives one
/// from the path; `node` is passed back to the node's later calls. Returns
/// 0, or -1 for an invalid kind, which fails the lookup with `EIO`.
///
/// # Safety
/// `reply` is the pointer the callback was given, used only during the call.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_reply_attr(
    reply: *mut sandlock_vfs_reply_t,
    kind: u32,
    size: u64,
    mode: u32,
    mtime_sec: i64,
    mtime_nsec: u32,
    ino: u64,
    node: u64,
) -> i32 {
    let Some(reply) = reply.as_mut() else {
        return -1;
    };
    let Some(kind) = kind_of(kind) else {
        reply.invalid = true;
        return -1;
    };
    let mut attr = match kind {
        VfsKind::File => VfsAttr::file(size),
        VfsKind::Dir => VfsAttr::dir(),
        VfsKind::Symlink => VfsAttr::symlink(size),
    };
    if mode != SANDLOCK_VFS_DEFAULT_MODE {
        attr = attr.with_mode(mode);
    }
    if mtime_sec >= 0 {
        let mtime = UNIX_EPOCH + Duration::new(mtime_sec as u64, mtime_nsec.min(999_999_999));
        attr = attr.with_mtime(mtime);
    }
    if ino != 0 {
        attr = attr.with_ino(ino);
    }
    reply.attr = Some((attr, node));
    0
}

/// Answer `SANDLOCK_VFS_READ` or `SANDLOCK_VFS_READLINK` with `len` bytes,
/// copied before this returns.
///
/// # Safety
/// `reply` as for `sandlock_vfs_reply_attr`; `data` points to `len` bytes,
/// or is NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_reply_bytes(
    reply: *mut sandlock_vfs_reply_t,
    data: *const u8,
    len: usize,
) -> i32 {
    let Some(reply) = reply.as_mut() else {
        return -1;
    };
    if data.is_null() && len != 0 {
        reply.invalid = true;
        return -1;
    }
    let bytes = if len == 0 {
        Vec::new()
    } else {
        std::slice::from_raw_parts(data, len).to_vec()
    };
    reply.bytes = Some(bytes);
    0
}

/// Add one entry to a `SANDLOCK_VFS_READDIR` answer. Entries named `.`,
/// `..`, or containing `/` are dropped from the listing.
///
/// # Safety
/// `reply` as for `sandlock_vfs_reply_attr`; `name` a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn sandlock_vfs_reply_entry(
    reply: *mut sandlock_vfs_reply_t,
    name: *const c_char,
    kind: u32,
) -> i32 {
    let Some(reply) = reply.as_mut() else {
        return -1;
    };
    let (Some(kind), false) = (kind_of(kind), name.is_null()) else {
        reply.invalid = true;
        return -1;
    };
    let name = OsStr::from_bytes(CStr::from_ptr(name).to_bytes());
    reply.entries.push(VfsEntry::new(name, kind));
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DROPPED_NODES: AtomicUsize = AtomicUsize::new(0);
    static DROPPED_DATA: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn cb(
        _ud: *mut c_void,
        op: u32,
        path: *const c_char,
        node: u64,
        reply: *mut sandlock_vfs_reply_t,
    ) -> i32 {
        let path = CStr::from_ptr(path).to_str().unwrap();
        match (op, path) {
            (SANDLOCK_VFS_LOOKUP, "") => {
                sandlock_vfs_reply_attr(reply, SANDLOCK_VFS_DIR, 0, u32::MAX, 5, 0, 0, 1)
            }
            (SANDLOCK_VFS_LOOKUP, "f") => {
                sandlock_vfs_reply_attr(reply, SANDLOCK_VFS_FILE, 2, 0o400, -1, 0, 9, 2)
            }
            (SANDLOCK_VFS_LOOKUP, "denied") => libc::EACCES,
            (SANDLOCK_VFS_LOOKUP, _) => libc::ENOENT,
            (SANDLOCK_VFS_READ, "f") if node == 2 => {
                sandlock_vfs_reply_bytes(reply, b"ok".as_ptr(), 2)
            }
            (SANDLOCK_VFS_READDIR, "") if node == 1 => {
                sandlock_vfs_reply_entry(reply, c"f".as_ptr(), SANDLOCK_VFS_FILE)
            }
            _ => libc::EIO,
        }
    }

    unsafe extern "C" fn node_drop(_ud: *mut c_void, _node: u64) {
        DROPPED_NODES.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn ud_drop(_ud: *mut c_void) {
        DROPPED_DATA.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn callback_vfs_round_trips_and_releases() {
        let handle =
            unsafe { sandlock_vfs_new(cb, Some(node_drop), std::ptr::null_mut(), Some(ud_drop)) };
        let vfs = unsafe { &*handle }.shared();
        let root = vfs.try_lookup(Path::new("")).unwrap().unwrap();
        assert_eq!(root.attr().kind, VfsKind::Dir);
        assert_eq!(root.attr().mode, 0o555);
        assert_eq!(root.readdir().unwrap(), [VfsEntry::new("f", VfsKind::File)]);
        let file = vfs.try_lookup(Path::new("f")).unwrap().unwrap();
        assert_eq!(file.attr().mode, 0o400);
        assert_eq!(file.attr().ino, Some(9));
        assert_eq!(file.read().unwrap(), b"ok");
        assert_eq!(file.readlink().unwrap_err().raw_os_error(), Some(libc::EIO));
        assert!(vfs.try_lookup(Path::new("missing")).unwrap().is_none());
        assert_eq!(
            vfs.try_lookup(Path::new("denied"))
                .err()
                .unwrap()
                .raw_os_error(),
            Some(libc::EACCES)
        );
        drop((root, file));
        assert_eq!(DROPPED_NODES.load(Ordering::SeqCst), 2);
        unsafe { sandlock_vfs_free(handle) };
        assert_eq!(DROPPED_DATA.load(Ordering::SeqCst), 0, "still referenced");
        drop(vfs);
        assert_eq!(DROPPED_DATA.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn mem_vfs_builds_natively() {
        let handle = sandlock_vfs_mem_new();
        unsafe {
            assert_eq!(
                sandlock_vfs_mem_file(handle, c"a/b".as_ptr(), b"x".as_ptr(), 1),
                0
            );
            assert_eq!(sandlock_vfs_mem_dir(handle, c"d".as_ptr()), 0);
            assert_eq!(
                sandlock_vfs_mem_symlink(handle, c"l".as_ptr(), c"a/b".as_ptr()),
                0
            );
            assert_eq!(
                sandlock_vfs_mem_file(handle, c"../x".as_ptr(), std::ptr::null(), 0),
                -1
            );
        }
        let vfs = unsafe { &*handle }.shared();
        assert_eq!(vfs.lookup(Path::new("a/b")).unwrap().read().unwrap(), b"x");
        assert_eq!(
            vfs.lookup(Path::new("a")).unwrap().attr().kind,
            VfsKind::Dir
        );
        assert_eq!(
            vfs.lookup(Path::new("l")).unwrap().readlink().unwrap(),
            Path::new("a/b")
        );
        unsafe { sandlock_vfs_free(handle) };
    }
}
