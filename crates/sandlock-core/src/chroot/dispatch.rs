//! Seccomp notification handlers for chroot filesystem interception.
//!
//! Intercepts path-resolving syscalls, rewrites paths via the resolve module,
//! and performs on-behalf operations. Composes with COW when active.
//!
//! # Continue safety (issue #27)
//!
//! Per `seccomp_unotify(2)`, returning `Continue` lets the kernel re-read
//! user-memory pointers after the supervisor's decision, which is racy in a
//! multi-threaded child. The handlers in this module fall into four
//! categories:
//!
//! 1. **On-behalf with injected fd** (handle_chroot_open's primary path):
//!    the supervisor opens via `openat2(RESOLVE_IN_ROOT)` and returns
//!    `InjectFdSend` — the kernel does not re-read the path string at all.
//!    TOCTOU-safe.
//!
//! 2. **On-behalf result writes** (stat/statx/readlink/getcwd/statfs):
//!    the supervisor performs the underlying syscall against the
//!    chroot-resolved host path and writes the result into the child's
//!    output buffer. The decision returned is `ReturnValue`/`Errno`,
//!    not `Continue` — TOCTOU-safe.
//!
//! 3. **Soft fall-through on read failure**: many handlers `return
//!    Continue` if `read_path` or `write_child_mem` fails. The kernel's
//!    own re-read will fail the same way and the syscall surfaces an
//!    EFAULT/-style error to the child. No security decision was made
//!    on contents we couldn't read, so this is safe.
//!
//! 4. **Path-rewrite-then-Continue** (handle_chroot_exec): the supervisor
//!    rewrites `path_ptr` to `/proc/self/fd/N` and returns `Continue`
//!    because the kernel must run the syscall itself — execve replaces
//!    the address space. The TOCTOU window is real here: a racing sibling
//!    thread can substitute a different path string between our write and
//!    the kernel's read. The bound is Landlock, since a racing path is
//!    still subject to `landlock_restrict_self`.
//!
//! A `Continue` on a *healthy* path syscall would be a bug in this module,
//! not merely a race: the kernel resolves the path it is given against the
//! real root and the real cwd, so an absolute path would escape the virtual
//! root and a relative one would resolve against wherever exec left the
//! child. Since `handle_chroot_chdir` services chdir by recording the cwd
//! rather than moving the child's own (see there for why), that real cwd is
//! frozen for the process's whole life and diverges from the sandbox's view
//! the moment anything chdirs. Every `Continue` above is therefore either
//! fd-based, where no path is resolved at all (AT_EMPTY_PATH stat, getdents,
//! fchdir), or reached only after a fault that makes the kernel fail the
//! same syscall the same way. A new handler must keep to one of those two.

use std::collections::VecDeque;
use std::ffi::{CString, OsStr};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::chroot::resolve::{
    confine, resolve_existing_in_root, resolve_in_root, resolve_in_root_nofollow,
};
use crate::grant::Grant;
use crate::seccomp::notif::{
    decode_open_args, read_child_mem, write_child_mem, NotifAction, NotifPolicy,
};
use crate::seccomp::state::{ChrootState, CowState, ProcessIndex};
use crate::sys::fs::{create_in_root, openat2_in_root, openat2_in_root_with_resolve, CreateMode};
use crate::sys::structs::{SeccompNotif, SeccompNotifAddfd, SECCOMP_IOCTL_NOTIF_ADDFD};

// ============================================================
// Chroot policy context
// ============================================================

/// Bundled chroot policy passed to all handlers.
pub(crate) struct ChrootCtx<'a> {
    pub root: &'a Path,
    pub readable: &'a [Grant],
    pub writable: &'a [Grant],
    pub denied: &'a [PathBuf],
    pub mounts: &'a [(PathBuf, PathBuf)],
    /// Virtual paths of read-only mounts: reads allowed, writes denied.
    pub mount_ro: &'a [PathBuf],
    /// Per-process supervisor state, for handlers that track the caller's
    /// filesystem context rather than just resolving one path.
    pub processes: &'a Arc<ProcessIndex>,
    /// A mount can bring the host's sysfs into the root.
    pub sysfs: &'a crate::sysfs::SysView,
}

impl<'a> ChrootCtx<'a> {
    /// Borrow the chroot half of a notification policy.
    ///
    /// Only ever called from handlers registered when `chroot_root` is set,
    /// which is what makes the unwrap sound.
    pub(crate) fn new(policy: &'a NotifPolicy, processes: &'a Arc<ProcessIndex>) -> Self {
        ChrootCtx {
            root: policy
                .chroot_root
                .as_ref()
                .expect("chroot handlers are only registered with a chroot root"),
            readable: &policy.chroot_readable,
            writable: &policy.chroot_writable,
            denied: &policy.chroot_denied,
            mounts: &policy.chroot_mounts,
            mount_ro: &policy.chroot_mount_ro,
            processes,
            sysfs: &policy.sysfs,
        }
    }
}

impl ChrootCtx<'_> {
    fn is_denied(&self, virtual_path: &Path) -> bool {
        self.denied.iter().any(|p| virtual_path.starts_with(p))
    }

    fn is_ancestor_of_denied(&self, virtual_path: &Path) -> bool {
        if virtual_path.as_os_str().is_empty() {
            return false;
        }
        self.denied.iter().any(|d| d.starts_with(virtual_path))
    }

    /// Check if `virtual_path` is allowed for reading.
    /// Also allows access to ancestor directories of readable paths
    /// (e.g. "/" is allowed if "/usr" is readable, since you need to open "/"
    /// to list or traverse to "/usr").
    fn can_read(&self, virtual_path: &Path) -> bool {
        if self.is_denied(virtual_path) {
            return false;
        }
        if self.is_mounted(virtual_path) {
            return true;
        }
        self.readable.is_empty()
            || self
                .readable
                .iter()
                .chain(self.writable)
                .filter_map(|grant| grant.path())
                .any(|p| virtual_path.starts_with(&p) || p.starts_with(virtual_path))
    }

    /// Check if a virtual path falls under a read-only mount.
    fn is_mount_ro(&self, virtual_path: &Path) -> bool {
        self.mount_ro.iter().any(|vp| virtual_path.starts_with(vp))
    }

    /// Check if `virtual_path` is allowed for writing.
    fn can_write(&self, virtual_path: &Path) -> bool {
        if self.is_denied(virtual_path) {
            return false;
        }
        // Read-only mounts deny writes even though they are mounted (and so
        // readable). Checked before the is_mounted allow so a read-only mount
        // (e.g. the host procfs) can't be made writable by a broad writable
        // prefix such as a read-write rootfs granting "/".
        if self.is_mount_ro(virtual_path) {
            return false;
        }
        if self.is_mounted(virtual_path) {
            return true;
        }
        self.writable.iter().any(|grant| grant.covers(virtual_path))
    }

    /// Check if a virtual path falls under any mount point.
    fn is_mounted(&self, virtual_path: &Path) -> bool {
        self.mounts
            .iter()
            .any(|(vp, _)| virtual_path.starts_with(vp))
    }

    /// Return (mount_target_dir, sub_path_string) for a virtual path under a mount.
    /// Uses longest-prefix matching when multiple mounts could match.
    fn mount_target(&self, virtual_path: &Path) -> Option<(&Path, String)> {
        let mut best: Option<(&Path, &Path)> = None;
        for (vp, hp) in self.mounts {
            if virtual_path.starts_with(vp) {
                if best.is_none() || vp.as_os_str().len() > best.unwrap().0.as_os_str().len() {
                    best = Some((vp.as_path(), hp.as_path()));
                }
            }
        }
        let (mount_vp, mount_hp) = best?;
        let sub = virtual_path.strip_prefix(mount_vp).ok()?;
        let sub_str = if sub.as_os_str().is_empty() {
            "/".to_string()
        } else {
            format!("/{}", sub.to_string_lossy())
        };
        Some((mount_hp, sub_str))
    }

    /// Resolve a virtual path against mounts, using `resolver` for the part
    /// below the mount point. Returns (host_path, virtual_path); the virtual
    /// path is the confined form of what the child asked for, since that is
    /// what the policy check reads.
    fn resolve_mount_with(
        &self,
        virtual_path: &str,
        resolver: fn(&Path, &str) -> Option<(PathBuf, PathBuf)>,
    ) -> Option<(PathBuf, PathBuf)> {
        let confined = confine(virtual_path);
        let (mount_target, sub_path) = self.mount_target(&confined)?;
        resolver(mount_target, &sub_path).map(|(host, _)| (host, confined))
    }

    /// Resolve against mounts for paths that may not exist yet (O_CREAT).
    fn resolve_mount(&self, virtual_path: &str) -> Option<(PathBuf, PathBuf)> {
        self.resolve_mount_with(virtual_path, resolve_in_root)
    }

    /// Resolve against mounts for paths that must exist.
    fn resolve_mount_existing(&self, virtual_path: &str) -> Option<(PathBuf, PathBuf)> {
        self.resolve_mount_with(virtual_path, resolve_existing_in_root)
    }

    /// Resolve against mounts without following a final symlink.
    fn resolve_mount_nofollow(&self, virtual_path: &str) -> Option<(PathBuf, PathBuf)> {
        self.resolve_mount_with(virtual_path, resolve_in_root_nofollow)
    }

    /// Return the host mount directory if `virtual_path` matches a mount
    /// point directly (`sub_path == "/"`).
    fn exact_mount_host(&self, virtual_path: &Path) -> Option<&Path> {
        self.mounts
            .iter()
            .filter(|(vp, _)| vp == virtual_path)
            .map(|(_, hp)| hp.as_path())
            .last()
    }

    /// Inverse: given a host path, return the virtual path.
    /// Checks mount targets first, then falls back to chroot root.
    fn host_to_virtual(&self, host_path: &Path) -> Option<PathBuf> {
        crate::chroot::resolve::host_to_virtual(self.root, self.mounts, host_path)
    }
}

// ============================================================
// Shared helpers
// ============================================================

/// Read a NUL-terminated path from child memory, page-by-page.
fn read_path(notif: &SeccompNotif, addr: u64, notif_fd: RawFd) -> Option<String> {
    if addr == 0 {
        return None;
    }
    const PAGE_SIZE: u64 = 4096;
    let mut result = Vec::with_capacity(256);
    let mut cur = addr;
    while result.len() < 4096 {
        let page_remaining = PAGE_SIZE - (cur % PAGE_SIZE);
        let to_read = page_remaining.min((4096 - result.len()) as u64) as usize;
        let bytes = read_child_mem(notif_fd, notif.id, notif.pid, cur, to_read).ok()?;
        if let Some(nul) = bytes.iter().position(|&b| b == 0) {
            result.extend_from_slice(&bytes[..nul]);
            return String::from_utf8(result).ok();
        }
        result.extend_from_slice(&bytes);
        cur += to_read as u64;
    }
    String::from_utf8(result).ok()
}

/// Rewrite the magic `/proc/self` and `/proc/thread-self` symlinks to the
/// caller's real PID.  Under chroot, `/proc` is serviced by an on-behalf
/// `openat2` in the *supervisor*, so the kernel would otherwise resolve `self`
/// to the supervisor instead of the workload — both wrong (every
/// `/proc/self/*` would reflect `sandlock-oci`) and a way to reach a non-sandbox
/// process the numeric per-PID filter never sees.  Rewriting to `/proc/<pid>`
/// (the workload PID seccomp reports) makes `self` resolve to the real caller
/// and re-subjects it to the per-PID check.
fn canon_proc_self(virtual_path: &str, pid: u32) -> String {
    for magic in ["/proc/self", "/proc/thread-self"] {
        if virtual_path == magic {
            return format!("/proc/{}", pid);
        }
        if let Some(rest) = virtual_path.strip_prefix(magic) {
            if rest.starts_with('/') {
                return format!("/proc/{}{}", pid, rest);
            }
        }
    }
    virtual_path.to_string()
}

/// The virtual cwd of the calling task.
///
/// The supervisor's own notion wins: since chdir is serviced without moving
/// the child's real cwd, `/proc/<pid>/cwd` still points wherever exec left
/// it. That kernel value is the right answer only for a task that has never
/// moved, which is exactly when nothing is tracked.
fn virtual_cwd_of(notif: &SeccompNotif, ctx: &ChrootCtx<'_>) -> Option<PathBuf> {
    if let Ok(pid) = i32::try_from(notif.pid) {
        if let Some(cwd) = ctx.processes.virtual_cwd(pid) {
            return Some(cwd);
        }
    }
    let host_cwd = std::fs::read_link(format!("/proc/{}/cwd", notif.pid)).ok()?;
    ctx.host_to_virtual(&host_cwd)
}

/// Record the calling task's new virtual cwd.
fn set_virtual_cwd(notif: &SeccompNotif, ctx: &ChrootCtx<'_>, cwd: PathBuf) {
    if let Ok(pid) = i32::try_from(notif.pid) {
        ctx.processes.set_virtual_cwd(pid, cwd);
    }
}

/// `RESOLVE_NO_MAGICLINKS`: refuse traversal through a /proc magic link.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
/// `RESOLVE_NO_SYMLINKS`: refuse traversal through any symlink.
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

/// The subset of an `openat2` caller's `RESOLVE_*` request the supervisor can
/// reproduce when it services the open itself.
///
/// NO_SYMLINKS and NO_MAGICLINKS constrain the shape of the path, so they
/// hold whatever directory the walk starts from. RESOLVE_BENEATH, IN_ROOT and
/// NO_XDEV are all relative to the child's own starting dirfd, and the
/// supervisor walks from the sandbox root instead, so replaying them there
/// would refuse paths the child never asked to refuse. They are dropped, and
/// the sandbox's own RESOLVE_IN_ROOT is what bounds the walk in their place.
pub(crate) fn honorable_resolve_flags(resolve: u64) -> u64 {
    resolve & (RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)
}

/// Refuse an open whose `RESOLVE_*` request the path as written violates.
///
/// Resolution for the policy check deliberately follows symlinks to find the
/// file the child would reach, which would quietly satisfy a NO_SYMLINKS
/// request the kernel was asked to refuse. Re-walk the original path under
/// the child's flags first and hand back the kernel's own ELOOP. Any other
/// failure (a missing O_CREAT target, most of all) belongs to the normal path
/// below, which knows how to create and how to phrase the error.
pub(crate) fn enforce_resolve_flags(
    notif: &SeccompNotif,
    dirfd: i64,
    rel_path: &str,
    ctx: &ChrootCtx<'_>,
    resolve: u64,
) -> Option<NotifAction> {
    if resolve == 0 {
        return None;
    }
    let full_path = build_virtual_path(notif, dirfd, rel_path, ctx)?;
    let confined = confine(&full_path);
    let (root, sub) = match ctx.mount_target(&confined) {
        Some((mt, sub)) => (mt.to_path_buf(), sub),
        None => (ctx.root.to_path_buf(), full_path),
    };
    match openat2_in_root_with_resolve(&root, &sub, libc::O_PATH | libc::O_CLOEXEC, 0, resolve) {
        Ok(fd) => {
            unsafe { libc::close(fd) };
            None
        }
        Err(libc::ELOOP) => Some(NotifAction::Errno(libc::ELOOP)),
        Err(_) => None,
    }
}

/// The pid whose cwd a `/proc/<pid>/cwd[/...]` path names, if any.
///
/// Callers must canonicalize `/proc/self` first; this only matches the
/// numeric spelling.
fn proc_cwd_link_pid(virtual_path: &str) -> Option<(i32, &str)> {
    let rest = virtual_path.strip_prefix("/proc/")?;
    let (pid, rest) = rest.split_once('/')?;
    let pid: i32 = pid.parse().ok()?;
    let tail = rest.strip_prefix("cwd")?;
    if tail.is_empty() || tail.starts_with('/') {
        Some((pid, tail))
    } else {
        None
    }
}

/// The `(pid, fd)` a `/proc/<pid>/fd/<n>` path names, if any. Anything
/// deeper (`/proc/<pid>/fd/3/x`) is a path *through* the link, not the link.
fn proc_fd_link(virtual_path: &str) -> Option<(i32, i32)> {
    let rest = virtual_path.strip_prefix("/proc/")?;
    let (pid, rest) = rest.split_once('/')?;
    let fd = rest.strip_prefix("fd/")?;
    Some((pid.parse().ok()?, fd.parse().ok()?))
}

/// Name an open file the sandbox has no path for.
///
/// Modelled on the kernel's own `pipe:[inode]` spelling for fds that are not
/// reachable by name. A caller that reads an fd link to tell one stream from
/// another still gets a stable answer, without being handed a host path the
/// sandbox exists to keep out of reach.
fn unnameable_fd_name(link: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    let ino = std::fs::metadata(link).map(|m| m.ino()).unwrap_or(0);
    format!("file:[{}]", ino)
}

/// Rewrite a `/proc/<pid>/cwd` prefix to the cwd the sandbox believes that
/// task is in.
///
/// The kernel's magic link points at the task's real cwd, which the
/// supervisor deliberately stopped moving when it took over chdir, so
/// resolving through the link would land wherever exec left the child (and
/// under the host root at that, since the launch directory is usually
/// outside the virtual root entirely). Left alone for an untracked pid,
/// where the kernel's link is still the only answer there is.
fn canon_proc_cwd(virtual_path: &str, ctx: &ChrootCtx<'_>) -> String {
    let Some((pid, tail)) = proc_cwd_link_pid(virtual_path) else {
        return virtual_path.to_string();
    };
    if let Some(cwd) = ctx.processes.virtual_cwd(pid) {
        return format!("{}{}", cwd.to_string_lossy(), tail);
    }
    if let Some(v) = std::fs::read_link(format!("/proc/{}/cwd", pid))
        .ok()
        .and_then(|host| ctx.host_to_virtual(&host))
    {
        return format!("{}{}", v.to_string_lossy(), tail);
    }
    virtual_path.to_string()
}

/// Build the full virtual path from dirfd + relative path.
fn build_virtual_path(
    notif: &SeccompNotif,
    dirfd: i64,
    path: &str,
    ctx: &ChrootCtx<'_>,
) -> Option<String> {
    let vpath = if Path::new(path).is_absolute() {
        path.to_string()
    } else {
        let dirfd32 = dirfd as i32;
        let base_virtual = if dirfd32 == libc::AT_FDCWD {
            virtual_cwd_of(notif, ctx)?
        } else {
            let base_host =
                std::fs::read_link(format!("/proc/{}/fd/{}", notif.pid, dirfd32)).ok()?;
            ctx.host_to_virtual(&base_host)?
        };
        let combined = base_virtual.join(path);
        combined.to_string_lossy().to_string()
    };
    Some(canon_proc_cwd(&canon_proc_self(&vpath, notif.pid), ctx))
}

/// Resolve a child path to (host_path, virtual_path) within the chroot.
///
/// Falls back to parent resolution for paths whose final component does not
/// yet exist (needed for O_CREAT targets).
/// Checks mounts first — if the virtual path falls under a mount point,
/// resolution is confined to the mount target directory.
fn resolve_chroot_path(
    notif: &SeccompNotif,
    dirfd: i64,
    path: &str,
    ctx: &ChrootCtx<'_>,
) -> Option<(PathBuf, PathBuf)> {
    let full_path = build_virtual_path(notif, dirfd, path, ctx)?;
    if let Some(result) = ctx.resolve_mount(&full_path) {
        return Some(result);
    }
    resolve_in_root(ctx.root, &full_path)
}

/// Resolve a child path without following a final symlink.
///
/// For the no-follow family: lstat describes the link, unlink removes it,
/// rename moves it, lchown owns it. Following the last component would point
/// every one of them at the target instead.
fn resolve_chroot_path_nofollow(
    notif: &SeccompNotif,
    dirfd: i64,
    path: &str,
    ctx: &ChrootCtx<'_>,
) -> Option<(PathBuf, PathBuf)> {
    let full_path = build_virtual_path(notif, dirfd, path, ctx)?;
    if let Some(result) = ctx.resolve_mount_nofollow(&full_path) {
        return Some(result);
    }
    resolve_in_root_nofollow(ctx.root, &full_path)
}

/// Resolve a child path that must already exist within the chroot.
///
/// Unlike [`resolve_chroot_path`], this does NOT fall back to parent
/// resolution, so the returned host path is always fully resolved by the
/// kernel — no unresolved symlinks that could escape the chroot.
/// Checks mounts first.
fn resolve_chroot_path_existing(
    notif: &SeccompNotif,
    dirfd: i64,
    path: &str,
    ctx: &ChrootCtx<'_>,
) -> Option<(PathBuf, PathBuf)> {
    let full_path = build_virtual_path(notif, dirfd, path, ctx)?;
    if let Some(result) = ctx.resolve_mount_existing(&full_path) {
        return Some(result);
    }
    resolve_existing_in_root(ctx.root, &full_path)
}

/// Pin the socket inode a named unix address reaches in the sandbox's view
/// and require write access to it, as the kernel's connect does.
///
/// The child's real root and cwd are the host's, so the kernel cannot be left
/// to resolve the address: the grant is checked on where the pinned inode
/// actually sits, after symlinks inside the root are followed.
pub(crate) fn pin_writable_unix_target(
    notif: &SeccompNotif,
    ctx: &ChrootCtx<'_>,
    sun_path: &Path,
) -> Result<OwnedFd, i32> {
    let vpath = build_virtual_path(
        notif,
        libc::AT_FDCWD as i64,
        sun_path.to_str().ok_or(libc::ECONNREFUSED)?,
        ctx,
    )
    .ok_or(libc::ECONNREFUSED)?;
    let confined = confine(&vpath);
    let (root, sub) = match ctx.mount_target(&confined) {
        Some((mount, sub)) => (mount, sub),
        None => (ctx.root, confined.to_string_lossy().into_owned()),
    };
    let fd = openat2_in_root(root, &sub, libc::O_PATH | libc::O_CLOEXEC, 0)
        .map_err(|_| libc::ECONNREFUSED)?;
    let pinned = unsafe { OwnedFd::from_raw_fd(fd) };
    let host = std::fs::read_link(format!("/proc/self/fd/{}", fd)).map_err(|_| libc::EACCES)?;
    match ctx.host_to_virtual(&host) {
        Some(virtual_path) if ctx.can_write(&virtual_path) => Ok(pinned),
        _ => Err(libc::EACCES),
    }
}

/// Convert a Path to CString, returning Errno on failure.
fn path_cstr(path: &Path, err: i32) -> Result<CString, NotifAction> {
    CString::new(path.to_str().unwrap_or("")).map_err(|_| NotifAction::Errno(err))
}

/// Get the errno from the last OS error, with a fallback.
fn last_errno(fallback: i32) -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(fallback)
}

/// Resolve host_path through COW (handle_stat), returning the real path.
/// Falls back to host_path if COW is inactive or doesn't match.
async fn cow_resolve(
    cow_state: &Arc<Mutex<CowState>>,
    host_path: &Path,
) -> Result<PathBuf, NotifAction> {
    #[cfg(feature = "cow")]
    let cs = cow_state.lock().await;
    #[cfg(feature = "cow")]
    if let Some(ref cow) = cs.branch {
        let host_str = host_path.to_string_lossy();
        if cow.matches(&host_str) {
            return cow
                .handle_stat(&host_str)
                .ok_or(NotifAction::Errno(libc::ENOENT));
        }
    }
    Ok(host_path.to_path_buf())
}

/// Read path arg at `arg_idx`, resolve chroot path using dirfd at `dirfd_idx`.
/// Falls back to parent resolution for O_CREAT targets.
/// Returns (path_string, host_path, virtual_path).
fn read_and_resolve(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
    dirfd_idx: usize,
    path_idx: usize,
) -> Result<(String, PathBuf, PathBuf), NotifAction> {
    let path =
        read_path(notif, notif.data.args[path_idx], notif_fd).ok_or(NotifAction::Continue)?;
    let dirfd = notif.data.args[dirfd_idx] as i64;
    let (host_path, virtual_path) =
        resolve_chroot_path(notif, dirfd, &path, ctx).ok_or(NotifAction::Errno(libc::EACCES))?;
    Ok((path, host_path, virtual_path))
}

/// Like [`read_and_resolve`] but stops at a final symlink, for the callers
/// that must act on the link rather than on what it points at.
fn read_and_resolve_nofollow(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
    dirfd_idx: usize,
    path_idx: usize,
) -> Result<(String, PathBuf, PathBuf), NotifAction> {
    let path =
        read_path(notif, notif.data.args[path_idx], notif_fd).ok_or(NotifAction::Continue)?;
    let dirfd = notif.data.args[dirfd_idx] as i64;
    let (host_path, virtual_path) = resolve_chroot_path_nofollow(notif, dirfd, &path, ctx)
        .ok_or(NotifAction::Errno(libc::EACCES))?;
    Ok((path, host_path, virtual_path))
}

/// Like [`read_and_resolve`] but requires the path to already exist.
/// Returns a fully kernel-resolved host path with no unresolved symlinks.
fn read_and_resolve_existing(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
    dirfd_idx: usize,
    path_idx: usize,
) -> Result<(String, PathBuf, PathBuf), NotifAction> {
    let path =
        read_path(notif, notif.data.args[path_idx], notif_fd).ok_or(NotifAction::Continue)?;
    let dirfd = notif.data.args[dirfd_idx] as i64;
    let (host_path, virtual_path) = resolve_chroot_path_existing(notif, dirfd, &path, ctx)
        .ok_or(NotifAction::Errno(libc::ENOENT))?;
    Ok((path, host_path, virtual_path))
}

#[cfg(feature = "cow")]
type ChrootCowRef<'a> = Option<&'a crate::cow::seccomp::SeccompCowBranch>;
#[cfg(not(feature = "cow"))]
type ChrootCowRef<'a> = Option<&'a ()>;

struct PinnedChrootRenameTarget {
    parent_fd: OwnedFd,
    pin_fd_path: Option<PathBuf>,
    parent_vp: PathBuf,
    entry_host: PathBuf,
    entry_vp: PathBuf,
    leaf_cstr: CString,
    trailing_slash: bool,
}

fn push_bytes_components_front(todo: &mut VecDeque<Vec<u8>>, bytes: &[u8]) {
    let mut parts: Vec<Vec<u8>> = bytes
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .map(|c| c.to_vec())
        .collect();
    while let Some(part) = parts.pop() {
        todo.push_front(part);
    }
}

fn push_bytes_components_back(todo: &mut VecDeque<Vec<u8>>, bytes: &[u8]) {
    for part in bytes.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        todo.push_back(part.to_vec());
    }
}

fn chroot_fd_to_virtual(
    pid: u32,
    target_fd: i32,
    ctx: &ChrootCtx<'_>,
    cow: ChrootCowRef<'_>,
) -> Result<PathBuf, i32> {
    let raw =
        std::fs::read_link(format!("/proc/{}/fd/{}", pid, target_fd)).map_err(|_| libc::ENOENT)?;
    #[cfg(feature = "cow")]
    let mapped = if let Some(c) = cow {
        if let Ok(rel) = raw.strip_prefix(c.upper_dir()) {
            c.workdir().join(rel)
        } else {
            raw
        }
    } else {
        raw
    };
    #[cfg(not(feature = "cow"))]
    let mapped = {
        let _ = cow;
        raw
    };
    ctx.host_to_virtual(&mapped).ok_or(libc::ENOTDIR)
}

fn open_chroot_dir_at_vp(
    ctx: &ChrootCtx<'_>,
    vp: &Path,
    cow: ChrootCowRef<'_>,
) -> Result<(OwnedFd, PathBuf), i32> {
    let vp_str = vp.to_str().unwrap_or("/");
    let confined = confine(vp_str);
    let (base_root, sub_str, unwalked_host) =
        if let Some((mount_hp, sub)) = ctx.mount_target(&confined) {
            let rel = sub.trim_start_matches('/');
            let host = if rel.is_empty() {
                mount_hp.to_path_buf()
            } else {
                mount_hp.join(rel)
            };
            (mount_hp, sub, host)
        } else {
            let rel = confined
                .to_string_lossy()
                .trim_start_matches('/')
                .to_string();
            let host = if rel.is_empty() {
                ctx.root.to_path_buf()
            } else {
                ctx.root.join(&rel)
            };
            let sub = format!("/{}", rel);
            (ctx.root, sub, host)
        };

    #[cfg(feature = "cow")]
    if let Some(c) = cow {
        let host_str = unwalked_host.to_string_lossy();
        if let Some(rel) = c.safe_rel(&host_str) {
            match c.lookup_entry(&rel)? {
                Some((kind, true)) if kind == libc::S_IFDIR => {
                    let arg = if rel.is_empty() { "." } else { rel.as_str() };
                    let raw = openat2_in_root(
                        c.upper_dir(),
                        arg,
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        0,
                    )?;
                    return Ok((unsafe { OwnedFd::from_raw_fd(raw) }, unwalked_host));
                }
                Some((kind, false)) if kind == libc::S_IFDIR => {
                    let arg = if rel.is_empty() { "." } else { rel.as_str() };
                    let raw = openat2_in_root(
                        c.workdir(),
                        arg,
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        0,
                    )?;
                    return Ok((unsafe { OwnedFd::from_raw_fd(raw) }, unwalked_host));
                }
                Some(_) => return Err(libc::ENOTDIR),
                None => return Err(libc::ENOENT),
            }
        }
    }
    #[cfg(not(feature = "cow"))]
    let _ = cow;

    let raw = openat2_in_root(
        base_root,
        &sub_str,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?;
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let host =
        std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap_or(unwalked_host);
    Ok((fd, host))
}

fn is_proc_magic_link_name(name: &[u8]) -> bool {
    matches!(name, b"cwd" | b"root" | b"exe")
}

/// Pin the parent directory of a rename path inside the chroot without
/// collapsing `..` before symlinks are resolved.
fn pin_rename_target_in_chroot(
    notif: &SeccompNotif,
    dirfd: i64,
    raw: &[u8],
    ctx: &ChrootCtx<'_>,
    cow: ChrootCowRef<'_>,
) -> Result<PinnedChrootRenameTarget, i32> {
    if raw.is_empty() {
        return Err(libc::ENOENT);
    }
    let Some((parent_bytes, leaf_bytes, leaf_trimmed_bytes)) =
        crate::sys::fs::split_parent_and_leaf_bytes(raw)
    else {
        let root_vp = Path::new("/");
        if ctx.is_denied(root_vp) || ctx.is_ancestor_of_denied(root_vp) || !ctx.can_write(root_vp) {
            return Err(libc::EACCES);
        }
        return Err(libc::EBUSY);
    };

    let tid = notif.pid;
    let tgid = ctx
        .processes
        .tgid_of(tid as i32)
        .map(|t| t as u32)
        .unwrap_or_else(|| crate::seccomp::notif::tgid_of(tid).unwrap_or(tid));

    let mut todo: VecDeque<Vec<u8>> = VecDeque::new();
    let mut cur_vp = match parent_bytes {
        None => {
            let dirfd32 = dirfd as i32;
            if dirfd32 == libc::AT_FDCWD {
                virtual_cwd_of(notif, ctx).ok_or(libc::ENOENT)?
            } else {
                chroot_fd_to_virtual(tid, dirfd32, ctx, cow).map_err(|e| {
                    if e == libc::ENOENT {
                        libc::EBADF
                    } else {
                        e
                    }
                })?
            }
        }
        Some(pb) if pb.starts_with(b"/") => {
            use crate::seccomp::notif::{rewrite_own_magic_prefix, MagicBase};
            if let Some((base, tail)) = rewrite_own_magic_prefix(pb, tid, tgid) {
                push_bytes_components_back(&mut todo, &tail);
                match base {
                    MagicBase::ChildCwd => virtual_cwd_of(notif, ctx).ok_or(libc::ENOENT)?,
                    MagicBase::HostRoot => PathBuf::from("/"),
                    MagicBase::ChildFd(n) => chroot_fd_to_virtual(tid, n, ctx, cow)?,
                }
            } else {
                push_bytes_components_back(&mut todo, pb);
                PathBuf::from("/")
            }
        }
        Some(pb) => {
            push_bytes_components_back(&mut todo, pb);
            let dirfd32 = dirfd as i32;
            if dirfd32 == libc::AT_FDCWD {
                virtual_cwd_of(notif, ctx).ok_or(libc::ENOENT)?
            } else {
                chroot_fd_to_virtual(tid, dirfd32, ctx, cow).map_err(|e| {
                    if e == libc::ENOENT {
                        libc::EBADF
                    } else {
                        e
                    }
                })?
            }
        }
    };

    let (mut cur_fd, mut cur_host) = open_chroot_dir_at_vp(ctx, &cur_vp, cow)?;
    let mut links = 0usize;

    while let Some(comp) = todo.pop_front() {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            if cur_vp != Path::new("/") {
                cur_vp.pop();
                if cur_vp.as_os_str().is_empty() {
                    cur_vp = PathBuf::from("/");
                }
            }
            let (fd, host) = open_chroot_dir_at_vp(ctx, &cur_vp, cow)?;
            cur_fd = fd;
            cur_host = host;
            continue;
        }
        if comp.contains(&b'/') {
            return Err(libc::EINVAL);
        }
        // Refuse un-rewritten procfs magic-link traversal (other pids, /proc/self/exe,
        // or links pointing into host /proc/<pid>/{cwd,root}) matching RESOLVE_NO_MAGICLINKS.
        if cur_vp.starts_with("/proc") && is_proc_magic_link_name(&comp) {
            return Err(libc::ELOOP);
        }

        let name_os = OsStr::from_bytes(&comp);
        let next_vp = cur_vp.join(name_os);

        // Entering an exact mount point switches (cur_fd, cur_host, cur_vp) to that mount.
        if let Some(_mount_hp) = ctx.exact_mount_host(&next_vp) {
            cur_vp = next_vp;
            let (fd, host) = open_chroot_dir_at_vp(ctx, &cur_vp, cow)?;
            cur_fd = fd;
            cur_host = host;
            continue;
        }

        // If currently inside a COW branch, query merged upper -> whiteout -> lower view.
        #[cfg(feature = "cow")]
        if let Some(c) = cow {
            let cur_host_str = cur_host.to_string_lossy();
            if let Some(cur_rel) = c.safe_rel(&cur_host_str) {
                let comp_str = std::str::from_utf8(&comp).map_err(|_| libc::EINVAL)?;
                let next_rel = if cur_rel.is_empty() {
                    comp_str.to_string()
                } else {
                    format!("{}/{}", cur_rel, comp_str)
                };
                match c.lookup_entry(&next_rel)? {
                    Some((libc::S_IFDIR, _)) => {
                        cur_vp = next_vp;
                        let (fd, host) = open_chroot_dir_at_vp(ctx, &cur_vp, cow)?;
                        cur_fd = fd;
                        cur_host = host;
                        continue;
                    }
                    Some((libc::S_IFLNK, from_upper)) => {
                        links += 1;
                        if links > 40 {
                            return Err(libc::ELOOP);
                        }
                        let target = c.readlink_merged(&next_rel, from_upper)?;
                        if target.starts_with(b"/") {
                            use crate::seccomp::notif::{rewrite_own_magic_prefix, MagicBase};
                            if let Some((base, tail)) = rewrite_own_magic_prefix(&target, tid, tgid)
                            {
                                push_bytes_components_front(&mut todo, &tail);
                                cur_vp = match base {
                                    MagicBase::ChildCwd => {
                                        virtual_cwd_of(notif, ctx).ok_or(libc::ENOENT)?
                                    }
                                    MagicBase::HostRoot => PathBuf::from("/"),
                                    MagicBase::ChildFd(n) => {
                                        chroot_fd_to_virtual(tid, n, ctx, cow)?
                                    }
                                };
                            } else {
                                push_bytes_components_front(&mut todo, &target);
                                cur_vp = PathBuf::from("/");
                            }
                            let (fd, host) = open_chroot_dir_at_vp(ctx, &cur_vp, cow)?;
                            cur_fd = fd;
                            cur_host = host;
                        } else {
                            push_bytes_components_front(&mut todo, &target);
                        }
                        continue;
                    }
                    Some(_) => return Err(libc::ENOTDIR),
                    None => return Err(libc::ENOENT),
                }
            }
        }

        // Standard chroot step: pin the single component without following symlinks.
        let c_comp = CString::new(comp.clone()).map_err(|_| libc::EINVAL)?;
        let entry_fd = crate::seccomp::notif::openat2_at(
            cur_fd.as_raw_fd(),
            &c_comp,
            (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            0,
            RESOLVE_NO_SYMLINKS | 0x08, /* RESOLVE_BENEATH */
        )?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(entry_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(last_errno(libc::EIO));
        }
        let step_host = std::fs::read_link(format!("/proc/self/fd/{}", entry_fd.as_raw_fd()))
            .unwrap_or_else(|_| cur_host.join(name_os));
        #[cfg(feature = "cow")]
        if let Some(c) = cow {
            if let Some(rel) = c.safe_rel(&step_host.to_string_lossy()) {
                if !rel.is_empty() && c.lookup_entry(&rel)?.is_none() {
                    return Err(libc::ENOENT);
                }
            }
        }
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                cur_vp = next_vp;
                cur_host = step_host;
                cur_fd = entry_fd;
            }
            libc::S_IFLNK => {
                links += 1;
                if links > 40 {
                    return Err(libc::ELOOP);
                }
                let mut buf = vec![0u8; libc::PATH_MAX as usize + 1];
                let n = unsafe {
                    libc::readlinkat(
                        cur_fd.as_raw_fd(),
                        c_comp.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_char,
                        buf.len(),
                    )
                };
                if n < 0 {
                    return Err(last_errno(libc::EIO));
                }
                if n as usize >= buf.len() {
                    return Err(libc::ENAMETOOLONG);
                }
                buf.truncate(n as usize);
                if buf.starts_with(b"/") {
                    use crate::seccomp::notif::{rewrite_own_magic_prefix, MagicBase};
                    if let Some((base, tail)) = rewrite_own_magic_prefix(&buf, tid, tgid) {
                        push_bytes_components_front(&mut todo, &tail);
                        cur_vp = match base {
                            MagicBase::ChildCwd => {
                                virtual_cwd_of(notif, ctx).ok_or(libc::ENOENT)?
                            }
                            MagicBase::HostRoot => PathBuf::from("/"),
                            MagicBase::ChildFd(fd_n) => chroot_fd_to_virtual(tid, fd_n, ctx, cow)?,
                        };
                    } else {
                        push_bytes_components_front(&mut todo, &buf);
                        cur_vp = PathBuf::from("/");
                    }
                    let (fd, host) = open_chroot_dir_at_vp(ctx, &cur_vp, cow)?;
                    cur_fd = fd;
                    cur_host = host;
                } else {
                    push_bytes_components_front(&mut todo, &buf);
                }
            }
            _ => return Err(libc::ENOTDIR),
        }
    }

    if leaf_trimmed_bytes == b"." || leaf_trimmed_bytes == b".." {
        if ctx.is_denied(&cur_vp) || ctx.is_ancestor_of_denied(&cur_vp) || !ctx.can_write(&cur_vp) {
            return Err(libc::EACCES);
        }
        return Err(libc::EBUSY);
    }

    let pin_fd_path = std::fs::read_link(format!("/proc/self/fd/{}", cur_fd.as_raw_fd())).ok();
    let leaf_cstr = CString::new(leaf_bytes).map_err(|_| libc::EINVAL)?;
    let leaf_os = OsStr::from_bytes(leaf_trimmed_bytes);
    let entry_vp = cur_vp.join(leaf_os);
    let entry_host = cur_host.join(leaf_os);
    let trailing_slash = leaf_bytes.len() > leaf_trimmed_bytes.len();
    Ok(PinnedChrootRenameTarget {
        parent_fd: cur_fd,
        pin_fd_path,
        parent_vp: cur_vp,
        entry_host,
        entry_vp,
        leaf_cstr,
        trailing_slash,
    })
}

fn check_chroot_rename_policy(
    target: &PinnedChrootRenameTarget,
    ctx: &ChrootCtx<'_>,
) -> Result<(), i32> {
    if ctx.is_denied(&target.entry_vp)
        || ctx.is_ancestor_of_denied(&target.entry_vp)
        || ctx.is_denied(&target.parent_vp)
        || !ctx.can_write(&target.parent_vp)
        || !ctx.can_write(&target.entry_vp)
    {
        return Err(libc::EACCES);
    }
    Ok(())
}

fn chown_on_host(host: &Path, uid: u32, gid: u32, nofollow: bool) -> NotifAction {
    exec_on_host(
        |p| unsafe {
            if nofollow {
                libc::lchown(p, uid, gid)
            } else {
                libc::chown(p, uid, gid)
            }
        },
        host,
    )
}

fn exec_on_host(f: impl FnOnce(*const libc::c_char) -> libc::c_int, host: &Path) -> NotifAction {
    let c = match path_cstr(host, libc::EINVAL) {
        Ok(c) => c,
        Err(a) => return a,
    };
    if f(c.as_ptr()) < 0 {
        NotifAction::Errno(last_errno(libc::EIO))
    } else {
        NotifAction::ReturnValue(0)
    }
}

fn mkdir_on_host(host: &Path, mode: CreateMode) -> NotifAction {
    let made = exec_on_host(
        |p| unsafe { libc::mkdir(p, mode.bits() as libc::mode_t) },
        host,
    );
    if let (NotifAction::ReturnValue(_), Some(parent), Some(name)) = (
        &made,
        host.parent(),
        host.file_name().and_then(|n| n.to_str()),
    ) {
        mode.restore_entry(parent, name);
    }
    made
}

// ============================================================
// openat handler
// ============================================================

pub(crate) async fn handle_chroot_open(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    // Every open spelling lands here, and they do not share an argument
    // layout: openat2 keeps flags, mode and resolve in a struct open_how in
    // child memory, where args[2] is the pointer to it rather than the flags.
    let (dirfd, path_ptr, flags, mode, resolve) = match decode_open_args(notif, notif_fd) {
        Some(a) => (a.dirfd, a.path_ptr, a.flags, a.mode, a.resolve),
        None => return NotifAction::Continue,
    };

    let rel_path = match read_path(notif, path_ptr, notif_fd) {
        Some(p) => p,
        None => return NotifAction::Continue,
    };

    let honored = honorable_resolve_flags(resolve);
    if let Some(refusal) = enforce_resolve_flags(notif, dirfd, &rel_path, ctx, honored) {
        return refusal;
    }

    // Resolve to get the virtual path for access control.
    let (host_path, virtual_path) = match resolve_chroot_path(notif, dirfd, &rel_path, ctx) {
        Some(r) => r,
        None => return NotifAction::Errno(libc::EACCES),
    };

    // Access check: writes need can_write, reads need can_read
    let is_write = (flags as i32 & (libc::O_WRONLY | libc::O_RDWR)) != 0;
    if is_write {
        if !ctx.can_write(&virtual_path) {
            return NotifAction::Errno(libc::EACCES);
        }
    } else if !ctx.can_read(&virtual_path) {
        return NotifAction::Errno(libc::EACCES);
    }

    if let Some(action) = crate::sysfs::serve_host_open(ctx.sysfs, &host_path, flags) {
        return action;
    }

    let mode = CreateMode::for_open(notif.pid, flags, mode);

    // COW path: the branch picks the layer, the kernel resolves the rest.
    // A symlink in the image is followed inside that layer's root, never on
    // the host, because the supervisor holds no chroot of its own.
    #[cfg(feature = "cow")]
    if let Some(action) = chroot_cow_open(notif, notif_fd, cow_state, &host_path, flags, mode).await
    {
        return action;
    }

    // Resolve the path to an fd to hand the child: either a freshly opened tree
    // file or a dup of one of the child's own fds (a magic link). See
    // `open_in_namespace`.
    let newfd_flags = if flags & libc::O_CLOEXEC as u64 != 0 {
        libc::O_CLOEXEC as u32
    } else {
        0
    };
    match open_in_namespace(ctx, notif.pid, &virtual_path, flags as i32, mode, honored) {
        Ok(srcfd) => NotifAction::InjectFdSend { srcfd, newfd_flags },
        Err(errno) => NotifAction::Errno(errno),
    }
}

/// The answer for an open the COW branch owns, or `None` to open it in the
/// namespace.
#[cfg(feature = "cow")]
async fn chroot_cow_open(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    cow_state: &Arc<Mutex<CowState>>,
    host_path: &Path,
    flags: u64,
    mode: CreateMode,
) -> Option<NotifAction> {
    use crate::cow::dispatch::{Caller, CowOpen, Layers};

    let host_str = host_path.to_string_lossy().into_owned();
    let mut cs = cow_state.lock().await;
    let cow = cs.branch.as_mut()?;
    if !cow.matches(&host_str) {
        return None;
    }
    if flags & libc::O_DIRECTORY as u64 != 0 {
        // The namespace open sees every layer but a whiteout: the lower
        // directory survives one, where the merged answer is ENOENT.
        let rel = cow.safe_rel(&host_str)?;
        return cow
            .is_deleted(&rel)
            .then_some(NotifAction::Errno(libc::ENOENT));
    }
    let open = CowOpen {
        caller: Caller::of(notif, notif_fd),
        layers: Layers::of(cow),
        path: host_str,
        flags,
        open_flags: flags as i32,
        mode,
        may_continue: false,
    };
    open.run(cow_state, cow)
}

/// A branch handler's answer in chroot mode, where `host` is the syscall
/// done on the host path for what the branch leaves to the kernel.
#[cfg(feature = "cow")]
fn branch_answer(
    r: Result<bool, crate::error::BranchError>,
    host: impl FnOnce() -> NotifAction,
) -> NotifAction {
    match r {
        Ok(true) => NotifAction::ReturnValue(0),
        Ok(false) | Err(crate::error::BranchError::NotOwned) => host(),
        Err(e) => NotifAction::Errno(crate::cow::seccomp::branch_errno(e)),
    }
}

/// Answer a chroot write the branch owns: copy up what it needs off the
/// loop, then run `apply`, with `host` for what the branch leaves to the
/// kernel.
#[cfg(feature = "cow")]
fn chroot_cow_write(
    cow_state: &Arc<Mutex<CowState>>,
    caller: crate::cow::dispatch::Caller,
    cow: &mut crate::cow::seccomp::SeccompCowBranch,
    path: String,
    host: impl Fn() -> NotifAction + Clone + Send + 'static,
    apply: impl FnOnce(
            &mut crate::cow::seccomp::SeccompCowBranch,
            &str,
        ) -> Result<bool, crate::error::BranchError>
        + Send
        + 'static,
) -> NotifAction {
    use crate::cow::seccomp::CopyUp;
    let need = cow.safe_rel(&path).map_or(CopyUp::Nothing, CopyUp::Entry);
    let refuse_host = host.clone();
    crate::cow::dispatch::after_copy_up(
        cow_state,
        caller,
        cow,
        need,
        move |e| branch_answer(Err(e), &refuse_host),
        move |cow| branch_answer(apply(cow, &path), host),
    )
}

/// Open `virtual_path` within the child's virtual namespace, returning an fd to
/// inject into the child.
///
/// A path names one of two things:
///
/// 1. A **tree object** reachable by walking the rootfs (or a mount target).
///    `openat2(RESOLVE_IN_ROOT)` opens these atomically and confined, with no
///    resolve-then-reopen TOCTOU gap. This is the overwhelmingly common case.
///
/// 2. An **fd reference** such as `/proc/self/fd/N` (named directly, or reached
///    through a symlink chain like `/dev/stderr -> /proc/self/fd/N` that
///    container images use for logging). This is not a filesystem object at
///    all; it names an entry in the child's *own* fd table, which the child
///    already holds. `openat2(RESOLVE_IN_ROOT)` rightly declines to fabricate
///    it (a magic link points outside the root by definition), so we serve it
///    by dup'ing the child's fd. No new access: the open was already authorized
///    by the caller and the child already owns the fd.
///
/// openat2 success proves category 1 (it refuses magic links), so we only look
/// for category 2 when it can't complete: EXDEV when the magic link sits in the
/// same root, ENOENT/ENOTDIR when it points into another mount (e.g.
/// `/dev/stderr -> /proc/...` resolved within the `/dev` mount). The fd walk is
/// authoritative and returns None for genuine misses, so non-magic paths
/// propagate their original errno unchanged.
fn open_in_namespace(
    ctx: &ChrootCtx<'_>,
    child_pid: u32,
    virtual_path: &Path,
    flags: i32,
    mode: CreateMode,
    resolve: u64,
) -> Result<OwnedFd, i32> {
    let vp_str = virtual_path.to_string_lossy();

    // Category 2, named directly: skip the open and dup straight away.
    if let Some(child_fd) = magic_self_fd(&vp_str, child_pid) {
        return crate::seccomp::notif::dup_fd_from_pid(child_pid, child_fd)
            .map_err(|_| libc::EBADF);
    }

    let (root, sub) = match ctx.mount_target(virtual_path) {
        Some((mt, sub)) => (mt.to_path_buf(), sub),
        None => (ctx.root.to_path_buf(), vp_str.to_string()),
    };
    match create_in_root(&root, &sub, flags, mode, resolve) {
        // Category 1. ADDFD refuses an O_PATH source, so hand over a readable
        // handle: the caller already checked can_read on this path. Only a
        // fresh open is swapped, never a dup of the child's own descriptor.
        Ok(fd) => {
            let fd = if flags & libc::O_PATH != 0 {
                crate::sys::fs::reopen_o_path_readable(fd).unwrap_or(fd)
            } else {
                fd
            };
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
        // Category 2, reached through symlinks.
        Err(errno) if matches!(errno, libc::EXDEV | libc::ENOENT | libc::ENOTDIR) => {
            match resolve_self_fd_magic(ctx, child_pid, &vp_str) {
                Some(child_fd) => {
                    crate::seccomp::notif::dup_fd_from_pid(child_pid, child_fd).map_err(|_| errno)
                }
                None => Err(errno),
            }
        }
        Err(errno) => Err(errno),
    }
}

/// If `path` is a self-referential `/proc/.../fd/N` magic link for the calling
/// child (`/proc/self`, `/proc/thread-self`, or `/proc/<child_pid>`), return the
/// child fd `N`. The fd component must be a bare number (no trailing path).
fn magic_self_fd(path: &str, child_pid: u32) -> Option<i32> {
    let (who, fd_part) = path.strip_prefix("/proc/")?.split_once("/fd/")?;
    let is_self =
        who == "self" || who == "thread-self" || who.parse::<u32>().ok() == Some(child_pid);
    if !is_self || fd_part.contains('/') {
        return None;
    }
    fd_part.parse::<i32>().ok()
}

/// Read the symlink target at `virtual_path`, resolved within the chroot/mounts,
/// without following the final component. Returns None if it is not a symlink.
fn read_symlink_in_root(ctx: &ChrootCtx<'_>, virtual_path: &str) -> Option<String> {
    let confined = crate::chroot::resolve::confine(virtual_path);
    let (root, sub) = if let Some((mt, sub)) = ctx.mount_target(&confined) {
        (mt.to_path_buf(), sub)
    } else {
        (
            ctx.root.to_path_buf(),
            confined.to_string_lossy().into_owned(),
        )
    };
    let fd = openat2_in_root(
        &root,
        &sub,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .ok()?;
    let mut buf = [0u8; 4096];
    let n = unsafe {
        libc::readlinkat(
            fd,
            c"".as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    unsafe { libc::close(fd) };
    if n <= 0 {
        return None; // EINVAL (not a symlink) or read error
    }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

/// Walk the symlink chain at `virtual_path` (confined to the chroot/mounts)
/// looking for a terminating self-fd magic link; return the child fd it names.
fn resolve_self_fd_magic(ctx: &ChrootCtx<'_>, child_pid: u32, virtual_path: &str) -> Option<i32> {
    let mut cur = virtual_path.to_string();
    for _ in 0..40 {
        if let Some(fd) = magic_self_fd(&cur, child_pid) {
            return Some(fd);
        }
        let target = read_symlink_in_root(ctx, &cur)?;
        let next = if Path::new(&target).is_absolute() {
            target
        } else {
            let parent = Path::new(&cur).parent().unwrap_or_else(|| Path::new("/"));
            parent.join(&target).to_string_lossy().into_owned()
        };
        cur = crate::chroot::resolve::confine(&next)
            .to_string_lossy()
            .into_owned();
    }
    None
}

// ============================================================
// ELF PT_INTERP helpers
// ============================================================

/// Read PT_INTERP from an ELF binary fd. Returns the interpreter path and its
/// file offset + length so we can patch it in a memfd copy.
fn read_pt_interp(fd: RawFd) -> Option<(String, u64, usize)> {
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut header = [0u8; 64]; // ELF64 header is 64 bytes
    if file.read_exact(&mut header).is_err() {
        std::mem::forget(file); // don't close the fd
        return None;
    }

    // Verify ELF magic
    if &header[..4] != b"\x7fELF" {
        std::mem::forget(file);
        return None;
    }

    // ELF64: e_phoff at offset 32 (8 bytes), e_phentsize at 54 (2 bytes), e_phnum at 56 (2 bytes)
    let e_phoff = u64::from_le_bytes(header[32..40].try_into().ok()?);
    let e_phentsize = u16::from_le_bytes(header[54..56].try_into().ok()?) as u64;
    let e_phnum = u16::from_le_bytes(header[56..58].try_into().ok()?) as usize;

    // Scan program headers for PT_INTERP (type 3)
    const PT_INTERP: u32 = 3;
    for i in 0..e_phnum {
        let ph_offset = e_phoff + (i as u64) * e_phentsize;
        let mut phdr = [0u8; 56]; // ELF64 Phdr is 56 bytes
        if file.seek(SeekFrom::Start(ph_offset)).is_err() {
            break;
        }
        if file.read_exact(&mut phdr).is_err() {
            break;
        }
        let p_type = u32::from_le_bytes(phdr[0..4].try_into().ok()?);
        if p_type != PT_INTERP {
            continue;
        }
        let p_offset = u64::from_le_bytes(phdr[8..16].try_into().ok()?);
        let p_filesz = u64::from_le_bytes(phdr[32..40].try_into().ok()?) as usize;
        if p_filesz == 0 || p_filesz > 256 {
            break;
        }

        // Read the interpreter path string
        let mut buf = vec![0u8; p_filesz];
        if file.seek(SeekFrom::Start(p_offset)).is_err() {
            break;
        }
        if file.read_exact(&mut buf).is_err() {
            break;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let interp = String::from_utf8_lossy(&buf[..nul]).to_string();

        std::mem::forget(file);
        return Some((interp, p_offset, p_filesz));
    }

    std::mem::forget(file);
    None
}

// ============================================================
// `#!` script helpers
// ============================================================

/// The kernel reads this much of a script to find its `#!` line.
const BINPRM_BUF_SIZE: usize = 256;

struct Shebang {
    interp: String,
    arg: Option<Vec<u8>>,
}

/// Parse a `#!` line exactly as fs/binfmt_script.c does, so the interpreter
/// gets the same argument it would from the kernel. None when the kernel would
/// refuse it; the exec then proceeds unchanged and fails the same way.
fn read_shebang(fd: RawFd) -> Option<Shebang> {
    use std::os::unix::fs::FileExt;

    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let mut buf = [0u8; BINPRM_BUF_SIZE];
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], n as u64) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(_) => return None,
        }
    }
    if !buf.starts_with(b"#!") {
        return None;
    }
    let spacetab = |b: u8| b == b' ' || b == b'\t';
    let terminator = |b: u8| spacetab(b) || b == 0;
    let buf_end = BINPRM_BUF_SIZE - 1;
    let find =
        |from: usize, to: usize, pred: &dyn Fn(u8) -> bool| (from..=to).find(|&i| pred(buf[i]));

    let mut i_end = match buf.iter().position(|&b| b == b'\n') {
        Some(i) => i,
        None => {
            let name = find(2, buf_end, &|b| !spacetab(b))?;
            find(name, buf_end, &terminator)?;
            buf_end
        }
    };
    while spacetab(buf[i_end - 1]) {
        i_end -= 1;
    }
    let i_name = find(2, i_end, &|b| !spacetab(b)).filter(|&i| i != i_end)?;
    let i_sep = find(i_name, i_end, &terminator).filter(|&i| i < i_end);
    let arg = i_sep
        .filter(|&i| buf[i] != 0)
        .and_then(|i| find(i, i_end, &|b| !spacetab(b)))
        .map(|i| {
            let arg = &buf[i..i_end];
            arg[..arg.iter().position(|&b| b == 0).unwrap_or(arg.len())].to_vec()
        });
    let interp = String::from_utf8_lossy(&buf[i_name..i_sep.unwrap_or(i_end)]).into_owned();
    Some(Shebang { interp, arg })
}

/// A script for the kernel to run in place of the original: its `#!` line
/// starts the trampoline at `trampoline_fd`, and its body tells the
/// trampoline what to exec (see shebang-trampoline.c).
fn shebang_launcher(shebang: &Shebang, trampoline_fd: i32, script: &str) -> Result<OwnedFd, i32> {
    let mut body = format!("#!/proc/self/fd/{trampoline_fd}\n{}\0", shebang.interp).into_bytes();
    body.extend_from_slice(shebang.arg.as_deref().unwrap_or_default());
    body.push(0);
    body.extend_from_slice(script.as_bytes());
    body.push(0);
    let memfd =
        crate::sys::syscall::memfd_create_exec("sandlock-exec", 0).map_err(|_| libc::EIO)?;
    std::fs::File::from(memfd.try_clone().map_err(|_| libc::EIO)?)
        .write_all(&body)
        .map_err(|_| libc::EIO)?;
    Ok(memfd)
}

/// Create a memfd copy of `src_fd` with PT_INTERP patched to `new_interp`.
/// Uses sendfile for efficient kernel-to-kernel copy, then patches the
/// interpreter path in place.
fn memfd_with_patched_interp(
    src_fd: RawFd,
    new_interp: &str,
    interp_offset: u64,
    interp_capacity: usize,
) -> Option<OwnedFd> {
    // Get file size
    let size = {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src_fd, &mut stat) } < 0 {
            return None;
        }
        stat.st_size as usize
    };

    // Create memfd
    let memfd = crate::sys::syscall::memfd_create_exec("sandlock-exec", 0).ok()?;
    let mfd = memfd.as_raw_fd();

    // Set size
    if unsafe { libc::ftruncate(mfd, size as libc::off_t) } < 0 {
        return None;
    }

    // sendfile: kernel-to-kernel copy, no userspace buffer
    let mut offset: libc::off_t = 0;
    let mut remaining = size;
    while remaining > 0 {
        let n = unsafe { libc::sendfile(mfd, src_fd, &mut offset, remaining) };
        if n <= 0 {
            return None;
        }
        remaining -= n as usize;
    }

    // Patch PT_INTERP in the memfd
    let new_bytes = new_interp.as_bytes();
    if new_bytes.len() >= interp_capacity {
        return None; // new path too long for the PT_INTERP field
    }
    let mut patch = vec![0u8; interp_capacity];
    patch[..new_bytes.len()].copy_from_slice(new_bytes);
    // NUL-fill the rest (already zeroed)

    let mut mfd_file = unsafe { std::fs::File::from_raw_fd(mfd) };
    if mfd_file.seek(SeekFrom::Start(interp_offset)).is_err() {
        std::mem::forget(mfd_file);
        return None;
    }
    if mfd_file.write_all(&patch).is_err() {
        std::mem::forget(mfd_file);
        return None;
    }
    std::mem::forget(mfd_file); // don't close — OwnedFd owns it

    Some(memfd)
}

// ============================================================
// execve/execveat handler
// ============================================================

fn open_exec_by_path(
    notif: &SeccompNotif,
    dirfd: i32,
    rel_path: String,
    ctx: &ChrootCtx<'_>,
) -> Result<(RawFd, PathBuf), i32> {
    // Build the full virtual path from dirfd + relative path.
    let full_path = if Path::new(&rel_path).is_absolute() {
        rel_path
    } else {
        let base = match dirfd {
            libc::AT_FDCWD => virtual_cwd_of(notif, ctx),
            _ => std::fs::read_link(format!("/proc/{}/fd/{}", notif.pid, dirfd))
                .ok()
                .and_then(|host| ctx.host_to_virtual(&host)),
        };
        match base {
            Some(base) => base.join(&rel_path).to_string_lossy().to_string(),
            None => return Err(libc::EACCES),
        }
    };

    let virtual_path = crate::chroot::resolve::confine(&full_path);
    if !ctx.can_read(&virtual_path) {
        return Err(libc::EACCES);
    }

    // Open the binary directly via openat2(RESOLVE_IN_ROOT). Single atomic
    // open confined to the chroot root (or mount target) — no resolve-then-reopen TOCTOU gap.
    let (exec_root, exec_path) = if let Some((mt, sub)) = ctx.mount_target(&virtual_path) {
        (mt.to_path_buf(), sub)
    } else {
        (
            ctx.root.to_path_buf(),
            virtual_path.to_string_lossy().to_string(),
        )
    };
    let src_fd = match openat2_in_root(&exec_root, &exec_path, libc::O_RDONLY | libc::O_CLOEXEC, 0)
    {
        Ok(fd) => fd,
        Err(_) => return Err(libc::ENOENT),
    };
    Ok((src_fd, virtual_path))
}

/// fexecve: the guest names the image by an fd it holds, which need not have a
/// path in the root (a memfd, or a file inherited from the host). Exec it when
/// the path policy grants it, or when the guest could already read the bytes
/// and so could copy them into a memfd of its own.
fn open_exec_by_fd(
    notif: &SeccompNotif,
    fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> Result<(RawFd, PathBuf), i32> {
    use std::os::unix::fs::MetadataExt;

    if fd < 0 {
        return Err(libc::EBADF);
    }
    let file = std::fs::File::from(
        crate::seccomp::notif::dup_fd_from_pid(notif.pid, fd).map_err(|_| libc::EBADF)?,
    );
    let self_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let host = std::fs::read_link(&self_path).map_err(|_| libc::EBADF)?;
    let meta = file.metadata().map_err(|_| libc::EBADF)?;
    // A memfd's or deleted file's link text is not a path to it.
    let at_host =
        std::fs::metadata(&host).is_ok_and(|m| m.dev() == meta.dev() && m.ino() == meta.ino());
    let virtual_path = match ctx.host_to_virtual(&host).filter(|_| at_host) {
        Some(vp) if ctx.can_read(&vp) => vp,
        Some(_) => return Err(libc::EACCES),
        None => {
            let mode = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) }
                & (libc::O_ACCMODE | libc::O_PATH);
            if mode != libc::O_RDONLY && mode != libc::O_RDWR {
                return Err(libc::EACCES);
            }
            host
        }
    };
    // A private description: the guest's shares its offset with ours, and the
    // PT_INTERP scan seeks.
    let path = CString::new(self_path).map_err(|_| libc::EBADF)?;
    let src_fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if src_fd < 0 {
        return Err(libc::EACCES);
    }
    Ok((src_fd, virtual_path))
}

/// Inject `fd` into the exec'ing guest.
fn inject_exec_fd(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    fd: RawFd,
    newfd_flags: u32,
) -> Result<i32, i32> {
    let addfd = SeccompNotifAddfd {
        id: notif.id,
        flags: 0,
        srcfd: fd as u32,
        newfd: 0,
        newfd_flags,
    };
    let child_fd = unsafe {
        libc::ioctl(
            notif_fd,
            SECCOMP_IOCTL_NOTIF_ADDFD as libc::Ioctl,
            &addfd as *const _,
        )
    };
    if child_fd < 0 {
        Err(libc::EIO)
    } else {
        Ok(child_fd)
    }
}

const SHEBANG_TRAMPOLINE: &[u8] = include_bytes!(env!("SHEBANG_TRAMPOLINE_PATH"));

/// The kernel's exec_binprm() limit on nested `#!` interpreters.
const MAX_SCRIPT_DEPTH: usize = 5;

/// Fail the exec as the kernel would when a script's interpreter chain is
/// missing, refused, or too deep. Each trampoline hop is a fresh exec the
/// kernel no longer counts, so a script naming itself would loop forever.
fn check_interp_chain(notif: &SeccompNotif, ctx: &ChrootCtx<'_>, interp: &str) -> Result<(), i32> {
    let mut interp = interp.to_string();
    for _ in 0..MAX_SCRIPT_DEPTH {
        let (fd, _) = open_exec_by_path(notif, libc::AT_FDCWD, interp, ctx)?;
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        match read_shebang(fd.as_raw_fd()) {
            Some(next) => interp = next.interp,
            None => return Ok(()),
        }
    }
    Err(libc::ELOOP)
}

/// Ready an image for the kernel to load. The kernel opens an ELF's PT_INTERP
/// and a script's `#!` interpreter itself, against the host root, so each is
/// redirected to an fd that leads back inside the chroot.
fn prepare_exec_image(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
    src: OwnedFd,
    exec_name: &str,
) -> Result<OwnedFd, i32> {
    if let Some(shebang) = read_shebang(src.as_raw_fd()) {
        if SHEBANG_TRAMPOLINE.is_empty() {
            return Err(libc::ENOEXEC);
        }
        check_interp_chain(notif, ctx, &shebang.interp)?;
        let trampoline =
            crate::sys::syscall::sealed_exec_memfd("sandlock-shebang", SHEBANG_TRAMPOLINE)
                .map_err(|_| libc::EIO)?;
        // The kernel opens the trampoline before it closes O_CLOEXEC fds.
        let child_fd = inject_exec_fd(
            notif,
            notif_fd,
            trampoline.as_raw_fd(),
            libc::O_CLOEXEC as u32,
        )?;
        return shebang_launcher(&shebang, child_fd, exec_name);
    }

    let Some((interp_path, interp_offset, interp_cap)) = read_pt_interp(src.as_raw_fd()) else {
        return Ok(src);
    };
    // Not mount-aware: the dynamic linker comes from the base image, not
    // from workspace mounts.
    let interp_src = openat2_in_root(ctx.root, &interp_path, libc::O_RDONLY | libc::O_CLOEXEC, 0)
        .map_err(|_| libc::ENOENT)?;
    let interp_src = unsafe { OwnedFd::from_raw_fd(interp_src) };
    let child_interp_fd = inject_exec_fd(notif, notif_fd, interp_src.as_raw_fd(), 0)?;
    let new_interp = format!("/proc/self/fd/{}", child_interp_fd);
    match memfd_with_patched_interp(src.as_raw_fd(), &new_interp, interp_offset, interp_cap) {
        Some(memfd) => Ok(memfd),
        // The host's ld.so is used, as before this patching existed.
        None => Ok(src),
    }
}

pub(crate) async fn handle_chroot_exec(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    _cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let nr = notif.data.nr as i64;
    let (dirfd, path_ptr, argv_ptr, envp_ptr) = if nr == libc::SYS_execveat {
        (
            // The kernel reads dirfd as an int; junk in the upper 32 bits is ignored.
            notif.data.args[0] as i32,
            notif.data.args[1],
            notif.data.args[2],
            notif.data.args[3],
        )
    } else {
        (
            libc::AT_FDCWD,
            notif.data.args[0],
            notif.data.args[1],
            notif.data.args[2],
        )
    };

    let rel_path = match read_path(notif, path_ptr, notif_fd) {
        Some(p) => p,
        None => return NotifAction::Continue,
    };

    let flags = if nr == libc::SYS_execveat {
        notif.data.args[4] as i32
    } else {
        0
    };
    // What the kernel's alloc_bprm() hands a script's interpreter as the script.
    let exec_name = if rel_path.starts_with('/') || dirfd == libc::AT_FDCWD {
        rel_path.clone()
    } else if rel_path.is_empty() {
        format!("/dev/fd/{dirfd}")
    } else {
        format!("/dev/fd/{dirfd}/{rel_path}")
    };
    let opened = if rel_path.is_empty() && flags & libc::AT_EMPTY_PATH != 0 {
        open_exec_by_fd(notif, dirfd, ctx)
    } else {
        open_exec_by_path(notif, dirfd, rel_path, ctx)
    };
    let (src_fd, virtual_path) = match opened {
        Ok(r) => r,
        Err(errno) => return NotifAction::Errno(errno),
    };

    let exec_fd = match prepare_exec_image(
        notif,
        notif_fd,
        ctx,
        unsafe { OwnedFd::from_raw_fd(src_fd) },
        &exec_name,
    ) {
        Ok(r) => r,
        Err(errno) => return NotifAction::Errno(errno),
    };

    // Record the virtual exe path so /proc/self/exe queries return the
    // correct path (memfd-backed binaries would otherwise show the memfd path).
    {
        let mut cs = chroot_state.lock().await;
        cs.chroot_exe = Some(virtual_path.clone());
    }

    // Inject the (possibly patched) binary fd into the child and rewrite
    // the path to /proc/self/fd/N so the kernel loads it.
    let addfd = SeccompNotifAddfd {
        id: notif.id,
        flags: 0,
        srcfd: exec_fd.as_raw_fd() as u32,
        newfd: 0,
        newfd_flags: 0, // no O_CLOEXEC — must survive exec
    };
    let child_fd = unsafe {
        libc::ioctl(
            notif_fd,
            SECCOMP_IOCTL_NOTIF_ADDFD as libc::Ioctl,
            &addfd as *const _,
        )
    };
    drop(exec_fd);

    if child_fd < 0 {
        return NotifAction::Errno(libc::EIO);
    }

    // Rewrite the path to /proc/self/fd/N, relocating argv[0] when it aliases
    // the path buffer (see rewrite_exec_path_to_fd). Force-writes past
    // read-only page protections: the child commonly passes a .rodata path
    // literal to execve, which process_vm_writev can't overwrite. No length
    // guard needed — execve replaces the address space on success, so a write
    // past the original buffer is harmless.
    if crate::seccomp::notif::rewrite_exec_path_to_fd(
        notif_fd, notif.id, notif.pid, path_ptr, argv_ptr, envp_ptr, child_fd,
    )
    .is_err()
    {
        return NotifAction::Errno(libc::EFAULT);
    }

    NotifAction::Continue
}

// ============================================================
// Write operation handlers
// ============================================================

pub(crate) async fn handle_chroot_write(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let nr = notif.data.nr as i64;

    if nr == libc::SYS_unlinkat {
        // unlink(2) removes the link, never what it points at.
        let (_, host_path, vp) = match read_and_resolve_nofollow(notif, notif_fd, ctx, 0, 1) {
            Ok(r) => r,
            Err(a) => return a,
        };
        if !ctx.can_write(&vp) {
            return NotifAction::Errno(libc::EACCES);
        }
        let is_dir = (notif.data.args[2] & libc::AT_REMOVEDIR as u64) != 0;

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let s = host_path.to_string_lossy();
                if cow.matches(&s) {
                    match cow.handle_unlink(&s, is_dir) {
                        Ok(true) => return NotifAction::ReturnValue(0),
                        Err(errno) => return NotifAction::Errno(errno),
                        _ => {}
                    }
                }
            }
        }
        return exec_on_host(
            |p| {
                if is_dir {
                    unsafe { libc::rmdir(p) }
                } else {
                    unsafe { libc::unlink(p) }
                }
            },
            &host_path,
        );
    }

    if nr == libc::SYS_mkdirat {
        let (_, host_path, vp) = match read_and_resolve(notif, notif_fd, ctx, 0, 1) {
            Ok(r) => r,
            Err(a) => return a,
        };
        if !ctx.can_write(&vp) {
            return NotifAction::Errno(libc::EACCES);
        }
        let mode = CreateMode::for_mkdir(notif.pid, notif.data.args[2]);
        let on_host = || mkdir_on_host(&host_path, mode);

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let s = host_path.to_string_lossy();
                if cow.matches(&s) {
                    return branch_answer(cow.handle_mkdir(&s, mode), on_host);
                }
            }
        }
        return on_host();
    }

    if nr == libc::SYS_renameat2 || Some(nr) == crate::arch::sys_renameat() {
        let flags = if nr == libc::SYS_renameat2 {
            (notif.data.args[4] & 0xffff_ffff) as libc::c_uint
        } else {
            0
        };
        if let Err(errno) = crate::seccomp::notif::validate_rename_flags(flags) {
            return NotifAction::Errno(errno);
        }
        let old_raw = match crate::seccomp::notif::read_child_cstr_bytes(
            notif_fd,
            notif.id,
            notif.pid,
            notif.data.args[1],
            libc::PATH_MAX as usize,
        ) {
            Ok(b) => b,
            Err(errno) => return NotifAction::Errno(errno),
        };
        let new_raw = match crate::seccomp::notif::read_child_cstr_bytes(
            notif_fd,
            notif.id,
            notif.pid,
            notif.data.args[3],
            libc::PATH_MAX as usize,
        ) {
            Ok(b) => b,
            Err(errno) => return NotifAction::Errno(errno),
        };
        let olddirfd = notif.data.args[0] as i64;
        let newdirfd = notif.data.args[2] as i64;

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            let cow_ref: ChrootCowRef<'_> = cs.branch.as_ref();
            #[cfg(not(feature = "cow"))]
            let cow_ref: ChrootCowRef<'_> = None;

            let old = match pin_rename_target_in_chroot(notif, olddirfd, &old_raw, ctx, cow_ref) {
                Ok(t) => t,
                Err(errno) => return NotifAction::Errno(errno),
            };
            if let Err(errno) = check_chroot_rename_policy(&old, ctx) {
                return NotifAction::Errno(errno);
            }

            let new = match pin_rename_target_in_chroot(notif, newdirfd, &new_raw, ctx, cow_ref) {
                Ok(t) => t,
                Err(errno) => return NotifAction::Errno(errno),
            };
            if let Err(errno) = check_chroot_rename_policy(&new, ctx) {
                return NotifAction::Errno(errno);
            }

            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let old_str = old.entry_host.to_string_lossy().into_owned();
                let new_str = new.entry_host.to_string_lossy().into_owned();
                let old_in_cow = cow.matches(&old_str);
                let new_in_cow = cow.matches(&new_str);
                if old_in_cow != new_in_cow {
                    return NotifAction::Errno(libc::EXDEV);
                }
                if old_in_cow {
                    let old_ts = old.trailing_slash;
                    let new_ts = new.trailing_slash;
                    if let Err(errno) =
                        cow.check_rename_flags(&old_str, &new_str, flags, old_ts, new_ts)
                    {
                        return NotifAction::Errno(errno);
                    }
                    let Some(old_rel) = cow.safe_rel(&old_str) else {
                        return NotifAction::Errno(libc::EXDEV);
                    };
                    let need = cow.rename_copy_up_flags(old_rel, cow.safe_rel(&new_str), flags);
                    return crate::cow::dispatch::after_copy_up(
                        cow_state,
                        crate::cow::dispatch::Caller::of(notif, notif_fd),
                        cow,
                        need,
                        |e| NotifAction::Errno(crate::cow::seccomp::branch_errno(e)),
                        move |cow| match cow
                            .handle_rename_flags(&old_str, &new_str, flags, old_ts, new_ts)
                        {
                            Ok(true) => NotifAction::ReturnValue(0),
                            Err(errno) => NotifAction::Errno(errno),
                            Ok(false) => NotifAction::Errno(libc::EXDEV),
                        },
                    );
                }
            }

            if crate::seccomp::notif::id_valid(notif_fd, notif.id).is_err() {
                return NotifAction::Errno(libc::EINTR);
            }
            if old.pin_fd_path.is_none()
                || old.pin_fd_path
                    != std::fs::read_link(format!("/proc/self/fd/{}", old.parent_fd.as_raw_fd()))
                        .ok()
                || new.pin_fd_path.is_none()
                || new.pin_fd_path
                    != std::fs::read_link(format!("/proc/self/fd/{}", new.parent_fd.as_raw_fd()))
                        .ok()
            {
                return NotifAction::Errno(libc::EACCES);
            }
            return match crate::sys::fs::renameat2_pinned(
                old.parent_fd.as_raw_fd(),
                &old.leaf_cstr,
                new.parent_fd.as_raw_fd(),
                &new.leaf_cstr,
                flags,
            ) {
                Ok(()) => NotifAction::ReturnValue(0),
                Err(errno) => NotifAction::Errno(errno),
            };
        }
    }

    if nr == libc::SYS_symlinkat {
        // symlinkat(target, newdirfd, linkpath)
        let target = match read_path(notif, notif.data.args[0], notif_fd) {
            Some(p) => p,
            None => return NotifAction::Continue,
        };
        let linkpath = match read_path(notif, notif.data.args[2], notif_fd) {
            Some(p) => p,
            None => return NotifAction::Continue,
        };
        let (host_link, link_vp) =
            match resolve_chroot_path(notif, notif.data.args[1] as i64, &linkpath, ctx) {
                Some(r) => r,
                None => return NotifAction::Errno(libc::EACCES),
            };
        if !ctx.can_write(&link_vp) {
            return NotifAction::Errno(libc::EACCES);
        }

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let s = host_link.to_string_lossy();
                if cow.matches(&s) {
                    match cow.handle_symlink(&target, &s) {
                        Ok(true) => return NotifAction::ReturnValue(0),
                        Err(crate::error::BranchError::QuotaExceeded) => {
                            return NotifAction::Errno(libc::ENOSPC)
                        }
                        _ => {}
                    }
                }
            }
        }

        let c_target = match CString::new(target.as_str()) {
            Ok(c) => c,
            Err(_) => return NotifAction::Errno(libc::EINVAL),
        };
        let c_link = match path_cstr(&host_link, libc::EINVAL) {
            Ok(c) => c,
            Err(a) => return a,
        };
        return if unsafe { libc::symlink(c_target.as_ptr(), c_link.as_ptr()) } < 0 {
            NotifAction::Errno(last_errno(libc::EIO))
        } else {
            NotifAction::ReturnValue(0)
        };
    }

    if nr == libc::SYS_linkat {
        // linkat(olddirfd, oldpath, newdirfd, newpath, flags)
        let old_path = match read_path(notif, notif.data.args[1], notif_fd) {
            Some(p) => p,
            None => return NotifAction::Continue,
        };
        let new_path = match read_path(notif, notif.data.args[3], notif_fd) {
            Some(p) => p,
            None => return NotifAction::Continue,
        };
        // link(2) hardlinks the source name itself; only AT_SYMLINK_FOLLOW
        // asks for the target. The destination is a name being created, so it
        // never follows either.
        let follow_old = (notif.data.args[4] & libc::AT_SYMLINK_FOLLOW as u64) != 0;
        let old_resolved = if follow_old {
            // The source has to resolve as a path that already exists, which
            // is what pins the result inside the root: the O_CREAT-style
            // fallback in resolve_chroot_path walks the parent and then appends
            // the last component verbatim, so a symlink whose target does not
            // exist inside the root comes back as the symlink's own name. The
            // supervisor runs outside the chroot, so handing that name to the
            // host linkat below would resolve the guest's symlink from the real
            // root and hard-link a host file into the sandbox.
            //
            // The virtual path is re-derived from the resolved host path
            // because a resolution under a mount reports the name the child
            // asked for, not the name it reached. The gate below has to read
            // the name of the inode being linked: a symlink inside a mount
            // would otherwise be judged by the link's own name, and a denied
            // or read-only target would pass under any allowed spelling.
            resolve_chroot_path_existing(notif, notif.data.args[0] as i64, &old_path, ctx)
                .and_then(|(host, _)| ctx.host_to_virtual(&host).map(|vp| (host, vp)))
        } else {
            resolve_chroot_path_nofollow(notif, notif.data.args[0] as i64, &old_path, ctx)
        };
        let (old_host, old_vp) = match old_resolved {
            Some(r) => r,
            // A followed source that will not resolve is either missing or
            // pointing out of the root, and the sandbox says the same thing
            // about both: ENOENT is also what the kernel reports natively for
            // AT_SYMLINK_FOLLOW on a dangling symlink.
            None if follow_old => return NotifAction::Errno(libc::ENOENT),
            None => return NotifAction::Errno(libc::EACCES),
        };
        let (new_host, new_vp) =
            match resolve_chroot_path_nofollow(notif, notif.data.args[2] as i64, &new_path, ctx) {
                Some(r) => r,
                None => return NotifAction::Errno(libc::EACCES),
            };
        // A hard link is a second name for one inode, so afterwards the
        // authority over that inode is the union of the policy on both names.
        // Gating the destination alone lets a guest re-file a readable but
        // unwritable file (a read-only mount, a denied path) under a writable
        // prefix and then write to it there. Requiring write on the source too
        // keeps the weaker name from being upgraded, the same rule rename
        // already applies to the name it destroys. Off the chroot path
        // Landlock enforces this already: linking needs REFER on both sides.
        if !ctx.can_write(&old_vp) || !ctx.can_write(&new_vp) {
            return NotifAction::Errno(libc::EACCES);
        }

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let old_s = old_host.to_string_lossy();
                let new_s = new_host.to_string_lossy();
                // A hard link cannot be half staged. With one name inside the
                // branch and the other below it there is nothing to stage:
                // linking in would create the name in the workdir the branch
                // promised to leave untouched, and linking out would hand the
                // child an alias for the lower inode that survives an abort.
                // EXDEV is what the kernel says about a link that cannot span
                // the two sides.
                if cow.matches(&old_s) != cow.matches(&new_s) {
                    return NotifAction::Errno(libc::EXDEV);
                }
                if cow.matches(&new_s) {
                    let (old_s, new_s) = (old_s.into_owned(), new_s.into_owned());
                    let need = cow
                        .safe_rel(&old_s)
                        .map_or(crate::cow::seccomp::CopyUp::Nothing, |r| {
                            cow.link_copy_up(r)
                        });
                    return crate::cow::dispatch::after_copy_up(
                        cow_state,
                        crate::cow::dispatch::Caller::of(notif, notif_fd),
                        cow,
                        need,
                        |e| crate::cow::result::link_result(Err(e)),
                        move |cow| crate::cow::result::link_result(cow.handle_link(&old_s, &new_s)),
                    );
                }
            }
        }

        let c_old = match path_cstr(&old_host, libc::EINVAL) {
            Ok(c) => c,
            Err(a) => return a,
        };
        let c_new = match path_cstr(&new_host, libc::EINVAL) {
            Ok(c) => c,
            Err(a) => return a,
        };
        // Both defined flags describe a source this code has already resolved,
        // so neither is forwarded. AT_SYMLINK_FOLLOW was consumed by the branch
        // above; leaving it set would make the host kernel resolve the last
        // component a second time, unconfined, which is both an escape and a
        // window for the child to swap that component after the check.
        // AT_EMPTY_PATH names a dirfd, and the path below is never empty.
        // Anything else the child passes stays, so the kernel keeps rejecting
        // unknown flags with EINVAL exactly as it would without the sandbox.
        let flags = notif.data.args[4] as i32 & !(libc::AT_EMPTY_PATH | libc::AT_SYMLINK_FOLLOW);
        return if unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                c_old.as_ptr(),
                libc::AT_FDCWD,
                c_new.as_ptr(),
                flags,
            )
        } < 0
        {
            NotifAction::Errno(last_errno(libc::EIO))
        } else {
            NotifAction::ReturnValue(0)
        };
    }

    if nr == libc::SYS_fchmodat || nr == crate::arch::SYS_FCHMODAT2 {
        let nofollow = nr == crate::arch::SYS_FCHMODAT2
            && (notif.data.args[3] & libc::AT_SYMLINK_NOFOLLOW as u64) != 0;
        let resolved = if nofollow {
            read_and_resolve_nofollow(notif, notif_fd, ctx, 0, 1)
        } else {
            read_and_resolve(notif, notif_fd, ctx, 0, 1)
        };
        let (_, host_path, vp) = match resolved {
            Ok(r) => r,
            Err(a) => return a,
        };
        if !ctx.can_write(&vp) {
            return NotifAction::Errno(libc::EACCES);
        }
        // Linux has no symlink modes: the kernel's answer for
        // AT_SYMLINK_NOFOLLOW on a symlink, given before the target is touched.
        if nofollow && host_path.is_symlink() {
            return NotifAction::Errno(libc::EOPNOTSUPP);
        }
        let mode = (notif.data.args[2] & 0o7777) as u32;

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let s = host_path.to_string_lossy().into_owned();
                if cow.matches(&s) {
                    let host = host_path.clone();
                    return chroot_cow_write(
                        cow_state,
                        crate::cow::dispatch::Caller::of(notif, notif_fd),
                        cow,
                        s,
                        move || exec_on_host(|p| unsafe { libc::chmod(p, mode) }, &host),
                        move |cow, s| cow.handle_chmod(s, mode),
                    );
                }
            }
        }
        return exec_on_host(|p| unsafe { libc::chmod(p, mode) }, &host_path);
    }

    if nr == libc::SYS_fchownat {
        let nofollow = (notif.data.args[4] & libc::AT_SYMLINK_NOFOLLOW as u64) != 0;
        let resolved = if nofollow {
            read_and_resolve_nofollow(notif, notif_fd, ctx, 0, 1)
        } else {
            read_and_resolve(notif, notif_fd, ctx, 0, 1)
        };
        let (_, host_path, vp) = match resolved {
            Ok(r) => r,
            Err(a) => return a,
        };
        if !ctx.can_write(&vp) {
            return NotifAction::Errno(libc::EACCES);
        }
        let uid = notif.data.args[2] as u32;
        let gid = notif.data.args[3] as u32;

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let s = host_path.to_string_lossy().into_owned();
                if cow.matches(&s) {
                    let host = host_path.clone();
                    return chroot_cow_write(
                        cow_state,
                        crate::cow::dispatch::Caller::of(notif, notif_fd),
                        cow,
                        s,
                        move || chown_on_host(&host, uid, gid, nofollow),
                        move |cow, s| cow.handle_chown(s, uid, gid),
                    );
                }
            }
        }
        return chown_on_host(&host_path, uid, gid, nofollow);
    }

    if nr == libc::SYS_truncate {
        let path = match read_path(notif, notif.data.args[0], notif_fd) {
            Some(p) => p,
            None => return NotifAction::Continue,
        };
        let (host_path, vp) = match resolve_chroot_path(notif, libc::AT_FDCWD as i64, &path, ctx) {
            Some(r) => r,
            None => return NotifAction::Errno(libc::EACCES),
        };
        if !ctx.can_write(&vp) {
            return NotifAction::Errno(libc::EACCES);
        }
        let length = notif.data.args[1] as i64;

        {
            #[cfg(feature = "cow")]
            let mut cs = cow_state.lock().await;
            #[cfg(feature = "cow")]
            if let Some(cow) = cs.branch.as_mut() {
                let s = host_path.to_string_lossy().into_owned();
                if cow.matches(&s) {
                    let host = host_path.clone();
                    return chroot_cow_write(
                        cow_state,
                        crate::cow::dispatch::Caller::of(notif, notif_fd),
                        cow,
                        s,
                        move || exec_on_host(|p| unsafe { libc::truncate(p, length) }, &host),
                        move |cow, s| cow.handle_truncate(s, length),
                    );
                }
            }
        }
        return exec_on_host(|p| unsafe { libc::truncate(p, length) }, &host_path);
    }

    NotifAction::Continue
}

// ============================================================
// stat/access handler
// ============================================================

/// Pack struct stat and write to child buffer.
fn stat_and_write(notif: &SeccompNotif, notif_fd: RawFd, path: &Path) -> NotifAction {
    let statbuf_addr = notif.data.args[2];
    let flags = notif.data.args[3];
    let follow = (flags & libc::AT_SYMLINK_NOFOLLOW as u64) == 0;

    // Let libc lay the struct out. Hand-packing it in field order is an
    // x86_64 assumption: aarch64 and riscv64 put st_mode and st_nlink before
    // st_uid in 32-bit slots where x86_64 has a 64-bit st_nlink first, so the
    // child read st_nlink's low half as its mode. st_size happens to land at
    // the same offset on all three, which is why only a test that looks at
    // the mode ever noticed.
    let c_path = match path_cstr(path, libc::ENOENT) {
        Ok(c) => c,
        Err(a) => return a,
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        if follow {
            libc::stat(c_path.as_ptr(), &mut st)
        } else {
            libc::lstat(c_path.as_ptr(), &mut st)
        }
    };
    if rc < 0 {
        return NotifAction::Errno(last_errno(libc::ENOENT));
    }

    let bytes = unsafe {
        std::slice::from_raw_parts(
            &st as *const libc::stat as *const u8,
            std::mem::size_of::<libc::stat>(),
        )
    };
    if write_child_mem(notif_fd, notif.id, notif.pid, statbuf_addr, bytes).is_err() {
        return NotifAction::Continue;
    }
    NotifAction::ReturnValue(0)
}

pub(crate) async fn handle_chroot_stat(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let nr = notif.data.nr as i64;
    let flags = notif.data.args[3];

    // AT_EMPTY_PATH: fstat(fd, &statbuf) — the fd already points to the
    // correct file (injected by the chroot handler or inherited). Let the
    // kernel stat it directly.
    if (flags & libc::AT_EMPTY_PATH as u64) != 0 {
        return NotifAction::Continue;
    }

    let resolved = if (flags & libc::AT_SYMLINK_NOFOLLOW as u64) != 0 {
        read_and_resolve_nofollow(notif, notif_fd, ctx, 0, 1)
    } else {
        read_and_resolve_existing(notif, notif_fd, ctx, 0, 1)
    };
    let (_, host_path, vp) = match resolved {
        Ok(r) => r,
        Err(a) => return a,
    };
    if !ctx.can_read(&vp) {
        return NotifAction::Errno(libc::EACCES);
    }
    let follow = (flags & libc::AT_SYMLINK_NOFOLLOW as u64) == 0;
    if ctx.sysfs.hides_host_path(&host_path, follow) {
        return NotifAction::Errno(libc::ENOENT);
    }

    let real_path = match cow_resolve(cow_state, &host_path).await {
        Ok(p) => p,
        Err(a) => return a,
    };

    if nr == libc::SYS_faccessat || nr == crate::arch::SYS_FACCESSAT2 {
        return if real_path.exists() || real_path.is_symlink() {
            NotifAction::ReturnValue(0)
        } else {
            NotifAction::Errno(libc::ENOENT)
        };
    }

    stat_and_write(notif, notif_fd, &real_path)
}

// ============================================================
// statx handler
// ============================================================

pub(crate) async fn handle_chroot_statx(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let dirfd = notif.data.args[0] as i64;
    let path_ptr = notif.data.args[1];
    let flags = notif.data.args[2] as i32;
    let mask = notif.data.args[3] as u32;
    let statxbuf_addr = notif.data.args[4];

    // AT_EMPTY_PATH: stat the fd directly, no chroot path resolution needed.
    if (flags & libc::AT_EMPTY_PATH) != 0 {
        return NotifAction::Continue;
    }

    let path = match read_path(notif, path_ptr, notif_fd) {
        Some(p) if !p.is_empty() => p,
        _ => return NotifAction::Continue,
    };

    let resolved = if (flags & libc::AT_SYMLINK_NOFOLLOW) != 0 {
        resolve_chroot_path_nofollow(notif, dirfd, &path, ctx)
    } else {
        resolve_chroot_path_existing(notif, dirfd, &path, ctx)
    };
    let (host_path, vp) = match resolved {
        Some(r) => r,
        None => return NotifAction::Errno(libc::ENOENT),
    };
    if !ctx.can_read(&vp) {
        return NotifAction::Errno(libc::EACCES);
    }
    if ctx
        .sysfs
        .hides_host_path(&host_path, (flags & libc::AT_SYMLINK_NOFOLLOW) == 0)
    {
        return NotifAction::Errno(libc::ENOENT);
    }

    let real_path = match cow_resolve(cow_state, &host_path).await {
        Ok(p) => p,
        Err(a) => return a,
    };

    let c_path = match path_cstr(&real_path, libc::ENOENT) {
        Ok(c) => c,
        Err(a) => return a,
    };
    let mut stx_buf = vec![0u8; 256];
    let ret = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            flags,
            mask,
            stx_buf.as_mut_ptr(),
        )
    };
    if ret < 0 {
        return NotifAction::Errno(last_errno(libc::ENOENT));
    }

    if write_child_mem(notif_fd, notif.id, notif.pid, statxbuf_addr, &stx_buf).is_err() {
        return NotifAction::Continue;
    }
    NotifAction::ReturnValue(0)
}

// ============================================================
// readlink handler
// ============================================================

pub(crate) async fn handle_chroot_readlink(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let dirfd = notif.data.args[0] as i64;
    let path = match read_path(notif, notif.data.args[1], notif_fd) {
        Some(p) => p,
        None => return NotifAction::Continue,
    };
    let buf_addr = notif.data.args[2];
    let bufsiz = (notif.data.args[3] & 0xFFFFFFFF) as usize;

    // Helper: write target bytes to child buffer
    let write_target = |target: &[u8]| -> NotifAction {
        let len = target.len().min(bufsiz);
        if write_child_mem(notif_fd, notif.id, notif.pid, buf_addr, &target[..len]).is_err() {
            return NotifAction::Continue;
        }
        NotifAction::ReturnValue(len as i64)
    };

    // "self" here would be the SUPERVISOR: it services /proc through an
    // on-behalf openat2, so the magic links below resolve in its own
    // process unless the caller's pid is substituted first, exactly as
    // build_virtual_path does for every other handler.
    let path = canon_proc_self(&path, notif.pid);
    let own_proc = format!("/proc/{}", notif.pid);

    // Reading a /proc/<pid> link reads another process's state, so it takes
    // the same per-PID gate the /proc open path applies. Without it a child
    // could not open /proc/<host pid>/cwd but could still readlink it, and
    // the supervisor answering on its behalf sees the whole host process
    // table.
    if let Some(pid) = crate::procfs::extract_proc_pid(&path) {
        if !ctx.processes.contains(pid) {
            return NotifAction::Errno(libc::EACCES);
        }
    }

    // Special case: the caller's own /proc/<pid>/root -> "/"
    if path == format!("{}/root", own_proc) {
        return write_target(b"/");
    }

    // Special case: /proc/<pid>/cwd is a magic link to the task's real cwd,
    // which the supervisor no longer moves. Answer from what it tracks, and
    // never fall back to the host path the link actually points at.
    if let Some((pid, tail)) = proc_cwd_link_pid(&path) {
        if tail.is_empty() {
            let cwd = ctx
                .processes
                .virtual_cwd(pid)
                .or_else(|| {
                    std::fs::read_link(format!("/proc/{}/cwd", pid))
                        .ok()
                        .and_then(|host| ctx.host_to_virtual(&host))
                })
                .unwrap_or_else(|| PathBuf::from("/"));
            return write_target(cwd.to_string_lossy().as_bytes());
        }
    }

    // Special case: /proc/<pid>/fd/N is a magic link, so what the kernel
    // returns is a real host path it synthesized rather than link text that
    // the generic tail below could pass through untouched.
    if let Some((pid, fd)) = proc_fd_link(&path) {
        let link = format!("/proc/{}/fd/{}", pid, fd);
        let target = match std::fs::read_link(&link) {
            Ok(t) => t,
            Err(_) => return NotifAction::Errno(libc::EBADF),
        };
        // pipe:[…], socket:[…], anon_inode:… — the kernel's own synthetic
        // names for fds with no path. Nothing to map, nothing to hide.
        if !target.is_absolute() {
            return write_target(target.to_string_lossy().as_bytes());
        }
        let named = match ctx.host_to_virtual(&target) {
            Some(virtual_target) => virtual_target.to_string_lossy().into_owned(),
            None => unnameable_fd_name(&link),
        };
        return write_target(named.as_bytes());
    }

    // Special case: /proc/<pid>/exe -> return the virtual path recorded during exec
    // (needed because memfd-backed binaries would show "/memfd:sandlock-exec" otherwise).
    if path == format!("{}/exe", own_proc) {
        let cs = chroot_state.lock().await;
        if let Some(ref exe) = cs.chroot_exe {
            let s = exe.to_string_lossy();
            return write_target(s.as_bytes());
        }
        drop(cs);
        // Fallback: strip chroot prefix from /proc/{pid}/exe
        if let Ok(real_exe) = std::fs::read_link(format!("/proc/{}/exe", notif.pid)) {
            let virtual_exe = ctx.host_to_virtual(&real_exe).unwrap_or(real_exe);
            let s = virtual_exe.to_string_lossy();
            return write_target(s.as_bytes());
        }
        return NotifAction::Continue;
    }

    // readlink must read the link itself, never what it points at, which is
    // exactly what the no-follow resolver gives.
    let (host_path, _) = match resolve_chroot_path_nofollow(notif, dirfd, &path, ctx) {
        Some(r) => r,
        None => return NotifAction::Errno(libc::EACCES),
    };
    if ctx.sysfs.hides_host_path(&host_path, false) {
        return NotifAction::Errno(libc::ENOENT);
    }

    // COW
    {
        #[cfg(feature = "cow")]
        let cs = cow_state.lock().await;
        #[cfg(feature = "cow")]
        if let Some(cow) = cs.branch.as_ref() {
            let host_str = host_path.to_string_lossy();
            if cow.matches(&host_str) {
                let target = match cow.handle_readlink(&host_str) {
                    Ok(t) => t,
                    Err(e) => return NotifAction::Errno(e),
                };
                drop(cs);
                return write_target(target.as_bytes());
            }
        }
    }

    let target = match std::fs::read_link(&host_path) {
        Ok(t) => t,
        Err(_) => return NotifAction::Errno(libc::ENOENT),
    };

    // Strip chroot/mount prefix from absolute targets
    let display = if target.is_absolute() {
        ctx.host_to_virtual(&target).unwrap_or(target)
    } else {
        target
    };
    write_target(display.to_string_lossy().as_bytes())
}

// ============================================================
// xattr handler
// ============================================================

/// The four path-based xattr operations. Each maps onto a pair of libc
/// syscalls (follow / no-follow) that differ only in their `l` prefix.
#[derive(Clone, Copy)]
enum XattrOp {
    /// `getxattr(path, name, value, size)` — copy a value out to the child.
    Get,
    /// `setxattr(path, name, value, size, flags)` — copy a value in.
    Set,
    /// `listxattr(path, list, size)` — copy the name list out.
    List,
    /// `removexattr(path, name)`.
    Remove,
}

/// Classify a syscall as a path-based xattr op plus whether it follows the
/// final symlink. Returns `None` for anything else.
fn classify_xattr(nr: i64) -> Option<(XattrOp, bool)> {
    Some(match nr {
        libc::SYS_getxattr => (XattrOp::Get, true),
        libc::SYS_lgetxattr => (XattrOp::Get, false),
        libc::SYS_setxattr => (XattrOp::Set, true),
        libc::SYS_lsetxattr => (XattrOp::Set, false),
        libc::SYS_listxattr => (XattrOp::List, true),
        libc::SYS_llistxattr => (XattrOp::List, false),
        libc::SYS_removexattr => (XattrOp::Remove, true),
        libc::SYS_lremovexattr => (XattrOp::Remove, false),
        _ => return None,
    })
}

/// Kernel ceiling for an xattr value (`XATTR_SIZE_MAX`) and name list
/// (`XATTR_LIST_MAX`). The supervisor never needs a larger buffer, so
/// clamping the child's requested size here both bounds our allocation and
/// can never cause a spurious `ERANGE` (a real result never exceeds it).
const XATTR_MAX: usize = 65536;

/// Shared read path for `getxattr`/`listxattr`: run the syscall on the
/// rewritten host path into a supervisor buffer, then copy the result back
/// into the child's buffer. `name` is `Some` for getxattr, `None` for
/// listxattr. `buf_idx`/`size_idx` are the child arg positions of the output
/// buffer pointer and its capacity.
fn xattr_read(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    c_path: &CString,
    name: Option<&CString>,
    follow: bool,
    buf_idx: usize,
    size_idx: usize,
) -> NotifAction {
    let buf_addr = notif.data.args[buf_idx];
    let size = (notif.data.args[size_idx] as usize).min(XATTR_MAX);
    let mut buf = vec![0u8; size];
    // size == 0 is a probe for the needed length — pass NULL so the kernel
    // just reports the size without touching a buffer.
    let buf_ptr = if size == 0 {
        std::ptr::null_mut()
    } else {
        buf.as_mut_ptr() as *mut libc::c_void
    };
    // getxattr takes a name (4 args), listxattr does not (3 args).
    let ret = unsafe {
        match name {
            Some(n) if follow => libc::syscall(
                libc::SYS_getxattr,
                c_path.as_ptr(),
                n.as_ptr(),
                buf_ptr,
                size,
            ),
            Some(n) => libc::syscall(
                libc::SYS_lgetxattr,
                c_path.as_ptr(),
                n.as_ptr(),
                buf_ptr,
                size,
            ),
            None if follow => libc::syscall(libc::SYS_listxattr, c_path.as_ptr(), buf_ptr, size),
            None => libc::syscall(libc::SYS_llistxattr, c_path.as_ptr(), buf_ptr, size),
        }
    };
    if ret < 0 {
        return NotifAction::Errno(last_errno(libc::ENODATA));
    }
    // size == 0 returns the needed length without writing anything back.
    if size > 0 && ret as usize > 0 {
        let written = write_child_mem(
            notif_fd,
            notif.id,
            notif.pid,
            buf_addr,
            &buf[..ret as usize],
        );
        if written.is_err() {
            return NotifAction::Errno(libc::EFAULT);
        }
    }
    NotifAction::ReturnValue(ret)
}

/// Mediate the path-based xattr syscalls. Without this, a `getxattr` on a
/// path under an `fs_mount`/chroot resolves against the empty real mount
/// point and returns `ENOENT`, even though `statx` on the same path is
/// rewritten correctly (issue #84).
pub(crate) async fn handle_chroot_xattr(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let (op, follow) = match classify_xattr(notif.data.nr as i64) {
        Some(x) => x,
        None => return NotifAction::Continue,
    };

    // The path is always arg 0; xattr syscalls have no dirfd, so relative
    // paths resolve against the child's cwd (AT_FDCWD).
    let path = match read_path(notif, notif.data.args[0], notif_fd) {
        Some(p) if !p.is_empty() => p,
        _ => return NotifAction::Continue,
    };
    let (host_path, vp) = match if follow {
        resolve_chroot_path_existing(notif, libc::AT_FDCWD as i64, &path, ctx)
    } else {
        resolve_chroot_path_nofollow(notif, libc::AT_FDCWD as i64, &path, ctx)
    } {
        Some(r) => r,
        None => return NotifAction::Errno(libc::ENOENT),
    };

    let writing = matches!(op, XattrOp::Set | XattrOp::Remove);
    let allowed = if writing {
        ctx.can_write(&vp)
    } else {
        ctx.can_read(&vp)
    };
    if !allowed {
        return NotifAction::Errno(libc::EACCES);
    }
    if ctx.sysfs.hides_host_path(&host_path, follow) {
        return NotifAction::Errno(libc::ENOENT);
    }

    let real_path = match cow_resolve(cow_state, &host_path).await {
        Ok(p) => p,
        Err(a) => return a,
    };
    let c_path = match path_cstr(&real_path, libc::ENOENT) {
        Ok(c) => c,
        Err(a) => return a,
    };

    // Read the attribute name (arg 1) for the ops that carry one.
    let read_name = || -> Result<CString, NotifAction> {
        let n = read_path(notif, notif.data.args[1], notif_fd)
            .ok_or(NotifAction::Errno(libc::EFAULT))?;
        CString::new(n).map_err(|_| NotifAction::Errno(libc::EINVAL))
    };

    match op {
        XattrOp::Get => {
            let name = match read_name() {
                Ok(n) => n,
                Err(a) => return a,
            };
            xattr_read(notif, notif_fd, &c_path, Some(&name), follow, 2, 3)
        }
        XattrOp::List => xattr_read(notif, notif_fd, &c_path, None, follow, 1, 2),
        XattrOp::Set => {
            let name = match read_name() {
                Ok(n) => n,
                Err(a) => return a,
            };
            let size = notif.data.args[3] as usize;
            let flags = notif.data.args[4] as i32;
            // The kernel refuses an oversized value before copying any of
            // it, and a value it cannot copy in full is EFAULT. Reading the
            // child's size unchecked would allocate whatever it asked for.
            if size > XATTR_MAX {
                return NotifAction::Errno(libc::E2BIG);
            }
            let value =
                match read_child_mem(notif_fd, notif.id, notif.pid, notif.data.args[2], size) {
                    Ok(v) if v.len() == size => v,
                    _ => return NotifAction::Errno(libc::EFAULT),
                };
            let nr = if follow {
                libc::SYS_setxattr
            } else {
                libc::SYS_lsetxattr
            };
            let ret = unsafe {
                libc::syscall(
                    nr,
                    c_path.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr() as *const libc::c_void,
                    size,
                    flags,
                )
            };
            if ret < 0 {
                NotifAction::Errno(last_errno(libc::EIO))
            } else {
                NotifAction::ReturnValue(0)
            }
        }
        XattrOp::Remove => {
            let name = match read_name() {
                Ok(n) => n,
                Err(a) => return a,
            };
            let nr = if follow {
                libc::SYS_removexattr
            } else {
                libc::SYS_lremovexattr
            };
            let ret = unsafe { libc::syscall(nr, c_path.as_ptr(), name.as_ptr()) };
            if ret < 0 {
                NotifAction::Errno(last_errno(libc::EIO))
            } else {
                NotifAction::ReturnValue(0)
            }
        }
    }
}

// ============================================================
// getdents handler
// ============================================================

pub(crate) async fn handle_chroot_getdents(
    _notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    _cow_state: &Arc<Mutex<CowState>>,
    _notif_fd: RawFd,
    _ctx: &ChrootCtx<'_>,
) -> NotifAction {
    // The child's fd already points to the real host directory (injected
    // by the chroot openat handler).  Let the kernel handle getdents
    // directly — it returns the correct entries from the host path.
    // No filtering or caching needed; denied paths are enforced at open
    // time, not at directory listing time.
    NotifAction::Continue
}

// ============================================================
// chdir handler
// ============================================================

pub(crate) async fn handle_chroot_chdir(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    _cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let path = match read_path(notif, notif.data.args[0], notif_fd) {
        Some(p) => p,
        None => return NotifAction::Errno(libc::EFAULT),
    };

    let full_path = match build_virtual_path(notif, libc::AT_FDCWD as i64, &path, ctx) {
        Some(p) => p,
        None => return NotifAction::Errno(libc::EACCES),
    };

    // Resolve on-behalf: this is what decides whether the directory exists,
    // is reachable inside the root, and is a directory at all, and it gives
    // the errno the child gets when it is not.
    let confined = confine(&full_path);
    let (chdir_root, chdir_path) = if let Some((mt, sub)) = ctx.mount_target(&confined) {
        (mt.to_path_buf(), sub)
    } else {
        (ctx.root.to_path_buf(), full_path.clone())
    };
    let src_fd = match openat2_in_root(
        &chdir_root,
        &chdir_path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(errno) => return NotifAction::Errno(errno),
    };
    // Record where the kernel actually landed, not what the child asked for:
    // symlinks and .. are already collapsed in the resolved fd.
    let resolved = std::fs::read_link(format!("/proc/self/fd/{}", src_fd)).ok();
    unsafe { libc::close(src_fd) };
    let virtual_cwd = resolved
        .as_deref()
        .and_then(|host| ctx.host_to_virtual(host))
        .unwrap_or(confined);

    // The child's own cwd never moves. chdir cannot be run on-behalf (only
    // the kernel can update the calling task's fs_struct) and the argument
    // registers are not writable from seccomp-notify, so the handler used to
    // rewrite the child's path buffer in place to /proc/self/fd/N and let the
    // kernel run that. It could not: 16 bytes do not fit the buffer behind a
    // path as short as "/tmp" or "/", which is issue #178. Tracking the cwd
    // here instead serves every spelling, and it drops both a TOCTOU window
    // (the kernel re-read the path we wrote) and a force-write through
    // /proc/<pid>/mem that permanently corrupted a .rodata path literal.
    set_virtual_cwd(notif, ctx, virtual_cwd);
    NotifAction::ReturnValue(0)
}

// ============================================================
// fchdir handler
// ============================================================

/// Observe an fchdir so the tracked cwd cannot go stale.
///
/// The child's real cwd does move here, since the fd is already open and the
/// kernel needs no path from us. But the supervisor's notion is what resolves
/// every later relative path, so it has to follow along.
pub(crate) async fn handle_chroot_fchdir(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    _cow_state: &Arc<Mutex<CowState>>,
    _notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let fd = notif.data.args[0] as i32;
    let target = std::fs::read_link(format!("/proc/{}/fd/{}", notif.pid, fd)).ok();
    // Only follow a target that is really a directory: anything else fails
    // the kernel's fchdir, and recording it would desync the tracked cwd.
    if let Some(host) = target.filter(|t| t.is_dir()) {
        if let Some(virtual_cwd) = ctx.host_to_virtual(&host) {
            set_virtual_cwd(notif, ctx, virtual_cwd);
        }
    }
    NotifAction::Continue
}

// ============================================================
// getcwd handler
// ============================================================

pub(crate) async fn handle_chroot_getcwd(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    _cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let buf_addr = notif.data.args[0];
    let buf_size = (notif.data.args[1] & 0xFFFFFFFF) as usize;

    let virtual_cwd = virtual_cwd_of(notif, ctx).unwrap_or_else(|| PathBuf::from("/"));
    let cwd_str = virtual_cwd.to_string_lossy();
    let cwd_bytes = cwd_str.as_bytes();

    if cwd_bytes.len() + 1 > buf_size {
        return NotifAction::Errno(libc::ERANGE);
    }

    let mut write_buf = cwd_bytes.to_vec();
    write_buf.push(0);

    if write_child_mem(notif_fd, notif.id, notif.pid, buf_addr, &write_buf).is_err() {
        return NotifAction::Continue;
    }
    NotifAction::ReturnValue(write_buf.len() as i64)
}

// ============================================================
// statfs handler
// ============================================================

pub(crate) async fn handle_chroot_statfs(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    _cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let path_ptr = notif.data.args[0];
    let statfsbuf_addr = notif.data.args[1];
    let path = match read_path(notif, path_ptr, notif_fd) {
        Some(p) => p,
        None => return NotifAction::Continue,
    };

    let (host_path, _) =
        match resolve_chroot_path_existing(notif, libc::AT_FDCWD as i64, &path, ctx) {
            Some(r) => r,
            None => return NotifAction::Errno(libc::ENOENT),
        };

    let c_path = match path_cstr(&host_path, libc::ENOENT) {
        Ok(c) => c,
        Err(a) => return a,
    };
    let mut statfs_buf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut statfs_buf) } < 0 {
        return NotifAction::Errno(last_errno(libc::ENOENT));
    }

    let buf_bytes = unsafe {
        std::slice::from_raw_parts(
            &statfs_buf as *const libc::statfs as *const u8,
            std::mem::size_of::<libc::statfs>(),
        )
    };
    if write_child_mem(notif_fd, notif.id, notif.pid, statfsbuf_addr, buf_bytes).is_err() {
        return NotifAction::Continue;
    }
    NotifAction::ReturnValue(0)
}

// ============================================================
// utimensat handler
// ============================================================

pub(crate) async fn handle_chroot_utimensat(
    notif: &SeccompNotif,
    _chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let dirfd = notif.data.args[0] as i64;
    let path_ptr = notif.data.args[1];
    let times_ptr = notif.data.args[2];
    let flags = notif.data.args[3] as i32;

    if path_ptr == 0 {
        return NotifAction::Continue;
    }

    let path = match read_path(notif, path_ptr, notif_fd) {
        Some(p) => p,
        None => return NotifAction::Continue,
    };

    let resolved = if (flags & libc::AT_SYMLINK_NOFOLLOW) != 0 {
        resolve_chroot_path_nofollow(notif, dirfd, &path, ctx)
    } else {
        resolve_chroot_path(notif, dirfd, &path, ctx)
    };
    let (host_path, vp) = match resolved {
        Some(r) => r,
        None => return NotifAction::Errno(libc::EACCES),
    };
    if !ctx.can_write(&vp) {
        return NotifAction::Errno(libc::EACCES);
    }

    let real_path = match cow_resolve(cow_state, &host_path).await {
        Ok(p) => p,
        Err(a) => return a,
    };

    // Read times from child memory (2 x struct timespec = 32 bytes on x86_64)
    let times = if times_ptr != 0 {
        match read_child_mem(notif_fd, notif.id, notif.pid, times_ptr, 32) {
            Ok(data) => {
                let mut ts: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(data.as_ptr(), &mut ts as *mut _ as *mut u8, 32);
                }
                Some(ts)
            }
            Err(_) => return NotifAction::Errno(libc::EFAULT),
        }
    } else {
        None
    };

    let c_path = match path_cstr(&real_path, libc::ENOENT) {
        Ok(c) => c,
        Err(a) => return a,
    };
    let times_raw = times
        .as_ref()
        .map(|t| t.as_ptr())
        .unwrap_or(std::ptr::null());
    if unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times_raw, flags) } < 0 {
        return NotifAction::Errno(last_errno(libc::EIO));
    }
    NotifAction::ReturnValue(0)
}

// ============================================================
// Legacy (non-*at) syscall handlers for musl compatibility
// ============================================================
//
// musl libc uses the older stat/open/access/readlink syscalls instead
// of the *at variants.  These wrappers translate the argument layout
// and delegate to the existing *at handlers.

/// Build a synthetic SeccompNotif with modified args, preserving all other fields.
fn notif_with_args(notif: &SeccompNotif, args: [u64; 6]) -> SeccompNotif {
    let mut copy = *notif;
    copy.data.args = args;
    copy
}

/// SYS_open(path, flags, mode) → handle_chroot_open via openat(AT_FDCWD, path, flags, mode)
pub(crate) async fn handle_chroot_legacy_open(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    // open(path, flags, mode) needs no reshaping: decode_open_args reads the
    // legacy layout from the syscall number and supplies the implied AT_FDCWD.
    handle_chroot_open(notif, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_stat(path, statbuf) → handle_chroot_stat via newfstatat(AT_FDCWD, path, statbuf, 0)
pub(crate) async fn handle_chroot_legacy_stat(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            notif.data.args[1], // statbuf
            0,                  // flags = 0 (follow symlinks)
            0,
            0,
        ],
    );
    handle_chroot_stat(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_lstat(path, statbuf) → handle_chroot_stat via newfstatat(AT_FDCWD, path, statbuf, AT_SYMLINK_NOFOLLOW)
pub(crate) async fn handle_chroot_legacy_lstat(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            notif.data.args[1], // statbuf
            libc::AT_SYMLINK_NOFOLLOW as u64,
            0,
            0,
        ],
    );
    handle_chroot_stat(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_access(path, mode) → handle_chroot_stat via faccessat(AT_FDCWD, path, mode, 0)
pub(crate) async fn handle_chroot_legacy_access(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    // Synthesize as faccessat — reuse SYS_faccessat nr so the handler
    // recognises it as an access check.
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            0,                  // statbuf (unused for faccessat path)
            0,                  // flags
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_faccessat as i32;
    handle_chroot_stat(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_readlink(path, buf, bufsiz) → handle_chroot_readlink via readlinkat(AT_FDCWD, path, buf, bufsiz)
pub(crate) async fn handle_chroot_legacy_readlink(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            notif.data.args[1], // buf
            notif.data.args[2], // bufsiz
            0,
            0,
        ],
    );
    handle_chroot_readlink(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_unlink(path) → handle_chroot_write via unlinkat(AT_FDCWD, path, 0)
pub(crate) async fn handle_chroot_legacy_unlink(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            0,                  // flags
            0,
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_unlinkat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_rmdir(path) → handle_chroot_write via unlinkat(AT_FDCWD, path, AT_REMOVEDIR)
pub(crate) async fn handle_chroot_legacy_rmdir(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            libc::AT_REMOVEDIR as u64,
            0,
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_unlinkat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_mkdir(path, mode) → handle_chroot_write via mkdirat(AT_FDCWD, path, mode)
pub(crate) async fn handle_chroot_legacy_mkdir(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            notif.data.args[1], // mode
            0,
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_mkdirat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_rename(oldpath, newpath) → handle_chroot_write via renameat2(AT_FDCWD, old, AT_FDCWD, new, 0)
pub(crate) async fn handle_chroot_legacy_rename(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // oldpath
            libc::AT_FDCWD as u64,
            notif.data.args[1], // newpath
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_renameat2 as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_symlink(target, linkpath) → handle_chroot_write via symlinkat(target, AT_FDCWD, linkpath)
pub(crate) async fn handle_chroot_legacy_symlink(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            notif.data.args[0], // target
            libc::AT_FDCWD as u64,
            notif.data.args[1], // linkpath
            0,
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_symlinkat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_link(oldpath, newpath) → handle_chroot_write via linkat(AT_FDCWD, old, AT_FDCWD, new, 0)
pub(crate) async fn handle_chroot_legacy_link(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // oldpath
            libc::AT_FDCWD as u64,
            notif.data.args[1], // newpath
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_linkat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_chmod(path, mode) → handle_chroot_write via fchmodat(AT_FDCWD, path, mode)
pub(crate) async fn handle_chroot_legacy_chmod(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
) -> NotifAction {
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            notif.data.args[1], // mode
            0,
            0,
            0,
        ],
    );
    synth.data.nr = libc::SYS_fchmodat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

/// SYS_chown/lchown(path, uid, gid) → handle_chroot_write via fchownat(AT_FDCWD, path, uid, gid, flags)
pub(crate) async fn handle_chroot_legacy_chown(
    notif: &SeccompNotif,
    chroot_state: &Arc<Mutex<ChrootState>>,
    cow_state: &Arc<Mutex<CowState>>,
    notif_fd: RawFd,
    ctx: &ChrootCtx<'_>,
    nofollow: bool,
) -> NotifAction {
    let flags = if nofollow {
        libc::AT_SYMLINK_NOFOLLOW as u64
    } else {
        0
    };
    let mut synth = notif_with_args(
        notif,
        [
            libc::AT_FDCWD as u64,
            notif.data.args[0], // path
            notif.data.args[1], // uid
            notif.data.args[2], // gid
            flags,
            0,
        ],
    );
    synth.data.nr = libc::SYS_fchownat as i32;
    handle_chroot_write(&synth, chroot_state, cow_state, notif_fd, ctx).await
}

#[cfg(test)]
mod self_rewrite_tests {
    use super::canon_proc_self;

    #[test]
    fn rewrites_self_and_thread_self_to_pid() {
        assert_eq!(canon_proc_self("/proc/self", 42), "/proc/42");
        assert_eq!(canon_proc_self("/proc/self/status", 42), "/proc/42/status");
        assert_eq!(canon_proc_self("/proc/self/fd/3", 42), "/proc/42/fd/3");
        assert_eq!(canon_proc_self("/proc/thread-self", 42), "/proc/42");
        assert_eq!(
            canon_proc_self("/proc/thread-self/maps", 42),
            "/proc/42/maps"
        );
    }

    #[test]
    fn leaves_other_paths_untouched() {
        // Numeric PIDs, non-self /proc paths, and "selfish" lookalikes must not
        // be rewritten.
        assert_eq!(canon_proc_self("/proc/7/status", 42), "/proc/7/status");
        assert_eq!(canon_proc_self("/proc/cpuinfo", 42), "/proc/cpuinfo");
        assert_eq!(canon_proc_self("/proc/selfish", 42), "/proc/selfish");
        assert_eq!(canon_proc_self("/etc/passwd", 42), "/etc/passwd");
    }
}

#[cfg(test)]
mod mount_ro_tests {
    use super::{ChrootCtx, ProcessIndex};
    use crate::grant::Grant;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    fn ctx<'a>(
        mounts: &'a [(PathBuf, PathBuf)],
        mount_ro: &'a [PathBuf],
        writable: &'a [Grant],
        processes: &'a Arc<ProcessIndex>,
    ) -> ChrootCtx<'a> {
        ChrootCtx {
            root: Path::new("/rootfs"),
            readable: &[],
            writable,
            denied: &[],
            mounts,
            mount_ro,
            processes,
            sysfs: Box::leak(Box::default()),
        }
    }

    #[test]
    fn read_only_mount_denies_writes_but_allows_reads() {
        let mounts = vec![(PathBuf::from("/proc"), PathBuf::from("/proc"))];
        let ro = vec![PathBuf::from("/proc")];
        // Even with a writable rootfs ("/" granted), the read-only /proc mount
        // must still deny writes — this is the host-escape guard.
        let writable = vec![Grant::from("/")];
        let processes = Arc::new(ProcessIndex::new());
        let c = ctx(&mounts, &ro, &writable, &processes);
        assert!(c.can_read(Path::new("/proc/version")));
        assert!(!c.can_write(Path::new("/proc/sys/kernel/core_pattern")));
        assert!(!c.can_write(Path::new("/proc/self/oom_score_adj")));
    }

    #[test]
    fn writable_mount_still_allows_writes() {
        let mounts = vec![(PathBuf::from("/data"), PathBuf::from("/host/data"))];
        let ro: Vec<PathBuf> = vec![];
        let writable = vec![Grant::from("/data")];
        let processes = Arc::new(ProcessIndex::new());
        let c = ctx(&mounts, &ro, &writable, &processes);
        assert!(c.can_read(Path::new("/data/file")));
        assert!(c.can_write(Path::new("/data/file")));
    }

    #[test]
    fn chroot_ctx_is_ancestor_of_denied_component_boundaries() {
        let denied = [PathBuf::from("/work/parent/secretdir")];
        let processes = Arc::new(ProcessIndex::new());
        let c = ChrootCtx {
            root: Path::new("/rootfs"),
            readable: &[],
            writable: &[],
            denied: &denied,
            mounts: &[],
            mount_ro: &[],
            processes: &processes,
            sysfs: Box::leak(Box::default()),
        };
        assert!(c.is_ancestor_of_denied(Path::new("/work/parent")));
        assert!(c.is_ancestor_of_denied(Path::new("/work/parent/secretdir")));
        assert!(!c.is_ancestor_of_denied(Path::new("/work/par")));
        assert!(!c.is_ancestor_of_denied(Path::new("/work/parent/secretdir/s.txt")));
        assert!(!c.is_ancestor_of_denied(Path::new("")));
    }

    #[test]
    fn canon_proc_cwd_falls_back_to_host_to_virtual_when_untracked() {
        let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        let mounts = vec![(PathBuf::from("/virtual_cwd"), cwd)];
        let self_pid = std::process::id();
        let processes = Arc::new(ProcessIndex::new());
        let c = ChrootCtx {
            root: Path::new("/nonexistent-rootfs"),
            readable: &[],
            writable: &[],
            denied: &[],
            mounts: &mounts,
            mount_ro: &[],
            processes: &processes,
            sysfs: Box::leak(Box::default()),
        };

        let mapped = super::canon_proc_cwd(&format!("/proc/{}/cwd/parent", self_pid), &c);
        assert_eq!(mapped, "/virtual_cwd/parent");
    }

    #[test]
    fn pin_rename_target_in_chroot_handles_symlink_dotdot_and_symlink_leaf() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = std::fs::canonicalize(tmp.path()).unwrap();
        let mnt_host = tempfile::tempdir().unwrap();
        let mnt_real = std::fs::canonicalize(mnt_host.path()).unwrap();

        std::fs::create_dir_all(rootfs.join("work/parent/secretdir")).unwrap();
        std::fs::create_dir_all(rootfs.join("work/x")).unwrap();
        std::fs::create_dir_all(rootfs.join("work/d")).unwrap();
        std::fs::create_dir_all(mnt_real.join("sub")).unwrap();
        symlink("../x", rootfs.join("work/d/l")).unwrap();
        symlink("/work/parent", rootfs.join("work/d/link_to_parent")).unwrap();
        symlink("/mnt_data/sub", rootfs.join("work/d/link_to_mnt")).unwrap();

        let self_pid = std::process::id();
        let processes = Arc::new(ProcessIndex::new());
        let _ = processes.register(self_pid as i32);
        processes.set_virtual_cwd(self_pid as i32, PathBuf::from("/work"));

        let mounts = vec![(PathBuf::from("/mnt_data"), mnt_real.clone())];
        let writable = vec![Grant::from("/work"), Grant::from("/mnt_data")];
        let denied = vec![PathBuf::from("/work/parent/secretdir")];
        let c = ChrootCtx {
            root: &rootfs,
            readable: &[Grant::from("/")],
            writable: &writable,
            denied: &denied,
            mounts: &mounts,
            mount_ro: &[],
            processes: &processes,
            sysfs: Box::leak(Box::default()),
        };
        use super::{check_chroot_rename_policy, pin_rename_target_in_chroot};
        let mut notif: crate::sys::structs::SeccompNotif = unsafe { std::mem::zeroed() };
        notif.pid = self_pid;

        // 1. Symlink + `..` traversal resolves symlink first -> `/work/parent` -> BLOCKED.
        let t_bypass =
            pin_rename_target_in_chroot(&notif, libc::AT_FDCWD as i64, b"d/l/../parent", &c, None)
                .unwrap();
        assert_eq!(t_bypass.entry_vp, Path::new("/work/parent"));
        assert_eq!(check_chroot_rename_policy(&t_bypass, &c), Err(libc::EACCES));

        // 2. `/proc/self/cwd/parent` resolves to `/work/parent` even when kernel cwd != /work -> BLOCKED.
        let t_magic = pin_rename_target_in_chroot(
            &notif,
            libc::AT_FDCWD as i64,
            b"/proc/self/cwd/parent",
            &c,
            None,
        )
        .unwrap();
        assert_eq!(t_magic.entry_vp, Path::new("/work/parent"));
        assert_eq!(check_chroot_rename_policy(&t_magic, &c), Err(libc::EACCES));

        // 3. Symlink pointing to ancestor directory moves only the link -> ALLOWED.
        let t_sym = pin_rename_target_in_chroot(
            &notif,
            libc::AT_FDCWD as i64,
            b"d/link_to_parent",
            &c,
            None,
        )
        .unwrap();
        assert_eq!(t_sym.entry_vp, Path::new("/work/d/link_to_parent"));
        assert!(check_chroot_rename_policy(&t_sym, &c).is_ok());

        // 4. Symlink crossing into a mount point + `..` steps back to virtual root `/`, not host parent.
        let t_mnt = pin_rename_target_in_chroot(
            &notif,
            libc::AT_FDCWD as i64,
            b"d/link_to_mnt/../../work/ok",
            &c,
            None,
        )
        .unwrap();
        assert_eq!(t_mnt.entry_vp, Path::new("/work/ok"));
    }

    #[cfg(feature = "cow")]
    #[test]
    fn pin_rename_target_in_chroot_cow_respects_whiteout_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(rootfs.join("work/deleted_dir/sub")).unwrap();
        std::fs::write(rootfs.join("work/deleted_dir/sub/f.txt"), "x").unwrap();

        let mut cow =
            crate::cow::seccomp::SeccompCowBranch::create(&rootfs.join("work"), None, 0).unwrap();
        cow.mark_deleted("deleted_dir");

        let self_pid = std::process::id();
        let processes = Arc::new(ProcessIndex::new());
        let _ = processes.register(self_pid as i32);
        processes.set_virtual_cwd(self_pid as i32, PathBuf::from("/work"));

        let writable = vec![Grant::from("/work")];
        let c = ChrootCtx {
            root: &rootfs,
            readable: &[Grant::from("/")],
            writable: &writable,
            denied: &[],
            mounts: &[],
            mount_ro: &[],
            processes: &processes,
            sysfs: Box::leak(Box::default()),
        };
        let mut notif: crate::sys::structs::SeccompNotif = unsafe { std::mem::zeroed() };
        notif.pid = self_pid;

        let res = super::pin_rename_target_in_chroot(
            &notif,
            libc::AT_FDCWD as i64,
            b"/work/deleted_dir/sub/f.txt",
            &c,
            Some(&cow),
        );
        assert!(matches!(res, Err(libc::ENOENT)));
    }
}
