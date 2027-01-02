// Seccomp user notification supervisor — async event loop that receives
// notifications from the kernel, dispatches them to handler functions, and
// sends responses.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;

use crate::arch;
use crate::error::NotifError;
use crate::sys::structs::{
    SeccompNotif, SeccompNotifAddfd, SeccompNotifResp, ENOMEM, SECCOMP_ADDFD_FLAG_SEND,
    SECCOMP_IOCTL_NOTIF_ADDFD, SECCOMP_IOCTL_NOTIF_ID_VALID, SECCOMP_IOCTL_NOTIF_RECV,
    SECCOMP_IOCTL_NOTIF_SEND, SECCOMP_IOCTL_NOTIF_SET_FLAGS, SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP,
    SECCOMP_USER_NOTIF_FLAG_CONTINUE,
};

// ============================================================
// NotifAction — how the supervisor should respond
// ============================================================

/// A one-shot callback invoked with the child-side fd number returned by
/// `SECCOMP_IOCTL_NOTIF_ADDFD` after a successful `InjectFdSendTracked`.
/// Wraps a boxed closure with a manual `Debug` impl so that `NotifAction`
/// can keep deriving `Debug`.  The closure is both `Send` and `Sync` so
/// that `&NotifAction` remains `Send` (required because `NotifAction` is
/// borrowed across `.await` points in the notifier loop).
pub struct OnInjectSuccess(pub Box<dyn FnOnce(i32) + Send + Sync>);

impl std::fmt::Debug for OnInjectSuccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnInjectSuccess(<callback>)")
    }
}

impl OnInjectSuccess {
    pub fn new<F: FnOnce(i32) + Send + Sync + 'static>(f: F) -> Self {
        Self(Box::new(f))
    }
}

/// Work that decides a notification off the supervisor's notification loop.
///
/// A handler returns [`NotifAction::Defer`] when computing the response is
/// slow (a network round-trip, a blocking syscall) and must not stall the
/// loop that gates every other trapped syscall. The child stays blocked in
/// its syscall meanwhile. A deferral resumes where it was returned: when a handler
/// defers, a `Continue` result runs the next handler in the chain and any other
/// result ends it, so a deferred decision still passes every later check.
///
/// The future outlives the borrowed `HandlerCtx`; capture what it needs by
/// value. It need only be `Send`: the supervisor moves it onto a task and
/// never shares it.
pub struct Deferred {
    work: Work,
    patient: bool,
}

enum Work {
    Future(Pin<Box<dyn Future<Output = NotifAction> + Send + 'static>>),
    Native(Box<dyn FnOnce() -> NotifAction + Send + 'static>),
}

// Safety: `NotifAction` must stay `Sync` because handlers keep it in `Sync`
// state. The work is private and only reachable by consuming the `Deferred`, so
// a shared `&Deferred` can never touch it.
unsafe impl Sync for Deferred {}

impl std::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.work {
            Work::Future(_) => f.write_str("Deferred(<future>)"),
            Work::Native(_) => f.write_str("Deferred(<native>)"),
        }
    }
}

impl Deferred {
    pub fn new<F: Future<Output = NotifAction> + Send + 'static>(f: F) -> Self {
        Self {
            work: Work::Future(Box::pin(f)),
            patient: false,
        }
    }

    /// Synchronous work run on a native thread. It cannot be cancelled, so
    /// it is patient: failing the syscall would not stop its side effects.
    pub fn native(work: impl FnOnce() -> NotifAction + Send + 'static) -> Self {
        Self {
            work: Work::Native(Box::new(work)),
            patient: true,
        }
    }

    /// A deferral with no deadline, for a syscall that natively waits as long
    /// as it takes. The future has to end by itself once the child is gone.
    pub(crate) fn patient<F: Future<Output = NotifAction> + Send + 'static>(f: F) -> Self {
        Self {
            work: Work::Future(Box::pin(f)),
            patient: true,
        }
    }

    /// Run outside a supervisor, where native work is not ordered against exec.
    pub async fn run(self) -> NotifAction {
        match self.work {
            Work::Future(future) => future.await,
            Work::Native(work) => super::native::run(None, work).await,
        }
    }

    async fn run_in(self, offload: &Offload) -> NotifAction {
        let gate = offload.gate.clone();
        match self.work {
            Work::Future(future) => gate.scope(future).await,
            Work::Native(work) => {
                // The closure may outlive the supervisor and still use the
                // listener's fd number, which must not be reused meanwhile.
                let listener = Arc::clone(&offload.listener);
                let work = Box::new(move || {
                    let _listener = listener;
                    work()
                });
                super::native::run(Some(gate), work).await
            }
        }
    }

    /// Run within `deadline` unless patient; a deferral never resolves to
    /// another unexecuted action.
    async fn run_until(self, offload: &Offload, deadline: tokio::time::Instant) -> NotifAction {
        let action = if self.patient {
            self.run_in(offload).await
        } else {
            match tokio::time::timeout_at(deadline, self.run_in(offload)).await {
                Ok(action) => action,
                Err(_) => {
                    log::warn!("parked notification exceeded its deadline; failing with EIO");
                    NotifAction::Errno(libc::EIO)
                }
            }
        };
        match action {
            NotifAction::Defer(_) | NotifAction::Prepared(_) => NotifAction::Errno(libc::EIO),
            other => other,
        }
    }
}

/// What one sandbox's parked work shares: the gate ordering its child-memory
/// writes against exec and checkpoint, and the listener its native closures
/// may outlive.
#[derive(Clone)]
struct Offload {
    gate: super::gate::MemGate,
    listener: Arc<OwnedFd>,
}

/// An owned operation whose side effects require callback approval.
pub struct PreparedOperation {
    pub(crate) host: Option<std::net::IpAddr>,
    pub(crate) port: Option<u16>,
    pub(crate) protocol: Option<String>,
    pub(crate) extra_destinations: Vec<(Option<std::net::IpAddr>, Option<u16>)>,
    /// Outside the live rules but approvable: runs only on an allowing verdict.
    pub(crate) held: bool,
    execute: Box<dyn FnOnce() -> NotifAction + Send + Sync>,
}

impl PreparedOperation {
    pub(crate) fn execute(self) -> NotifAction {
        (self.execute)()
    }
}

impl std::fmt::Debug for PreparedOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedOperation")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// How the supervisor should respond to a notification.
#[derive(Debug)]
pub enum NotifAction {
    /// SECCOMP_USER_NOTIF_FLAG_CONTINUE — let the syscall proceed.
    Continue,
    /// Return -1 with the given errno.
    Errno(i32),
    /// Inject a file descriptor into the child, then continue.
    InjectFd { srcfd: RawFd, targetfd: i32 },
    /// Inject a file descriptor using SECCOMP_ADDFD_FLAG_SEND (atomically responds).
    /// The child sees the injected fd as the return value of the syscall.
    /// The `OwnedFd` is closed automatically after the ioctl completes.
    /// `newfd_flags` controls flags on the injected fd (e.g. O_CLOEXEC).
    InjectFdSend { srcfd: OwnedFd, newfd_flags: u32 },
    /// Like `InjectFdSend`, but also invokes `on_success` with the
    /// child-side fd number that `SECCOMP_IOCTL_NOTIF_ADDFD` returned.
    /// Used when the caller needs to track the exact fd number allocated
    /// in the child (e.g. to key per-fd state without TOCTOU).
    InjectFdSendTracked {
        srcfd: OwnedFd,
        newfd_flags: u32,
        on_success: OnInjectSuccess,
    },
    /// Synthetic return value (the child sees this as the syscall result).
    ReturnValue(i64),
    /// Don't respond — used for checkpoint/freeze.
    Hold,
    /// Signal an entire process group. `pgid` must be a real process
    /// group id — passing a bare pid signals whatever unrelated group
    /// happens to carry that number, or nothing at all.
    KillGroup { sig: i32, pgid: i32 },
    /// Signal one process, named by any pid in it. `SIGKILL` here ends
    /// the whole thread group, as it does for any task.
    KillTask { sig: i32, pid: i32 },
    /// Decide off the notification loop. See [`Deferred`].
    Defer(Deferred),
    /// Execute only after the policy callback permits the operation.
    Prepared(PreparedOperation),
}

impl NotifAction {
    pub(crate) fn prepare(
        addr: &[u8],
        socket: RawFd,
        execute: impl FnOnce() -> NotifAction + Send + Sync + 'static,
    ) -> Self {
        use crate::network::materialize::{parse_ip_from_sockaddr, parse_port_from_sockaddr};
        use crate::network::{query_socket_protocol, Protocol};
        Self::Prepared(PreparedOperation {
            host: parse_ip_from_sockaddr(addr),
            port: parse_port_from_sockaddr(addr),
            protocol: query_socket_protocol(socket).map(|p| {
                match p {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                    Protocol::Icmp => "icmp",
                }
                .to_string()
            }),
            extra_destinations: Vec::new(),
            held: false,
            execute: Box::new(execute),
        })
    }

    pub(crate) fn held_if(mut self, held: bool) -> Self {
        if let NotifAction::Prepared(operation) = &mut self {
            operation.held |= held;
        }
        self
    }

    pub fn defer<F: Future<Output = NotifAction> + Send + 'static>(fut: F) -> Self {
        NotifAction::Defer(Deferred::new(fut))
    }

    pub fn native(work: impl FnOnce() -> NotifAction + Send + 'static) -> Self {
        NotifAction::Defer(Deferred::native(work))
    }

    /// Inject `content` into the child as the syscall's returned fd, backed by
    /// a sealed (read-only, fixed-size), `O_CLOEXEC` in-memory file.
    ///
    /// The fd is created, populated, sealed, and owned end to end by sandlock;
    /// the caller never sees or closes it. On allocation failure this collapses
    /// to `Errno(EIO)`, so a handler can return it directly:
    ///
    /// ```no_run
    /// use sandlock_core::seccomp::notif::NotifAction;
    ///
    /// fn secret_file_response(secret: &[u8]) -> NotifAction {
    ///     NotifAction::inject_bytes(secret)
    /// }
    /// # let response = secret_file_response(b"example secret");
    /// ```
    ///
    /// For a *writable* injected fd, build one with
    /// [`content_memfd(content, false)`](content_memfd) and pass it to
    /// [`NotifAction::InjectFdSend`] yourself.
    pub fn inject_bytes(content: &[u8]) -> NotifAction {
        match content_memfd(content, true) {
            Ok(fd) => NotifAction::InjectFdSend {
                srcfd: fd,
                newfd_flags: libc::O_CLOEXEC as u32,
            },
            Err(_) => NotifAction::Errno(libc::EIO),
        }
    }

    /// [`inject_bytes`](Self::inject_bytes) as the answer to an open: the fd
    /// is close-on-exec only when the child's open `flags` asked for it.
    pub(crate) fn inject_bytes_for_open(content: &[u8], flags: u64) -> NotifAction {
        match Self::inject_bytes(content) {
            NotifAction::InjectFdSend { srcfd, .. } => NotifAction::InjectFdSend {
                srcfd,
                newfd_flags: open_newfd_flags(flags),
            },
            other => other,
        }
    }
}

/// The `newfd_flags` for an fd injected as an open's result: `O_CLOEXEC`
/// when the child's open flags carry it, nothing otherwise.
pub(crate) fn open_newfd_flags(flags: u64) -> u32 {
    if flags & libc::O_CLOEXEC as u64 != 0 {
        libc::O_CLOEXEC as u32
    } else {
        0
    }
}

/// Create an anonymous in-memory file ("memfd") populated with `content` and
/// rewound to offset 0, ready to inject as a syscall's returned fd via
/// [`NotifAction::InjectFdSend`].
///
/// When `seal` is true the fd is sealed read-only and fixed-size
/// (`F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK`) so the guest
/// cannot modify or resize the content it is handed. Sealing is best-effort:
/// on a kernel without sealing support the fd is still returned, bounded by
/// the rest of the policy. Pass `false` only when the guest genuinely needs a
/// writable injected fd.
///
/// Most callers want [`NotifAction::inject_bytes`], which wraps this in the
/// common sealed + `O_CLOEXEC` configuration.
pub fn content_memfd(content: &[u8], seal: bool) -> io::Result<OwnedFd> {
    named_content_memfd(content, seal, "sandlock-content")
}

pub(crate) fn named_content_memfd(content: &[u8], seal: bool, name: &str) -> io::Result<OwnedFd> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::io::FromRawFd;

    let flags = if seal {
        (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as u32
    } else {
        libc::MFD_CLOEXEC as u32
    };
    let memfd = crate::sys::syscall::memfd_create(name, flags)?;

    // Write the content and rewind. Borrow the raw fd for File I/O without
    // transferring ownership: `memfd` (the OwnedFd) keeps owning it.
    {
        let raw = memfd.as_raw_fd();
        let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
        let res = file
            .write_all(content)
            .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()));
        std::mem::forget(file); // don't close `raw`; `memfd` still owns it
        res?;
    }

    if seal {
        // Best-effort: ignore failure on kernels lacking sealing support.
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
        unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    }

    Ok(memfd)
}

// ============================================================
// NetworkPolicy — network access policy enum
// ============================================================

/// Ports permitted to an IP or range.
#[derive(Debug, Clone)]
pub enum PortAllow {
    /// Any port permitted to this IP.
    Any,
    /// Only these ports permitted to this IP.
    Specific(HashSet<u16>),
}

/// Global network policy for the sandbox.
#[derive(Debug, Clone)]
pub enum NetworkPolicy {
    /// No IP-level restriction for this protocol. On the on-behalf path this
    /// is only ever reached *with* a destination policy active (e.g. a `*:*` /
    /// `:*` allow-all-ports rule), so here it means "allow any destination."
    /// The empty-`net_allow` deny-all case never reaches this arm: with no
    /// destination policy the connect is returned to the kernel and Landlock's
    /// `CONNECT_TCP` deny-all governs it.
    Unrestricted,
    /// Endpoint-level allowlist: a connection is permitted iff the
    /// destination IP and port match at least one entry below.
    AllowList {
        /// Per-IP port rules. From `--net-allow host:ports` after
        /// hostname resolution, or from `policy_fn` overrides.
        per_ip: HashMap<IpAddr, PortAllow>,
        /// (network, allowed-ports) rules from `--net-allow` IP/CIDR
        /// targets, matched by containment with no DNS. `PortAllow::Any`
        /// permits every port to the range.
        cidrs: Vec<(crate::network::IpCidr, PortAllow)>,
        /// Ports permitted for any IP (from `--net-allow :port` /
        /// `*:port`).
        any_ip_ports: HashSet<u16>,
    },
    /// Default-allow denylist: a connection is permitted unless the
    /// destination IP/port matches a deny rule. From `--net-deny`.
    DenyList {
        /// (network, denied-ports) rules. `PortAllow::Any` denies every
        /// port to the network; `Specific` denies only those ports.
        cidrs: Vec<(crate::network::IpCidr, PortAllow)>,
        /// Ports denied for any IP (the `:port` form).
        any_ip_ports: HashSet<u16>,
        /// Deny everything (the `:*` / `*:*` form). Rare; here for
        /// completeness so the form is not silently a no-op.
        deny_all: bool,
    },
}

impl NetworkPolicy {
    /// True iff no destination can ever match. For an allowlist this means
    /// nothing was granted; for a denylist it means the explicit deny-all
    /// wildcard was used.
    pub fn denies_everything(&self) -> bool {
        match self {
            NetworkPolicy::AllowList {
                per_ip,
                cidrs,
                any_ip_ports,
            } => per_ip.is_empty() && cidrs.is_empty() && any_ip_ports.is_empty(),
            NetworkPolicy::DenyList { deny_all, .. } => *deny_all,
            NetworkPolicy::Unrestricted => false,
        }
    }

    /// True iff a connection to (ip, port) should be permitted.
    pub fn allows(&self, ip: IpAddr, port: u16) -> bool {
        // `::ffff:a.b.c.d` is the same destination as `a.b.c.d` (a
        // dual-stack socket reaches it over IPv4), and CIDR matching is
        // family-exact: match rules against the canonical form so the
        // mapped spelling can't bypass a v4 rule.
        let ip = ip.to_canonical();
        match self {
            NetworkPolicy::Unrestricted => true,
            NetworkPolicy::AllowList {
                per_ip,
                cidrs,
                any_ip_ports,
            } => {
                if any_ip_ports.contains(&port) {
                    return true;
                }
                match per_ip.get(&ip) {
                    Some(PortAllow::Any) => return true,
                    Some(PortAllow::Specific(s)) if s.contains(&port) => return true,
                    _ => {}
                }
                for (net, allowed) in cidrs {
                    if net.contains(ip) {
                        match allowed {
                            PortAllow::Any => return true,
                            PortAllow::Specific(s) => {
                                if s.contains(&port) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                false
            }
            NetworkPolicy::DenyList {
                cidrs,
                any_ip_ports,
                deny_all,
            } => {
                if *deny_all {
                    return false;
                }
                if any_ip_ports.contains(&port) {
                    return false;
                }
                for (net, denied) in cidrs {
                    if net.contains(ip) {
                        match denied {
                            PortAllow::Any => return false,
                            PortAllow::Specific(s) => {
                                if s.contains(&port) {
                                    return false;
                                }
                            }
                        }
                    }
                }
                true
            }
        }
    }
}

pub(crate) fn is_rename_syscall(nr: i64) -> bool {
    nr == libc::SYS_renameat2 || Some(nr) == arch::sys_renameat() || Some(nr) == arch::sys_rename()
}

/// Check if a path-bearing notification targets a denied path.
///
/// For two-path syscalls (linkat), checks both source and destination paths —
/// a denied file must not be linked or overwritten. Rename syscalls bypass
/// this pre-check and are enforced instead on pinned parent directory
/// descriptors via `on_behalf_rename`, chroot rename, or COW rename.
/// Single-path destructive syscalls (truncate, unlinkat) are gated here too:
/// a denied file must not be wiped or deleted.
///
/// Each resolved path is checked both as-is (lexical normalization) and
/// after following symlinks via `canonicalize`.  This prevents bypass via
/// pre-existing symlinks, relative symlinks, or symlink chains that
/// ultimately resolve to a denied path.
pub(crate) fn is_path_denied_for_notif(
    policy_fn_state: &super::state::PolicyFnState,
    notif: &SeccompNotif,
    notif_fd: RawFd,
) -> bool {
    if let Some(path) = resolve_path_for_notif(notif, notif_fd) {
        if is_denied_with_symlink_resolve(policy_fn_state, &path) {
            return true;
        }
    }
    // For two-path syscalls, also check the second (destination) path.
    if let Some(path) = resolve_second_path_for_notif(notif, notif_fd) {
        if is_denied_with_symlink_resolve(policy_fn_state, &path) {
            return true;
        }
    }
    false
}

/// Check a path against denied entries, also resolving symlinks.
///
/// First checks the lexical path, then `canonicalize`s to follow symlinks
/// and checks the real path.  This catches pre-existing symlinks, relative
/// symlinks, and symlink chains that resolve to a denied file.
fn is_denied_with_symlink_resolve(
    policy_fn_state: &super::state::PolicyFnState,
    path: &str,
) -> bool {
    // Check the literal (lexically normalized) path first.
    if policy_fn_state.is_path_denied(path) {
        return true;
    }
    // Follow symlinks and re-check against denied entries.
    if let Ok(real) = std::fs::canonicalize(path) {
        if policy_fn_state.is_path_denied(&real.to_string_lossy()) {
            return true;
        }
        // Identity check: catches a denied file reached via a hardlink or a
        // pre-existing alias, where the resolved path itself is not denied
        // but the file identity is. Best-effort here (path-based precheck);
        // the race-free authority is the fd identity check in the on-behalf
        // open.
        if let Some(id) = super::state::file_id_of_path(&real.to_string_lossy()) {
            if policy_fn_state.is_id_denied(&id) {
                return true;
            }
        }
    }
    false
}

/// Whether a path argument reaches a denied path through the COW branch's
/// merged view, which the host-side check in [`is_path_denied_for_notif`]
/// cannot follow. See [`crate::cow::dispatch::merged_deny_targets`].
#[cfg(feature = "cow")]
async fn merged_path_denied(
    ctx: &Arc<super::ctx::SupervisorCtx>,
    notif: &SeccompNotif,
    notif_fd: RawFd,
) -> bool {
    let targets =
        crate::cow::dispatch::merged_deny_targets(notif, &ctx.cow, &ctx.processes, notif_fd).await;
    if targets.is_empty() {
        return false;
    }
    let pfs = ctx.policy_fn.lock().await;
    targets
        .iter()
        .any(|path| is_denied_with_symlink_resolve(&pfs, path))
}

#[cfg(not(feature = "cow"))]
async fn merged_path_denied(
    _ctx: &Arc<super::ctx::SupervisorCtx>,
    _notif: &SeccompNotif,
    _notif_fd: RawFd,
) -> bool {
    false
}

/// `RESOLVE_NO_MAGICLINKS` — forbid `/proc` magic-link redirection during
/// on-behalf resolution while still following ordinary symlinks the way the
/// child's own open would.
pub(crate) const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_IN_ROOT: u64 = 0x10;

/// Kernel `struct open_how` for `openat2`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn last_errno(fallback: i32) -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(fallback)
}

/// `openat2` relative to `dirfd`. Returns an owned fd or the errno.
pub(crate) fn openat2_at(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<OwnedFd, i32> {
    use std::os::unix::io::FromRawFd;
    let how = OpenHow {
        flags,
        mode,
        resolve,
    };
    let fd = unsafe {
        libc::syscall(
            arch::SYS_OPENAT2,
            dirfd,
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    } as i32;
    if fd < 0 {
        Err(last_errno(libc::ENOENT))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// Capture an `O_PATH` fd to the directory the child's open resolves against,
/// taken from the child's own view so a concurrent `chdir`/dirfd swap cannot
/// move the resolution base after we read it.
pub(crate) fn open_base_dir(pid: u32, dirfd: i64) -> Result<OwnedFd, i32> {
    use std::os::unix::io::FromRawFd;
    if dirfd as i32 == libc::AT_FDCWD {
        let cwd = std::ffi::CString::new(format!("/proc/{}/cwd", pid)).map_err(|_| libc::EINVAL)?;
        let fd = unsafe {
            libc::open(
                cwd.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(last_errno(libc::EACCES));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    } else {
        dup_fd_from_pid(pid, dirfd as i32).map_err(|_| libc::EBADF)
    }
}

/// The descriptor a path names, and what it names beneath it.
///
/// `/proc/<task>/fd/N/name` and `/dev/fd/N/name` are `openat(N, name)` under
/// another spelling, so the caller resolves the pair the way it resolves any
/// other dirfd and path.
///
/// `None` for a bare descriptor or a path that names no descriptor at all.
pub(crate) fn descriptor_path_tail(notif: &SeccompNotif, path: &str) -> Option<(i32, String)> {
    if !path.starts_with("/proc/") && !path.starts_with("/dev/") {
        return None;
    }
    let tid = notif.pid as i32;
    // Only a numeric spelling is matched against the tgid, so read it only then.
    let tgid = match path
        .strip_prefix("/proc/")
        .and_then(|rest| rest.split('/').next())
    {
        Some(task) if !task.is_empty() && task.bytes().all(|b| b.is_ascii_digit()) => {
            tgid_of(notif.pid).unwrap_or(notif.pid) as i32
        }
        _ => tid,
    };
    crate::procfs::own_fd_path_tail(path, tid, tgid)
}

/// Real path of an open fd via its `/proc/self/fd` magic link.
fn realpath_of_fd(fd: RawFd) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd)).ok()
}

/// Decide whether `realpath` may be opened with `flags` under the deny set
/// and the (conservative) grant lists. Returns `Some(errno)` to refuse,
/// `None` to allow. Never over-allows relative to the configured grants: a
/// path outside every grant is refused, so this can only be stricter than
/// Landlock, never looser (an over-deny is a functional gap, an over-allow
/// would be an escape).
fn deny_open_verdict(
    realpath: &std::path::Path,
    flags: u64,
    policy: &NotifPolicy,
    pfs: &super::state::PolicyFnState,
    processes: &super::state::ProcessIndex,
    caller_tid: u32,
) -> Option<i32> {
    let real = realpath.to_string_lossy();
    // A grant or a deny names the caller's own /proc directory as /proc/self,
    // while the pinned path carries its pid.
    let self_forms = processes
        .tgid_of(caller_tid as i32)
        .map(|tgid| crate::procfs::own_proc_self_forms(&real, caller_tid as i32, tgid))
        .unwrap_or_default();
    let spellings = || std::iter::once(real.as_ref()).chain(self_forms.iter().map(String::as_str));
    if spellings().any(|path| pfs.is_path_denied(path)) {
        return Some(libc::EACCES);
    }
    // The /proc handlers judged the string the child wrote. A link elsewhere
    // can lead here, and the supervisor's open would succeed where the
    // child's own would not: on the supervisor's /proc entry above all.
    if crate::procfs::is_hidden_proc_path(&real, processes) {
        return Some(libc::EACCES);
    }
    if crate::procfs::is_opener_sensitive_proc(realpath, flags) {
        return Some(libc::EACCES);
    }
    // A pipe, socket or memfd has no place in the tree for a grant to cover.
    // Landlock lets a task reopen those it holds, so this does too.
    if !realpath.is_absolute() || real.starts_with("/memfd:") {
        return None;
    }
    let is_write = crate::procfs::proc_open_is_write(flags);
    if is_write && crate::sysfs::is_sysfs_path(realpath) {
        return Some(libc::EACCES);
    }
    let grants = || {
        let reads = (!is_write)
            .then_some(policy.chroot_readable.iter())
            .into_iter()
            .flatten();
        policy.chroot_writable.iter().chain(reads)
    };
    let granted = grants().any(|grant| grant.covers(realpath))
        || self_forms.iter().any(|form| {
            grants()
                .filter_map(|grant| grant.path())
                .any(|grant| crate::procfs::own_grant_covers(form, &grant))
        });
    if granted || policy.sysfs.implicitly_granted(realpath) {
        None
    } else {
        Some(libc::EACCES)
    }
}

/// Resolve again, inside the caller's /proc directory, a probe that landed in
/// the supervisor's.
///
/// `/proc/self` names whoever walks the path, and here that is the supervisor,
/// so a link to it would hand the child the supervisor's entry. Nothing else
/// the sandbox can name resolves there, which makes the test exact. `None`
/// means the probe is elsewhere.
pub(crate) fn reprobe_in_callers_proc(
    real: &std::path::Path,
    caller_tid: u32,
    nofollow: bool,
    processes: &super::state::ProcessIndex,
) -> Option<Result<(OwnedFd, std::path::PathBuf), i32>> {
    static OWN_PID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    thread_local! {
        static OWN_TID: u32 = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    }
    let own = format!("/proc/{}", OWN_PID.get_or_init(std::process::id));
    let own_thread = format!("{}/task/{}", own, OWN_TID.with(|tid| *tid));
    let caller_tgid = processes.tgid_of(caller_tid as i32)?;
    let (rest, callers) = match real.strip_prefix(&own_thread) {
        Ok(rest) => (rest, format!("/proc/{}/task/{}", caller_tgid, caller_tid)),
        Err(_) => (
            real.strip_prefix(&own).ok()?,
            format!("/proc/{}", caller_tgid),
        ),
    };
    let callers_real = std::path::Path::new(&callers).join(rest);
    let c_base = std::ffi::CString::new(callers).ok()?;
    let c_rest = match rest.as_os_str().is_empty() {
        true => c".".to_owned(),
        false => std::ffi::CString::new(rest.as_os_str().as_encoded_bytes()).ok()?,
    };
    Some(
        openat2_at(
            libc::AT_FDCWD,
            &c_base,
            (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            0,
            0,
        )
        .and_then(|base| {
            let flags =
                libc::O_PATH | libc::O_CLOEXEC | if nofollow { libc::O_NOFOLLOW } else { 0 };
            openat2_at(
                base.as_raw_fd(),
                &c_rest,
                flags as u64,
                0,
                RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
            )
        })
        .map(|fd| (fd, callers_real)),
    )
}

/// open/openat/openat2 argument layout, normalized across the spellings.
pub(crate) struct OpenArgs {
    pub(crate) dirfd: i64,
    pub(crate) path_ptr: u64,
    pub(crate) flags: u64,
    pub(crate) mode: u64,
    /// `openat2` `resolve` flags (`RESOLVE_*`); 0 for `open`/`openat`.
    pub(crate) resolve: u64,
}

/// Decode the open arguments. `openat2` carries flags/mode/resolve inside a
/// `struct open_how` in child memory, so its decode reads child memory and
/// can fail; `None` means "could not decode" and the caller soft-falls-through
/// (the kernel's own re-read fails the same way).
pub(crate) fn decode_open_args(notif: &SeccompNotif, notif_fd: RawFd) -> Option<OpenArgs> {
    let a = &notif.data.args;
    let nr = notif.data.nr as i64;
    if nr == libc::SYS_openat {
        let (flags, mode) = openat_how(a[2], a[3]);
        Some(OpenArgs {
            dirfd: a[0] as i64,
            path_ptr: a[1],
            flags,
            mode,
            resolve: 0,
        })
    } else if nr == arch::SYS_OPENAT2 {
        // openat2(dirfd, pathname, struct open_how *how, size_t size),
        // open_how = { u64 flags, u64 mode, u64 resolve }.
        let how_ptr = a[2];
        let want = (a[3] as usize).min(std::mem::size_of::<OpenHow>());
        if how_ptr == 0 || want < 16 {
            return None; // need at least flags + mode
        }
        let bytes = read_child_mem(notif_fd, notif.id, notif.pid, how_ptr, want).ok()?;
        if bytes.len() < 16 {
            return None;
        }
        let flags = u64::from_ne_bytes(bytes[0..8].try_into().ok()?);
        let mode = u64::from_ne_bytes(bytes[8..16].try_into().ok()?);
        let resolve = if bytes.len() >= 24 {
            u64::from_ne_bytes(bytes[16..24].try_into().ok()?)
        } else {
            0
        };
        Some(OpenArgs {
            dirfd: a[0] as i64,
            path_ptr: a[1],
            flags,
            mode,
            resolve,
        })
    } else {
        // legacy open(path, flags, mode) — AT_FDCWD implied.
        let (flags, mode) = openat_how(a[1], a[2]);
        Some(OpenArgs {
            dirfd: libc::AT_FDCWD as i64,
            path_ptr: a[0],
            flags,
            mode,
            resolve: 0,
        })
    }
}

/// The `open_how` the kernel builds for an `open`/`openat` caller. Handlers
/// serve opens with `openat2`, which rejects what `openat` silently drops:
/// unknown flag bits, stray flags beside `O_PATH` (glibc adds `O_LARGEFILE`),
/// and a mode without `O_CREAT`/`O_TMPFILE`.
fn openat_how(flags: u64, mode: u64) -> (u64, u64) {
    // libc exposes O_LARGEFILE as zero on some 64-bit targets, unlike the syscall ABI.
    const O_LARGEFILE: u64 = if cfg!(target_arch = "aarch64") {
        0o400000
    } else {
        0o100000
    };
    const VALID_OPEN_FLAGS: u64 = (libc::O_ACCMODE
        | libc::O_CREAT
        | libc::O_EXCL
        | libc::O_NOCTTY
        | libc::O_TRUNC
        | libc::O_APPEND
        | libc::O_NDELAY
        | libc::O_NONBLOCK
        | libc::O_SYNC
        | libc::O_DSYNC
        | libc::O_ASYNC
        | libc::O_DIRECT
        | libc::O_DIRECTORY
        | libc::O_NOFOLLOW
        | libc::O_NOATIME
        | libc::O_CLOEXEC
        | libc::O_PATH
        | libc::O_TMPFILE) as u64
        | O_LARGEFILE;
    const O_PATH_FLAGS: u64 =
        (libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_PATH | libc::O_CLOEXEC) as u64;
    let flags = flags & VALID_OPEN_FLAGS;
    let flags = if flags & libc::O_PATH as u64 != 0 {
        flags & O_PATH_FLAGS
    } else {
        flags
    };
    let creates = flags & libc::O_CREAT as u64 != 0
        || flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64;
    let mode = if creates { mode & 0o7777 } else { 0 };
    (flags, mode)
}

/// An open-family request, decoded once per notification and shared by every
/// handler in the chain. Each handler used to read the string again, which
/// added nothing: a handler is safe by how it answers, not by rereading.
pub(crate) struct OpenRequest {
    pub(crate) args: OpenArgs,
    /// The string the child wrote.
    pub(crate) path: String,
    /// Its lexically normalized absolute spelling in the sandbox's namespace,
    /// or `None` when it walks above the root.
    pub(crate) target: Option<std::path::PathBuf>,
}

impl OpenRequest {
    pub(crate) fn decode(
        notif: &SeccompNotif,
        notif_fd: RawFd,
        policy: &NotifPolicy,
        processes: &super::state::ProcessIndex,
    ) -> Option<Self> {
        let args = decode_open_args(notif, notif_fd)?;
        let path = read_child_cstr(notif_fd, notif.id, notif.pid, args.path_ptr, 4096)?;
        let target = crate::procfs::resolve_to_normalized_absolute(
            notif.pid,
            args.dirfd,
            &path,
            policy.chroot_root.as_deref(),
            &policy.chroot_mounts,
            processes,
        );
        Some(Self { args, path, target })
    }

    pub(crate) fn target_str(&self) -> Option<&str> {
        self.target.as_deref()?.to_str()
    }
}

/// Wrap a freshly opened raw fd into an `InjectFdSend`, honoring the child's
/// `O_CLOEXEC` request. Ownership of `raw_fd` moves into the action.
pub(crate) fn inject_open_result(raw_fd: i32, flags: u64) -> NotifAction {
    use std::os::unix::io::FromRawFd;
    if raw_fd < 0 {
        return NotifAction::Errno(last_errno(libc::EACCES));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    NotifAction::InjectFdSend {
        srcfd: owned,
        newfd_flags: open_newfd_flags(flags),
    }
}

/// Existing-file branch: vet the pinned inode behind `probe`, then reopen it
/// race-free via its `/proc/self/fd` magic link with the child's real access
/// mode (binds to the inode, not the original path).
async fn reopen_existing_on_behalf(
    probe: OwnedFd,
    realpath: std::path::PathBuf,
    flags: u64,
    ctx: &super::ctx::SupervisorCtx,
    pfs: &super::state::PolicyFnState,
    notif: &SeccompNotif,
    notif_fd: RawFd,
) -> NotifAction {
    let policy = &*ctx.policy;
    let processes = &*ctx.processes;
    // File exists. Refuse O_CREAT|O_EXCL the way the kernel would.
    if (flags & libc::O_CREAT as u64) != 0 && (flags & libc::O_EXCL as u64) != 0 {
        return NotifAction::Errno(libc::EEXIST);
    }
    if let Some(errno) = deny_open_verdict(&realpath, flags, policy, pfs, processes, notif.pid) {
        return NotifAction::Errno(errno);
    }
    // Identity check on the pinned file: a denied file reached via a hardlink,
    // a rename to a non-denied name, or a pre-existing alias has a realpath
    // that is not denied, but its handle identity is. Race-free — this is the
    // exact file the child will receive.
    if let Some(id) = super::state::file_id_of_fd(probe.as_raw_fd()) {
        if pfs.is_id_denied(&id) {
            return NotifAction::Errno(libc::EACCES);
        }
    }
    let net_entry = crate::procfs::net::lookup(&crate::procfs::canon_proc_namespace(
        &realpath.to_string_lossy(),
    ));
    if net_entry != crate::procfs::net::NetEntry::Outside {
        return crate::procfs::net_dispatch::serve_entry(net_entry, flags, notif, ctx).await;
    }
    if let Some(action) = crate::sysfs::serve_open(&policy.sysfs, &probe, &realpath, flags) {
        return action;
    }
    // The /proc and /etc handlers judged the string the child wrote; the
    // real file behind a virtual one is reached by any other spelling.
    if let Some(file) = crate::procfs::virtual_file(&realpath.to_string_lossy(), policy) {
        let content =
            crate::procfs::render_virtual_file(file, processes, &ctx.resource, policy).await;
        return NotifAction::inject_bytes_for_open(&content, flags);
    }
    // Resolution-only flags are stripped from the reopen.
    let reopen_flags =
        flags as i32 & !(libc::O_CREAT | libc::O_EXCL | libc::O_PATH | libc::O_NOFOLLOW);
    if blocks_until_a_partner_opens(&probe, reopen_flags) {
        return reopen_fifo_when_partnered(probe, reopen_flags, flags, notif_fd, notif.id);
    }
    match reopen_pinned(&probe, reopen_flags) {
        Ok(fd) => inject_open_result(fd.into_raw_fd(), flags),
        Err(errno) => NotifAction::Errno(errno),
    }
}

/// Open the file behind `pinned` through its `/proc/self/fd` magic link.
fn reopen_pinned(pinned: &OwnedFd, flags: i32) -> Result<OwnedFd, i32> {
    use std::os::unix::io::FromRawFd;
    let path = std::ffi::CString::new(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| libc::EIO)?;
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    if fd < 0 {
        Err(last_errno(libc::EACCES))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// A FIFO opened for one direction without O_NONBLOCK waits for the other end.
fn blocks_until_a_partner_opens(pinned: &OwnedFd, flags: i32) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let is_fifo = unsafe { libc::fstat(pinned.as_raw_fd(), &mut st) } == 0
        && st.st_mode & libc::S_IFMT == libc::S_IFIFO;
    is_fifo && flags & libc::O_NONBLOCK == 0 && flags & libc::O_ACCMODE != libc::O_RDWR
}

/// How often a waiting FIFO open looks for a partner the supervisor cannot
/// see, such as a host process. gVisor's gofer uses the same interval.
const FIFO_PARTNER_CHECK: std::time::Duration = std::time::Duration::from_millis(100);

/// Rung whenever the supervisor opens an end of a FIFO, so a partner waiting
/// in the same process finds it at once instead of at its next check.
static FIFO_END_OPENED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Whether the FIFO behind a nonblocking read end has a writer. Nothing else
/// reports it: poll stays silent until data arrives. `tee` fails with EAGAIN
/// on an empty pipe that has a writer and returns 0 on one that has none, and
/// it consumes nothing from the FIFO.
fn fifo_has_writer(reader: &OwnedFd) -> Result<bool, i32> {
    use std::os::unix::io::FromRawFd;
    static SCRATCH: std::sync::OnceLock<Option<std::sync::Mutex<(OwnedFd, OwnedFd)>>> =
        std::sync::OnceLock::new();
    let scratch = SCRATCH.get_or_init(|| {
        let mut ends = [0; 2];
        (unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } == 0).then(|| unsafe {
            std::sync::Mutex::new((OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])))
        })
    });
    let Some(scratch) = scratch else {
        return Err(libc::EMFILE);
    };
    let scratch = scratch.lock().unwrap_or_else(|e| e.into_inner());
    let copied = unsafe {
        libc::tee(
            reader.as_raw_fd(),
            scratch.1.as_raw_fd(),
            1,
            libc::SPLICE_F_NONBLOCK,
        )
    };
    match copied {
        0 => Ok(false),
        n if n > 0 => {
            let mut byte = [0u8; 1];
            unsafe { libc::read(scratch.0.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
            Ok(true)
        }
        _ => match last_errno(libc::EIO) {
            libc::EAGAIN => Ok(true),
            errno => Err(errno),
        },
    }
}

fn clear_nonblock(fd: &OwnedFd) {
    unsafe {
        let status = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, status & !libc::O_NONBLOCK);
    }
}

/// Open a FIFO for a child that has to wait for the other end, without ever
/// waiting in the kernel. On the supervisor loop that wait would never end:
/// the other end can only be opened by a sandbox process, whose open is a
/// notification the blocked loop never receives (issue #249).
///
/// Waiting, for the child, is its notification going unanswered. The ends are
/// opened nonblocking, which never waits: a reader is opened at once and held
/// until the FIFO has a writer, and a writer is retried until it stops failing
/// with ENXIO. Like gVisor's, this sees a partner only while it is there.
fn reopen_fifo_when_partnered(
    pinned: OwnedFd,
    reopen_flags: i32,
    flags: u64,
    notif_fd: RawFd,
    id: u64,
) -> NotifAction {
    let wants_reader = reopen_flags & libc::O_ACCMODE == libc::O_RDONLY;
    NotifAction::Defer(Deferred::patient(async move {
        let mut held_reader: Option<OwnedFd> = None;
        loop {
            // Registered before the attempt, or an end opened in between is missed.
            let end_opened = FIFO_END_OPENED.notified();
            tokio::pin!(end_opened);
            end_opened.as_mut().enable();

            if wants_reader && held_reader.is_none() {
                match reopen_pinned(&pinned, reopen_flags | libc::O_NONBLOCK) {
                    Ok(fd) => held_reader = Some(fd),
                    Err(errno) => return NotifAction::Errno(errno),
                }
                FIFO_END_OPENED.notify_waiters();
            }
            let partnered = match &held_reader {
                Some(reader) => {
                    fifo_has_writer(reader).map(|has| has.then(|| held_reader.take()).flatten())
                }
                None => match reopen_pinned(&pinned, reopen_flags | libc::O_NONBLOCK) {
                    Ok(writer) => Ok(Some(writer)),
                    Err(libc::ENXIO) => Ok(None),
                    Err(errno) => Err(errno),
                },
            };
            match partnered {
                Ok(Some(fd)) => {
                    clear_nonblock(&fd);
                    FIFO_END_OPENED.notify_waiters();
                    return inject_open_result(fd.into_raw_fd(), flags);
                }
                Ok(None) => {}
                Err(errno) => return NotifAction::Errno(errno),
            }
            // A killed child leaves nobody to answer.
            if id_valid(notif_fd, id).is_err() {
                return NotifAction::Errno(libc::EINTR);
            }
            tokio::select! {
                _ = &mut end_opened => {}
                _ = tokio::time::sleep(FIFO_PARTNER_CHECK) => {}
            }
        }
    }))
}

/// O_CREAT branch: resolve the parent directory race-free, vet the would-be
/// target, then create the leaf inside that pinned parent (the dir inode is
/// fixed, only the leaf name is appended).
fn create_new_on_behalf(
    base: RawFd,
    path: &str,
    flags: u64,
    mode: u64,
    resolve: u64,
    policy: &NotifPolicy,
    pfs: &super::state::PolicyFnState,
    processes: &super::state::ProcessIndex,
    caller_tid: u32,
) -> NotifAction {
    let p = std::path::Path::new(path);
    let file_name = match p.file_name() {
        Some(f) => f,
        None => return NotifAction::Errno(libc::ENOENT),
    };
    let parent = p.parent().unwrap_or(std::path::Path::new("."));
    let parent_str = match parent.to_str() {
        Some("") | None => ".",
        Some(s) => s,
    };
    let c_parent = match std::ffi::CString::new(parent_str) {
        Ok(c) => c,
        Err(_) => return NotifAction::Errno(libc::EINVAL),
    };
    let parent_fd = match openat2_at(
        base,
        &c_parent,
        (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        0,
        RESOLVE_NO_MAGICLINKS | resolve,
    ) {
        Ok(f) => f,
        Err(e) => return NotifAction::Errno(e),
    };
    let parent_real = match realpath_of_fd(parent_fd.as_raw_fd()) {
        Some(p) => p,
        None => return NotifAction::Errno(libc::EACCES),
    };
    if let Some(errno) = deny_open_verdict(
        &parent_real.join(file_name),
        flags,
        policy,
        pfs,
        processes,
        caller_tid,
    ) {
        return NotifAction::Errno(errno);
    }
    let c_name = match std::ffi::CString::new(file_name.as_encoded_bytes()) {
        Ok(c) => c,
        Err(_) => return NotifAction::Errno(libc::EINVAL),
    };
    let create_flags = flags as i32 & !(libc::O_PATH | libc::O_NOFOLLOW);
    let fd = unsafe { libc::openat(parent_fd.as_raw_fd(), c_name.as_ptr(), create_flags, mode) };
    inject_open_result(fd, flags)
}

/// Perform `openat`/`open` on behalf of the child, race-free. Resolves once
/// (pinning the inode), enforces deny + grant on the pinned target, then hands
/// the child an fd to that exact inode via `InjectFdSend`.
///
/// With a deny active every open is taken over, since the kernel cannot
/// re-resolve past the deny. Otherwise only an open that lands on procfs or
/// on a virtualized file is: neither has a Landlock grant to its real inode,
/// so they can only be reached through here, and a `Continue` for anything
/// else is judged by Landlock on the real inode.
async fn on_behalf_open(
    notif: &SeccompNotif,
    open: &OpenRequest,
    ctx: &super::ctx::SupervisorCtx,
    pfs: &super::state::PolicyFnState,
    notif_fd: RawFd,
    has_denied: bool,
) -> NotifAction {
    let policy = &*ctx.policy;
    let processes = &*ctx.processes;
    // No allowlist configured (Landlock is not allowlisting the filesystem):
    // there is no grant to check against, so taking over the open could only
    // wrongly deny. Leave it to the existing precheck/kernel path.
    if policy.chroot_readable.is_empty() && policy.chroot_writable.is_empty() {
        return NotifAction::Continue;
    }

    let OpenArgs {
        dirfd,
        flags,
        mode,
        resolve,
        ..
    } = open.args;
    let path = &open.path;
    let c_path = match std::ffi::CString::new(path.as_str()) {
        Ok(c) => c,
        Err(_) => return NotifAction::Errno(libc::EINVAL),
    };
    // IN_ROOT uses the caller's directory even for an absolute path.
    let base = match path.starts_with('/') && resolve & RESOLVE_IN_ROOT == 0 {
        true => None,
        false => match open_base_dir(notif.pid, dirfd) {
            Ok(b) => Some(b),
            Err(e) => return NotifAction::Errno(e),
        },
    };
    let base_fd = base.as_ref().map_or(libc::AT_FDCWD, |b| b.as_raw_fd());

    let nofollow = flags & libc::O_NOFOLLOW as u64 != 0;
    let follows_links = !nofollow && resolve & (RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS) == 0;

    // /proc/self/fd/N, /dev/stdin and their kin ask for the caller's own fd.
    // The walk below would refuse that magic link, because in this context it
    // is the supervisor's, so the fd is taken from the caller directly. Without
    // a deny the kernel's own reopen is faithful and Landlock judges the fd's
    // target, as it would for a native reopen, so the probe's ELOOP continues.
    let own_fd = (has_denied && follows_links)
        .then(|| {
            let tgid = processes.tgid_of(notif.pid as i32)?;
            crate::procfs::own_fd_request(open.target_str()?, notif.pid as i32, tgid)
        })
        .flatten();
    if let Some(own_fd) = own_fd {
        return match dup_fd_from_pid(notif.pid, own_fd) {
            Ok(dup) => match realpath_of_fd(dup.as_raw_fd()) {
                Some(real) => {
                    reopen_existing_on_behalf(dup, real, flags, ctx, pfs, notif, notif_fd).await
                }
                None => NotifAction::Errno(libc::EACCES),
            },
            Err(_) => NotifAction::Errno(libc::ENOENT),
        };
    }

    // Side-effect-free probe; mirror the child's no-follow intent for the
    // final component and any `openat2` RESOLVE_* flags it requested.
    let probe_flags = (libc::O_PATH | libc::O_CLOEXEC) as u64 | (flags & libc::O_NOFOLLOW as u64);
    match openat2_at(
        base_fd,
        &c_path,
        probe_flags,
        0,
        RESOLVE_NO_MAGICLINKS | resolve,
    ) {
        Ok(probe) => {
            let Some(real) = realpath_of_fd(probe.as_raw_fd()) else {
                return if has_denied {
                    NotifAction::Errno(libc::EACCES)
                } else {
                    NotifAction::Continue
                };
            };
            match reprobe_in_callers_proc(&real, notif.pid, nofollow, processes) {
                Some(Ok((callers, real))) => {
                    reopen_existing_on_behalf(callers, real, flags, ctx, pfs, notif, notif_fd).await
                }
                Some(Err(errno)) => NotifAction::Errno(errno),
                None => {
                    // Whether the target is procfs is only a routing hint: a
                    // procfs mount elsewhere would be left to Landlock, which
                    // grants it nothing.
                    let served_here = has_denied
                        || real.starts_with("/proc")
                        || crate::sysfs::is_sysfs_path(&real)
                        || crate::procfs::virtual_file(&real.to_string_lossy(), policy).is_some();
                    if served_here {
                        reopen_existing_on_behalf(probe, real, flags, ctx, pfs, notif, notif_fd)
                            .await
                    } else {
                        NotifAction::Continue
                    }
                }
            }
        }
        Err(_) if !has_denied => NotifAction::Continue,
        Err(errno) if errno == libc::ENOENT && (flags & libc::O_CREAT as u64) != 0 => {
            create_new_on_behalf(
                base_fd, path, flags, mode, resolve, policy, pfs, processes, notif.pid,
            )
        }
        Err(errno) => NotifAction::Errno(errno),
    }
}

// ============================================================
// Pinned-fd on-behalf rename (non-chroot fs-deny path)
// ============================================================

/// Decoded arguments of a `rename` / `renameat` / `renameat2` notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RenameArgs {
    pub(crate) olddirfd: i64,
    pub(crate) oldpath_ptr: u64,
    pub(crate) newdirfd: i64,
    pub(crate) newpath_ptr: u64,
    pub(crate) flags: libc::c_uint,
}

/// Extract `(olddirfd, oldpath_ptr, newdirfd, newpath_ptr, flags)` from a
/// rename-family notification.
pub(crate) fn decode_rename_args(notif: &SeccompNotif) -> Option<RenameArgs> {
    let nr = notif.data.nr as i64;
    let a = notif.data.args;
    if nr == libc::SYS_renameat2 {
        Some(RenameArgs {
            olddirfd: a[0] as i64,
            oldpath_ptr: a[1],
            newdirfd: a[2] as i64,
            newpath_ptr: a[3],
            flags: (a[4] & 0xffff_ffff) as libc::c_uint,
        })
    } else if Some(nr) == arch::sys_renameat() {
        Some(RenameArgs {
            olddirfd: a[0] as i64,
            oldpath_ptr: a[1],
            newdirfd: a[2] as i64,
            newpath_ptr: a[3],
            flags: 0,
        })
    } else if Some(nr) == arch::sys_rename() {
        Some(RenameArgs {
            olddirfd: libc::AT_FDCWD as i64,
            oldpath_ptr: a[0],
            newdirfd: libc::AT_FDCWD as i64,
            newpath_ptr: a[1],
            flags: 0,
        })
    } else {
        None
    }
}

/// Validate `renameat2` flags upfront.
pub(crate) fn validate_rename_flags(flags: libc::c_uint) -> Result<(), i32> {
    use crate::sys::fs::{RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT};
    if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0 {
        return Err(libc::EINVAL);
    }
    if (flags & RENAME_EXCHANGE != 0) && (flags & (RENAME_NOREPLACE | RENAME_WHITEOUT) != 0) {
        return Err(libc::EINVAL);
    }
    Ok(())
}

/// Read raw NUL-terminated path bytes from tracee memory. Returns `EFAULT` on
/// null/unmapped addresses and `ENAMETOOLONG` when `max_len` bytes contain no NUL.
pub(crate) fn read_child_cstr_bytes(
    notif_fd: RawFd,
    id: u64,
    pid: u32,
    addr: u64,
    max_len: usize,
) -> Result<Vec<u8>, i32> {
    if addr == 0 || max_len == 0 {
        return Err(libc::EFAULT);
    }
    const PAGE_SIZE: u64 = 4096;
    let mut result = Vec::with_capacity(max_len.min(256));
    let mut cur = addr;
    while result.len() < max_len {
        let page_remaining = PAGE_SIZE - (cur % PAGE_SIZE);
        let remaining = max_len - result.len();
        let to_read = page_remaining.min(remaining as u64) as usize;
        let bytes = read_child_mem(notif_fd, id, pid, cur, to_read).map_err(|_| libc::EFAULT)?;
        if let Some(nul) = bytes.iter().position(|&b| b == 0) {
            result.extend_from_slice(&bytes[..nul]);
            return Ok(result);
        }
        result.extend_from_slice(&bytes);
        cur += to_read as u64;
    }
    Err(libc::ENAMETOOLONG)
}

/// Base directory named by an own-process `/proc` or `/dev/fd` magic prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MagicBase {
    ChildCwd,
    HostRoot,
    ChildFd(i32),
}

fn next_prefix_component(slice: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut idx = 0;
    loop {
        while idx < slice.len() && slice[idx] == b'/' {
            idx += 1;
        }
        if idx >= slice.len() {
            return None;
        }
        let end = slice[idx..]
            .iter()
            .position(|&b| b == b'/')
            .map(|rel| idx + rel)
            .unwrap_or(slice.len());
        let comp = &slice[idx..end];
        let rest_start = slice[end..]
            .iter()
            .position(|&b| b != b'/')
            .map(|rel| end + rel)
            .unwrap_or(slice.len());
        let rest = &slice[rest_start..];
        if comp == b"." {
            idx = end;
            continue;
        }
        return Some((comp, rest));
    }
}

fn parse_u32_ascii(b: &[u8]) -> Option<u32> {
    if b.is_empty() || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

fn parse_i32_nonneg_ascii(b: &[u8]) -> Option<i32> {
    if b.is_empty() || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// Rewrite own-task `/proc/{self,thread-self,<tid>,<tgid>}/{cwd,root,fd/N}` and
/// `/dev/{fd/N,stdin,stdout,stderr}` magic prefixes without stripping `..` in the
/// remaining tail.
///
/// Only collapses redundant `/` and `.` segments while matching the magic
/// prefix itself so `d/l/..` or `..` after the magic link is preserved verbatim
/// for kernel resolution.
pub(crate) fn rewrite_own_magic_prefix(
    raw: &[u8],
    tid: u32,
    tgid: u32,
) -> Option<(MagicBase, Vec<u8>)> {
    if !raw.starts_with(b"/") {
        return None;
    }
    let (first, after_first) = next_prefix_component(raw)?;
    if first == b"dev" {
        let (second, after_second) = next_prefix_component(after_first)?;
        return match second {
            b"stdin" => Some((MagicBase::ChildFd(0), after_second.to_vec())),
            b"stdout" => Some((MagicBase::ChildFd(1), after_second.to_vec())),
            b"stderr" => Some((MagicBase::ChildFd(2), after_second.to_vec())),
            b"fd" => {
                let (fd_bytes, tail) = next_prefix_component(after_second)?;
                let fd_num = parse_i32_nonneg_ascii(fd_bytes)?;
                Some((MagicBase::ChildFd(fd_num), tail.to_vec()))
            }
            _ => None,
        };
    }
    if first != b"proc" {
        return None;
    }
    let (task, after_task) = next_prefix_component(after_first)?;
    let is_own = task == b"self"
        || task == b"thread-self"
        || parse_u32_ascii(task).is_some_and(|p| p == tid || p == tgid);
    if !is_own {
        return None;
    }
    let (mut member, mut after_member) = next_prefix_component(after_task)?;
    if member == b"task" {
        let (sub_tid, after_sub) = next_prefix_component(after_member)?;
        if parse_u32_ascii(sub_tid) != Some(tid) {
            return None;
        }
        (member, after_member) = next_prefix_component(after_sub)?;
    }
    match member {
        b"cwd" => Some((MagicBase::ChildCwd, after_member.to_vec())),
        b"root" => Some((MagicBase::HostRoot, after_member.to_vec())),
        b"fd" => {
            let (fd_bytes, tail) = next_prefix_component(after_member)?;
            let fd_num = parse_i32_nonneg_ascii(fd_bytes)?;
            Some((MagicBase::ChildFd(fd_num), tail.to_vec()))
        }
        _ => None,
    }
}

fn open_magic_base(pid: u32, base: &MagicBase) -> Result<OwnedFd, i32> {
    use std::os::unix::io::FromRawFd;
    match base {
        MagicBase::ChildCwd => open_base_dir(pid, libc::AT_FDCWD as i64),
        MagicBase::HostRoot => {
            let root = std::ffi::CString::new("/").unwrap();
            let fd = unsafe {
                libc::open(
                    root.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                Err(last_errno(libc::EACCES))
            } else {
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            }
        }
        MagicBase::ChildFd(target_fd) => dup_fd_from_pid(pid, *target_fd).map_err(|_| libc::ENOENT),
    }
}

/// Pin a rename argument's parent directory via `openat2(..., RESOLVE_NO_MAGICLINKS)`
/// without collapsing `..` beforehand.
pub(crate) fn pin_parent_dir(
    notif: &SeccompNotif,
    dirfd: i64,
    parent_bytes: Option<&[u8]>,
    processes: &super::state::ProcessIndex,
) -> Result<(OwnedFd, std::path::PathBuf), i32> {
    let tid = notif.pid;
    let tgid = processes
        .tgid_of(tid as i32)
        .map(|t| t as u32)
        .unwrap_or_else(|| tgid_of(tid).unwrap_or(tid));

    let (base_fd, rel_bytes): (OwnedFd, Vec<u8>) = match parent_bytes {
        None => (open_base_dir(tid, dirfd)?, b".".to_vec()),
        Some(raw_parent) if raw_parent.starts_with(b"/") => {
            if let Some((magic, tail)) = rewrite_own_magic_prefix(raw_parent, tid, tgid) {
                let rel = if tail.is_empty() { b".".to_vec() } else { tail };
                (open_magic_base(tid, &magic)?, rel)
            } else {
                let base = open_magic_base(tid, &MagicBase::HostRoot)?;
                let stripped = raw_parent
                    .iter()
                    .position(|&b| b != b'/')
                    .map(|idx| &raw_parent[idx..])
                    .unwrap_or(b"");
                let rel = if stripped.is_empty() {
                    b".".to_vec()
                } else {
                    stripped.to_vec()
                };
                (base, rel)
            }
        }
        Some(raw_parent) => (open_base_dir(tid, dirfd)?, raw_parent.to_vec()),
    };

    let c_rel = std::ffi::CString::new(rel_bytes).map_err(|_| libc::EINVAL)?;
    let mut parent_fd = openat2_at(
        base_fd.as_raw_fd(),
        &c_rel,
        (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        0,
        RESOLVE_NO_MAGICLINKS,
    )?;
    let mut parent_real = realpath_of_fd(parent_fd.as_raw_fd()).ok_or(libc::EACCES)?;
    if let Some(reprobed) = reprobe_in_callers_proc(&parent_real, tid, false, processes) {
        let (rfd, rreal) = reprobed?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(rfd.as_raw_fd(), &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        {
            return Err(libc::ENOTDIR);
        }
        parent_fd = rfd;
        parent_real = rreal;
    }
    Ok((parent_fd, parent_real))
}

/// Pinned parent directory + unresolved final leaf name for a rename argument.
pub(crate) struct PinnedRenameTarget {
    pub(crate) parent_fd: OwnedFd,
    pub(crate) pin_fd_path: Option<std::path::PathBuf>,
    pub(crate) leaf_cstr: std::ffi::CString,
    pub(crate) leaf_trimmed: std::ffi::OsString,
    pub(crate) parent_real: std::path::PathBuf,
    pub(crate) entry_real: std::path::PathBuf,
}

fn pin_rename_target(
    notif: &SeccompNotif,
    dirfd: i64,
    raw: &[u8],
    pfs: &super::state::PolicyFnState,
    processes: &super::state::ProcessIndex,
) -> Result<PinnedRenameTarget, i32> {
    use std::os::unix::ffi::OsStrExt;
    if raw.is_empty() {
        return Err(libc::ENOENT);
    }
    let Some((parent_bytes, leaf_bytes, leaf_trimmed_bytes)) =
        crate::sys::fs::split_parent_and_leaf_bytes(raw)
    else {
        if pfs.is_path_denied("/") || pfs.is_ancestor_of_denied("/") {
            return Err(libc::EACCES);
        }
        return Err(libc::EBUSY);
    };

    let (parent_fd, parent_real) = pin_parent_dir(notif, dirfd, parent_bytes, processes)?;
    if leaf_trimmed_bytes == b"." || leaf_trimmed_bytes == b".." {
        let p_str = parent_real.to_string_lossy();
        if pfs.is_path_denied(&p_str) || pfs.is_ancestor_of_denied(&p_str) {
            return Err(libc::EACCES);
        }
        return Err(libc::EBUSY);
    }

    let pin_fd_path = realpath_of_fd(parent_fd.as_raw_fd());
    let leaf_cstr = std::ffi::CString::new(leaf_bytes).map_err(|_| libc::EINVAL)?;
    let leaf_trimmed = std::ffi::OsStr::from_bytes(leaf_trimmed_bytes).to_os_string();
    let entry_real = parent_real.join(&leaf_trimmed);
    Ok(PinnedRenameTarget {
        parent_fd,
        pin_fd_path,
        leaf_cstr,
        leaf_trimmed,
        parent_real,
        entry_real,
    })
}

/// Shared deny + write-grant verdict for direct on-behalf renames and COW renames.
/// Enforces exact path denies, ancestor-of-denied checks, nofollow `FileId`
/// identity checks (catching hardlinks without following a final symlink),
/// hidden `/proc` & `/sys` blocks, and `fs_writable` grants on `parent_real`
/// when a Landlock allowlist is configured.
pub(crate) fn deny_rename_path_and_grant(
    parent_real: &std::path::Path,
    entry_real: &std::path::Path,
    nofollow_id: Option<&super::state::FileId>,
    policy: &NotifPolicy,
    pfs: &super::state::PolicyFnState,
    processes: &super::state::ProcessIndex,
    caller_tid: u32,
    check_write_grant: bool,
) -> Option<i32> {
    let entry_str = entry_real.to_string_lossy();
    let parent_str = parent_real.to_string_lossy();
    let tgid = processes.tgid_of(caller_tid as i32);
    let entry_self_forms = tgid
        .map(|tgid| crate::procfs::own_proc_self_forms(&entry_str, caller_tid as i32, tgid))
        .unwrap_or_default();
    let parent_self_forms = tgid
        .map(|tgid| crate::procfs::own_proc_self_forms(&parent_str, caller_tid as i32, tgid))
        .unwrap_or_default();

    let entry_denied = std::iter::once(entry_str.as_ref())
        .chain(entry_self_forms.iter().map(String::as_str))
        .any(|s| pfs.is_path_denied(s) || pfs.is_ancestor_of_denied(s));
    if entry_denied {
        return Some(libc::EACCES);
    }
    if std::iter::once(parent_str.as_ref())
        .chain(parent_self_forms.iter().map(String::as_str))
        .any(|s| pfs.is_path_denied(s))
    {
        return Some(libc::EACCES);
    }
    if let Some(id) = nofollow_id {
        if pfs.is_id_denied(id) {
            return Some(libc::EACCES);
        }
    }

    if crate::procfs::is_hidden_proc_path(&entry_str, processes)
        || crate::procfs::is_hidden_proc_path(&parent_str, processes)
        || crate::sysfs::is_sysfs_path(entry_real)
        || crate::sysfs::is_sysfs_path(parent_real)
    {
        return Some(libc::EACCES);
    }

    if check_write_grant
        && (!policy.chroot_readable.is_empty() || !policy.chroot_writable.is_empty())
    {
        let granted = policy
            .chroot_writable
            .iter()
            .any(|grant| grant.covers(parent_real))
            || parent_self_forms.iter().any(|form| {
                policy
                    .chroot_writable
                    .iter()
                    .filter_map(|grant| grant.path())
                    .any(|grant| crate::procfs::own_grant_covers(form, &grant))
            });
        if !granted {
            return Some(libc::EACCES);
        }
    }
    None
}

pub(crate) fn deny_rename_verdict(
    target: &PinnedRenameTarget,
    policy: &NotifPolicy,
    pfs: &super::state::PolicyFnState,
    processes: &super::state::ProcessIndex,
    caller_tid: u32,
) -> Option<i32> {
    use std::os::unix::ffi::OsStrExt;
    let id = std::ffi::CString::new(target.leaf_trimmed.as_bytes())
        .ok()
        .and_then(|c| super::state::file_id_at_nofollow(target.parent_fd.as_raw_fd(), &c));
    deny_rename_path_and_grant(
        &target.parent_real,
        &target.entry_real,
        id.as_ref(),
        policy,
        pfs,
        processes,
        caller_tid,
        true,
    )
}

/// Perform `rename` / `renameat` / `renameat2` on behalf of the child using
/// pinned parent fds and unresolved leaf names.
async fn on_behalf_rename(
    notif: &SeccompNotif,
    ctx: &super::ctx::SupervisorCtx,
    pfs: &super::state::PolicyFnState,
    notif_fd: RawFd,
) -> NotifAction {
    let Some(args) = decode_rename_args(notif) else {
        return NotifAction::Continue;
    };
    if let Err(errno) = validate_rename_flags(args.flags) {
        return NotifAction::Errno(errno);
    }
    let old_raw = match read_child_cstr_bytes(
        notif_fd,
        notif.id,
        notif.pid,
        args.oldpath_ptr,
        libc::PATH_MAX as usize,
    ) {
        Ok(b) => b,
        Err(e) => return NotifAction::Errno(e),
    };
    let new_raw = match read_child_cstr_bytes(
        notif_fd,
        notif.id,
        notif.pid,
        args.newpath_ptr,
        libc::PATH_MAX as usize,
    ) {
        Ok(b) => b,
        Err(e) => return NotifAction::Errno(e),
    };

    let policy = &*ctx.policy;
    let processes = &*ctx.processes;
    let old = match pin_rename_target(notif, args.olddirfd, &old_raw, pfs, processes) {
        Ok(t) => t,
        Err(e) => return NotifAction::Errno(e),
    };
    if let Some(errno) = deny_rename_verdict(&old, policy, pfs, processes, notif.pid) {
        return NotifAction::Errno(errno);
    }

    let new = match pin_rename_target(notif, args.newdirfd, &new_raw, pfs, processes) {
        Ok(t) => t,
        Err(e) => return NotifAction::Errno(e),
    };
    if let Some(errno) = deny_rename_verdict(&new, policy, pfs, processes, notif.pid) {
        return NotifAction::Errno(errno);
    }

    if id_valid(notif_fd, notif.id).is_err() {
        return NotifAction::Errno(libc::EINTR);
    }
    if old.pin_fd_path.is_none()
        || old.pin_fd_path != realpath_of_fd(old.parent_fd.as_raw_fd())
        || new.pin_fd_path.is_none()
        || new.pin_fd_path != realpath_of_fd(new.parent_fd.as_raw_fd())
    {
        return NotifAction::Errno(libc::EACCES);
    }

    match crate::sys::fs::renameat2_pinned(
        old.parent_fd.as_raw_fd(),
        &old.leaf_cstr,
        new.parent_fd.as_raw_fd(),
        &new.leaf_cstr,
        args.flags,
    ) {
        Ok(()) => NotifAction::ReturnValue(0),
        Err(errno) => NotifAction::Errno(errno),
    }
}

/// Read the thread-group leader (Tgid) of a thread from `/proc/<tid>/status`.
pub(crate) fn tgid_of(tid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", tid)).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:").and_then(|r| r.trim().parse().ok()))
}

/// Duplicate a file descriptor from an arbitrary process (by PID/TID) into the supervisor.
///
/// `pidfd_getfd` (Linux 5.6+) needs a pidfd for the owning *process*. All threads
/// of a process share one fd table, so the process's pidfd dups any thread's fd:
/// `pidfd_open(pid, 0)` gives it directly when `pid` is a thread-group leader,
/// otherwise we resolve the leader via `Tgid` in `/proc/<pid>/status` and open
/// that. The triggering thread is frozen on the seccomp notification, so its
/// Tgid cannot race with pid reuse. Works on any kernel with `pidfd_getfd`.
pub(crate) fn dup_fd_from_pid(pid: u32, target_fd: i32) -> io::Result<OwnedFd> {
    use crate::sys::syscall::{pidfd_getfd, pidfd_open};
    let pidfd = pidfd_open(pid, 0).or_else(|e| match tgid_of(pid) {
        Some(tgid) if tgid != pid => pidfd_open(tgid, 0),
        _ => Err(e),
    })?;
    pidfd_getfd(&pidfd, target_fd, 0)
}

// ============================================================
// NotifPolicy — policy for the notification supervisor
// ============================================================

/// Policy for the notification supervisor.
pub struct NotifPolicy {
    pub max_memory_bytes: u64,
    pub max_processes: u32,
    pub(crate) features: crate::features::SandboxFeatures,
    /// The child's listener holds a received notification's caller until it
    /// is answered (`WAIT_KILLABLE_RECV`); the exec freeze relies on that.
    pub notif_wait_killable: bool,
    pub time_offset: i64,
    pub num_cpus: Option<u32>,
    pub(crate) sysfs: crate::sysfs::SysView,
    pub chroot_root: Option<std::path::PathBuf>,
    /// Virtual paths allowed for reading under chroot (original user-specified paths).
    pub chroot_readable: Vec<crate::grant::Grant>,
    /// Virtual paths allowed for writing under chroot (original user-specified paths).
    pub chroot_writable: Vec<crate::grant::Grant>,
    /// Virtual paths explicitly denied under chroot.
    pub chroot_denied: Vec<std::path::PathBuf>,
    /// Mount mappings: (virtual_path, host_path) pairs.
    pub chroot_mounts: Vec<(std::path::PathBuf, std::path::PathBuf)>,
    /// Virtual paths of mounts that are read-only: writes are denied even
    /// though the path is mounted (and therefore readable). Used for the host
    /// procfs mount and OCI `ro` bind mounts so a writable rootfs cannot make
    /// e.g. `/proc/sys/*` writable.
    pub chroot_mount_ro: Vec<std::path::PathBuf>,
    pub deterministic_dirs: bool,
    pub virtual_hostname: Option<String>,
    pub uname: crate::sandbox::Uname,
    /// Synthetic `/etc/hosts` served to the sandbox. Always populated:
    /// `openat("/etc/hosts")` returns a memfd with this content so the
    /// host's on-disk `/etc/hosts` never leaks in. The content is the
    /// loopback base plus any concrete hostnames resolved from `net_allow`.
    pub virtual_etc_hosts: String,
    /// User-declared trust-bundle paths to splice the MITM CA into.
    pub ca_inject_paths: Vec<std::path::PathBuf>,
    /// Active MITM CA public cert (PEM bytes) to inject. `Some` only when
    /// HTTPS MITM is active (BYO or generated).
    pub ca_inject_pem: Option<std::sync::Arc<Vec<u8>>>,
}

impl NotifPolicy {
    /// Whether the supervisor acts on-behalf for a named unix connect or send:
    /// wherever Landlock cannot gate it, or a `Continue` could be raced past a
    /// destination policy. The peer's `SO_PEERCRED` then names the supervisor.
    pub(crate) fn supervises_named_unix(&self) -> bool {
        let features = &self.features;
        features.unix_fs_gate
            && (!features.landlock_unix_gate
                || self.chroot_root.is_some()
                || features.network_destination_policy)
    }

    /// Whether an open may land on something the supervisor answers for
    /// whatever the spelling: procfs, which is never a Landlock rule while a
    /// supervisor runs, or a virtualized file inside a read grant.
    pub(crate) fn resolves_opens(&self) -> bool {
        let granted = |path: &str| {
            self.chroot_readable
                .iter()
                .any(|g| g.covers(std::path::Path::new(path)))
        };
        self.chroot_root.is_none()
            && (self.sysfs.serves_gpu()
                || self
                    .chroot_readable
                    .iter()
                    .chain(&self.chroot_writable)
                    .filter_map(|grant| grant.path())
                    .any(|p| {
                        crate::procfs::is_supervised_proc_grant(&p)
                            || crate::sysfs::is_supervised_sys_grant(&p)
                            || crate::sysfs::is_above_sysfs(&p)
                    })
                || crate::procfs::SHADOWED_ETC_FILES
                    .iter()
                    .any(|f| crate::procfs::virtual_file(f, self).is_some() && granted(f)))
    }

    /// Whether an IP-family `connect()` must be handled on-behalf by the
    /// supervisor, given the destination's loopback-ness.
    ///
    /// This is the connect-side form of the invariant the `sendto`/`sendmsg`
    /// handlers already follow: with a destination policy the
    /// on-behalf path is the IP-level enforcer and must never `Continue`;
    /// without it there is nothing to enforce and the syscall is returned to
    /// the kernel. `connect()` adds one wrinkle over datagram sends —
    /// `port_remap` rewrites the destination, but only for **loopback** — so
    /// that is the sole extra reason to supervise an otherwise-unpoliced IP
    /// connect. When this returns `false`, the connect was trapped purely to
    /// gate named `AF_UNIX` sockets, and deferring to the kernel lets the
    /// child's own Landlock `CONNECT_TCP` rules govern it (deny-all for an
    /// empty `net_allow`); handling it on-behalf would run it in the
    /// unconfined supervisor and bypass that decision.
    pub(crate) fn ip_connect_supervised(&self, dest_is_loopback: bool) -> bool {
        self.features.network_destination_policy || (self.features.port_remap && dest_is_loopback)
    }
}

// ============================================================
// Low-level ioctl helpers
// ============================================================

/// Receive a seccomp notification from the kernel.
/// ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &notif)
fn recv_notif(fd: RawFd) -> io::Result<SeccompNotif> {
    let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_RECV as libc::Ioctl,
            &mut notif as *mut _,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(notif)
    }
}

/// Result of a non-blocking probe on the seccomp notif fd.
enum NotifFdState {
    /// At least one INIT-state notification is queued. `recv_notif`
    /// will return without blocking.
    Pending,
    /// No notifications and no terminal flags. Wait for the next
    /// epoll edge before probing again.
    Empty,
    /// `POLLHUP`/`POLLERR`/`POLLNVAL` set, or `poll(2)` itself failed:
    /// filter has been released or the fd is invalid. The supervisor
    /// should exit; subsequent waits would busy-spin because epoll
    /// keeps reporting the fd ready.
    Terminal,
}

/// Non-blocking probe of the seccomp notif fd.
///
/// `SECCOMP_IOCTL_NOTIF_RECV` ignores `O_NONBLOCK` and calls
/// `wait_event_interruptible` unconditionally (kernel/seccomp.c
/// `seccomp_notify_recv`). So `recv_notif` cannot be invoked
/// speculatively to detect an empty queue. This helper uses
/// `poll(timeout=0)` as a non-blocking predictor: if POLLIN is set
/// the kernel will hand us a notification without blocking; if a
/// terminal flag is set the fd will keep waking AsyncFd until the
/// supervisor exits.
fn probe_notif_fd(fd: RawFd) -> NotifFdState {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let r = unsafe { libc::poll(&mut pfd, 1, 0) };
    if r > 0 && (pfd.revents & libc::POLLIN) != 0 {
        return NotifFdState::Pending;
    }
    if r < 0 || (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return NotifFdState::Terminal;
    }
    NotifFdState::Empty
}

/// Send a response with SECCOMP_USER_NOTIF_FLAG_CONTINUE.
fn respond_continue(fd: RawFd, id: u64) -> io::Result<()> {
    let resp = SeccompNotifResp {
        id,
        val: 0,
        error: 0,
        flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    };
    send_resp_raw(fd, &resp)
}

/// Send a response that returns -1 with the given errno.
fn respond_errno(fd: RawFd, id: u64, errno: i32) -> io::Result<()> {
    let resp = SeccompNotifResp {
        id,
        val: 0,
        error: -errno,
        flags: 0,
    };
    send_resp_raw(fd, &resp)
}

/// Send a response with a synthetic return value.
fn respond_value(fd: RawFd, id: u64, val: i64) -> io::Result<()> {
    let resp = SeccompNotifResp {
        id,
        val,
        error: 0,
        flags: 0,
    };
    send_resp_raw(fd, &resp)
}

/// Fail-closed response used when fd injection fails.
///
/// Denies the syscall rather than letting it continue: a
/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE` here would let the child's original
/// syscall run unmediated against the host path, silently bypassing
/// chroot/file confinement. (Regression guard: this must never be a CONTINUE
/// response.) Kernels whose ADDFD takes the source with `fget()` refuse an
/// `O_PATH` file with `EBADF`; the child hears `EOPNOTSUPP`, not a denial.
fn inject_failure_resp(id: u64, srcfd: BorrowedFd<'_>, err: io::Error) -> SeccompNotifResp {
    let o_path = unsafe { libc::fcntl(srcfd.as_raw_fd(), libc::F_GETFL) } & libc::O_PATH != 0;
    let errno = if o_path && err.raw_os_error() == Some(libc::EBADF) {
        libc::EOPNOTSUPP
    } else {
        libc::EACCES
    };
    SeccompNotifResp {
        id,
        val: 0,
        error: -errno,
        flags: 0,
    }
}

/// Inject a file descriptor into the child process using SECCOMP_ADDFD_FLAG_SEND.
///
/// Uses the SEND flag to atomically inject the fd and respond to the syscall.
/// The ioctl return value is the fd number assigned in the child process.
/// After this call, no additional SECCOMP_IOCTL_NOTIF_SEND is needed.
fn inject_fd_and_send(fd: RawFd, id: u64, srcfd: RawFd, newfd_flags: u32) -> io::Result<i32> {
    let addfd = SeccompNotifAddfd {
        id,
        flags: SECCOMP_ADDFD_FLAG_SEND,
        srcfd: srcfd as u32,
        newfd: 0, // ignored when SECCOMP_ADDFD_FLAG_SETFD is not set
        newfd_flags,
    };
    let ret = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_ADDFD as libc::Ioctl,
            &addfd as *const _,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as i32)
    }
}

/// Inject a file descriptor into the child process (without responding).
/// ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd)
fn inject_fd(fd: RawFd, id: u64, srcfd: RawFd, targetfd: i32) -> io::Result<()> {
    let addfd = SeccompNotifAddfd {
        id,
        flags: 0,
        srcfd: srcfd as u32,
        newfd: targetfd as u32,
        newfd_flags: 0,
    };
    let ret = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_ADDFD as libc::Ioctl,
            &addfd as *const _,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Raw ioctl to send a notification response.
fn send_resp_raw(fd: RawFd, resp: &SeccompNotifResp) -> io::Result<()> {
    let ret = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_SEND as libc::Ioctl,
            resp as *const _,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Check whether a notification ID is still valid (TOCTOU guard).
/// ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id)
pub(crate) fn id_valid(fd: RawFd, id: u64) -> io::Result<()> {
    let ret = unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_ID_VALID as libc::Ioctl,
            &id as *const _,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Try to enable sync wakeup (Linux 6.7+). Ignores errors.
fn try_set_sync_wakeup(fd: RawFd) {
    let flags: u64 = SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP as u64;
    unsafe {
        libc::ioctl(
            fd,
            SECCOMP_IOCTL_NOTIF_SET_FLAGS as libc::Ioctl,
            &flags as *const _,
        );
    }
}

// ============================================================
// Child memory access helpers
// ============================================================

fn read_child_mem_vm(pid: u32, addr: u64, len: usize) -> Result<Vec<u8>, NotifError> {
    let mut buf = vec![0u8; len];
    let n = crate::sys::remote_mem::read(pid as i32, addr, &mut buf)
        .map_err(NotifError::ChildMemoryRead)?;
    buf.truncate(n);
    Ok(buf)
}

fn write_child_mem_vm(pid: u32, addr: u64, data: &[u8]) -> Result<(), NotifError> {
    let n = crate::sys::remote_mem::write(pid as i32, addr, data)
        .map_err(NotifError::ChildMemoryWrite)?;
    if n < data.len() {
        return Err(NotifError::ChildMemoryWrite(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("short write: {} of {} bytes", n, data.len()),
        )));
    }
    Ok(())
}

/// Read bytes from a child process with TOCTOU validation.
///
/// Calls `id_valid` before and after the read to ensure the notification is
/// still live (kernel did not abort or release the trapped syscall while the
/// supervisor was reading guest memory).
///
/// Public — used by downstream `Handler` implementations to read syscall
/// arguments that the kernel passes by pointer (paths in `openat`, buffers
/// in `write`/`writev`, etc.).
pub fn read_child_mem(
    notif_fd: RawFd,
    id: u64,
    pid: u32,
    addr: u64,
    len: usize,
) -> Result<Vec<u8>, NotifError> {
    id_valid(notif_fd, id).map_err(NotifError::Ioctl)?;
    let result = read_child_mem_vm(pid, addr, len)?;
    id_valid(notif_fd, id).map_err(NotifError::Ioctl)?;
    Ok(result)
}

/// Read a NUL-terminated string from child memory without crossing unmapped
/// page boundaries in a single `process_vm_readv` call.
///
/// TOCTOU-safe — internally calls [`read_child_mem`], inheriting the
/// `id_valid` checks bracketing each `process_vm_readv` call.
///
/// Page-aware: reads up to a page boundary at a time and stops at the
/// first NUL byte, never crossing into unmapped memory.  Returns
/// `None` for `addr == 0`, `max_len == 0`, a read failure, or a string
/// that exceeds `max_len` without a NUL.
///
/// Public — used by downstream `Handler` implementations that read
/// path arguments from notifications (`openat`, `unlinkat`, `statx`,
/// `newfstatat`, etc.).
pub fn read_child_cstr(
    notif_fd: RawFd,
    id: u64,
    pid: u32,
    addr: u64,
    max_len: usize,
) -> Option<String> {
    if addr == 0 || max_len == 0 {
        return None;
    }

    const PAGE_SIZE: u64 = 4096;
    let mut result = Vec::with_capacity(max_len.min(256));
    let mut cur = addr;
    while result.len() < max_len {
        let page_remaining = PAGE_SIZE - (cur % PAGE_SIZE);
        let remaining = max_len - result.len();
        let to_read = page_remaining.min(remaining as u64) as usize;
        let bytes = read_child_mem(notif_fd, id, pid, cur, to_read).ok()?;
        if let Some(nul) = bytes.iter().position(|&b| b == 0) {
            result.extend_from_slice(&bytes[..nul]);
            return String::from_utf8(result).ok();
        }
        result.extend_from_slice(&bytes);
        cur += to_read as u64;
    }

    String::from_utf8(result).ok()
}

/// Write bytes to a child process with TOCTOU validation.
///
/// Same TOCTOU contract as [`read_child_mem`].  Public for downstream
/// `Handler` implementations that synthesise syscall results into
/// guest memory (e.g. fake `getdents64` listings populated from a
/// virtual directory index, or synthesised `stat` buffers).
pub fn write_child_mem(
    notif_fd: RawFd,
    id: u64,
    pid: u32,
    addr: u64,
    data: &[u8],
) -> Result<(), NotifError> {
    // Checked under the gate: a write that waited out an exec freeze must not
    // follow the leader's pid into the image that exec installed.
    super::gate::write(|| {
        id_valid(notif_fd, id).map_err(NotifError::Ioctl)?;
        write_child_mem_vm(pid, addr, data)
    })?;
    id_valid(notif_fd, id).map_err(NotifError::Ioctl)?;
    Ok(())
}

/// Write bytes to a child, forcing past read-only page protections.
///
/// [`write_child_mem`] uses `process_vm_writev`, which honors the target VMA's
/// protection bits and so returns `EFAULT` when the destination page is
/// read-only — e.g. a `.rodata` path literal a program hands to
/// `chdir`/`execve`. This variant writes through `/proc/<pid>/mem`, whose writes
/// use `FOLL_FORCE` and therefore copy-on-write past a read-only mapping (the
/// same mechanism a debugger uses to plant a breakpoint in read-only `.text`).
/// It handles writable and read-only destinations through one path, so the
/// argument-rewrite sites need no `EFAULT` fallback.
///
/// Use ONLY for rewriting an *input* path argument the child owns that the
/// kernel re-reads under `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (the `chdir`/`execve`
/// path rewrites). Do NOT use it for syscall *output* buffers (`stat`,
/// `getdents`, `getcwd`, `readlink`, the `getsockname`/`recvfrom` source
/// address): if a child supplies a read-only output buffer the real syscall
/// would `EFAULT`, and faithful emulation must too — keep those on
/// [`write_child_mem`]. (`bind`/`connect` need nothing here: they are emulated
/// on-behalf on a duped fd and never rewrite the child's sockaddr.)
///
/// Opening `/proc/<pid>/mem` for write needs `PTRACE_MODE_ATTACH_FSCREDS` over
/// the child (no actual attach or stop): satisfied by the supervisor as the
/// child's same-uid parent under the common Yama scopes. Returns `Err` (so the
/// caller can still surface `EFAULT`) if the `mem` file can't be opened or
/// written — it never silently no-ops. TOCTOU-safe: brackets the write with
/// `id_valid` like [`write_child_mem`].
pub fn write_child_mem_force(
    notif_fd: RawFd,
    id: u64,
    pid: u32,
    addr: u64,
    data: &[u8],
) -> Result<(), NotifError> {
    super::gate::write(|| {
        id_valid(notif_fd, id).map_err(NotifError::Ioctl)?;
        write_child_mem_proc(pid, addr, data)
    })?;
    id_valid(notif_fd, id).map_err(NotifError::Ioctl)?;
    Ok(())
}

/// Write bytes to a process's memory via `/proc/<pid>/mem` (open + `pwrite`).
///
/// Inner helper for [`write_child_mem_force`]; the file offset is the target
/// virtual address. Writes here use `FOLL_FORCE`, so they copy-on-write past a
/// read-only destination page where [`write_child_mem_vm`] (`process_vm_writev`)
/// returns `EFAULT`.
fn write_child_mem_proc(pid: u32, addr: u64, data: &[u8]) -> Result<(), NotifError> {
    use std::os::unix::fs::FileExt;
    let mem = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{}/mem", pid))
        .map_err(NotifError::ChildMemoryWrite)?;
    mem.write_all_at(data, addr)
        .map_err(NotifError::ChildMemoryWrite)?;
    Ok(())
}

/// Kernel limit on a single argv/envp string (MAX_ARG_STRLEN, 32 pages).
/// A longer string makes execve fail with E2BIG, so no string that could
/// matter to a successful exec exceeds this.
const EXEC_MAX_ARG_STRLEN: usize = 32 * 4096;

/// Upper bound on argv/envp entries scanned. The kernel's argument budget
/// (pointers count toward it) keeps any exec that could succeed far below
/// this; it only stops a runaway scan of a corrupt, unterminated array,
/// whose exec the kernel would fail anyway.
const EXEC_MAX_PTR_ENTRIES: usize = 1 << 20;

/// Byte range `[start, end)` that the path rewrite will overwrite in the
/// child, plus the relocation buffer being assembled for it.
struct ExecRewritePlan {
    /// Bytes to write at the path pointer: the fd path, then every
    /// relocated string, all NUL-terminated.
    buf: Vec<u8>,
    /// Pointer-slot patches: (slot address in the argv/envp array,
    /// relocated string address).
    patches: Vec<(u64, u64)>,
}

/// Read a NULL-terminated pointer array (argv or envp) from child memory.
/// Chunked at page boundaries because a single straddling read fails whole
/// if any page is unmapped, and mappings are page-granular.
fn read_exec_ptr_array(
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, NotifError>,
    base: u64,
) -> Result<Vec<u64>, NotifError> {
    if base == 0 {
        return Ok(Vec::new());
    }
    const PAGE: u64 = 4096;
    let mut ptrs = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut cur = base;
    loop {
        let chunk = (PAGE - cur % PAGE) as usize;
        let bytes = read(cur, chunk)?;
        cur += chunk as u64;
        pending.extend_from_slice(&bytes);
        let mut consumed = 0;
        while pending.len() - consumed >= 8 {
            let ptr = u64::from_ne_bytes(pending[consumed..consumed + 8].try_into().unwrap());
            consumed += 8;
            if ptr == 0 {
                return Ok(ptrs);
            }
            ptrs.push(ptr);
            if ptrs.len() >= EXEC_MAX_PTR_ENTRIES {
                return Ok(ptrs);
            }
        }
        pending.drain(..consumed);
    }
}

/// Whether the `len` bytes at `addr` hold no NUL. Checked one page at a time
/// so the scan stops at a string's terminator before touching a later page,
/// which may be unmapped: musl's allocator leaves gaps between chunks.
fn nul_free_run(
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, NotifError>,
    addr: u64,
    len: usize,
) -> Result<bool, NotifError> {
    let end = addr + len as u64;
    let mut cur = addr;
    while cur < end {
        let chunk = ((4096 - cur % 4096) as usize).min((end - cur) as usize);
        if read(cur, chunk)?.contains(&0) {
            return Ok(false);
        }
        cur += chunk as u64;
    }
    Ok(true)
}

/// Read a NUL-terminated string (NUL excluded) of at most
/// `EXEC_MAX_ARG_STRLEN` bytes, chunked at page boundaries.
fn read_exec_cstr(
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, NotifError>,
    addr: u64,
) -> Result<Vec<u8>, NotifError> {
    let mut out = Vec::new();
    let mut cur = addr;
    while out.len() < EXEC_MAX_ARG_STRLEN {
        let chunk = ((4096 - cur % 4096) as usize).min(EXEC_MAX_ARG_STRLEN - out.len());
        let bytes = read(cur, chunk)?;
        if let Some(n) = bytes.iter().position(|&b| b == 0) {
            out.extend_from_slice(&bytes[..n]);
            return Ok(out);
        }
        out.extend_from_slice(&bytes);
        cur += chunk as u64;
    }
    Err(NotifError::Supervisor(format!(
        "exec arg string at {addr:#x} exceeds MAX_ARG_STRLEN"
    )))
}

/// Compute the write buffer and pointer patches for rewriting an exec path
/// to `fd_path` without corrupting any argv/envp string.
///
/// The rewrite overwrites `[path_ptr, path_ptr + buf.len())`. Any argv/envp
/// string overlapping that window is appended to the buffer (preserving its
/// original bytes, read before any write happens) and every pointer slot
/// referencing it is patched to the relocated copy. Appending grows the
/// window, which can pull further strings in, hence the fixpoint loop.
///
/// Overlap comes in two shapes:
/// - a string starting inside the window (the common shell aliasing where
///   path == argv[0]);
/// - a string starting below `path_ptr` whose tail reaches it (the caller
///   passed a path pointer into the middle of a longer string). Reaching
///   means no NUL between its start and `path_ptr`; candidates are walked
///   downward so each gap segment is read once, and once a NUL is seen every
///   lower string is known to terminate before the window.
///
/// Fails if the argv/envp pointer arrays themselves fall inside the final
/// window: the kernel reads those arrays after we return, and they cannot be
/// moved because their addresses live in syscall registers.
fn plan_exec_rewrite(
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, NotifError>,
    path_ptr: u64,
    fd_path: &[u8],
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<ExecRewritePlan, NotifError> {
    let argv = read_exec_ptr_array(read, argv_ptr)?;
    let envp = read_exec_ptr_array(read, envp_ptr)?;
    let slots: Vec<(u64, u64)> = argv
        .iter()
        .enumerate()
        .map(|(i, &p)| (argv_ptr + 8 * i as u64, p))
        .chain(
            envp.iter()
                .enumerate()
                .map(|(i, &p)| (envp_ptr + 8 * i as u64, p)),
        )
        .collect();

    let mut buf = fd_path.to_vec();
    let mut relocated: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let relocate = |buf: &mut Vec<u8>,
                    relocated: &mut std::collections::BTreeMap<u64, u64>,
                    read: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>, NotifError>,
                    ptr: u64|
     -> Result<(), NotifError> {
        let s = read_exec_cstr(&mut |a, l| read(a, l), ptr)?;
        relocated.insert(ptr, path_ptr + buf.len() as u64);
        buf.extend_from_slice(&s);
        buf.push(0);
        Ok(())
    };

    // Strings whose tail reaches path_ptr from below. Anything further than
    // MAX_ARG_STRLEN below cannot reach it within a string the kernel would
    // accept.
    let mut below: Vec<u64> = slots
        .iter()
        .map(|&(_, p)| p)
        .filter(|&p| p < path_ptr && path_ptr - p < EXEC_MAX_ARG_STRLEN as u64)
        .collect();
    below.sort_unstable();
    below.dedup();
    let mut nul_free_from = path_ptr;
    for &p in below.iter().rev() {
        if !nul_free_run(read, p, (nul_free_from - p) as usize)? {
            break;
        }
        relocate(&mut buf, &mut relocated, read, p)?;
        nul_free_from = p;
    }

    // Strings starting inside the (growing) window.
    loop {
        let end = path_ptr + buf.len() as u64;
        let mut grew = false;
        for &(_, p) in &slots {
            if !relocated.contains_key(&p) && p >= path_ptr && p < end {
                relocate(&mut buf, &mut relocated, read, p)?;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }

    let end = path_ptr + buf.len() as u64;
    for (base, n) in [(argv_ptr, argv.len()), (envp_ptr, envp.len())] {
        if base != 0 && base < end && base + 8 * (n as u64 + 1) > path_ptr {
            return Err(NotifError::Supervisor(
                "execve argv/envp pointer array overlaps the path rewrite window".into(),
            ));
        }
    }

    let patches = slots
        .iter()
        .filter_map(|&(slot, p)| relocated.get(&p).map(|&np| (slot, np)))
        .collect();
    Ok(ExecRewritePlan { buf, patches })
}

/// Rewrite an execve/execveat path argument to `/proc/self/fd/<child_fd>`,
/// preserving every argv/envp string the rewrite would clobber.
///
/// A user-notif supervisor cannot change syscall registers, so redirecting
/// an exec to an injected fd means overwriting the child's path buffer in
/// place. Shells and `execvp`-style callers commonly pass the same buffer as
/// both the exec path and argv[0] (dash execs `./m` with path == argv[0]),
/// and libcs may pack other argv/envp strings right after it; a blind
/// overwrite corrupts whatever the fd path lands on. Multicall binaries
/// (busybox, uutils coreutils) then dispatch on basename(argv[0]) = "N" and
/// fail. [`plan_exec_rewrite`] relocates every affected string past the fd
/// path and patches the pointer slots, so the exec'd program sees its
/// original arguments for any string layout.
///
/// Writing past the original path buffer is safe because execve replaces the
/// whole address space on success, and the kernel copies the path and
/// argv/envp strings out of the old address space only after this returns
/// Continue, before anything else runs in the child. If the exec fails
/// instead (e.g. the injected fd is not executable), the child keeps running
/// with the rewritten buffer and patched pointers; argv is preserved so the
/// damage is confined to the path string, same as before this helper.
///
/// Pointer slots are 8 bytes: the BPF filter kills non-native-arch syscalls
/// before they reach the notif fd, and every supported native arch is
/// 64-bit.
///
/// `argv_ptr`/`envp_ptr` are the syscall's argv/envp arguments (args[1]/[2]
/// for execve, args[2]/[3] for execveat); 0 (NULL) arrays are skipped.
pub(crate) fn rewrite_exec_path_to_fd(
    notif_fd: RawFd,
    id: u64,
    pid: u32,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    child_fd: i32,
) -> Result<(), NotifError> {
    let fd_path = format!("/proc/self/fd/{}\0", child_fd);
    let mut read = |addr: u64, len: usize| read_child_mem(notif_fd, id, pid, addr, len);
    let plan = plan_exec_rewrite(&mut read, path_ptr, fd_path.as_bytes(), argv_ptr, envp_ptr)?;
    write_child_mem_force(notif_fd, id, pid, path_ptr, &plan.buf)?;
    for (slot, new_ptr) in plan.patches {
        write_child_mem_force(notif_fd, id, pid, slot, &new_ptr.to_ne_bytes())?;
    }
    Ok(())
}

// ============================================================
// Response dispatch
// ============================================================

/// Dispatch a `NotifAction` to the appropriate low-level response function.
fn send_response(fd: RawFd, id: u64, action: NotifAction) -> io::Result<()> {
    match action {
        NotifAction::Continue => respond_continue(fd, id),
        NotifAction::Errno(errno) => respond_errno(fd, id, errno),
        NotifAction::InjectFd { srcfd, targetfd } => {
            inject_fd(fd, id, srcfd, targetfd)?;
            respond_continue(fd, id)
        }
        NotifAction::InjectFdSend { srcfd, newfd_flags } => {
            // SECCOMP_ADDFD_FLAG_SEND atomically injects the fd and responds.
            // No separate NOTIF_SEND needed after this.
            // On failure, deny (fail closed) rather than letting the original
            // syscall continue unmediated against the host path.
            // srcfd (OwnedFd) is dropped at end of this arm, closing the fd.
            match inject_fd_and_send(fd, id, srcfd.as_raw_fd(), newfd_flags) {
                Ok(_new_fd) => Ok(()),
                Err(e) => send_resp_raw(fd, &inject_failure_resp(id, srcfd.as_fd(), e)),
            }
        }
        NotifAction::InjectFdSendTracked {
            srcfd,
            newfd_flags,
            on_success,
        } => match inject_fd_and_send(fd, id, srcfd.as_raw_fd(), newfd_flags) {
            Ok(new_fd) => {
                (on_success.0)(new_fd);
                Ok(())
            }
            Err(e) => send_resp_raw(fd, &inject_failure_resp(id, srcfd.as_fd(), e)),
        },
        NotifAction::ReturnValue(val) => respond_value(fd, id, val),
        NotifAction::Hold => Ok(()), // Don't send a response.
        NotifAction::Defer(_) | NotifAction::Prepared(_) => {
            // Unexecuted work must never become a successful syscall response.
            debug_assert!(false, "unexecuted operation reached send_response");
            respond_errno(fd, id, libc::EIO)
        }
        NotifAction::KillGroup { sig, pgid } => {
            // Kill the entire process group, then return ENOMEM so the
            // seccomp notification is resolved (avoids a kernel warning).
            unsafe { libc::killpg(pgid, sig) };
            respond_errno(fd, id, ENOMEM)
        }
        NotifAction::KillTask { sig, pid } => {
            unsafe { libc::kill(pid, sig) };
            respond_errno(fd, id, ENOMEM)
        }
    }
}

// ============================================================
// vDSO re-patching after exec
// ============================================================

/// Patch the vDSO unless it already is, since exec replaces it with a fresh one.
fn maybe_patch_vdso(pid: i32, procfs: &mut super::state::ProcfsState, policy: &NotifPolicy) {
    if procfs
        .vdso_mark
        .as_ref()
        .is_some_and(|mark| mark.is_present(pid))
    {
        return;
    }
    let time_offset = if policy.features.time_start {
        Some(policy.time_offset)
    } else {
        None
    };
    if let Ok(Some(mark)) = crate::vdso::patch(pid, time_offset, policy.features.random_seed) {
        procfs.vdso_mark = Some(mark);
    }
}

// ============================================================
// Policy event emission
// ============================================================

/// Map a syscall number to a human-readable name for the policy callback.
fn syscall_name(nr: i64) -> &'static str {
    match nr {
        n if n == libc::SYS_openat || n == arch::SYS_OPENAT2 => "openat",
        n if n == libc::SYS_connect => "connect",
        n if n == libc::SYS_sendto => "sendto",
        n if n == libc::SYS_sendmsg => "sendmsg",
        n if n == libc::SYS_sendmmsg => "sendmmsg",
        n if n == libc::SYS_bind => "bind",
        n if n == libc::SYS_clone => "clone",
        n if n == libc::SYS_clone3 => "clone3",
        n if Some(n) == arch::sys_vfork() => "vfork",
        n if Some(n) == arch::sys_fork() => "fork",
        n if n == libc::SYS_execve => "execve",
        n if n == libc::SYS_execveat => "execveat",
        n if n == libc::SYS_mmap => "mmap",
        n if n == libc::SYS_munmap => "munmap",
        n if n == libc::SYS_brk => "brk",
        n if n == libc::SYS_mremap => "mremap",
        n if n == libc::SYS_mprotect => "mprotect",
        n if n == libc::SYS_getrandom => "getrandom",
        n if n == libc::SYS_unlinkat => "unlinkat",
        n if n == libc::SYS_mkdirat => "mkdirat",
        n if n == libc::SYS_mknodat => "mknodat",
        n if n == libc::SYS_renameat2 => "renameat2",
        n if n == libc::SYS_linkat => "linkat",
        n if n == libc::SYS_symlinkat => "symlinkat",
        n if n == libc::SYS_truncate => "truncate",
        // Legacy single-path variants (x86_64 only).
        n if Some(n) == arch::sys_open() => "openat",
        n if Some(n) == arch::sys_mkdir() => "mkdirat",
        n if Some(n) == arch::sys_mknod() => "mknodat",
        n if Some(n) == arch::sys_rmdir() => "unlinkat",
        n if Some(n) == arch::sys_unlink() => "unlinkat",
        n if Some(n) == arch::sys_symlink() => "symlinkat",
        n if Some(n) == arch::sys_link() => "linkat",
        n if Some(n) == arch::sys_rename() => "renameat2",
        n if Some(n) == arch::sys_renameat() => "renameat2",
        _ => "unknown",
    }
}

/// Map a syscall number to a high-level category, `None` for syscalls other
/// features trap that policy_fn has no category for.
fn syscall_category(nr: i64) -> Option<crate::policy_fn::SyscallCategory> {
    use crate::policy_fn::SyscallCategory;
    match nr {
        n if n == libc::SYS_openat
            || n == arch::SYS_OPENAT2
            || n == libc::SYS_unlinkat
            || n == libc::SYS_mkdirat
            || n == libc::SYS_mknodat
            || n == libc::SYS_renameat2
            || n == libc::SYS_symlinkat
            || n == libc::SYS_linkat
            || n == libc::SYS_fchmodat
            || n == arch::SYS_FCHMODAT2
            || n == libc::SYS_fchownat
            || n == libc::SYS_truncate
            || n == libc::SYS_readlinkat
            || n == libc::SYS_newfstatat
            || n == libc::SYS_statx
            || n == libc::SYS_faccessat
            || n == libc::SYS_getdents64
            || Some(n) == arch::sys_getdents()
            || Some(n) == arch::sys_open()
            || Some(n) == arch::sys_mkdir()
            || Some(n) == arch::sys_mknod()
            || Some(n) == arch::sys_rmdir()
            || Some(n) == arch::sys_unlink()
            || Some(n) == arch::sys_symlink()
            || Some(n) == arch::sys_link()
            || Some(n) == arch::sys_rename()
            || Some(n) == arch::sys_renameat() =>
        {
            Some(SyscallCategory::Filesystem)
        }
        n if n == libc::SYS_connect
            || n == libc::SYS_sendto
            || n == libc::SYS_sendmsg
            || n == libc::SYS_sendmmsg
            || n == libc::SYS_bind
            || n == libc::SYS_getsockname =>
        {
            Some(SyscallCategory::Network)
        }
        n if n == libc::SYS_clone
            || n == libc::SYS_clone3
            || Some(n) == arch::sys_vfork()
            || Some(n) == arch::sys_fork() =>
        {
            Some(SyscallCategory::Process)
        }
        n if n == libc::SYS_execve || n == libc::SYS_execveat => Some(SyscallCategory::Exec),
        _ => None,
    }
}

/// Read a NUL-terminated path from child memory (up to PATH_MAX bytes).
fn read_path_for_event(notif: &SeccompNotif, addr: u64, notif_fd: RawFd) -> Option<String> {
    if addr == 0 {
        return None;
    }
    let bytes =
        read_child_mem(notif_fd, notif.id, notif.pid, addr, libc::PATH_MAX as usize).ok()?;
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8(bytes[..nul].to_vec()).ok()
}

fn normalize_path(path: &std::path::Path) -> String {
    use std::path::{Component, PathBuf};

    let mut normalized = PathBuf::new();
    let absolute = path.is_absolute();
    if absolute {
        normalized.push("/");
    }

    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(_) => {}
        }
    }

    if normalized.as_os_str().is_empty() {
        if absolute {
            "/".into()
        } else {
            ".".into()
        }
    } else {
        normalized.to_string_lossy().into_owned()
    }
}

fn resolve_at_path_for_event(notif: &SeccompNotif, dirfd: i64, path: &str) -> Option<String> {
    use std::path::Path;

    if Path::new(path).is_absolute() {
        return Some(normalize_path(Path::new(path)));
    }

    let dirfd32 = dirfd as i32;
    let base = if dirfd32 == libc::AT_FDCWD {
        std::fs::read_link(format!("/proc/{}/cwd", notif.pid)).ok()?
    } else {
        std::fs::read_link(format!("/proc/{}/fd/{}", notif.pid, dirfd32)).ok()?
    };

    Some(normalize_path(&base.join(path)))
}

/// Resolve the primary path argument of a path-bearing syscall.
///
/// Serves two callers with different scopes: `emit_policy_event` uses it for
/// every syscall matched here (observation, e.g. `sandlock learn`), while
/// deny enforcement via `is_path_denied_for_notif` only ever sees syscalls in
/// `fs_denied_path_syscalls` — adding a match arm here does NOT widen deny
/// gating.
fn resolve_path_for_notif(notif: &SeccompNotif, notif_fd: RawFd) -> Option<String> {
    let nr = notif.data.nr as i64;
    match nr {
        n if n == libc::SYS_openat || n == arch::SYS_OPENAT2 => {
            // openat(dirfd, pathname, flags, mode) and
            // openat2(dirfd, pathname, how, size) share (dirfd, pathname).
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        n if Some(n) == arch::sys_open() || n == libc::SYS_execve => {
            let path = read_path_for_event(notif, notif.data.args[0], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        n if n == libc::SYS_execveat => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        // linkat(olddirfd, oldpath, newdirfd, newpath, flags)
        // Check the source (old) path — deny if it's a denied file being linked away.
        n if n == libc::SYS_linkat => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        // renameat2/renameat(olddirfd, oldpath, newdirfd, newpath[, flags])
        // Check the source (old) path — deny if a denied file is being renamed away.
        n if n == libc::SYS_renameat2 || Some(n) == arch::sys_renameat() => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        // mkdirat(dirfd, pathname, mode)
        n if n == libc::SYS_mkdirat => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        // mknodat(dirfd, pathname, mode, dev)
        n if n == libc::SYS_mknodat => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        // mknod(pathname, mode, dev), legacy, AT_FDCWD implied.
        n if Some(n) == arch::sys_mknod() => {
            let path = read_path_for_event(notif, notif.data.args[0], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        // unlinkat(dirfd, pathname, flags)
        n if n == libc::SYS_unlinkat => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[0] as i64, &path)
        }
        // symlinkat(target, newdirfd, linkpath): args[2] is the created symlink path.
        // args[0] is the target string (not a filesystem path to grant rights on).
        n if n == libc::SYS_symlinkat => {
            let path = read_path_for_event(notif, notif.data.args[2], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[1] as i64, &path)
        }
        // truncate(path, length): absolute path, no dirfd.
        n if n == libc::SYS_truncate => {
            let path = read_path_for_event(notif, notif.data.args[0], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        // Legacy single-path variants: mkdir, rmdir, unlink share args[0]=path.
        n if Some(n) == arch::sys_mkdir()
            || Some(n) == arch::sys_rmdir()
            || Some(n) == arch::sys_unlink() =>
        {
            let path = read_path_for_event(notif, notif.data.args[0], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        // symlink(target, linkpath): args[1] is the created symlink path.
        n if Some(n) == arch::sys_symlink() => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        // link(oldpath, newpath) — legacy, AT_FDCWD implied for both
        n if Some(n) == arch::sys_link() => {
            let path = read_path_for_event(notif, notif.data.args[0], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        // rename(oldpath, newpath) — legacy, AT_FDCWD implied for both
        n if Some(n) == arch::sys_rename() => {
            let path = read_path_for_event(notif, notif.data.args[0], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        _ => None,
    }
}

/// Resolve the second (destination) path for two-path syscalls.
///
/// Returns `None` for syscalls that only have a single path argument.
fn resolve_second_path_for_notif(notif: &SeccompNotif, notif_fd: RawFd) -> Option<String> {
    let nr = notif.data.nr as i64;
    match nr {
        // renameat2/renameat(olddirfd, oldpath, newdirfd, newpath[, flags])
        n if n == libc::SYS_renameat2 || Some(n) == arch::sys_renameat() => {
            let path = read_path_for_event(notif, notif.data.args[3], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[2] as i64, &path)
        }
        // linkat(olddirfd, oldpath, newdirfd, newpath, flags)
        // Destination of a hardlink to a denied file should also be denied
        // (prevents overwriting a denied file via linkat).
        n if n == libc::SYS_linkat => {
            let path = read_path_for_event(notif, notif.data.args[3], notif_fd)?;
            resolve_at_path_for_event(notif, notif.data.args[2] as i64, &path)
        }
        // rename(oldpath, newpath) — legacy
        n if Some(n) == arch::sys_rename() => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        // link(oldpath, newpath) — legacy
        n if Some(n) == arch::sys_link() => {
            let path = read_path_for_event(notif, notif.data.args[1], notif_fd)?;
            resolve_at_path_for_event(notif, libc::AT_FDCWD as i64, &path)
        }
        _ => None,
    }
}

/// Extract the `sun_path` from an `AF_UNIX` sockaddr in child memory.
fn read_unix_bind_path_for_notif(
    notif: &SeccompNotif,
    notif_fd: RawFd,
) -> Option<std::path::PathBuf> {
    let addr = notif.data.args[1];
    let len = notif.data.args[2] as usize;
    if addr == 0 || len < 3 {
        return None;
    }
    let bytes = read_child_mem(notif_fd, notif.id, notif.pid, addr, len.min(110)).ok()?;
    crate::network::materialize::named_unix_socket_path(&bytes)
}

/// Extract IP and port from a sockaddr in child memory. Parsing (including
/// v4-mapped canonicalization) is shared with the enforcement path so the
/// policy_fn callback judges the same address the policy layer does.
fn read_sockaddr_for_event(
    notif: &SeccompNotif,
    addr: u64,
    len: usize,
    notif_fd: RawFd,
) -> (Option<std::net::IpAddr>, Option<u16>) {
    if addr == 0 || len < 4 {
        return (None, None);
    }
    let bytes = match read_child_mem(notif_fd, notif.id, notif.pid, addr, len.min(128)) {
        Ok(b) => b,
        Err(_) => return (None, None),
    };
    let ip = crate::network::materialize::parse_ip_from_sockaddr(&bytes);
    let port = crate::network::materialize::parse_port_from_sockaddr(&bytes);
    (ip, port.filter(|&p| p > 0))
}

/// Read argv (NULL-terminated array of char* in child memory) for execve.
/// Capped at 64 entries × 256 bytes/entry as a safety bound.
fn read_argv_for_event(
    notif: &SeccompNotif,
    argv_ptr: u64,
    notif_fd: RawFd,
) -> Option<Vec<String>> {
    if argv_ptr == 0 {
        return None;
    }
    let mut args = Vec::new();
    let ptr_size = std::mem::size_of::<u64>();

    for i in 0..64u64 {
        let ptr_addr = argv_ptr + i * ptr_size as u64;
        let ptr_bytes = read_child_mem(notif_fd, notif.id, notif.pid, ptr_addr, ptr_size).ok()?;
        let str_ptr = u64::from_ne_bytes(ptr_bytes[..8].try_into().ok()?);
        if str_ptr == 0 {
            break;
        } // NULL terminator

        if let Some(s) = read_path_for_event(notif, str_ptr, notif_fd) {
            args.push(s);
        } else {
            break;
        }
    }

    if args.is_empty() {
        None
    } else {
        Some(args)
    }
}

/// Decode sendmmsg entries 1..vlen into observation-only `SyscallEvent`s.
/// Entry 0 is handled by the main `emit_policy_event` path; this covers the rest.
fn decode_sendmmsg_extras(
    notif: &SeccompNotif,
    notif_fd: RawFd,
    nr: i64,
    name: &str,
    category: crate::policy_fn::SyscallCategory,
    event_pid: u32,
    parent_pid: Option<u32>,
    denied: bool,
    protocol: &Option<String>,
) -> Vec<crate::policy_fn::SyscallEvent> {
    let mut extras = Vec::new();
    if nr != libc::SYS_sendmmsg {
        return extras;
    }
    // The kernel reads vlen as an unsigned int and sends at most UIO_MAXIOV
    // messages; walking the raw value would keep the supervisor in this loop
    // for as long as the child likes.
    let vlen = (notif.data.args[2] as u32 as usize).min(libc::UIO_MAXIOV as usize);
    let base_ptr = notif.data.args[1];
    for i in 1..vlen {
        let entry_ptr = crate::network::materialize::mmsg_entry_ptr(base_ptr, i);
        let Ok(hdr) = read_child_mem(notif_fd, notif.id, notif.pid, entry_ptr, 12) else {
            continue;
        };
        if hdr.len() < 12 {
            continue;
        }
        let name_ptr = u64::from_ne_bytes(hdr[0..8].try_into().unwrap());
        let name_len = u32::from_ne_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let (host, port) = read_sockaddr_for_event(notif, name_ptr, name_len, notif_fd);
        if host.is_none() {
            continue;
        }
        extras.push(crate::policy_fn::SyscallEvent {
            syscall: name.to_string(),
            category,
            pid: event_pid,
            parent_pid,
            host,
            port,
            size: None,
            argv: None,
            denied,
            path: None,
            path2: None,
            flags: None,
            protocol: protocol.clone(),
            fd: Some(notif.data.args[0] as i64),
        });
    }
    extras
}

type VerdictWait = Pin<Box<dyn Future<Output = crate::policy_fn::Verdict> + Send>>;

/// What an execve asks the kernel to run, read from the caller's memory.
#[derive(PartialEq)]
struct ExecImage {
    argv: Option<Vec<String>>,
    path: Option<std::path::PathBuf>,
}

fn read_exec_image(notif: &SeccompNotif, notif_fd: RawFd) -> ExecImage {
    let argv_ptr = if notif.data.nr as i64 == libc::SYS_execveat {
        notif.data.args[2]
    } else {
        notif.data.args[1]
    };
    ExecImage {
        argv: read_argv_for_event(notif, argv_ptr, notif_fd),
        path: resolve_path_for_notif(notif, notif_fd).map(std::path::PathBuf::from),
    }
}

async fn emit_policy_event(
    notif: &SeccompNotif,
    action: &NotifAction,
    exec_image: Option<&ExecImage>,
    policy_fn_state: &Arc<tokio::sync::Mutex<super::state::PolicyFnState>>,
    notif_fd: RawFd,
) -> Option<VerdictWait> {
    let pfs = policy_fn_state.lock().await;
    let tx = match pfs.event_tx.as_ref() {
        Some(tx) => tx.clone(),
        None => return None,
    };
    let timeout = pfs.verdict_timeout;
    let cancellation = pfs.cancellation.clone();
    let events = pfs.events;
    drop(pfs);

    let nr = notif.data.nr as i64;
    // Other features trap syscalls outside the subscribed categories too.
    let category = syscall_category(nr).filter(|&c| events.contains(c))?;
    let denied = matches!(action, NotifAction::Errno(_));
    let name = syscall_name(nr);
    let parent_pid = i32::try_from(notif.pid)
        .ok()
        .and_then(crate::seccomp::state::read_ppid)
        .and_then(|p| u32::try_from(p).ok());
    let event_pid =
        crate::seccomp::state::read_tgid_of_tid(notif.pid as i32).map_or(notif.pid, |t| t as u32);

    // Extract metadata based on syscall type.
    //
    // Path strings are deliberately NOT extracted: the kernel re-reads
    // user-memory pointers after Continue, so any path-string-based
    // decision is racy (issue #27). Path-based access control belongs
    // in static Landlock rules.
    //
    // argv IS extracted for allowed execve/execveat notifications: it is
    // read unfrozen, and the exec continues only if a re-read under the
    // freeze still matches it.
    //
    // Network fields are TOCTOU-safe because connect/sendto/bind are
    // performed on-behalf via pidfd_getfd; the kernel never re-reads
    // child memory for those syscalls.
    let mut host = None;
    let mut port = None;
    let mut size = None;
    let mut argv = None;
    let mut path = None;
    let mut path2 = None;
    let mut flags = None;

    if let Some(image) = exec_image {
        argv = image.argv.clone();
        path = image.path.clone();
    }

    let mut protocol = None;
    if let NotifAction::Prepared(operation) = action {
        host = operation.host;
        port = operation.port;
        protocol = operation.protocol.clone();
    } else {
        // connect(fd, addr, addrlen) and bind(fd, addr, addrlen): sockaddr in args[1]/args[2].
        if nr == libc::SYS_connect || nr == libc::SYS_bind {
            let (h, p) = read_sockaddr_for_event(
                notif,
                notif.data.args[1],
                notif.data.args[2] as usize,
                notif_fd,
            );
            host = h;
            port = p;
        }

        // AF_UNIX named bind: no IP/port, but the sun_path needs a MAKE_SOCK grant on its parent directory.
        if nr == libc::SYS_bind && host.is_none() {
            path = read_unix_bind_path_for_notif(notif, notif_fd);
        }

        // sendto(fd, buf, len, flags, addr, addrlen): sockaddr in args[4]/args[5].
        if nr == libc::SYS_sendto {
            let (h, p) = read_sockaddr_for_event(
                notif,
                notif.data.args[4],
                notif.data.args[5] as usize,
                notif_fd,
            );
            host = h;
            port = p;
        }

        // sendmsg/sendmmsg: sockaddr is inside struct msghdr at args[1].
        // msghdr layout: msg_name ptr (u64 @ offset 0), msg_namelen u32 (@ offset 8).
        // For sendmmsg the first mmsghdr entry's msghdr starts at offset 0, same layout.
        // Remaining entries (1..vlen) are emitted as observation-only events below.
        if nr == libc::SYS_sendmsg || nr == libc::SYS_sendmmsg {
            if let Ok(hdr) = read_child_mem(notif_fd, notif.id, notif.pid, notif.data.args[1], 12) {
                if hdr.len() >= 12 {
                    let name_ptr = u64::from_ne_bytes(hdr[0..8].try_into().unwrap());
                    let name_len = u32::from_ne_bytes(hdr[8..12].try_into().unwrap()) as usize;
                    let (h, p) = read_sockaddr_for_event(notif, name_ptr, name_len, notif_fd);
                    host = h;
                    port = p;
                }
            }
        }

        // Resolve the real socket protocol via SO_PROTOCOL on a dup'd fd.
        // args[0] is the socket fd for connect, sendto, sendmsg, sendmmsg.
        if nr == libc::SYS_connect
            || nr == libc::SYS_sendto
            || nr == libc::SYS_sendmsg
            || nr == libc::SYS_sendmmsg
        {
            if let Ok(sock) = dup_fd_from_pid(notif.pid, notif.data.args[0] as i32) {
                use std::os::unix::io::AsRawFd;
                protocol = crate::network::query_socket_protocol(sock.as_raw_fd()).map(|p| {
                    match p {
                        crate::network::Protocol::Tcp => "tcp",
                        crate::network::Protocol::Udp => "udp",
                        crate::network::Protocol::Icmp => "icmp",
                    }
                    .to_string()
                });
            }
        }
    }

    if nr == libc::SYS_mmap {
        // mmap(addr, length, ...): args[1] = length
        size = Some(notif.data.args[1]);
    }

    // openat/openat2/open: resolved path + flags.
    if nr == libc::SYS_openat || nr == arch::SYS_OPENAT2 || Some(nr) == arch::sys_open() {
        if let Some(open_args) = decode_open_args(notif, notif_fd) {
            path = resolve_path_for_notif(notif, notif_fd).map(std::path::PathBuf::from);
            flags = Some(open_args.flags);
        }
    }

    // mkdirat, unlinkat, symlinkat, truncate, mknodat: single resolved path.
    // renameat2, linkat (and their legacy equivalents): src path + dst path2.
    let is_fs_mutating = nr == libc::SYS_mkdirat
        || nr == libc::SYS_mknodat
        || nr == libc::SYS_unlinkat
        || nr == libc::SYS_symlinkat
        || nr == libc::SYS_truncate
        || nr == libc::SYS_renameat2
        || nr == libc::SYS_linkat
        || Some(nr) == arch::sys_mkdir()
        || Some(nr) == arch::sys_mknod()
        || Some(nr) == arch::sys_rmdir()
        || Some(nr) == arch::sys_unlink()
        || Some(nr) == arch::sys_symlink()
        || Some(nr) == arch::sys_link()
        || Some(nr) == arch::sys_rename()
        || Some(nr) == arch::sys_renameat();
    if is_fs_mutating {
        path = resolve_path_for_notif(notif, notif_fd).map(std::path::PathBuf::from);
        path2 = resolve_second_path_for_notif(notif, notif_fd).map(std::path::PathBuf::from);
    }

    let sock_fd = if nr == libc::SYS_connect
        || nr == libc::SYS_sendto
        || nr == libc::SYS_sendmsg
        || nr == libc::SYS_sendmmsg
        || nr == libc::SYS_bind
    {
        Some(notif.data.args[0] as i64)
    } else {
        None
    };

    let event = crate::policy_fn::SyscallEvent {
        syscall: name.to_string(),
        category,
        pid: event_pid,
        parent_pid,
        host,
        port,
        size,
        argv,
        denied,
        path,
        path2,
        flags,
        protocol,
        fd: sock_fd,
    };

    let sendmmsg_extras = if let NotifAction::Prepared(operation) = action {
        operation
            .extra_destinations
            .iter()
            .map(|&(host, port)| {
                let mut extra = event.clone();
                extra.host = host;
                extra.port = port;
                extra
            })
            .collect()
    } else {
        decode_sendmmsg_extras(
            notif,
            notif_fd,
            nr,
            name,
            category,
            event_pid,
            parent_pid,
            denied,
            &event.protocol,
        )
    };

    // Hold syscalls where the callback's verdict matters: exec, every open
    // variant (openat2 and legacy open emit the same "openat" event, so a
    // deny that skipped them would be silently bypassable), and every
    // network-send variant (same reasoning for sendmsg/sendmmsg vs sendto).
    // The child stays blocked until the verdict; the supervisor does not.
    // Filesystem-mutation events (mkdir/unlink/symlink/link/rename/truncate)
    // are observation-only per the `PolicyCallback` contract; use `fs_deny`
    // to block paths.
    let is_held = nr == libc::SYS_execve
        || nr == libc::SYS_execveat
        || nr == libc::SYS_openat
        || nr == arch::SYS_OPENAT2
        || Some(nr) == arch::sys_open()
        || nr == libc::SYS_connect
        || nr == libc::SYS_bind
        || nr == libc::SYS_sendto
        || nr == libc::SYS_sendmsg
        || nr == libc::SYS_sendmmsg;

    let verdict = if is_held {
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
        let _ = tx.send(crate::policy_fn::PolicyMsg::Event(
            crate::policy_fn::PolicyEvent {
                event,
                gate: Some(gate_tx),
            },
        ));
        Some(Box::pin(async move {
            crate::policy_fn::wait_for_verdict(gate_rx, timeout, &cancellation).await
        }) as VerdictWait)
    } else {
        let _ = tx.send(crate::policy_fn::PolicyMsg::Event(
            crate::policy_fn::PolicyEvent { event, gate: None },
        ));
        None
    };
    // Emit the remaining sendmmsg destinations as observation-only events.
    // The verdict above already covers the whole syscall; gate: None is correct.
    for extra in sendmmsg_extras {
        let _ = tx.send(crate::policy_fn::PolicyMsg::Event(
            crate::policy_fn::PolicyEvent {
                event: extra,
                gate: None,
            },
        ));
    }

    verdict
}

// ============================================================
// Per-notification handler (runs in a spawned task)
// ============================================================

/// How long a notification may stay parked before it fails closed with EIO,
/// so a hung future cannot hold its caller forever.
const PARK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A notification whose response is decided off the loop. The loop sends
/// it: a response sent while an exec freeze is held would release a task
/// the freeze skipped because it was parked in seccomp.
enum Parked {
    /// A handler deferred; the chain picks up after it.
    Chain(Box<ParkedChain>, NotifAction),
    Approval(Box<Prepared>, crate::policy_fn::Verdict),
    Response(u64, NotifAction),
}

struct ParkedChain {
    notif: SeccompNotif,
    chain: super::dispatch::Chain,
    open: Option<Arc<OpenRequest>>,
    has_denied: bool,
    /// Shared by every deferral of this notification's chain.
    deadline: tokio::time::Instant,
}

/// Parked notifications and the tids waiting on them, which the exec freeze
/// must not seize (see `crate::freeze`).
struct ParkedSet {
    tasks: tokio::task::JoinSet<Parked>,
    callers: HashMap<tokio::task::Id, (i32, u64)>,
    offload: Offload,
}

impl ParkedSet {
    fn new(listener: Arc<OwnedFd>, gate: super::gate::MemGate) -> Self {
        Self {
            tasks: tokio::task::JoinSet::new(),
            callers: HashMap::new(),
            offload: Offload { gate, listener },
        }
    }

    fn spawn(&mut self, notif: &SeccompNotif, task: impl Future<Output = Parked> + Send + 'static) {
        let handle = self.tasks.spawn(task);
        self.callers
            .insert(handle.id(), (notif.pid as i32, notif.id));
    }

    async fn join_next(&mut self) -> Option<Parked> {
        let joined = self.tasks.join_next_with_id().await?;
        Some(self.settled(joined))
    }

    fn try_join_next(&mut self) -> Option<Parked> {
        let joined = self.tasks.try_join_next_with_id()?;
        Some(self.settled(joined))
    }

    fn settled(
        &mut self,
        joined: Result<(tokio::task::Id, Parked), tokio::task::JoinError>,
    ) -> Parked {
        let (id, outcome) = match joined {
            Ok((id, parked)) => (id, Ok(parked)),
            Err(e) => (e.id(), Err(())),
        };
        let caller = self.callers.remove(&id);
        // A panicked task still owes its caller a response.
        outcome.unwrap_or_else(|()| {
            let notif_id = caller.map_or(0, |(_, notif_id)| notif_id);
            Parked::Response(notif_id, NotifAction::Errno(libc::EIO))
        })
    }

    /// The callers still parked: one that died since leaves its tid free for
    /// reuse, and only its still-valid notification proves the tid is it.
    fn callers(&self, fd: RawFd) -> Vec<(i32, u64)> {
        self.callers
            .values()
            .copied()
            .filter(|&(_, id)| id_valid(fd, id).is_ok())
            .collect()
    }
}

/// A dispatched notification waiting for its policy verdict, if any.
struct Prepared {
    notif: SeccompNotif,
    action: NotifAction,
    fork_counted: bool,
    exec_image: Option<ExecImage>,
}

async fn handle_notification(
    notif: SeccompNotif,
    ctx: &Arc<super::ctx::SupervisorCtx>,
    dispatch_table: &super::dispatch::DispatchTable,
    fd: RawFd,
    parked: &mut ParkedSet,
) {
    let policy = &ctx.policy;

    // Ensure every pid that produces a notification has per-process
    // supervisor state and an exit watcher. The fork handler runs on
    // the *parent* pid (the child doesn't exist yet at clone-time), so
    // the child gets registered the first time it issues a notified
    // syscall.
    crate::resource::register_child_if_new(ctx, notif.pid as i32).await;

    // Re-patch vDSO if needed (exec replaces it with a fresh copy).
    if policy.features.time_start || policy.features.random_seed {
        let mut pfs = ctx.procfs.lock().await;
        maybe_patch_vdso(notif.pid as i32, &mut pfs, policy);
    }

    // Path denials are checked before dispatch, on the syscall set the BPF
    // notif list gates for them; see `fs_denied_path_syscalls`. Nothing is
    // resolved for it unless a deny exists: with none, there is nothing a
    // path could be denied against.
    let nr = notif.data.nr as i64;
    let is_openat_family =
        nr == libc::SYS_openat || nr == arch::SYS_OPENAT2 || Some(nr) == arch::sys_open();
    let has_denied = policy.chroot_root.is_none() && ctx.policy_fn.lock().await.has_denied_paths();
    let open = is_openat_family
        .then(|| OpenRequest::decode(&notif, fd, policy, &ctx.processes))
        .flatten()
        .map(Arc::new);
    let gated = has_denied
        && !is_rename_syscall(nr)
        && super::filter::fs_denied_path_syscalls().contains(&nr);
    let denied = gated
        && (is_path_denied_for_notif(&*ctx.policy_fn.lock().await, &notif, fd)
            || merged_path_denied(ctx, &notif, fd).await);
    // Dispatch runs first so /proc virtualization and the other handlers
    // still win for their paths.
    let mut chain = dispatch_table.chain(notif, fd, open.clone());
    let action = match denied {
        true => NotifAction::Errno(libc::EACCES),
        false => chain.next().await,
    };
    let state = ParkedChain {
        notif,
        chain,
        open,
        has_denied,
        deadline: tokio::time::Instant::now() + PARK_TIMEOUT,
    };
    settle_chain(state, action, ctx, fd, parked).await;
}

async fn settle_chain(
    state: ParkedChain,
    action: NotifAction,
    ctx: &Arc<super::ctx::SupervisorCtx>,
    fd: RawFd,
    parked: &mut ParkedSet,
) {
    match action {
        NotifAction::Defer(deferred) => {
            let notif = state.notif;
            let offload = parked.offload.clone();
            parked.spawn(&notif, async move {
                let action = deferred.run_until(&offload, state.deadline).await;
                Parked::Chain(Box::new(state), action)
            });
        }
        action => {
            let ParkedChain {
                notif,
                open,
                has_denied,
                ..
            } = state;
            decide(notif, action, open, has_denied, ctx, fd, parked).await
        }
    }
}

/// Everything after the handler chain settles: pinned opens, fork
/// accounting, the policy event and its verdict, and the response.
async fn decide(
    notif: SeccompNotif,
    mut action: NotifAction,
    open: Option<Arc<OpenRequest>>,
    has_denied: bool,
    ctx: &Arc<super::ctx::SupervisorCtx>,
    fd: RawFd,
    parked: &mut ParkedSet,
) {
    let policy = &ctx.policy;
    let nr = notif.data.nr as i64;

    // A bare Continue for an open is the racy window: the kernel re-resolves
    // the path after it, and a racing thread can swap a link to reach a
    // denied carve-out inside a granted tree (issue #111) or a procfs entry
    // the handlers hide by name (issue #236). The open is done against the
    // pinned inode instead.
    let resolves = policy.chroot_root.is_none() && (has_denied || policy.resolves_opens());
    if let (NotifAction::Continue, Some(open)) = (&action, &open) {
        if resolves {
            let pfs = ctx.policy_fn.lock().await;
            action = on_behalf_open(&notif, open, ctx, &pfs, fd, has_denied).await;
        }
    }
    if matches!(action, NotifAction::Continue)
        && policy.chroot_root.is_none()
        && has_denied
        && is_rename_syscall(nr)
    {
        let pfs = ctx.policy_fn.lock().await;
        action = on_behalf_rename(&notif, ctx, &pfs, fd).await;
    }

    // A handler that opened the file itself hands the child a descriptor the
    // pre-check only judged by path; the descriptor's identity is what it
    // actually got, as in the on-behalf open.
    if has_denied && open.is_some() {
        let src = match &action {
            NotifAction::InjectFdSend { srcfd, .. }
            | NotifAction::InjectFdSendTracked { srcfd, .. } => Some(srcfd.as_raw_fd()),
            _ => None,
        };
        if let Some(src) = src {
            if let Some(id) = super::state::file_id_of_fd(src) {
                if ctx.policy_fn.lock().await.is_id_denied(&id) {
                    action = NotifAction::Errno(libc::EACCES);
                }
            }
        }
    }

    if let Some(open) = &open {
        action = crate::procfs::net_dispatch::guard_injection(action, &notif, open, ctx).await;
    }

    // Counted only once no handler can still refuse or defer the fork.
    let mut fork_counted = false;
    if matches!(action, NotifAction::Continue) && arch::fork_like_syscalls().contains(&nr) {
        action = crate::resource::handle_fork(&notif, ctx, policy).await;
        fork_counted = matches!(action, NotifAction::Continue)
            && crate::resource::fork_counted_on_continue(&notif);
    }

    // Read without freezing so the sandbox keeps running while policy_fn
    // decides; `freeze_exec` re-reads it under the freeze before Continue.
    let exec_image = (matches!(action, NotifAction::Continue)
        && policy.features.argv_safety_required
        && crate::freeze::requires_freeze_on_continue(nr))
    .then(|| read_exec_image(&notif, fd));

    let wait = emit_policy_event(&notif, &action, exec_image.as_ref(), &ctx.policy_fn, fd).await;
    let prepared = Prepared {
        notif,
        action,
        fork_counted,
        exec_image,
    };
    match wait {
        Some(wait) => {
            let notif = prepared.notif;
            parked.spawn(&notif, async move {
                let verdict = wait.await;
                Parked::Approval(Box::new(prepared), verdict)
            });
        }
        None => finish_notification(prepared, None, ctx, fd, parked).await,
    }
}

/// TOCTOU-close for execve (issue #27): stop every task that could write
/// the caller's argv, then continue only if it still reads as judged.
fn freeze_exec(
    notif: &SeccompNotif,
    judged: &ExecImage,
    ctx: &super::ctx::SupervisorCtx,
    fd: RawFd,
    parked: &ParkedSet,
) -> (NotifAction, crate::freeze::SandboxFreeze) {
    // Without a killable wait any signal releases a parked caller, so the
    // freeze must stop it like any other task.
    let held = match ctx.policy.notif_wait_killable {
        true => parked.callers(fd),
        false => Vec::new(),
    };
    let skipped = held.iter().map(|&(tid, _)| tid).collect();
    // A skipped caller that died during the freeze could have had its tid
    // reused by a task the freeze then left running.
    let still_parked = || held.iter().all(|&(_, id)| id_valid(fd, id).is_ok());
    match crate::freeze::freeze_sandbox_for_execve(&ctx.processes, notif.pid as i32, &skipped) {
        Ok(freeze) if still_parked() && read_exec_image(notif, fd) == *judged => {
            (NotifAction::Continue, freeze)
        }
        Ok(freeze) => (NotifAction::Errno(libc::EPERM), freeze),
        Err(e) => {
            log::warn!(
                "argv-safety freeze failed for pid {}: {}; \
                 denying execve to preserve TOCTOU invariant",
                notif.pid,
                e
            );
            // Rollback could not release tasks that had not entered
            // ptrace-stop yet; carry them to the post-send reap.
            let pending = crate::freeze::SandboxFreeze {
                pending_tids: e.pending_tids,
                ..Default::default()
            };
            (NotifAction::Errno(libc::EPERM), pending)
        }
    }
}

async fn finish_notification(
    prepared: Prepared,
    verdict: Option<crate::policy_fn::Verdict>,
    ctx: &Arc<super::ctx::SupervisorCtx>,
    fd: RawFd,
    parked: &mut ParkedSet,
) {
    let policy = &ctx.policy;
    let Prepared {
        notif,
        mut action,
        fork_counted,
        exec_image,
    } = prepared;
    let nr = notif.data.nr as i64;

    use crate::policy_fn::Verdict;
    let held = matches!(&action, NotifAction::Prepared(operation) if operation.held);
    match verdict {
        Some(Verdict::DenyWith(errno)) => action = NotifAction::Errno(errno),
        // Only an answer opens a held operation; refuse it like any policy miss.
        Some(Verdict::Allow | Verdict::Audit) if held => {}
        _ if held => action = NotifAction::Errno(libc::ECONNREFUSED),
        // Approval::resolve turns a grant into Allow or Deny before it gets here.
        Some(Verdict::Deny | Verdict::Grant(_)) => action = NotifAction::Errno(libc::EPERM),
        _ => {}
    }

    if let NotifAction::Prepared(operation) = action {
        action = operation.execute();
    }

    if fork_counted && !matches!(action, NotifAction::Continue) {
        crate::resource::rollback_fork_count(&ctx.resource).await;
    }

    // Under argv safety, fork-like syscalls are traced for exactly
    // one ptrace event so ProcessIndex becomes complete before the new
    // child can run user code. That closes the race where a peer
    // process could exist without ever having produced a notification.
    let mut creation_trace = None;
    if matches!(action, NotifAction::Continue)
        && crate::resource::requires_process_creation_tracking(&notif, policy)
    {
        match crate::resource::prepare_process_creation_tracking(ctx, notif.pid as i32).await {
            Ok(trace) => {
                creation_trace = Some(trace);
            }
            Err(e) => {
                log::warn!(
                    "process-creation tracking failed for pid {}: {} \
                     — denying fork-like syscall to preserve argv TOCTOU invariant",
                    notif.pid,
                    e
                );
                if fork_counted {
                    crate::resource::rollback_fork_count(&ctx.resource).await;
                }
                action = NotifAction::Errno(libc::EPERM);
            }
        }
    }

    // Supervisor work decided after the verdict, such as an approved connect
    // or a FIFO open, answers with its result. Answering a fork or exec later
    // would skip its TOCTOU-closing work; neither is ever parked here.
    if let NotifAction::Defer(deferred) = action {
        if crate::freeze::requires_freeze_on_continue(nr)
            || crate::resource::requires_process_creation_tracking(&notif, policy)
        {
            let _ = send_response(fd, notif.id, NotifAction::Errno(libc::EPERM));
            return;
        }
        let id = notif.id;
        let deadline = tokio::time::Instant::now() + PARK_TIMEOUT;
        let offload = parked.offload.clone();
        parked.spawn(&notif, async move {
            Parked::Response(id, deferred.run_until(&offload, deadline).await)
        });
        return;
    }

    // From the freeze to its release nothing may await: the tracer is this
    // thread, and the loop must not release any parked task meanwhile.
    // Parked work keeps running, so its child-memory writes wait on the gate
    // until the kernel has copied argv.
    let gate = parked.offload.gate.clone();
    let send_result = {
        let mut exec_freeze = None;
        let mut _writes_held = None;
        if let (NotifAction::Continue, Some(judged)) = (&action, &exec_image) {
            _writes_held = Some(gate.exclusive());
            let (frozen_action, freeze) = freeze_exec(&notif, judged, ctx, fd, parked);
            action = frozen_action;
            exec_freeze = Some(freeze);
        }

        // Ignore error — child may have exited between recv and response.
        let exec_continued = exec_freeze.is_some() && matches!(action, NotifAction::Continue);
        let send_result = send_response(fd, notif.id, action);

        if let Some(freeze) = exec_freeze {
            if exec_continued && send_result.is_ok() {
                crate::freeze::release_after_exec(&freeze);
            } else {
                crate::freeze::detach_all(&freeze);
            }
            // Now that the response is out, the kernel wait holding any pending
            // task (the vfork parent waiting on this very execve) can clear;
            // reap the queued interrupts and detach.
            crate::freeze::reap_pending(&freeze.pending_tids);
        }
        send_result
    };

    if fork_counted && creation_trace.is_none() && send_result.is_err() {
        crate::resource::rollback_fork_count(&ctx.resource).await;
    }
    if let Some(trace) = creation_trace {
        if send_result.is_ok() {
            match crate::resource::finish_process_creation_tracking(trace).await {
                Ok(true) => {}
                Ok(false) => {
                    crate::resource::rollback_fork_count(&ctx.resource).await;
                }
                Err(e) => {
                    crate::resource::rollback_fork_count(&ctx.resource).await;
                    log::warn!(
                        "process-creation tracking completion failed for pid {}: {}",
                        notif.pid,
                        e
                    );
                }
            }
        } else {
            crate::resource::rollback_fork_count(&ctx.resource).await;
            crate::resource::abort_process_creation_tracking(trace).await;
        }
    }
}

async fn settle_parked(
    parked: Parked,
    ctx: &Arc<super::ctx::SupervisorCtx>,
    fd: RawFd,
    set: &mut ParkedSet,
) {
    match parked {
        Parked::Chain(mut state, action) => {
            if id_valid(fd, state.notif.id).is_err() {
                return;
            }
            let action = match action {
                NotifAction::Continue => state.chain.next().await,
                decided => decided,
            };
            settle_chain(*state, action, ctx, fd, set).await
        }
        Parked::Approval(prepared, verdict) => {
            finish_notification(*prepared, Some(verdict), ctx, fd, set).await
        }
        Parked::Response(id, action) => {
            let _ = send_response(fd, id, action);
        }
    }
}

// ============================================================
// Main supervisor loop
// ============================================================

/// Async event loop that processes seccomp notifications.
///
/// Runs until the notification fd is closed (child exits or filter is removed).
///
/// `pending_handlers` are user-supplied syscall handlers registered after all
/// builtin handlers.  For the default behaviour without any custom handlers
/// pass an empty `Vec`.
pub async fn supervisor(
    notif_fd: OwnedFd,
    ctx: Arc<super::ctx::SupervisorCtx>,
    pending_handlers: Vec<(i64, std::sync::Arc<dyn super::dispatch::Handler>)>,
    startup: tokio::sync::oneshot::Sender<io::Result<()>>,
) {
    // Register the notif fd with the Tokio IO driver so we can wait for
    // readiness via epoll instead of a dedicated blocking thread.
    // SAFETY: the AsyncFd holds a strong reference, so the fd outlives it.
    let async_fd = match unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(
            Arc::new(notif_fd),
            tokio::io::Interest::READABLE,
        )
    } {
        Ok(fd) => fd,
        Err(err) => {
            let _ = startup.send(Err(err.into()));
            return;
        }
    };
    let fd = async_fd.get_ref().as_raw_fd();

    // Build the dispatch table once at startup.
    let dispatch_table = Arc::new(super::dispatch::build_dispatch_table(
        &ctx.policy,
        &ctx.resource,
        &ctx,
        pending_handlers,
    ));

    // Try to enable sync wakeup (Linux 6.7+, ignore error on older kernels).
    try_set_sync_wakeup(fd);

    // The IO driver has the fd registered; subsequent block_on cycles
    // can resume this task and pick up readiness events. Tell the
    // caller it is safe to release the child.
    let _ = startup.send(Ok(()));

    // Periodic sweep as a defensive backstop in case pidfd-based
    // lifecycle cleanup misses an entry (e.g. pidfd_open failed for a
    // child on an old kernel, or its watcher panicked). At 5 minutes
    // this is cheap enough to leave on; the primary cleanup path is
    // still per-child pidfd readiness in `spawn_pid_watcher`.
    let gc = tokio::spawn(process_index_gc(Arc::clone(&ctx.processes)));

    let mut parked = ParkedSet::new(Arc::clone(async_fd.get_ref()), ctx.mem_gate.clone());

    // Edge-triggered drain: each `readable().await` returns once per
    // epoll edge, then we drain the kernel queue via `probe_notif_fd`
    // until empty. The drain is necessary because tokio's AsyncFd is
    // edge-triggered and `recv_notif` does not signal "would block",
    // so a burst of arrivals between two `readable().await` calls
    // would coalesce into a single wake event.
    //
    // Notifications are processed sequentially (not spawned) to avoid
    // mutex contention between concurrent handlers. Policy verdicts and
    // parked handlers resolve in `parked` and are answered here too.
    'outer: loop {
        let mut ready = tokio::select! {
            ready = async_fd.readable() => match ready {
                Ok(r) => r,
                Err(_) => break 'outer,
            },
            Some(done) = parked.join_next() => {
                settle_parked(done, &ctx, fd, &mut parked).await;
                continue;
            }
        };
        ready.clear_ready();
        drop(ready);

        loop {
            // A child that keeps the queue full must not postpone settled parks.
            if let Some(done) = parked.try_join_next() {
                settle_parked(done, &ctx, fd, &mut parked).await;
            }
            match probe_notif_fd(fd) {
                NotifFdState::Pending => {
                    let notif = match recv_notif(fd) {
                        Ok(n) => n,
                        Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                        // The notification the probe saw can be withdrawn
                        // before RECV picks it up: the target was killed
                        // while the notification was being generated
                        // (seccomp_unotify(2), RECV ENOENT). Other tasks'
                        // notifications may still be queued or coming, so
                        // this is an empty probe, not a dead fd. Breaking
                        // here retired the whole supervisor and parked
                        // every later intercepted syscall forever.
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                        Err(_) => break 'outer,
                    };
                    let gate = parked.offload.gate.clone();
                    gate.scope(handle_notification(
                        notif,
                        &ctx,
                        &dispatch_table,
                        fd,
                        &mut parked,
                    ))
                    .await;
                }
                NotifFdState::Empty => break,
                NotifFdState::Terminal => break 'outer,
            }
        }
    }

    gc.abort();
}

/// Periodic sweep that drops `ProcessIndex` entries for exited PIDs.
/// Per-process state hangs off these entries via `Arc`, so dropping
/// them releases everything in one step.
async fn process_index_gc(processes: Arc<super::state::ProcessIndex>) {
    let interval = std::time::Duration::from_secs(300);
    loop {
        tokio::time::sleep(interval).await;
        if processes.len() == 0 {
            continue;
        }
        processes.prune_dead();
    }
}

/// Spawn a per-child task that awaits the pidfd becoming readable
/// (process exit) and then runs unified cleanup across every
/// per-process supervisor map.
///
/// The watcher holds the pidfd via `AsyncFd<Arc<OwnedFd>>` — the kernel
/// fd stays alive for as long as tokio's IO driver has it registered,
/// whoever else shares the `Arc`. This avoids a TOCTOU where dropping
/// the fd from a separate map could let a recycled fd be deregistered
/// from epoll.
pub(crate) fn spawn_pid_watcher(
    ctx: Arc<super::ctx::SupervisorCtx>,
    key: super::state::PidKey,
    pidfd: Arc<std::os::unix::io::OwnedFd>,
) {
    tokio::spawn(async move {
        // SAFETY: the AsyncFd holds a strong reference, so the fd outlives it.
        let async_fd = match unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(pidfd, tokio::io::Interest::READABLE)
        } {
            Ok(f) => f,
            Err(_) => {
                // AsyncFd registration failed (extremely unusual);
                // fall back to immediate cleanup so we don't leak the
                // index entry. The process is still alive, so its slot
                // stays held until `release_exited_slots` sees it die.
                cleanup_pid(&ctx, key).await;
                return;
            }
        };
        // pidfd becomes readable when the process exits; we don't
        // read any data, so `readable()` is just an await point.
        let _ = async_fd.readable().await;
        crate::resource::release_process_slot(&ctx, key).await;
        cleanup_pid(&ctx, key).await;
    });
}

/// Drop the supervisor's per-process state for `key`. With every
/// per-process map living inside `PerProcessState` (owned by
/// `ProcessIndex`), this is a single unregister — the entry's `Arc`
/// drops here, and remaining clones held by in-flight handlers will
/// drop with their tasks, freeing `PerProcessState` automatically.
///
/// The exiting task's memory charge is credited back first: exit tears
/// down the address space without the munmap/brk events the accounting
/// learns from, so a process that dies holding memory (SIGKILL, a crash,
/// `_exit`) would otherwise leave its charge in the sandbox-wide total
/// forever, and enough such deaths would exhaust the budget and start
/// killing innocent workloads. Only a thread-group leader's entry carries
/// a charge, so crediting whatever this entry holds is self-limiting.
pub(crate) async fn cleanup_pid(ctx: &super::ctx::SupervisorCtx, key: super::state::PidKey) {
    if let Some((entry_key, state)) = ctx.processes.entry_for(key.pid) {
        if entry_key == key {
            let mut per = state.lock().await;
            let mut st = ctx.resource.lock().await;
            crate::resource::release_charge(&mut st, &mut per);
        }
    }
    ctx.processes.unregister(key);
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn test_offload() -> Offload {
        Offload {
            gate: super::super::gate::MemGate::default(),
            listener: Arc::new(std::fs::File::open("/dev/null").unwrap().into()),
        }
    }

    #[test]
    fn openat_how_matches_what_openat2_accepts() {
        let o_path = (libc::O_PATH | libc::O_DIRECTORY) as u64;
        assert_eq!(openat_how(o_path | libc::O_NONBLOCK as u64, 0), (o_path, 0));
        assert_eq!(openat_how(o_path | libc::O_RDWR as u64, 0), (o_path, 0));
        assert_eq!(openat_how(libc::O_RDONLY as u64, 0o755), (0, 0));
        let creat = (libc::O_WRONLY | libc::O_CREAT) as u64;
        assert_eq!(openat_how(creat, 0o100644), (creat, 0o644));
        let tmpfile = (libc::O_RDWR | libc::O_TMPFILE) as u64;
        assert_eq!(openat_how(tmpfile, 0o600), (tmpfile, 0o600));
        assert_eq!(openat_how(libc::O_DIRECTORY as u64, 0o600).1, 0);
        assert_eq!(openat_how(creat | 0x4000_0000, 0o644), (creat, 0o644));
        assert_eq!(openat_how(creat | (1 << 63), 0o644), (creat, 0o644));
    }

    #[test]
    fn fifo_writer_probe_sees_a_writer_and_consumes_nothing() {
        use std::os::unix::io::FromRawFd;
        let dir = tempfile::TempDir::new().unwrap();
        let fifo =
            std::ffi::CString::new(dir.path().join("f").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let raw = unsafe { libc::open(fifo.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        let pinned = unsafe { OwnedFd::from_raw_fd(raw) };

        assert!(blocks_until_a_partner_opens(&pinned, libc::O_RDONLY));
        assert!(blocks_until_a_partner_opens(&pinned, libc::O_WRONLY));
        assert!(!blocks_until_a_partner_opens(
            &pinned,
            libc::O_RDONLY | libc::O_NONBLOCK
        ));
        assert!(!blocks_until_a_partner_opens(&pinned, libc::O_RDWR));

        assert_eq!(
            reopen_pinned(&pinned, libc::O_WRONLY | libc::O_NONBLOCK).err(),
            Some(libc::ENXIO)
        );
        let reader = reopen_pinned(&pinned, libc::O_RDONLY | libc::O_NONBLOCK).unwrap();
        assert_eq!(fifo_has_writer(&reader), Ok(false));

        let writer = reopen_pinned(&pinned, libc::O_WRONLY | libc::O_NONBLOCK).unwrap();
        assert_eq!(
            fifo_has_writer(&reader),
            Ok(true),
            "an empty FIFO with a writer"
        );

        assert_eq!(
            unsafe { libc::write(writer.as_raw_fd(), b"data".as_ptr().cast(), 4) },
            4
        );
        assert_eq!(fifo_has_writer(&reader), Ok(true));
        clear_nonblock(&reader);
        let mut buf = [0u8; 8];
        let n = unsafe { libc::read(reader.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(
            &buf[..n as usize],
            b"data",
            "the probe should leave the data in the FIFO"
        );

        drop(writer);
        assert_eq!(fifo_has_writer(&reader), Ok(false));
    }
    use std::os::unix::io::FromRawFd;

    fn gettid() -> u32 {
        (unsafe { libc::syscall(libc::SYS_gettid) }) as u32
    }

    // ---- plan_exec_rewrite ----

    /// Fake child memory: whole zero-filled pages at FAKE_BASE, so the
    /// page-chunked readers never run off a mapped page mid-scan and a
    /// zero word naturally terminates a pointer array.
    const FAKE_BASE: u64 = 0x10000;
    const FD: &[u8] = b"/proc/self/fd/3\0"; // 16 bytes

    fn put(mem: &mut [u8], addr: u64, bytes: &[u8]) {
        let off = (addr - FAKE_BASE) as usize;
        mem[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn put_ptrs(mem: &mut [u8], addr: u64, ptrs: &[u64]) {
        for (i, &p) in ptrs.iter().enumerate() {
            put(mem, addr + 8 * i as u64, &p.to_ne_bytes());
        }
    }

    fn plan(
        mem: &[u8],
        path_ptr: u64,
        argv_ptr: u64,
        envp_ptr: u64,
    ) -> Result<ExecRewritePlan, NotifError> {
        let mut read = |addr: u64, len: usize| {
            let off = addr
                .checked_sub(FAKE_BASE)
                .ok_or_else(|| NotifError::Supervisor("read below fake memory".into()))?
                as usize;
            mem.get(off..off + len)
                .map(|s| s.to_vec())
                .ok_or_else(|| NotifError::Supervisor("read past fake memory".into()))
        };
        plan_exec_rewrite(&mut read, path_ptr, FD, argv_ptr, envp_ptr)
    }

    #[test]
    fn exec_rewrite_plain_when_no_string_overlaps() {
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./m\0");
        put(&mut mem, FAKE_BASE + 0x200, b"prog\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE + 0x200]);
        let p = plan(&mem, FAKE_BASE, FAKE_BASE + 0x800, 0).unwrap();
        assert_eq!(p.buf, FD);
        assert!(p.patches.is_empty());
    }

    #[test]
    fn exec_rewrite_relocates_aliased_argv0() {
        // The common shell case: execve path and argv[0] are the same buffer.
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./m\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE]);
        let p = plan(&mem, FAKE_BASE, FAKE_BASE + 0x800, 0).unwrap();
        assert_eq!(p.buf, [FD, b"./m\0".as_slice()].concat());
        assert_eq!(p.patches, vec![(FAKE_BASE + 0x800, FAKE_BASE + 16)]);
    }

    #[test]
    fn exec_rewrite_relocates_packed_argv1() {
        // argv[1] sits right after the path string, inside the fd-path
        // window; both strings must survive.
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./echo\0EXEC_OK\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE, FAKE_BASE + 7]);
        let p = plan(&mem, FAKE_BASE, FAKE_BASE + 0x800, 0).unwrap();
        assert_eq!(p.buf, [FD, b"./echo\0EXEC_OK\0".as_slice()].concat());
        assert_eq!(
            p.patches,
            vec![
                (FAKE_BASE + 0x800, FAKE_BASE + 16),
                (FAKE_BASE + 0x808, FAKE_BASE + 23),
            ]
        );
    }

    #[test]
    fn exec_rewrite_relocates_string_reaching_window_from_below() {
        // The path pointer aims into the tail of argv[0] ("echo" inside
        // "/bin/echo"): the whole string must be relocated.
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"/bin/echo\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE]);
        let p = plan(&mem, FAKE_BASE + 5, FAKE_BASE + 0x800, 0).unwrap();
        assert_eq!(p.buf, [FD, b"/bin/echo\0".as_slice()].concat());
        assert_eq!(p.patches, vec![(FAKE_BASE + 0x800, FAKE_BASE + 5 + 16)]);
    }

    #[test]
    fn exec_rewrite_skips_terminated_string_below_window() {
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"a\0");
        put(&mut mem, FAKE_BASE + 8, b"./m\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE]);
        let p = plan(&mem, FAKE_BASE + 8, FAKE_BASE + 0x800, 0).unwrap();
        assert_eq!(p.buf, FD);
        assert!(p.patches.is_empty());
    }

    #[test]
    fn exec_rewrite_relocates_envp_string() {
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./m\0K=V\0");
        put(&mut mem, FAKE_BASE + 0x200, b"prog\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE + 0x200]);
        put_ptrs(&mut mem, FAKE_BASE + 0x900, &[FAKE_BASE + 4]);
        let p = plan(&mem, FAKE_BASE, FAKE_BASE + 0x800, FAKE_BASE + 0x900).unwrap();
        assert_eq!(p.buf, [FD, b"K=V\0".as_slice()].concat());
        assert_eq!(p.patches, vec![(FAKE_BASE + 0x900, FAKE_BASE + 16)]);
    }

    #[test]
    fn exec_rewrite_window_growth_pulls_in_later_string() {
        // argv[1] starts past the fd path but inside the window once the
        // relocated argv[0] extends it.
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./m\0");
        put(&mut mem, FAKE_BASE + 18, b"Z\0");
        put_ptrs(&mut mem, FAKE_BASE + 0x800, &[FAKE_BASE, FAKE_BASE + 18]);
        let p = plan(&mem, FAKE_BASE, FAKE_BASE + 0x800, 0).unwrap();
        assert_eq!(p.buf, [FD, b"./m\0".as_slice(), b"Z\0".as_slice()].concat());
        assert_eq!(
            p.patches,
            vec![
                (FAKE_BASE + 0x800, FAKE_BASE + 16),
                (FAKE_BASE + 0x808, FAKE_BASE + 20),
            ]
        );
    }

    #[test]
    fn exec_rewrite_rejects_pointer_array_inside_window() {
        // The arrays cannot be moved (their addresses live in registers), so
        // a layout where the rewrite would smash them must fail closed.
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./m\0");
        put_ptrs(&mut mem, FAKE_BASE + 8, &[FAKE_BASE + 0x200]);
        put(&mut mem, FAKE_BASE + 0x200, b"prog\0");
        assert!(plan(&mem, FAKE_BASE, FAKE_BASE + 8, 0).is_err());
    }

    #[test]
    fn exec_rewrite_null_arrays() {
        let mut mem = vec![0u8; 4096];
        put(&mut mem, FAKE_BASE, b"./m\0");
        let p = plan(&mem, FAKE_BASE, 0, 0).unwrap();
        assert_eq!(p.buf, FD);
        assert!(p.patches.is_empty());
    }

    #[test]
    fn inject_failure_response_denies_not_continues() {
        // When fd injection fails, the supervisor must fail closed: deny the
        // syscall instead of letting it continue unmediated against the host
        // path (which would silently bypass chroot/file confinement).
        let file = std::fs::File::open("/").unwrap();
        let resp =
            inject_failure_resp(123, file.as_fd(), io::Error::from_raw_os_error(libc::EBADF));
        assert_eq!(resp.id, 123);
        assert_eq!(
            resp.flags & SECCOMP_USER_NOTIF_FLAG_CONTINUE,
            0,
            "fd-injection failure must not respond with CONTINUE"
        );
        assert_ne!(resp.error, 0, "fd-injection failure must be a denial");
        assert_eq!(resp.error, -libc::EACCES);
    }

    #[test]
    fn inject_failure_of_an_o_path_source_is_eopnotsupp() {
        let raw = unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let ebadf = || io::Error::from_raw_os_error(libc::EBADF);
        assert_eq!(
            inject_failure_resp(1, fd.as_fd(), ebadf()).error,
            -libc::EOPNOTSUPP
        );
        let enomem = io::Error::from_raw_os_error(libc::ENOMEM);
        assert_eq!(
            inject_failure_resp(1, fd.as_fd(), enomem).error,
            -libc::EACCES
        );
    }

    #[test]
    fn tgid_of_main_thread_is_own_pid() {
        // The main thread's tid equals the process pid, and its Tgid is the pid.
        assert_eq!(tgid_of(gettid()), Some(std::process::id()));
    }

    #[test]
    fn tgid_of_worker_thread_resolves_to_process() {
        // A non-leader thread's Tgid is the process pid, not its own tid.
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            tid_tx.send(gettid()).unwrap();
            done_rx.recv().ok(); // stay alive until the test has read /proc
        });
        let worker_tid = tid_rx.recv().unwrap();
        let pid = std::process::id();
        assert_ne!(worker_tid, pid, "worker tid must differ from pid");
        assert_eq!(tgid_of(worker_tid), Some(pid));
        done_tx.send(()).ok();
        h.join().unwrap();
    }

    #[test]
    fn dup_fd_from_pid_handles_worker_thread_fd() {
        use std::os::unix::io::AsRawFd;
        // Open an fd in a non-leader worker thread, then duplicate it by that
        // thread's tid. Exercises the tid->process pidfd resolution end to end
        // (PIDFD_THREAD on >=6.9, the /proc Tgid fallback on older kernels).
        let (info_tx, info_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let f = std::fs::File::open("/dev/null").unwrap();
            info_tx.send((gettid(), f.as_raw_fd())).unwrap();
            done_rx.recv().ok();
            drop(f);
        });
        let (worker_tid, fd) = info_rx.recv().unwrap();
        let dup = dup_fd_from_pid(worker_tid, fd);
        done_tx.send(()).ok();
        h.join().unwrap();
        assert!(
            dup.is_ok(),
            "dup_fd_from_pid for a worker-thread fd failed: {:?}",
            dup.err()
        );
    }

    #[test]
    fn read_child_cstr_returns_none_for_null_addr_or_zero_max_len() {
        // Smoke: addr == 0 short-circuits without touching the child.
        assert!(read_child_cstr(-1, 0, 0, 0, 4096).is_none());
        // max_len == 0 also short-circuits.
        assert!(read_child_cstr(-1, 0, 0, 0xdeadbeef, 0).is_none());
    }

    #[test]
    fn test_notif_action_debug() {
        // Ensure all variants implement Debug.
        let _ = format!("{:?}", NotifAction::Continue);
        let _ = format!("{:?}", NotifAction::Errno(1));
        let _ = format!(
            "{:?}",
            NotifAction::InjectFd {
                srcfd: 3,
                targetfd: 4
            }
        );
        // Use a real fd (dup'd from stderr) so OwnedFd can safely close it.
        let test_fd = unsafe { OwnedFd::from_raw_fd(libc::dup(2)) };
        let _ = format!(
            "{:?}",
            NotifAction::InjectFdSend {
                srcfd: test_fd,
                newfd_flags: 0
            }
        );
        let _ = format!("{:?}", NotifAction::ReturnValue(42));
        let _ = format!("{:?}", NotifAction::Hold);
        let _ = format!("{:?}", NotifAction::KillGroup { sig: 9, pgid: 1 });
        let _ = format!("{:?}", NotifAction::defer(async { NotifAction::Continue }));
    }

    #[tokio::test]
    async fn deferred_future_need_not_be_sync() {
        use std::cell::Cell;
        let action = NotifAction::defer(async move {
            let counter = Cell::new(0);
            counter.set(counter.get() + 41);
            tokio::task::yield_now().await;
            NotifAction::ReturnValue(counter.get() + 1)
        });
        let NotifAction::Defer(deferred) = action else {
            panic!("expected Defer")
        };
        assert!(matches!(deferred.run().await, NotifAction::ReturnValue(42)));
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_past_deadline_fails_with_eio() {
        let slow = Deferred::new(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            NotifAction::ReturnValue(7)
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        assert!(matches!(
            slow.run_until(&test_offload(), deadline).await,
            NotifAction::Errno(libc::EIO)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn patient_deferral_ignores_deadline() {
        let slow = Deferred::patient(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            NotifAction::ReturnValue(7)
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        assert!(matches!(
            slow.run_until(&test_offload(), deadline).await,
            NotifAction::ReturnValue(7)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn native_deferral_ignores_deadline() {
        let slow = Deferred::native(|| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            NotifAction::ReturnValue(7)
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1);
        assert!(matches!(
            slow.run_until(&test_offload(), deadline).await,
            NotifAction::ReturnValue(7)
        ));
    }

    #[tokio::test]
    async fn deferred_resolving_to_unexecuted_work_fails_with_eio() {
        let nested = Deferred::new(async { NotifAction::defer(async { NotifAction::Continue }) });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        assert!(matches!(
            nested.run_until(&test_offload(), deadline).await,
            NotifAction::Errno(libc::EIO)
        ));
    }

    #[test]
    fn content_memfd_roundtrips_content() {
        use std::io::Read;
        let fd = content_memfd(b"hello world", true).expect("content_memfd");
        // The fd is rewound to offset 0, so a plain read returns the content.
        let mut f = std::fs::File::from(fd);
        let mut buf = String::new();
        f.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "hello world");
    }

    #[test]
    fn content_memfd_sealed_applies_write_seal() {
        let fd = content_memfd(b"data", true).expect("content_memfd");
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals >= 0, "F_GET_SEALS failed");
        assert!(
            seals & libc::F_SEAL_WRITE != 0,
            "expected F_SEAL_WRITE on a sealed memfd, got {seals:#x}"
        );
    }

    #[test]
    fn content_memfd_unsealed_has_no_write_seal() {
        let fd = content_memfd(b"data", false).expect("content_memfd");
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals >= 0, "F_GET_SEALS failed");
        assert_eq!(
            seals & libc::F_SEAL_WRITE,
            0,
            "unsealed memfd must not carry a write seal, got {seals:#x}"
        );
    }

    #[test]
    fn inject_bytes_produces_sealed_cloexec_injectfdsend() {
        use std::io::Read;
        match NotifAction::inject_bytes(b"payload") {
            NotifAction::InjectFdSend { srcfd, newfd_flags } => {
                assert_eq!(newfd_flags, libc::O_CLOEXEC as u32);
                let seals = unsafe { libc::fcntl(srcfd.as_raw_fd(), libc::F_GET_SEALS) };
                assert!(seals & libc::F_SEAL_WRITE != 0, "inject_bytes must seal");
                let mut f = std::fs::File::from(srcfd);
                let mut buf = String::new();
                f.read_to_string(&mut buf).unwrap();
                assert_eq!(buf, "payload");
            }
            other => panic!("expected InjectFdSend, got {other:?}"),
        }
    }

    #[test]
    fn test_network_state_new() {
        let ns = super::super::state::NetworkState::new();
        assert!(matches!(ns.tcp_policy, NetworkPolicy::Unrestricted));
        assert!(matches!(ns.udp_policy, NetworkPolicy::Unrestricted));
        assert!(matches!(ns.icmp_policy, NetworkPolicy::Unrestricted));
        assert!(ns.port_map.is_empty());
    }

    #[test]
    fn test_time_random_state_new() {
        let tr = super::super::state::TimeRandomState::new(None, None);
        assert!(tr.time_offset.is_none());
        assert!(tr.random_streams.is_none());
    }

    #[test]
    fn test_resource_state_new() {
        let rs = super::super::state::ResourceState::new(1024 * 1024, 10);
        assert_eq!(rs.mem_used, 0);
        assert_eq!(rs.max_memory_bytes, 1024 * 1024);
        assert_eq!(rs.max_processes, 10);
    }

    #[test]
    fn test_process_vm_readv_self() {
        let data: u64 = 0xDEADBEEF_CAFEBABE;
        let addr = &data as *const u64 as u64;
        let pid = std::process::id();
        let result = read_child_mem_vm(pid, addr, 8);
        assert!(result.is_ok());
        let bytes = result.unwrap();
        let read_val = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
        assert_eq!(read_val, 0xDEADBEEF_CAFEBABE);
    }

    #[test]
    fn test_process_vm_writev_self() {
        let mut data: u64 = 0;
        let addr = &mut data as *mut u64 as u64;
        let pid = std::process::id();
        let payload = 0x1234567890ABCDEFu64.to_ne_bytes();
        let result = write_child_mem_vm(pid, addr, &payload);
        assert!(result.is_ok());
        assert_eq!(data, 0x1234567890ABCDEF);
    }

    /// The force-write path (`/proc/<pid>/mem`, FOLL_FORCE) must overwrite a
    /// read-only page where `process_vm_writev` (`write_child_mem_vm`) refuses.
    /// A read-only private page stands in for the `.rodata` path literal a child
    /// hands to chdir/execve — the exact case the chroot/cow rewrite sites hit.
    #[test]
    fn write_child_mem_proc_forces_past_readonly_page() {
        const PAGE: usize = 4096;
        let orig = b"/some/rodata/path\0";
        let newb = b"/proc/self/fd/7\0\0"; // fits within the page, near orig's len

        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED, "mmap failed");
        unsafe { std::ptr::copy_nonoverlapping(orig.as_ptr(), addr as *mut u8, orig.len()) };

        // Flip the page read-only: a normal store would now SIGSEGV, and
        // process_vm_writev honors the protection and fails.
        assert_eq!(
            unsafe { libc::mprotect(addr, PAGE, libc::PROT_READ) },
            0,
            "mprotect PROT_READ failed"
        );

        let pid = std::process::id();
        let uaddr = addr as u64;

        assert!(
            write_child_mem_vm(pid, uaddr, newb).is_err(),
            "process_vm_writev must fail on a read-only page"
        );

        // FOLL_FORCE via /proc/<pid>/mem copies-on-write past the RO page.
        write_child_mem_proc(pid, uaddr, newb)
            .expect("force-write through /proc/pid/mem must succeed on a read-only page");

        // The write landed at the target address (page is still RO-mapped, so a
        // plain read is fine and reflects the COW'd contents).
        let got = unsafe { std::slice::from_raw_parts(addr as *const u8, newb.len()) };
        assert_eq!(
            got, newb,
            "forced write must be visible at the target address"
        );

        unsafe { libc::munmap(addr, PAGE) };
    }

    #[test]
    fn denylist_blocks_matching_cidr_allows_rest() {
        use crate::network::IpCidr;
        let policy = NetworkPolicy::DenyList {
            cidrs: vec![(IpCidr::parse("10.0.0.0/8").unwrap(), PortAllow::Any)],
            any_ip_ports: HashSet::new(),
            deny_all: false,
        };
        assert!(!policy.allows("10.1.2.3".parse().unwrap(), 443)); // denied
        assert!(policy.allows("8.8.8.8".parse().unwrap(), 443)); // allowed
    }

    #[test]
    fn denylist_blocks_any_ip_port() {
        let mut ports = HashSet::new();
        ports.insert(25u16);
        let policy = NetworkPolicy::DenyList {
            cidrs: Vec::new(),
            any_ip_ports: ports,
            deny_all: false,
        };
        assert!(!policy.allows("8.8.8.8".parse().unwrap(), 25)); // denied
        assert!(policy.allows("8.8.8.8".parse().unwrap(), 80)); // allowed
    }

    #[test]
    fn denylist_specific_ports_on_cidr() {
        use crate::network::IpCidr;
        let mut ports = HashSet::new();
        ports.insert(443u16);
        let policy = NetworkPolicy::DenyList {
            cidrs: vec![(
                IpCidr::parse("1.2.3.4/32").unwrap(),
                PortAllow::Specific(ports),
            )],
            any_ip_ports: HashSet::new(),
            deny_all: false,
        };
        assert!(!policy.allows("1.2.3.4".parse().unwrap(), 443)); // denied
        assert!(policy.allows("1.2.3.4".parse().unwrap(), 80)); // allowed
    }

    #[test]
    fn allowlist_permits_matching_cidr_only() {
        use crate::network::IpCidr;
        let mut ports = HashSet::new();
        ports.insert(80u16);
        let policy = NetworkPolicy::AllowList {
            per_ip: HashMap::new(),
            cidrs: vec![(
                IpCidr::parse("10.0.0.0/8").unwrap(),
                PortAllow::Specific(ports),
            )],
            any_ip_ports: HashSet::new(),
        };
        assert!(policy.allows("10.1.2.3".parse().unwrap(), 80)); // in range, port ok
        assert!(!policy.allows("10.1.2.3".parse().unwrap(), 443)); // in range, wrong port
        assert!(!policy.allows("8.8.8.8".parse().unwrap(), 80)); // out of range
    }

    #[test]
    fn allowlist_cidr_all_ports() {
        use crate::network::IpCidr;
        let policy = NetworkPolicy::AllowList {
            per_ip: HashMap::new(),
            cidrs: vec![(IpCidr::parse("192.168.0.0/16").unwrap(), PortAllow::Any)],
            any_ip_ports: HashSet::new(),
        };
        assert!(policy.allows("192.168.5.5".parse().unwrap(), 9999)); // any port in range
        assert!(!policy.allows("10.0.0.1".parse().unwrap(), 9999)); // out of range
    }

    #[test]
    fn denylist_blocks_v4_mapped_ipv6_form_of_denied_ip() {
        // A dual-stack AF_INET6 socket connecting to ::ffff:169.254.169.254
        // reaches 169.254.169.254 over IPv4, so a v4 deny rule must match
        // the mapped form or the denylist is bypassable.
        use crate::network::IpCidr;
        let policy = NetworkPolicy::DenyList {
            cidrs: vec![(IpCidr::parse("169.254.169.254").unwrap(), PortAllow::Any)],
            any_ip_ports: HashSet::new(),
            deny_all: false,
        };
        assert!(!policy.allows("::ffff:169.254.169.254".parse().unwrap(), 80));
    }

    #[test]
    fn rule_in_v4_mapped_form_matches_the_v4_destination() {
        // Destinations are canonicalized to V4 before matching, so a rule
        // left in V6 form would never match and a deny would fail open.
        use crate::network::IpCidr;
        let rule = || {
            vec![(
                IpCidr::parse("::ffff:169.254.169.254").unwrap(),
                PortAllow::Any,
            )]
        };
        let deny = NetworkPolicy::DenyList {
            cidrs: rule(),
            any_ip_ports: HashSet::new(),
            deny_all: false,
        };
        let allow = NetworkPolicy::AllowList {
            per_ip: HashMap::new(),
            cidrs: rule(),
            any_ip_ports: HashSet::new(),
        };
        for dest in ["169.254.169.254", "::ffff:169.254.169.254"] {
            let dest = dest.parse().unwrap();
            assert!(!deny.allows(dest, 80));
            assert!(allow.allows(dest, 80));
        }
    }

    #[test]
    fn allowlist_accepts_v4_mapped_ipv6_form_of_allowed_ip() {
        // Mirror of the deny case: the mapped form is the same destination,
        // so a v4 allow entry must match it (per_ip and cidr paths both).
        use crate::network::IpCidr;
        let mut per_ip = HashMap::new();
        per_ip.insert("1.2.3.4".parse().unwrap(), PortAllow::Any);
        let policy = NetworkPolicy::AllowList {
            per_ip,
            cidrs: vec![(IpCidr::parse("10.0.0.0/8").unwrap(), PortAllow::Any)],
            any_ip_ports: HashSet::new(),
        };
        assert!(policy.allows("::ffff:1.2.3.4".parse().unwrap(), 443));
        assert!(policy.allows("::ffff:10.1.2.3".parse().unwrap(), 443));
        assert!(!policy.allows("::ffff:8.8.8.8".parse().unwrap(), 443));
    }

    #[test]
    fn rewrite_own_magic_prefix_preserves_dotdot_in_tail() {
        assert_eq!(
            rewrite_own_magic_prefix(b"/proc/self/cwd", 100, 100),
            Some((MagicBase::ChildCwd, Vec::new()))
        );
        assert_eq!(
            rewrite_own_magic_prefix(b"/proc/self/cwd/d/l/..", 100, 100),
            Some((MagicBase::ChildCwd, b"d/l/..".to_vec()))
        );
        assert_eq!(
            rewrite_own_magic_prefix(b"/proc/thread-self/./root/ws/parent", 101, 100),
            Some((MagicBase::HostRoot, b"ws/parent".to_vec()))
        );
        assert_eq!(
            rewrite_own_magic_prefix(b"/proc/100/task/101/fd/7/sub/..", 101, 100),
            Some((MagicBase::ChildFd(7), b"sub/..".to_vec()))
        );
        assert_eq!(
            rewrite_own_magic_prefix(b"/dev/fd/5/a/../b", 101, 100),
            Some((MagicBase::ChildFd(5), b"a/../b".to_vec()))
        );
        assert!(rewrite_own_magic_prefix(b"/proc/999999/cwd/parent", 101, 100).is_none());
        assert!(rewrite_own_magic_prefix(b"/proc/self/..", 101, 100).is_none());
        assert!(rewrite_own_magic_prefix(b"relative/proc/self/cwd", 101, 100).is_none());
    }

    #[test]
    fn pin_rename_target_resolves_symlink_before_dotdot_and_preserves_symlink_leaf() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::os::unix::io::FromRawFd;

        let tmp = tempfile::TempDir::new().unwrap();
        let ws = std::fs::canonicalize(tmp.path()).unwrap();
        let parent = ws.join("parent");
        let secretdir = parent.join("secretdir");
        let xdir = ws.join("x");
        let ddir = ws.join("d");
        std::fs::create_dir_all(&secretdir).unwrap();
        std::fs::create_dir_all(&xdir).unwrap();
        std::fs::create_dir_all(&ddir).unwrap();
        std::fs::write(secretdir.join("s.txt"), "TOP_SECRET").unwrap();
        std::fs::hard_link(secretdir.join("s.txt"), ws.join("hard_to_secret")).unwrap();
        symlink(&xdir, ddir.join("l")).unwrap();
        symlink(&parent, ddir.join("link_to_parent")).unwrap();

        let self_pid = std::process::id();
        let processes = super::super::state::ProcessIndex::new();
        let _ = processes.register(self_pid as i32);
        let pfs = super::super::state::PolicyFnState::new();
        pfs.denied.deny(&secretdir.to_string_lossy());
        pfs.denied.deny(&secretdir.join("s.txt").to_string_lossy());

        let policy = NotifPolicy {
            max_memory_bytes: 0,
            max_processes: 0,
            features: Default::default(),
            notif_wait_killable: true,
            time_offset: 0,
            num_cpus: None,
            sysfs: Default::default(),
            chroot_root: None,
            chroot_readable: vec![crate::grant::Grant::from(ws.as_path())],
            chroot_writable: vec![crate::grant::Grant::from(ws.as_path())],
            chroot_denied: Vec::new(),
            chroot_mounts: Vec::new(),
            chroot_mount_ro: Vec::new(),
            deterministic_dirs: false,
            virtual_hostname: None,
            uname: Default::default(),
            virtual_etc_hosts: String::new(),
            ca_inject_paths: Vec::new(),
            ca_inject_pem: None,
        };

        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        notif.pid = self_pid;

        let c_ws = std::ffi::CString::new(ws.as_os_str().as_bytes()).unwrap();
        let ws_fd = unsafe {
            libc::open(
                c_ws.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(ws_fd >= 0);
        let _ws_guard = unsafe { OwnedFd::from_raw_fd(ws_fd) };

        // 1. d/l/../parent where d/l -> ws/x resolves to ws/parent -> BLOCKED.
        let pinned_bypass =
            pin_rename_target(&notif, ws_fd as i64, b"d/l/../parent", &pfs, &processes).unwrap();
        assert_eq!(pinned_bypass.entry_real, parent);
        assert_eq!(
            deny_rename_verdict(&pinned_bypass, &policy, &pfs, &processes, self_pid),
            Some(libc::EACCES)
        );

        // 2. /proc/self/fd/<ws_fd>/parent -> BLOCKED.
        let proc_magic = format!("/proc/self/fd/{}/parent", ws_fd);
        let pinned_magic = pin_rename_target(
            &notif,
            libc::AT_FDCWD as i64,
            proc_magic.as_bytes(),
            &pfs,
            &processes,
        )
        .unwrap();
        assert_eq!(pinned_magic.entry_real, parent);
        assert_eq!(
            deny_rename_verdict(&pinned_magic, &policy, &pfs, &processes, self_pid),
            Some(libc::EACCES)
        );

        // 3. Symlink pointing to ancestor dir: moving the symlink itself is ALLOWED.
        let pinned_sym =
            pin_rename_target(&notif, ws_fd as i64, b"d/link_to_parent", &pfs, &processes).unwrap();
        assert_eq!(pinned_sym.entry_real, ddir.join("link_to_parent"));
        assert_eq!(
            deny_rename_verdict(&pinned_sym, &policy, &pfs, &processes, self_pid),
            None
        );

        // 4. Hardlink to denied file: nofollow FileId catches it when FIDs exist.
        let pinned_hard =
            pin_rename_target(&notif, ws_fd as i64, b"hard_to_secret", &pfs, &processes).unwrap();
        if crate::seccomp::state::file_id_of_path(&secretdir.join("s.txt").to_string_lossy())
            .is_some()
        {
            assert_eq!(
                deny_rename_verdict(&pinned_hard, &policy, &pfs, &processes, self_pid),
                Some(libc::EACCES)
            );
        }

        // 5. Parent outside writable grant -> BLOCKED.
        let outside_dir = tempfile::TempDir::new().unwrap();
        let outside_canon = std::fs::canonicalize(outside_dir.path()).unwrap();
        let outside_file = outside_canon.join("x");
        let pinned_out = pin_rename_target(
            &notif,
            libc::AT_FDCWD as i64,
            outside_file.as_os_str().as_bytes(),
            &pfs,
            &processes,
        )
        .unwrap();
        assert_eq!(
            deny_rename_verdict(&pinned_out, &policy, &pfs, &processes, self_pid),
            Some(libc::EACCES)
        );
    }
}
