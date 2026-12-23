//! What the kernel filter does for one sandbox: which syscalls reach the
//! supervisor, which are refused outright, and which are decided on their
//! arguments.

use syscalls::{Sysno, SysnoSet};

use crate::arch;
use crate::features::SandboxFeatures;
use crate::policy_fn::SyscallCategory;
use crate::sandbox::Sandbox;
use crate::seccomp::bpf::{self, jump, stmt};
use crate::sys::structs::{
    SockFilter, AF_INET, AF_INET6, BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K,
    BPF_LD, BPF_RET, BPF_W, CLONE_NS_FLAGS, DEFAULT_BLOCKLIST_SYSCALLS, EPERM, OFFSET_ARGS0_LO,
    OFFSET_ARGS1_LO, OFFSET_ARGS2_LO, OFFSET_NR, PR_SET_DUMPABLE, PR_SET_PTRACER,
    PR_SET_SECUREBITS, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SIOCETHTOOL, SIOCGIFADDR,
    SIOCGIFBRDADDR, SIOCGIFCONF, SIOCGIFDSTADDR, SIOCGIFFLAGS, SIOCGIFHWADDR, SIOCGIFINDEX,
    SIOCGIFNAME, SIOCGIFNETMASK, SOCK_DGRAM, SOCK_RAW, SOCK_TYPE_MASK, SYSV_IPC_BLOCKLIST_SYSCALLS,
    TIOCLINUX, TIOCSTI,
};

/// The seccomp filter of one sandbox, before it is encoded as cBPF.
pub(crate) struct FilterSpec {
    notify: Vec<u32>,
    deny: Vec<u32>,
    arg_block: Vec<SockFilter>,
}

impl FilterSpec {
    /// `handler_syscalls` are notified as well: the kernel raises nothing
    /// for a syscall the filter allows, so its handler would never fire.
    pub(crate) fn supervised(
        sandbox: &Sandbox,
        features: &SandboxFeatures,
        handler_syscalls: &[u32],
    ) -> Self {
        let deny = blocklist(sandbox);
        let mut notify = notify_syscalls(features, &deny);
        notify.extend_from_slice(handler_syscalls);
        notify.sort_unstable();
        notify.dedup();
        Self {
            notify,
            deny,
            arg_block: arg_block(features),
        }
    }

    /// Nothing is notified: for a process that has no supervisor of its own.
    pub(crate) fn deny_only(sandbox: &Sandbox, features: &SandboxFeatures) -> Self {
        Self {
            notify: Vec::new(),
            deny: blocklist(sandbox),
            arg_block: arg_block(features),
        }
    }

    /// Like [`Self::deny_only`], but leaves `ptrace`, `process_vm_*` and the
    /// like alone so a supervised sandbox nested inside still has the
    /// syscalls its supervisor needs.
    pub(crate) fn no_supervisor(sandbox: &Sandbox, features: &SandboxFeatures) -> Self {
        use crate::sys::structs::NO_SUPERVISOR_BLOCKLIST_SYSCALLS;
        Self {
            notify: Vec::new(),
            deny: resolve_blocklist(NO_SUPERVISOR_BLOCKLIST_SYSCALLS, sandbox),
            arg_block: arg_block(features),
        }
    }

    pub(crate) fn assemble(&self) -> std::io::Result<Vec<SockFilter>> {
        bpf::assemble_filter(&self.notify, &self.deny, &self.arg_block)
    }
}

// ============================================================
// Sandbox -> syscall lists
// ============================================================

#[derive(Default)]
struct SyscallList {
    nrs: Vec<u32>,
}

impl SyscallList {
    fn with(syscalls: &[i64]) -> Self {
        let mut list = Self::default();
        list.extend(syscalls);
        list
    }

    fn push(&mut self, nr: i64) {
        self.nrs.push(nr as u32);
    }

    fn extend(&mut self, syscalls: &[i64]) {
        self.nrs.extend(syscalls.iter().map(|&nr| nr as u32));
    }

    fn push_optional(&mut self, nr: Option<i64>) {
        if let Some(nr) = nr {
            self.push(nr);
        }
    }

    fn finish(mut self) -> Vec<u32> {
        self.nrs.sort_unstable();
        self.nrs.dedup();
        self.nrs
    }
}

const FORK_NOTIF_SYSCALLS: &[i64] = &[
    libc::SYS_clone,
    // A process that never makes another notified syscall still registers
    // on its way out, so its exit can release its process slot.
    libc::SYS_exit,
    libc::SYS_exit_group,
];

const BASE_NOTIF_SYSCALLS: &[i64] = &[
    // Signals reach the sandbox by process group, so the supervisor has to
    // see every group the sandbox makes or tries to join.
    libc::SYS_setsid,
    libc::SYS_setpgid,
];

const MEMORY_NOTIF_SYSCALLS: &[i64] = &[
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_brk,
    libc::SYS_mremap,
    // Only calls granting PROT_WRITE reach the supervisor; see arg_block.
    libc::SYS_mprotect,
    // exec destroys the address space and the kernel picks a fresh
    // randomized brk base, so brk accounting must observe it to drop the
    // old image's base; otherwise the new image's first brk is charged the
    // ASLR distance between the two heaps.
    libc::SYS_execve,
    libc::SYS_execveat,
];

const NETWORK_POLICY_SYSCALLS: &[i64] = &[
    libc::SYS_connect,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_bind,
];

// Also intercept openat so the supervisor can re-patch vDSO after exec.
const RANDOM_NOTIF_SYSCALLS: &[i64] = &[libc::SYS_getrandom, libc::SYS_openat];

// Also intercept openat so the supervisor gets a notification after exec
// and can re-patch the vDSO (exec replaces vDSO with a fresh copy).
const TIME_NOTIF_SYSCALLS: &[i64] = &[
    libc::SYS_clock_nanosleep,
    libc::SYS_timerfd_settime,
    libc::SYS_timer_settime,
    libc::SYS_openat,
];

// /proc virtualization + /etc/hosts virtualization (always on).
//
// `openat` carries the simple `(AT_FDCWD, "/proc/...")` and
// `(AT_FDCWD, "/etc/hosts")` spellings; `openat2` is the same shape
// on newer libcs; legacy `open(path, ...)` is the same path without a
// dirfd. The handlers normalize all three into a single absolute path
// check, so we have to put every variant on the notif list -- otherwise
// a caller that picks `open` or `openat2` slips past virtualization
// and reads the real on-disk file.
fn procfs_hosts_notif_syscalls() -> Vec<i64> {
    let mut v = vec![libc::SYS_openat, arch::SYS_OPENAT2, libc::SYS_getdents64];
    v.extend(
        [arch::sys_open(), arch::sys_getdents()]
            .into_iter()
            .flatten(),
    );
    v.push(libc::SYS_lseek);
    v.extend(crate::procfs::net_dispatch::metadata_syscalls());
    v
}

// Netlink virtualization (always on):
//   socket, bind, getsockname -- swap in a unix socketpair for AF_NETLINK
//   recvfrom, recvmsg         -- zero msg_name so glibc accepts the reply
//                                (kernel only writes sun_family on unix
//                                 recvmsg, leaving nl_pid uninitialized)
// Send traffic flows through the real socketpair untouched. A reused fd
// slot is recognised by the socket cookie, so close is not trapped.
const NETLINK_NOTIF_SYSCALLS: &[i64] = &[
    libc::SYS_socket,
    libc::SYS_bind,
    libc::SYS_getsockname,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
];

fn cow_path_syscalls() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_openat,
        // Left to the kernel, openat2 writes straight into the real workdir.
        arch::SYS_OPENAT2,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_unlinkat,
        libc::SYS_mkdirat,
        libc::SYS_mknodat,
        libc::SYS_renameat2,
        libc::SYS_symlinkat,
        libc::SYS_linkat,
        libc::SYS_fchmodat,
        arch::SYS_FCHMODAT2,
        libc::SYS_fchownat,
        libc::SYS_truncate,
        libc::SYS_utimensat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_faccessat,
        arch::SYS_FACCESSAT2,
        libc::SYS_readlinkat,
        libc::SYS_getdents64,
        libc::SYS_chdir,
        libc::SYS_getcwd,
    ];
    v.extend(
        [
            arch::sys_open(),
            arch::sys_unlink(),
            arch::sys_rmdir(),
            arch::sys_mkdir(),
            arch::sys_mknod(),
            arch::sys_rename(),
            // libc's rename() lands here on aarch64, which has no rename(2).
            arch::sys_renameat(),
            arch::sys_symlink(),
            arch::sys_link(),
            arch::sys_chmod(),
            arch::sys_chown(),
            arch::sys_lchown(),
            arch::sys_stat(),
            arch::sys_lstat(),
            arch::sys_access(),
            arch::sys_readlink(),
            arch::sys_getdents(),
        ]
        .into_iter()
        .flatten(),
    );
    v
}

fn chroot_path_syscalls() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_openat,
        // openat2 resolves paths like openat and must be mediated the same
        // way: left to the kernel, an absolute path resolves against the
        // host root rather than the rootfs.
        arch::SYS_OPENAT2,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_unlinkat,
        libc::SYS_mkdirat,
        libc::SYS_renameat2,
        libc::SYS_symlinkat,
        libc::SYS_linkat,
        libc::SYS_fchmodat,
        arch::SYS_FCHMODAT2,
        libc::SYS_fchownat,
        libc::SYS_truncate,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_faccessat,
        arch::SYS_FACCESSAT2,
        libc::SYS_readlinkat,
        libc::SYS_getdents64,
        libc::SYS_chdir,
        // fchdir carries no path, but it still moves the cwd that every
        // later relative path resolves against, so the supervisor has to
        // see it to keep its own notion in step.
        libc::SYS_fchdir,
        libc::SYS_getcwd,
        libc::SYS_statfs,
        libc::SYS_utimensat,
        // xattr family (path-based): must be mediated so that paths under an
        // fs_mount/chroot resolve to the real backing file rather than the
        // empty mount point (issue #84). The fd-based f*xattr variants need
        // no mediation; their fd already points at the resolved file.
        libc::SYS_getxattr,
        libc::SYS_lgetxattr,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_listxattr,
        libc::SYS_llistxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
    ];
    v.extend(
        [
            arch::sys_open(),
            arch::sys_stat(),
            arch::sys_lstat(),
            arch::sys_access(),
            arch::sys_readlink(),
            arch::sys_getdents(),
            arch::sys_unlink(),
            arch::sys_rmdir(),
            arch::sys_mkdir(),
            arch::sys_rename(),
            // Where the ABI has no plain rename(2), libc's rename() compiles
            // to renameat, so leaving it out left rename unmediated on
            // aarch64: an absolute path went to the kernel and resolved
            // against the host root instead of the rootfs.
            arch::sys_renameat(),
            arch::sys_symlink(),
            arch::sys_link(),
            arch::sys_chmod(),
            arch::sys_chown(),
            arch::sys_lchown(),
        ]
        .into_iter()
        .flatten(),
    );
    v
}

/// Syscalls gated by the deny-path precheck in `handle_notification`.
///
/// This is the single source of truth for deny-path enforcement scope: it
/// decides both which syscalls enter the notif BPF list when deny paths are
/// configured and which notifications run `is_path_denied_for_notif`.
///
/// symlinkat/symlink and mkdirat/mkdir are intentionally absent: creating a
/// symlink does not access its target, and mkdir cannot touch existing
/// content, so there is nothing to deny at creation time. A later open
/// through the created name resolves to the real target and is denied
/// race-free on the open path (issue #111).
pub(crate) fn fs_denied_path_syscalls() -> &'static [i64] {
    static SET: std::sync::OnceLock<Vec<i64>> = std::sync::OnceLock::new();
    SET.get_or_init(build_fs_denied_path_syscalls)
}

fn build_fs_denied_path_syscalls() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_openat,
        arch::SYS_OPENAT2,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_linkat,
        libc::SYS_renameat2,
        // A denied file must not be destroyed either: truncate(2) wipes its
        // content and unlinkat(2) (incl. AT_REMOVEDIR) deletes it, and both
        // take a path so the fd-based open deny never sees them.
        libc::SYS_truncate,
        libc::SYS_unlinkat,
    ];
    v.extend(
        [
            arch::sys_open(),
            arch::sys_link(),
            arch::sys_rename(),
            arch::sys_renameat(),
            arch::sys_unlink(),
            arch::sys_rmdir(),
        ]
        .into_iter()
        .flatten(),
    );
    v
}

/// Syscalls intercepted for policy_fn filesystem events.
///
/// Policy event lists must match what `emit_policy_event` can decode into a
/// `SyscallEvent`, so every field documented there fires for a policy_fn-only
/// sandbox instead of depending on COW, chroot, or network supervision
/// happening to intercept the syscall.
fn policy_file_event_syscalls() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_openat,
        arch::SYS_OPENAT2,
        libc::SYS_mkdirat,
        libc::SYS_mknodat,
        libc::SYS_unlinkat,
        libc::SYS_symlinkat,
        libc::SYS_linkat,
        libc::SYS_renameat2,
        libc::SYS_truncate,
    ];
    v.extend(
        [
            arch::sys_open(),
            arch::sys_mkdir(),
            arch::sys_mknod(),
            arch::sys_rmdir(),
            arch::sys_unlink(),
            arch::sys_symlink(),
            arch::sys_link(),
            arch::sys_rename(),
            arch::sys_renameat(),
        ]
        .into_iter()
        .flatten(),
    );
    v
}

const POLICY_NETWORK_EVENT_SYSCALLS: &[i64] = &[
    libc::SYS_connect,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_bind,
];

const POLICY_EXEC_EVENT_SYSCALLS: &[i64] = &[libc::SYS_execve, libc::SYS_execveat];

const PORT_REMAP_SYSCALLS: &[i64] = &[libc::SYS_bind, libc::SYS_getsockname];

/// Syscalls that need `SECCOMP_RET_USER_NOTIF`.
fn notify_syscalls(features: &SandboxFeatures, deny: &[u32]) -> Vec<u32> {
    let mut nrs = SyscallList::with(BASE_NOTIF_SYSCALLS);
    if features.fork_supervision {
        nrs.extend(FORK_NOTIF_SYSCALLS);
        nrs.push_optional(arch::sys_vfork());

        // Bare fork(2) creates a process like any clone: left out of the
        // filter it would never be counted against the process limit.
        nrs.push_optional(arch::sys_fork());
    }

    if features.memory_limit {
        nrs.extend(MEMORY_NOTIF_SYSCALLS);
        // shmget is in notif only when SysV IPC is allowed. The BPF
        // layout puts notif JEQs before deny JEQs, so a syscall on
        // both lists would notify (RET_USER_NOTIF) and silently
        // bypass the kernel-level deny. When extra_allow_syscalls does not contain "sysv_ipc",
        // shmget belongs only on the blocklist.
        if features.sysv_ipc_allowed {
            nrs.push(libc::SYS_shmget);
        }
    }

    if features.network_supervision {
        nrs.extend(NETWORK_POLICY_SYSCALLS);
    } else if features.unix_fs_gate && (!features.landlock_unix_gate || features.chroot) {
        // Named-unix gate: trap connect() (stream) and sendto()/sendmsg()/
        // sendmmsg() (datagram) so reaching a unix socket outside the fs-write
        // grants is denied, even when no IP network rules are present. Landlock
        // before ABI v9 cannot gate this, and under chroot no Landlock can,
        // since the kernel would resolve the address on the host. Handlers bail cheaply on addr-less
        // (connected) sends.
        nrs.push(libc::SYS_connect);
        nrs.push(libc::SYS_sendto);
        nrs.push(libc::SYS_sendmsg);
        nrs.push(libc::SYS_sendmmsg);
    }

    if features.random_seed {
        nrs.extend(RANDOM_NOTIF_SYSCALLS);
    }

    if features.time_start {
        nrs.extend(TIME_NOTIF_SYSCALLS);
    }

    nrs.extend(&procfs_hosts_notif_syscalls());
    // Without these the kernel never raises the notifications and the layer
    // silently never answers.
    if features.vfs {
        nrs.extend(&crate::vfs::notif_syscalls());
    }
    nrs.extend(NETLINK_NOTIF_SYSCALLS);
    // A notified syscall would bypass the deny.
    if !deny.contains(&(libc::SYS_sysinfo as u32)) {
        nrs.push(libc::SYS_sysinfo);
    }

    // Virtualize sched_getaffinity so nproc/sysconf agree with /proc/cpuinfo
    if features.virtual_cpu_count {
        nrs.push(libc::SYS_sched_getaffinity);
    }
    if features.virtual_hostname {
        nrs.extend(&[libc::SYS_uname, libc::SYS_openat]);
    }

    // COW filesystem interception (seccomp-based, unprivileged)
    if features.cow {
        nrs.extend(&cow_path_syscalls());
    }

    // Chroot path interception
    if features.chroot {
        nrs.extend(&chroot_path_syscalls());
    }

    // Explicit deny-paths need path-bearing syscalls intercepted.
    if features.fs_denies {
        nrs.extend(&fs_denied_path_syscalls());
    }

    // Dynamic policy callback: intercept what the event emitter can decode
    // for each subscribed category.
    if features.policy_events.contains(SyscallCategory::Filesystem) {
        nrs.extend(&policy_file_event_syscalls());
        // ctx.deny_path() needs every syscall a static deny would gate.
        nrs.extend(fs_denied_path_syscalls());
    }
    if features.policy_events.contains(SyscallCategory::Network) {
        nrs.extend(POLICY_NETWORK_EVENT_SYSCALLS);
    }
    if features.policy_events.contains(SyscallCategory::Exec) {
        nrs.extend(POLICY_EXEC_EVENT_SYSCALLS);
    }

    // Port remapping
    if features.port_remap {
        nrs.extend(PORT_REMAP_SYSCALLS);
    }

    nrs.finish()
}

/// Resolve `base` syscall names plus policy extras (and SysV IPC syscalls when
/// `policy.allows_sysv_ipc()` is false) to a deduplicated, ascending list of
/// numbers for the current architecture. Extras naming a syscall group
/// expand to the group's members.
///
/// A `SysnoSet` accumulates the membership: it dedups inherently (so SysV IPC
/// folds in with a plain `insert`) and iterates in ascending syscall order.
/// Names that do not exist on this architecture resolve to nothing and are
/// skipped, so the result stays arch-correct.
fn resolve_blocklist(base: &[&str], policy: &Sandbox) -> Vec<u32> {
    let extra_denies =
        policy.extra_deny_syscalls.iter().flat_map(
            |name| match crate::sys::structs::syscall_group(name) {
                Some(members) => members.iter().copied().collect::<Vec<_>>(),
                None => vec![name.as_str()],
            },
        );
    let mut set: SysnoSet = base
        .iter()
        .copied()
        .chain(extra_denies)
        .filter_map(|n| n.parse::<Sysno>().ok())
        .collect();
    if !policy.allows_sysv_ipc() {
        for name in SYSV_IPC_BLOCKLIST_SYSCALLS {
            if let Ok(sysno) = name.parse::<Sysno>() {
                set.insert(sysno);
            }
        }
    }
    set.iter().map(|s| s.id() as u32).collect()
}

/// Resolve the default syscall blocklist plus policy extras to numbers.
///
/// SysV IPC syscalls are appended to the resolved blocklist when
/// `policy.allows_sysv_ipc()` is false.
pub(crate) fn blocklist(policy: &Sandbox) -> Vec<u32> {
    resolve_blocklist(DEFAULT_BLOCKLIST_SYSCALLS, policy)
}

/// Self-contained BPF blocks that decide a syscall on its arguments:
///   - clone: block namespace creation flags
///   - clone3: refuse with ENOSYS so callers fall back to clone
///   - ioctl: block TIOCSTI, TIOCLINUX, SIOCGIF*, SIOCETHTOOL
///   - prctl: block PR_SET_DUMPABLE, PR_SET_SECUREBITS, PR_SET_PTRACER
///   - socket: block SOCK_RAW/SOCK_DGRAM on AF_INET/AF_INET6 (with type mask)
///   - mprotect: allow without notifying unless PROT_WRITE is granted
fn arg_block(features: &SandboxFeatures) -> Vec<SockFilter> {
    let ret_errno = SECCOMP_RET_ERRNO | EPERM as u32;
    let nr_clone = libc::SYS_clone as u32;
    let nr_ioctl = libc::SYS_ioctl as u32;
    let nr_prctl = libc::SYS_prctl as u32;
    let nr_socket = libc::SYS_socket as u32;

    let mut insns: Vec<SockFilter> = Vec::new();

    // --- clone: block namespace creation flags ---
    // 5 instructions:
    //   LD NR
    //   JEQ clone -> +0, skip 3
    //   LD arg0
    //   JSET NS_FLAGS -> +0, skip 1
    //   RET ERRNO
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_clone, 0, 3));
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARGS0_LO));
    insns.push(jump(
        BPF_JMP | BPF_JSET | BPF_K,
        CLONE_NS_FLAGS as u32,
        0,
        1,
    ));
    insns.push(stmt(BPF_RET | BPF_K, ret_errno));

    // --- clone3: not available ---
    // Its flags sit in a struct in user memory, which BPF cannot read, and a
    // supervisor that reads them races a CLONE_VM peer rewriting the struct
    // before the kernel does. ENOSYS sends libc to clone, checked above.
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    insns.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone3 as u32,
        0,
        1,
    ));
    insns.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
    ));

    // --- ioctl: block dangerous commands ---
    // Block terminal injection (TIOCSTI, TIOCLINUX) and network interface
    // enumeration ioctls (SIOCGIF*, SIOCETHTOOL) to complement NETLINK_ROUTE
    // virtualization.
    // Layout: LD NR, JEQ ioctl (skip 1 + N*2), LD arg1, [JEQ cmd, RET ERRNO] * N
    let dangerous_ioctls: &[u32] = &[
        TIOCSTI as u32,
        TIOCLINUX as u32,
        SIOCGIFNAME as u32,
        SIOCGIFCONF as u32,
        SIOCGIFFLAGS as u32,
        SIOCGIFADDR as u32,
        SIOCGIFDSTADDR as u32,
        SIOCGIFBRDADDR as u32,
        SIOCGIFNETMASK as u32,
        SIOCGIFHWADDR as u32,
        SIOCGIFINDEX as u32,
        SIOCETHTOOL as u32,
    ];
    let n_ioctls = dangerous_ioctls.len();
    let skip_count = (1 + n_ioctls * 2) as u8;
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_ioctl, 0, skip_count));
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARGS1_LO));
    for &cmd in dangerous_ioctls {
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, cmd, 0, 1));
        insns.push(stmt(BPF_RET | BPF_K, ret_errno));
    }

    // --- prctl: block dangerous options ---
    // Layout: LD NR, JEQ prctl (skip 1 + N*2), LD arg0, [JEQ op, RET ERRNO] * N
    let dangerous_prctl_ops: &[u32] = &[PR_SET_DUMPABLE, PR_SET_SECUREBITS, PR_SET_PTRACER];
    let n_ops = dangerous_prctl_ops.len();
    let skip_count = (1 + n_ops * 2) as u8;
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_prctl, 0, skip_count));
    insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARGS0_LO));
    for &op in dangerous_prctl_ops {
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, op, 0, 1));
        insns.push(stmt(BPF_RET | BPF_K, ret_errno));
    }

    // --- socket: block SOCK_RAW and/or SOCK_DGRAM on AF_INET/AF_INET6 ---
    //
    // SOCK_RAW is unconditionally denied. Sandlock does not expose
    // raw ICMP: packet-crafting capabilities aren't part of the XOA
    // threat model, and destination filtering at `sendto` can't be
    // honestly enforced for raw sockets (the agent controls the IP
    // header). Workloads that need ping should use the kernel ping
    // socket (SOCK_DGRAM + IPPROTO_ICMP) via an `icmp://...` rule.
    //
    // SOCK_DGRAM is denied only when no net rule exists at all. Once any
    // `--net-allow`/`--net-deny` rule is present, connect/sendto/sendmsg/
    // sendmmsg are trapped and destination-checked per protocol, and a
    // protocol with no rule resolves to an empty allowlist that denies
    // every destination — so creation itself is harmless and must be
    // permitted: glibc's getaddrinfo creates UDP sockets for its RFC 3484
    // address-sorting probes (connect, never send), and blocking those
    // breaks name resolution for TCP-only rule sets. Gating stays at
    // socket() only for the no-rules sandbox, where nothing traps sends.
    // This must NOT widen to HTTP-ACL-only configs: their empty net_allow
    // resolves the UDP policy to Unrestricted, so creation would mean
    // unrestricted UDP egress. Approvable rules count: their destinations
    // are held for approval, so the socket must exist to be approved.
    let mut blocked_types: Vec<u32> = Vec::new();
    blocked_types.push(SOCK_RAW);
    if !features.net_allow_present && !features.net_deny {
        blocked_types.push(SOCK_DGRAM);
    }

    if !blocked_types.is_empty() {
        let n = blocked_types.len();
        // Instructions after domain checks: 2 (load+AND) + N (JEQs) + 1 (RET)
        let after_domain = 2 + n + 1;
        // Total after NR check: 3 (load domain + 2 JEQs) + after_domain
        let skip_all = (3 + after_domain) as u8;

        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_socket, 0, skip_all));
        // Load domain (arg0)
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARGS0_LO));
        // AF_INET -> skip to type check (jump over AF_INET6 check)
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0));
        // AF_INET6 -> type check; else skip everything remaining
        insns.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            AF_INET6,
            0,
            after_domain as u8,
        ));
        // Load type (arg1) and mask off SOCK_NONBLOCK|SOCK_CLOEXEC
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARGS1_LO));
        insns.push(stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK));
        // Check each blocked type
        for (i, &sock_type) in blocked_types.iter().enumerate() {
            let remaining = n - i - 1;
            // Match -> jump to RET ERRNO (skip 'remaining' JEQs ahead)
            // No match on last type -> skip past RET ERRNO (jf=1)
            // No match on non-last -> check next type (jf=0)
            let jf: u8 = if remaining == 0 { 1 } else { 0 };
            insns.push(jump(
                BPF_JMP | BPF_JEQ | BPF_K,
                sock_type,
                remaining as u8,
                jf,
            ));
        }
        // Deny return (reached by any matching JEQ)
        insns.push(stmt(BPF_RET | BPF_K, ret_errno));
    }

    // (raw ICMP carve-out removed: SOCK_RAW is unconditionally denied
    // by the blocked_types block above. Sandlock does not expose raw
    // sockets; ping uses the SOCK_DGRAM kernel ping socket via an
    // `icmp://...` rule, gated by host `ping_group_range`.)

    // --- mprotect: notify only when PROT_WRITE is being granted ---
    // A reservation becomes real memory when it turns writable, which is
    // the only mprotect the accounting cares about. JITs flip code pages
    // RW <-> RX constantly; the RX half must not pay a supervisor trip.
    // mprotect(addr, len, prot): prot is arg2
    if features.memory_limit {
        let nr_mprotect = libc::SYS_mprotect as u32;
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr_mprotect, 0, 3));
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARGS2_LO));
        insns.push(jump(
            BPF_JMP | BPF_JSET | BPF_K,
            libc::PROT_WRITE as u32,
            1,
            0,
        ));
        insns.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }

    insns
}

#[cfg(test)]
mod tests;
