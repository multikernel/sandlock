// Domain-specific state structs — each domain is locked independently so
// handlers only contend on the state they actually need. Per-process
// state is bundled into a single `PerProcessState` owned by
// `ProcessIndex`; cleanup on exit is just dropping the entry's `Arc`.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;

/// Resource-limit runtime state shared across notification handlers.
pub struct ResourceState {
    /// Process slots in use: reserved when a fork is allowed, released
    /// when the process it created exits.
    pub proc_count: u32,
    /// Peak concurrent process count observed since sandbox start.
    pub peak_proc_count: u32,
    /// Maximum allowed concurrent processes (`u32::MAX` = unlimited).
    pub max_processes: u32,
    /// Estimated anonymous memory usage (bytes).
    pub mem_used: u64,
    /// Peak anonymous memory usage observed since sandbox start (bytes).
    pub peak_mem_used: u64,
    /// Maximum allowed anonymous memory (bytes).
    pub max_memory_bytes: u64,
    /// Exponentially-weighted load average.
    pub load_avg: crate::procfs::LoadAvg,
}

impl ResourceState {
    /// Create a new resource state with the given limits.
    pub fn new(max_memory_bytes: u64, max_processes: u32) -> Self {
        Self {
            proc_count: 0,
            peak_proc_count: 1, // root process always exists; handle_fork counts children only
            max_processes,
            mem_used: 0,
            peak_mem_used: 0,
            max_memory_bytes,
            load_avg: crate::procfs::LoadAvg::new(),
        }
    }
}

// ============================================================
// ProcfsState — /proc virtualization state
// ============================================================

/// /proc virtualization runtime state. Per-notification process state
/// lives in `ProcessIndex`; this struct only holds truly global
/// virtualization state.
pub struct ProcfsState {
    pub created_at: std::time::Duration,
    /// Tells a patched vDSO from the fresh one an exec maps.
    pub(crate) vdso_mark: Option<crate::vdso::PatchMark>,
}

impl ProcfsState {
    pub fn new() -> Self {
        Self {
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
            vdso_mark: None,
        }
    }
}

// ============================================================
// PidKey — stable per-process identity
// ============================================================

/// Stable process identity. Numeric pid plus the start_time that
/// distinguishes a specific process instance from any future recycle
/// of the same pid slot.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PidKey {
    /// Numeric PID observed by seccomp notification.
    pub pid: i32,
    /// Process start time from /proc/<pid>/stat field 22.
    pub start_time: u64,
}

/// Read the thread-group leader pid (TGID) containing `tid` from
/// `/proc/<tid>/status`. `None` when the task is gone or /proc is
/// unreadable; callers decide what that means for them.
pub(crate) fn read_tgid_of_tid(tid: i32) -> Option<i32> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", tid)).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Read the parent pid (field 4 of `/proc/<pid>/stat`) for `pid`.
/// `None` when the task is gone or /proc is unreadable.
pub(crate) fn read_ppid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    // Skip past "pid (comm)": comm may contain spaces and parens, but the
    // last ") " in the line ends it. The first token after it is the state,
    // and the parent pid follows.
    let rest = stat.rsplit_once(") ")?.1;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Read the process start time (field 22 of /proc/<pid>/stat) for `pid`.
/// Returns None if the process is gone or /proc is not readable.
pub(crate) fn read_pid_start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    // Skip past "pid (comm)" — comm may contain spaces and parens, but the
    // last ") " in the line ends the comm field.
    let rest = stat.rsplit_once(") ")?.1;
    // The first token after "(comm) " is field 3; field 22 is therefore nth(19).
    rest.split_whitespace().nth(19)?.parse().ok()
}

// ============================================================
// PerProcessState — bundled per-process supervisor state
// ============================================================

/// All per-process supervisor state for one tracked child. One
/// instance lives per `PidKey`, owned by `ProcessIndex` behind an
/// `Arc<AsyncMutex<…>>`. Cleanup on process exit is one operation:
/// `ProcessIndex::unregister` drops the index's `Arc`, and the
/// supervisor's per-handler clones drop along with their tasks.
#[derive(Default)]
pub struct PerProcessState {
    /// Logical cwd while the process is chdir'd into a COW-only
    /// directory. None means "use kernel-reported cwd".
    pub virtual_cwd: Option<String>,
    /// Recorded brk base for memory accounting. None until first brk.
    pub brk_base: Option<u64>,
    /// Anonymous memory (bytes) charged to this address space and not
    /// yet credited back. Only the thread-group leader's entry carries a
    /// charge: threads share one address space, so all accounting for a
    /// task is routed to its leader via [`ProcessIndex::addr_space_state`].
    /// Credited back to the global total when the address space goes away
    /// (exec replaces it, or the process exits).
    pub mem_charged: u64,
    /// Seeded random bytes, from the first request on. Like the memory
    /// charge, only the thread-group leader's entry carries it.
    pub(crate) random: Option<crate::random::ProcessStream>,
}

// ============================================================
// ProcessIndex — tracked processes + per-process state
// ============================================================

/// Registry for tracked sandbox processes plus their per-process
/// supervisor state.
///
/// In the default supervisor this is populated lazily from seccomp
/// notifications. When `policy_fn` is active, fork-like syscalls are
/// additionally traced for one ptrace creation event so children are
/// inserted here before they can run user code; this makes the index
/// complete for argv-safety freezes.
///
/// Maps the kernel's numeric `pid` (the value that arrives in seccomp
/// notifications) to the canonical `PidKey` plus an
/// `Arc<AsyncMutex<PerProcessState>>` holding everything per-process.
/// Held behind an internal `std::sync::RwLock` so the read-mostly hot
/// paths (`key_for`, `contains`, `entry_for`, `/proc` virtualization)
/// avoid an async mutex on every notification, and so `ProcessIndex`
/// doesn't need its own outer wrapper in `SupervisorCtx`. Lock guards
/// are `!Send` and the compiler will reject holding one across an
/// `.await`, which keeps callers honest.
///
/// Ownership of each child's pidfd lives with the per-child watcher
/// task, not with this index. That keeps the kernel fd alive for as
/// long as the `AsyncFd` registration in the tokio IO driver does,
/// and avoids a race where dropping the fd from the index could
/// deregister a recycled fd from epoll.
pub struct ProcessIndex {
    inner: std::sync::RwLock<HashMap<i32, ProcessEntry>>,
    /// Pidfds of the registered processes that hold a process-limit slot.
    /// Kept apart from `ProcessEntry`, which can be dropped while the
    /// process is still alive.
    slots: std::sync::Mutex<HashMap<PidKey, Arc<OwnedFd>>>,
}

/// A task's current directory as the sandbox believes it to be: the
/// path `getcwd` should report, in whatever namespace the child sees
/// (the virtual path under chroot, the real path otherwise).
///
/// `None` means the task has never moved, so the kernel's own cwd is
/// still authoritative. Shared behind an `Arc` the way the kernel
/// shares `fs_struct`, so a chdir in one thread is seen by its
/// siblings. Kept outside `PerProcessState` (and behind a std mutex)
/// because path resolution reads it from synchronous helpers.
pub type SharedCwd = Arc<std::sync::Mutex<Option<PathBuf>>>;

#[derive(Clone)]
struct ProcessEntry {
    key: PidKey,
    /// Thread-group leader of this task; equals `key.pid` for a
    /// single-threaded process. Read once at registration and kept
    /// outside the async mutex so address-space lookups need only the
    /// index's read lock.
    tgid: i32,
    state: Arc<AsyncMutex<PerProcessState>>,
    cwd: SharedCwd,
}

impl ProcessIndex {
    pub fn new() -> Self {
        Self {
            inner: std::sync::RwLock::new(HashMap::new()),
            slots: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Record that `key` holds a process-limit slot until `pidfd` reports
    /// its exit.
    pub fn hold_slot(&self, key: PidKey, pidfd: Arc<OwnedFd>) {
        if let Ok(mut slots) = self.slots.lock() {
            slots.insert(key, pidfd);
        }
    }

    /// Give up the slot held by `key`. True only for the first caller, so
    /// the exit watcher and `release_exited_slots` cannot both count it.
    pub fn release_slot(&self, key: PidKey) -> bool {
        self.slots
            .lock()
            .map(|mut slots| slots.remove(&key).is_some())
            .unwrap_or(false)
    }

    /// Give up the slots of processes that have already exited, returning
    /// how many. The exit watchers run asynchronously, so a parent that
    /// reaps a child and forks again at once would otherwise beat them to
    /// `handle_fork` and be refused a slot the kernel already shows free.
    pub fn release_exited_slots(&self) -> u32 {
        let Ok(mut slots) = self.slots.lock() else {
            return 0;
        };
        let keys: Vec<PidKey> = slots.keys().copied().collect();
        let mut fds: Vec<libc::pollfd> = keys
            .iter()
            .map(|key| libc::pollfd {
                fd: slots[key].as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 0) };
        if ready <= 0 {
            return 0;
        }
        let mut released = 0;
        for (key, fd) in keys.iter().zip(&fds) {
            if fd.revents != 0 && slots.remove(key).is_some() {
                released += 1;
            }
        }
        released
    }

    /// Register a process by reading its start_time once and
    /// allocating its `PerProcessState`. Returns the canonical key,
    /// or None if the process is already gone. The caller is
    /// responsible for keeping the pidfd alive — the per-child
    /// watcher task does this via `AsyncFd<OwnedFd>`.
    pub fn register(&self, pid: i32) -> Option<PidKey> {
        let start_time = read_pid_start_time(pid)?;
        let key = PidKey { pid, start_time };
        // Unreadable /proc means the task is its own address space as far
        // as accounting is concerned: better local than misrouted.
        let tgid = read_tgid_of_tid(pid).unwrap_or(pid);
        let entry = ProcessEntry {
            key,
            tgid,
            state: Arc::new(AsyncMutex::new(PerProcessState::default())),
            cwd: self.inherited_cwd(pid, tgid),
        };
        self.inner.write().ok()?.insert(pid, entry);
        Some(key)
    }

    /// The cwd cell a task starts life with.
    ///
    /// A thread joins its leader's cell, because the kernel hands
    /// pthreads a shared `fs_struct` and one thread's chdir moves its
    /// siblings. Anything else copies the parent's current value, which
    /// is what `fork(2)` does. Thread-group membership stands in for
    /// `CLONE_FS` here, the same approximation `addr_space_state` makes
    /// for `CLONE_VM`: a bare `clone(CLONE_FS)` without `CLONE_THREAD`
    /// gets a private copy instead of sharing. An untracked parent
    /// leaves the child at None, which falls back to the kernel's cwd.
    fn inherited_cwd(&self, pid: i32, tgid: i32) -> SharedCwd {
        let ppid = if tgid == pid { read_ppid(pid) } else { None };
        let Ok(guard) = self.inner.read() else {
            return SharedCwd::default();
        };
        if tgid != pid {
            if let Some(leader) = guard.get(&tgid) {
                return Arc::clone(&leader.cwd);
            }
        }
        let parent_cwd = ppid
            .and_then(|p| guard.get(&p))
            .and_then(|e| e.cwd.lock().ok().and_then(|c| c.clone()));
        Arc::new(std::sync::Mutex::new(parent_cwd))
    }

    /// The cwd cell to read or write for `pid`.
    ///
    /// A task without an entry of its own falls back to its
    /// thread-group leader: `pidfd_open` on a non-leader tid needs
    /// `PIDFD_THREAD` (Linux 6.9), so `register_pid_if_new` can leave a
    /// thread unregistered. Since threads share one `fs_struct`, the
    /// leader's cell is the correct answer for them, not an
    /// approximation. Only that miss pays for the extra /proc read.
    fn cwd_cell(&self, pid: i32) -> Option<SharedCwd> {
        if let Ok(guard) = self.inner.read() {
            if let Some(entry) = guard.get(&pid) {
                return Some(Arc::clone(&entry.cwd));
            }
        }
        let tgid = read_tgid_of_tid(pid)?;
        if tgid == pid {
            return None;
        }
        let guard = self.inner.read().ok()?;
        guard.get(&tgid).map(|e| Arc::clone(&e.cwd))
    }

    /// The cwd this task believes it is in, or None when the task is
    /// untracked or has never moved.
    pub fn virtual_cwd(&self, pid: i32) -> Option<PathBuf> {
        let cell = self.cwd_cell(pid)?;
        let cwd = cell.lock().ok()?.clone();
        cwd
    }

    /// Record where this task now believes it is. Silently does nothing
    /// for an untracked pid: the fallback is the kernel's own cwd.
    pub fn set_virtual_cwd(&self, pid: i32, cwd: PathBuf) {
        if let Some(cell) = self.cwd_cell(pid) {
            if let Ok(mut slot) = cell.lock() {
                *slot = Some(cwd);
            }
        }
    }

    /// Look up the canonical PidKey for a notification's raw pid.
    /// Returns None if this pid was never registered (e.g. pidfd_open
    /// failed at fork) — callers should fall back to a no-op.
    pub fn key_for(&self, pid: i32) -> Option<PidKey> {
        self.inner.read().ok()?.get(&pid).map(|e| e.key)
    }

    /// Look up both the PidKey and the per-process state handle for
    /// `pid`. Returns None if the pid isn't tracked. The caller locks
    /// the returned `Arc<AsyncMutex<…>>` to read or mutate.
    pub fn entry_for(&self, pid: i32) -> Option<(PidKey, Arc<AsyncMutex<PerProcessState>>)> {
        self.inner
            .read()
            .ok()?
            .get(&pid)
            .map(|e| (e.key, Arc::clone(&e.state)))
    }

    /// Per-address-space state for `pid`: the thread-group leader's
    /// entry when `pid` is a thread, otherwise its own. Memory
    /// accounting keys off this because threads share one address
    /// space — charging each thread separately would let every thread's
    /// first brk go free and would credit a live heap back when one
    /// thread exits. Falls back to the task's own entry when the leader
    /// is untracked. A thread without an entry of its own (see `cwd_cell`)
    /// still gets its leader's.
    pub fn addr_space_state(&self, pid: i32) -> Option<Arc<AsyncMutex<PerProcessState>>> {
        let tgid = self.tgid_of(pid).or_else(|| read_tgid_of_tid(pid))?;
        let guard = self.inner.read().ok()?;
        let entry = guard.get(&tgid).or_else(|| guard.get(&pid))?;
        Some(Arc::clone(&entry.state))
    }

    /// Nearest tracked ancestor of `pid`. A forked child that has made no
    /// notified syscall is untracked, so the direct parent may be missing.
    pub(crate) fn tracked_parent(&self, pid: i32) -> Option<i32> {
        std::iter::successors(read_ppid(pid), |&p| read_ppid(p)).find(|&p| self.contains(p))
    }

    /// Cheap tracked-process test — used by /proc virtualization to
    /// gate access to `/proc/<pid>/...` paths and by getdents filtering.
    pub fn contains(&self, pid: i32) -> bool {
        self.inner
            .read()
            .map(|g| g.contains_key(&pid))
            .unwrap_or(false)
    }

    /// Thread-group leader of a tracked task: what `/proc/self` means to it.
    pub fn tgid_of(&self, pid: i32) -> Option<i32> {
        self.inner.read().ok()?.get(&pid).map(|e| e.tgid)
    }

    /// Number of tracked processes (for /proc/loadavg total).
    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Largest tracked pid (for /proc/loadavg last_pid).
    pub fn max_pid(&self) -> Option<i32> {
        self.inner.read().ok()?.keys().copied().max()
    }

    /// Snapshot the set of tracked pids. Used by getdents filtering
    /// where the caller needs O(1) lookups inside a loop and would
    /// otherwise have to re-acquire the read lock per entry.
    pub fn pids_snapshot(&self) -> HashSet<i32> {
        self.inner
            .read()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Processes seen so far. Unlike `ResourceState::proc_count` this needs
    /// no fork interception: a process registers on its first notified
    /// syscall, which the dynamic loader's opens make immediate.
    pub fn process_count(&self) -> u32 {
        self.tgids_snapshot().len() as u32
    }

    /// Distinct thread groups in the index. Entries are keyed by the
    /// notifying task's tid, so one group can appear under several keys.
    pub fn tgids_snapshot(&self) -> HashSet<i32> {
        self.inner
            .read()
            .map(|g| g.values().map(|e| e.tgid).collect())
            .unwrap_or_default()
    }

    /// Remove a process from the index. The per-process state's
    /// `Arc` reference held by the index drops here; remaining clones
    /// (e.g. a handler that's mid-execution for that pid) will drop
    /// when they go out of scope, and the inner `PerProcessState`
    /// frees automatically.
    pub fn unregister(&self, key: PidKey) {
        if let Ok(mut g) = self.inner.write() {
            // Only clear if the entry still points at this key. A PID
            // recycled with a fresh start_time may already have
            // overwritten the entry via register(); we must not stomp it.
            if g.get(&key.pid).map(|e| e.key) == Some(key) {
                g.remove(&key.pid);
            }
        }
    }

    /// Defensive sweep: drop entries whose process is gone (or whose
    /// start_time has changed). Called from a low-frequency backstop
    /// task in case a pidfd watcher failed to spawn or the kernel
    /// didn't deliver the readability event.
    pub fn prune_dead(&self) {
        let candidates: Vec<(i32, PidKey)> = match self.inner.read() {
            Ok(g) => g.iter().map(|(p, e)| (*p, e.key)).collect(),
            Err(_) => return,
        };
        let mut dead = Vec::new();
        for (pid, key) in candidates {
            match read_pid_start_time(pid) {
                Some(st) if st == key.start_time => continue,
                _ => dead.push(key),
            }
        }
        if dead.is_empty() {
            return;
        }
        if let Ok(mut g) = self.inner.write() {
            for key in dead {
                if g.get(&key.pid).map(|e| e.key) == Some(key) {
                    g.remove(&key.pid);
                }
            }
        }
    }
}

impl Default for ProcessIndex {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================
// CowState — copy-on-write filesystem state (global only)
// ============================================================

/// Global COW state. Per-process COW state (virtual cwd)
/// lives in `PerProcessState`.
pub struct CowState {
    /// Seccomp-based COW branch (None if COW disabled).
    #[cfg(feature = "cow")]
    pub branch: Option<crate::cow::seccomp::SeccompCowBranch>,
}

impl CowState {
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "cow")]
            branch: None,
        }
    }
}

// ============================================================
// NetworkState — network policy and port remapping state
// ============================================================

/// The resolved allow and static deny layers applied to one destination.
/// Allow is resolved with legacy `policy_fn` priority (per-PID override >
/// live policy > static per-protocol allowlist); deny is always the static
/// per-protocol denylist, applied after the allow verdict, so a dynamic
/// override can never erase it and deny always wins.
#[derive(Debug, Clone)]
pub(crate) struct NetworkPolicyLayers {
    /// Effective allow policy after legacy dynamic resolution.
    pub allow: crate::seccomp::notif::NetworkPolicy,
    /// Static default-allow deny layer, or unrestricted when no denylist is
    /// active for this protocol.
    pub deny: crate::seccomp::notif::NetworkPolicy,
}

impl NetworkPolicyLayers {
    /// True when no destination can pass either layer.
    pub(crate) fn denies_everything(&self) -> bool {
        self.allow.denies_everything() || self.deny.denies_everything()
    }
}

/// Network policy and port-remapping state. Holds separate allow and deny
/// `NetworkPolicy` layers per L4 protocol: the on-behalf handler picks the
/// matching pair based on the dup'd fd's `SO_PROTOCOL`.
pub struct NetworkState {
    /// Allow layer for TCP destinations (`tcp://...` and bare-form rules;
    /// bare specs expand to a TCP + UDP pair at parse time).
    pub tcp_policy: crate::seccomp::notif::NetworkPolicy,
    /// Static deny layer for TCP destinations.
    pub tcp_deny_policy: crate::seccomp::notif::NetworkPolicy,
    /// Allow layer for UDP destinations (`udp://...` and bare-form rules).
    pub udp_policy: crate::seccomp::notif::NetworkPolicy,
    /// Static deny layer for UDP destinations.
    pub udp_deny_policy: crate::seccomp::notif::NetworkPolicy,
    /// Allow layer for ICMP destinations (`icmp://...` rules). ICMP rules
    /// carry no ports, so every entry uses `PortAllow::Any` and the
    /// effective check is IP-only.
    pub icmp_policy: crate::seccomp::notif::NetworkPolicy,
    /// Static deny layer for ICMP destinations.
    pub icmp_deny_policy: crate::seccomp::notif::NetworkPolicy,
    /// Port binding and remapping tracker.
    pub port_map: crate::port_remap::PortMap,
    /// Bind allow layer. `None` means bind is in deny-only mode; `Some` may
    /// contain an empty `Ports` list for the default-deny allow-only mode.
    /// The on-behalf `bind()` runs in the supervisor, outside the child's
    /// Landlock domain, so the kernel rules never see it and this layer is
    /// the only allow enforcer there. `None` = unrestricted (deny-only
    /// mode or `'*'`); `Some(empty)` = the default deny-all.
    pub bind_allow_ports: Option<crate::sandbox::BindPorts>,
    /// `--net-deny-bind`: TCP ports the sandbox may NOT bind (default-allow
    /// denylist). The on-behalf `bind()` handler rejects a TCP bind to any
    /// port in this set with `EACCES`; empty = no bind denylist.
    pub bind_deny_ports: HashSet<u16>,
    /// Per-process network rules from `PolicyContext::restrict_pid`, applied
    /// on top of the live policy.
    pub pid_net_overrides:
        std::sync::Arc<std::sync::RwLock<HashMap<u32, crate::network::NetRuleSet>>>,
    /// HTTP ACL proxy address (None if HTTP ACL not active).
    pub http_acl_addr: Option<std::net::SocketAddr>,
    /// TCP ports to intercept and redirect to the HTTP ACL proxy.
    pub http_acl_ports: HashSet<u16>,
    /// Shared map for recording original destination IPs on proxy redirect.
    pub http_acl_orig_dest: Option<crate::transparent_proxy::OrigDestMap>,
}

impl NetworkState {
    pub fn new() -> Self {
        Self {
            tcp_policy: crate::seccomp::notif::NetworkPolicy::Unrestricted,
            tcp_deny_policy: crate::seccomp::notif::NetworkPolicy::Unrestricted,
            udp_policy: crate::seccomp::notif::NetworkPolicy::Unrestricted,
            udp_deny_policy: crate::seccomp::notif::NetworkPolicy::Unrestricted,
            icmp_policy: crate::seccomp::notif::NetworkPolicy::Unrestricted,
            icmp_deny_policy: crate::seccomp::notif::NetworkPolicy::Unrestricted,
            port_map: crate::port_remap::PortMap::new(),
            bind_allow_ports: Some(crate::sandbox::BindPorts::default()),
            bind_deny_ports: HashSet::new(),
            pid_net_overrides: std::sync::Arc::new(std::sync::RwLock::new(HashMap::new())),
            http_acl_addr: None,
            http_acl_ports: HashSet::new(),
            http_acl_orig_dest: None,
        }
    }

    /// Get the effective allow and deny policy layers for the task `tid` and
    /// protocol.
    ///
    /// With a `policy_fn`, the live rules replace the static allowlist, so an
    /// empty live set denies everything; a per-process override narrows them
    /// further. Deny is always the static per-protocol denylist, applied after
    /// the allow verdict, so a dynamic rule can never erase it.
    fn pid_net_rules(&self, tid: u32) -> Option<crate::network::NetRuleSet> {
        let overrides = self.pid_net_overrides.read().ok()?;
        if overrides.is_empty() {
            return None;
        }
        // Overrides are keyed by process; the notification names a thread.
        let tgid = read_tgid_of_tid(tid as i32).map_or(tid, |t| t as u32);
        overrides.get(&tgid).cloned()
    }

    /// What an approval could still open for `tid`: the approvable rules,
    /// narrowed by its per-process override.
    pub(crate) fn approvable_network_policy(
        &self,
        tid: u32,
        protocol: crate::sandbox::Protocol,
        live_policy: &std::sync::RwLock<crate::policy_fn::LivePolicy>,
    ) -> crate::seccomp::notif::NetworkPolicy {
        let live = live_policy.read().unwrap();
        match self.pid_net_rules(tid) {
            Some(pid) => live.net_approvable.intersect(&pid).policy(protocol),
            None => live.net_approvable.policy(protocol),
        }
    }

    pub(crate) fn effective_network_policy(
        &self,
        tid: u32,
        protocol: crate::sandbox::Protocol,
        live_policy: Option<&std::sync::Arc<std::sync::RwLock<crate::policy_fn::LivePolicy>>>,
    ) -> NetworkPolicyLayers {
        use crate::sandbox::Protocol;
        let deny = match protocol {
            Protocol::Tcp => self.tcp_deny_policy.clone(),
            Protocol::Udp => self.udp_deny_policy.clone(),
            Protocol::Icmp => self.icmp_deny_policy.clone(),
        };
        let pid_rules = self.pid_net_rules(tid);
        let live = live_policy.and_then(|lp| lp.read().ok());
        let dynamic = match (live.as_ref(), pid_rules) {
            (Some(live), Some(pid)) => Some(live.net_allow.intersect(&pid).policy(protocol)),
            (Some(live), None) => Some(live.net_allow.policy(protocol)),
            (None, Some(pid)) => Some(pid.policy(protocol)),
            (None, None) => None,
        };
        if let Some(allow) = dynamic {
            return NetworkPolicyLayers { allow, deny };
        }
        let allow = match protocol {
            Protocol::Tcp => self.tcp_policy.clone(),
            Protocol::Udp => self.udp_policy.clone(),
            Protocol::Icmp => self.icmp_policy.clone(),
        };
        NetworkPolicyLayers { allow, deny }
    }
}

// ============================================================
// TimeRandomState — deterministic time/random state
// ============================================================

/// Time offset and deterministic random state.
pub struct TimeRandomState {
    /// Clock offset for time virtualization.
    pub time_offset: Option<i64>,
    /// Per-process random streams (seeded from policy).
    pub(crate) random_streams: Option<crate::random::RandomStreams>,
}

impl TimeRandomState {
    pub fn new(time_offset: Option<i64>, random_seed: Option<u64>) -> Self {
        Self {
            time_offset,
            random_streams: random_seed.map(crate::random::RandomStreams::new),
        }
    }
}

// ============================================================
// DeniedSet — denied paths plus captured file identities
// ============================================================

/// The filesystem deny set: path prefixes plus the file-handle identities
/// captured when each path was denied.
///
/// The path set is the primary, race-free boundary enforced at `open`. The
/// identity set makes the deny robust against namespace games (hardlinks,
/// renames, and pre-existing aliases): a [`FileId`] is the kernel file handle,
/// which encodes the inode and a generation number, so it travels with the
/// file's identity rather than the name used to reach it and is immune to
/// inode reuse. An open is denied if the opened file's identity matches, no
/// matter which path led to it. With `AT_HANDLE_FID` the kernel encodes an
/// identity FID for essentially every filesystem (generic inode FID where
/// NFS-export ops are absent); the rare path that still fails captures no
/// identity and relies on the always-on path prefix.
#[derive(Default)]
struct DeniedInner {
    /// Original paths passed to `deny()`, mapped to `(distinct_canonical_path, file_id)`
    /// captured at deny-time so `allow()` removes only what that entry recorded even if a
    /// symlink is later retargeted or deleted.
    entries: HashMap<String, (Option<String>, Option<FileId>)>,
    /// Active denied path prefixes (lexical origins + distinct canonical forms),
    /// reference-counted across `entries`.
    paths: HashMap<String, usize>,
    /// Active denied file identities, reference-counted across `entries`.
    ids: HashMap<FileId, usize>,
}

#[derive(Default)]
pub struct DeniedSet {
    inner: std::sync::RwLock<DeniedInner>,
}

fn dec_count<K, Q>(map: &mut HashMap<K, usize>, key: &Q)
where
    K: Eq + std::hash::Hash + std::borrow::Borrow<Q>,
    Q: Eq + std::hash::Hash + ?Sized,
{
    if let Some(count) = map.get_mut(key) {
        if *count <= 1 {
            map.remove(key);
        } else {
            *count -= 1;
        }
    }
}

/// A file's stable identity: its kernel file handle, keyed by the superblock
/// device so identical handles from different filesystems cannot collide.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct FileId {
    dev: u64,
    handle_type: i32,
    handle: Vec<u8>,
}

/// Identity of a path, following symlinks (the open will resolve to the same
/// target). `None` if it cannot be resolved or no handle can be encoded. The
/// `(handle_type, handle)` FID comes from [`crate::sys::fs::file_handle`]; it is
/// keyed by the superblock `dev` so handles from different filesystems cannot
/// collide.
pub(crate) fn file_id_of_path(path: &str) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(path).ok()?.dev();
    let c = std::ffi::CString::new(path).ok()?;
    let (handle_type, handle) =
        crate::sys::fs::file_handle(libc::AT_FDCWD, &c, libc::AT_SYMLINK_FOLLOW)?;
    Some(FileId {
        dev,
        handle_type,
        handle,
    })
}

/// Identity of an open fd.
pub(crate) fn file_id_of_fd(fd: std::os::unix::io::RawFd) -> Option<FileId> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    let empty = std::ffi::CString::new("").ok()?;
    let (handle_type, handle) = crate::sys::fs::file_handle(fd, &empty, libc::AT_EMPTY_PATH)?;
    Some(FileId {
        dev: st.st_dev as u64,
        handle_type,
        handle,
    })
}

/// Identity of the directory entry `(dirfd, name)` without following a final
/// symlink. Used for `rename` targets so renaming a symlink that points to a
/// denied file only inspects the link inode itself, while hardlinks still share
/// the target inode identity.
pub(crate) fn file_id_at_nofollow(
    dirfd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
) -> Option<FileId> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return None;
    }
    let (handle_type, handle) = crate::sys::fs::file_handle(dirfd, name, 0)?;
    Some(FileId {
        dev: st.st_dev as u64,
        handle_type,
        handle,
    })
}

/// Canonicalize `path` if it exists, or canonicalize its deepest existing
/// ancestor and re-append the trailing normal components so denies written
/// through a symlinked parent also match resolved paths even before the leaf
/// is created.
fn canonicalize_best_effort(path: &std::path::Path) -> Option<std::path::PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if let Ok(c) = std::fs::canonicalize(path) {
        return Some(c);
    }
    let mut cur = path;
    let mut tail = Vec::new();
    loop {
        let name = cur.file_name()?;
        tail.push(name.to_os_string());
        cur = cur.parent()?;
        if let Ok(mut base) = std::fs::canonicalize(cur) {
            for comp in tail.into_iter().rev() {
                if comp == std::ffi::OsStr::new("..") {
                    return None;
                }
                if comp != std::ffi::OsStr::new(".") {
                    base.push(comp);
                }
            }
            return Some(base);
        }
    }
}

impl DeniedSet {
    /// Deny `path` (and its subtree, by prefix). Also records the canonical
    /// form when it resolves through a symlink and captures the file's handle
    /// identity if it exists now, so the deny still applies after the file is
    /// hardlinked, accessed through the resolved target, or renamed.
    pub fn deny(&self, path: &str) {
        let canon = canonicalize_best_effort(std::path::Path::new(path))
            .and_then(|c| c.into_os_string().into_string().ok())
            .filter(|c| c != path);
        let id = file_id_of_path(path);
        if let Ok(mut inner) = self.inner.write() {
            if let Some((old_canon, old_id)) = inner.entries.remove(path) {
                dec_count(&mut inner.paths, path);
                if let Some(ref c) = old_canon {
                    dec_count(&mut inner.paths, c);
                }
                if let Some(ref fid) = old_id {
                    dec_count(&mut inner.ids, fid);
                }
            }
            *inner.paths.entry(path.to_string()).or_insert(0) += 1;
            if let Some(ref c) = canon {
                *inner.paths.entry(c.clone()).or_insert(0) += 1;
            }
            if let Some(ref fid) = id {
                *inner.ids.entry(fid.clone()).or_insert(0) += 1;
            }
            inner.entries.insert(path.to_string(), (canon, id));
        }
    }

    /// Stop denying `path`, decrementing reference counts for the canonical
    /// form and file identity captured when `path` was denied so shared targets
    /// remain denied while another alias is active and retargeted or deleted
    /// symlinks still clean up accurately.
    pub fn allow(&self, path: &str) {
        if let Ok(mut inner) = self.inner.write() {
            if let Some((old_canon, old_id)) = inner.entries.remove(path) {
                dec_count(&mut inner.paths, path);
                if let Some(ref c) = old_canon {
                    dec_count(&mut inner.paths, c);
                }
                if let Some(ref fid) = old_id {
                    dec_count(&mut inner.ids, fid);
                }
            }
        }
    }

    /// True if `path` is at or beneath a denied path (lexical prefix).
    pub fn is_path_denied(&self, path: &str) -> bool {
        self.inner.read().is_ok_and(|inner| {
            let path = std::path::Path::new(path);
            inner
                .paths
                .keys()
                .any(|d| path.starts_with(std::path::Path::new(d)))
        })
    }

    /// True if `path` is an ancestor of (or equal to) any denied path.
    ///
    /// Renaming an ancestor directory would move nested denied paths to a
    /// new lexical location outside their prefix rules, so rename syscalls
    /// must reject targets matching this predicate.
    pub fn is_ancestor_of_denied(&self, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        self.inner.read().is_ok_and(|inner| {
            let path = std::path::Path::new(path);
            inner
                .paths
                .keys()
                .any(|d| std::path::Path::new(d).starts_with(path))
        })
    }

    /// True if `id` is a denied file identity (catches hardlinks, renames, and
    /// pre-existing aliases regardless of the path used).
    pub(crate) fn is_id_denied(&self, id: &FileId) -> bool {
        self.inner
            .read()
            .is_ok_and(|inner| inner.ids.contains_key(id))
    }

    /// Whether any deny rule is in effect.
    pub fn is_empty(&self) -> bool {
        self.inner
            .read()
            .map_or(true, |inner| inner.paths.is_empty() && inner.ids.is_empty())
    }

    /// Snapshot of the currently-denied path prefixes (sorted, deduped).
    /// Used by the control-socket `config` verb to reflect dynamic
    /// `policy_fn`-issued `deny_path()` calls in the effective policy.
    pub fn denied_paths(&self) -> Vec<String> {
        self.inner.read().map_or(Vec::new(), |inner| {
            let mut v: Vec<String> = inner.paths.keys().cloned().collect();
            v.sort();
            v.dedup();
            v
        })
    }
}

// ============================================================
// PolicyFnState — dynamic policy callback state
// ============================================================

/// Dynamic policy callback state.
pub struct PolicyFnState {
    pub(crate) verdict_timeout: Option<std::time::Duration>,
    pub(crate) cancellation: tokio_util::sync::CancellationToken,
    pub(crate) events: crate::policy_fn::CategorySet,
    /// Event sender for dynamic policy callback (None if no policy_fn).
    pub event_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::policy_fn::PolicyMsg>>,
    /// Shared live policy for dynamic updates (None if no policy_fn).
    pub live_policy: Option<std::sync::Arc<std::sync::RwLock<crate::policy_fn::LivePolicy>>>,
    /// Dynamically denied paths and inode identities from policy_fn / fs_deny.
    pub denied: std::sync::Arc<DeniedSet>,
}

impl PolicyFnState {
    pub fn new() -> Self {
        Self {
            verdict_timeout: Some(std::time::Duration::from_secs(5)),
            cancellation: tokio_util::sync::CancellationToken::new(),
            events: crate::policy_fn::CategorySet::NONE,
            event_tx: None,
            live_policy: None,
            denied: std::sync::Arc::new(DeniedSet::default()),
        }
    }

    /// Check if a path is at or beneath a denied path.
    pub fn is_path_denied(&self, path: &str) -> bool {
        self.denied.is_path_denied(path)
    }

    /// Check if a path is an ancestor of (or equal to) any denied path.
    pub fn is_ancestor_of_denied(&self, path: &str) -> bool {
        self.denied.is_ancestor_of_denied(path)
    }

    /// Check if an opened file's handle identity is denied.
    pub(crate) fn is_id_denied(&self, id: &FileId) -> bool {
        self.denied.is_id_denied(id)
    }

    /// Whether any deny rule is currently in effect. Cheap gate for the
    /// race-free on-behalf open path: with no denies there is no carve-out
    /// to protect and opens are left to the kernel and Landlock.
    pub fn has_denied_paths(&self) -> bool {
        !self.denied.is_empty()
    }
}

// ============================================================
// ChrootState — chroot-specific runtime state
// ============================================================

/// Chroot-specific runtime state.
pub struct ChrootState {
    /// Virtual exe path for chroot (set by handle_chroot_exec when memfd patching
    /// rewrites PT_INTERP, since /proc/self/exe would otherwise show the memfd path).
    pub chroot_exe: Option<std::path::PathBuf>,
}

impl ChrootState {
    pub fn new() -> Self {
        Self { chroot_exe: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_index_register_lookup_unregister() {
        let self_pid = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        let key = idx
            .register(self_pid)
            .expect("register should succeed for live pid");
        assert_eq!(key.pid, self_pid);

        assert_eq!(idx.key_for(self_pid), Some(key));
        assert!(idx.contains(self_pid));
        assert_eq!(idx.key_for(self_pid + 999_999), None);
        assert!(!idx.contains(self_pid + 999_999));
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.max_pid(), Some(self_pid));

        idx.unregister(key);
        assert_eq!(idx.key_for(self_pid), None);
        assert!(!idx.contains(self_pid));
        assert_eq!(idx.len(), 0);
        assert_eq!(idx.max_pid(), None);
    }

    #[test]
    fn threads_of_one_process_share_one_cwd() {
        // The kernel gives pthreads a shared fs_struct, so a chdir in one
        // thread moves its siblings. Registering a tid must join the leader's
        // cwd rather than start a private one.
        let leader = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        idx.register(leader).expect("leader registers");

        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
            tid_tx.send(tid).unwrap();
            // Stay alive: register() reads /proc/<tid>/stat.
            let _ = stop_rx.recv();
        });
        let tid = tid_rx.recv().unwrap();
        idx.register(tid).expect("thread registers");

        idx.set_virtual_cwd(tid, PathBuf::from("/workspace"));
        assert_eq!(idx.virtual_cwd(leader), Some(PathBuf::from("/workspace")));

        let _ = stop_tx.send(());
        thread.join().unwrap();
    }

    #[test]
    fn an_unregistered_thread_uses_its_leader_state() {
        // pidfd_open on a non-leader tid needs PIDFD_THREAD (Linux 6.9), so
        // register_pid_if_new can leave a thread without an entry of its own.
        // It still shares the leader's fs_struct and address space, so its
        // chdir, memory charge and random stream must land in the leader's
        // entry rather than vanish.
        let leader = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        idx.register(leader).expect("leader registers");

        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
            tid_tx.send(tid).unwrap();
            let _ = stop_rx.recv();
        });
        let tid = tid_rx.recv().unwrap();
        // Deliberately not registered.
        assert!(!idx.contains(tid));

        idx.set_virtual_cwd(tid, PathBuf::from("/workspace"));
        assert_eq!(idx.virtual_cwd(tid), Some(PathBuf::from("/workspace")));
        assert_eq!(idx.virtual_cwd(leader), Some(PathBuf::from("/workspace")));

        let state = idx.addr_space_state(tid).expect("leader's state");
        assert!(Arc::ptr_eq(&state, &idx.addr_space_state(leader).unwrap()));

        let _ = stop_tx.send(());
        thread.join().unwrap();
    }

    #[test]
    fn a_child_copies_the_parent_cwd_instead_of_sharing_it() {
        // fork(2) copies fs_struct: the child starts where the parent stood,
        // and its later chdir must not move the parent.
        let parent = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        idx.register(parent).expect("parent registers");
        idx.set_virtual_cwd(parent, PathBuf::from("/workspace"));

        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            // Async-signal-safe only: sleep, then leave without unwinding.
            let ts = libc::timespec {
                tv_sec: 30,
                tv_nsec: 0,
            };
            unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
            unsafe { libc::_exit(0) };
        }

        idx.register(child).expect("child registers");
        assert_eq!(idx.virtual_cwd(child), Some(PathBuf::from("/workspace")));

        idx.set_virtual_cwd(child, PathBuf::from("/tmp"));
        assert_eq!(idx.virtual_cwd(parent), Some(PathBuf::from("/workspace")));

        unsafe { libc::kill(child, libc::SIGKILL) };
        let mut status = 0;
        unsafe { libc::waitpid(child, &mut status, 0) };
    }

    #[test]
    fn process_index_register_overwrites_stale_entry_for_recycled_pid() {
        let self_pid = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        // Forge a stale entry by direct insertion under the lock.
        {
            let stale_key = PidKey {
                pid: self_pid,
                start_time: 0,
            };
            let stale = ProcessEntry {
                key: stale_key,
                tgid: self_pid,
                state: Arc::new(AsyncMutex::new(PerProcessState::default())),
                cwd: SharedCwd::default(),
            };
            idx.inner.write().unwrap().insert(self_pid, stale);
        }

        let new_key = idx.register(self_pid).unwrap();
        assert_ne!(new_key.start_time, 0);
        assert_eq!(idx.key_for(self_pid), Some(new_key));

        // Unregistering by the stale key must NOT clobber the fresh
        // registration; only an exact-match unregister wins.
        let stale_key = PidKey {
            pid: self_pid,
            start_time: 0,
        };
        idx.unregister(stale_key);
        assert_eq!(idx.key_for(self_pid), Some(new_key));
    }

    #[tokio::test]
    async fn process_index_entry_for_returns_shared_handle() {
        let self_pid = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        let key = idx.register(self_pid).unwrap();

        let (k1, s1) = idx.entry_for(self_pid).unwrap();
        let (k2, s2) = idx.entry_for(self_pid).unwrap();
        assert_eq!(k1, key);
        assert_eq!(k2, key);

        // Two clones of the same Arc — writes through one are visible
        // through the other.
        s1.lock().await.brk_base = Some(0xdead_beef);
        assert_eq!(s2.lock().await.brk_base, Some(0xdead_beef));

        // After unregister, entry_for returns None but existing Arc
        // clones stay valid (kept alive by callers).
        idx.unregister(key);
        assert!(idx.entry_for(self_pid).is_none());
        assert_eq!(s1.lock().await.brk_base, Some(0xdead_beef));
    }

    #[test]
    fn process_index_pids_snapshot_is_independent() {
        let self_pid = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        let key = idx.register(self_pid).unwrap();
        let snap = idx.pids_snapshot();
        idx.unregister(key);
        assert!(snap.contains(&self_pid));
        assert!(!idx.contains(self_pid));
    }

    #[test]
    fn process_index_prune_dead_drops_recycled_entries() {
        let self_pid = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        // Insert a stale entry for self with a wrong start_time.
        let stale_key = PidKey {
            pid: self_pid,
            start_time: 0,
        };
        let stale = ProcessEntry {
            key: stale_key,
            tgid: self_pid,
            state: Arc::new(AsyncMutex::new(PerProcessState::default())),
            cwd: SharedCwd::default(),
        };
        idx.inner.write().unwrap().insert(self_pid, stale);

        idx.prune_dead();
        assert!(!idx.contains(self_pid));
    }

    #[test]
    fn process_index_prune_dead_keeps_live_entries() {
        let self_pid = unsafe { libc::getpid() };
        let idx = ProcessIndex::new();
        let key = idx.register(self_pid).unwrap();
        idx.prune_dead();
        assert_eq!(idx.key_for(self_pid), Some(key));
    }

    /// The override is set from a policy event's pid and consulted on every
    /// thread's syscalls, so it must be keyed by process, not by task.
    #[test]
    fn pid_override_applies_to_every_thread_of_the_process() {
        use crate::seccomp::notif::NetworkPolicy;
        let ns = NetworkState::new();
        let tgid = std::process::id();
        let ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        ns.pid_net_overrides
            .write()
            .unwrap()
            .insert(tgid, net_rules(&["10.0.0.1:*"]));

        let layers = std::thread::spawn(move || {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
            assert_ne!(tid, tgid);
            ns.effective_network_policy(tid, crate::sandbox::Protocol::Tcp, None)
        })
        .join()
        .unwrap();

        assert!(
            layers.allow.allows(ip, 443) && !layers.allow.allows("10.0.0.2".parse().unwrap(), 443),
            "override ignored for a non-leader thread: {:?}",
            layers.allow
        );
        assert!(matches!(layers.deny, NetworkPolicy::Unrestricted));
    }

    #[test]
    fn pid_override_cannot_erase_static_network_deny() {
        use crate::network::IpCidr;
        use crate::seccomp::notif::{NetworkPolicy, PortAllow};

        let mut ns = NetworkState::new();
        ns.tcp_deny_policy = NetworkPolicy::DenyList {
            cidrs: vec![(IpCidr::parse("10.0.0.0/8").unwrap(), PortAllow::Any)],
            any_ip_ports: HashSet::new(),
            deny_all: false,
        };
        let allowed_by_override: std::net::IpAddr = "10.1.2.3".parse().unwrap();
        ns.pid_net_overrides
            .write()
            .unwrap()
            .insert(std::process::id(), net_rules(&["10.1.2.3:*"]));

        let layers =
            ns.effective_network_policy(std::process::id(), crate::sandbox::Protocol::Tcp, None);
        // Dynamic override replaces the allow layer (legacy semantics), but
        // the static deny layer is preserved alongside it for the verdict.
        assert!(layers.allow.allows(allowed_by_override, 443));
        assert!(!layers.deny.allows(allowed_by_override, 443));
    }

    fn net_rules(specs: &[&str]) -> crate::network::NetRuleSet {
        crate::network::NetRuleSet::parse_literal(specs).unwrap()
    }

    fn live_with(allow: &[&str]) -> Arc<std::sync::RwLock<crate::policy_fn::LivePolicy>> {
        Arc::new(std::sync::RwLock::new(crate::policy_fn::LivePolicy {
            net_allow: net_rules(allow),
            net_approvable: net_rules(&["*:*"]),
            max_memory_bytes: 0,
            max_processes: 0,
        }))
    }

    fn static_allow_443(ns: &mut NetworkState, ip: std::net::IpAddr) {
        use crate::seccomp::notif::{NetworkPolicy, PortAllow};
        ns.tcp_policy = NetworkPolicy::AllowList {
            per_ip: HashMap::from([(ip, PortAllow::Specific(HashSet::from([443])))]),
            cidrs: Vec::new(),
            any_ip_ports: HashSet::new(),
        };
    }

    #[test]
    fn empty_live_policy_denies_everything() {
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let mut ns = NetworkState::new();
        static_allow_443(&mut ns, ip);
        let live = live_with(&[]);

        let layers = ns.effective_network_policy(
            std::process::id(),
            crate::sandbox::Protocol::Tcp,
            Some(&live),
        );
        assert!(!layers.allow.allows(ip, 443));
    }

    #[test]
    fn live_policy_keeps_granted_ports() {
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let mut ns = NetworkState::new();
        static_allow_443(&mut ns, ip);
        let live = live_with(&["127.0.0.1:80"]);

        let layers = ns.effective_network_policy(
            std::process::id(),
            crate::sandbox::Protocol::Tcp,
            Some(&live),
        );
        assert!(layers.allow.allows(ip, 80));
        assert!(!layers.allow.allows(ip, 443));
    }

    #[test]
    fn pid_override_narrows_live_policy() {
        let mut ns = NetworkState::new();
        static_allow_443(&mut ns, "127.0.0.1".parse().unwrap());
        let live = live_with(&["127.0.0.1:*"]);
        ns.pid_net_overrides
            .write()
            .unwrap()
            .insert(std::process::id(), net_rules(&["*:443"]));

        let layers = ns.effective_network_policy(
            std::process::id(),
            crate::sandbox::Protocol::Tcp,
            Some(&live),
        );
        assert!(layers.allow.allows("127.0.0.1".parse().unwrap(), 443));
        assert!(!layers.allow.allows("127.0.0.1".parse().unwrap(), 80));
        assert!(!layers.allow.allows("10.0.0.1".parse().unwrap(), 443));
    }

    #[test]
    fn deny_all_denylist_denies_everything() {
        use crate::seccomp::notif::NetworkPolicy;

        let mut ns = NetworkState::new();
        ns.tcp_deny_policy = NetworkPolicy::DenyList {
            cidrs: Vec::new(),
            any_ip_ports: HashSet::new(),
            deny_all: true,
        };
        let layers =
            ns.effective_network_policy(std::process::id(), crate::sandbox::Protocol::Tcp, None);
        assert!(layers.denies_everything());
    }

    #[test]
    fn denied_set_detects_ancestor_paths_component_wise() {
        let denied = DeniedSet::default();
        denied.deny("/ws/parent/secretdir");

        assert!(denied.is_ancestor_of_denied("/ws/parent"));
        assert!(denied.is_ancestor_of_denied("/ws/parent/"));
        assert!(denied.is_ancestor_of_denied("/ws"));
        assert!(denied.is_ancestor_of_denied("/ws/parent/secretdir"));

        assert!(!denied.is_ancestor_of_denied("/ws/parent2"));
        assert!(!denied.is_ancestor_of_denied("/ws/sibling"));
        assert!(!denied.is_ancestor_of_denied("/ws/parent/secretdir/s.txt"));
        assert!(!denied.is_ancestor_of_denied(""));
    }

    #[test]
    fn file_id_at_nofollow_matches_hardlink_not_symlink() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("target.txt");
        let hard = tmp.path().join("hard.txt");
        let sym = tmp.path().join("sym.txt");
        std::fs::write(&target, "secret").unwrap();
        std::fs::hard_link(&target, &hard).unwrap();
        std::os::unix::fs::symlink(&target, &sym).unwrap();

        let Some(target_id) = file_id_of_path(&target.to_string_lossy()) else {
            return;
        };
        let c_dir = std::ffi::CString::new(tmp.path().as_os_str().as_bytes()).unwrap();
        let raw_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(raw_fd >= 0);
        let dirfd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let c_hard = std::ffi::CString::new("hard.txt").unwrap();
        let c_sym = std::ffi::CString::new("sym.txt").unwrap();
        assert!(file_id_at_nofollow(dirfd.as_raw_fd(), &c_hard) == Some(target_id.clone()));
        assert!(file_id_at_nofollow(dirfd.as_raw_fd(), &c_sym) != Some(target_id));
    }

    #[test]
    fn denied_set_records_and_removes_canonical_symlink_path() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let real = root.join("real");
        let secretdir = real.join("secretdir");
        let ws = root.join("ws");
        let link = ws.join("link");
        std::fs::create_dir_all(&secretdir).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let alias_existing = link.join("secretdir");
        let alias_missing = link.join("nonexistent");
        let real_missing = real.join("nonexistent");

        let denied = DeniedSet::default();
        denied.deny(&alias_existing.to_string_lossy());
        denied.deny(&alias_missing.to_string_lossy());

        assert!(denied.is_path_denied(&secretdir.join("s.txt").to_string_lossy()));
        assert!(denied.is_ancestor_of_denied(&real.to_string_lossy()));
        assert!(denied.is_ancestor_of_denied(&link.to_string_lossy()));
        assert!(denied.is_path_denied(&real_missing.join("f.txt").to_string_lossy()));
        assert!(denied.is_ancestor_of_denied(&real_missing.to_string_lossy()));

        denied.allow(&alias_existing.to_string_lossy());
        denied.allow(&alias_missing.to_string_lossy());
        assert!(!denied.is_path_denied(&secretdir.join("s.txt").to_string_lossy()));
        assert!(!denied.is_ancestor_of_denied(&real.to_string_lossy()));
        assert!(!denied.is_path_denied(&real_missing.to_string_lossy()));
        assert!(denied.is_empty());
    }

    #[test]
    fn denied_set_refcounts_shared_canonical_and_retargeted_symlink() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let real = root.join("real");
        let other = root.join("other");
        let secretdir = real.join("secretdir");
        let ws = root.join("ws");
        let link_a = ws.join("link_a");
        let link_b = ws.join("link_b");
        std::fs::create_dir_all(&secretdir).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::os::unix::fs::symlink(&real, &link_a).unwrap();
        std::os::unix::fs::symlink(&real, &link_b).unwrap();

        let alias_a = link_a.join("secretdir").to_string_lossy().into_owned();
        let alias_b = link_b.join("secretdir").to_string_lossy().into_owned();
        let canon = secretdir.to_string_lossy().into_owned();
        let secret_id = file_id_of_path(&canon);

        // Two aliases + duplicate deny of alias_a: allowing alias_a must keep
        // the shared canonical path, ancestor, and file identity denied.
        let denied = DeniedSet::default();
        denied.deny(&alias_a);
        denied.deny(&alias_a);
        denied.deny(&alias_b);
        denied.allow(&alias_a);

        assert!(!denied.is_path_denied(&alias_a));
        assert!(denied.is_path_denied(&alias_b));
        assert!(denied.is_path_denied(&secretdir.join("s.txt").to_string_lossy()));
        assert!(denied.is_ancestor_of_denied(&real.to_string_lossy()));
        if let Some(ref fid) = secret_id {
            assert!(denied.is_id_denied(fid));
        }

        denied.allow(&alias_b);
        assert!(!denied.is_path_denied(&secretdir.join("s.txt").to_string_lossy()));
        if let Some(ref fid) = secret_id {
            assert!(!denied.is_id_denied(fid));
        }
        assert!(denied.is_empty());

        // Retargeting/removing link_a after deny must still remove the exact
        // canonical path and identity captured at deny-time.
        denied.deny(&alias_a);
        std::fs::remove_file(&link_a).unwrap();
        std::os::unix::fs::symlink(&other, &link_a).unwrap();
        denied.allow(&alias_a);
        assert!(!denied.is_path_denied(&secretdir.join("s.txt").to_string_lossy()));
        if let Some(ref fid) = secret_id {
            assert!(!denied.is_id_denied(fid));
        }
        assert!(denied.is_empty());

        denied.deny(&alias_a);
        std::fs::remove_file(&link_a).unwrap();
        denied.allow(&alias_a);
        assert!(denied.is_empty());
    }
}
