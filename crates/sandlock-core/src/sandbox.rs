use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::context;
use crate::error::SandboxError;
pub use crate::grant::Grant;
pub use crate::http::{http_acl_check, normalize_path, prefix_or_exact_match, HttpRule};
pub use crate::network::{IpCidr, NetAllow, NetDeny, NetRule, NetTarget, Protocol};
use crate::protection::{Protection, ProtectionPolicy, ProtectionState, ProtectionStatus};

mod builder;
pub use builder::SandboxBuilder;

/// A byte size value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteSize(pub u64);

impl ByteSize {
    pub fn bytes(n: u64) -> Self {
        ByteSize(n)
    }

    pub fn kib(n: u64) -> Self {
        ByteSize(n * 1024)
    }

    pub fn mib(n: u64) -> Self {
        ByteSize(n * 1024 * 1024)
    }

    pub fn gib(n: u64) -> Self {
        ByteSize(n * 1024 * 1024 * 1024)
    }

    pub fn parse(s: &str) -> Result<Self, SandboxError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(SandboxError::Invalid("empty byte size string".into()));
        }

        // Check for suffix
        let last = s.chars().last().unwrap();
        if last.is_ascii_alphabetic() {
            let (num_str, suffix) = s.split_at(s.len() - 1);
            let n: u64 = num_str
                .trim()
                .parse()
                .map_err(|_| SandboxError::Invalid(format!("invalid byte size: {}", s)))?;
            let scale: u64 = match suffix.to_ascii_uppercase().as_str() {
                "K" => 1024,
                "M" => 1024 * 1024,
                "G" => 1024 * 1024 * 1024,
                other => {
                    return Err(SandboxError::Invalid(format!(
                        "unknown byte size suffix: {}",
                        other
                    )))
                }
            };
            // Checked: the multiply wraps in a release build, so a value that
            // parses cleanly but does not fit, such as "17179869184G", used to
            // come back as a ceiling of zero bytes rather than as an error.
            n.checked_mul(scale)
                .map(ByteSize)
                .ok_or_else(|| SandboxError::Invalid(format!("byte size out of range: {}", s)))
        } else {
            let n: u64 = s
                .parse()
                .map_err(|_| SandboxError::Invalid(format!("invalid byte size: {}", s)))?;
            Ok(ByteSize(n))
        }
    }
}

/// Parse a `time_start` value: an RFC 3339 instant with an explicit offset,
/// the one spelling every surface (flag, profile, C ABI) accepts. `knob`
/// names the surface the value came through, for the error.
pub fn parse_timestamp(knob: &str, s: &str) -> Result<SystemTime, SandboxError> {
    parse_rfc3339(s).ok_or_else(|| {
        SandboxError::Invalid(format!(
            "{knob}: invalid timestamp {s:?}: expected RFC 3339 such as 2026-01-01T00:00:00Z"
        ))
    })
}

/// Render `t` in the grammar [`parse_timestamp`] reads, losing nothing.
pub fn format_timestamp(t: SystemTime) -> Option<String> {
    let (secs, nanos) = match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => (i64::try_from(d.as_secs()).ok()?, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let secs = -i64::try_from(d.as_secs()).ok()?;
            match d.subsec_nanos() {
                0 => (secs, 0),
                n => (secs - 1, 1_000_000_000 - n),
            }
        }
    };
    let (year, month, day) = civil_from_days(secs.div_euclid(86400));
    if !(0..=9999).contains(&year) {
        return None;
    }
    let tod = secs.rem_euclid(86400);
    let mut out = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        tod / 3600,
        tod / 60 % 60,
        tod % 60
    );
    if nanos > 0 {
        out.push_str(format!(".{nanos:09}").trim_end_matches('0'));
    }
    out.push('Z');
    Some(out)
}

fn parse_rfc3339(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let digits = b.get(r)?;
        digits
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| digits.iter().fold(0, |n, c| n * 10 + i64::from(c - b'0')))
    };
    let at = |i: usize, set: &[u8]| b.get(i).is_some_and(|c| set.contains(c));
    if !(at(4, b"-") && at(7, b"-") && at(10, b"Tt ") && at(13, b":") && at(16, b":")) {
        return None;
    }
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None;
    }
    let mut i = 19;
    let mut nanos = 0;
    if at(i, b".") {
        let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if !(1..=9).contains(&digits) {
            return None;
        }
        nanos = num(i + 1..i + 1 + digits)? as u64 * 10u64.pow(9 - digits as u32);
        i += 1 + digits;
    }
    let offset = match &b[i..] {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (h, m) = (num(i + 1..i + 3)?, num(i + 4..i + 6)?);
            if h > 23 || m > 59 {
                return None;
            }
            if *sign == b'-' {
                -(h * 3600 + m * 60)
            } else {
                h * 3600 + m * 60
            }
        }
        _ => return None,
    };
    let secs = days * 86400 + hour * 3600 + minute * 60 + second - offset;
    let whole = Duration::from_secs(secs.unsigned_abs());
    let base = if secs >= 0 {
        SystemTime::UNIX_EPOCH + whole
    } else {
        SystemTime::UNIX_EPOCH - whole
    };
    Some(base + Duration::from_nanos(nanos))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let yoe = year.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    year.div_euclid(400) * 146097 + doe - 719468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        z.div_euclid(146097) * 400 + yoe + i64::from(month <= 2),
        month,
        day,
    )
}

/// Identity to run the sandboxed process as.
///
/// Applied via a single-entry user-namespace map (`unshare(CLONE_NEWUSER)` +
/// `uid_map`/`gid_map`), so it requires no host privilege.  Because an
/// unprivileged user namespace can only map a single id and must deny
/// `setgroups`, exactly one uid and one gid are representable (no supplementary
/// groups, no id ranges).
///
/// Parsed from `UID:GID`; both ids are required (no implicit default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAs {
    pub uid: u32,
    pub gid: u32,
}

impl std::str::FromStr for RunAs {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (u, g) = s
            .split_once(':')
            .ok_or_else(|| format!("expected UID:GID, got {:?}", s))?;
        let uid = u
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid uid {:?}", u))?;
        let gid = g
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid gid {:?}", g))?;
        Ok(RunAs { uid, gid })
    }
}

/// Kernel identity the sandbox sees in `uname()` and the procfs files that
/// repeat it. A field left `None` shows the host's value; `nodename` is
/// always the sandbox name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Uname {
    pub sysname: Option<String>,
    pub release: Option<String>,
    pub version: Option<String>,
    pub machine: Option<String>,
    pub domainname: Option<String>,
}

impl Uname {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Set the field named as in `struct utsname`.
    pub fn set(&mut self, field: &str, value: &str) -> Result<(), String> {
        let slot = match field {
            "sysname" => &mut self.sysname,
            "release" => &mut self.release,
            "version" => &mut self.version,
            "machine" => &mut self.machine,
            "domainname" => &mut self.domainname,
            "nodename" => return Err("uname nodename is the sandbox name; set the name".into()),
            _ => return Err(format!("unknown uname field {field:?}")),
        };
        *slot = Some(value.to_string());
        self.validate()
    }

    /// Set a field from `FIELD=VALUE`.
    pub fn set_spec(&mut self, spec: &str) -> Result<(), String> {
        let (field, value) = spec
            .split_once('=')
            .ok_or_else(|| format!("expected FIELD=VALUE, got {spec:?}"))?;
        self.set(field, value)
    }

    pub fn validate(&self) -> Result<(), String> {
        for (field, value) in self.fields() {
            let Some(value) = value else { continue };
            // Each utsname field is a NUL-terminated char[65].
            if value.len() > 64 || value.contains('\0') {
                return Err(format!(
                    "uname {field} must be at most 64 bytes without NUL, got {value:?}"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn fields(&self) -> [(&'static str, &Option<String>); 5] {
        [
            ("sysname", &self.sysname),
            ("release", &self.release),
            ("version", &self.version),
            ("machine", &self.machine),
            ("domainname", &self.domainname),
        ]
    }
}

/// Confinement for confining the current process in place.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confinement {
    pub fs_writable: Vec<PathBuf>,
    pub fs_readable: Vec<PathBuf>,
}

impl Confinement {
    pub fn builder() -> ConfinementBuilder {
        ConfinementBuilder::default()
    }
}

#[derive(Default)]
pub struct ConfinementBuilder {
    fs_writable: Vec<PathBuf>,
    fs_readable: Vec<PathBuf>,
}

impl ConfinementBuilder {
    pub fn fs_write(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs_writable.push(path.into());
        self
    }

    pub fn fs_read(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs_readable.push(path.into());
        self
    }

    pub fn build(self) -> Confinement {
        Confinement {
            fs_writable: self.fs_writable,
            fs_readable: self.fs_readable,
        }
    }
}

impl TryFrom<&Sandbox> for Confinement {
    type Error = SandboxError;

    fn try_from(sandbox: &Sandbox) -> Result<Self, Self::Error> {
        let mut unsupported = Vec::new();
        if !sandbox.fs_denied.is_empty() {
            unsupported.push("fs_denied");
        }
        if !sandbox.extra_deny_syscalls.is_empty() {
            unsupported.push("extra_deny_syscalls");
        }
        if !sandbox.net_allow.is_empty() {
            unsupported.push("net_allow");
        }
        if !sandbox.net_deny.is_empty() {
            unsupported.push("net_deny");
        }
        if !sandbox.net_allow_bind.is_default() {
            unsupported.push("net_allow_bind");
        }
        if !sandbox.net_deny_bind.is_empty() {
            unsupported.push("net_deny_bind");
        }
        if sandbox.allows_sysv_ipc() {
            unsupported.push("extra_allow_syscalls=[\"sysv_ipc\"]");
        }
        if !sandbox.http_allow.is_empty() {
            unsupported.push("http_allow");
        }
        if !sandbox.http_deny.is_empty() {
            unsupported.push("http_deny");
        }
        if !sandbox.inject.is_empty() {
            unsupported.push("http_auth");
        }
        if !sandbox.http_ports.is_empty() {
            unsupported.push("http_ports");
        }
        if sandbox.http_ca.is_some() {
            unsupported.push("http_ca");
        }
        if sandbox.http_key.is_some() {
            unsupported.push("http_key");
        }
        if !sandbox.http_inject_ca.is_empty() {
            unsupported.push("http_inject_ca");
        }
        if sandbox.http_ca_out.is_some() {
            unsupported.push("http_ca_out");
        }
        if sandbox.max_memory.is_some() {
            unsupported.push("max_memory");
        }
        if sandbox.max_processes.is_some() {
            unsupported.push("max_processes");
        }
        if sandbox.max_open_files.is_some() {
            unsupported.push("max_open_files");
        }
        if sandbox.max_cpu.is_some() {
            unsupported.push("max_cpu");
        }
        if sandbox.random_seed.is_some() {
            unsupported.push("random_seed");
        }
        if sandbox.time_start.is_some() {
            unsupported.push("time_start");
        }
        if sandbox.no_randomize_memory {
            unsupported.push("no_randomize_memory");
        }
        if sandbox.no_huge_pages {
            unsupported.push("no_huge_pages");
        }
        if sandbox.no_coredump {
            unsupported.push("no_coredump");
        }
        if sandbox.deterministic_dirs {
            unsupported.push("deterministic_dirs");
        }
        if sandbox.workdir.is_some() {
            unsupported.push("workdir");
        }
        if sandbox.cwd.is_some() {
            unsupported.push("cwd");
        }
        if sandbox.fs_storage.is_some() {
            unsupported.push("fs_storage");
        }
        if sandbox.max_disk.is_some() {
            unsupported.push("max_disk");
        }
        if sandbox.on_exit != BranchAction::Commit {
            unsupported.push("on_exit");
        }
        if sandbox.on_error != BranchAction::Abort {
            unsupported.push("on_error");
        }
        if !sandbox.fs_mount.is_empty() {
            unsupported.push("fs_mount");
        }
        if sandbox.chroot.is_some() {
            unsupported.push("chroot");
        }
        if sandbox.clean_env {
            unsupported.push("clean_env");
        }
        if !sandbox.env.is_empty() {
            unsupported.push("env");
        }
        if sandbox.gpu_devices.is_some() {
            unsupported.push("gpu_devices");
        }
        if sandbox.cpu_cores.is_some() {
            unsupported.push("cpu_cores");
        }
        if sandbox.num_cpus.is_some() {
            unsupported.push("num_cpus");
        }
        if !sandbox.uname.is_empty() {
            unsupported.push("uname");
        }
        if sandbox.port_remap {
            unsupported.push("port_remap");
        }
        if sandbox.user.is_some() {
            unsupported.push("user");
        }
        if sandbox.policy_fn.is_some() {
            unsupported.push("policy_fn");
        }
        let paths = |grants: &[Grant]| -> Option<Vec<PathBuf>> {
            grants
                .iter()
                .map(|grant| grant.as_path().map(std::path::Path::to_path_buf))
                .collect()
        };
        let (Some(fs_writable), Some(fs_readable)) =
            (paths(&sandbox.fs_writable), paths(&sandbox.fs_readable))
        else {
            unsupported.push("fs_read_fd/fs_write_fd");
            return Err(SandboxError::UnsupportedForConfine(unsupported.join(", ")));
        };

        if !unsupported.is_empty() {
            return Err(SandboxError::UnsupportedForConfine(unsupported.join(", ")));
        }

        Ok(Self {
            fs_writable,
            fs_readable,
        })
    }
}

/// What happens to the run's COW branch once the child has exited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BranchAction {
    #[default]
    Commit,
    Abort,
    /// Leave the branch on disk for recovery tooling.
    Keep,
    /// Leave the branch in the sandbox for [`Sandbox::commit`] /
    /// [`Sandbox::abort`]. Dropped undecided, it is preserved like `Keep`.
    Defer,
}

// ============================================================
// Runtime — private heap-allocated state, present only while running
// ============================================================

/// How one of a child's standard streams (stdin/stdout/stderr) is wired.
///
/// `Inherit` shares the supervisor's own fd (the child writes to the same
/// terminal/file the parent has). `Piped` creates a pipe whose caller-side end
/// is handed out via [`Process`] so the caller can stream to/from the live
/// process. `Null` connects the stream to `/dev/null`.
///
/// The discriminants are a stable contract: the FFI/Python bindings pass them
/// as a `u32`, so they are pinned with `#[repr(u32)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StdioMode {
    /// Inherit the supervisor's corresponding fd.
    Inherit = 0,
    /// Connect to a pipe; the caller owns the other end (see [`Process`]).
    Piped = 1,
    /// Connect to `/dev/null`.
    Null = 2,
}

/// Per-stream stdio wiring for a child process.
#[derive(Debug, Clone, Copy)]
struct StdioSpec {
    stdin: StdioMode,
    stdout: StdioMode,
    stderr: StdioMode,
}

impl StdioSpec {
    /// Capture mode used by `run`/`spawn`: stdin inherited, stdout/stderr piped
    /// and drained into the `RunResult` by `wait`.
    fn capture() -> Self {
        StdioSpec {
            stdin: StdioMode::Inherit,
            stdout: StdioMode::Piped,
            stderr: StdioMode::Piped,
        }
    }

    /// Interactive mode: every stream inherits the supervisor's fd.
    fn inherit() -> Self {
        StdioSpec {
            stdin: StdioMode::Inherit,
            stdout: StdioMode::Inherit,
            stderr: StdioMode::Inherit,
        }
    }

    /// True when every stream inherits, i.e. the run is interactive and the
    /// child may take the terminal foreground group.
    fn all_inherit(&self) -> bool {
        self.stdin == StdioMode::Inherit
            && self.stdout == StdioMode::Inherit
            && self.stderr == StdioMode::Inherit
    }
}

/// Private runtime state.  Only allocated after `start()` / `run()` is
/// called; `None` for config-only `Sandbox` instances.
struct Runtime {
    name: String,
    state: RuntimeState,
    child_pid: Option<i32>,
    pidfd: Option<std::os::fd::OwnedFd>,
    reaper: Option<crate::reaper::Reaper>,
    main_exit: Arc<crate::controller::MainExit>,
    groups: Arc<crate::pgroup::ProcessGroups>,
    /// Cancelled by a kill, so a held policy_fn verdict cannot stall it.
    stop: tokio_util::sync::CancellationToken,
    /// Ends the drains once released jobs might hold the write ends forever.
    drain_cut: tokio_util::sync::CancellationToken,
    notif_handle: Option<JoinHandle<()>>,
    policy_fn_worker: Option<crate::policy_fn::PolicyFnWorker>,
    throttle_handle: Option<JoinHandle<()>>,
    loadavg_handle: Option<JoinHandle<()>>,
    control_handle: Option<JoinHandle<()>>,
    control_claim: Option<crate::control::ownership::Claim>,
    _stdout_read: Option<std::os::fd::OwnedFd>,
    _stderr_read: Option<std::os::fd::OwnedFd>,
    // Drains of the capture pipes above, each holding either the task still
    // reading or the bytes it finished with (see `wait`). Both states belong to
    // the runtime rather than to the `wait()` that started them, so a cancelled
    // `wait()` takes neither the reader nor what it has already produced.
    stdout_drain: Option<ParkedDrain>,
    stderr_drain: Option<ParkedDrain>,
    // Parent-held write end of a piped stdin (popen). The caller takes it via
    // `Process::take_stdin`; closing it signals EOF to the child.
    _stdin_write: Option<std::os::fd::OwnedFd>,
    #[cfg(feature = "cow")]
    seccomp_cow: Option<crate::cow::seccomp::SeccompCowBranch>,
    supervisor_resource: Option<Arc<tokio::sync::Mutex<crate::seccomp::state::ResourceState>>>,
    #[cfg_attr(not(feature = "checkpoint"), allow(dead_code))]
    supervisor_mem_gate: Option<crate::seccomp::gate::MemGate>,
    supervisor_cow: Option<Arc<tokio::sync::Mutex<crate::seccomp::state::CowState>>>,
    supervisor_network: Option<Arc<tokio::sync::Mutex<crate::seccomp::state::NetworkState>>>,
    ctrl_fd: Option<std::os::fd::OwnedFd>,
    stdout_pipe: Option<std::os::fd::OwnedFd>,
    io_overrides: Option<(Option<i32>, Option<i32>, Option<i32>)>,
    extra_fds: Vec<(i32, i32)>,
    /// Child fd to `execveat` instead of resolving `cmd[0]` as a path.
    exec_fd: Option<i32>,
    http_acl_handle: Option<crate::transparent_proxy::HttpAclProxyHandle>,
    #[allow(clippy::type_complexity)]
    on_bind: Option<Box<dyn Fn(&crate::PortMappings) + Send + Sync>>,
    handlers: Vec<(i64, Arc<dyn crate::seccomp::dispatch::Handler>)>,
    ready_w: Option<std::os::fd::OwnedFd>,
    /// The child's exec pipe: EOF after `EXEC_REACHED` alone means it exec'd.
    exec_r: Option<std::os::fd::OwnedFd>,
    /// Set when this sandbox is a stage of a [`Transaction`](crate::transaction::Transaction)
    /// that shares one COW upper across all stages. When present, `do_create_stdio`
    /// reuses this `CowState` (instead of building its own branch), and neither
    /// `wait()` nor `Drop` take/commit/abort the branch — the transaction
    /// coordinator owns the single commit/abort. See [`SharedCow`].
    #[cfg(feature = "cow")]
    shared_cow: Option<SharedCow>,
    #[cfg(feature = "image")]
    image_lock: Option<crate::image::ImageLock>,
    // The interactive child took the terminal's foreground process group at
    // spawn; whoever reaps it must hand the foreground back to this process.
    tty_foreground_taken: bool,
}

/// A COW branch (one `upper` over the workdir) shared by every stage of a
/// [`Transaction`](crate::transaction::Transaction). Cloned into each stage's
/// `Runtime` so sequential stages accumulate writes in the same upper
/// (read-committed), while the coordinator retains the original to commit/abort
/// once at the end.
#[cfg(feature = "cow")]
#[derive(Clone)]
pub(crate) struct SharedCow {
    /// The shared supervisor COW state (holds the single `SeccompCowBranch`).
    pub(crate) state: Arc<tokio::sync::Mutex<crate::seccomp::state::CowState>>,
    /// The branch's upper dir. Granted to each stage's Landlock ruleset for the
    /// same reason a single sandbox grants its own upper: Landlock checks
    /// EXECUTE against a file's real path, which for anything written inside the
    /// workdir is the upper. Cached here to avoid locking `state` to read it.
    pub(crate) upper_dir: PathBuf,
}

/// Lifecycle state for the runtime.
enum RuntimeState {
    Created,
    Running,
    Paused,
    MainExited(crate::result::ExitStatus),
    Stopped(crate::result::ExitStatus),
}

/// TCP bind allowlist (`--net-allow-bind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindPorts {
    /// Allow binding only the listed ports. Empty means no bind is
    /// permitted while the NetTcp protection is active (the default).
    /// Port `0` is the ephemeral-bind request: listing `0` authorizes only
    /// `bind(0)`, not explicit nonzero ports. Only `All` (`'*'`) is the
    /// any-port form.
    Ports(Vec<u16>),
    /// `--net-allow-bind '*'`: any TCP port may be bound.
    All,
}

impl Default for BindPorts {
    fn default() -> Self {
        BindPorts::Ports(Vec::new())
    }
}

impl BindPorts {
    /// True when no allowlist was configured (the default deny-all state).
    pub fn is_default(&self) -> bool {
        matches!(self, BindPorts::Ports(p) if p.is_empty())
    }

    /// True for the `'*'` wildcard (any port may be bound).
    pub fn is_all(&self) -> bool {
        matches!(self, BindPorts::All)
    }

    /// True when `port` is covered by this allowlist. Exact match only:
    /// a listed `0` authorizes an ephemeral `bind(0)` request, never an
    /// explicit nonzero port.
    pub(crate) fn allows_port(&self, port: u16) -> bool {
        match self {
            BindPorts::Ports(ports) => ports.contains(&port),
            BindPorts::All => true,
        }
    }
}

fn default_registration() -> bool {
    true
}

/// Sandbox configuration.
#[derive(Serialize, Deserialize)]
pub struct Sandbox {
    // Filesystem access
    pub fs_writable: Vec<Grant>,
    pub fs_readable: Vec<Grant>,
    pub fs_denied: Vec<PathBuf>,

    // Extra syscall filtering on top of Sandlock's default blocklist.
    pub extra_deny_syscalls: Vec<String>,
    pub extra_allow_syscalls: Vec<String>,

    /// Per-protection enforcement policy. Default
    /// (`ProtectionPolicy::strict_all()`) preserves the historical hard
    /// `MIN_ABI = 6` behaviour; `SandboxBuilder::allow_degraded` /
    /// `::disable` deviate from strict-all per protection.
    ///
    /// Part of the checkpoint: a saved sandbox restores with its exact
    /// protection posture. Without this, a sandbox built with a
    /// `disable()` opt-out (required on, e.g., a v5 host that cannot
    /// provide a v6 scope) would silently reset to `strict_all()` on
    /// load and fail to restore.
    pub protection_policy: ProtectionPolicy,

    // Network
    /// Outbound endpoint allowlist as a list of `(protocol, host?, ports)`
    /// rules. Each rule names a protocol (TCP/UDP/ICMP) and either a
    /// concrete host or "any IP." TCP and UDP rules carry ports; ICMP
    /// rules have none.
    ///
    /// **Protocol gating falls out of rule presence.** With no network
    /// rules at all, Sandlock denies UDP and ICMP socket creation. Once
    /// any network destination policy is active, datagram sockets may be
    /// created so libc DNS/address-selection probes can run, but actual
    /// UDP/ICMP destinations are still denied unless a matching rule for
    /// that protocol exists. Scheme-less specs expand to a TCP + UDP rule
    /// pair at parse time, so any of them opts UDP traffic in; ICMP always
    /// needs an explicit rule (`icmp://*` for any ICMP echo). TCP is
    /// always permitted.
    ///
    /// Explicit outbound endpoint allowlist: only user `--net-allow` rules.
    /// HTTP reachability is never stored here; it is generated at resolution
    /// time from `http_allow`/`http_deny`/`http_ports` and merged only where
    /// the rules are consumed.
    ///
    /// Empty `net_allow` and empty `http_allow`/`http_deny` together
    /// mean "deny all outbound" (Landlock direct path denies, no
    /// on-behalf path is enabled). With `net_deny`, every matching
    /// destination is denied and all other protocols/destinations remain
    /// default-allowed; when both lists are present, a destination must pass
    /// the allow layer and must not match the deny layer. The on-behalf path
    /// enforces these rules using the protocol, destination IP (or
    /// `host: None` = any IP), and destination port (N/A for ICMP).
    ///
    /// HTTP rules with concrete hosts generate a matching
    /// `(Tcp, host, [80])` (and `(Tcp, host, [443])` when `--http-ca`
    /// is set) entry at resolution time so the proxy's intercept ports
    /// remain reachable. HTTP rules with wildcard hosts generate
    /// `(Tcp, None, [80])` instead.
    pub net_allow: Vec<NetAllow>,
    /// Parsed `--net-deny` rules (default-allow, IP/CIDR/port denylist).
    /// When `net_allow` is also configured, this layer is checked after the
    /// allow layer and therefore always wins.
    pub net_deny: Vec<NetDeny>,
    /// `--net-allow-bind`: TCP ports the sandbox may bind (default-deny
    /// allowlist, enforced by Landlock on the direct path and by the
    /// on-behalf `bind()` handler under network supervision; `All` leaves
    /// Landlock's `BIND_TCP` hook unhandled so any port may be bound).
    /// Listing port `0` authorizes only an ephemeral `bind(0)` request.
    /// When combined with `net_deny_bind`, the supervisor enforces both
    /// layers and denied ports win.
    pub net_allow_bind: BindPorts,
    /// `--net-deny-bind`: TCP ports the sandbox may NOT bind (default-allow
    /// denylist, enforced on the on-behalf `bind()` path). When combined with
    /// `net_allow_bind`, denied ports win.
    pub net_deny_bind: Vec<u16>,
    // HTTP ACL
    pub http_allow: Vec<HttpRule>,
    pub http_deny: Vec<HttpRule>,
    /// Credential-injection rules, applied in the MITM proxy after the ACL
    /// check. `Arc` so the (non-Clone) secrets flow to the proxy by sharing.
    /// Not serialized: the resolved secrets live only in the supervisor and are
    /// re-loaded from their sources on each build, never persisted in a policy.
    #[serde(skip)]
    pub(crate) inject: std::sync::Arc<Vec<crate::credential::InjectRule>>,
    /// `env:` var names to remove from the child's environment (so an env-sourced
    /// credential can't be read straight out of the agent's own env). Just names,
    /// no secrets — safe to serialize, but tied to `inject` which isn't restored.
    #[serde(skip)]
    pub(crate) inject_env_strip: Vec<String>,
    /// TCP ports to intercept for HTTP ACL. Defaults to [80] (plus 443 when
    /// http_ca is set). Override with `http_ports` to intercept custom ports.
    pub http_ports: Vec<u16>,
    /// PEM CA cert for HTTPS MITM. When set, port 443 is also intercepted.
    pub http_ca: Option<PathBuf>,
    /// PEM CA key for HTTPS MITM. Required when http_ca is set.
    pub http_key: Option<PathBuf>,
    /// Trust-bundle paths to splice the MITM CA into (zero-config HTTPS).
    pub http_inject_ca: Vec<PathBuf>,
    /// Path to write the active MITM CA public cert (PEM) for external trust
    /// wiring (e.g. NODE_EXTRA_CA_CERTS). Never writes the private key.
    pub http_ca_out: Option<PathBuf>,
    /// Optional observation callback. When set the proxy is spawned even
    /// without ACL rules.
    #[serde(skip)]
    #[cfg(feature = "http")]
    pub(crate) http_observer: Option<crate::http::HttpObserver>,

    // Resource limits
    pub max_memory: Option<ByteSize>,
    pub max_processes: Option<u32>,
    pub max_open_files: Option<u32>,
    pub max_cpu: Option<u8>,

    // Reproducibility
    pub random_seed: Option<u64>,
    pub time_start: Option<SystemTime>,
    pub no_randomize_memory: bool,
    pub no_huge_pages: bool,
    pub no_coredump: bool,
    pub deterministic_dirs: bool,

    /// The COW upper dir granted read+exec at spawn time so Landlock can
    /// execute binaries the workload creates in the workdir. An internal
    /// grant, not user policy: recorded here so `sandbox_to_profile` can
    /// keep it out of inspect output. Spawn-time state, not serialized.
    #[serde(skip)]
    pub(crate) cow_upper: Option<PathBuf>,

    // Filesystem branch
    pub workdir: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub fs_storage: Option<PathBuf>,
    pub max_disk: Option<ByteSize>,
    pub on_exit: BranchAction,
    pub on_error: BranchAction,

    // Mount mappings: (virtual_path_inside_chroot, host_path_on_disk)
    pub fs_mount: Vec<(PathBuf, PathBuf)>,
    // Virtual paths (a subset of fs_mount destinations) mounted read-only:
    // reads allowed, writes denied even on a writable rootfs.
    pub fs_mount_ro: Vec<PathBuf>,

    // Environment
    pub chroot: Option<PathBuf>,
    #[cfg(feature = "image")]
    #[serde(skip)]
    pub(crate) image_rootfs: Option<PathBuf>,

    /// When set, the confined child runs this function in-process instead of
    /// `execve`-ing a workload. Used to run an in-sandbox PID-1 (the OCI
    /// `sandlock-init` control loop) without exec'ing a separate image: the
    /// child is already a fork of the supervisor, so its code is mapped, and
    /// because nothing is exec'd, Landlock has no execution to authorize. The
    /// function must not return (it loops and `_exit`s); `confine_child` calls
    /// `_exit(0)` if it does.
    #[serde(skip)]
    pub in_child_main: Option<fn()>,

    pub clean_env: bool,
    pub env: HashMap<String, String>,
    // Devices
    pub gpu_devices: Option<Vec<u32>>,

    // CPU
    pub cpu_cores: Option<Vec<u32>>,
    pub num_cpus: Option<u32>,
    pub port_remap: bool,

    #[serde(default)]
    pub uname: Uname,

    /// Skip the seccomp user-notification supervisor. The sandbox runs
    /// with Landlock + a kernel-only deny filter, with none of the
    /// supervisor-mediated features (IP allowlist, resource limits,
    /// COW, chroot mediation, /proc virtualization, custom handlers).
    /// Required when nesting inside another sandlock — the kernel only
    /// allows one `SECCOMP_FILTER_FLAG_NEW_LISTENER` per task.
    pub no_supervisor: bool,

    // User-namespace identity (run-as uid/gid)
    pub user: Option<RunAs>,

    // Dynamic policy callback
    #[serde(skip)]
    pub policy_fn: Option<crate::policy_fn::PolicyFn>,

    // Sandbox instance name (exposed as virtual hostname; auto-generated if None).
    // Not serialized — instance names are set at runtime, not in the policy file.
    #[serde(skip)]
    pub name: Option<String>,

    /// Register this instance for discovery and control by name (default: true).
    /// Disabled instances reserve no name. Applies at creation, not to live instances.
    #[serde(skip, default = "default_registration")]
    pub registration: bool,

    /// Operating-mode marker (e.g. "learn") served by the control socket
    /// and shown as STATUS by `sandlock ps`, so an operator sees
    /// why a sandbox exists (learn's read-everything observation run would
    /// otherwise be indistinguishable from a dangerously permissive one).
    /// Instance metadata like `name`, not policy — never serialized.
    #[serde(skip)]
    pub mode: Option<String>,

    // COW fork init function — runs once in the child before COW cloning.
    // Not serialized; not cloned (FnOnce can't be cloned — drops to None on clone).
    #[serde(skip)]
    init_fn: Option<Box<dyn FnOnce() + Send + 'static>>,

    // COW fork work function — runs in each COW clone.
    // Not serialized; cloned via Arc (cheap).
    #[serde(skip)]
    work_fn: Option<Arc<dyn Fn(u32) + Send + Sync + 'static>>,

    // Heap-allocated runtime state; `None` when not started.
    #[serde(skip)]
    runtime: Option<Box<Runtime>>,

    // Fds the last `restore_interactive` could not transparently recreate.
    // Runtime state: not serialized, not cloned.
    #[serde(skip)]
    #[cfg(feature = "checkpoint")]
    restore_skipped: Vec<crate::checkpoint::SkippedFd>,
}

impl std::fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sandbox")
            .field("fs_readable", &self.fs_readable)
            .field("fs_writable", &self.fs_writable)
            .field("max_memory", &self.max_memory)
            .field("max_processes", &self.max_processes)
            .field("policy_fn", &self.policy_fn.as_ref().map(|_| "<callback>"))
            .field("name", &self.name)
            .field("runtime", &self.runtime.as_ref().map(|_| "<runtime>"))
            .finish_non_exhaustive()
    }
}

impl Clone for Sandbox {
    /// Clone a `Sandbox` — config and runtime-kwargs fields are cloned; the
    /// runtime state is not (the clone starts with `runtime: None`).
    ///
    /// Field clone semantics:
    /// - `policy_fn` — Arc bump (cheap).
    /// - `work_fn`   — Arc bump (cheap); multiple Sandboxes share the closure.
    /// - `init_fn`   — **dropped to `None`** (FnOnce can't be cloned). If the
    ///   clone also needs an init function, call `.init_fn(...)` on it
    ///   separately or set it via `SandboxBuilder::init_fn`.
    /// - `runtime`   — always `None`; the clone is a fresh, un-started Sandbox.
    fn clone(&self) -> Self {
        Self {
            fs_writable: self.fs_writable.clone(),
            fs_readable: self.fs_readable.clone(),
            fs_denied: self.fs_denied.clone(),
            extra_deny_syscalls: self.extra_deny_syscalls.clone(),
            extra_allow_syscalls: self.extra_allow_syscalls.clone(),
            protection_policy: self.protection_policy.clone(),
            net_allow: self.net_allow.clone(),
            net_deny: self.net_deny.clone(),
            net_allow_bind: self.net_allow_bind.clone(),
            net_deny_bind: self.net_deny_bind.clone(),
            http_allow: self.http_allow.clone(),
            http_deny: self.http_deny.clone(),
            inject: self.inject.clone(),
            inject_env_strip: self.inject_env_strip.clone(),
            http_ports: self.http_ports.clone(),
            http_ca: self.http_ca.clone(),
            http_key: self.http_key.clone(),
            http_inject_ca: self.http_inject_ca.clone(),
            http_ca_out: self.http_ca_out.clone(),
            #[cfg(feature = "http")]
            http_observer: self.http_observer.clone(),
            max_memory: self.max_memory,
            max_processes: self.max_processes,
            max_open_files: self.max_open_files,
            max_cpu: self.max_cpu,
            random_seed: self.random_seed,
            time_start: self.time_start,
            no_randomize_memory: self.no_randomize_memory,
            no_huge_pages: self.no_huge_pages,
            no_coredump: self.no_coredump,
            deterministic_dirs: self.deterministic_dirs,
            // Cloned for the control-loop snapshot, which is taken after the
            // spawn-time upper grant lands in fs_readable.
            cow_upper: self.cow_upper.clone(),
            workdir: self.workdir.clone(),
            cwd: self.cwd.clone(),
            fs_storage: self.fs_storage.clone(),
            max_disk: self.max_disk,
            on_exit: self.on_exit.clone(),
            on_error: self.on_error.clone(),
            fs_mount: self.fs_mount.clone(),
            fs_mount_ro: self.fs_mount_ro.clone(),
            chroot: self.chroot.clone(),
            #[cfg(feature = "image")]
            image_rootfs: self.image_rootfs.clone(),
            in_child_main: self.in_child_main,
            clean_env: self.clean_env,
            env: self.env.clone(),
            gpu_devices: self.gpu_devices.clone(),
            cpu_cores: self.cpu_cores.clone(),
            num_cpus: self.num_cpus,
            port_remap: self.port_remap,
            uname: self.uname.clone(),
            no_supervisor: self.no_supervisor,
            user: self.user,
            policy_fn: self.policy_fn.clone(),
            name: self.name.clone(),
            registration: self.registration,
            mode: self.mode.clone(),
            // init_fn (FnOnce) cannot be cloned — the clone gets None.
            // If the clone also needs an init function, set it explicitly.
            init_fn: None,
            // work_fn is Arc-wrapped — clone bumps the reference count.
            work_fn: self.work_fn.clone(),
            // Runtime is NOT cloned — the clone starts with no runtime.
            runtime: None,
            // Restore diagnostics belong to the original's run, not the clone.
            #[cfg(feature = "checkpoint")]
            restore_skipped: Vec::new(),
        }
    }
}

impl Sandbox {
    pub fn builder() -> SandboxBuilder {
        SandboxBuilder::default()
    }

    /// Returns true iff the policy grants the `sysv_ipc` syscall group.
    pub fn allows_sysv_ipc(&self) -> bool {
        self.extra_allow_syscalls.iter().any(|s| s == "sysv_ipc")
    }

    /// HTTP-derived reachability rules from the HTTP ACL fields.
    pub(crate) fn http_net_allow_rules(&self) -> Vec<NetAllow> {
        crate::http::http_net_allow_rules(&self.http_allow, &self.http_deny, &self.http_ports)
    }

    /// Explicit plus HTTP-derived allow rules, in that order. Used only where
    /// the rules are consumed (resolution, Landlock port gates, virtual hosts).
    /// The mode itself is derived from the separated configuration via
    /// [`Self::net_allow_is_active`].
    pub(crate) fn effective_net_allow(&self) -> Vec<NetAllow> {
        let mut out = self.net_allow.clone();
        out.extend(self.http_net_allow_rules());
        out
    }

    /// Approvable rules beyond [`Self::effective_net_allow`]. Launch-time
    /// layers cannot be loosened later, so they are built from both.
    pub(crate) fn approvable_net_allow(&self) -> &[NetAllow] {
        self.policy_fn
            .as_ref()
            .map_or(&[], |pf| pf.approvable_net_allow.as_slice())
    }

    /// Launch rules plus approvable rules.
    pub(crate) fn launch_and_approvable_net_allow(&self) -> Vec<NetAllow> {
        let mut out = self.effective_net_allow();
        out.extend_from_slice(self.approvable_net_allow());
        out
    }

    /// Whether the outbound allow rules are an active runtime layer.
    ///
    /// Derived from the separated configuration: explicit `--net-allow` rules
    /// always activate the layer; HTTP-derived reachability activates it only
    /// for non-deny policies (HTTP-only stays a restrictive allowlist, while
    /// deny-only+HTTP stays default-allow with the HTTP proxy on top).
    pub(crate) fn net_allow_is_active(&self) -> bool {
        if !self.net_allow.is_empty() {
            return true;
        }
        if !self.net_deny.is_empty() {
            return false;
        }
        !self.http_net_allow_rules().is_empty()
    }

    /// Whether bind handling has a default-deny allow layer. A deny-only bind
    /// policy has no allow layer; an empty allowlist without a denylist is the
    /// existing default-deny policy.
    pub(crate) fn bind_allow_is_active(&self) -> bool {
        self.net_deny_bind.is_empty() || !self.net_allow_bind.is_default()
    }

    /// Resolve the on-behalf bind allow layer for the supervisor.
    ///
    /// Installed only while the NetTcp protection is active: `bind()` can
    /// still reach the on-behalf handler when NetTcp is disabled or degraded
    /// (port remap, destination supervision), and without this gate the
    /// default/explicit allowlist would deny every TCP bind even though the
    /// protection is off. The denylist is populated and enforced
    /// independently of this layer.
    pub(crate) fn bind_allow_layer(&self, net_tcp_active: bool) -> Option<BindPorts> {
        if net_tcp_active && self.bind_allow_is_active() {
            Some(self.net_allow_bind.clone())
        } else {
            None
        }
    }

    /// Validate cross-section invariants — checks that span multiple fields.
    ///
    /// Currently a no-op; retained as an extension point and for API
    /// stability. Idempotent: calling repeatedly is safe.
    pub fn validate(&self) -> Result<(), SandboxError> {
        Ok(())
    }

    /// Resolve the per-protection state against the host's current
    /// Landlock ABI. Returns one entry per `Protection`. Useful for
    /// post-`build()` posture inspection.
    pub fn active_protections(
        &self,
    ) -> Result<Vec<(Protection, ProtectionStatus)>, crate::error::SandlockError> {
        let host_abi = crate::landlock_policy::abi_version().map_err(|e| {
            crate::error::SandlockError::Runtime(crate::error::SandboxRuntimeError::Confinement(e))
        })?;
        Ok(Protection::all()
            .map(|p| {
                (
                    p,
                    ProtectionStatus::resolve(p, host_abi, &self.protection_policy),
                )
            })
            .collect())
    }

    // ================================================================
    // Runtime accessor helpers (private)
    // ================================================================

    fn rt(&self) -> &Runtime {
        self.runtime.as_ref().expect("sandbox not started")
    }

    fn rt_mut(&mut self) -> &mut Runtime {
        self.runtime.as_mut().expect("sandbox not started")
    }

    // ================================================================
    // Runtime lifecycle API (public)
    // ================================================================

    /// Set the sandbox instance name (also exposed as the virtual hostname).
    /// Auto-generated if not set.
    pub fn set_name(&mut self, name: impl Into<String>) {
        self.name = Some(name.into());
    }

    /// Set the sandbox instance name and return `self`. Convenience for
    /// pipeline fan-out where a base config is cloned and each clone gets a
    /// fresh name:
    ///
    /// ```
    /// use sandlock_core::Sandbox;
    ///
    /// let template = Sandbox::builder().build()?;
    /// let s1 = template.clone().with_name("worker-1");
    /// let s2 = template.clone().with_name("worker-2");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Set the COW-fork init function and return `self`.
    ///
    /// The init function runs once in the child process before any COW clones
    /// are created. Use it to load expensive shared state.
    pub fn with_init_fn(mut self, f: impl FnOnce() + Send + 'static) -> Self {
        self.init_fn = Some(Box::new(f));
        self
    }

    /// Set the COW-fork work function and return `self`.
    ///
    /// The work function runs in each COW clone (`fork(N)` produces N clones)
    /// and receives the clone id (`0..N-1`) as its argument.
    pub fn with_work_fn(mut self, f: impl Fn(u32) + Send + Sync + 'static) -> Self {
        self.work_fn = Some(Arc::new(f));
        self
    }

    /// Return the sandbox name if set, or `None` if not yet started.
    pub fn instance_name(&self) -> Option<&str> {
        self.runtime
            .as_ref()
            .map(|r| r.name.as_str())
            .or_else(|| self.name.as_deref())
    }

    /// Main's pid until it exits; afterwards the number may name another process.
    pub fn pid(&self) -> Option<i32> {
        self.runtime
            .as_ref()
            .filter(|rt| rt.main_exit.get().is_none())
            .and_then(|rt| rt.child_pid)
    }

    /// Return whether the child is currently running or paused.
    pub fn is_running(&self) -> bool {
        self.runtime
            .as_ref()
            .map(|r| {
                matches!(
                    r.state,
                    RuntimeState::Running | RuntimeState::Paused | RuntimeState::MainExited(_)
                )
            })
            .unwrap_or(false)
    }

    /// Signal every process group of the sandbox, returning how many had
    /// members left. Groups stay reachable after the main process has been
    /// reaped, so this can sweep what a `wait()` left behind.
    pub fn signal(&self, sig: i32) -> Result<usize, crate::error::SandlockError> {
        self.controller()?.signal(sig)
    }

    /// A handle that acts on this session from another task or thread,
    /// including while `wait()` holds the `Sandbox`.
    pub fn controller(&self) -> Result<crate::Controller, crate::error::SandlockError> {
        let rt = self
            .runtime
            .as_ref()
            .filter(|rt| rt.child_pid.is_some())
            .ok_or(crate::error::SandboxRuntimeError::NotRunning)?;
        Ok(crate::Controller {
            groups: Arc::clone(&rt.groups),
            stop: rt.stop.clone(),
            main_exit: Arc::clone(&rt.main_exit),
            pid: rt.child_pid.unwrap_or(0),
        })
    }

    /// Send SIGSTOP to the sandbox's process groups.
    pub fn pause(&mut self) -> Result<(), crate::error::SandlockError> {
        self.controller()?.pause()?;
        if !matches!(self.rt().state, RuntimeState::MainExited(_)) {
            self.rt_mut().state = RuntimeState::Paused;
        }
        Ok(())
    }

    /// Send SIGCONT to the sandbox's process groups.
    pub fn resume(&mut self) -> Result<(), crate::error::SandlockError> {
        self.controller()?.resume()?;
        if !matches!(self.rt().state, RuntimeState::MainExited(_)) {
            self.rt_mut().state = RuntimeState::Running;
        }
        Ok(())
    }

    /// Send SIGKILL to the sandbox's process groups.
    pub fn kill(&mut self) -> Result<(), crate::error::SandlockError> {
        self.controller()?.kill()
    }

    /// Set a callback invoked whenever a port bind is recorded.
    pub fn set_on_bind(&mut self, cb: impl Fn(&crate::PortMappings) + Send + Sync + 'static) {
        // Ensure runtime exists so we have somewhere to store the callback.
        // In practice, set_on_bind is always called before spawn.
        let _ = self.ensure_runtime();
        self.rt_mut().on_bind = Some(Box::new(cb));
    }

    /// Return the current virtual-to-real port mappings, per protocol.
    pub async fn port_mappings(&self) -> crate::PortMappings {
        if let Some(ref rt) = self.runtime {
            if let Some(ref net) = rt.supervisor_network {
                let ns = net.lock().await;
                return ns.port_map.mappings();
            }
        }
        crate::PortMappings::default()
    }

    /// Return observed resource peaks from the supervisor state.
    /// Returns `(peak_mem_used_bytes, peak_proc_count)`.
    pub async fn resource_peaks(&self) -> (u64, u32) {
        if let Some(res) = self
            .runtime
            .as_ref()
            .and_then(|rt| rt.supervisor_resource.as_ref())
        {
            let rs = res.lock().await;
            (rs.peak_mem_used, rs.peak_proc_count)
        } else {
            (0, 0)
        }
    }

    /// Wait for the main process to exit; background jobs stay supervised
    /// until [`Self::shutdown`]. Returns the same status on repeated calls.
    ///
    /// Dropping the returned future costs nothing: the pipe drains belong to
    /// the `Sandbox`, so a cancelled `wait()` can be followed by another
    /// `wait()` or by `shutdown()`, which still collects the output.
    pub async fn wait(&mut self) -> Result<crate::result::ExitStatus, crate::error::SandlockError> {
        use crate::error::SandboxRuntimeError;

        let pid = self.rt().child_pid.ok_or(SandboxRuntimeError::NotRunning)?;
        if let RuntimeState::MainExited(ref s) | RuntimeState::Stopped(ref s) = self.rt().state {
            return Ok(s.clone());
        }

        // Deliver EOF to a piped stdin the caller never took: otherwise a child
        // that reads stdin (e.g. `cat`) blocks forever and this wait never
        // returns. A taken stdin is already None here (the caller owns it).
        drop(self.rt_mut()._stdin_write.take());

        // Start draining the capture pipes BEFORE waiting for the child to exit.
        //
        // Reading them after the exit wait deadlocks the moment the child writes
        // more than one pipe buffer (64 KiB by default): the pipe fills, the
        // child blocks in `write()` and can never exit, while this function waits
        // for exactly that exit. The run then hangs until the caller's timeout
        // (forever if there is none) and the output is lost. Draining
        // concurrently keeps the pipe moving, so the child can finish writing and
        // exit, and the reads still end at EOF — which arrives once the child and
        // every descendant holding the write end are gone.
        //
        // The drains are parked in the runtime rather than in this future: a
        // caller that cancels `wait()` (a `timeout` or `select!` around it) must
        // be able to `wait()` again and still be given the output. The
        // `is_none()` guard is what makes that second call reuse them instead of
        // starting a second reader. A stream the caller took through
        // `Process::take_stdout`/`take_stderr` is `None` here and stays theirs.
        if self.rt().stdout_drain.is_none() {
            if let Some(fd) = self.rt_mut()._stdout_read.take() {
                self.rt_mut().stdout_drain =
                    sandbox_spawn_pipe_drain(fd, self.rt().drain_cut.clone());
            }
        }
        if self.rt().stderr_drain.is_none() {
            if let Some(fd) = self.rt_mut()._stderr_read.take() {
                self.rt_mut().stderr_drain =
                    sandbox_spawn_pipe_drain(fd, self.rt().drain_cut.clone());
            }
        }

        // Wait for the top-level child to exit. Prefer the child's pidfd via
        // `AsyncFd`: pidfd readiness fires only on *exit*, so — unlike a
        // `waitpid` loop — it never consumes the child's ptrace-stops, which
        // the `policy_fn` fork-tracking worker reaps (`waitpid` with any flags
        // reaps a tracee's ptrace-stops, so a concurrent `waitpid` here would
        // race the worker for fork events and hang it). Mirrors
        // `spawn_pid_watcher`. Falls back to a blocking `waitpid` only when no
        // pidfd is available (kernel without `pidfd_open`).
        let exit_status = if self.rt().reaper.is_some() {
            let main_exit = Arc::clone(&self.rt().main_exit);
            main_exit.wait().await.map_err(SandboxRuntimeError::Io)?
        } else {
            match self.rt_mut().pidfd.take() {
                Some(pidfd) => wait_child_exit_via_pidfd(pidfd, pid).await,
                None => wait_child_exit_blocking(pid).await,
            }
        };
        self.rt_mut().state = RuntimeState::MainExited(exit_status.clone());
        self.rt().main_exit.set(exit_status.clone());

        if self.rt().tty_foreground_taken {
            sandbox_restore_tty_foreground(&self.rt().groups);
        }
        Ok(exit_status)
    }

    /// Wait for main, then for every job it left behind, so a following
    /// [`Self::shutdown`] has nothing to kill. Returns main's status.
    pub async fn join(&mut self) -> Result<crate::result::ExitStatus, crate::error::SandlockError> {
        let exit_status = self.wait().await?;
        if let Some(reaper) = self.rt().reaper.as_ref() {
            reaper.exit().await;
        }
        Ok(exit_status)
    }

    /// Kill every remaining job, wait until the session has no process left,
    /// then settle COW and collect the captured output. Safe to call again.
    pub async fn shutdown(
        &mut self,
    ) -> Result<crate::result::RunResult, crate::error::SandlockError> {
        use crate::error::SandboxRuntimeError;
        use crate::result::RunResult;

        self.rt().child_pid.ok_or(SandboxRuntimeError::NotRunning)?;
        if !matches!(self.rt().state, RuntimeState::Stopped(_)) {
            let swept = self.controller()?.kill();
            let exit_status = self.wait().await?;
            let no_supervisor = self.no_supervisor;
            if let Some(mut reaper) = self.rt_mut().reaper.take() {
                // Untracked jobs (no supervisor, or a group out of reach)
                // would keep it alive; release them instead.
                if no_supervisor || swept.is_err() {
                    reaper.finish();
                }
                reaper.join().await;
                self.rt().drain_cut.cancel();
            }
            // A job that outlived main may have taken the terminal back.
            if self.rt().tty_foreground_taken {
                sandbox_restore_tty_foreground(&self.rt().groups);
                self.rt_mut().tty_foreground_taken = false;
            }
            self.rt_mut().state = RuntimeState::Stopped(exit_status);

            let rt = self.rt_mut();
            rt.control_claim = None;
            if let Some(h) = rt.notif_handle.take() {
                h.abort();
            }
            rt.policy_fn_worker = None;
            if let Some(h) = rt.throttle_handle.take() {
                h.abort();
            }
            if let Some(h) = rt.loadavg_handle.take() {
                h.abort();
            }
            // Finish shutting down the old endpoint before releasing the name.
            if let Some(h) = rt.control_handle.take() {
                h.abort();
                let _ = h.await;
            }
            swept?;
        }

        let RuntimeState::Stopped(ref exit_status) = self.rt().state else {
            unreachable!()
        };
        let exit_status = exit_status.clone();
        let changes = self.settle_branch().await;
        #[cfg(feature = "image")]
        {
            self.rt_mut().image_lock = None;
        }
        let (stdout, stderr) = self.collect_pipe_drains().await;
        Ok(RunResult {
            exit_status,
            stdout,
            stderr,
            changes,
        })
    }

    /// Take the finished run's branch from the supervisor, read its change
    /// set, and apply the exit action. `Defer` leaves the branch in place for
    /// [`Self::commit`] / [`Self::abort`], so a repeat call finds it again and
    /// only re-reads the changes.
    #[cfg(feature = "cow")]
    async fn settle_branch(&mut self) -> Vec<crate::result::Change> {
        // A transactional-pipeline stage leaves the branch in the shared COW
        // state for the next stage / the coordinator's single commit: taking it
        // would strip the upper from later stages.
        if self.rt().shared_cow.is_some() {
            return Vec::new();
        }
        if self.rt().seccomp_cow.is_none() {
            if let Some(cow_state) = self.rt().supervisor_cow.clone() {
                let mut cow = cow_state.lock().await;
                self.rt_mut().seccomp_cow = cow.branch.take();
            }
        }
        let Some(mut branch) = self.rt_mut().seccomp_cow.take() else {
            return Vec::new();
        };
        let changes = branch.changes().unwrap_or_default();
        match self.branch_action() {
            BranchAction::Defer => self.rt_mut().seccomp_cow = Some(branch),
            BranchAction::Keep => branch.keep(),
            BranchAction::Abort => {
                let _ = branch.abort();
            }
            // commit() blocks up to DROP_COMMIT_LOCK_WAIT on a contended
            // workdir, which must not stall the async worker.
            BranchAction::Commit => {
                let _ = tokio::task::spawn_blocking(move || branch.commit()).await;
            }
        }
        changes
    }

    /// The action the exit status selects; `on_exit` until the child has
    /// exited non-zero.
    fn branch_action(&self) -> BranchAction {
        let failed = self.runtime.as_ref().is_some_and(|rt| {
            matches!(rt.state, RuntimeState::MainExited(ref s) | RuntimeState::Stopped(ref s) if !matches!(s, crate::result::ExitStatus::Code(0)))
        });
        if failed {
            self.on_error.clone()
        } else {
            self.on_exit.clone()
        }
    }

    /// Whether a [`BranchAction::Defer`] run has exited and is waiting for
    /// [`Self::commit`] or [`Self::abort`].
    #[cfg(feature = "cow")]
    pub fn pending(&self) -> bool {
        self.runtime.as_ref().is_some_and(|rt| {
            rt.seccomp_cow.is_some() && matches!(rt.state, RuntimeState::Stopped(_))
        })
    }

    /// The pending branch's upper directory, laid out like the workdir and
    /// holding the new bytes of every added or modified file.
    #[cfg(feature = "cow")]
    pub fn upper_dir(&self) -> Option<&std::path::Path> {
        if !self.pending() {
            return None;
        }
        self.rt().seccomp_cow.as_ref().map(|b| b.upper_dir())
    }

    /// Merge the pending branch into the workdir. Blocks up to 5s on a
    /// contended workdir; on timeout the branch is preserved and the error
    /// names it. Last-writer-wins against anything that changed the workdir
    /// since the run.
    #[cfg(feature = "cow")]
    pub fn commit(&mut self) -> Result<(), crate::error::BranchError> {
        self.take_pending()?.commit()
    }

    /// Discard the pending branch.
    #[cfg(feature = "cow")]
    pub fn abort(&mut self) -> Result<(), crate::error::BranchError> {
        self.take_pending()?.abort()
    }
    #[cfg(feature = "cow")]
    fn take_pending(
        &mut self,
    ) -> Result<crate::cow::seccomp::SeccompCowBranch, crate::error::BranchError> {
        if !self.pending() {
            return Err(crate::error::BranchError::Operation(
                "no deferred branch to dispose".into(),
            ));
        }
        Ok(self
            .rt_mut()
            .seccomp_cow
            .take()
            .expect("pending() checked seccomp_cow"))
    }

    #[cfg(not(feature = "cow"))]
    async fn settle_branch(&mut self) -> Vec<crate::result::Change> {
        Vec::new()
    }

    #[cfg(not(feature = "cow"))]
    pub fn pending(&self) -> bool {
        false
    }

    #[cfg(not(feature = "cow"))]
    pub fn upper_dir(&self) -> Option<&std::path::Path> {
        None
    }

    #[cfg(not(feature = "cow"))]
    pub fn commit(&mut self) -> Result<(), crate::error::BranchError> {
        Err(crate::error::BranchError::Operation(
            "COW support is disabled; enable the cow feature".into(),
        ))
    }

    #[cfg(not(feature = "cow"))]
    pub fn abort(&mut self) -> Result<(), crate::error::BranchError> {
        Err(crate::error::BranchError::Operation(
            "COW support is disabled; enable the cow feature".into(),
        ))
    }

    /// Join the capture-pipe drains, if this runtime still holds them.
    ///
    /// Only called once the child has been reaped, so the EOF each drain is
    /// reading towards is already reachable — but not necessarily *reached*: a
    /// descendant that inherited the write end keeps the join blocked for as
    /// long as it lives, which is exactly when a caller's timeout fires. So
    /// each handle is joined in place and only unparked once that join
    /// completes; see `finish_parked_drain`.
    ///
    /// `None` means the stream was never piped, was taken by the caller, or was
    /// already collected by an earlier `wait()`; a drain that panicked or was
    /// aborted reports empty bytes rather than failing the run.
    async fn collect_pipe_drains(&mut self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        // Finish both first — each stores its bytes into the runtime as it
        // completes — and only then take them out. A cancellation between the
        // two joins therefore loses nothing: whatever finished is parked.
        // One statement per stream: each borrow of the runtime ends with it.
        finish_parked_drain(&mut self.rt_mut().stdout_drain).await;
        finish_parked_drain(&mut self.rt_mut().stderr_drain).await;
        let stdout = take_drained(&mut self.rt_mut().stdout_drain);
        let stderr = take_drained(&mut self.rt_mut().stderr_drain);
        (stdout, stderr)
    }

    /// Fork the sandboxed child and install policy (seccomp + notif
    /// supervisor + rlimits + landlock + COW + network/HTTP proxies).
    /// The child is parked between policy install and `execve`; call
    /// `start()` to release it. Stdout/stderr are captured for later
    /// retrieval via `wait()`.
    pub async fn create(&mut self, cmd: &[&str]) -> Result<(), crate::error::SandlockError> {
        self.do_create(cmd, true).await
    }

    /// Like `create` but inherits stdio (no capture).
    pub async fn create_interactive(
        &mut self,
        cmd: &[&str],
    ) -> Result<(), crate::error::SandlockError> {
        self.do_create(cmd, false).await
    }

    /// Release a previously `create()`d child to `execve` the configured
    /// command. Returns immediately; use `wait()` to collect the exit
    /// status when the child finishes.
    pub fn start(&mut self) -> Result<(), crate::error::SandlockError> {
        self.do_start()
    }

    /// Sugar for `create()` + `start()` that also blocks until the child
    /// has completed `execve()` and is executing user code. After this
    /// returns, operations that read user-code state (e.g. `checkpoint()`,
    /// `/proc/<pid>/exe`) observe the requested binary rather than the
    /// supervisor.
    pub async fn spawn(&mut self, cmd: &[&str]) -> Result<(), crate::error::SandlockError> {
        self.create(cmd).await?;
        self.start()?;
        self.wait_until_exec().await
    }

    /// Like `spawn` but inherits stdio (no capture).
    pub async fn spawn_interactive(
        &mut self,
        cmd: &[&str],
    ) -> Result<(), crate::error::SandlockError> {
        self.create_interactive(cmd).await?;
        self.start()?;
        self.wait_until_exec().await
    }

    /// Spawn `cmd` with per-stream stdio wiring and return a live [`Process`].
    ///
    /// Unlike `run` (which buffers stdout/stderr into a `RunResult` only after
    /// the process exits), `popen` hands the caller the pipe end of every
    /// [`StdioMode::Piped`] stream so it can drive the process's stdio while it
    /// is alive — MCP/LSP servers, REPLs, any request/response protocol over
    /// stdio. The child is released to `execve` before this returns and runs
    /// under the full confinement. It is owned by this `Sandbox`: dropping the
    /// `Sandbox` (or calling [`Sandbox::kill`] / [`Process::kill`]) sends SIGKILL
    /// to its process group and reaps it.
    ///
    /// Note: the seccomp-notify supervisor runs as a task on the async runtime,
    /// and a confined child only makes progress while that supervisor is pumped.
    /// Do not block the runtime's executor on a piped stream — read/write the
    /// `Process` fds from a separate thread (or async IO), and run on a
    /// multi-threaded runtime. A blocking pipe read on a single-threaded runtime
    /// starves the supervisor and deadlocks the child.
    pub async fn popen(
        &mut self,
        cmd: &[&str],
        stdin: StdioMode,
        stdout: StdioMode,
        stderr: StdioMode,
    ) -> Result<Process<'_>, crate::error::SandlockError> {
        self.do_create_stdio(
            cmd,
            StdioSpec {
                stdin,
                stdout,
                stderr,
            },
        )
        .await?;
        // No wait_until_exec here: a streaming caller does not need the child to
        // have reached user code (a reader naturally blocks until bytes arrive),
        // and the exec poll would spuriously time out on a process that exits
        // before it is observed. `start` releases the child to execve.
        self.start()?;
        Ok(Process { sandbox: self })
    }

    /// Restore a checkpoint into a fresh, fully-sandboxed process.
    ///
    /// Reuses the normal create path to fork a child with the saved policy and
    /// the full notify stack in place, then `execve`s the freestanding
    /// restore-stub into it. The stub rebuilds the checkpoint's address space in
    /// an otherwise empty one and `rt_sigreturn`s into the saved register
    /// context; the supervisor writes the anonymous page contents in at the
    /// stub's READY barrier and releases it. Confinement is installed before the
    /// `execve`, so the restored program runs under the policy from its first
    /// instruction.
    ///
    /// The restored process ends up with an address space holding only the
    /// checkpoint image, a fresh kernel vDSO, and the stub's own few pages in a
    /// reserved window the checkpoint provably does not use: anything else the
    /// kernel set up for the stub's startup is unmapped before control passes to
    /// the restored program.
    ///
    /// The process comes up already sandboxed and running; like
    /// [`Sandbox::popen`], the returned [`Process`] is the handle to it (no
    /// `start()` step). Fds that could not be transparently recreated are
    /// recorded on this `Sandbox`; query them with [`Sandbox::restore_skipped`].
    /// x86_64 and riscv64 restore engines supported. A riscv64 checkpoint taken
    /// while the process was blocked in a restartable syscall (nanosleep, futex,
    /// read, ...) is rejected: its original first argument is not recoverable
    /// from the register file, so that resume cannot be made correct.
    ///
    /// The kernel vDSO is relocated onto the checkpoint-recorded base during
    /// restore, so ordinary libc/glibc programs that call vDSO functions (e.g.
    /// `clock_gettime`) resume correctly. Assumes a same-kernel restore.
    ///
    /// On error the child may be left mid-restore; the caller should drop/kill
    /// the Sandbox (Drop reaps it).
    #[cfg(feature = "checkpoint")]
    pub async fn restore_interactive(
        &mut self,
        cp: &crate::checkpoint::Checkpoint,
    ) -> Result<Process<'_>, crate::error::SandlockError> {
        use crate::checkpoint::{restore_blob, resume};
        use crate::error::SandboxRuntimeError;

        if cfg!(not(any(target_arch = "x86_64", target_arch = "riscv64"))) {
            return Err(SandboxRuntimeError::Child(
                "checkpoint restore is only implemented on x86_64 and riscv64".into(),
            )
            .into());
        }

        if resume::STUB_ELF.is_empty() {
            return Err(SandboxRuntimeError::Child(
                "restore-stub was not built; a C compiler is required to build sandlock \
                 with checkpoint restore"
                    .into(),
            )
            .into());
        }

        // Resolve the confinement's chroot root and mounts so the plan can
        // translate the checkpoint's HOST-recorded mapping/fd paths into the
        // child's in-chroot view before the stub reopens them. Empty/None
        // without a chroot, leaving paths untranslated.
        self.ensure_runtime()?;
        #[cfg(feature = "image")]
        self.lock_image()?;
        let chroot_root = crate::chroot::resolve::resolve_chroot_root(self.chroot.as_deref())?;
        let mounts = crate::chroot::resolve::resolve_chroot_mounts(&self.fs_mount);
        let plan = restore_blob::plan(cp, chroot_root.as_deref(), &mounts)
            .map_err(SandboxRuntimeError::Child)?;

        let channel = resume::StubChannel::new(&plan.blob)
            .map_err(|e| SandboxRuntimeError::Child(format!("restore control channel: {e}")))?;

        self.rt_mut().extra_fds = channel.extra_fds();
        self.rt_mut().exec_fd = Some(crate::checkpoint::STUB_FD);
        self.create_interactive(&["sandlock-restore-stub"]).await?;
        let pid = self.pid().ok_or(SandboxRuntimeError::NotRunning)?;
        // Release the parked child to execve the stub. From here the stub runs
        // confined, and its openat calls flow through the notify supervisor,
        // which only makes progress while this runtime is pumped, hence the
        // spawn_blocking below rather than a blocking wait on the executor.
        self.start()?;

        let (plan, channel, result) = tokio::task::spawn_blocking(move || {
            let r = resume::finish_restore(pid, &channel, &plan);
            (plan, channel, r)
        })
        .await
        .map_err(|e| SandboxRuntimeError::Child(format!("restore join error: {e}")))?;
        drop(channel);
        result?;

        self.restore_skipped = plan.skipped;
        Ok(Process { sandbox: self })
    }

    /// Fds that the last [`Sandbox::restore_interactive`] on this sandbox could
    /// not transparently recreate (sockets, pipes, memfds, pseudo-filesystem
    /// paths); the restored process runs without them. Empty if this sandbox
    /// never restored a checkpoint or every fd was restored.
    #[cfg(feature = "checkpoint")]
    pub fn restore_skipped(&self) -> &[crate::checkpoint::SkippedFd] {
        &self.restore_skipped
    }

    /// Wait for the child to finish `execve`, which closes its exec pipe.
    /// Policy approvals add their configured timeout to the usual five-second
    /// startup allowance; unlimited approvals also disable the startup deadline.
    async fn wait_until_exec(&mut self) -> Result<(), crate::error::SandlockError> {
        use crate::error::SandboxRuntimeError;
        use tokio::io::AsyncReadExt;
        let exec_r = self
            .rt_mut()
            .exec_r
            .take()
            .ok_or(SandboxRuntimeError::NotRunning)?;
        let mut exec_r = tokio::net::unix::pipe::Receiver::from_owned_fd(exec_r)
            .map_err(SandboxRuntimeError::Io)?;
        let startup_allowance = Duration::from_secs(5);
        let timeout = if let Some(policy_fn) = &self.policy_fn {
            policy_fn
                .verdict_timeout
                .map(|timeout| timeout.saturating_add(startup_allowance))
        } else {
            Some(startup_allowance)
        };
        let mut marks = Vec::new();
        let read = exec_r.read_to_end(&mut marks);
        match timeout {
            Some(timeout) => tokio::time::timeout(timeout, read).await.map_err(|_| {
                SandboxRuntimeError::Child("child did not exec() within the startup timeout".into())
            })?,
            None => read.await,
        }
        .map_err(SandboxRuntimeError::Io)?;
        if marks != [context::EXEC_REACHED] {
            return Err(
                SandboxRuntimeError::Child("child exited before exec() completed".into()).into(),
            );
        }
        Ok(())
    }

    /// Create with explicit stdin/stdout/stderr fd redirection. Child is
    /// parked after policy install; call `start()` to release.
    #[doc(hidden)]
    pub async fn create_with_io(
        &mut self,
        cmd: &[&str],
        stdin_fd: Option<std::os::unix::io::RawFd>,
        stdout_fd: Option<std::os::unix::io::RawFd>,
        stderr_fd: Option<std::os::unix::io::RawFd>,
    ) -> Result<(), crate::error::SandlockError> {
        self.ensure_runtime()?;
        self.rt_mut().io_overrides = Some((stdin_fd, stdout_fd, stderr_fd));
        self.do_create(cmd, false).await
    }

    /// Like `create_with_io` but also maps extra fds into the child.
    #[doc(hidden)]
    pub async fn create_with_gather_io(
        &mut self,
        cmd: &[&str],
        stdin_fd: Option<std::os::unix::io::RawFd>,
        stdout_fd: Option<std::os::unix::io::RawFd>,
        stderr_fd: Option<std::os::unix::io::RawFd>,
        extra_fds: Vec<(i32, i32)>,
    ) -> Result<(), crate::error::SandlockError> {
        self.ensure_runtime()?;
        self.rt_mut().io_overrides = Some((stdin_fd, stdout_fd, stderr_fd));
        self.rt_mut().extra_fds = extra_fds;
        self.do_create(cmd, false).await
    }

    /// Create a confined child that, instead of `execve`-ing a workload, runs
    /// `entrypoint` in-process after confinement is installed. The child is a
    /// `fork()` of this process, so `entrypoint`'s code is already mapped; no
    /// image is exec'd, so Landlock has nothing to authorize for the child's own
    /// startup. `extra_fds` maps caller fds onto fixed fd numbers in the child
    /// (e.g. the control channel). Used to run the OCI in-sandbox PID-1.
    ///
    /// `name` is not exec'd; it sets the child's process name
    /// (`/proc/<pid>/comm`). `start()` releases the parked child to run
    /// `entrypoint`.
    pub async fn create_with_in_child_main(
        &mut self,
        name: &str,
        extra_fds: Vec<(i32, i32)>,
        entrypoint: fn(),
    ) -> Result<(), crate::error::SandlockError> {
        self.ensure_runtime()?;
        self.in_child_main = Some(entrypoint);
        self.rt_mut().extra_fds = extra_fds;
        self.do_create(&[name], false).await
    }

    /// Freeze the sandbox: SIGSTOP the process groups.
    ///
    /// A fork in flight cannot slip through: the kernel makes a signal sent
    /// to a group appear to happen after any fork it overlaps.
    pub(crate) async fn freeze(&self) -> Result<(), crate::error::SandlockError> {
        use crate::error::{SandboxRuntimeError, SandlockError};
        let rt = self
            .runtime
            .as_ref()
            .ok_or(SandlockError::Runtime(SandboxRuntimeError::NotRunning))?;
        rt.child_pid
            .ok_or(SandlockError::Runtime(SandboxRuntimeError::NotRunning))?;
        let _ = rt.groups.signal(libc::SIGSTOP);
        Ok(())
    }

    /// Thaw the sandbox: SIGCONT the process groups.
    pub(crate) async fn thaw(&self) -> Result<(), crate::error::SandlockError> {
        use crate::error::{SandboxRuntimeError, SandlockError};
        let rt = self
            .runtime
            .as_ref()
            .ok_or(SandlockError::Runtime(SandboxRuntimeError::NotRunning))?;
        rt.child_pid
            .ok_or(SandlockError::Runtime(SandboxRuntimeError::NotRunning))?;
        let _ = rt.groups.signal(libc::SIGCONT);
        Ok(())
    }

    /// Capture a checkpoint of the running sandbox.
    #[cfg(feature = "checkpoint")]
    pub async fn checkpoint(
        &self,
    ) -> Result<crate::checkpoint::Checkpoint, crate::error::SandlockError> {
        use crate::error::{SandboxRuntimeError, SandlockError};
        let pid = self
            .pid()
            .ok_or(SandlockError::Runtime(SandboxRuntimeError::NotRunning))?;
        self.checkpoint_pid(pid).await
    }

    /// Capture a checkpoint targeting a specific pid instead of the sandbox's
    /// direct child. The target must be a fork-descendant confined by the same
    /// policy (e.g. the workload spawned by sandlock-init). `target_pid` must
    /// be positive.
    #[cfg(feature = "checkpoint")]
    pub async fn checkpoint_pid(
        &self,
        target_pid: i32,
    ) -> Result<crate::checkpoint::Checkpoint, crate::error::SandlockError> {
        use crate::error::{SandboxRuntimeError, SandlockError};
        if target_pid <= 0 {
            return Err(SandlockError::Runtime(SandboxRuntimeError::NotRunning));
        }
        self.freeze().await?;
        let gate = self
            .runtime
            .as_ref()
            .and_then(|rt| rt.supervisor_mem_gate.as_ref());
        let cp = crate::checkpoint::capture(target_pid, self, gate);
        self.thaw().await?;
        cp
    }

    // ================================================================
    // One-shot / lifecycle instance API
    // ================================================================

    /// One-shot: spawn, wait, and return the result. Stdout and stderr are
    /// captured. This is the primary way to run a sandboxed command:
    ///
    /// ```no_run
    /// use sandlock_core::Sandbox;
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = Sandbox::builder()
    ///     .fs_read("/usr").fs_read("/bin").fs_read("/lib")
    ///     .fs_read_if_exists("/lib64")
    ///     .name("my-sandbox")
    ///     .build()?;
    /// let result = sandbox.run(&["echo", "hello"]).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn run(
        &mut self,
        cmd: &[&str],
    ) -> Result<crate::result::RunResult, crate::error::SandlockError> {
        self.do_create(cmd, true).await?;
        self.do_start()?;
        self.wait().await?;
        self.shutdown().await
    }

    /// Run with inherited stdio (interactive mode).
    pub async fn run_interactive(
        &mut self,
        cmd: &[&str],
    ) -> Result<crate::result::RunResult, crate::error::SandlockError> {
        self.do_create(cmd, false).await?;
        self.do_start()?;
        self.wait().await?;
        self.shutdown().await
    }

    /// One-shot run with user-supplied syscall handlers.
    pub async fn run_with_handlers<I, S, H>(
        &mut self,
        cmd: &[&str],
        handlers: I,
    ) -> Result<crate::result::RunResult, crate::error::SandlockError>
    where
        I: IntoIterator<Item = (S, H)>,
        S: TryInto<crate::seccomp::syscall::Syscall, Error = crate::seccomp::syscall::SyscallError>,
        H: crate::seccomp::dispatch::Handler,
    {
        let pending = sandbox_collect_handlers(handlers, self)?;
        self.ensure_runtime()?;
        self.rt_mut().handlers = pending;
        self.do_create(cmd, true).await?;
        self.do_start()?;
        self.wait().await?;
        self.shutdown().await
    }

    /// Interactive-stdio counterpart of `run_with_handlers`.
    pub async fn run_interactive_with_handlers<I, S, H>(
        &mut self,
        cmd: &[&str],
        handlers: I,
    ) -> Result<crate::result::RunResult, crate::error::SandlockError>
    where
        I: IntoIterator<Item = (S, H)>,
        S: TryInto<crate::seccomp::syscall::Syscall, Error = crate::seccomp::syscall::SyscallError>,
        H: crate::seccomp::dispatch::Handler,
    {
        let pending = sandbox_collect_handlers(handlers, self)?;
        self.ensure_runtime()?;
        self.rt_mut().handlers = pending;
        self.do_create(cmd, false).await?;
        self.do_start()?;
        self.wait().await?;
        self.shutdown().await
    }

    /// Create N COW clones of this sandbox.
    ///
    /// `fork()` requires `init_fn` and `work_fn` to be set on the sandbox (via
    /// `SandboxBuilder::init_fn` / `work_fn`, or `Sandbox::with_init_fn` /
    /// `with_work_fn`). Returns an error if either is missing.
    pub async fn fork(&mut self, n: u32) -> Result<Vec<Sandbox>, crate::error::SandlockError> {
        use crate::error::SandboxRuntimeError;
        use std::os::fd::{FromRawFd, OwnedFd};

        // Pull init_fn / work_fn directly from self (they live on Sandbox, not
        // Runtime, so ensure_runtime hasn't consumed them yet).
        let init_fn = self.init_fn.take()
            .ok_or_else(|| SandboxRuntimeError::Child("fork() requires init_fn and work_fn — use SandboxBuilder::init_fn() / work_fn() or Sandbox::with_init_fn() / with_work_fn()".into()))?;
        let work_fn = self.work_fn.take()
            .ok_or_else(|| SandboxRuntimeError::Child("fork() requires init_fn and work_fn — use SandboxBuilder::init_fn() / work_fn() or Sandbox::with_init_fn() / with_work_fn()".into()))?;

        // Initialize the runtime block so we can record child PID / state below.
        self.ensure_runtime()?;

        let sandbox_cfg = self.clone(); // config only, no runtime

        let mut ctrl_fds = [0i32; 2];
        if unsafe { libc::pipe2(ctrl_fds.as_mut_ptr(), 0) } < 0 {
            return Err(SandboxRuntimeError::Io(std::io::Error::last_os_error()).into());
        }
        let ctrl_parent = unsafe { OwnedFd::from_raw_fd(ctrl_fds[0]) };
        let ctrl_child_fd = ctrl_fds[1];

        let mut pipe_read_ends: Vec<OwnedFd> = Vec::with_capacity(n as usize);
        let mut pipe_write_fds: Vec<i32> = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let mut pfds = [0i32; 2];
            if unsafe { libc::pipe(pfds.as_mut_ptr()) } >= 0 {
                pipe_read_ends.push(unsafe { OwnedFd::from_raw_fd(pfds[0]) });
                pipe_write_fds.push(pfds[1]);
            } else {
                pipe_write_fds.push(-1);
            }
        }

        let pid = crate::control::fork_without_control_fds();
        if pid < 0 {
            unsafe { libc::close(ctrl_child_fd) };
            return Err(SandboxRuntimeError::Fork(std::io::Error::last_os_error()).into());
        }

        if pid == 0 {
            drop(ctrl_parent);
            unsafe { libc::setpgid(0, 0) };
            unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };

            let _ = crate::landlock_policy::confine(&sandbox_cfg);

            let features = crate::features::SandboxFeatures::from_sandbox(&sandbox_cfg, None, &[]);
            let spec = crate::seccomp::filter::FilterSpec::deny_only(&sandbox_cfg, &features);
            let filter = match spec.assemble() {
                Ok(f) => f,
                Err(_) => unsafe { libc::_exit(1) },
            };
            let _ = crate::seccomp::bpf::install_deny_filter(&filter);

            init_fn();

            drop(pipe_read_ends);
            crate::fork::fork_ready_loop_fn(ctrl_child_fd, n, &*work_fn, &pipe_write_fds);
            unsafe { libc::_exit(0) };
        }

        unsafe { libc::close(ctrl_child_fd) };
        for wfd in &pipe_write_fds {
            if *wfd >= 0 {
                unsafe { libc::close(*wfd) };
            }
        }
        self.rt_mut().child_pid = Some(pid);
        self.rt_mut().state = RuntimeState::Running;
        if let Ok(leader) = crate::sys::syscall::pidfd_open(pid as u32, 0) {
            self.rt_mut().groups.track(pid, leader);
        }

        let ctrl_fd = ctrl_parent.as_raw_fd();
        let mut pid_buf = vec![0u8; n as usize * 4];
        sandbox_read_exact(ctrl_fd, &mut pid_buf);

        let clone_pids: Vec<i32> = pid_buf
            .chunks(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap_or([0; 4])) as i32)
            .collect();
        let live_count = clone_pids.iter().filter(|&&p| p > 0).count();

        let mut code_buf = vec![0u8; live_count * 4];
        sandbox_read_exact(ctrl_fd, &mut code_buf);
        self.rt_mut().ctrl_fd = Some(ctrl_parent);

        let mut status = 0i32;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        let mut code_idx = 0;
        let mut clones = Vec::with_capacity(live_count);
        let mut pipe_iter = pipe_read_ends.into_iter();

        let rt_name = self.rt().name.clone();
        for &clone_pid in &clone_pids {
            let pipe = pipe_iter.next();
            if clone_pid <= 0 {
                continue;
            }

            let code = i32::from_be_bytes(
                code_buf[code_idx * 4..(code_idx + 1) * 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            code_idx += 1;

            let mut clone_sb = sandbox_cfg.clone();
            let clone_name = format!("{}-fork-{}", rt_name, clone_pid);
            clone_sb.runtime = Some(Box::new(Runtime {
                name: clone_name,
                state: RuntimeState::Stopped(if code == 0 {
                    crate::result::ExitStatus::Code(0)
                } else if code > 0 {
                    crate::result::ExitStatus::Code(code)
                } else {
                    crate::result::ExitStatus::Killed
                }),
                child_pid: Some(clone_pid),
                pidfd: None,
                reaper: None,
                main_exit: crate::controller::MainExit::new(None),
                stop: tokio_util::sync::CancellationToken::new(),
                drain_cut: tokio_util::sync::CancellationToken::new(),
                groups: Arc::new(crate::pgroup::ProcessGroups::new()),
                notif_handle: None,
                policy_fn_worker: None,
                throttle_handle: None,
                loadavg_handle: None,
                _stdout_read: None,
                _stderr_read: None,
                stdout_drain: None,
                stderr_drain: None,
                _stdin_write: None,
                #[cfg(feature = "cow")]
                seccomp_cow: None,
                supervisor_resource: None,
                supervisor_mem_gate: None,
                supervisor_cow: None,
                supervisor_network: None,
                ctrl_fd: None,
                stdout_pipe: pipe,
                io_overrides: None,
                extra_fds: Vec::new(),
                exec_fd: None,
                http_acl_handle: None,
                on_bind: None,
                handlers: Vec::new(),
                ready_w: None,
                exec_r: None,
                #[cfg(feature = "cow")]
                shared_cow: None,
                #[cfg(feature = "image")]
                image_lock: None,
                tty_foreground_taken: false,
                control_handle: None,
                control_claim: None,
            }));
            clones.push(clone_sb);
        }

        Ok(clones)
    }

    /// Reduce: wait for all clones, then run a reducer command.
    pub async fn reduce(
        &self,
        cmd: &[&str],
        clones: &mut [Sandbox],
    ) -> Result<crate::result::RunResult, crate::error::SandlockError> {
        use crate::error::SandboxRuntimeError;

        let mut combined = Vec::new();
        for clone in clones.iter_mut() {
            if let Some(ref mut rt) = clone.runtime {
                if let Some(pipe) = rt.stdout_pipe.take() {
                    combined.extend_from_slice(&sandbox_read_fd_to_end(pipe));
                }
            }
        }

        let mut stdin_fds = [0i32; 2];
        if unsafe { libc::pipe2(stdin_fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(SandboxRuntimeError::Io(std::io::Error::last_os_error()).into());
        }

        let write_fd = stdin_fds[1];
        let write_handle = tokio::task::spawn_blocking(move || unsafe {
            libc::write(write_fd, combined.as_ptr() as *const _, combined.len());
            libc::close(write_fd);
        });

        let base_name = self.instance_name().unwrap_or("sandbox").to_owned();
        let reducer_name = base_name + "-reduce";
        let mut reducer = self.clone().with_name(reducer_name);
        reducer.ensure_runtime()?;
        reducer.rt_mut().io_overrides = Some((Some(stdin_fds[0]), None, None));
        reducer.do_create(cmd, true).await?;
        reducer.do_start()?;
        unsafe { libc::close(stdin_fds[0]) };

        let _ = write_handle.await;
        reducer.wait().await?;
        reducer.shutdown().await
    }

    /// Whether named (pathname) `AF_UNIX` connects should be gated by the
    /// fs-write grants (`has_unix_fs_gate`). Active whenever the sandbox
    /// confines the filesystem. Single source of truth for both the
    /// `SandboxFeatures` flag and the BPF notif set.
    pub(crate) fn has_unix_fs_gate(&self) -> bool {
        !self.fs_readable.is_empty() || !self.fs_writable.is_empty()
    }

    /// Whether a supervisor judges every IP destination, and so makes the
    /// connects and sends itself.
    pub(crate) fn has_net_destination_policy(&self) -> bool {
        !self.net_allow.is_empty()
            || !self.http_net_allow_rules().is_empty()
            || !self.net_deny.is_empty()
            // Live policy_fn rules replace the static allowlist on every connect.
            || self.policy_fn.is_some()
            || !self.http_allow.is_empty()
            || !self.http_deny.is_empty()
    }

    /// Lazily initialize the runtime block.
    ///
    /// Called by lifecycle methods (`spawn`, `run`, `fork`, etc.) on first
    /// use. Validates and resolves the sandbox name. Idempotent: returns
    /// immediately if runtime is already set.
    fn ensure_runtime(&mut self) -> Result<(), crate::error::SandlockError> {
        if self.runtime.is_some() {
            return Ok(());
        }
        let name = sandbox_resolve_name(self.name.as_deref())?;
        self.runtime = Some(Box::new(Runtime {
            name,
            state: RuntimeState::Created,
            child_pid: None,
            pidfd: None,
            reaper: None,
            main_exit: crate::controller::MainExit::new(None),
            stop: tokio_util::sync::CancellationToken::new(),
            drain_cut: tokio_util::sync::CancellationToken::new(),
            groups: Arc::new(crate::pgroup::ProcessGroups::new()),
            notif_handle: None,
            policy_fn_worker: None,
            throttle_handle: None,
            loadavg_handle: None,
            control_handle: None,
            control_claim: None,
            _stdout_read: None,
            _stderr_read: None,
            stdout_drain: None,
            stderr_drain: None,
            _stdin_write: None,
            #[cfg(feature = "cow")]
            seccomp_cow: None,
            supervisor_resource: None,
            supervisor_mem_gate: None,
            supervisor_cow: None,
            supervisor_network: None,
            ctrl_fd: None,
            stdout_pipe: None,
            io_overrides: None,
            extra_fds: Vec::new(),
            exec_fd: None,
            http_acl_handle: None,
            on_bind: None,
            handlers: Vec::new(),
            ready_w: None,
            exec_r: None,
            #[cfg(feature = "cow")]
            shared_cow: None,
            #[cfg(feature = "image")]
            image_lock: None,
            tty_foreground_taken: false,
        }));
        Ok(())
    }

    #[cfg(feature = "image")]
    fn lock_image(&mut self) -> Result<(), crate::error::SandlockError> {
        if self.rt().image_lock.is_some() {
            return Ok(());
        }
        let Some(rootfs) = self.image_rootfs.as_deref() else {
            return Ok(());
        };
        let image_dir = rootfs.parent().ok_or_else(|| {
            crate::error::SandboxRuntimeError::Child(format!(
                "image rootfs {} has no parent directory",
                rootfs.display()
            ))
        })?;
        self.rt_mut().image_lock = Some(crate::image::lock_image_shared(image_dir)?);
        Ok(())
    }

    /// Attach a transaction's shared COW branch to this sandbox before `create`.
    /// The stage reuses the shared upper instead of building its own, and leaves
    /// commit/abort to the transaction coordinator. Internal — used only by
    /// [`Transaction`](crate::transaction::Transaction).
    #[cfg(feature = "cow")]
    pub(crate) fn set_shared_cow(
        &mut self,
        shared: SharedCow,
    ) -> Result<(), crate::error::SandlockError> {
        self.ensure_runtime()?;
        self.rt_mut().shared_cow = Some(shared);
        Ok(())
    }

    // ================================================================
    // Internal: collect_changes / do_abort
    // ================================================================

    // ================================================================
    // Internal: do_create (fork + policy install; child parks at the
    // ready_r read, awaiting do_start to release it to execve).
    // ================================================================

    /// Thin compatibility wrapper: `capture` selects between the capture stdio
    /// spec (stdin inherited, stdout/stderr piped-and-drained) and full inherit.
    async fn do_create(
        &mut self,
        cmd: &[&str],
        capture: bool,
    ) -> Result<(), crate::error::SandlockError> {
        let stdio = if capture {
            StdioSpec::capture()
        } else {
            StdioSpec::inherit()
        };
        self.do_create_stdio(cmd, stdio).await
    }

    async fn do_create_stdio(
        &mut self,
        cmd: &[&str],
        stdio: StdioSpec,
    ) -> Result<(), crate::error::SandlockError> {
        use crate::context::{read_u32_fd, PipePair};
        use crate::error::SandboxRuntimeError;
        use crate::network;
        use crate::seccomp::ctx::SupervisorCtx;
        use crate::seccomp::notif::{self, NotifPolicy};
        use crate::seccomp::state::{
            ChrootState, CowState, NetworkState, PolicyFnState, ProcfsState, ResourceState,
            TimeRandomState,
        };
        use crate::sys::syscall;
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::time::Duration;

        #[cfg(not(feature = "cow"))]
        if self.workdir.is_some()
            || self.fs_storage.is_some()
            || self.max_disk.is_some()
            || self.on_exit != BranchAction::Commit
            || self.on_error != BranchAction::Commit
        {
            return Err(crate::error::SandboxError::FeatureDisabled {
                what: "copy-on-write filesystem".into(),
                feature: "cow",
            }
            .into());
        }
        self.ensure_runtime()?;

        if !matches!(self.rt().state, RuntimeState::Created) {
            return Err(SandboxRuntimeError::Child("sandbox already spawned".into()).into());
        }

        if cmd.is_empty() {
            return Err(SandboxRuntimeError::Child("empty command".into()).into());
        }

        #[cfg(feature = "image")]
        self.lock_image()?;
        // Resolve the chroot root eagerly, before any fork or confinement work:
        // a configured-but-missing chroot must be a hard error, never a silent
        // drop to "no confinement".
        let chroot_root = crate::chroot::resolve::resolve_chroot_root(self.chroot.as_deref())?;

        // Each --http-inject-ca target must exist in the sandbox's view, or the
        // CA cannot be spliced into it and TLS interception silently fails. A
        // configured-but-missing trust bundle is a hard error, resolved through
        // --fs-mount and chroot so the check matches the workload's view.
        if !self.http_inject_ca.is_empty() {
            let mounts = crate::chroot::resolve::resolve_chroot_mounts(&self.fs_mount);
            for p in &self.http_inject_ca {
                let host = resolve_sandbox_path_to_host(p, chroot_root.as_deref(), &mounts);
                if !host.exists() {
                    return Err(SandboxRuntimeError::Child(format!(
                        "--http-inject-ca {:?} not found in the sandbox view (resolved to {:?}); \
                         the CA cannot be injected into it. Point it at the trust bundle the \
                         workload actually reads (e.g. /etc/ssl/certs/ca-certificates.crt, or \
                         certifi's cacert.pem).",
                        p, host
                    ))
                    .into());
                }
            }
        }

        let c_cmd: Vec<CString> = cmd
            .iter()
            .map(|s| {
                CString::new(*s)
                    .map_err(|_| SandboxRuntimeError::Child("invalid command string".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let child_env = crate::child_env::ChildEnv::for_sandbox(self)
            .map_err(|e| SandboxRuntimeError::Child(format!("environment: {}", e)))?;

        let no_supervisor = self.no_supervisor;

        let pipes = PipePair::new().map_err(SandboxRuntimeError::Io)?;

        let (resolved_net_allow, resolved_approvable) = network::resolve_net_allow_pair(
            &self.effective_net_allow(),
            self.approvable_net_allow(),
        )
        .await
        .map_err(SandboxRuntimeError::Io)?;
        // In chroot/image mode, seed the synthetic /etc/hosts from the
        // rootfs's own file so entries baked into the image (private
        // registries, internal hostnames, etc.) survive virtualization.
        // Without a chroot, the helper returns the fixed loopback base.
        // Either way, concrete-host rules (explicit plus HTTP-derived) are
        // appended on top.
        let virtual_etc_hosts = network::compose_virtual_etc_hosts(
            self.chroot.as_deref(),
            &resolved_approvable.concrete_host_entries,
        );

        let mut ca_inject_pem: Option<std::sync::Arc<Vec<u8>>> = None;
        #[cfg(feature = "http")]
        let observing = self.http_observer.is_some();
        #[cfg(not(feature = "http"))]
        let observing = false;
        if !self.http_allow.is_empty() || !self.http_deny.is_empty() || observing {
            // Generate an ephemeral CA when injection is requested without BYO.
            let generate = !self.http_inject_ca.is_empty();
            let ca_material = crate::transparent_proxy::resolve_ca(
                self.http_ca.as_deref(),
                self.http_key.as_deref(),
                generate,
            )
            .map_err(SandboxRuntimeError::Io)?;

            // Export the public cert if requested.
            if let (Some(out), Some(cm)) = (self.http_ca_out.as_deref(), ca_material.as_ref()) {
                std::fs::write(out, cm.cert_pem.as_bytes()).map_err(SandboxRuntimeError::Io)?;
            }

            // Keep the public cert for trust injection (only when paths declared).
            if !self.http_inject_ca.is_empty() {
                if let Some(cm) = ca_material.as_ref() {
                    ca_inject_pem = Some(std::sync::Arc::new(cm.cert_pem.clone().into_bytes()));
                }
            }

            let (cert_pem, key_pem) = match ca_material.as_ref() {
                Some(cm) => (Some(cm.cert_pem.as_str()), Some(cm.key_pem.as_str())),
                None => (None, None),
            };

            // A `let` can carry the attribute an argument cannot.
            #[cfg(feature = "http")]
            let observer = self.http_observer.clone();
            #[cfg(not(feature = "http"))]
            let observer = ();
            let handle = crate::transparent_proxy::spawn_transparent_proxy(
                self.http_allow.clone(),
                self.http_deny.clone(),
                std::sync::Arc::clone(&self.inject),
                cert_pem,
                key_pem,
                observer,
            )
            .await
            .map_err(SandboxRuntimeError::Io)?;
            self.rt_mut().http_acl_handle = Some(handle);
        }

        // Seccomp COW: create the branch before fork so the child's Landlock
        // ruleset can include the upper layer. Binaries created inside the
        // workdir live in the upper dir, and Landlock checks EXECUTE on the
        // file's real path at execve time — so the upper dir must be granted
        // read+execute (READ_ACCESS) or `./created-binary` fails with EACCES.
        // A transactional-pipeline stage reuses one shared upper across stages;
        // it must not build its own branch. Grant Landlock read+exec on the
        // shared upper so a binary created in the workdir stays executable.
        #[cfg(feature = "cow")]
        let shared_cow = self.rt().shared_cow.clone();
        #[cfg(feature = "cow")]
        let seccomp_cow_branch = if let Some(ref shared) = shared_cow {
            self.fs_readable.push(shared.upper_dir.clone().into());
            self.cow_upper = Some(shared.upper_dir.clone());
            None
        } else if !no_supervisor && self.workdir.is_some() {
            let workdir = self.workdir.as_ref().unwrap().clone();
            let storage = self.fs_storage.clone();
            let max_disk = self.max_disk.map(|b| b.0).unwrap_or(0);
            let mut branch = crate::cow::seccomp::SeccompCowBranch::create(
                &workdir,
                storage.as_deref(),
                max_disk,
            )
            .map_err(SandboxRuntimeError::Branch)?;
            // `Keep` must survive a sandbox that is never `wait()`ed:
            // the branch only reaches `Sandbox`'s own disposition after
            // a completed `wait()`, and the branch's `Drop` would
            // otherwise reclaim the upper the caller asked to keep.
            // Commit and Abort are NOT carried over that way — an
            // abandoned run has no exit status and merging its writes
            // is not something it can ask for, so those keep the
            // reclaiming default. With no exit status there is also no
            // choice between the two actions, so either one asking for
            // `Keep` preserves.
            branch.set_keep_if_abandoned(
                self.on_exit == BranchAction::Keep || self.on_error == BranchAction::Keep,
            );
            self.fs_readable.push(branch.upper_dir().into());
            self.cow_upper = Some(branch.upper_dir().to_path_buf());
            Some(branch)
        } else {
            None
        };

        let handler_syscalls: Vec<i64> = self.rt().handlers.iter().map(|(nr, _)| *nr).collect();
        let resolved_sandbox_name = self.rt().name.clone();
        let features = crate::features::SandboxFeatures::from_sandbox(
            self,
            Some(resolved_sandbox_name.as_str()),
            &handler_syscalls,
        );

        // Per-stream stdio wiring. Each Piped stream gets a CLOEXEC pipe whose
        // parent-side end we keep: the caller writes the child's stdin and reads
        // its stdout/stderr (see `popen` / `Process`). `pipe2` returns
        // (read=fds[0], write=fds[1]); for stdin the child reads, so the parent
        // keeps the write end, and vice-versa for stdout/stderr.
        let stdin_p = if stdio.stdin == StdioMode::Piped {
            Some(make_cloexec_pipe().map_err(SandboxRuntimeError::Io)?)
        } else {
            None
        };
        let stdout_p = if stdio.stdout == StdioMode::Piped {
            Some(make_cloexec_pipe().map_err(SandboxRuntimeError::Io)?)
        } else {
            None
        };
        let stderr_p = if stdio.stderr == StdioMode::Piped {
            Some(make_cloexec_pipe().map_err(SandboxRuntimeError::Io)?)
        } else {
            None
        };

        // Interactive (fully inherited) stdio on a terminal: the child will
        // take the tty foreground group, and this process must take it back
        // once the child is reaped. Only a caller holding the foreground may
        // pass it on; a backgrounded run taking it starves the shell's reads.
        let foreground = stdio.all_inherit()
            && unsafe { libc::isatty(0) == 1 && libc::tcgetpgrp(0) == libc::getpgrp() };

        // Claim before fork so a name collision leaves no child to reap.
        let sandbox_name = self.rt().name.clone();
        let bound = if self.registration {
            Some(crate::control::bind_control_socket(&sandbox_name))
        } else {
            None
        };
        let mut control_socket = match bound {
            None => None,
            Some(Ok(s)) => Some(s),
            Some(Err(e)) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(SandboxRuntimeError::Child(format!(
                    "sandbox '{}' is already running",
                    sandbox_name
                ))
                .into());
            }
            Some(Err(e))
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::ENOSYS)
                ) =>
            {
                // Nested policies may deny AF_UNIX or SysV IPC; execution can
                // still proceed without introspection.
                log::warn!(
                    "control socket setup failed for '{}': {} \
                     (introspection unavailable for this sandbox)",
                    sandbox_name,
                    e
                );
                None
            }
            Some(Err(e)) => return Err(SandboxRuntimeError::Io(e).into()),
        };
        let child_publisher = control_socket
            .as_ref()
            .and_then(|s| s.claim.as_ref())
            .map(|c| c.child_publisher());

        let (pid, reaper) = crate::reaper::fork().map_err(SandboxRuntimeError::Fork)?;

        if pid == 0 {
            // ===== CHILD PROCESS =====
            // Publish before confinement denies IPC.
            if let Some(publisher) = child_publisher {
                if !publisher.publish() {
                    unsafe {
                        libc::_exit(127);
                    }
                }
            }
            let io_overrides = self.rt().io_overrides;
            if let Some((stdin_fd, stdout_fd, stderr_fd)) = io_overrides {
                if let Some(fd) = stdin_fd {
                    unsafe { libc::dup2(fd, 0) };
                }
                if let Some(fd) = stdout_fd {
                    unsafe { libc::dup2(fd, 1) };
                }
                if let Some(fd) = stderr_fd {
                    unsafe { libc::dup2(fd, 2) };
                }
            }

            let extra_fds_copy = self.rt().extra_fds.clone();
            for &(target_fd, source_fd) in &extra_fds_copy {
                unsafe { libc::dup2(source_fd, target_fd) };
            }

            // Wire stdin/stdout/stderr per their modes. This is a post-fork path
            // with a real class of fd hazards: when the supervisor was started
            // with a std fd (0/1/2) closed, `pipe2` can allocate a pipe end onto
            // that very fd, so a naive `dup2(end, std)` either aliases the target
            // or a sibling stream's later dup2 clobbers an end still needed, and a
            // raw-fd snapshot taken before the dup2s goes stale. To make wiring
            // order-independent, first relocate each Piped source to a fresh high
            // fd (>= 3, disjoint from the 0/1/2 targets), then dup2 it down.
            //
            // The original OwnedFd ends are O_CLOEXEC, so they close on their own
            // at execve; `mem::forget` them so their Drop cannot close a fd number
            // we have since reassigned to 0/1/2.
            let safe_in = if stdio.stdin == StdioMode::Piped {
                stdin_p
                    .as_ref()
                    .map(|(r, _)| unsafe { relocate_high(r.as_raw_fd()) })
            } else {
                None
            };
            let safe_out = if stdio.stdout == StdioMode::Piped {
                stdout_p
                    .as_ref()
                    .map(|(_, w)| unsafe { relocate_high(w.as_raw_fd()) })
            } else {
                None
            };
            let safe_err = if stdio.stderr == StdioMode::Piped {
                stderr_p
                    .as_ref()
                    .map(|(_, w)| unsafe { relocate_high(w.as_raw_fd()) })
            } else {
                None
            };
            std::mem::forget(stdin_p);
            std::mem::forget(stdout_p);
            std::mem::forget(stderr_p);
            unsafe {
                wire_child_stdio(stdio.stdin, 0, safe_in, libc::O_RDONLY);
                wire_child_stdio(stdio.stdout, 1, safe_out, libc::O_WRONLY);
                wire_child_stdio(stdio.stderr, 2, safe_err, libc::O_WRONLY);
            }

            let gather_keep_fds: Vec<i32> =
                extra_fds_copy.iter().map(|&(target, _)| target).collect();

            let extra_syscalls: Vec<u32> = self.rt().handlers.iter().map(|h| h.0 as u32).collect();

            // In-process entrypoint (OCI PID-1) names the process from cmd[0];
            // otherwise execve the command.
            let entry = match (self.in_child_main, self.rt().exec_fd) {
                (Some(run), _) => context::ChildEntry::InProcess {
                    name: c_cmd[0].as_c_str(),
                    run,
                },
                (None, Some(fd)) => context::ChildEntry::ExecFd { fd, argv: &c_cmd },
                (None, None) => context::ChildEntry::Exec(&c_cmd),
            };
            context::confine_child(context::ChildSpawnArgs {
                sandbox: self,
                entry,
                env: &child_env,
                pipes: &pipes,
                no_supervisor,
                features,
                keep_fds: &gather_keep_fds,
                extra_syscalls: &extra_syscalls,
                foreground,
            });
        }

        // ===== PARENT PROCESS =====
        drop(pipes.notif_w);
        drop(pipes.ready_r);

        self.rt_mut()._stdin_write = stdin_p.map(|(_r, w)| w);
        self.rt_mut()._stdout_read = stdout_p.map(|(r, _w)| r);
        self.rt_mut()._stderr_read = stderr_p.map(|(r, _w)| r);

        self.rt_mut().child_pid = Some(pid);
        self.rt_mut().tty_foreground_taken = foreground;
        // State remains `Created` until `do_start` writes ready_w to release
        // the child to execve.

        let mut reaper = reaper.expect("parent has a reaper");
        let status = reaper.take_status().expect("fresh reaper");
        let key = reaper.pidfd.try_clone().map_err(SandboxRuntimeError::Io)?;
        self.rt_mut().groups.track(reaper.pid, key);
        self.rt_mut().main_exit = crate::controller::MainExit::new(Some(status));
        self.rt_mut().reaper = Some(reaper);
        let pidfd = syscall::pidfd_open(pid as u32, 0).ok();

        let notif_fd_num = read_u32_fd(pipes.notif_r.as_raw_fd())
            .map_err(|e| SandboxRuntimeError::Child(format!("read notif fd from child: {}", e)))?;
        let notif_wait_killable = read_u32_fd(pipes.notif_r.as_raw_fd()).map_err(|e| {
            SandboxRuntimeError::Child(format!("read notif wait from child: {}", e))
        })? != 0;
        let exec_fd_num = read_u32_fd(pipes.notif_r.as_raw_fd()).map_err(|e| {
            SandboxRuntimeError::Child(format!("read exec pipe fd from child: {}", e))
        })?;
        let take_child_fd = |num: u32, flags: i32| -> Result<OwnedFd, SandboxRuntimeError> {
            if let Some(ref pfd) = pidfd {
                return syscall::pidfd_getfd(pfd, num as i32, 0)
                    .map_err(|e| SandboxRuntimeError::Child(format!("pidfd_getfd: {}", e)));
            }
            let cpath = CString::new(format!("/proc/{}/fd/{}", pid, num)).unwrap();
            let raw = unsafe { libc::open(cpath.as_ptr(), flags | libc::O_CLOEXEC) };
            if raw < 0 {
                return Err(SandboxRuntimeError::Child(format!(
                    "failed to open child fd {} from /proc",
                    num
                )));
            }
            Ok(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        let exec_r = take_child_fd(exec_fd_num, libc::O_RDONLY)?;

        let control_info = crate::control::SandboxInfo {
            mode: self.mode.clone(),
            main_exited: false,
            live_groups: 0,
        };

        let is_nested_mode = notif_fd_num == 0;

        let notif_fd = if is_nested_mode {
            None
        } else {
            Some(take_child_fd(notif_fd_num, libc::O_RDWR)?)
        };

        if let Some(notif_fd) = notif_fd {
            let time_offset = self.time_start.map(crate::time::calculate_time_offset);
            if self.time_start.is_some() || self.random_seed.is_some() {
                if let Err(e) = crate::vdso::patch(pid, time_offset, self.random_seed.is_some()) {
                    log::debug!(
                        "pre-exec vDSO patching failed (will retry after exec): {}",
                        e
                    );
                }
            }

            let rt_name = self.rt().name.clone();
            let notif_policy = NotifPolicy {
                max_memory_bytes: self.max_memory.map(|m| m.0).unwrap_or(0),
                max_processes: self.max_processes.unwrap_or(u32::MAX),
                features,
                notif_wait_killable,
                time_offset: time_offset.unwrap_or(0),
                num_cpus: self.num_cpus,
                sysfs: crate::sysfs::SysView::new(
                    self.num_cpus,
                    self.gpu_devices.as_deref().map(crate::sysfs::gpu_roots),
                ),
                chroot_root: chroot_root.clone(),
                chroot_readable: self.fs_readable.clone(),
                chroot_writable: self.fs_writable.clone(),
                chroot_denied: self.fs_denied.clone(),
                chroot_mounts: crate::chroot::resolve::resolve_chroot_mounts(&self.fs_mount),
                chroot_mount_ro: self.fs_mount_ro.clone(),
                deterministic_dirs: self.deterministic_dirs,
                virtual_hostname: Some(rt_name),
                uname: self.uname.clone(),
                virtual_etc_hosts,
                ca_inject_paths: self.http_inject_ca.clone(),
                ca_inject_pem: ca_inject_pem.clone(),
            };

            let time_random_state = TimeRandomState::new(time_offset, self.random_seed);

            let mut net_state = NetworkState::new();
            let resolved_deny = network::resolve_net_deny(&self.net_deny);
            net_state.tcp_deny_policy = resolved_deny.tcp;
            net_state.udp_deny_policy = resolved_deny.udp;
            net_state.icmp_deny_policy = resolved_deny.icmp;

            if self.net_allow_is_active() {
                let policy_from = |resolved: &network::ResolvedNetAllow| {
                    if resolved.any_ip_all_ports {
                        crate::seccomp::notif::NetworkPolicy::Unrestricted
                    } else {
                        use crate::seccomp::notif::PortAllow;
                        let per_ip = resolved
                            .per_ip
                            .iter()
                            .map(|(ip, ports)| {
                                let allow = if resolved.per_ip_all_ports.contains(ip) {
                                    PortAllow::Any
                                } else {
                                    PortAllow::Specific(ports.clone())
                                };
                                (*ip, allow)
                            })
                            .collect();
                        crate::seccomp::notif::NetworkPolicy::AllowList {
                            per_ip,
                            cidrs: resolved.cidrs.clone(),
                            any_ip_ports: resolved.any_ip_ports.clone(),
                        }
                    }
                };
                net_state.tcp_policy = policy_from(&resolved_net_allow.tcp);
                net_state.udp_policy = policy_from(&resolved_net_allow.udp);
                net_state.icmp_policy = policy_from(&resolved_net_allow.icmp);
            }
            net_state.http_acl_addr = self.rt().http_acl_handle.as_ref().map(|h| h.addr);
            net_state.http_acl_ports = self.http_ports.iter().copied().collect();
            net_state.http_acl_orig_dest = self
                .rt()
                .http_acl_handle
                .as_ref()
                .map(|h| h.orig_dest.clone());
            let net_tcp_active = self
                .active_protections()?
                .into_iter()
                .any(|(p, s)| p == Protection::NetTcp && s == ProtectionStatus::Active);
            net_state.bind_allow_ports = self.bind_allow_layer(net_tcp_active);
            net_state.bind_deny_ports = self.net_deny_bind.iter().copied().collect();
            if let Some(cb) = self.rt_mut().on_bind.take() {
                net_state.port_map.on_bind = Some(cb);
            }

            let procfs_state = ProcfsState::new();

            let mut res_state =
                ResourceState::new(notif_policy.max_memory_bytes, notif_policy.max_processes);
            res_state.proc_count = 1;

            let mut cow_state = CowState::new();
            #[cfg(feature = "cow")]
            {
                cow_state.branch = seccomp_cow_branch;
            }
            // A shared transactional-pipeline branch overrides the per-stage one:
            // reuse the coordinator's single COW state so every stage writes into
            // (and reads through) the same upper.
            #[cfg(feature = "cow")]
            let shared_cow_state = shared_cow.as_ref().map(|s| Arc::clone(&s.state));

            let mut policy_fn_state = PolicyFnState::new();

            for path in &self.fs_denied {
                // Captures the path prefix and the file's inode identity, so
                // the deny survives hardlinks/renames to a non-denied name.
                policy_fn_state.denied.deny(&path.to_string_lossy());
            }

            if let Some(ref policy_fn) = self.policy_fn {
                let net_allow = if self.net_allow_is_active() {
                    crate::network::NetRuleSet::from_resolved(&resolved_net_allow)
                } else if !self.net_deny.is_empty() {
                    // Deny-only policies are default-allow; net_deny still applies.
                    crate::network::NetRuleSet::parse_literal(&["*:*", "icmp://*"])
                        .expect("literal wildcard rules parse")
                } else {
                    crate::network::NetRuleSet::default()
                };
                let mut net_approvable =
                    crate::network::NetRuleSet::from_resolved(&resolved_approvable);
                net_approvable.union(&net_allow);
                let live = crate::policy_fn::LivePolicy {
                    net_approvable,
                    net_allow,
                    max_memory_bytes: notif_policy.max_memory_bytes,
                    max_processes: notif_policy.max_processes,
                };
                let ceiling = live.clone();
                let live = std::sync::Arc::new(std::sync::RwLock::new(live));
                let denied = policy_fn_state.denied.clone();
                let pid_overrides = net_state.pid_net_overrides.clone();
                policy_fn_state.live_policy = Some(live.clone());
                let worker = crate::policy_fn::spawn_policy_fn(
                    policy_fn.callback.clone(),
                    live,
                    ceiling,
                    pid_overrides,
                    denied,
                    policy_fn.events,
                );
                policy_fn_state.verdict_timeout = policy_fn.verdict_timeout;
                policy_fn_state.events = policy_fn.events;
                policy_fn_state.cancellation = worker.cancellation();
                policy_fn_state.event_tx = Some(worker.sender());
                let (stop, worker_cancel) = (self.rt().stop.clone(), worker.cancellation());
                tokio::spawn(async move {
                    stop.cancelled().await;
                    worker_cancel.cancel()
                });
                self.rt_mut().policy_fn_worker = Some(worker);
            }

            let chroot_state = ChrootState::new();

            let notif_raw_fd = notif_fd.as_raw_fd();
            let child_pidfd_raw = pidfd.as_ref().map(|pfd| pfd.as_raw_fd());

            let res_state = Arc::new(tokio::sync::Mutex::new(res_state));
            self.rt_mut().supervisor_resource = Some(Arc::clone(&res_state));

            #[cfg(feature = "cow")]
            let cow_state = match shared_cow_state {
                Some(shared) => shared,
                None => Arc::new(tokio::sync::Mutex::new(cow_state)),
            };
            #[cfg(not(feature = "cow"))]
            let cow_state = Arc::new(tokio::sync::Mutex::new(cow_state));
            self.rt_mut().supervisor_cow = Some(Arc::clone(&cow_state));

            let net_state = Arc::new(tokio::sync::Mutex::new(net_state));
            self.rt_mut().supervisor_network = Some(Arc::clone(&net_state));

            let procfs_state = Arc::new(tokio::sync::Mutex::new(procfs_state));
            let time_random_state = Arc::new(tokio::sync::Mutex::new(time_random_state));
            let policy_fn_state = Arc::new(tokio::sync::Mutex::new(policy_fn_state));
            let chroot_state = Arc::new(tokio::sync::Mutex::new(chroot_state));
            let processes = Arc::new(crate::seccomp::state::ProcessIndex::new());

            let mem_gate = crate::seccomp::gate::MemGate::default();
            self.rt_mut().supervisor_mem_gate = Some(mem_gate.clone());
            let ctx = Arc::new(SupervisorCtx {
                resource: Arc::clone(&res_state),
                cow: Arc::clone(&cow_state),
                procfs: Arc::clone(&procfs_state),
                network: Arc::clone(&net_state),
                time_random: Arc::clone(&time_random_state),
                policy_fn: Arc::clone(&policy_fn_state),
                chroot: Arc::clone(&chroot_state),
                netlink: Arc::new(crate::netlink::NetlinkState::new()),
                processes: Arc::clone(&processes),
                groups: Arc::clone(&self.rt_mut().groups),
                policy: Arc::new(notif_policy),
                child_pidfd: child_pidfd_raw,
                notif_fd: notif_raw_fd,
                mem_gate,
            });

            // Snapshot the sandbox config for the control-socket `config`
            // verb.  The control loop takes ownership; dynamic policy_fn
            // mutations are read from ctx.policy_fn at request time.
            let sandbox_snapshot = self.clone();

            let handlers = std::mem::take(&mut self.rt_mut().handlers);
            let (startup_tx, startup_rx) = tokio::sync::oneshot::channel();

            let control_ctx = Arc::clone(&ctx);

            self.rt_mut().notif_handle = Some(tokio::spawn(notif::supervisor(
                notif_fd, ctx, handlers, startup_tx,
            )));
            // Wait for the supervisor to register the notif fd with the IO
            // driver before we release the child to execve. Otherwise an
            // early traced syscall would queue a notification on a fd no
            // one is polling, and the child would block until the next
            // `block_on` re-enters the runtime. Critical for current-thread
            // runtimes, harmless overhead for multi-thread.
            match startup_rx.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(SandboxRuntimeError::Io(e).into()),
                Err(_) => {
                    return Err(SandboxRuntimeError::Child(
                        "seccomp supervisor exited during startup".into(),
                    )
                    .into());
                }
            }

            // Independent of the seccomp-notify loop so accept() never adds
            // latency to syscall notification processing.
            if let Some(mut sockets) = control_socket.take() {
                self.rt_mut().control_claim = sockets.claim.take();
                self.rt_mut().control_handle = Some(crate::control::spawn_control_loop(
                    sockets,
                    Some(control_ctx),
                    self.controller()?,
                    sandbox_snapshot,
                    control_info.clone(),
                ));
            }

            let la_resource = Arc::clone(&res_state);
            let la_processes = Arc::clone(&processes);
            self.rt_mut().loadavg_handle = Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(5));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let mut rs = la_resource.lock().await;
                    let running = rs.proc_count.max(la_processes.process_count());
                    rs.load_avg.sample(running);
                }
            }));
        }

        // No notify supervisor (--no-supervisor or nested): still answer ps,
        // inspect, and kill, with the static policy and no ports.
        if let Some(mut sockets) = control_socket.take() {
            self.rt_mut().control_claim = sockets.claim.take();
            self.rt_mut().control_handle = Some(crate::control::spawn_control_loop(
                sockets,
                None,
                self.controller()?,
                self.clone(),
                control_info,
            ));
        }

        if let Some(cpu_pct) = self.max_cpu {
            if cpu_pct < 100 {
                let groups = Arc::clone(&self.rt_mut().groups);
                self.rt_mut().throttle_handle =
                    Some(tokio::spawn(sandbox_throttle_cpu(groups, cpu_pct)));
            }
        }

        self.rt_mut().pidfd = pidfd;
        self.rt_mut().ready_w = Some(pipes.ready_w);
        self.rt_mut().exec_r = Some(exec_r);

        Ok(())
    }

    // ================================================================
    // Internal: do_start (release the parked child to execve)
    // ================================================================

    fn do_start(&mut self) -> Result<(), crate::error::SandlockError> {
        use crate::context::write_u32_fd;
        use crate::error::SandboxRuntimeError;
        use std::os::fd::AsRawFd;

        if !matches!(self.rt().state, RuntimeState::Created) {
            return Err(
                SandboxRuntimeError::Child("start() requires a created sandbox".into()).into(),
            );
        }
        let ready_w = self.rt_mut().ready_w.take().ok_or_else(|| {
            SandboxRuntimeError::Child("start() called without a prior create()".into())
        })?;
        write_u32_fd(ready_w.as_raw_fd(), 1)
            .map_err(|e| SandboxRuntimeError::Child(format!("write ready signal: {}", e)))?;
        drop(ready_w);
        self.rt_mut().state = RuntimeState::Running;
        Ok(())
    }
}

// ================================================================
// ================================================================
// Process — a live process with caller-owned stdio (popen)
// ================================================================

/// A live sandboxed process with caller-owned stdio streams, returned by
/// [`Sandbox::popen`].
///
/// `take_stdin` / `take_stdout` / `take_stderr` move out the pipe end of each
/// stream opened with [`StdioMode::Piped`] (each available once); the caller
/// reads/writes those while the process runs. Unlike `std::process::Child`,
/// this *borrows* the originating [`Sandbox`] rather than owning the process:
/// the session is killed and reaped when that `Sandbox` is dropped, or eagerly
/// via [`Process::shutdown`].
///
/// A `Process` dropped without [`Process::shutdown`] leaves the session
/// running until the `Sandbox` is dropped.
#[must_use = "a Process is a live confined session; call shutdown() or it runs until the Sandbox is dropped"]
pub struct Process<'a> {
    sandbox: &'a mut Sandbox,
}

impl Process<'_> {
    /// Take the write end of a `Piped` stdin. The caller writes the child's
    /// input; closing this fd signals EOF. `None` if stdin was not piped or was
    /// already taken.
    ///
    /// Deadlock warning (as with `std::process::Child`): if you take stdin you
    /// own it — drop/close it before [`Process::wait`], or a child that reads to
    /// EOF (e.g. `cat`) never exits and `wait` blocks forever. (An *untaken*
    /// piped stdin is closed by `wait` for you.)
    pub fn take_stdin(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.sandbox.rt_mut()._stdin_write.take()
    }

    /// Take the read end of a `Piped` stdout. `None` if stdout was not piped or
    /// was already taken.
    pub fn take_stdout(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.sandbox.rt_mut()._stdout_read.take()
    }

    /// Take the read end of a `Piped` stderr. `None` if stderr was not piped or
    /// was already taken.
    pub fn take_stderr(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.sandbox.rt_mut()._stderr_read.take()
    }

    /// Main's pid until it exits.
    pub fn pid(&self) -> Option<i32> {
        self.sandbox.pid()
    }

    /// Send SIGKILL to the child's *entire process group* (every process the
    /// workload spawned, not just the top-level child). Idempotent — a process
    /// that already exited is not an error.
    pub fn kill(&mut self) -> Result<(), crate::error::SandlockError> {
        self.sandbox.kill()
    }

    /// Wait for the main process; background jobs stay supervised. An untaken
    /// piped stdin is closed here so the child sees EOF; a *taken* stdin the
    /// caller must close itself first (see [`Process::take_stdin`]).
    pub async fn wait(&mut self) -> Result<crate::result::ExitStatus, crate::error::SandlockError> {
        self.sandbox.wait().await
    }

    /// End the session. Any `Piped` stdout/stderr the caller did not take is
    /// drained into the returned `RunResult`; taken streams are `None`.
    pub async fn shutdown(self) -> Result<crate::result::RunResult, crate::error::SandlockError> {
        self.sandbox.shutdown().await
    }

    pub fn controller(&self) -> Result<crate::Controller, crate::error::SandlockError> {
        self.sandbox.controller()
    }
}

/// Hand the terminal's foreground process group back to this process after
/// reaping an interactive child that took it. Restores only while one of the
/// sandbox's groups holds the terminal, so a foreground the caller has since
/// given to someone else is left alone. SIGTTOU is blocked around `tcsetpgrp`:
/// this process is a background group at that moment, and an unblocked
/// SIGTTOU would stop it, which is the exact symptom being prevented.
fn sandbox_restore_tty_foreground(groups: &crate::pgroup::ProcessGroups) {
    unsafe {
        if libc::isatty(0) != 1 || !groups.tracks(libc::tcgetpgrp(0)) {
            return;
        }
        let mut block: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGTTOU);
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut old);
        libc::tcsetpgrp(0, libc::getpgrp());
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
    }
}

// ================================================================
// Drop for Sandbox — kills and reaps child if still running
// ================================================================

impl Drop for Sandbox {
    fn drop(&mut self) {
        let no_supervisor = self.no_supervisor;
        if let Some(ref mut rt) = self.runtime {
            if let Some(worker) = &rt.policy_fn_worker {
                worker.cancel();
            }
            if let Some(pid) = rt.child_pid {
                if matches!(
                    rt.state,
                    RuntimeState::Created
                        | RuntimeState::Running
                        | RuntimeState::Paused
                        | RuntimeState::MainExited(_)
                ) {
                    let swept = rt.groups.signal(libc::SIGKILL);
                    if let Some(mut reaper) = rt.reaper.take() {
                        if no_supervisor || swept.is_err() {
                            reaper.finish();
                        }
                        reaper.join_blocking();
                    } else {
                        // Unreaped, a clone's pid is still ours.
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                    }
                }
                if rt.tty_foreground_taken {
                    sandbox_restore_tty_foreground(&rt.groups);
                    rt.tty_foreground_taken = false;
                }
            }

            if let Some(h) = rt.notif_handle.take() {
                h.abort();
            }
            rt.policy_fn_worker = None;
            if let Some(h) = rt.throttle_handle.take() {
                h.abort();
            }
            if let Some(h) = rt.loadavg_handle.take() {
                h.abort();
            }
            rt.control_claim = None;
            if let Some(h) = rt.control_handle.take() {
                h.abort();
            }

            // Nobody is left to collect these; aborting closes the read ends.
            // A drain that already finished holds only bytes, dropped with the
            // runtime.
            for slot in [rt.stdout_drain.take(), rt.stderr_drain.take()] {
                if let Some(ParkedDrain::Running(h)) = slot {
                    h.abort();
                }
            }
        }

        // wait() settles the branch, so this only sees one it left behind: a
        // deferred branch nobody decided on, or one a cancelled wait() never
        // reached.
        let action = self.branch_action();
        #[cfg(feature = "cow")]
        if let Some(cow) = self.runtime.as_mut().and_then(|rt| rt.seccomp_cow.as_mut()) {
            match action {
                // NOTE: commit() is synchronous and blocks up to
                // DROP_COMMIT_LOCK_WAIT (5s) on a contended workdir before
                // deferring (bounded, no CPU spin). Do not drop a committing
                // Sandbox on an async runtime worker.
                BranchAction::Commit => {
                    let _ = cow.commit();
                }
                BranchAction::Abort => {
                    let _ = cow.abort();
                }
                // The caller asked for the branch and never decided: preserve
                // it so nothing is published and nothing is lost.
                BranchAction::Keep | BranchAction::Defer => cow.keep(),
            }
        }
        #[cfg(feature = "image")]
        if let Some(ref mut rt) = self.runtime {
            rt.image_lock = None;
        }
    }
}

// ================================================================
// CPU throttle
// ================================================================

async fn sandbox_throttle_cpu(groups: Arc<crate::pgroup::ProcessGroups>, cpu_pct: u8) {
    use std::time::Duration;
    let period = Duration::from_millis(100);
    let run_time = period * cpu_pct as u32 / 100;
    let stop_time = period - run_time;
    loop {
        tokio::time::sleep(run_time).await;
        if !matches!(groups.signal(libc::SIGSTOP), Ok(n) if n > 0) {
            break;
        }
        tokio::time::sleep(stop_time).await;
        if !matches!(groups.signal(libc::SIGCONT), Ok(n) if n > 0) {
            break;
        }
    }
}

// ================================================================
// Process name resolution
// ================================================================

static NEXT_SANDBOX_NAME: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn sandbox_resolve_name(name: Option<&str>) -> Result<String, crate::error::SandlockError> {
    match name {
        Some(n) => sandbox_validate_name(n.to_string()),
        None => Ok(format!("sandbox-{}", unique_instance_id())),
    }
}

/// A `<pid>-<counter>` suffix that makes an internally generated sandbox name
/// unique across processes and within one. The control socket name is
/// claimed per sandbox name and a live collision is a hard error, so no
/// internal caller may use a fixed name.
pub(crate) fn unique_instance_id() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        NEXT_SANDBOX_NAME.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    )
}

fn sandbox_validate_name(name: String) -> Result<String, crate::error::SandlockError> {
    use crate::error::SandboxRuntimeError;
    if name.is_empty() {
        return Err(SandboxRuntimeError::Child("sandbox name must not be empty".into()).into());
    }
    if name.len() > 64 {
        return Err(
            SandboxRuntimeError::Child("sandbox name must be at most 64 bytes".into()).into(),
        );
    }
    if name.as_bytes().contains(&0) {
        return Err(
            SandboxRuntimeError::Child("sandbox name must not contain NUL bytes".into()).into(),
        );
    }
    // The name is listed back through /proc/net/unix, which is
    // whitespace-delimited, and it is shown in ps output.
    if name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SandboxRuntimeError::Child(
            "sandbox name must not contain whitespace or control characters".into(),
        )
        .into());
    }
    if name.contains('/') {
        return Err(SandboxRuntimeError::Child("sandbox name must not contain '/'".into()).into());
    }
    if name == "." || name == ".." {
        return Err(
            SandboxRuntimeError::Child("sandbox name must not be '.' or '..'".into()).into(),
        );
    }
    Ok(name)
}

// ================================================================
// I/O helpers (private)
// ================================================================

fn sandbox_read_exact(fd: i32, buf: &mut [u8]) {
    let mut off = 0;
    while off < buf.len() {
        let r = unsafe { libc::read(fd, buf[off..].as_mut_ptr() as *mut _, buf.len() - off) };
        if r <= 0 {
            break;
        }
        off += r as usize;
    }
}

/// Create a `O_CLOEXEC` pipe, returning `(read_end, write_end)` as owned fds.
/// `pipe2` yields `fds[0]` = read, `fds[1]` = write.
pub(crate) fn make_cloexec_pipe(
) -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), std::io::Error> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Duplicate `src` to a fresh fd `>= 3` with `O_CLOEXEC`, in the forked child.
/// Used to move a pipe end out of the 0/1/2 target range before wiring so that
/// `dup2(_, std)` can never alias the target or clobber a sibling stream's end.
/// Best-effort: returns the original `src` if the dup fails (caller still wires
/// it; a failure here only degrades to the legacy hazard, never a leak).
///
/// # Safety
/// Must run in the forked child; `src` must be a valid fd.
unsafe fn relocate_high(src: i32) -> i32 {
    let hi = libc::fcntl(src, libc::F_DUPFD_CLOEXEC, 3);
    if hi >= 0 {
        hi
    } else {
        src
    }
}

/// Wire one of the child's std fds (`target` = 0/1/2) according to `mode`, in
/// the forked child just before execve. Single audited path for all three
/// streams (async-signal-safe: only open/dup2/close/fcntl).
///
/// For `Piped`, `pipe_src` is a relocated high fd (see `relocate_high`), so
/// `src != target` in the normal case and `dup2` clears `O_CLOEXEC` on the
/// target (it survives execve); the relocated copy is then closed. The
/// `src == target` arm is only reached if relocation failed (fd exhaustion).
///
/// # Safety
/// Must run in the forked child before execve; `pipe_src` (if any) must be a
/// valid fd. `devnull_flags` is `O_RDONLY` for stdin, `O_WRONLY` for stdout/err.
unsafe fn wire_child_stdio(
    mode: StdioMode,
    target: i32,
    pipe_src: Option<i32>,
    devnull_flags: i32,
) {
    match mode {
        StdioMode::Inherit => {}
        StdioMode::Piped => {
            if let Some(src) = pipe_src {
                if src == target {
                    // Relocation failed and the end sits on `target`; dup2 would
                    // no-op and leave O_CLOEXEC set, so clear it so the fd
                    // survives execve. Do not close it — it *is* the target.
                    let flags = libc::fcntl(target, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(target, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                } else if libc::dup2(src, target) < 0 {
                    // Fail closed (mirror Null): never leave the supervisor's fd.
                    libc::close(target);
                    libc::close(src);
                } else {
                    libc::close(src);
                }
            }
        }
        StdioMode::Null => {
            // Opened without O_CLOEXEC so it survives execve.
            let fd = libc::open(
                b"/dev/null\0".as_ptr() as *const libc::c_char,
                devnull_flags,
            );
            if fd < 0 {
                // Fail closed: workload gets EBADF, never the supervisor's fd.
                libc::close(target);
            } else if fd == target {
                // /dev/null landed on the (previously closed) target — done.
            } else if libc::dup2(fd, target) < 0 {
                libc::close(target);
                libc::close(fd);
            } else {
                libc::close(fd);
            }
        }
    }
}

/// A capture pipe's drain, parked on the `Runtime`: the task while it reads,
/// then the bytes it read.
///
/// Both states have to be parked, not just the first. Handing the finished
/// bytes back to the `wait()` future and clearing the slot would leave them in
/// a stack local of a cancellable future, and the sibling stream is joined
/// after it, which is a suspension point whenever that one is still draining.
/// A timeout landing there would then destroy a capture that had already been
/// read in full, with nothing left on the runtime to recover it from.
enum ParkedDrain {
    Running(JoinHandle<Vec<u8>>),
    Done(Vec<u8>),
}

/// Spawn a task that reads one capture pipe to EOF, for `wait` to join once the
/// child has been reaped.
///
/// An ordinary task, not `spawn_blocking`: a blocking read would hold a thread
/// of the shared blocking pool for the child's entire lifetime (even for a
/// child that writes nothing), and that pool is also what the COW copier and
/// the fork-tracking worker need *while* a child is alive, so a saturated pool
/// is a deadlock rather than a slowdown.
///
/// `Receiver::from_owned_fd` sets O_NONBLOCK on this fd and registers it with
/// the runtime's I/O driver (which `wait` needs anyway, for the pidfd). The
/// flag belongs to the open file description behind the *read* end; the child
/// writes to the write end, a separate description, so its `write()`s stay
/// blocking, which is what keeps the pipe applying back-pressure rather than
/// dropping output. The conversion can only fail if the fd is not a readable
/// pipe, which cannot happen for the pipes `do_create_stdio` creates; if it
/// somehow did, the stream is left uncaptured rather than the run failing.
fn sandbox_spawn_pipe_drain(
    fd: std::os::fd::OwnedFd,
    cut: tokio_util::sync::CancellationToken,
) -> Option<ParkedDrain> {
    let mut rx = match tokio::net::unix::pipe::Receiver::from_owned_fd(fd) {
        Ok(rx) => rx,
        Err(_) => return None,
    };
    Some(ParkedDrain::Running(tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        loop {
            buf.reserve(8192);
            tokio::select! {
                biased;
                _ = cut.cancelled() => {
                    while matches!(rx.try_read_buf(&mut buf), Ok(n) if n > 0) {}
                    break;
                }
                n = rx.read_buf(&mut buf) => if !matches!(n, Ok(n) if n > 0) { break },
            }
        }
        buf
    })))
}

/// Drive one parked drain to completion, leaving its bytes in the slot.
///
/// The handle is awaited *through* the slot, and the store happens in the same
/// step as the await resolving, so there is no point at which the bytes exist
/// only inside this future: cancelling it leaves either the still-running task
/// or the finished bytes parked for the next `wait()`. Taking the handle out
/// first would hand it to the awaiting future, so dropping that future (which
/// is all a caller's `timeout` or `select!` does) would drop the handle with
/// it and every later `wait()` would report no output.
///
/// This join is not instantaneous: the child is reaped by the time it runs,
/// but a descendant still holding the write end keeps the read short of EOF,
/// which is precisely the case a caller times out on. `JoinHandle` is `Unpin`,
/// so it can be polled through `&mut`, and dropping this future does not abort
/// the task: the drain left behind is still reading and a later `wait()` picks
/// it up.
///
/// A drain that panicked or was aborted parks empty bytes, so the run reports
/// an empty capture rather than failing.
async fn finish_parked_drain(slot: &mut Option<ParkedDrain>) {
    if let Some(ParkedDrain::Running(handle)) = slot.as_mut() {
        let buf = handle.await.unwrap_or_default();
        *slot = Some(ParkedDrain::Done(buf));
    }
}

/// Unpark the bytes of a drain that has finished. Not async on purpose: it runs
/// after every join, so no cancellation can land between the two streams.
fn take_drained(slot: &mut Option<ParkedDrain>) -> Option<Vec<u8>> {
    match slot.take() {
        Some(ParkedDrain::Done(buf)) => Some(buf),
        // Still running (nothing joined it) — leave it parked.
        other => {
            *slot = other;
            None
        }
    }
}

fn sandbox_read_fd_to_end(fd: std::os::fd::OwnedFd) -> Vec<u8> {
    use std::io::Read;
    use std::os::fd::IntoRawFd;
    use std::os::unix::io::FromRawFd;
    let mut file = unsafe { std::fs::File::from_raw_fd(fd.into_raw_fd()) };
    let mut buf = Vec::new();
    let _ = file.read_to_end(&mut buf);
    buf
}

pub(crate) fn sandbox_wait_status_to_exit(status: i32) -> crate::result::ExitStatus {
    use crate::result::ExitStatus;
    if libc::WIFEXITED(status) {
        ExitStatus::Code(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        if sig == libc::SIGKILL {
            ExitStatus::Killed
        } else {
            ExitStatus::Signal(sig)
        }
    } else {
        ExitStatus::Killed
    }
}

/// Await the top-level child's exit via its `pidfd` (readable on exit only),
/// then reap the status. Because it never calls `waitpid` until the child has
/// already exited, it does not consume the child's ptrace-stops the way a
/// `waitpid`-loop would — so it doesn't race the `policy_fn` fork-tracking
/// worker. Falls back to the blocking waiter on any pidfd/`AsyncFd` error.
async fn wait_child_exit_via_pidfd(
    pidfd: std::os::unix::io::OwnedFd,
    pid: libc::pid_t,
) -> crate::result::ExitStatus {
    use crate::result::ExitStatus;

    // SAFETY: the AsyncFd owns the pidfd.
    let async_fd = match unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(pidfd, tokio::io::Interest::READABLE)
    } {
        Ok(fd) => fd,
        Err(_) => return wait_child_exit_blocking(pid).await,
    };

    loop {
        // pidfd becomes readable when the process exits; no data is read.
        let mut guard = match async_fd.readable().await {
            Ok(g) => g,
            Err(_) => return ExitStatus::Killed,
        };
        let mut status: i32 = 0;
        // The child has exited and is reapable now, so this never blocks.
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r > 0 {
            return sandbox_wait_status_to_exit(status);
        }
        if r == 0 {
            // Spurious readiness (not yet reapable): clear and re-await.
            guard.clear_ready();
            continue;
        }
        // r < 0 (e.g. ECHILD): already reaped elsewhere. Status is unavailable.
        return ExitStatus::Killed;
    }
}

/// Blocking `waitpid` fallback for kernels without `pidfd_open`. Used only when
/// no pidfd is available; on such kernels `policy_fn` fork-tracking is the only
/// thing that could race it, and the lack of pidfd is itself rare.
async fn wait_child_exit_blocking(pid: libc::pid_t) -> crate::result::ExitStatus {
    use crate::result::ExitStatus;
    tokio::task::spawn_blocking(move || -> ExitStatus {
        let mut status: i32 = 0;
        loop {
            let ret = unsafe { libc::waitpid(pid, &mut status, 0) };
            if ret < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return ExitStatus::Killed;
            }
            break;
        }
        sandbox_wait_status_to_exit(status)
    })
    .await
    .unwrap_or(ExitStatus::Killed)
}

fn sandbox_collect_handlers<I, S, H>(
    handlers: I,
    sandbox: &Sandbox,
) -> Result<Vec<(i64, Arc<dyn crate::seccomp::dispatch::Handler>)>, crate::error::SandlockError>
where
    I: IntoIterator<Item = (S, H)>,
    S: TryInto<crate::seccomp::syscall::Syscall, Error = crate::seccomp::syscall::SyscallError>,
    H: crate::seccomp::dispatch::Handler,
{
    use crate::seccomp::dispatch::{Handler, HandlerError};

    let pending: Vec<(i64, Arc<dyn Handler>)> = handlers
        .into_iter()
        .map(|(syscall, handler)| {
            let nr = syscall.try_into().map_err(HandlerError::from)?.raw();
            let h: Arc<dyn Handler> = Arc::new(handler);
            Ok::<_, HandlerError>((nr, h))
        })
        .collect::<Result<_, _>>()?;

    let nrs: Vec<i64> = pending.iter().map(|(nr, _)| *nr).collect();
    crate::seccomp::dispatch::validate_handler_syscalls_against_policy(&nrs, sandbox)
        .map_err(|syscall_nr| HandlerError::OnDenySyscall { syscall_nr })?;

    Ok(pending)
}

fn validate_syscall_names(names: &[String]) -> Result<(), SandboxError> {
    let unknown: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| {
            crate::sys::structs::syscall_group(name).is_none()
                && crate::seccomp::syscall::syscall_name_to_nr(name).is_none()
        })
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::Invalid(format!(
            "unknown syscall or group name(s): {}",
            unknown.join(", ")
        )))
    }
}

fn known_group_names() -> String {
    crate::sys::structs::SYSCALL_GROUPS
        .iter()
        .map(|(group, _)| *group)
        .collect::<Vec<_>>()
        .join(", ")
}

fn validate_allow_groups(names: &[String]) -> Result<(), SandboxError> {
    let unknown: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| crate::sys::structs::syscall_group(name).is_none())
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::Invalid(format!(
            "unknown syscall group name(s): {} (known groups: {}); \
             individual syscalls cannot be re-allowed",
            unknown.join(", "),
            known_group_names()
        )))
    }
}

/// Reject a syscall appearing on both sides. The BPF layout places notif
/// JEQs before deny JEQs, so a syscall that an allowed group routes to
/// notif would silently bypass a kernel-level deny of the same syscall.
fn validate_allow_deny_disjoint(
    allow_groups: &[String],
    deny: &[String],
) -> Result<(), SandboxError> {
    let denied: std::collections::HashSet<&str> = deny
        .iter()
        .flat_map(|name| match crate::sys::structs::syscall_group(name) {
            Some(members) => members.iter().copied().collect::<Vec<_>>(),
            None => vec![name.as_str()],
        })
        .collect();
    for group in allow_groups {
        if deny.iter().any(|d| d == group) {
            return Err(SandboxError::Invalid(format!(
                "syscall group `{}` is both allowed and denied",
                group
            )));
        }
        if let Some(members) = crate::sys::structs::syscall_group(group) {
            if let Some(overlap) = members.iter().find(|m| denied.contains(**m)) {
                return Err(SandboxError::Invalid(format!(
                    "syscall `{}` is denied but belongs to allowed group `{}`",
                    overlap, group
                )));
            }
        }
    }
    Ok(())
}

/// Parse `--net-allow-bind` specs. Accepts the `*` wildcard (any port),
/// which cannot be combined with port lists; repeating the bare wildcard
/// is idempotent.
fn parse_allow_bind_ports(specs: &[String], label: &str) -> Result<BindPorts, SandboxError> {
    let mut parts = specs.iter().flat_map(|s| s.split(',')).map(str::trim);
    if !parts.clone().any(|part| part == "*") {
        return Ok(BindPorts::Ports(parse_bind_ports(specs, label)?));
    }
    if !parts.all(|part| part == "*") {
        return Err(SandboxError::Invalid(format!(
            "{}: wildcard `*` cannot be combined with port lists",
            label
        )));
    }
    Ok(BindPorts::All)
}

/// Expand `--net-allow-bind` specs into a sorted, deduplicated port list.
/// Each spec is a comma-separated list of single ports (`8080`) or inclusive
/// `lo-hi` ranges (`8000-8010`). Mirrors the Python SDK's `parse_ports`.
fn parse_bind_ports(specs: &[String], label: &str) -> Result<Vec<u16>, SandboxError> {
    let mut ports: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    for spec in specs {
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(SandboxError::Invalid(format!(
                    "{}: empty port in `{}`",
                    label, spec
                )));
            }
            if part == "*" {
                return Err(SandboxError::Invalid(format!(
                    "{}: wildcard `*` is only supported for --net-allow-bind",
                    label
                )));
            }
            match part.split_once('-') {
                Some((lo, hi)) => {
                    let lo: u16 = lo.trim().parse().map_err(|_| {
                        SandboxError::Invalid(format!("{}: invalid port range `{}`", label, part))
                    })?;
                    let hi: u16 = hi.trim().parse().map_err(|_| {
                        SandboxError::Invalid(format!("{}: invalid port range `{}`", label, part))
                    })?;
                    if lo > hi {
                        return Err(SandboxError::Invalid(format!(
                            "{}: reversed port range `{}` (lo > hi)",
                            label, part
                        )));
                    }
                    ports.extend(lo..=hi);
                }
                None => {
                    let p: u16 = part.parse().map_err(|_| {
                        SandboxError::Invalid(format!("{}: invalid port `{}`", label, part))
                    })?;
                    ports.insert(p);
                }
            }
        }
    }
    Ok(ports.into_iter().collect())
}

/// Resolve a path as seen inside the sandbox to its host-side location, so its
/// existence can be checked before spawn. Honors `--fs-mount` (virtual:host)
/// mappings (which take precedence) and chroot. Used to validate
/// `--http-inject-ca` targets.
fn resolve_sandbox_path_to_host(
    child_path: &std::path::Path,
    chroot_root: Option<&std::path::Path>,
    mounts: &[(std::path::PathBuf, std::path::PathBuf)],
) -> std::path::PathBuf {
    for (virt, host) in mounts {
        if let Ok(rest) = child_path.strip_prefix(virt) {
            return host.join(rest);
        }
    }
    if let Some(root) = chroot_root {
        if let Ok(rest) = child_path.strip_prefix("/") {
            return root.join(rest);
        }
    }
    child_path.to_path_buf()
}

#[cfg(test)]
mod tests;
