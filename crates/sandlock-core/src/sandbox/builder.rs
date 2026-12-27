use super::*;
use std::os::fd::OwnedFd;

/// Fluent builder for `Sandbox`.
///
/// When the `cli` feature is enabled this struct also derives `clap::Args` so
/// that the CLI can expose all per-field flags via `#[clap(flatten)]` without
/// duplicating the flag declarations.
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct SandboxBuilder {
    #[cfg_attr(
        feature = "cli",
        arg(short = 'r', long = "fs-read", value_name = "PATH")
    )]
    pub fs_readable: Vec<Grant>,

    #[cfg_attr(
        feature = "cli",
        arg(short = 'w', long = "fs-write", value_name = "PATH")
    )]
    pub fs_writable: Vec<Grant>,

    #[cfg_attr(feature = "cli", arg(long = "fs-deny", value_name = "PATH"))]
    pub fs_denied: Vec<PathBuf>,

    /// Extra syscall or syscall-group name to deny, in addition to Sandlock's
    /// default blocklist (groups: sysv_ipc). Repeatable.
    #[cfg_attr(
        feature = "cli",
        arg(long = "extra-deny-syscall", value_name = "NAME|GROUP")
    )]
    pub extra_deny_syscalls: Vec<String>,

    /// Syscall group name to allow back from the default blocklist
    /// (groups: sysv_ipc). Individual syscalls cannot be re-allowed.
    /// Repeatable.
    #[cfg_attr(
        feature = "cli",
        arg(long = "extra-allow-syscall", value_name = "GROUP")
    )]
    pub extra_allow_syscalls: Vec<String>,

    /// Outbound endpoint allow rule. Repeatable. Each value is
    /// `host:port[,port,...]` (IP-restricted), `:port` or `*:port`
    /// (any IP), or `udp://...` / `icmp://...` for UDP/ICMP.
    /// Examples: `api.openai.com:443`, `github.com:22,443`, `:8080`.
    #[cfg_attr(feature = "cli", arg(long = "net-allow", value_name = "SPEC"))]
    pub net_allow: Vec<String>,

    /// `--net-deny`: default-allow networking, block these IPs/CIDRs/ports.
    /// Accepts `<ip>`, `<cidr>`, `<cidr>:<port[,port]>`, `:<port>`, `*`, and
    /// `[<ipv6>]:<port>`. The port is optional (no `:port` means all ports).
    /// Hostnames are rejected; use `--http-deny` for domains. Repeat the flag
    /// for multiple rules. When combined with `--net-allow`, deny rules win.
    #[cfg_attr(feature = "cli", arg(long = "net-deny", value_name = "SPEC"))]
    pub net_deny: Vec<String>,

    /// `--net-allow-bind`: TCP ports the sandbox may bind/listen on
    /// (default-deny). Each value is a comma-separated list of single ports
    /// or inclusive `lo-hi` ranges, e.g. `8080,9000-9005`, or `'*'` to
    /// allow binding any port (cannot be mixed with port lists). Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "net-allow-bind", value_name = "PORTS"))]
    pub net_allow_bind: Vec<String>,

    /// `--net-deny-bind`: TCP ports the sandbox may NOT bind/listen on
    /// (default-allow denylist; the inverse of `--net-allow-bind`). Same
    /// port syntax (comma-separated ports / `lo-hi` ranges). Repeatable. When
    /// combined with `--net-allow-bind`, denied ports win.
    #[cfg_attr(feature = "cli", arg(long = "net-deny-bind", value_name = "PORTS"))]
    pub net_deny_bind: Vec<String>,

    #[cfg_attr(feature = "cli", arg(long = "http-allow", value_name = "RULE"))]
    pub http_allow: Vec<String>,

    #[cfg_attr(feature = "cli", arg(long = "http-deny", value_name = "RULE"))]
    pub http_deny: Vec<String>,

    /// Named credential loaded into the supervisor: `NAME=SOURCE`, where SOURCE
    /// is `env:VAR`, `file:/path`, or `fd:N`. The resolved secret is never handed
    /// to the child: an `env:` var is stripped from the child's environment and an
    /// `fd:` is read supervisor-side only. A `file:` source, however, is only as
    /// private as the path — keep it outside the sandbox's readable paths, or the
    /// child can open it directly.
    #[cfg_attr(feature = "cli", arg(long = "credential", value_name = "NAME=SOURCE"))]
    pub credentials: Vec<String>,

    /// Credential-injection rule (needs an HTTPS MITM proxy, i.e. `--http-ca` /
    /// `--http-inject-ca`): `METHOD HOST/PATH AUTHSPEC CREDNAME [replace|add-only]`,
    /// where AUTHSPEC is `bearer | basic:<user> | header:<name> | apikey:<name> |
    /// query:<param>`. The matching request gets the credential attached in the
    /// proxy, after the ACL check. The trailing token defaults to `replace` (the
    /// proxy overwrites the placeholder auth SDKs send); pass `add-only` to keep a
    /// value the child set.
    #[cfg_attr(feature = "cli", arg(long = "http-auth", value_name = "RULE"))]
    pub http_auth: Vec<String>,

    /// TCP ports to intercept for HTTP ACL (default: 80, plus 443 with --http-ca)
    #[cfg_attr(feature = "cli", arg(long = "http-port", value_name = "PORT"))]
    pub http_ports: Vec<u16>,

    /// PEM CA certificate for HTTPS MITM (enables port 443 interception)
    #[cfg_attr(feature = "cli", arg(long = "http-ca", value_name = "PATH"))]
    pub http_ca: Option<PathBuf>,

    /// PEM CA private key for HTTPS MITM (required with --http-ca)
    #[cfg_attr(feature = "cli", arg(long = "http-key", value_name = "PATH"))]
    pub http_key: Option<PathBuf>,

    /// Inject the MITM CA into these trust bundle paths (repeatable). Without
    /// --http-ca this generates an ephemeral CA and intercepts port 443.
    #[cfg_attr(feature = "cli", arg(long = "http-inject-ca", value_name = "PATH"))]
    pub http_inject_ca: Vec<PathBuf>,

    /// Write the active MITM CA public certificate (PEM) to this path.
    #[cfg_attr(feature = "cli", arg(long = "http-ca-out", value_name = "PATH"))]
    pub http_ca_out: Option<PathBuf>,

    /// Optional observation callback. When set, the proxy is spawned even
    /// without ACL rules so every request reaching it is observed.
    #[cfg(feature = "http")]
    #[cfg_attr(feature = "cli", clap(skip))]
    pub http_observer: Option<crate::http::HttpObserver>,

    // max_memory uses a string in the CLI (e.g. "512M"); not directly clap-friendly as ByteSize.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub max_memory: Option<ByteSize>,

    /// Peak concurrent process limit; threads do not count [default: unlimited]
    #[cfg_attr(feature = "cli", arg(short = 'P', long = "max-processes"))]
    pub max_processes: Option<u32>,

    /// Open file-descriptor limit (RLIMIT_NOFILE, soft and hard) [default: inherit]
    #[cfg_attr(feature = "cli", arg(long = "max-open-files"))]
    pub max_open_files: Option<u32>,

    #[cfg_attr(feature = "cli", arg(short = 'c', long = "cpu"))]
    pub max_cpu: Option<u8>,

    #[cfg_attr(feature = "cli", arg(long = "random-seed"))]
    pub random_seed: Option<u64>,

    // time_start requires ISO 8601 string parsing; not directly clap-friendly as SystemTime.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub time_start: Option<SystemTime>,

    #[cfg_attr(feature = "cli", arg(long = "no-randomize-memory"))]
    pub no_randomize_memory: bool,

    #[cfg_attr(feature = "cli", arg(long = "no-huge-pages"))]
    pub no_huge_pages: bool,

    #[cfg_attr(feature = "cli", arg(long = "no-coredump"))]
    pub no_coredump: bool,

    #[cfg_attr(feature = "cli", arg(long = "deterministic-dirs"))]
    pub deterministic_dirs: bool,

    #[cfg_attr(feature = "cli", arg(long = "workdir"))]
    pub workdir: Option<PathBuf>,

    #[cfg_attr(feature = "cli", arg(long = "cwd"))]
    pub cwd: Option<PathBuf>,

    #[cfg_attr(feature = "cli", arg(long = "fs-storage", value_name = "PATH"))]
    pub fs_storage: Option<PathBuf>,

    // max_disk uses a string in the CLI (e.g. "10G"); not directly clap-friendly as ByteSize.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub max_disk: Option<ByteSize>,

    // on_exit/on_error are not exposed as CLI flags.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub on_exit: Option<BranchAction>,

    #[cfg_attr(feature = "cli", clap(skip))]
    pub on_error: Option<BranchAction>,

    // fs_mount requires VIRTUAL:HOST string splitting; not directly clap-friendly as Vec<(PathBuf,PathBuf)>.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub fs_mount: Vec<(PathBuf, PathBuf)>,

    // Virtual paths (subset of fs_mount destinations) mounted read-only.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub fs_mount_ro: Vec<PathBuf>,

    #[cfg_attr(feature = "cli", arg(long = "chroot"))]
    pub chroot: Option<PathBuf>,

    #[cfg_attr(feature = "cli", clap(skip))]
    pub(crate) image_rootfs: Option<PathBuf>,

    #[cfg_attr(feature = "cli", arg(long = "clean-env"))]
    pub clean_env: bool,

    // env requires KEY=VALUE string splitting; not directly clap-friendly as HashMap.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub env: HashMap<String, String>,

    // gpu_devices in CLI uses Vec<u32> with value_delimiter; SandboxBuilder stores Option<Vec<u32>>.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub gpu_devices: Option<Vec<u32>>,

    // cpu_cores in CLI uses Vec<u32> with value_delimiter; SandboxBuilder stores Option<Vec<u32>>.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub cpu_cores: Option<Vec<u32>>,

    #[cfg_attr(feature = "cli", arg(long = "num-cpus"))]
    pub num_cpus: Option<u32>,

    #[cfg_attr(feature = "cli", arg(long = "port-remap"))]
    pub port_remap: bool,

    // The CLI takes repeated FIELD=VALUE specs on RunArgs.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub uname: super::Uname,

    /// Skip the seccomp user-notification supervisor. The CLI exposes
    /// its own `--no-supervisor` flag on `RunArgs` (which short-circuits
    /// to a direct exec); this field is the API-level counterpart used
    /// when the caller still wants the normal `Sandbox::run` lifecycle
    /// but cannot install a listener (e.g. nested inside another
    /// sandbox).
    #[cfg_attr(feature = "cli", clap(skip))]
    pub no_supervisor: bool,

    #[cfg_attr(feature = "cli", arg(long = "user", value_name = "UID:GID"))]
    pub user: Option<RunAs>,

    /// Per-protection state overrides. Defaults to `strict_all`: every
    /// protection enforced, matching the historical `MIN_ABI = 6` floor.
    /// Use the `allow_degraded` / `disable` builder methods to deviate.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub protection_policy: ProtectionPolicy,

    // Internal callback: never a CLI flag.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub policy_fn: Option<crate::policy_fn::PolicyFn>,

    // Read-only virtual filesystems: never a CLI flag.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub vfs_mounts: Vec<crate::vfs::VfsMount>,

    // Sandbox instance name: stored for transfer into the Sandbox at build time.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub name: Option<String>,

    #[cfg_attr(feature = "cli", clap(skip = true))]
    pub registration: bool,

    // Operating-mode marker (e.g. "learn") shown as STATUS by `sandlock ps`:
    // gives operators context for otherwise alarming sandboxes like learn's
    // read-everything observation run.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub mode: Option<String>,

    // COW fork init function: runs once in the child before COW cloning.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub(crate) init_fn: Option<Box<dyn FnOnce() + Send + 'static>>,

    // COW fork work function: runs in each COW clone.
    #[cfg_attr(feature = "cli", clap(skip))]
    pub(crate) work_fn: Option<Arc<dyn Fn(u32) + Send + Sync + 'static>>,

    // Setters are infallible by design, so a `*_spec` value that does not
    // parse is held here and `build()` reports it.
    #[cfg_attr(feature = "cli", clap(skip))]
    rejected: Option<String>,
}

impl std::fmt::Debug for SandboxBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxBuilder")
            .field("fs_readable", &self.fs_readable)
            .field("fs_writable", &self.fs_writable)
            .field("max_memory", &self.max_memory)
            .field("max_processes", &self.max_processes)
            .field("policy_fn", &self.policy_fn.as_ref().map(|_| "<callback>"))
            .finish_non_exhaustive()
    }
}

impl Default for SandboxBuilder {
    fn default() -> Self {
        Self {
            fs_readable: Vec::new(),
            fs_writable: Vec::new(),
            fs_denied: Vec::new(),
            extra_deny_syscalls: Vec::new(),
            extra_allow_syscalls: Vec::new(),
            net_allow: Vec::new(),
            net_deny: Vec::new(),
            net_allow_bind: Vec::new(),
            net_deny_bind: Vec::new(),
            http_allow: Vec::new(),
            http_deny: Vec::new(),
            credentials: Vec::new(),
            http_auth: Vec::new(),
            http_ports: Vec::new(),
            http_ca: None,
            http_key: None,
            http_inject_ca: Vec::new(),
            http_ca_out: None,
            #[cfg(feature = "http")]
            http_observer: None,
            max_memory: None,
            max_processes: None,
            max_open_files: None,
            max_cpu: None,
            random_seed: None,
            time_start: None,
            no_randomize_memory: false,
            no_huge_pages: false,
            no_coredump: false,
            deterministic_dirs: false,
            workdir: None,
            cwd: None,
            fs_storage: None,
            max_disk: None,
            on_exit: None,
            on_error: None,
            fs_mount: Vec::new(),
            fs_mount_ro: Vec::new(),
            chroot: None,
            image_rootfs: None,
            clean_env: false,
            env: std::collections::HashMap::new(),
            gpu_devices: None,
            cpu_cores: None,
            num_cpus: None,
            port_remap: false,
            uname: Default::default(),
            no_supervisor: false,
            user: None,
            protection_policy: ProtectionPolicy::default(),
            policy_fn: None,
            vfs_mounts: Vec::new(),
            name: None,
            registration: true,
            mode: None,
            init_fn: None,
            work_fn: None,
            rejected: None,
        }
    }
}

impl Clone for SandboxBuilder {
    /// Clone a `SandboxBuilder`. All config and callback fields are cloned.
    /// `init_fn` (FnOnce) is dropped to `None` on the clone; `work_fn` clones
    /// via Arc. If the clone also needs an init function, set it again with
    /// `.init_fn(...)`.
    fn clone(&self) -> Self {
        Self {
            fs_readable: self.fs_readable.clone(),
            fs_writable: self.fs_writable.clone(),
            fs_denied: self.fs_denied.clone(),
            extra_deny_syscalls: self.extra_deny_syscalls.clone(),
            extra_allow_syscalls: self.extra_allow_syscalls.clone(),
            net_allow: self.net_allow.clone(),
            net_deny: self.net_deny.clone(),
            net_allow_bind: self.net_allow_bind.clone(),
            net_deny_bind: self.net_deny_bind.clone(),
            http_allow: self.http_allow.clone(),
            http_deny: self.http_deny.clone(),
            credentials: self.credentials.clone(),
            http_auth: self.http_auth.clone(),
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
            workdir: self.workdir.clone(),
            cwd: self.cwd.clone(),
            fs_storage: self.fs_storage.clone(),
            max_disk: self.max_disk,
            on_exit: self.on_exit.clone(),
            on_error: self.on_error.clone(),
            fs_mount: self.fs_mount.clone(),
            fs_mount_ro: self.fs_mount_ro.clone(),
            chroot: self.chroot.clone(),
            image_rootfs: self.image_rootfs.clone(),
            clean_env: self.clean_env,
            env: self.env.clone(),
            gpu_devices: self.gpu_devices.clone(),
            cpu_cores: self.cpu_cores.clone(),
            num_cpus: self.num_cpus,
            port_remap: self.port_remap,
            uname: self.uname.clone(),
            no_supervisor: self.no_supervisor,
            user: self.user,
            protection_policy: self.protection_policy.clone(),
            policy_fn: self.policy_fn.clone(),
            vfs_mounts: self.vfs_mounts.clone(),
            name: self.name.clone(),
            registration: self.registration,
            mode: self.mode.clone(),
            // init_fn (FnOnce) cannot be cloned; drop to None.
            init_fn: None,
            // work_fn is Arc-wrapped; clone bumps the reference count.
            work_fn: self.work_fn.clone(),
            rejected: self.rejected.clone(),
        }
    }
}

impl SandboxBuilder {
    /// Permit `protection` to be enforced when the host kernel
    /// supports it, and silently skipped when it does not (fallback
    /// for kernels below the protection's `min_abi()`).
    ///
    /// The default policy enforces every protection strictly; calling
    /// `allow_degraded` lifts the strictness for the named protection
    /// only. `sandlock check` and `Sandbox::active_protections()`
    /// continue to report the degraded protection so the posture is
    /// observable.
    pub fn allow_degraded(mut self, protection: Protection) -> Self {
        self.protection_policy
            .set(protection, ProtectionState::Degradable);
        self
    }

    /// Never enforce `protection`, even on a host kernel that supports
    /// it. Intended for workloads that legitimately need the capability
    /// the protection blocks (e.g. signalling a sibling process when
    /// `SignalScope` would normally prevent it).
    ///
    /// `Protection::FsRefer` cannot be disabled: Landlock denies REFER
    /// (cross-directory rename/link) by default in every ruleset even when
    /// it is not handled, so disabling it only tightens the sandbox rather
    /// than loosening it. `build()` (and `build_unchecked()`) return
    /// `SandboxError::Invalid` if `disable(Protection::FsRefer)` was called.
    /// Use [`allow_degraded`](Self::allow_degraded) if you want REFER
    /// enforced only where the kernel supports it.
    pub fn disable(mut self, protection: Protection) -> Self {
        self.protection_policy
            .set(protection, ProtectionState::Disabled);
        self
    }

    pub fn fs_write(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs_writable.push(path.into().into());
        self
    }

    pub fn fs_read(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs_readable.push(path.into().into());
        self
    }

    /// Grant writes beneath what `fd` refers to. The rule is installed on `fd`
    /// itself, so a root checked through it cannot be swapped before confinement.
    pub fn fs_write_fd(self, fd: OwnedFd) -> Self {
        self.fs_pin(fd, true)
    }

    /// Grant reads beneath what `fd` refers to; see [`fs_write_fd`](Self::fs_write_fd).
    pub fn fs_read_fd(self, fd: OwnedFd) -> Self {
        self.fs_pin(fd, false)
    }

    fn fs_pin(mut self, fd: OwnedFd, writable: bool) -> Self {
        let grant = Grant::from(fd);
        if grant.path().is_none() {
            return self.reject("fd grant has no path in the filesystem".into());
        }
        match writable {
            true => self.fs_writable.push(grant),
            false => self.fs_readable.push(grant),
        }
        self
    }

    pub fn fs_read_if_exists(self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        if path.exists() {
            self.fs_read(path)
        } else {
            self
        }
    }

    pub fn fs_deny(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs_denied.push(path.into());
        self
    }

    pub fn extra_deny_syscalls(mut self, calls: Vec<String>) -> Self {
        self.extra_deny_syscalls.extend(calls);
        self
    }

    pub fn extra_allow_syscalls(mut self, names: Vec<String>) -> Self {
        self.extra_allow_syscalls.extend(names);
        self
    }

    /// Add a network endpoint rule. Spec is `host:port[,port,...]`,
    /// `:port`, or `*:port`; a spec with no scheme covers both TCP and
    /// UDP, while `tcp://`, `udp://`, or `icmp://` pins one protocol.
    /// Validated at `build()` time so callers receive parse errors via
    /// the standard `SandboxBuilder` flow.
    ///
    /// Examples:
    /// - `.net_allow("api.openai.com:443")`: port 443 to OpenAI only
    /// - `.net_allow("github.com:22,443")`: SSH and HTTPS to GitHub
    /// - `.net_allow(":8080")`: any IP on port 8080
    /// - `.net_allow("tcp://10.0.0.5:22")`: TCP only, no UDP
    pub fn net_allow(mut self, spec: impl Into<String>) -> Self {
        self.net_allow.push(spec.into());
        self
    }

    /// Add a `--net-deny` rule. See the field docs for accepted forms.
    pub fn net_deny(mut self, spec: impl Into<String>) -> Self {
        self.net_deny.push(spec.into());
        self
    }

    /// Allow binding a single TCP port. Port `0` authorizes only an ephemeral
    /// `bind(0)` request, not explicit nonzero ports. For comma-separated
    /// lists or `lo-hi` ranges, use [`net_allow_bind`](Self::net_allow_bind).
    pub fn net_allow_bind_port(mut self, port: u16) -> Self {
        self.net_allow_bind.push(port.to_string());
        self
    }

    /// Allow binding TCP ports from a spec: a comma-separated list of single
    /// ports or inclusive `lo-hi` ranges (e.g. `"8080,9000-9005"`), or the
    /// `"*"` wildcard to allow binding any port. Only `"*"` is the any-port
    /// form; a listed port `0` authorizes only `bind(0)`. Mixing the wildcard
    /// with port lists fails at build time; repeating the bare wildcard is
    /// idempotent.
    pub fn net_allow_bind(mut self, spec: impl Into<String>) -> Self {
        self.net_allow_bind.push(spec.into());
        self
    }

    /// Deny binding a single TCP port (default-allow denylist). For
    /// comma-separated lists or `lo-hi` ranges, use
    /// [`net_deny_bind`](Self::net_deny_bind).
    pub fn net_deny_bind_port(mut self, port: u16) -> Self {
        self.net_deny_bind.push(port.to_string());
        self
    }

    /// Deny binding TCP ports from a spec: a comma-separated list of single
    /// ports or inclusive `lo-hi` ranges (e.g. `"8080,9000-9005"`). The
    /// inverse of [`net_allow_bind`](Self::net_allow_bind).
    pub fn net_deny_bind(mut self, spec: impl Into<String>) -> Self {
        self.net_deny_bind.push(spec.into());
        self
    }

    pub fn http_allow(mut self, rule: &str) -> Self {
        self.http_allow.push(rule.to_string());
        self
    }

    pub fn http_deny(mut self, rule: &str) -> Self {
        self.http_deny.push(rule.to_string());
        self
    }

    /// Declare a named credential: `name` and a `source` (`env:`/`file:`/`fd:`).
    pub fn credential(mut self, name: &str, source: &str) -> Self {
        self.credentials.push(format!("{name}={source}"));
        self
    }

    /// Declare a credential from a raw `NAME=SOURCE` spec (as the CLI parses it).
    pub fn credential_spec(mut self, spec: &str) -> Self {
        self.credentials.push(spec.to_string());
        self
    }

    /// Add a credential-injection rule (see the `--http-auth` field docs).
    pub fn http_auth(mut self, rule: &str) -> Self {
        self.http_auth.push(rule.to_string());
        self
    }

    pub fn http_port(mut self, port: u16) -> Self {
        self.http_ports.push(port);
        self
    }

    pub fn http_ca(mut self, path: impl Into<PathBuf>) -> Self {
        self.http_ca = Some(path.into());
        self
    }

    pub fn http_key(mut self, path: impl Into<PathBuf>) -> Self {
        self.http_key = Some(path.into());
        self
    }

    pub fn http_inject_ca(mut self, path: impl Into<PathBuf>) -> Self {
        self.http_inject_ca.push(path.into());
        self
    }

    pub fn http_ca_out(mut self, path: impl Into<PathBuf>) -> Self {
        self.http_ca_out = Some(path.into());
        self
    }

    /// Observe every request that reaches the proxy, allowed or denied.
    ///
    /// Returning [`Some`] follows that exchange through its bodies and its end,
    /// [`None`] ignores it.
    #[cfg(feature = "http")]
    pub fn http_observer(mut self, f: crate::http::HttpObserver) -> Self {
        self.http_observer = Some(f);
        self
    }

    pub fn max_memory(mut self, size: ByteSize) -> Self {
        self.max_memory = Some(size);
        self
    }

    /// [`max_memory`](Self::max_memory) from its text form, e.g. `"512M"`.
    pub fn max_memory_spec(self, spec: &str) -> Self {
        match ByteSize::parse(spec) {
            Ok(size) => self.max_memory(size),
            Err(e) => self.reject(format!("max_memory: {}", detail(e))),
        }
    }

    pub fn max_processes(mut self, n: u32) -> Self {
        self.max_processes = Some(n);
        self
    }

    /// Cap the sandboxed process's file-descriptor table via `RLIMIT_NOFILE`.
    ///
    /// Both the soft and the hard limit are lowered in the child, just before
    /// it execs, so every descendant inherits the cap. Unset (the default)
    /// leaves the inherited system limit alone.
    ///
    /// The effective value is `n` clamped to *both* limits sandlock itself
    /// inherited, which keeps the cap an upper bound and never a grant: a
    /// request above the inherited hard limit cannot be applied at all (raising
    /// a hard limit needs `CAP_SYS_RESOURCE`), and a request above the
    /// inherited *soft* limit is clamped too, so the guest never ends up with
    /// more descriptors than the same command gets unsandboxed. Raise the limit
    /// on sandlock itself (`prlimit`, systemd `LimitNOFILE=`) if a guest
    /// legitimately needs a bigger budget.
    ///
    /// Lowering the hard limit as well makes the cap one-way *for an
    /// unprivileged sandlock*: raising it back needs `CAP_SYS_RESOURCE`, which
    /// the child does not have. It is **not** one-way when sandlock itself runs
    /// privileged (root, or with `CAP_SYS_RESOURCE`): nothing drops that
    /// capability, so the guest can raise the cap straight back. Treat this as
    /// a resource budget, not as confinement; Landlock and seccomp stay
    /// irreversible either way.
    ///
    /// The limit also has to cover what starting the process costs: stdio, the
    /// descriptors the dynamic loader opens per shared library, and under
    /// `chroot` the injected exec fd. Set it too low and the child never
    /// reaches `main`; the run exits 127 with the reason on stderr, but the
    /// errno depends on the mode: a plain exec reports `EMFILE` from the
    /// loader, while under `chroot` the supervisor cannot install the exec fd
    /// and the `execve` fails with `EIO`. The same split applies once the guest
    /// is running: an `open` the kernel services returns `EMFILE`, but one the
    /// supervisor services (`chroot`, COW, procfs virtualisation) is refused
    /// with `EACCES`, indistinguishable from a policy denial. Measured floors
    /// for a trivial command: 4 for a plain dynamically linked exec, and the
    /// same 4 under `chroot` for a static binary (the injected exec fd needs
    /// one free slot below the cap; a dynamically linked binary needs a second
    /// slot for the injected interpreter fd). Treat those as the shape of the
    /// constraint, not a guarantee: a program linking more libraries needs
    /// more.
    pub fn max_open_files(mut self, n: u32) -> Self {
        self.max_open_files = Some(n);
        self
    }

    pub fn max_cpu(mut self, pct: u8) -> Self {
        self.max_cpu = Some(pct);
        self
    }

    pub fn random_seed(mut self, seed: u64) -> Self {
        self.random_seed = Some(seed);
        self
    }

    pub fn time_start(mut self, t: SystemTime) -> Self {
        self.time_start = Some(t);
        self
    }

    /// [`time_start`](Self::time_start) from an RFC 3339 instant.
    pub fn time_start_spec(self, spec: &str) -> Self {
        match super::parse_timestamp("time_start", spec) {
            Ok(t) => self.time_start(t),
            Err(e) => self.reject(detail(e)),
        }
    }

    fn reject(mut self, msg: String) -> Self {
        self.rejected.get_or_insert(msg);
        self
    }

    pub fn no_randomize_memory(mut self, v: bool) -> Self {
        self.no_randomize_memory = v;
        self
    }

    pub fn no_huge_pages(mut self, v: bool) -> Self {
        self.no_huge_pages = v;
        self
    }

    pub fn no_coredump(mut self, v: bool) -> Self {
        self.no_coredump = v;
        self
    }

    pub fn deterministic_dirs(mut self, v: bool) -> Self {
        self.deterministic_dirs = v;
        self
    }

    pub fn workdir(mut self, path: impl Into<PathBuf>) -> Self {
        self.workdir = Some(path.into());
        self
    }

    pub fn cwd(mut self, path: impl Into<PathBuf>) -> Self {
        self.cwd = Some(path.into());
        self
    }

    pub fn fs_storage(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs_storage = Some(path.into());
        self
    }

    pub fn max_disk(mut self, size: ByteSize) -> Self {
        self.max_disk = Some(size);
        self
    }

    /// [`max_disk`](Self::max_disk) from its text form, e.g. `"10G"`.
    pub fn max_disk_spec(self, spec: &str) -> Self {
        match ByteSize::parse(spec) {
            Ok(size) => self.max_disk(size),
            Err(e) => self.reject(format!("max_disk: {}", detail(e))),
        }
    }

    pub fn on_exit(mut self, action: BranchAction) -> Self {
        self.on_exit = Some(action);
        self
    }

    pub fn on_error(mut self, action: BranchAction) -> Self {
        self.on_error = Some(action);
        self
    }

    pub fn chroot(mut self, path: impl Into<PathBuf>) -> Self {
        self.chroot = Some(path.into());
        self
    }

    pub fn fs_mount(
        mut self,
        virtual_path: impl Into<PathBuf>,
        host_path: impl Into<PathBuf>,
    ) -> Self {
        self.fs_mount.push((virtual_path.into(), host_path.into()));
        self
    }

    /// Add a read-only mount: the host path is visible at `virtual_path` for
    /// reading, but writes through it are denied (e.g. the host procfs mount).
    pub fn fs_mount_ro(
        mut self,
        virtual_path: impl Into<PathBuf>,
        host_path: impl Into<PathBuf>,
    ) -> Self {
        let virtual_path = virtual_path.into();
        self.fs_mount.push((virtual_path.clone(), host_path.into()));
        self.fs_mount_ro.push(virtual_path);
        self
    }

    pub fn clean_env(mut self, v: bool) -> Self {
        self.clean_env = v;
        self
    }

    pub fn env_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Run inside `image`. Its Env and WorkingDir only fill what the caller
    /// has not set, so explicit settings win whichever order they come in.
    /// Writes land in a copy-on-write branch that is always discarded; see
    /// `build_unchecked`.
    #[cfg(feature = "image")]
    pub fn image(mut self, image: &crate::image::Image) -> Self {
        self.chroot = Some(image.rootfs.clone());
        self.image_rootfs = Some(image.rootfs.clone());
        self.fs_readable.push("/".into());
        self.workdir.get_or_insert_with(|| image.rootfs.clone());
        for var in &image.config.env {
            if let Some((key, value)) = var.split_once('=') {
                self.env
                    .entry(key.to_string())
                    .or_insert_with(|| value.to_string());
            }
        }
        if let Some(dir) = &image.config.working_dir {
            self.cwd.get_or_insert_with(|| dir.into());
        }
        self
    }

    pub fn gpu_devices(mut self, devices: Vec<u32>) -> Self {
        self.gpu_devices = Some(devices);
        self
    }

    pub fn cpu_cores(mut self, cores: Vec<u32>) -> Self {
        self.cpu_cores = Some(cores);
        self
    }

    pub fn num_cpus(mut self, n: u32) -> Self {
        self.num_cpus = Some(n);
        self
    }

    /// Report `value` as the `uname()` field named `field` (`release`,
    /// `version`, `sysname`, `machine` or `domainname`).
    pub fn uname(mut self, field: &str, value: &str) -> Self {
        match self.uname.set(field, value) {
            Ok(()) => self,
            Err(msg) => self.reject(msg),
        }
    }

    /// [`uname`](Self::uname) from `FIELD=VALUE`.
    pub fn uname_spec(mut self, spec: &str) -> Self {
        match self.uname.set_spec(spec) {
            Ok(()) => self,
            Err(msg) => self.reject(msg),
        }
    }

    pub fn port_remap(mut self, v: bool) -> Self {
        self.port_remap = v;
        self
    }

    /// Skip the seccomp user-notification supervisor. The sandbox keeps
    /// Landlock and the kernel-level deny filter but loses every
    /// supervisor-mediated feature (IP allowlist, resource limits, COW,
    /// chroot mediation, /proc virtualization, custom handlers). The
    /// kernel only permits one `SECCOMP_FILTER_FLAG_NEW_LISTENER` per
    /// task, so set this when nesting `Sandbox::run` inside an already-
    /// confined process; otherwise the inner seccomp install returns
    /// `EBUSY`.
    pub fn no_supervisor(mut self, v: bool) -> Self {
        self.no_supervisor = v;
        self
    }

    pub fn policy_fn(mut self, policy_fn: crate::policy_fn::PolicyFn) -> Self {
        self.policy_fn = Some(policy_fn);
        self
    }

    /// Mount a read-only virtual filesystem at `path`, an absolute guest path.
    ///
    /// Every `open`, `stat`, `access`, `readlink` and directory listing of a
    /// path under it is answered by `vfs`, before the kernel would see it: the
    /// mount needs no `fs_read` grant, and the guest sees nothing of whatever
    /// the host has at `path`. Writes fail with `EROFS`. The innermost mount
    /// wins where mounts nest. See [`crate::vfs`].
    pub fn vfs_mount(
        mut self,
        path: impl Into<std::path::PathBuf>,
        vfs: Arc<dyn crate::vfs::Vfs>,
    ) -> Self {
        self.vfs_mounts.push(crate::vfs::VfsMount {
            path: path.into(),
            vfs,
        });
        self
    }

    /// Mount a fixed set of files at `path`, keyed by path relative to it.
    /// Shorthand for [`Self::vfs_mount`] with a [`crate::vfs::MemVfs`].
    pub fn vfs_files<P, B>(
        self,
        path: impl Into<std::path::PathBuf>,
        files: impl IntoIterator<Item = (P, B)>,
    ) -> Self
    where
        P: AsRef<std::path::Path>,
        B: Into<Vec<u8>>,
    {
        self.vfs_mount(path, Arc::new(crate::vfs::MemVfs::from_files(files)))
    }

    /// Run the sandboxed process as `uid`/`gid` via a single-entry user
    /// namespace map (no host privilege required).
    ///
    /// If `uid`/`gid` already match the process's real uid/gid at launch, no
    /// user namespace is created — the process already has that identity, so
    /// the request is satisfied without one (and without requiring unprivileged
    /// user namespaces to be available on the host).
    pub fn user(mut self, uid: u32, gid: u32) -> Self {
        self.user = Some(RunAs { uid, gid });
        self
    }

    /// Set the sandbox instance name (exposed as the virtual hostname).
    /// Auto-generated if not set.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Enable registration for discovery and control by name (default: true).
    /// Disabled instances do not reserve their names. Not serialized as policy.
    pub fn registration(mut self, enabled: bool) -> Self {
        self.registration = enabled;
        self
    }

    /// Set the operating-mode marker shown as STATUS in `sandlock ps`
    /// output (e.g. `"learn"`).
    pub fn mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    /// Set the COW-fork init function.
    ///
    /// The init function runs once in the child process before any COW clones
    /// are created. Required for `Sandbox::fork()`.
    pub fn init_fn(mut self, f: impl FnOnce() + Send + 'static) -> Self {
        self.init_fn = Some(Box::new(f));
        self
    }

    /// Set the COW-fork work function.
    ///
    /// The work function runs in each COW clone (`fork(N)` produces N clones)
    /// and receives the clone id (`0..N-1`) as its argument.
    /// Required for `Sandbox::fork()`.
    pub fn work_fn(mut self, f: impl Fn(u32) + Send + Sync + 'static) -> Self {
        self.work_fn = Some(Arc::new(f));
        self
    }

    /// Build a `Sandbox`, parsing all string fields and running per-field
    /// validation, but **without** the cross-section checks that
    /// `Sandbox::validate` performs. Use this in tests that deliberately
    /// construct sandboxes violating cross-section invariants.
    pub fn build_unchecked(self) -> Result<Sandbox, SandboxError> {
        if let Some(msg) = self.rejected {
            return Err(SandboxError::Invalid(msg));
        }
        self.uname.validate().map_err(SandboxError::Invalid)?;
        validate_syscall_names(&self.extra_deny_syscalls)?;
        validate_allow_groups(&self.extra_allow_syscalls)?;
        validate_allow_deny_disjoint(&self.extra_allow_syscalls, &self.extra_deny_syscalls)?;

        let drops_proc_links = crate::landlock_policy::ProcGrants::of(
            !self.no_supervisor,
            self.chroot.is_some() || self.image_rootfs.is_some(),
        ) != crate::landlock_policy::ProcGrants::Landlock;
        if let Some(link) = self
            .fs_readable
            .iter()
            .chain(&self.fs_writable)
            .filter_map(Grant::as_path)
            .find(|path| drops_proc_links && crate::procfs::grant_escapes_proc(path))
        {
            return Err(SandboxError::Invalid(format!(
                "fs grant {} is a /proc link and grants nothing; grant its target, \
                 or pass the descriptor with fs_read_fd/fs_write_fd",
                link.display()
            )));
        }
        // A descriptor names a host inode, which has no path in the jail.
        let has_fd_grant = self
            .fs_readable
            .iter()
            .chain(&self.fs_writable)
            .any(Grant::is_fd);
        if has_fd_grant && (self.chroot.is_some() || self.image_rootfs.is_some()) {
            return Err(SandboxError::Invalid(
                "fd grants cannot be combined with chroot or an image".into(),
            ));
        }

        // Reject disable(FsRefer): the kernel denies REFER (cross-directory
        // rename/link) by default in every ruleset even when REFER is not
        // handled. Controlled cross-directory rename within writable areas
        // works precisely *because* REFER is handled and granted on writable
        // paths (the Strict and Degradable states do this). Disabling REFER
        // un-handles it, which can only make rename stricter, never looser,
        // so it cannot do what disable() promises and is a footgun. Degrading
        // (allow_degraded) REFER is still meaningful and remains allowed.
        if self.protection_policy.state(Protection::FsRefer) == ProtectionState::Disabled {
            return Err(SandboxError::Invalid(
                "disable(Protection::FsRefer) is not permitted: Landlock denies \
                 REFER (cross-directory rename/link) by default even when it is \
                 not handled, so disabling it only tightens the sandbox, never \
                 loosens it. Remove the disable() call (use allow_degraded() if \
                 you wanted REFER enforced only where the kernel supports it)."
                    .into(),
            ));
        }

        #[cfg(not(feature = "cow"))]
        if self.workdir.is_some()
            || self.fs_storage.is_some()
            || self.max_disk.is_some()
            || self
                .on_exit
                .as_ref()
                .is_some_and(|a| *a != BranchAction::Commit)
            || self
                .on_error
                .as_ref()
                .is_some_and(|a| *a != BranchAction::Commit)
        {
            return Err(SandboxError::FeatureDisabled {
                what: "copy-on-write filesystem".into(),
                feature: "cow",
            });
        }

        // An image rootfs is a cache entry every sandbox of that image shares,
        // so, like the read-only layers under a Docker container, it may only
        // be the lower side of a copy-on-write branch that is thrown away.
        if let Some(rootfs) = &self.image_rootfs {
            if self.workdir.as_ref() != Some(rootfs) {
                return Err(SandboxError::Invalid(
                    "an image's rootfs is always the copy-on-write root; mount a \
                     host directory with fs_mount to keep output instead of \
                     setting workdir"
                        .into(),
                ));
            }
            for (name, action) in [("on_exit", &self.on_exit), ("on_error", &self.on_error)] {
                if action.as_ref().is_some_and(|a| *a != BranchAction::Abort) {
                    return Err(SandboxError::Invalid(format!(
                        "{name} must be abort with an image: its writes are always \
                         discarded so the shared image cache never changes; mount a \
                         host directory with fs_mount to keep output"
                    )));
                }
            }
        }
        let discard = self.image_rootfs.is_some();

        // Lookup picks the first of two equal-length prefixes, so a repeated
        // virtual path would silently drop one mapping and, with it, possibly
        // the read-only marking the operator asked for.
        let mut seen = std::collections::HashSet::new();
        for (virt, _) in &self.fs_mount {
            if !seen.insert(virt) {
                return Err(SandboxError::Invalid(format!(
                    "virtual path {} is mounted more than once",
                    virt.display()
                )));
            }
        }

        // Validate: max_cpu must be 1-100
        if let Some(cpu) = self.max_cpu {
            if cpu == 0 || cpu > 100 {
                return Err(SandboxError::InvalidCpuPercent(cpu));
            }
        }

        // Validate: max_open_files must be non-zero. A zero cap cannot be
        // honoured: the child needs descriptors to reach `main` at all, so it
        // would die before it and exit 127 with an errno far from the setting
        // that caused it (EMFILE from the dynamic loader on a plain exec, EIO
        // from the exec-fd injection under chroot). Catching it here keeps the
        // check in one place instead of one per binding: the C ABI and the CLI
        // both pass the value straight through, and only the Go SDK filters
        // zero, which it must, because a Go struct field cannot express "unset"
        // any other way.
        if self.max_open_files == Some(0) {
            return Err(SandboxError::Invalid(
                "max_open_files must be greater than 0; omit it to inherit the \
                 system limit. Note that a workable floor is well above 1: a \
                 trivial command needs about 4 descriptors, plain or chroot."
                    .into(),
            ));
        }

        #[cfg(not(feature = "http"))]
        {
            let set = [
                ("--http-allow", !self.http_allow.is_empty()),
                ("--http-deny", !self.http_deny.is_empty()),
                ("--http-port", !self.http_ports.is_empty()),
                ("--http-ca", self.http_ca.is_some()),
                ("--http-key", self.http_key.is_some()),
                ("--http-inject-ca", !self.http_inject_ca.is_empty()),
                ("--http-ca-out", self.http_ca_out.is_some()),
                ("--http-auth", !self.http_auth.is_empty()),
                ("--credential", !self.credentials.is_empty()),
            ];
            if let Some((what, _)) = set.iter().find(|(_, on)| *on) {
                return Err(SandboxError::FeatureDisabled {
                    what: what.to_string(),
                    feature: "http",
                });
            }
        }

        // Validate: http_ca and http_key must both be set or both unset
        if self.http_ca.is_some() != self.http_key.is_some() {
            return Err(SandboxError::Invalid(
                "--http-ca and --http-key must both be provided together".into(),
            ));
        }

        // --http-inject-ca / --http-ca-out are meaningless without an HTTP ACL
        // proxy to do MITM, which only spawns when http rules or an observation
        // callback exist.
        #[cfg(feature = "http")]
        let observing = self.http_observer.is_some();
        #[cfg(not(feature = "http"))]
        let observing = false;
        let has_http_rules = !self.http_allow.is_empty() || !self.http_deny.is_empty() || observing;
        if !self.http_inject_ca.is_empty() && !has_http_rules {
            return Err(SandboxError::Invalid(
                "--http-inject-ca requires --http-allow, --http-deny, or an observation callback"
                    .into(),
            ));
        }
        // --http-ca-out needs an actual CA to export (BYO or generated).
        if self.http_ca_out.is_some() && self.http_ca.is_none() && self.http_inject_ca.is_empty() {
            return Err(SandboxError::Invalid(
                "--http-ca-out requires --http-ca or --http-inject-ca".into(),
            ));
        }

        // Parse HTTP rules (deferred from builder methods to propagate errors)
        let http_allow: Vec<HttpRule> = self
            .http_allow
            .into_iter()
            .map(|s| HttpRule::parse(&s))
            .collect::<Result<_, _>>()?;
        let http_deny: Vec<HttpRule> = self
            .http_deny
            .into_iter()
            .map(|s| HttpRule::parse(&s))
            .collect::<Result<_, _>>()?;

        // Credential injection happens inside the ACL proxy, so it needs the
        // proxy to run at all (i.e. some http rule). Injecting into HTTPS
        // additionally needs a CA (--http-ca / --http-inject-ca) to MITM 443;
        // without one only plaintext HTTP is intercepted. Reject a rule that
        // could never fire (no proxy).
        if !self.http_auth.is_empty() && http_allow.is_empty() && http_deny.is_empty() {
            return Err(SandboxError::Invalid(
                "--http-auth requires an HTTP ACL proxy (--http-allow or --http-deny); \
                 HTTPS injection additionally needs --http-ca or --http-inject-ca"
                    .into(),
            ));
        }
        // Without a CA only port 80 is intercepted, so a rule for an HTTPS host
        // (the common case: `bearer openai` → api.openai.com:443) silently never
        // fires — the request bypasses the proxy and goes out uncredentialed. We
        // can't know a rule's scheme at build time, so warn rather than reject.
        if !self.http_auth.is_empty() && self.http_ca.is_none() && self.http_inject_ca.is_empty() {
            log::warn!(
                "--http-auth with no CA (--http-ca/--http-inject-ca) only \
                 injects into plaintext HTTP (port 80); requests to HTTPS hosts bypass the proxy \
                 and are sent without the credential"
            );
        }
        // A `file:` credential is the one source with no automatic backstop:
        // `env:` vars are stripped from the child and `fd:` is read through a
        // dup, but a secret file sitting inside any grant that lets the child
        // reach it is `cat`-able directly. We can't safely auto-deny (the grant
        // is often a broad dir the workload needs), so refuse the overlap. Every
        // exposing grant is covered: read grants, write grants (write access
        // includes read), bind-mounted host dirs, and the chroot root (visible
        // regardless of Landlock). An fs-deny covering the file lifts the
        // refusal, so following the error's own advice resolves it.
        for c in &self.credentials {
            let Some(path) = c.split_once('=').and_then(|(_, s)| s.strip_prefix("file:")) else {
                continue;
            };
            let grant_paths: Vec<PathBuf> = self
                .fs_readable
                .iter()
                .chain(&self.fs_writable)
                .filter_map(|grant| grant.path().map(std::borrow::Cow::into_owned))
                .collect();
            let grants = grant_paths
                .iter()
                .chain(self.fs_mount.iter().map(|(_, host)| host))
                .chain(self.chroot.as_ref());
            if let Some(exposure) = exposing_grant(
                std::path::Path::new(path),
                grants,
                &self.fs_denied,
                self.chroot.as_deref(),
            ) {
                return Err(SandboxError::Invalid(format!(
                    "credential file {} is inside the sandbox grant {}; \
                     the sandboxed child could read the secret directly; keep it outside every \
                     fs grant or add `--fs-deny {}`",
                    path,
                    exposure.grant.display(),
                    exposure.deny_target.display(),
                )));
            }
        }
        // Resolve credentials + injection rules, loading each secret into the
        // supervisor. Wrapped in Arc so it flows to the proxy without cloning
        // the (deliberately non-Clone) secrets. `inject_env_strip` is the set of
        // `env:` var names to remove from the child, so an env-sourced secret
        // can't just be read out of the child's own environment.
        let (inject_rules, inject_env_strip) =
            crate::credential::resolve_inject_rules(&self.credentials, &self.http_auth)?;
        let inject = std::sync::Arc::new(inject_rules);

        // Default HTTP intercept ports: 80 always, 443 when HTTPS CA is configured.
        let http_ports = if self.http_ports.is_empty() && has_http_rules {
            let mut ports = vec![80];
            if self.http_ca.is_some() || !self.http_inject_ca.is_empty() {
                ports.push(443);
            }
            ports
        } else {
            self.http_ports
        };

        // Parse user-supplied --net-allow specs. A scheme-less spec
        // covers TCP and UDP, so one spec can yield two rules.
        let mut net_allow: Vec<NetAllow> = Vec::new();
        for s in self.net_allow {
            net_allow.extend(NetRule::parse_allow(&s)?);
        }

        let mut policy_fn = self.policy_fn;
        if let Some(pf) = policy_fn.as_mut() {
            let mut rules = Vec::new();
            for s in pf.approvable.net_allow_specs().unwrap_or_default() {
                rules.extend(NetRule::parse_allow(s)?);
            }
            // Only a network callback can answer a held operation; without one
            // the approvable rules would loosen Landlock and never be granted.
            if !rules.is_empty()
                && !pf
                    .events
                    .contains(crate::policy_fn::SyscallCategory::Network)
            {
                return Err(SandboxError::Invalid(
                    "approvable network rules need a policy_fn subscribed to network events".into(),
                ));
            }
            pf.approvable_net_allow = rules;
        }

        let mut vfs_paths = std::collections::HashSet::new();
        for mount in &self.vfs_mounts {
            crate::vfs::validate_mount_path(&mount.path).map_err(SandboxError::Invalid)?;
            if !vfs_paths.insert(&mount.path) {
                return Err(SandboxError::Invalid(format!(
                    "vfs mount {}: mounted twice",
                    mount.path.display()
                )));
            }
        }
        if self.no_supervisor && !self.vfs_mounts.is_empty() {
            return Err(SandboxError::Invalid(
                "vfs mounts are served by the supervisor and cannot be used with no_supervisor"
                    .into(),
            ));
        }

        // Parse --net-deny rules, expanded the same way.
        let mut net_deny: Vec<NetDeny> = Vec::new();
        for s in self.net_deny {
            net_deny.extend(NetRule::parse_deny(&s)?);
        }

        // Expand bind port specs. Both sides are retained; the supervisor
        // applies the denylist after the allowlist when both are present.
        let net_allow_bind = parse_allow_bind_ports(&self.net_allow_bind, "--net-allow-bind")?;
        let net_deny_bind = parse_bind_ports(&self.net_deny_bind, "--net-deny-bind")?;

        Ok(Sandbox {
            fs_writable: self.fs_writable,
            fs_readable: self.fs_readable,
            fs_denied: self.fs_denied,
            extra_deny_syscalls: self.extra_deny_syscalls,
            extra_allow_syscalls: self.extra_allow_syscalls,
            protection_policy: self.protection_policy,
            net_allow,
            net_deny,
            net_allow_bind,
            net_deny_bind,
            http_allow,
            http_deny,
            inject,
            inject_env_strip,
            http_ports,
            http_ca: self.http_ca,
            http_key: self.http_key,
            http_inject_ca: self.http_inject_ca,
            http_ca_out: self.http_ca_out,
            #[cfg(feature = "http")]
            http_observer: self.http_observer,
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
            workdir: self.workdir,
            cwd: self.cwd,
            fs_storage: self.fs_storage,
            max_disk: self.max_disk,
            on_exit: if discard {
                BranchAction::Abort
            } else {
                self.on_exit.unwrap_or_default()
            },
            on_error: if discard {
                BranchAction::Abort
            } else {
                self.on_error.unwrap_or_default()
            },
            fs_mount: self.fs_mount,
            fs_mount_ro: self.fs_mount_ro,
            chroot: self.chroot,
            in_child_main: None,
            clean_env: self.clean_env,
            env: self.env,
            gpu_devices: self.gpu_devices,
            cpu_cores: self.cpu_cores,
            num_cpus: self.num_cpus,
            port_remap: self.port_remap,
            uname: self.uname.clone(),
            no_supervisor: self.no_supervisor,
            user: self.user,
            policy_fn,
            vfs_mounts: self.vfs_mounts,
            name: self.name,
            registration: self.registration,
            mode: self.mode,
            cow_upper: None,
            init_fn: self.init_fn,
            work_fn: self.work_fn,
            runtime: None,
            #[cfg(feature = "checkpoint")]
            restore_skipped: Vec::new(),
        })
    }

    /// Build a `Sandbox`, parsing all string fields, running per-field validation,
    /// and verifying cross-section invariants via `Sandbox::validate`.
    pub fn build(self) -> Result<Sandbox, SandboxError> {
        let p = self.build_unchecked()?;
        p.validate()?;
        Ok(p)
    }
}

/// The message inside `e`, without the "invalid sandbox" prefix that
/// `build()` adds back when it reports a rejected spec.
fn detail(e: SandboxError) -> String {
    match e {
        SandboxError::Invalid(msg) => msg,
        other => other.to_string(),
    }
}

/// An fs grant that exposes a credential file to the sandboxed child, with the
/// path an operator should hand `--fs-deny` to actually close the hole.
struct Exposure {
    /// The first fs grant that reaches the secret (named in the diagnostic).
    grant: std::path::PathBuf,
    /// What `--fs-deny` must target to suppress this: the host path normally,
    /// but the in-jail (virtual) path under chroot, where the notif layer
    /// matches `--fs-deny` values as virtual prefixes (`ChrootCtx::is_denied`).
    deny_target: std::path::PathBuf,
}

/// The first fs grant that exposes `secret` to the sandboxed child, or `None`
/// when no grant reaches it or an fs-deny covers it (the deny closes the hole,
/// so nothing is exposed). Best-effort: canonicalize where possible.
///
/// `chroot` is the jail root when running chrooted. In that mode `--fs-deny`
/// values are matched as in-jail (virtual) prefixes, not host paths, so the
/// deny suppression and the advised deny path are computed in the virtual
/// namespace: a host-path deny like `/jail/etc/token` would lift the refusal
/// here yet never fire at runtime (the child opens `/etc/token`).
fn exposing_grant<'a>(
    secret: &std::path::Path,
    grants: impl Iterator<Item = &'a std::path::PathBuf>,
    denies: &[std::path::PathBuf],
    chroot: Option<&std::path::Path>,
) -> Option<Exposure> {
    let secret_abs = secret.canonicalize();
    let secret_ref = secret_abs.as_deref().unwrap_or(secret);

    // Whether the child's view of the secret is host-native or in-jail, and the
    // path a matching `--fs-deny` targets. Under chroot the secret at host
    // `<root>/etc/token` appears to the child at `/etc/token`; a deny is matched
    // against that virtual path, so translate before testing.
    let (deny_target, deny_is_virtual) = match chroot {
        Some(root) => {
            let root_abs = root.canonicalize();
            let root_ref = root_abs.as_deref().unwrap_or(root);
            match secret_ref.strip_prefix(root_ref) {
                Ok(sub) => (std::path::Path::new("/").join(sub), true),
                // Secret lives outside the jail: chroot can't expose it, but a
                // host grant still might, so keep host-path deny semantics.
                Err(_) => (secret_ref.to_path_buf(), false),
            }
        }
        None => (secret_ref.to_path_buf(), false),
    };

    let covered_by_deny = |d: &std::path::PathBuf| {
        if deny_is_virtual {
            // Virtual prefix match mirroring `ChrootCtx::is_denied`. No
            // canonicalize: an in-jail path need not exist on the host.
            deny_target.starts_with(d)
        } else {
            let abs = d.canonicalize();
            deny_target.starts_with(abs.as_deref().unwrap_or(d.as_path()))
        }
    };
    if denies.iter().any(covered_by_deny) {
        return None;
    }

    // Grant overlap stays host-native: the file physically sits inside the
    // grant (chroot root, bind-mount host dir, or read/write grant).
    let covered_by_grant = |g: &std::path::PathBuf| {
        let abs = g.canonicalize();
        secret_ref.starts_with(abs.as_deref().unwrap_or(g.as_path()))
    };
    let grant = grants.into_iter().find(|g| covered_by_grant(g)).cloned()?;
    Some(Exposure { grant, deny_target })
}

#[cfg(test)]
mod tests {
    use super::exposing_grant;
    use std::path::PathBuf;

    #[test]
    #[cfg(feature = "cow")]
    fn spec_setters_take_the_core_grammar() {
        let sb = super::SandboxBuilder::default()
            .max_memory_spec("512M")
            .max_disk_spec("1024")
            .time_start_spec("1969-07-20T20:17:00Z")
            .build()
            .unwrap();
        assert_eq!(sb.max_memory, Some(super::ByteSize::mib(512)));
        assert_eq!(sb.max_disk, Some(super::ByteSize(1024)));
        let moon = std::time::UNIX_EPOCH - std::time::Duration::from_secs(14_182_980);
        assert_eq!(sb.time_start, Some(moon));
    }

    #[test]
    fn spec_setters_fail_the_build_naming_the_knob() {
        for (b, knob) in [
            (
                super::SandboxBuilder::default().max_memory_spec("1.5G"),
                "max_memory",
            ),
            (
                super::SandboxBuilder::default().max_disk_spec("1T"),
                "max_disk",
            ),
            (
                super::SandboxBuilder::default().time_start_spec("1767225600"),
                "time_start",
            ),
        ] {
            let msg = b.build().expect_err("must not build").to_string();
            assert!(
                msg.starts_with(&format!("invalid sandbox: {knob}: ")),
                "got: {msg}"
            );
        }
    }

    #[test]
    fn first_rejected_spec_wins_over_a_later_valid_one() {
        let err = super::SandboxBuilder::default()
            .max_memory_spec("lots")
            .max_memory_spec("1G")
            .build()
            .expect_err("a rejected value must not be overwritten silently");
        assert!(err.to_string().contains("lots"), "got: {err}");
    }

    #[test]
    fn max_open_files_zero_is_rejected_at_build() {
        // Zero cannot be honoured: the child needs descriptors to reach `main`,
        // so without this check it would die with EMFILE from the loader and
        // exit 127, with nothing pointing at the setting responsible.
        let err = super::SandboxBuilder::default()
            .max_open_files(0)
            .build()
            .expect_err("a zero descriptor cap must not build");
        let msg = err.to_string();
        assert!(
            msg.contains("max_open_files"),
            "the error must name the setting, got: {msg}"
        );
        assert!(
            msg.contains("omit"),
            "the error must say how to get the inherited limit, got: {msg}"
        );

        // Unset stays valid: the check must not reject the default.
        super::SandboxBuilder::default()
            .build()
            .expect("an unset cap must still build");

        // A usable value stays valid.
        super::SandboxBuilder::default()
            .max_open_files(64)
            .build()
            .expect("a non-zero cap must build");
    }

    #[test]
    fn repeated_mount_virtual_path_is_rejected() {
        let err = super::SandboxBuilder::default()
            .fs_mount("/work", "/a")
            .fs_mount_ro("/work", "/b")
            .build()
            .expect_err("a virtual path mounted twice must not build");
        assert!(err.to_string().contains("/work"), "got: {err}");

        super::SandboxBuilder::default()
            .fs_mount("/work", "/a")
            .fs_mount_ro("/work/sub", "/b")
            .build()
            .expect("nested virtual paths must still build");
    }

    #[test]
    fn exposing_grant_reports_overlap_and_fs_deny_suppresses() {
        let dir = std::env::temp_dir().join(format!("sandlock-grant-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("key.txt");
        std::fs::write(&secret, "s").unwrap();
        let grants = vec![dir.clone()];
        let found = |denies: &[PathBuf]| {
            exposing_grant(&secret, grants.iter(), denies, None).map(|e| e.grant)
        };

        // Inside a read grant: the exposing grant is reported.
        assert_eq!(found(&[]), Some(dir.clone()));
        // An fs-deny on the file itself, or on a covering directory, closes the
        // hole: following the error's own advice must lift it.
        assert_eq!(found(std::slice::from_ref(&secret)), None);
        assert_eq!(found(std::slice::from_ref(&dir)), None);
        // A deny elsewhere does not lift the refusal.
        assert_eq!(
            found(&[PathBuf::from("/nonexistent-deny")]),
            Some(dir.clone())
        );
        // Outside every grant: nothing to report.
        let other = vec![PathBuf::from("/nonexistent-grant")];
        assert_eq!(
            exposing_grant(&secret, other.iter(), &[], None).map(|e| e.grant),
            None
        );

        let _ = std::fs::remove_file(&secret);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn exposing_grant_chroot_deny_uses_virtual_namespace() {
        // Jail root with the secret at <root>/etc/token; the child sees it at
        // the in-jail path /etc/token, which is also what --fs-deny matches.
        let root = std::env::temp_dir().join(format!("sandlock-jail-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        let secret = etc.join("token");
        std::fs::write(&secret, "s").unwrap();
        let grants = vec![root.clone()];
        let chroot = Some(root.as_path());
        let virtual_path = PathBuf::from("/etc/token");

        // The whole jail is visible: the chroot root grant is reported, and the
        // advised deny path is the in-jail path, not the host path.
        let exposure = exposing_grant(&secret, grants.iter(), &[], chroot).unwrap();
        assert_eq!(exposure.grant, root);
        assert_eq!(exposure.deny_target, virtual_path);

        // Denying the in-jail path (what the notif layer actually matches, and
        // what the error now advises) lifts it.
        assert!(exposing_grant(&secret, grants.iter(), &[virtual_path.clone()], chroot).is_none());
        // Denying a covering in-jail directory also suppresses.
        assert!(exposing_grant(&secret, grants.iter(), &[PathBuf::from("/etc")], chroot).is_none());
        // The old advice (the host path) does NOT suppress: at runtime the child
        // opens /etc/token, so a /jail/etc/token deny never fires. This is the
        // regression the fix closes.
        assert!(exposing_grant(
            &secret,
            grants.iter(),
            std::slice::from_ref(&secret),
            chroot
        )
        .is_some());

        let _ = std::fs::remove_file(&secret);
        let _ = std::fs::remove_dir(&etc);
        let _ = std::fs::remove_dir(&root);
    }
}
