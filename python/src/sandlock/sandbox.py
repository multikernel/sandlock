# SPDX-License-Identifier: Apache-2.0
"""Sandbox dataclass for Sandlock sandbox configuration and runtime.

A Sandbox holds both the configuration (policy fields) and the runtime
state for executing commands. Configuration fields are set at construction
time; runtime state (``_native``, ``_handle``) is initialized lazily.
"""

from __future__ import annotations

import itertools
import os
import re
import threading
import weakref
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import TYPE_CHECKING, Callable, Mapping, Sequence

# Module-level counter for auto-generated sandbox names.
# Using itertools.count avoids both dataclass field pollution (a class-level
# annotated assignment inside @dataclass becomes a real field) and a
# check-then-act race on the lazy Lock init.
_name_counter = itertools.count(1)

if TYPE_CHECKING:
    from datetime import datetime

    from ._notif_policy import NotifPolicy


_PORT_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def parse_ports(specs: Sequence[int | str]) -> list[int]:
    """Parse port specifications into a sorted list of unique port numbers.

    Each spec is an int (single port) or a string holding a comma-separated
    list of single ports / inclusive ``"lo-hi"`` ranges, e.g. ``"80"``,
    ``"8000-9000"``, or ``"8080,9000-9005"`` (matching the CLI's
    ``--net-allow-bind`` grammar).  Raises ValueError on out-of-range or bad
    format.
    """
    ports: set[int] = set()
    for spec in specs:
        if isinstance(spec, int):
            if not 0 <= spec <= 65535:
                raise ValueError(f"port out of range: {spec}")
            ports.add(spec)
            continue
        for part in spec.split(","):
            part = part.strip()
            m = _PORT_RANGE_RE.match(part)
            if m is None:
                raise ValueError(f"invalid port spec: {part!r}")
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            if lo > hi or not 0 <= lo <= 65535 or not 0 <= hi <= 65535:
                raise ValueError(f"invalid port range: {part!r}")
            ports.update(range(lo, hi + 1))
    return sorted(ports)


class BranchAction(Enum):
    """Action to take on the COW branch when sandbox exits."""

    COMMIT = "commit"    # Merge writes into parent branch
    ABORT = "abort"      # Discard all writes
    KEEP = "keep"        # Leave branch on disk for recovery tooling
    DEFER = "defer"      # Hold the branch for commit() / abort()


class StdioMode(IntEnum):
    """Per-stream stdio wiring for :meth:`Sandbox.popen`.

    The values are the stable ABI discriminants shared with the C/Rust core.
    """

    INHERIT = 0
    """Share the supervisor's own fd (child writes to the same terminal/file)."""
    PIPED = 1
    """Connect to a pipe; the caller owns the returned end via :class:`Process`."""
    NULL = 2
    """Connect the stream to ``/dev/null``."""


@dataclass(frozen=True)
class Entry:
    """One side of a :class:`Change`."""

    kind: str
    """``"file"``, ``"dir"``, ``"symlink"``, or ``"other"`` (fifo, socket, device node)."""

    mode: int
    """Permission bits."""

    size: int
    """Byte length for a file; 0 otherwise."""

    digest: bytes | None
    """SHA-256 of the bytes. Files only."""

    target: str | None
    """Link target, verbatim. Symlinks only."""

    def _same_content(self, other: "Entry") -> bool:
        return self.kind == other.kind and self.digest == other.digest and self.target == other.target


@dataclass(frozen=True)
class Change:
    """A single filesystem change a run made to its COW branch."""

    path: str
    """Path relative to workdir."""

    before: Entry | None
    """The workdir entry when the run first touched the path. ``None`` for a
    path that did not exist, or for a deletion of one the run could not inspect."""

    after: Entry | None
    """The branch entry when the change set was read. ``None`` when removed."""

    @property
    def kind(self) -> str:
        """``"A"`` added, ``"M"`` modified (both sides present), ``"D"`` deleted."""
        if self.after is None:
            return "D"
        return "A" if self.before is None else "M"

    @property
    def content_unchanged(self) -> bool:
        """Both sides present with the same kind and bytes or target: a touch,
        a mode change, or a rewrite with identical contents."""
        return self.before is not None and self.after is not None and self.before._same_content(self.after)

    @property
    def type_changed(self) -> bool:
        return self.before is not None and self.after is not None and self.before.kind != self.after.kind

    def __str__(self) -> str:
        return f"{self.kind}  {self.path}"


def renames(changes: Sequence[Change]) -> list[tuple[str, str]]:
    """Pair each deleted file with the added file carrying the same digest.
    A digest seen more than once on either side is ambiguous and left unpaired."""
    def unique(side: str) -> dict[bytes, str | None]:
        by_digest: dict[bytes, str | None] = {}
        for c in changes:
            entry = c.before if side == "before" else c.after
            other = c.after if side == "before" else c.before
            if entry is None or other is not None or entry.digest is None:
                continue
            by_digest[entry.digest] = None if entry.digest in by_digest else c.path
        return by_digest

    deleted, added = unique("before"), unique("after")
    return sorted(
        (old, added[d])
        for d, old in deleted.items()
        if old is not None and added.get(d) is not None
    )


@dataclass(frozen=True)
class ImageConfig:
    """How a container image expects to be run."""

    entrypoint: tuple[str, ...] = ()
    cmd: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    """``KEY=VALUE`` entries."""
    working_dir: str | None = None

    def default_cmd(self) -> list[str]:
        """Entrypoint followed by Cmd, or ``/bin/sh`` when the image sets neither."""
        return [*self.entrypoint, *self.cmd] or ["/bin/sh"]


@dataclass(frozen=True)
class Image:
    """A container image unpacked by :func:`sandlock.pull_image`."""

    rootfs: str
    config: ImageConfig = field(default_factory=ImageConfig)


_EVENT_CATEGORIES = {"filesystem": 1 << 0, "network": 1 << 1, "process": 1 << 2, "exec": 1 << 3}


@dataclass(frozen=True, kw_only=True)
class Permissions:
    """Permissions in the ``Sandbox`` vocabulary."""

    net_allow: tuple[str, ...] = ()
    """Rules in ``Sandbox.net_allow`` syntax."""

    def __post_init__(self):
        if isinstance(self.net_allow, (str, bytes)):
            raise TypeError("net_allow must be a collection of specs, not a string")
        object.__setattr__(self, "net_allow", tuple(self.net_allow))


@dataclass(frozen=True)
class Allow:
    """A verdict that lets the syscall proceed. Returning None also allows."""


@dataclass(frozen=True)
class Audit:
    """A verdict that allows the syscall and flags it for audit."""


@dataclass(frozen=True)
class Deny:
    """A verdict that denies the syscall with ``errno``, EPERM by default."""

    errno: int | None = None

    def __post_init__(self):
        if self.errno is not None and (
            type(self.errno) is not int or self.errno <= 0
        ):
            raise ValueError(f"errno must be a positive int, got {self.errno!r}")


@dataclass(frozen=True, kw_only=True)
class Grant(Permissions):
    """A verdict that widens the live rules for good, within
    ``PolicyFn.approvable``, then allows. Hostnames are not accepted."""


@dataclass(frozen=True)
class PolicyFn:
    """A policy callback and the timeout for its held verdicts."""

    callback: Callable
    verdict_timeout: float | None = field(default=5.0, kw_only=True)
    """Seconds including queue time; None disables the timeout, zero denies immediately."""
    deferred: bool = field(default=False, kw_only=True)
    """Call ``callback(event, ctx, approval)`` instead of using its return
    value. ``approval`` is an :class:`Approval` for held syscalls, which may be
    kept and answered later from any thread, and None otherwise."""
    events: frozenset[str] = field(default=frozenset(_EVENT_CATEGORIES), kw_only=True)
    """Event categories delivered to the callback: ``"filesystem"``,
    ``"network"``, ``"process"``, ``"exec"``. Syscalls outside them are not intercepted for
    the callback and stay governed by the static policy."""
    approvable: Permissions | None = field(default=None, kw_only=True)
    """The most an approval may open beyond ``net_allow``. Destinations here
    but not yet allowed are held for the callback instead of refused."""

    def __post_init__(self):
        if not callable(self.callback):
            raise TypeError("callback must be callable")
        self._verdict_timeout_ms()
        if isinstance(self.events, str):
            raise TypeError("events must be a collection of category names, not a string")
        object.__setattr__(self, "events", frozenset(self.events))
        if not self.events or not self.events <= _EVENT_CATEGORIES.keys():
            raise ValueError(f"events must be a non-empty subset of {sorted(_EVENT_CATEGORIES)}")
        if self.approvable is not None and not isinstance(self.approvable, Permissions):
            raise TypeError("approvable must be a Permissions")

    def _events_mask(self) -> int:
        mask = 0
        for name in self.events:
            mask |= _EVENT_CATEGORIES[name]
        return mask

    def _verdict_timeout_ms(self) -> int:
        import math

        if self.verdict_timeout is None:
            return -1
        value = self.verdict_timeout
        if not math.isfinite(value) or value < 0 or value * 1000 >= 2**63:
            raise ValueError("verdict_timeout must be finite, nonnegative, and fit in signed 64-bit milliseconds")
        return math.ceil(value * 1000)


@dataclass
class Sandbox:
    """Sandbox configuration and runtime handle.

    Holds both the policy configuration (filesystem, network, resource limits,
    etc.) and the runtime state for executing commands. Construct once,
    call ``run()``, ``start()`` + lifecycle methods, or use as a context manager.

    A single ``Sandbox`` instance holds at most one running process at a time.
    For concurrent execution, create multiple ``Sandbox`` instances.

    Most config fields are optional — unset fields mean "no restriction".
    Sandlock's default syscall blocklist is always applied.

    Runtime kwargs (``name``, ``registration``, ``image``, ``policy_fn``, ``init_fn``,
    ``work_fn``) have ``metadata={"runtime": True}`` so serializers can skip
    them.
    """

    # Filesystem (Landlock)
    fs_writable: Sequence[str] = field(default_factory=list)
    """Paths the sandbox can write to."""

    fs_readable: Sequence[str] = field(default_factory=list)
    """Paths the sandbox can read (in addition to writable paths)."""

    fs_denied: Sequence[str] = field(default_factory=list)
    """Paths explicitly denied (neither read nor write)."""

    extra_deny_syscalls: Sequence[str] = field(default_factory=list)
    """Additional syscall names to block on top of Sandlock's default blocklist."""

    extra_allow_syscalls: Sequence[str] = field(default_factory=list)
    """Syscall group names to allow (e.g. ``'sysv_ipc'``)."""

    # Network — endpoint allowlist (protocol × IP × port via seccomp on-behalf path)
    net_allow: Sequence[str] = field(default_factory=list)
    """Outbound endpoint rules. Each entry is a string. The bare form
    covers both TCP and UDP; a scheme prefix pins one protocol:

    * ``"host:port"`` — TCP and UDP to one host on one port (e.g. ``"api.openai.com:443"``)
    * ``"host:port,port,..."`` — TCP and UDP, multiple ports (e.g. ``"github.com:22,443"``)
    * ``":port"`` / ``"*:port"`` — TCP and UDP on any IP (e.g. ``":53"``)
    * ``"tcp://host:port"`` — TCP only (same suffix grammar as bare form)
    * ``"udp://host:port"`` — UDP only
    * ``"udp://*:*"`` — any UDP (matches the previous ``allow_udp=True`` behavior)
    * ``"icmp://host"`` — kernel ping socket (SOCK_DGRAM + IPPROTO_ICMP) to a host
    * ``"icmp://*"`` — any ICMP echo destination

    Sandlock does not expose raw ICMP (SOCK_RAW). Workloads that need
    ping should rely on the host's ``net.ipv4.ping_group_range`` and
    use the dgram path above.

    Protocol gating falls out of rule presence: with no UDP/ICMP rules,
    UDP and ICMP socket creation are denied at the seccomp layer. Bare
    (scheme-less) rules count for both TCP and UDP; ICMP is never
    implied and always needs ``icmp://``.
    A target may also be an IP, a CIDR range, or an IPv6 literal
    (``"10.0.0.0/8:443"``, ``"[2606:4700::/32]:443"``), matched by
    containment with no DNS. Hostnames are resolved at sandbox-creation
    time and pinned via a synthetic ``/etc/hosts``. Empty = deny all
    outbound. HTTP rules with concrete hosts auto-add a matching TCP entry
    on :attr:`http_ports`. See README "Network Model" for details."""

    net_deny: Sequence[str] = field(default_factory=list)
    """Outbound endpoint denylist: default-allow networking, block these
    targets. When combined with :attr:`net_allow`, denied destinations win.
    Same grammar as ``net_allow`` except targets must be a literal
    IP/CIDR or ``"*"`` (hostnames are rejected; use :attr:`http_deny` for
    domains), e.g. ``["10.0.0.0/8", "169.254.169.254:80", "udp://*"]``.
    Empty = no denylist. See README "Network Model" for details."""

    no_coredump: bool = False
    """Disable core dumps and restrict /proc/pid access from other
    processes.  Applied via prctl(PR_SET_DUMPABLE, 0).  Prevents
    leaking sandbox memory contents but breaks gdb/strace/perf."""

    # Network — bind allowlist (Landlock ABI v4+, TCP only)
    net_allow_bind: Sequence[int | str] = field(default_factory=list)
    """TCP ports the sandbox may bind (default-deny allowlist). Empty = deny
    all. Each entry is a port number or a ``"lo-hi"`` range string (or a
    comma-separated list); only ``["*"]`` allows binding any port and it
    cannot be mixed with port entries (a listed ``0`` authorizes only
    ``bind(0)``). Landlock's port hooks are TCP-only, UDP bind is not
    separately gated. When combined with :attr:`net_deny_bind`, denied ports
    win."""

    net_deny_bind: Sequence[int | str] = field(default_factory=list)
    """TCP ports the sandbox may NOT bind (default-allow denylist; the
    inverse of :attr:`net_allow_bind`, enforced on the on-behalf ``bind()``
    path). Same port syntax. Empty = no bind denylist. When combined with
    :attr:`net_allow_bind`, denied ports win."""

    # HTTP ACL
    http_allow: Sequence[str] = field(default_factory=list)
    """HTTP allow rules. Format: "METHOD host/path" with glob matching.
    When non-empty, all other HTTP requests are denied by default.
    A transparent MITM proxy is spawned in the supervisor."""

    http_deny: Sequence[str] = field(default_factory=list)
    """HTTP block rules. Checked before allow rules. Format: "METHOD host/path"."""

    http_ports: Sequence[int] = field(default_factory=list)
    """TCP ports to intercept for HTTP ACL. Defaults to [80] (plus 443 with
    http_ca). Override to intercept custom ports like 8080."""

    http_ca: str | None = None
    """PEM CA certificate path for HTTPS MITM. When set, port 443 is also
    intercepted by the HTTP ACL proxy."""

    http_key: str | None = None
    """PEM CA private key path for HTTPS MITM. Required with http_ca."""

    http_inject_ca: Sequence[str] = field(default_factory=list)
    """Trust bundle paths to splice the MITM CA into. Without http_ca this
    generates an ephemeral CA and intercepts port 443."""

    http_ca_out: str | None = None
    """Path to write the active MITM CA public certificate (PEM). Never the
    private key. Useful for NODE_EXTRA_CA_CERTS and similar."""

    # Resource limits
    max_memory: str | int | None = None
    """Memory limit: a size such as ``'512M'``, or int bytes. The core
    parses it, so the spelling is the one ``--max-memory`` takes."""

    max_processes: int | None = None
    """Maximum concurrent processes in the sandbox (threads do not
    count).  None means unlimited.  Enforced by the seccomp notif
    supervisor."""

    max_open_files: int | None = None
    """Maximum number of open file descriptors.  Enforced via
    RLIMIT_NOFILE (soft and hard) in the child: kernel-enforced,
    survives exec, inherited by descendants.  Clamped to the limits
    sandlock itself runs under, so it only ever caps, never grants.
    A budget against fd exhaustion rather than a confinement boundary:
    a sandbox launched by a privileged (root) supervisor keeps
    CAP_SYS_RESOURCE and can raise the cap back.  None = inherit system
    default."""

    max_cpu: int | None = None
    """CPU throttle as a percentage of one core (1–100).  E.g. ``50``
    means the sandbox process group gets at most 50% of one core.
    Enforced by the parent via SIGSTOP/SIGCONT cycling on the process
    group — applies to all processes in the sandbox collectively."""

    cpu_cores: Sequence[int] | None = None
    """CPU cores to pin the sandbox to.  When set, sched_setaffinity()
    is called in the child to restrict it to the specified cores.
    None = inherit parent affinity (unrestricted)."""

    num_cpus: int | None = None
    """Visible CPU count in /proc/cpuinfo.  When set, the sandbox sees
    a synthetic /proc/cpuinfo with only this many processor entries
    (renumbered 0..N-1).  Also virtualizes /proc/meminfo when
    max_memory is set.  Requires seccomp user notification (automatic)."""

    uname: Mapping[str, str] = field(default_factory=dict)
    """Kernel identity reported in place of the host's, keyed by
    ``struct utsname`` field: ``release``, ``version``, ``sysname``,
    ``machine``, ``domainname``.  Also answers the /proc/sys/kernel files
    and /proc/version that repeat them, e.g. ``{"release": "8.0.0"}``."""

    port_remap: bool = False
    """Enable transparent TCP port virtualization.  Each sandbox gets a
    full virtual port space — bind(3000) is silently remapped to a unique
    real port.  Inbound traffic to the virtual port is proxied to the
    real port automatically.  No network namespaces or root required."""

    # Deterministic execution
    random_seed: int | None = None
    """Seed for deterministic randomness. When set, getrandom() returns
    deterministic bytes from a seeded PRNG. Same seed = same output."""

    time_start: datetime | str | None = None
    """Start timestamp for time virtualization. When set, clock_gettime()
    and gettimeofday() return shifted time starting from this instant.
    Accepts an RFC 3339 string with an offset (``'2000-01-01T00:00:00Z'``)
    or an aware datetime. Time ticks at real speed from the given point."""

    no_randomize_memory: bool = False
    """Disable Address Space Layout Randomization (ASLR) inside the sandbox.
    When set, stack, heap, mmap, and shared library addresses are
    deterministic across runs.  Useful for reproducible builds and tests.
    Applied via personality(ADDR_NO_RANDOMIZE) — per-process, no root."""

    no_huge_pages: bool = False
    """Disable Transparent Huge Pages (THP) inside the sandbox.
    Prevents the kernel from silently promoting 4KB pages to 2MB huge
    pages, which causes nondeterministic memory layout, RSS measurements,
    and page fault timing.  Applied via prctl(PR_SET_THP_DISABLE)."""

    deterministic_dirs: bool = False
    """Return directory entries in a fixed order for deterministic readdir().
    Ensures ls, glob, os.listdir etc. return the same order regardless of
    filesystem internals or creation order. The order is stable, not
    alphabetical."""

    # GPU access
    gpu_devices: Sequence[int] | None = None
    """GPU device indices visible to the sandbox.  When set, Landlock
    rules are added for GPU device files (/dev/nvidia*, /dev/dri/*) and
    driver paths (/proc/driver/nvidia, /sys/bus/pci/devices), and
    ``CUDA_VISIBLE_DEVICES`` / ``ROCR_VISIBLE_DEVICES`` are set.
    ``None`` = no GPU access.  ``[]`` (empty list) = all GPUs visible."""

    # Optional chroot
    chroot: str | None = None
    """Path to chroot into before applying other confinement."""

    image: Image | None = field(default=None, metadata={"runtime": True})
    """Run inside a container image from :func:`sandlock.pull_image`.  Its
    env and working directory only fill what ``env`` and ``cwd`` leave
    unset.  A runtime kwarg: it names a local cache path, not policy."""

    fs_mount: Mapping[str, str] = field(default_factory=dict)
    """Map virtual paths to host directories inside chroot.
    Example: {"/work": "/host/sandbox/work"} makes /work inside the
    chroot resolve to /host/sandbox/work on the host."""

    fs_mount_ro: Mapping[str, str] = field(default_factory=dict)
    """Like ``fs_mount``, but writes under the virtual path are denied
    with EACCES. A virtual path may not appear in both mappings."""

    # Environment
    clean_env: bool = False
    """If True, start with a minimal environment (PATH, HOME, USER, TERM, LANG).
    If False (default), inherit the parent's full environment."""

    env: Mapping[str, str] = field(default_factory=dict)
    """Variables to set or override in the child.  Applied after clean_env."""


    uid: int | None = None
    """Map to the given UID inside a user namespace.  For example,
    ``uid=0`` gives fake root, ``uid=1000`` maps to UID 1000.
    The child has no real host privileges regardless of the mapped UID.
    Only effective when user namespaces are available."""

    gid: int | None = None
    """Map to the given GID inside the user namespace.  Must be set together
    with ``uid`` (both or neither).  An unprivileged user namespace maps a
    single id, so supplementary groups are not available."""

    # Seccomp user notification (filesystem virtualization)
    notif_policy: NotifPolicy | None = None
    """If set, enables a seccomp user notification supervisor that
    intercepts open/openat syscalls and applies path-based rules
    for /proc and /sys virtualization.  Requires Linux 5.6+."""

    # Working directory
    workdir: str | None = None
    """COW root directory.  Only controls which directory COW tracks —
    does NOT set the child's working directory.  Use ``cwd`` for that."""

    cwd: str | None = None
    """Child working directory (chdir target).  The child process starts
    in this directory.  Independent of ``workdir`` (COW root)."""

    # COW filesystem isolation
    fs_storage: str | None = None
    """Separate storage directory for the seccomp COW upper layer / deltas."""

    max_disk: str | int | None = None
    """Disk quota for COW storage (e.g. ``'1G'``, or int bytes).
    Enforced by the COW layer (returns ENOSPC)."""

    on_exit: BranchAction = BranchAction.COMMIT
    """Branch action on normal sandbox exit."""

    on_error: BranchAction = BranchAction.ABORT
    """Branch action on sandbox error/exception."""

    # Landlock protection opt-out — relax strict enforcement for the
    # named protections. See ``sandlock.Protection`` (the IntEnum mirror
    # of the C ABI ``sandlock_protection_t``).
    allow_degraded: Sequence[int] = field(default_factory=list)
    """Protections that may degrade silently on kernels that don't
    support them. Each entry is a :class:`sandlock.Protection` value.
    On a capable kernel the protection is still enforced strictly; on
    an older kernel it is skipped instead of failing the build.
    Idempotent / last-wins with :attr:`disable` (the later assignment
    for a given protection wins)."""

    disable: Sequence[int] = field(default_factory=list)
    """Protections that are never enforced, even on a host kernel that
    supports them. Each entry is a :class:`sandlock.Protection` value.
    Use this for a deliberate opt-out (e.g. to allow a workload to use
    a protection-incompatible feature). Idempotent / last-wins with
    :attr:`allow_degraded`."""

    # Runtime kwargs — not part of policy serialization.
    name: str | None = field(default=None, repr=False, metadata={"runtime": True})
    """Sandbox name (also exposed as the virtual hostname inside the sandbox).
    Auto-generated as ``sandbox-{pid}-{counter}`` when omitted."""

    registration: bool = field(default=True, metadata={"runtime": True})
    """Register this instance for discovery and control by name. False skips
    its name claim and control socket. Set before creation; running instances
    and other sandboxes are unaffected."""

    policy_fn: PolicyFn | None = field(default=None, repr=False, metadata={"runtime": True})
    """Optional callback for dynamic per-event policy decisions."""

    init_fn: Callable | None = field(default=None, repr=False, metadata={"runtime": True})
    """Callback run once in the template process before COW fork."""

    work_fn: Callable | None = field(default=None, repr=False, metadata={"runtime": True})
    """Callback run in each COW clone, receives clone_id as argument."""

    vfs_mounts: list = field(default_factory=list, repr=False, metadata={"runtime": True})
    """Read-only virtual filesystems, as ``(guest_path, vfs)`` pairs. Add them
    with :meth:`vfs_mount` and :meth:`vfs_files`."""

    def __post_init__(self):
        if self.policy_fn is not None and not isinstance(self.policy_fn, PolicyFn):
            raise TypeError("policy_fn must be a PolicyFn or None")
        # Validate name
        if self.name is not None:
            if not self.name:
                raise ValueError("sandbox name must not be empty")
            if "\0" in self.name:
                raise ValueError("sandbox name must not contain NUL bytes")
            if len(self.name.encode()) > 64:
                raise ValueError("sandbox name must be at most 64 bytes")
            if "/" in self.name:
                raise ValueError("sandbox name must not contain '/'")
            if self.name in (".", ".."):
                raise ValueError("sandbox name must not be '.' or '..'")
        self.on_exit = BranchAction(self.on_exit)
        self.on_error = BranchAction(self.on_error)
        # Runtime state — not dataclass fields, not serialized
        self._native = None   # _NativePolicy created lazily on first use
        self._handle = None   # live sandbox handle during start()/run()
        self._pending = None  # handle kept after a DEFER run until commit()/abort()
        self._process = None  # weakref to the live popen() Process; it OWNS its
                              # own handle (see `_popen_process`), this is only a
                              # non-owning busy marker
        self._restore_skipped = []  # SkippedFd entries from the last restore
        # Every native call on _handle except a wait runs under this lock, so
        # none can use a handle that shutdown() is freeing; waits only count
        # themselves in and out, so a signal can reach a blocked wait.
        self._idle = threading.Condition()
        self._waiting = 0

    @staticmethod
    def _next_name() -> str:
        """Generate a unique sandbox name: sandbox-{pid}-{counter}."""
        return f"sandbox-{os.getpid()}-{next(_name_counter)}"

    def _resolve_name(self) -> str:
        """Resolve sandbox name: explicit > auto-generated."""
        if self.name is not None:
            return self.name
        return self._next_name()

    def _ensure_native(self):
        """Build a fresh native policy from this dataclass.

        Rebuilds on every call so that mutations to config fields
        between lifecycle invocations (e.g. ``run()`` → mutate
        ``fs_readable`` → ``run()`` again) take effect on the next
        run. The Sandbox class is not frozen; a stale native cache
        would silently apply outdated config.
        """
        from ._sdk import _NativePolicy
        self._native = _NativePolicy.from_dataclass(self)
        return self._native

    # ------------------------------------------------------------------
    # Config helper methods
    # ------------------------------------------------------------------

    def vfs_mount(self, path: str, vfs) -> "Sandbox":
        """Mount a read-only :class:`sandlock.vfs.Vfs` at ``path``.

        ``path`` is an absolute guest path. Every ``open``, ``stat``,
        ``access``, ``readlink`` and directory listing under it is answered by
        ``vfs`` before the kernel would see it: the mount needs no
        ``fs_readable`` grant, and nothing the host has at ``path`` shows
        through. Writes fail with ``EROFS``. Returns ``self`` for chaining.
        """
        from .vfs import MemVfs, Vfs
        if not isinstance(vfs, (Vfs, MemVfs)):
            raise TypeError(f"vfs must be a sandlock.vfs.Vfs or MemVfs, got {type(vfs).__name__}")
        self.vfs_mounts.append((str(path), vfs))
        return self

    def vfs_files(self, path: str, files) -> "Sandbox":
        """Mount fixed files at ``path``: a mapping of paths relative to it to
        their content (``bytes`` or ``str``). Parent directories are implied.
        Served natively, without calling back into Python. Returns ``self``.
        """
        from .vfs import MemVfs
        return self.vfs_mount(path, MemVfs(files))

    def cpu_pct(self) -> int | None:
        """Return max_cpu as a clamped percentage (1–100), or None."""
        if self.max_cpu is None:
            return None
        return max(1, min(100, self.max_cpu))

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def _popen_process(self):
        """The live :meth:`popen` :class:`Process`, or ``None``. Held *weakly*:
        this is only a busy marker, so abandoning the ``Process`` still lets its
        ``__del__`` reap the child rather than the sandbox pinning it alive."""
        ref = self._process
        return ref() if ref is not None else None

    def _live_handle(self):
        """The handle owning the currently running child, from either source:
        the ``create``/``start``/``run``/``spawn`` lifecycle (``self._handle``) or
        a :meth:`popen` :class:`Process` (which owns its handle). Returns ``None``
        when nothing is running. This is the single source of truth for "busy"."""
        if self._handle is not None:
            return self._handle
        proc = self._popen_process()
        if proc is not None and proc._handle is not None:
            return proc._handle
        return None

    def _check_not_running(self) -> None:
        """Raise if any child is live, so a second lifecycle call can't leak the
        first handle or alias a running popen() child."""
        if self._live_handle() is not None:
            raise RuntimeError("sandbox is already running")
        if self._pending is not None:
            raise RuntimeError("sandbox has a pending branch; call commit() or abort() first")

    def _reject_if_popen(self) -> None:
        """Raise if the live child is driven by a :meth:`popen` :class:`Process`.
        The sandbox's own lifecycle methods (``wait``/``pause``/``resume``/``kill``)
        must not touch a handle the ``Process`` owns — freeing or signalling it
        behind the ``Process``'s back is exactly the aliasing this split avoids."""
        proc = self._popen_process()
        if proc is not None and proc._handle is not None:
            raise RuntimeError(
                "this sandbox is running a process started with popen(); manage it "
                "through the returned Process (proc.wait() / proc.kill()), not the "
                "sandbox"
            )

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        proc = self._popen_process()
        if proc is not None and proc._handle is not None:
            proc.__exit__(exc_type, exc_val, exc_tb)
        if self._handle is not None:
            try:
                self.shutdown()
            except Exception:
                pass
        # Freeing an undecided branch preserves it, same as KEEP.
        self._release_pending()
        return False

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def pid(self) -> int | None:
        """Main's PID until it exits, None otherwise. Reflects a running child
        from either the sandbox lifecycle or a live :meth:`popen` :class:`Process`."""
        proc = self._popen_process()
        if proc is not None:
            return proc.pid
        with self._idle:
            if self._handle is None:
                return None
            return _main_pid(self._handle)

    @property
    def is_running(self) -> bool:
        """True if a process is currently running in this sandbox (lifecycle or
        a live :meth:`popen` :class:`Process`)."""
        return self._live_handle() is not None

    @property
    def pending(self) -> bool:
        """True between a ``DEFER`` run's exit and :meth:`commit` / :meth:`abort`."""
        return self._pending is not None

    @property
    def upper_dir(self) -> str | None:
        """Where the pending branch keeps the new bytes of every added or
        modified file, laid out like ``workdir``. ``None`` unless pending."""
        if self._pending is None:
            return None
        from ._sdk import _lib, _read_handle_string
        return _read_handle_string(_lib.sandlock_handle_upper_dir, self._pending)

    def commit(self) -> None:
        """Merge the pending branch into ``workdir``.

        Blocks up to 5s on a workdir another sandbox is merging into. Raises
        :class:`BranchError` if the merge fails; the branch is then preserved
        on disk. Last-writer-wins against anything that changed the workdir
        since the run.
        """
        from ._sdk import _lib
        from .exceptions import BranchError

        handle = self._require_pending()
        try:
            rc = _lib.sandlock_handle_commit(handle)
        finally:
            self._release_pending()
        if rc != 0:
            raise BranchError("commit failed; the change set is preserved on disk")

    def abort(self) -> None:
        """Discard the pending branch."""
        from ._sdk import _lib

        handle = self._require_pending()
        try:
            _lib.sandlock_handle_abort(handle)
        finally:
            self._release_pending()

    def _require_pending(self):
        if self._pending is None:
            raise RuntimeError("no pending branch; only a DEFER run that has exited has one")
        return self._pending

    def _release_pending(self) -> None:
        if self._pending is None:
            return
        from ._sdk import _lib
        try:
            _lib.sandlock_handle_free(self._pending)
        finally:
            self._pending = None

    def _park_or_free(self, handle) -> None:
        """After a wait: keep a handle whose branch is deferred, free any other."""
        from ._sdk import _lib
        if _lib.sandlock_handle_pending(handle):
            self._pending = handle
        else:
            _lib.sandlock_handle_free(handle)

    # ------------------------------------------------------------------
    # Execution methods
    # ------------------------------------------------------------------

    def run(self, cmd: Sequence[str], timeout: float | None = None):
        """Run ``cmd`` in this sandbox and return a ``Result``.

        Spawns the command, waits for it to complete (optionally with a
        timeout), and returns the result.  This is the common one-shot case.

        For explicit lifecycle control (``pause`` / ``resume`` / ``kill``),
        use ``start()`` then the lifecycle methods.

        Args:
            cmd: Command and arguments to execute.
            timeout: Maximum execution time in seconds. The process is
                killed and a timeout result is returned if exceeded.
                None means no timeout.
        """
        from ._sdk import _lib, _make_argv, Result, ExitReason

        self._check_not_running()

        native = self._ensure_native()
        argv, argc = _make_argv(list(cmd))
        resolved_name = self._resolve_name()

        # Create (parked) so PID is available for pause/resume, then start.
        # The one-shot run path immediately drives wait on this same Python
        # thread, so it can use the FFI current-thread runtime and avoid
        # eager Tokio worker-thread creation.
        self._handle = _lib.sandlock_create_for_run(
            native.ptr, _encode(resolved_name), argv, argc,
        )
        if not self._handle:
            return Result(success=False, exit_code=-1, error="sandlock_create failed")
        if _lib.sandlock_start(self._handle) != 0:
            _lib.sandlock_handle_free(self._handle)
            self._handle = None
            return Result(success=False, exit_code=-1, error="sandlock_start failed")

        handle, self._handle = self._handle, None
        try:
            try:
                _wait(handle, timeout)
                timed_out = False
            except TimeoutError:
                timed_out = True
            result = _take_result(_lib.sandlock_handle_shutdown(handle))
        except RuntimeError as e:
            return Result(success=False, exit_code=-1, error=str(e))
        finally:
            self._park_or_free(handle)
        if timed_out:
            result.exit_code, result.success, result.reason, result.signal = -1, False, ExitReason.TIMEOUT, -1
        return result

    def run_with_handlers(
        self,
        cmd: Sequence[str],
        handlers: Sequence,
        name: str | None = None,
    ):
        """Run ``cmd`` under this sandbox with extra seccomp-notif handlers.

        ``handlers`` is a sequence of ``(syscall, Handler)`` pairs.
        ``syscall`` is either a syscall name (``str``, e.g. ``"openat"``)
        resolved for the host architecture, or a raw kernel syscall
        number (``int``). Prefer the name — raw numbers are
        architecture-specific. A name sandlock cannot resolve raises
        ``ValueError``; syscalls sandlock does not filter (e.g.
        ``getpid``) are not name-resolvable and must be passed as an
        ``int``. ``Handler`` is an instance of
        :class:`sandlock.handler.Handler`; see that class for handler
        semantics.

        Ownership of every ``Handler`` is held by the sandlock supervisor
        for the duration of the run; the Python-side reference is held in
        an internal registry and released when the run completes (success
        or failure).

        The underlying C ABI builds and drives its own runtime for each
        call. Do not invoke this method from a thread that already runs a
        Tokio runtime — the FFI panics in that case, and the panic
        propagates as a Python exception via ``extern "C-unwind"``.

        Args:
            cmd: Command and arguments to execute.
            handlers: Sequence of ``(syscall, Handler)`` pairs, where
                ``syscall`` is a name (``str``) or raw number (``int``).
            name: Optional sandbox name. ``None`` resolves to the same
                auto-generated name as :meth:`run`.

        Returns:
            A :class:`Result` describing the run.
        """
        import ctypes

        from . import _handler_ffi
        from ._sdk import (
            _SandlockHandlerRegistration,
            _encode,
            _lib,
            _make_argv,
            _read_result_bytes,
            _read_result_changes,
            Result,
            ExitReason,
        )

        self._check_not_running()

        # Resolve syscall keys (str name -> host-arch number, int as is)
        # up front: an unknown name fails loudly here, before any native
        # policy is built or any handler container is allocated.
        handlers = [(_resolve_syscall(key), h) for key, h in list(handlers)]
        native = self._ensure_native()
        argv, argc = _make_argv(list(cmd))
        resolved_name = name if name is not None else self._resolve_name()

        trampoline = _handler_ffi._make_trampoline()
        ud_drop = _handler_ffi._make_ud_drop()

        # Build the registration array. Handler containers allocated here
        # are consumed by sandlock_run_with_handlers — on a successful or
        # failed call the supervisor frees them (and fires ud_drop). We
        # must NOT call sandlock_handler_free on any container handed in.
        regs = (_SandlockHandlerRegistration * len(handlers))()
        registered_ids: list[int] = []
        # ``i`` is referenced in the rollback path; keep it bound even if
        # ``handlers`` is empty and the loop never runs.
        i = 0
        # A container produced by sandlock_handler_new but not yet stored
        # into ``regs`` is owned by neither the regs array nor the
        # supervisor. Track it here so the rollback path can free it;
        # clear it back to None the instant ownership moves into regs.
        container = None
        try:
            for i, (syscall_nr, handler) in enumerate(handlers):
                hid = _handler_ffi._register_handler(handler)
                registered_ids.append(hid)
                container = _lib.sandlock_handler_new(
                    trampoline,
                    ctypes.c_void_p(hid),
                    ud_drop,
                    int(handler.on_exception),
                )
                if not container:
                    raise RuntimeError(
                        "sandlock_handler_new returned NULL for syscall "
                        f"{syscall_nr}"
                    )
                regs[i].syscall_nr = int(syscall_nr)
                regs[i].handler = container
                # Ownership now lives in regs[i]; clear the pending ref so
                # the rollback path does not double-free it (regs[i] is
                # already covered by the range(i) loop below).
                container = None
        except BaseException:
            # Roll back: free every handler container already allocated
            # in this loop. sandlock_handler_free fires the container's
            # ud_drop, which removes that handler from the registry — so
            # we must NOT also call _unregister_handler for those.
            #
            # BaseException (not Exception) so a KeyboardInterrupt or
            # SystemExit raised mid-loop still triggers cleanup before it
            # propagates.
            for j in range(i):
                if regs[j].handler:
                    _lib.sandlock_handler_free(regs[j].handler)
            # A container created by sandlock_handler_new in the failing
            # iteration but not yet stored into regs[i]. With syscall
            # numbers resolved up front, no step currently sits between
            # the alloc and the store that can raise — but this stays as
            # forward defense (a future fallible step there would leak
            # the container otherwise). It is owned by nothing else, so
            # free it here. After a successful store ``container`` is
            # None, so this branch never double-frees a container
            # already covered above.
            if container:
                _lib.sandlock_handler_free(container)
            # The current slot `i` registered a handler id but its
            # container's ud_drop will never fire (either no container
            # was created, or the one created above is freed by hand and
            # its ud_drop only clears that same id) — drop it by hand.
            if i < len(registered_ids):
                _handler_ffi._unregister_handler(registered_ids[i])
            raise

        name_b = _encode(resolved_name)
        try:
            result_p = _lib.sandlock_run_with_handlers(
                native.ptr,
                name_b,
                argv,
                argc,
                regs,
                len(handlers),
            )
        finally:
            # The registry exists only to route dispatch DURING the run;
            # once sandlock_run_with_handlers returns, no handler can be
            # invoked again. On the normal and early-return paths the
            # supervisor has already fired every ud_drop, emptying these
            # slots. On a panic — the entry point is extern "C-unwind",
            # so a panic (e.g. called from within an existing Tokio
            # runtime) propagates here as a Python exception — it may
            # not have. Sweep unconditionally so a panic cannot orphan
            # entries in the process-global registry;
            # _unregister_handler is idempotent (pop(.., None)), so this
            # is a no-op on the paths where ud_drop already ran.
            for hid in registered_ids:
                _handler_ffi._unregister_handler(hid)
        # Ownership of every container has transferred to the supervisor.

        if not result_p:
            return Result(
                success=False,
                exit_code=-1,
                error="sandlock_run_with_handlers failed",
            )

        exit_code = _lib.sandlock_result_exit_code(result_p)
        success = _lib.sandlock_result_success(result_p)
        reason = ExitReason(_lib.sandlock_result_reason(result_p))
        signal = _lib.sandlock_result_signal(result_p)
        stdout = _read_result_bytes(result_p, _lib.sandlock_result_stdout_bytes)
        stderr = _read_result_bytes(result_p, _lib.sandlock_result_stderr_bytes)
        changes = _read_result_changes(result_p)
        _lib.sandlock_result_free(result_p)

        return Result(
            success=bool(success),
            exit_code=exit_code,
            reason=reason,
            signal=signal,
            stdout=stdout,
            stderr=stderr,
            changes=changes,
        )

    def create(self, cmd: Sequence[str]) -> None:
        """Fork the sandboxed child and install policy. The child is
        parked between policy install and ``execve``; call ``start()``
        to release it.

        ``pid`` is available after this call. The child is not running
        user code yet -- it is blocked inside the sandlock supervisor
        waiting for ``start()``.

        Raises:
            RuntimeError: If a process is already running.
        """
        from ._sdk import _lib, _make_argv

        self._check_not_running()

        native = self._ensure_native()
        argv, argc = _make_argv(list(cmd))
        resolved_name = self._resolve_name()

        self._handle = _lib.sandlock_create(
            native.ptr, _encode(resolved_name), argv, argc,
        )
        if not self._handle:
            raise RuntimeError("sandlock_create failed")

    def start(self) -> None:
        """Release a previously ``create()``d child to ``execve`` the
        configured command.

        Raises:
            RuntimeError: If no child has been created.
        """
        from ._sdk import _lib

        with self._idle:
            if self._handle is None:
                raise RuntimeError("sandbox has not been created")
            if _lib.sandlock_start(self._handle) != 0:
                _lib.sandlock_handle_free(self._handle)
                self._handle = None
                raise RuntimeError("sandlock_start failed")

    def spawn(self, cmd: Sequence[str]) -> None:
        """Spawn ``cmd`` in the sandbox without waiting for it to finish.

        Sugar for ``create(cmd) + start()``. After calling ``spawn()``,
        use ``pid``, ``pause()``, ``resume()``, ``kill()``, and ``wait()``
        to manage the process lifecycle.

        Raises:
            RuntimeError: If a process is already running.
        """
        self.create(cmd)
        self.start()

    def wait(self, timeout: float | None = None) -> "ExitStatus":
        """Wait for the main process and return its :class:`ExitStatus`.

        Background jobs stay supervised until :meth:`shutdown`. A timeout
        raises ``TimeoutError`` and leaves the session running. Repeated
        calls return the same status.

        Raises:
            RuntimeError: If the sandbox is not running, or a :meth:`popen`
                :class:`Process` owns the child (wait on that Process instead).
        """
        return self._wait_for(timeout, join=False)

    def join(self, timeout: float | None = None) -> "ExitStatus":
        """Like :meth:`wait`, but also wait until every background job has
        exited, so a following :meth:`shutdown` has nothing to kill. A timeout
        raises ``TimeoutError`` and leaves the session running."""
        return self._wait_for(timeout, join=True)

    def _wait_for(self, timeout, join):
        self._reject_if_popen()
        with self._idle:
            handle = self._handle
            if handle is None:
                raise RuntimeError("sandbox is not running")
            self._waiting += 1
        try:
            return _wait(handle, timeout, join)
        finally:
            with self._idle:
                self._waiting -= 1
                self._idle.notify_all()

    def shutdown(self) -> "Result":
        """Kill what is left of the session, wait until it has no process, and
        return the :class:`Result` with captured output and changes. A wait
        blocked on another thread is ended first."""
        from ._sdk import _lib
        self._reject_if_popen()
        with self._idle:
            handle = self._handle
            if handle is None:
                raise RuntimeError("sandbox is not running")
            if self._waiting:
                _send_signal(handle, "sandlock_handle_kill")
            while self._waiting:
                self._idle.wait()
            self._handle = None
            try:
                return _take_result(_lib.sandlock_handle_shutdown(handle))
            finally:
                self._park_or_free(handle)

    def process_groups(self) -> list[int]:
        """Sorted ids of the session's process groups that still have members."""
        self._reject_if_popen()
        with self._idle:
            if self._handle is None:
                raise RuntimeError("sandbox is not running")
            return _process_groups(self._handle)

    def popen(
        self,
        cmd: Sequence[str],
        stdin: StdioMode = StdioMode.INHERIT,
        stdout: StdioMode = StdioMode.INHERIT,
        stderr: StdioMode = StdioMode.INHERIT,
    ) -> "Process":
        """Spawn a confined process with per-stream stdio and return a live
        :class:`Process` whose piped streams the caller reads/writes while it runs.

        The streaming counterpart of :meth:`run`: instead of buffering output
        until the child exits, each stream set to :attr:`StdioMode.PIPED` is
        handed back as a file object on the returned ``Process`` (``.stdin`` /
        ``.stdout`` / ``.stderr``); ``INHERIT``/``NULL`` streams are ``None``.
        Use it to drive a request/response protocol over stdio while the process
        is alive (an MCP or LSP server, a REPL, JSON-RPC).

        All streams default to :attr:`StdioMode.INHERIT` (parity with
        :class:`subprocess.Popen`); pass :attr:`StdioMode.PIPED` for exactly the
        streams you want to drive.

        Deadlock warning (as with :class:`subprocess.Popen`): if you write to a
        piped ``stdin`` you own it -- close it before :meth:`Process.wait` or a
        child that reads to EOF (e.g. ``cat``) never exits and the wait blocks
        forever; likewise drain a piped ``stdout``/``stderr`` before waiting or a
        child that fills the pipe buffer blocks on write. ``Process`` is a
        context manager that closes the streams and reaps the child on exit.

        The ``Result`` returned by :meth:`Process.wait` carries *no* captured
        ``stdout``/``stderr`` (they were streamed to you as fds) — read the output
        off ``proc.stdout``/``proc.stderr``, not off the result.

        Raises:
            RuntimeError: If a process is already running, or the spawn failed.
            ValueError: If a stdio argument is not a valid :class:`StdioMode`.
        """
        import ctypes
        from ._sdk import _lib, _make_argv

        self._check_not_running()

        # Normalize/validate up front: StdioMode(x) accepts a StdioMode or its int
        # discriminant and raises ValueError on anything else, so a bad mode fails
        # clearly in Python instead of as an opaque null handle across the FFI.
        stdin, stdout, stderr = StdioMode(stdin), StdioMode(stdout), StdioMode(stderr)

        native = self._ensure_native()
        argv, argc = _make_argv(list(cmd))
        resolved_name = self._resolve_name()

        fd_in = ctypes.c_int(-1)
        fd_out = ctypes.c_int(-1)
        fd_err = ctypes.c_int(-1)
        # The handle is owned by the returned Process, not the Sandbox: it is
        # never stored in self._handle. self._process (set below) is the busy
        # marker (`_live_handle`), so a stale Process can never alias a later
        # child through the sandbox.
        handle = _lib.sandlock_popen(
            native.ptr,
            _encode(resolved_name),
            argv,
            argc,
            int(stdin),
            int(stdout),
            int(stderr),
            ctypes.byref(fd_in),
            ctypes.byref(fd_out),
            ctypes.byref(fd_err),
        )
        if not handle:
            raise RuntimeError("sandlock_popen failed")

        try:
            proc = Process(self, handle, fd_in.value, fd_out.value, fd_err.value)
        except BaseException:
            # Wrapping the fds failed after the child was spawned. Process.__init__
            # already closed any fds it opened; free the handle (which reaps the
            # child) so the Sandbox is left clean and reusable.
            _lib.sandlock_handle_free(handle)
            raise
        self._process = weakref.ref(proc)
        return proc

    def run_interactive(self, cmd: Sequence[str]) -> int:
        """Run with inherited stdio. Returns exit code."""
        from ._sdk import _lib, _make_argv

        native = self._ensure_native()
        argv, argc = _make_argv(list(cmd))
        return _lib.sandlock_run_interactive(
            native.ptr, _encode(self._resolve_name()), argv, argc,
        )

    def cmd(self, args: list[str]) -> "Stage":
        """Bind a command to this sandbox, returning a lazy Stage."""
        from ._sdk import Stage
        return Stage(self, args)

    def fork(self, n: int) -> "ForkResult":
        """Create N COW clones. init_fn runs once, work_fn in each clone.

        Requires ``init_fn`` and ``work_fn`` passed to ``Sandbox()``.

        Returns ForkResult with clone PIDs.

        Example::

            sb = Sandbox(
                fs_readable=[...],
                init_fn=lambda: load_model(),
                work_fn=lambda clone_id: rollout(clone_id),
            )
            clones = sb.fork(1000)
        """
        from ._sdk import _lib, _INIT_FN_TYPE, _WORK_FN_TYPE, ForkResult, _make_argv, _encode as _sdk_encode

        if self.init_fn is None or self.work_fn is None:
            raise RuntimeError("fork() requires init_fn and work_fn in Sandbox()")

        native = self._ensure_native()

        c_init = _INIT_FN_TYPE(self.init_fn)
        _user_work = self.work_fn
        def _flushing_work(clone_id):
            import sys, os, io
            sys.stdout = io.TextIOWrapper(io.FileIO(1, 'w', closefd=False), line_buffering=True)
            _user_work(clone_id)
            sys.stdout.flush()
        c_work = _WORK_FN_TYPE(_flushing_work)
        self._c_init = c_init  # prevent GC
        self._c_work = c_work

        sb_ptr = _lib.sandlock_new_with_fns(
            native.ptr, _encode(self._resolve_name()), c_init, c_work,
        )
        if not sb_ptr:
            raise RuntimeError("sandlock_new_with_fns failed")

        fork_result = _lib.sandlock_fork(sb_ptr, n)

        _lib.sandlock_wait(sb_ptr)
        _lib.sandlock_sandbox_free(sb_ptr)

        if not fork_result:
            return ForkResult(None, [], native)

        count = _lib.sandlock_fork_result_count(fork_result)
        pids = [_lib.sandlock_fork_result_pid(fork_result, i) for i in range(count)]

        return ForkResult(fork_result, pids, native)

    def reduce(self, cmd: list[str], fork_result: "ForkResult") -> "Result":
        """Reduce: read clone stdout pipes, feed to reducer stdin.

        Args:
            cmd: Reducer command (receives combined clone output on stdin).
            fork_result: ForkResult from fork().

        Returns:
            Result with reducer's stdout/stderr.

        Example::

            clones = mapper.fork(4)
            result = reducer.reduce(["python3", "sum.py"], clones)
        """
        from ._sdk import _lib, _make_argv, _read_result_bytes, Result, ExitReason

        if fork_result._ptr is None:
            return Result(success=False, exit_code=-1, error="no fork result")

        native = self._ensure_native()
        argv, argc = _make_argv(cmd)
        result_p = _lib.sandlock_reduce(
            fork_result._ptr, native.ptr, _encode(self._resolve_name()), argv, argc,
        )
        fork_result._ptr = None  # consumed by reduce

        if not result_p:
            return Result(success=False, exit_code=-1, error="reduce failed")

        exit_code = _lib.sandlock_result_exit_code(result_p)
        success = _lib.sandlock_result_success(result_p)
        reason = ExitReason(_lib.sandlock_result_reason(result_p))
        signal = _lib.sandlock_result_signal(result_p)
        stdout = _read_result_bytes(result_p, _lib.sandlock_result_stdout_bytes)
        stderr = _read_result_bytes(result_p, _lib.sandlock_result_stderr_bytes)
        _lib.sandlock_result_free(result_p)

        return Result(
            success=bool(success),
            exit_code=exit_code,
            reason=reason,
            signal=signal,
            stdout=stdout,
            stderr=stderr,
        )

    # ------------------------------------------------------------------
    # Lifecycle methods
    # ------------------------------------------------------------------

    def _signal(self, name: str) -> None:
        self._reject_if_popen()
        with self._idle:
            if self._handle is None:
                raise RuntimeError("sandbox is not running")
            _send_signal(self._handle, name)

    def pause(self) -> None:
        """Send SIGSTOP to every process group of the session. Raises
        RuntimeError if a :meth:`popen` Process owns the child."""
        self._signal("sandlock_handle_pause")

    def resume(self) -> None:
        """Send SIGCONT to every process group of the session. Raises
        RuntimeError if a :meth:`popen` Process owns the child."""
        self._signal("sandlock_handle_resume")

    def kill(self) -> None:
        """Send SIGKILL to every process group of the session. Raises
        RuntimeError if a :meth:`popen` Process owns the child (call
        ``proc.kill()`` instead)."""
        self._signal("sandlock_handle_kill")

    def ports(self) -> dict[int, int]:
        """Return current port mappings {virtual_port: real_port}.

        Only contains entries where the real port differs from the virtual
        port (i.e., where a remap occurred). Empty if port_remap is disabled
        or no ports have been remapped. Works for a running child from either
        the lifecycle or a live :meth:`popen` :class:`Process`.
        """
        proc = self._popen_process()
        if proc is not None:
            # The Process owns the handle; its ports() reads it under the lock so
            # this can't race a concurrent shutdown() freeing it.
            return proc.ports()
        with self._idle:
            # The wait holds the native sandbox; only signals may run beside it.
            if self._handle is None or self._waiting:
                return _no_port_mappings()
            return _read_port_mappings(self._handle)

    def checkpoint(
        self,
        save_fn: "Callable[[], bytes] | None" = None,
    ) -> "Checkpoint":
        """Capture a checkpoint of the running sandbox.

        The sandbox is frozen (SIGSTOP + fork-hold), state is captured
        via ptrace + /proc, then thawed.

        Args:
            save_fn: Optional callback that returns application-level
                state bytes. Called after OS-level capture; the result
                is stored in ``checkpoint.app_state``. Use this for
                state that ptrace can't see (caches, session data, etc.).

        Returns:
            Checkpoint with process state, memory, fds, and optional app state.

        Raises:
            RuntimeError: If the sandbox is not running or capture fails.
        """
        from ._sdk import _lib, Checkpoint

        # A popen() Process owns its handle; checkpoint (SIGSTOP + ptrace freeze)
        # would fight the streaming Process for it, so reject rather than reach
        # past it — consistent with wait/pause/resume/kill.
        self._reject_if_popen()
        with self._idle:
            if self._handle is None:
                raise RuntimeError("sandbox is not running (use start() or run() first)")
            if self._waiting:
                raise RuntimeError("cannot checkpoint while a wait() is in progress")
            ptr = _lib.sandlock_handle_checkpoint(self._handle)
        if not ptr:
            raise RuntimeError("checkpoint capture failed")
        cp = Checkpoint(ptr)
        if save_fn is not None:
            cp.app_state = save_fn()
        return cp

    def restore_interactive(self, cp: "Checkpoint") -> None:
        """Restore a checkpoint into a fresh, fully-sandboxed process.

        The checkpoint image is injected over a parked child, which resumes
        at the saved program counter under the full confinement. The sandbox
        is running when this returns (no ``start()`` needed); manage it with
        ``pid`` / ``pause()`` / ``resume()`` / ``kill()`` / ``wait()`` as
        usual. This restores the OS-level process image; for application
        state carried in ``app_state``, see ``Checkpoint.load``'s
        ``restore_fn``. Fds that
        could not be transparently restored are reported by
        :attr:`restore_skipped`.

        x86_64 and riscv64. The checkpoint is rebuilt by ``execve``-ing a
        freestanding restore stub into a fresh, already-confined process, so
        the restored program gets an address space holding only its own image
        and a fresh kernel vDSO. The vDSO is relocated onto the
        checkpoint-recorded base, so ordinary libc programs resume and keep
        making vDSO calls. Assumes the restore runs on the same kernel that
        took the checkpoint.

        Args:
            cp: Checkpoint to restore, from :meth:`checkpoint` or
                ``Checkpoint.load``.

        Raises:
            RuntimeError: If a process is already running in this sandbox,
                or the restore fails.
        """
        import ctypes

        from ._sdk import _lib, SkippedFd

        self._check_not_running()
        native = self._ensure_native()
        handle = _lib.sandlock_restore_interactive(
            native.ptr, _encode(self._resolve_name()), cp._ptr,
        )
        if not handle:
            raise RuntimeError("checkpoint restore failed")
        self._handle = handle
        # Copy the skipped-fd diagnostics out eagerly: the native entries live
        # on the handle, which shutdown() frees.
        skipped = []
        for i in range(_lib.sandlock_handle_restore_skipped_len(handle)):
            fd = _lib.sandlock_handle_restore_skipped_fd(handle, i)
            raw = _lib.sandlock_handle_restore_skipped_path(handle, i)
            path = ""
            if raw:
                c_str = ctypes.cast(raw, ctypes.c_char_p)
                if c_str.value:
                    path = c_str.value.decode("utf-8", errors="replace")
                _lib.sandlock_string_free(c_str)
            skipped.append(SkippedFd(fd=fd, path=path))
        self._restore_skipped = skipped

    @property
    def restore_skipped(self) -> "list[SkippedFd]":
        """Fds the last :meth:`restore_interactive` could not transparently
        recreate (sockets, pipes, memfds, pseudo-filesystem paths); the
        restored process runs without them. Empty if this sandbox never
        restored a checkpoint or every fd was restored."""
        return list(self._restore_skipped)


def _no_port_mappings() -> dict[str, dict[int, int]]:
    return {"tcp": {}, "udp": {}}


def _read_port_mappings(handle) -> dict[str, dict[int, int]]:
    """Decode per-protocol {virtual: real} port mappings for a live handle. Shared by
    ``Sandbox.ports`` and ``Process.ports``; the caller must hold whatever lock
    guards ``handle`` while invoking this."""
    from ._sdk import _lib
    c_str = _lib.sandlock_handle_port_mappings(handle)
    if not c_str:
        return _no_port_mappings()
    try:
        import json
        raw = json.loads(c_str.decode())
        return {
            protocol: {int(k): v for k, v in raw.get(protocol, {}).items()}
            for protocol in ("tcp", "udp")
        }
    finally:
        _lib.sandlock_string_free(c_str)


def _encode(s: str) -> bytes:
    """Encode a string to UTF-8 bytes, rejecting NUL bytes."""
    if isinstance(s, str):
        result = s.encode("utf-8")
    elif isinstance(s, bytes):
        result = s
    else:
        result = str(s).encode("utf-8")
    if b'\x00' in result:
        raise ValueError(f"NUL byte in string argument: {result!r}")
    return result


def _resolve_syscall(key) -> int:
    """Resolve a handler-registration key to a kernel syscall number.

    ``key`` is either:

    * an ``int`` — a raw kernel syscall number, used as is; or
    * a ``str`` — a syscall name (e.g. ``"openat"``), resolved for the
      host architecture so callers need not hard-code arch-specific
      numbers.

    A numeric string (e.g. ``"257"``) is treated as a name, not a
    number — it will not resolve; pass an ``int`` for a raw number.

    Raises ``ValueError`` for a name sandlock cannot resolve (syscalls
    sandlock does not filter, e.g. ``getpid``, are not name-resolvable
    and must be passed as an ``int``), and ``TypeError`` for any other
    key type.
    """
    # bool is an int subclass: True/False would otherwise slip through
    # the int branch and resolve to syscalls 1/0 (write/read) — a silent
    # wrong registration. Reject before the int check.
    if isinstance(key, bool):
        raise TypeError(
            "syscall key must be a name (str) or number (int), not bool"
        )
    if isinstance(key, str):
        from ._sdk import _lib
        nr = _lib.sandlock_syscall_nr(_encode(key))
        if nr < 0:
            raise ValueError(
                f"unknown syscall name {key!r}: sandlock cannot resolve it "
                f"— pass the raw kernel syscall number as an int instead"
            )
        return nr
    if isinstance(key, int):
        return key
    raise TypeError(
        f"syscall key must be a name (str) or number (int), "
        f"got {type(key).__name__}"
    )


class Process:
    """A live confined process with caller-owned stdio, returned by
    :meth:`Sandbox.popen`.

    ``.stdin`` / ``.stdout`` / ``.stderr`` are unbuffered binary file objects
    for streams opened with :attr:`StdioMode.PIPED`, else ``None``. The session
    keeps running until :meth:`shutdown` is called or the ``Process`` context
    manager exits. Prefer the context manager, which closes the streams and
    reaps the session even on error::

        with sandbox.popen(["cat"], stdin=StdioMode.PIPED,
                           stdout=StdioMode.PIPED) as proc:
            proc.stdin.write(b"hi\\n")
            proc.stdin.close()          # EOF so cat exits
            data = proc.stdout.read()
            status = proc.wait()
    """

    def __init__(self, sandbox: "Sandbox", handle, stdin_fd: int, stdout_fd: int, stderr_fd: int):
        import os
        import threading
        from ._sdk import _lib

        self._sandbox = sandbox
        # As on Sandbox: native calls other than a wait run under the lock, and
        # waits only count themselves in and out.
        self._idle = threading.Condition()
        self._waiting = 0
        # The handle is set only AFTER the fds are wrapped below: if an
        # fdopen raises, this Process never takes ownership, so popen()'s caller
        # frees the handle exactly once (no double free via __del__).
        self._handle = None
        self._result = None
        self.stdin = self.stdout = self.stderr = None
        # os.fdopen takes ownership of each fd: closing the stream closes the fd,
        # so a Process that is closed/exited never leaks the pipe ends. Wrap the
        # three fds so that if a later fdopen raises, the streams already opened
        # are closed and the not-yet-wrapped raw fds are closed too — no fd is
        # leaked on the error path.
        specs = ((stdin_fd, "wb"), (stdout_fd, "rb"), (stderr_fd, "rb"))
        opened: list = []
        try:
            for fd, mode in specs:
                opened.append(os.fdopen(fd, mode, buffering=0) if fd >= 0 else None)
        except BaseException:
            for stream in opened:
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            for fd, _mode in specs[len(opened):]:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise
        self.stdin, self.stdout, self.stderr = opened
        # Take ownership now that construction can no longer fail.
        self._handle = handle

    @property
    def pid(self) -> int | None:
        """Main's PID until it exits, else ``None``."""
        with self._idle:
            if self._handle is None:
                return None
            return _main_pid(self._handle)

    def ports(self) -> dict[str, dict[int, int]]:
        """Current virtual→real port mappings while running, keyed by ``"tcp"``
        and ``"udp"`` (needs ``port_remap``); both empty otherwise, and while a
        :meth:`wait` holds the session."""
        with self._idle:
            if self._handle is None or self._waiting:
                return _no_port_mappings()
            return _read_port_mappings(self._handle)

    def kill(self) -> None:
        """SIGKILL every process group of the session; safe from another thread
        while :meth:`wait` blocks. A no-op after :meth:`shutdown`."""
        with self._idle:
            if self._handle is not None:
                _send_signal(self._handle, "sandlock_handle_kill")

    def process_groups(self) -> list[int]:
        """Sorted ids of the session's process groups that still have members."""
        with self._idle:
            if self._handle is None:
                raise RuntimeError("process is not running")
            return _process_groups(self._handle)

    def wait(self, timeout: float | None = None) -> "ExitStatus":
        """Wait for the main process and return its :class:`ExitStatus`.

        A still-open piped ``stdin`` is closed first so a child that reads to EOF
        can exit. Background jobs stay supervised until :meth:`shutdown`. A
        timeout raises ``TimeoutError`` and leaves the session running.
        """
        return self._wait_for(timeout, join=False)

    def join(self, timeout: float | None = None) -> "ExitStatus":
        """Like :meth:`wait`, but also wait until every background job has
        exited, so a following :meth:`shutdown` has nothing to kill."""
        return self._wait_for(timeout, join=True)

    def _wait_for(self, timeout, join):
        from ._sdk import ExitStatus
        with self._idle:
            handle = self._handle
            if handle is None:
                if self._result is not None:
                    return ExitStatus(self._result.success, self._result.exit_code,
                                      self._result.reason, self._result.signal)
                raise RuntimeError("process is not running")
            self._waiting += 1
        if self.stdin is not None and not self.stdin.closed:
            try:
                self.stdin.close()
            except OSError:
                pass
        try:
            return _wait(handle, timeout, join)
        finally:
            with self._idle:
                self._waiting -= 1
                self._idle.notify_all()

    def shutdown(self) -> "Result":
        """Kill what is left of the session, wait until it has no process, and
        return its :class:`Result`. The result carries no ``stdout``/``stderr``:
        those were streamed to you. A repeated call returns the same result."""
        from ._sdk import _lib
        with self._idle:
            handle = self._handle
            if handle is None:
                if self._result is not None:
                    return self._result
                raise RuntimeError("process is not running")
            if self._waiting:
                _send_signal(handle, "sandlock_handle_kill")
            while self._waiting:
                self._idle.wait()
            self._handle = None
            try:
                self._result = _take_result(_lib.sandlock_handle_shutdown(handle))
            finally:
                self._sandbox._park_or_free(handle)
                # Guard: the weakref may already be dead during __del__.
                if self._sandbox._popen_process() is self:
                    self._sandbox._process = None
            return self._result

    def __enter__(self) -> "Process":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        # End the session so no confined process is left behind, then close
        # every stream we own.
        if self._handle is not None:
            try:
                self.shutdown()
            except Exception:
                pass
        for stream in (self.stdin, self.stdout, self.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass

    def __del__(self):
        # Safety net for a Process dropped without shutdown()/context: a live handle
        # would otherwise leak the confined child + its runtime and wedge the
        # Sandbox in "already running". Reap it, warning like subprocess.Popen so
        # the missing wait()/`with` is visible. __del__ must never raise, and may
        # run during interpreter shutdown when imports/globals are gone — so this
        # is strictly best-effort inside a broad guard.
        try:
            if getattr(self, "_handle", None) is None:
                return
            import warnings

            warnings.warn(
                "Process was not shut down or used as a context manager; "
                "reaping the confined session. Use `with sandbox.popen(...)` or "
                "call shutdown().",
                ResourceWarning,
                stacklevel=2,
            )
            self.shutdown()
        except Exception:
            pass


def _wait(handle, timeout, join=False):
    import ctypes
    import math
    from ._sdk import _c_result_p, _lib, ExitReason, ExitStatus
    ms = 0 if timeout is None else max(1, math.ceil(timeout * 1000))
    ptr = _c_result_p()
    name = "sandlock_handle_join" if join else "sandlock_handle_wait"
    rc = getattr(_lib, name)(handle, ms, ctypes.byref(ptr))
    if rc == 1:
        raise TimeoutError("session still has processes" if join else "main process has not exited")
    if rc != 0:
        raise RuntimeError(f"{name} failed")
    try:
        return ExitStatus(
            success=bool(_lib.sandlock_result_success(ptr)),
            exit_code=_lib.sandlock_result_exit_code(ptr),
            reason=ExitReason(_lib.sandlock_result_reason(ptr)),
            signal=_lib.sandlock_result_signal(ptr),
        )
    finally:
        _lib.sandlock_result_free(ptr)


def _take_result(ptr):
    from ._sdk import _lib, _read_result_bytes, _read_result_changes, Result, ExitReason
    if not ptr:
        raise RuntimeError("sandlock_handle_shutdown failed")
    try:
        return Result(
            success=bool(_lib.sandlock_result_success(ptr)),
            exit_code=_lib.sandlock_result_exit_code(ptr),
            reason=ExitReason(_lib.sandlock_result_reason(ptr)),
            signal=_lib.sandlock_result_signal(ptr),
            stdout=_read_result_bytes(ptr, _lib.sandlock_result_stdout_bytes),
            stderr=_read_result_bytes(ptr, _lib.sandlock_result_stderr_bytes),
            changes=_read_result_changes(ptr),
        )
    finally:
        _lib.sandlock_result_free(ptr)


def _process_groups(handle):
    import ctypes
    import json
    from ._sdk import _lib
    ptr = _lib.sandlock_handle_process_groups(handle)
    if not ptr:
        raise RuntimeError("process group inspection failed")
    try:
        return json.loads(ctypes.string_at(ptr))
    finally:
        _lib.sandlock_string_free(ctypes.cast(ptr, ctypes.c_char_p))


def _main_pid(handle):
    from ._sdk import _lib
    return _lib.sandlock_handle_pid(handle) or None


def _send_signal(handle, name):
    from ._sdk import _lib
    if getattr(_lib, name)(handle) != 0:
        raise RuntimeError("sandbox signal failed")
