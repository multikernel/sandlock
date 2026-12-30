// Package sandlock provides Go bindings for sandlock, a lightweight Linux
// process sandbox built on Landlock, seccomp-bpf, and seccomp user
// notification. It binds the sandlock C ABI (libsandlock_ffi) via cgo and
// mirrors the Python SDK's Sandbox surface.
//
// The bindings are Linux-only. By default the runtime requires Linux 6.12+
// (Landlock ABI v6); use the AllowDegraded or Disable fields to run on older
// kernels by degrading or disabling the v6-only protections. See the project
// README for the full kernel feature matrix.
//
// # Building
//
// cgo links against libsandlock_ffi, which is produced by the Rust workspace:
//
//	make ffi        # writes target/release/libsandlock_ffi.so and its soname link
//	cd go && go test ./...
//
// The default cgo link flags resolve the library relative to this package
// (../target/release). Build from a checkout of the sandlock repository, or
// adjust the link flags for an installed library.
//
// # Quick start
//
//	sb := &sandlock.Sandbox{
//	    FSReadable: []string{"/usr", "/lib", "/lib64", "/bin", "/etc"},
//	    FSWritable: []string{"/tmp"},
//	}
//	res, err := sb.Run(context.Background(), "echo", "hello")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Printf("%d: %s", res.ExitCode, res.Stdout)
package sandlock

import (
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// BranchAction is the action taken on a copy-on-write working-directory
// branch when the sandbox exits. The zero value, BranchActionDefault, leaves
// the choice to sandlock's own defaults (commit on success, abort on error).
type BranchAction uint8

const (
	// BranchActionDefault defers to sandlock's built-in default.
	BranchActionDefault BranchAction = iota
	// BranchActionCommit merges the branch's writes into the parent on exit.
	BranchActionCommit
	// BranchActionAbort discards all of the branch's writes on exit.
	BranchActionAbort
	// BranchActionKeep leaves the branch on disk for recovery tooling.
	BranchActionKeep
	// BranchActionDefer holds the branch on the Process for Commit or Abort.
	// Only Spawn and Popen can honor it; Run rejects it.
	BranchActionDefer
)

// SyscallCategory is the high-level category of an intercepted syscall event.
type SyscallCategory uint8

const (
	// CategoryFilesystem covers filesystem operations such as openat and unlinkat.
	CategoryFilesystem SyscallCategory = iota
	// CategoryNetwork covers network operations such as connect and bind.
	CategoryNetwork
	// CategoryProcess covers process creation such as clone and fork.
	CategoryProcess
	// CategoryExec covers execve and execveat, the only events carrying Argv.
	CategoryExec
)

// String returns the category name used by the Python SDK.
func (c SyscallCategory) String() string {
	switch c {
	case CategoryFilesystem:
		return "filesystem"
	case CategoryNetwork:
		return "network"
	case CategoryProcess:
		return "process"
	case CategoryExec:
		return "exec"
	default:
		return "unknown"
	}
}

// SyscallEvent is a policy_fn event delivered by the sandbox supervisor.
//
// Path strings are intentionally absent. Path-based access control belongs in
// Landlock rules (FSReadable, FSWritable, FSDenied). Argv is populated only for
// execve/execveat events, where sandlock freezes sibling tasks before exposing
// it to the policy callback.
type SyscallEvent struct {
	Syscall   string
	Category  SyscallCategory
	PID       uint32
	ParentPID uint32
	Host      string
	Port      uint16
	Denied    bool
	Argv      []string
}

// ArgvContains reports whether any argv element contains sub.
func (e SyscallEvent) ArgvContains(sub string) bool {
	for _, arg := range e.Argv {
		if strings.Contains(arg, sub) {
			return true
		}
	}
	return false
}

// PolicyDecision is the result returned by a PolicyFunc.
type PolicyDecision struct {
	code  int32
	grant *Permissions
}

// Allow returns a decision that allows the syscall.
func Allow() PolicyDecision { return PolicyDecision{} }

// Deny returns a decision that denies the syscall with EPERM.
func Deny() PolicyDecision { return PolicyDecision{code: -1} }

// Audit returns a decision that allows the syscall and flags it for audit.
func Audit() PolicyDecision { return PolicyDecision{code: -2} }

// DenyWith returns a decision that denies the syscall with errnoValue.
func DenyWith(errnoValue int) PolicyDecision {
	if errnoValue <= 0 {
		return Deny()
	}
	return PolicyDecision{code: int32(errnoValue)}
}

// Grant returns a decision that widens the live rules to p for good, within
// PolicyFn.Approvable, then allows. A grant outside it denies the syscall.
func Grant(p Permissions) PolicyDecision { return PolicyDecision{grant: &p} }

// PolicyContext lets a PolicyFunc adjust selected live policy state.
//
// A PolicyContext is valid only during the PolicyFunc call that received it.
// Do not retain it after the callback returns.
type PolicyContext struct {
	ptr unsafe.Pointer
}

// PolicyFunc is a dynamic policy callback invoked from sandlock's policy-fn
// worker thread. Callbacks may be invoked concurrently with other sandbox
// activity, so captured state should be synchronized when mutated.
type PolicyFunc func(event SyscallEvent, ctx *PolicyContext) PolicyDecision

// DeferredPolicyFunc is a policy callback that may keep a held syscall's
// Approval and resolve it later from any goroutine. approval is nil for
// observation-only events.
type DeferredPolicyFunc func(event SyscallEvent, ctx *PolicyContext, approval *Approval)

// Approval is the pending verdict of one held syscall. Resolve it once, or
// Close it to deny; an Approval dropped unanswered is denied when collected.
type Approval struct {
	mu  sync.Mutex
	ptr unsafe.Pointer
}

// NoTimeout disables the verdict deadline for a PolicyFn.
const NoTimeout time.Duration = -1

// PolicyFn groups a dynamic policy callback with its held-verdict settings.
// Exactly one of Callback and Deferred must be set.
type PolicyFn struct {
	Callback PolicyFunc
	Deferred DeferredPolicyFunc
	// VerdictTimeout includes queue time. Zero uses five seconds; a negative
	// value, conventionally NoTimeout, disables the deadline.
	VerdictTimeout time.Duration
	// Events limits delivery to these categories; empty means all. Syscalls
	// outside them are not intercepted for the callback.
	Events []SyscallCategory
	// Approvable is the most an approval may open beyond NetAllow.
	// Destinations here but not yet allowed are held for the callback.
	Approvable *Permissions
}

// Permissions are rules in the Sandbox vocabulary.
type Permissions struct {
	// NetAllow uses Sandbox.NetAllow syntax. Runtime calls reject hostnames;
	// an empty list means no destination.
	NetAllow []string
}

// Protection identifies a single Landlock protection whose enforcement
// posture can be opted out of via the Sandbox AllowDegraded / Disable fields.
// The values match the sandlock C ABI discriminants.
type Protection uint32

const (
	ProtectionFSRefer                 Protection = 0 // file reparenting (Landlock ABI v2)
	ProtectionFSTruncate              Protection = 1 // truncate(2) (ABI v3)
	ProtectionNetTCP                  Protection = 2 // TCP bind/connect (ABI v4)
	ProtectionFSIoctlDev              Protection = 3 // device ioctl(2) (ABI v5)
	ProtectionSignalScope             Protection = 4 // signal scoping (ABI v6)
	ProtectionAbstractUnixSocketScope Protection = 5 // abstract UNIX socket scoping (ABI v6)
)

// Sandbox holds the policy configuration for confining a process. Every field
// is optional; an unset field means "no restriction" unless documented
// otherwise. sandlock's default syscall blocklist is always applied.
//
// A Sandbox value carries no runtime state: Run and RunInteractive build a
// fresh native policy on each call, so a single Sandbox may be reused
// and shared across goroutines. Use Spawn for explicit process lifecycle
// control, which returns an independent *Process handle.
type Sandbox struct {
	// Filesystem (Landlock).
	FSReadable []string // paths the sandbox may read (and execute)
	FSWritable []string // paths the sandbox may read and write
	FSDenied   []string // paths explicitly denied

	Workdir string // copy-on-write root; enables COW protection of this tree
	Cwd     string // child working directory (chdir target)
	Chroot  string // path to chroot into before applying confinement

	// FSMount maps virtual paths inside the chroot to host directories,
	// like a bind mount without kernel mounts or root.
	FSMount map[string]string

	// FSMountRO is FSMount for mounts whose writes fail with EACCES. A
	// virtual path may not appear in both maps.
	FSMountRO map[string]string

	// Image runs the sandbox inside a container image from PullImage. Its
	// Env and WorkingDir only fill what Env and Cwd leave unset.
	Image *Image

	// Protection opt-out (Landlock per-protection posture).
	//
	// By default every protection is enforced strictly, which requires the
	// host kernel to support it (the highest floor is ABI v6); on an older
	// kernel a strict protection it cannot satisfy makes the build fail.
	// AllowDegraded marks protections to enforce where the host supports them
	// and silently skip otherwise; Disable turns them off entirely. Together
	// they let a sandbox run on a kernel below the default v6 floor.
	//
	// A protection listed in both fields is disabled: Disable is applied
	// last and takes precedence.
	AllowDegraded []Protection
	Disable       []Protection

	// Network.
	//
	// NetAllow entries are outbound endpoint rules. The bare form is TCP
	// ("api.openai.com:443", "github.com:22,443", ":53"); a target may be a
	// host, IP, or CIDR ("10.0.0.0/8:443", "[2606:4700::/32]:443"), and
	// scheme prefixes opt other protocols in ("tcp://", "udp://host:port",
	// "udp://*", "icmp://host", "icmp://*"). Empty denies all outbound.
	NetAllow []string
	// NetDeny is the inverse of NetAllow: default-allow networking, block
	// these targets. Same grammar as NetAllow except targets must be a
	// literal IP/CIDR or "*" (no hostnames; use HTTPDeny for domains).
	// When combined with NetAllow, denied destinations win.
	NetDeny []string
	// NetAllowBind lists TCP ports the sandbox may bind/listen on
	// (default-deny). Each entry is a comma-separated list of single ports
	// or inclusive "lo-hi" ranges ("8080", "3000-3010", "8080,9000-9005").
	// Only the "*" wildcard allows binding any port and it cannot be mixed
	// with port entries (a listed "0" authorizes only bind(0)).
	// When combined with NetDenyBind, denied ports win.
	NetAllowBind []string
	// NetDenyBind is the inverse of NetAllowBind: default-allow binding,
	// deny these TCP ports (same port syntax). When combined with
	// NetAllowBind, denied ports win.
	NetDenyBind []string
	PortRemap   bool // transparent per-sandbox TCP port virtualization

	// HTTP ACL (method + host + path rules via a transparent proxy).
	HTTPAllow   []string // allow rules, "METHOD host/path"
	HTTPDeny    []string // deny rules, checked before allow rules
	HTTPPorts   []uint16 // ports to intercept (defaults to 80, plus 443 with a CA)
	HTTPCAFile  string   // PEM CA certificate for HTTPS MITM
	HTTPKeyFile string   // PEM CA private key (required with HTTPCAFile)
	// HTTPInjectCA lists trust bundles that get the MITM CA's certificate
	// appended when the sandboxed process opens them; the files on disk do not
	// change. Without HTTPCAFile, sandlock generates a CA for the run.
	HTTPInjectCA []string
	HTTPCAOut    string // write the MITM CA's public certificate (PEM) to this path

	// Resource limits.
	MaxMemory    string   // e.g. "512M"; empty = unlimited
	MaxDisk      string   // disk quota for COW storage, e.g. "1G"
	MaxProcesses uint32   // peak concurrent process cap; 0 = unlimited
	MaxCPU       uint8    // CPU throttle, percent of one core (1-100); 0 = unset
	MaxOpenFiles uint32   // RLIMIT_NOFILE soft+hard in the child, clamped to sandlock's own limits; 0 = inherit
	CPUCores     []uint32 // cores to pin to via sched_setaffinity
	NumCPUs      uint32   // synthetic /proc/cpuinfo processor count; 0 = unset
	GPUDevices   []uint32 // GPU device indices to expose; nil = none

	// Syscall filtering (on top of sandlock's default blocklist).
	ExtraAllowSyscalls []string // syscall groups to allow, e.g. "sysv_ipc"
	ExtraDenySyscalls  []string // extra syscall names to block

	// Determinism.
	RandomSeed        *uint64 // seed getrandom() deterministically
	TimeStart         string  // virtual clock start, RFC 3339, e.g. "2000-01-01T00:00:00Z"
	NoRandomizeMemory bool    // disable ASLR
	NoHugePages       bool    // disable transparent huge pages
	DeterministicDirs bool    // sort readdir() entries

	// Environment.
	CleanEnv bool              // start from a minimal environment
	Env      map[string]string // variables to set/override in the child

	// Kernel identity reported by uname() and the /proc files that repeat
	// it, keyed by utsname field: release, version, sysname, machine,
	// domainname. Unset fields show the host's values.
	Uname map[string]string

	// Misc.
	UID        *int // map to this UID inside a user namespace; nil = unset
	GID        *int // map to this GID inside the user namespace; must be set together with UID
	NoCoredump bool // disable core dumps and restrict /proc/pid access

	// Copy-on-write branch handling.
	FSStorage string       // storage directory for COW deltas
	OnExit    BranchAction // branch action on normal exit
	OnError   BranchAction // branch action on error exit

	// Name is the sandbox name and its virtual hostname inside the sandbox.
	// Empty auto-generates "sandbox-{pid}".
	Name string

	// DisableRegistration skips this instance's name claim and control socket.
	// Set before spawning; existing processes and other sandboxes are unaffected.
	DisableRegistration bool `json:"-"`

	// PolicyFn receives dynamic syscall events and may return an allow/deny
	// decision or modify live policy through the supplied context.
	PolicyFn *PolicyFn
}

// ExitReason is why a sandboxed process terminated. It mirrors the C
// sandlock_exit_reason enum. Linux bottoms both a timeout and an OOM kill out in
// SIGKILL, so there is no distinct OOM reason: a timeout sandlock enforced is
// ReasonTimeout, any other kill is ReasonKilled.
type ExitReason uint32

const (
	// ReasonExited: exited normally with a code (Result.ExitCode).
	ReasonExited ExitReason = 0
	// ReasonSignaled: terminated by a signal (Result.Signal).
	ReasonSignaled ExitReason = 1
	// ReasonKilled: killed with no recoverable signal number.
	ReasonKilled ExitReason = 2
	// ReasonTimeout: a run exceeded its timeout and was killed.
	ReasonTimeout ExitReason = 3
)

// ExitStatus describes the main process; its session may still be running.
type ExitStatus struct {
	ExitCode int
	Reason   ExitReason
	Signal   int
	Success  bool
}

// Result is the outcome of a captured run.
type Result struct {
	ExitCode int        // process exit code, or -1 if terminated abnormally
	Reason   ExitReason // why the process terminated (exit / signal / kill / timeout)
	Signal   int        // signal number for a ReasonSignaled result, else -1
	Success  bool       // true when the process exited 0
	Stdout   []byte     // captured standard output
	Stderr   []byte     // captured standard error
	Changes  []Change   // what the run did to its COW branch; empty without Workdir
}

// Image is a container image unpacked by PullImage.
type Image struct {
	Rootfs string      `json:"rootfs"`
	Config ImageConfig `json:"config"`
}

// ImageConfig is how an image expects to be run.
type ImageConfig struct {
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	Env        []string `json:"env,omitempty"` // "KEY=VALUE" entries
	WorkingDir string   `json:"working_dir,omitempty"`
}

// DefaultCmd is Entrypoint followed by Cmd, or /bin/sh when the image sets
// neither.
func (c ImageConfig) DefaultCmd() []string {
	cmd := append(append([]string{}, c.Entrypoint...), c.Cmd...)
	if len(cmd) == 0 {
		return []string{"/bin/sh"}
	}
	return cmd
}

// StdioMode selects how one of a Popen'd process's standard streams is wired.
// The values are the stable ABI discriminants shared with the C/Rust core.
type StdioMode uint32

const (
	// StdioInherit shares the parent's fd (the child writes to the same
	// terminal/file). It is the zero value, so an unset stream inherits.
	StdioInherit StdioMode = 0
	// StdioPiped connects the stream to a pipe; Popen hands the caller the
	// owning end as an *os.File on the returned Process.
	StdioPiped StdioMode = 1
	// StdioNull connects the stream to /dev/null.
	StdioNull StdioMode = 2
)

// Stdio selects the wiring of a Popen'd process's three standard streams. The
// zero value wires all three as StdioInherit, matching Spawn.
type Stdio struct {
	Stdin  StdioMode
	Stdout StdioMode
	Stderr StdioMode
}

// ChangeKind classifies a filesystem change a run made to its COW branch.
type ChangeKind byte

const (
	ChangeAdded    ChangeKind = 'A'
	ChangeModified ChangeKind = 'M'
	ChangeDeleted  ChangeKind = 'D'
)

// EntryKind classifies one side of a Change; values mirror sandlock_entry_kind.
type EntryKind uint32

const (
	EntryFile EntryKind = iota
	EntryDir
	EntrySymlink
	EntryOther // fifo, socket, or device node: no bytes, only a mode
)

// Entry is one side of a Change.
type Entry struct {
	Kind   EntryKind
	Mode   os.FileMode // permission bits
	Size   int64       // byte length for a file; 0 otherwise
	Digest *[32]byte   // SHA-256 of the bytes; files only
	Target string      // link target, verbatim; symlinks only
}

func (e *Entry) sameContent(o *Entry) bool {
	if e.Kind != o.Kind || e.Target != o.Target || (e.Digest == nil) != (o.Digest == nil) {
		return false
	}
	return e.Digest == nil || *e.Digest == *o.Digest
}

// Change is one filesystem change a run made to its COW branch.
type Change struct {
	Path   string // path relative to the working directory
	Before *Entry // the workdir entry when the run first touched the path; nil if absent
	After  *Entry // the branch entry when the change set was read; nil if removed
}

// Kind is derived from which sides are present.
func (c Change) Kind() ChangeKind {
	switch {
	case c.After == nil:
		return ChangeDeleted
	case c.Before == nil:
		return ChangeAdded
	default:
		return ChangeModified
	}
}

// ContentUnchanged reports both sides present with the same kind and bytes
// or target: a touch, a mode change, or a rewrite with identical contents.
func (c Change) ContentUnchanged() bool {
	return c.Before != nil && c.After != nil && c.Before.sameContent(c.After)
}

// TypeChanged reports both sides present with different kinds.
func (c Change) TypeChanged() bool {
	return c.Before != nil && c.After != nil && c.Before.Kind != c.After.Kind
}

func (c Change) String() string {
	return string(c.Kind()) + "  " + c.Path
}

// Renames pairs each deleted file with the added file carrying the same
// digest, as {old, new}. A digest seen more than once on either side is
// ambiguous and left unpaired.
func Renames(changes []Change) [][2]string {
	unique := func(pick func(Change) (*Entry, *Entry)) map[[32]byte]*string {
		out := map[[32]byte]*string{}
		for _, c := range changes {
			entry, other := pick(c)
			if entry == nil || other != nil || entry.Digest == nil {
				continue
			}
			if _, dup := out[*entry.Digest]; dup {
				out[*entry.Digest] = nil
			} else {
				path := c.Path
				out[*entry.Digest] = &path
			}
		}
		return out
	}
	deleted := unique(func(c Change) (*Entry, *Entry) { return c.Before, c.After })
	added := unique(func(c Change) (*Entry, *Entry) { return c.After, c.Before })
	var pairs [][2]string
	for d, old := range deleted {
		if new, ok := added[d]; ok && old != nil && new != nil {
			pairs = append(pairs, [2]string{*old, *new})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0] < pairs[j][0] })
	return pairs
}
