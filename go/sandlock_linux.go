//go:build linux

package sandlock

/*
// Build flags (include path plus link flags) are supplied by build-tagged
// companion files: cgo_pkgconfig.go by default (resolves the installed library
// via pkg-config) and cgo_repo.go under `-tags sandlock_repo` (resolves the
// library from this checkout's target/release without installing).
//
// The C declarations come from the cbindgen-generated header, so the cgo
// prototypes stay in lock-step with crates/sandlock-ffi automatically.
#include <errno.h>
#include <stdlib.h>
#include "sandlock.h"

extern void goDeferredPolicyCallback(sandlock_event_t *event, sandlock_ctx_t *ctx, sandlock_approval_t *approval, void *user_data);
extern void goPolicyDrop(void *user_data);
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// hasNUL reports whether s contains an interior NUL byte, which cannot survive
// the conversion to a C string.
func hasNUL(s string) bool { return strings.IndexByte(s, 0) >= 0 }

func cbool(v bool) C.bool { return C.bool(v) }

var (
	nextPolicyCallbackID atomic.Uint64
	policyCallbacks      sync.Map // uint64 -> PolicyFunc or DeferredPolicyFunc
)

func registerPolicyCallback(fn any) unsafe.Pointer {
	id := nextPolicyCallbackID.Add(1)
	userData := C.malloc(C.size_t(unsafe.Sizeof(C.uint64_t(0))))
	if userData == nil {
		panic("sandlock: failed to allocate policy callback handle")
	}
	*(*C.uint64_t)(userData) = C.uint64_t(id)
	policyCallbacks.Store(id, fn)
	return userData
}

func unregisterPolicyCallback(userData unsafe.Pointer) {
	if userData == nil {
		return
	}
	policyCallbacks.Delete(uint64(*(*C.uint64_t)(userData)))
	C.free(userData)
}

func policyCallbackID(userData unsafe.Pointer) uint64 {
	if userData == nil {
		return 0
	}
	return uint64(*(*C.uint64_t)(userData))
}

func policyEventFromC(ev *C.sandlock_event_t) SyscallEvent {
	if ev == nil {
		return SyscallEvent{}
	}
	out := SyscallEvent{
		Syscall:   C.GoString(ev.syscall),
		Category:  SyscallCategory(ev.category),
		PID:       uint32(ev.pid),
		ParentPID: uint32(ev.parent_pid),
		Port:      uint16(ev.port),
		Denied:    bool(ev.denied),
	}
	if ev.host != nil {
		out.Host = C.GoString(ev.host)
	}
	if ev.argv != nil && ev.argc > 0 {
		args := unsafe.Slice((**C.char)(unsafe.Pointer(ev.argv)), int(ev.argc))
		out.Argv = make([]string, 0, len(args))
		for _, arg := range args {
			if arg != nil {
				out.Argv = append(out.Argv, C.GoString(arg))
			}
		}
	}
	return out
}

//export goDeferredPolicyCallback
func goDeferredPolicyCallback(event *C.sandlock_event_t, ctx *C.sandlock_ctx_t, approval *C.sandlock_approval_t, userData unsafe.Pointer) {
	var a *Approval
	if approval != nil {
		a = &Approval{ptr: unsafe.Pointer(approval)}
		runtime.SetFinalizer(a, (*Approval).Close)
	}
	defer func() {
		if recover() != nil {
			a.Close()
		}
	}()

	fn, ok := policyCallbacks.Load(policyCallbackID(userData))
	if !ok {
		a.Close()
		return
	}
	fn.(DeferredPolicyFunc)(policyEventFromC(event), &PolicyContext{ptr: unsafe.Pointer(ctx)}, a)
}

// Resolve answers the held syscall with decision. A refused Grant denies
// the syscall and returns ErrNotApprovable, ErrInvalidRule or
// ErrInvalidString.
func (a *Approval) Resolve(decision PolicyDecision) error {
	ptr := (*C.sandlock_approval_t)(a.take())
	if ptr == nil {
		return ErrApprovalAnswered
	}
	if decision.grant == nil {
		C.sandlock_approval_resolve(ptr, C.int32_t(decision.code))
		return nil
	}
	err := withNetAllow(decision.grant.NetAllow, func(specs **C.char, n C.uint32_t) C.int {
		return C.sandlock_approval_grant_net_allow(ptr, specs, n)
	})
	if err == ErrInvalidString {
		C.sandlock_approval_resolve(ptr, C.int32_t(Deny().code))
	}
	return err
}

// IsCancelled reports that shutdown or the verdict timeout already decided
// the syscall, so resolving no longer matters.
func (a *Approval) IsCancelled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ptr == nil || bool(C.sandlock_approval_is_cancelled((*C.sandlock_approval_t)(a.ptr)))
}

// Close denies the held syscall unless it was already resolved.
func (a *Approval) Close() {
	if ptr := a.take(); ptr != nil {
		C.sandlock_approval_free((*C.sandlock_approval_t)(ptr))
	}
}

func (a *Approval) take() unsafe.Pointer {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ptr := a.ptr
	a.ptr = nil
	return ptr
}

//export goPolicyDrop
func goPolicyDrop(userData unsafe.Pointer) {
	unregisterPolicyCallback(userData)
}

// validateStrings rejects any configuration string carrying a NUL byte before
// a builder is allocated. The FFI has no builder-free entry point, so a failure
// partway through building would leak the builder; validating up front keeps
// buildPolicy infallible with respect to string conversion.
func (s *Sandbox) validateStrings() error {
	groups := [][]string{
		s.FSReadable, s.FSWritable, s.FSDenied,
		s.NetAllow, s.NetDeny, s.NetAllowBind, s.NetDenyBind,
		s.HTTPAllow, s.HTTPDeny, s.HTTPInjectCA,
		s.ExtraAllowSyscalls, s.ExtraDenySyscalls,
		s.approvableNetAllow(),
		{s.Workdir, s.Cwd, s.Chroot, s.FSStorage, s.MaxMemory, s.MaxDisk,
			s.TimeStart, s.HTTPCAFile, s.HTTPKeyFile, s.HTTPCAOut, s.Name},
	}
	for _, g := range groups {
		for _, v := range g {
			if hasNUL(v) {
				return ErrInvalidString
			}
		}
	}
	for _, m := range []map[string]string{s.FSMount, s.FSMountRO, s.Env, s.Uname} {
		for k, v := range m {
			if hasNUL(k) || hasNUL(v) {
				return ErrInvalidString
			}
		}
	}
	if img := s.Image; img != nil {
		c := img.Config
		for _, g := range [][]string{{img.Rootfs, c.WorkingDir}, c.Entrypoint, c.Cmd, c.Env} {
			for _, v := range g {
				if hasNUL(v) {
					return ErrInvalidString
				}
			}
		}
	}
	return nil
}

func (s *Sandbox) approvableNetAllow() []string {
	if s.PolicyFn == nil || s.PolicyFn.Approvable == nil {
		return nil
	}
	return s.PolicyFn.Approvable.NetAllow
}

// buildPolicy translates the Sandbox configuration into a native policy handle.
// The returned pointer must be released with C.sandlock_sandbox_free.
func (s *Sandbox) buildPolicy() (*C.sandlock_sandbox_t, error) {
	if s.PolicyFn != nil && (s.PolicyFn.Callback == nil) == (s.PolicyFn.Deferred == nil) {
		return nil, fmt.Errorf("sandlock: PolicyFn needs exactly one of Callback and Deferred")
	}
	if err := s.validateStrings(); err != nil {
		return nil, err
	}
	for _, a := range []BranchAction{s.OnExit, s.OnError} {
		if a > BranchActionDefer {
			return nil, fmt.Errorf("sandlock: invalid BranchAction %d", a)
		}
	}

	b := C.sandlock_sandbox_builder_new()
	b = C.sandlock_sandbox_builder_registration(b, cbool(!s.DisableRegistration))

	// str calls a one-string builder setter, freeing the C string afterward.
	str := func(fn func(*C.sandlock_builder_t, *C.char) *C.sandlock_builder_t, val string) {
		c := C.CString(val)
		b = fn(b, c)
		C.free(unsafe.Pointer(c))
	}

	for _, p := range s.FSReadable {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_fs_read(b, c)
		}, p)
	}
	for _, p := range s.FSWritable {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_fs_write(b, c)
		}, p)
	}
	for _, p := range s.FSDenied {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_fs_deny(b, c)
		}, p)
	}
	if s.Workdir != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_workdir(b, c)
		}, s.Workdir)
	}
	if s.Cwd != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_cwd(b, c)
		}, s.Cwd)
	}
	if s.Chroot != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_chroot(b, c)
		}, s.Chroot)
	}
	if s.Image != nil {
		// Marshalling plain strings and slices cannot fail. A builder the FFI
		// rejects comes back NULL, and the final build reports the failure.
		data, _ := json.Marshal(s.Image)
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_image(b, c)
		}, string(data))
	}
	for vp, hp := range s.FSMount {
		cv, ch := C.CString(vp), C.CString(hp)
		b = C.sandlock_sandbox_builder_fs_mount(b, cv, ch)
		C.free(unsafe.Pointer(cv))
		C.free(unsafe.Pointer(ch))
	}
	for vp, hp := range s.FSMountRO {
		cv, ch := C.CString(vp), C.CString(hp)
		b = C.sandlock_sandbox_builder_fs_mount_ro(b, cv, ch)
		C.free(unsafe.Pointer(cv))
		C.free(unsafe.Pointer(ch))
	}

	// Network.
	for _, spec := range s.NetAllow {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_net_allow(b, c)
		}, spec)
	}
	for _, spec := range s.NetDeny {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_net_deny(b, c)
		}, spec)
	}
	for _, spec := range s.NetAllowBind {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_net_allow_bind(b, c)
		}, spec)
	}
	for _, spec := range s.NetDenyBind {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_net_deny_bind(b, c)
		}, spec)
	}
	if s.PortRemap {
		b = C.sandlock_sandbox_builder_port_remap(b, cbool(true))
	}

	// Protection opt-out (Landlock per-protection posture).
	for _, p := range s.AllowDegraded {
		b = C.sandlock_sandbox_builder_allow_degraded(b, C.uint32_t(p))
	}
	for _, p := range s.Disable {
		b = C.sandlock_sandbox_builder_disable(b, C.uint32_t(p))
	}

	// HTTP ACL.
	for _, r := range s.HTTPAllow {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_http_allow(b, c)
		}, r)
	}
	for _, r := range s.HTTPDeny {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_http_deny(b, c)
		}, r)
	}
	for _, p := range s.HTTPPorts {
		b = C.sandlock_sandbox_builder_http_port(b, C.uint16_t(p))
	}
	if s.HTTPCAFile != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_http_ca(b, c)
		}, s.HTTPCAFile)
	}
	if s.HTTPKeyFile != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_http_key(b, c)
		}, s.HTTPKeyFile)
	}
	for _, p := range s.HTTPInjectCA {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_http_inject_ca(b, c)
		}, p)
	}
	if s.HTTPCAOut != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_http_ca_out(b, c)
		}, s.HTTPCAOut)
	}

	// Resource limits.
	if s.MaxMemory != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_max_memory(b, c)
		}, s.MaxMemory)
	}
	if s.MaxDisk != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_max_disk(b, c)
		}, s.MaxDisk)
	}
	if s.MaxProcesses > 0 {
		b = C.sandlock_sandbox_builder_max_processes(b, C.uint32_t(s.MaxProcesses))
	}
	if s.MaxCPU > 0 {
		b = C.sandlock_sandbox_builder_max_cpu(b, C.uint8_t(s.MaxCPU))
	}
	if s.MaxOpenFiles > 0 {
		b = C.sandlock_sandbox_builder_max_open_files(b, C.uint(s.MaxOpenFiles))
	}
	if s.NumCPUs > 0 {
		b = C.sandlock_sandbox_builder_num_cpus(b, C.uint32_t(s.NumCPUs))
	}
	if len(s.CPUCores) > 0 {
		b = C.sandlock_sandbox_builder_cpu_cores(b, (*C.uint32_t)(unsafe.Pointer(&s.CPUCores[0])), C.uint32_t(len(s.CPUCores)))
	}
	if s.GPUDevices != nil {
		var ptr *C.uint32_t
		if len(s.GPUDevices) > 0 {
			ptr = (*C.uint32_t)(unsafe.Pointer(&s.GPUDevices[0]))
		}
		b = C.sandlock_sandbox_builder_gpu_devices(b, ptr, C.uint32_t(len(s.GPUDevices)))
	}

	// Syscall filtering.
	if len(s.ExtraDenySyscalls) > 0 {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_extra_deny_syscalls(b, c)
		}, strings.Join(s.ExtraDenySyscalls, ","))
	}
	if len(s.ExtraAllowSyscalls) > 0 {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_extra_allow_syscalls(b, c)
		}, strings.Join(s.ExtraAllowSyscalls, ","))
	}

	// Determinism.
	if s.RandomSeed != nil {
		b = C.sandlock_sandbox_builder_random_seed(b, C.uint64_t(*s.RandomSeed))
	}
	if s.TimeStart != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_time_start(b, c)
		}, s.TimeStart)
	}
	if s.NoRandomizeMemory {
		b = C.sandlock_sandbox_builder_no_randomize_memory(b, cbool(true))
	}
	if s.NoHugePages {
		b = C.sandlock_sandbox_builder_no_huge_pages(b, cbool(true))
	}
	if s.DeterministicDirs {
		b = C.sandlock_sandbox_builder_deterministic_dirs(b, cbool(true))
	}

	// Environment.
	if s.CleanEnv {
		b = C.sandlock_sandbox_builder_clean_env(b, cbool(true))
	}
	for k, v := range s.Env {
		ck, cv := C.CString(k), C.CString(v)
		b = C.sandlock_sandbox_builder_env_var(b, ck, cv)
		C.free(unsafe.Pointer(ck))
		C.free(unsafe.Pointer(cv))
	}
	for field, value := range s.Uname {
		cf, cv := C.CString(field), C.CString(value)
		b = C.sandlock_sandbox_builder_uname(b, cf, cv)
		C.free(unsafe.Pointer(cf))
		C.free(unsafe.Pointer(cv))
	}

	// Misc.
	if s.UID != nil || s.GID != nil {
		if s.UID == nil || s.GID == nil {
			freeBuilderViaBuild(b)
			return nil, fmt.Errorf("UID and GID must both be set (or both unset)")
		}
		b = C.sandlock_sandbox_builder_user(b, C.uint32_t(*s.UID), C.uint32_t(*s.GID))
	}
	if s.NoCoredump {
		b = C.sandlock_sandbox_builder_no_coredump(b, cbool(true))
	}

	// Copy-on-write branch handling.
	if s.FSStorage != "" {
		str(func(b *C.sandlock_builder_t, c *C.char) *C.sandlock_builder_t {
			return C.sandlock_sandbox_builder_fs_storage(b, c)
		}, s.FSStorage)
	}
	if s.OnExit != BranchActionDefault {
		b = C.sandlock_sandbox_builder_on_exit(b, C.uint8_t(s.OnExit-1))
	}
	if s.OnError != BranchActionDefault {
		b = C.sandlock_sandbox_builder_on_error(b, C.uint8_t(s.OnError-1))
	}
	if s.PolicyFn != nil {
		timeoutMs := int64(5000)
		if s.PolicyFn.VerdictTimeout < 0 {
			timeoutMs = -1
		} else if s.PolicyFn.VerdictTimeout > 0 {
			timeoutMs = int64(s.PolicyFn.VerdictTimeout / time.Millisecond)
			if s.PolicyFn.VerdictTimeout%time.Millisecond != 0 {
				timeoutMs++
			}
		}
		events := C.uint32_t(C.SANDLOCK_EVENT_ALL)
		if len(s.PolicyFn.Events) > 0 {
			events = 0
			for _, category := range s.PolicyFn.Events {
				events |= 1 << category
			}
		}
		deferred := s.PolicyFn.Deferred
		if deferred == nil {
			// Answered through the approval so a returned Grant can apply.
			callback := s.PolicyFn.Callback
			deferred = func(event SyscallEvent, ctx *PolicyContext, approval *Approval) {
				decision := callback(event, ctx)
				if approval != nil {
					_ = approval.Resolve(decision)
				}
			}
		}
		b = C.sandlock_sandbox_builder_policy_fn_deferred(
			b,
			(C.sandlock_policy_deferred_fn_t)(C.goDeferredPolicyCallback),
			C.int64_t(timeoutMs),
			events,
			registerPolicyCallback(deferred),
			(*[0]byte)(C.goPolicyDrop),
		)
		if s.PolicyFn.Approvable != nil {
			cspecs, _ := cStringArray(s.PolicyFn.Approvable.NetAllow)
			ptr, n := cStringArrayPtr(cspecs)
			b = C.sandlock_sandbox_builder_approvable_net_allow(b, ptr, n)
			freeArgv(cspecs)
		}
	}

	var errCode C.int
	var errMsg *C.char
	policyPtr := C.sandlock_sandbox_build(b, &errCode, &errMsg)
	if policyPtr == nil {
		msg := "sandlock: failed to build sandbox policy"
		if errMsg != nil {
			msg = "sandlock: " + C.GoString(errMsg)
			C.sandlock_string_free(errMsg)
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return policyPtr, nil
}

// freeBuilderViaBuild consumes a builder that will not be used, so it is not
// leaked. The FFI exposes no builder-free entry point; build() is the only
// consumer, so we build and immediately free the resulting policy (or discard
// a build error). Reached only on a validation error found after the builder
// already exists.
func freeBuilderViaBuild(b *C.sandlock_builder_t) {
	var errCode C.int
	var errMsg *C.char
	p := C.sandlock_sandbox_build(b, &errCode, &errMsg)
	if errMsg != nil {
		C.sandlock_string_free(errMsg)
	}
	if p != nil {
		C.sandlock_sandbox_free(p)
	}
}

// cArgv converts a command into a C argv array. Each element and the array
// itself live in Go memory; the elements are C strings that the caller must
// free with freeArgv. Returns an error if any argument carries a NUL byte.
func cArgv(args []string) ([]*C.char, error) {
	out := make([]*C.char, len(args))
	for i, a := range args {
		if hasNUL(a) {
			for j := 0; j < i; j++ {
				C.free(unsafe.Pointer(out[j]))
			}
			return nil, ErrInvalidString
		}
		out[i] = C.CString(a)
	}
	return out, nil
}

func freeArgv(argv []*C.char) {
	for _, p := range argv {
		C.free(unsafe.Pointer(p))
	}
}

func cStringArray(vals []string) ([]*C.char, error) {
	out := make([]*C.char, len(vals))
	for i, v := range vals {
		if hasNUL(v) {
			for j := 0; j < i; j++ {
				C.free(unsafe.Pointer(out[j]))
			}
			return nil, ErrInvalidString
		}
		out[i] = C.CString(v)
	}
	return out, nil
}

func cStringArrayPtr(vals []*C.char) (**C.char, C.uint32_t) {
	if len(vals) == 0 {
		return nil, 0
	}
	return (**C.char)(unsafe.Pointer(&vals[0])), C.uint32_t(len(vals))
}

func (c *PolicyContext) cptr() *C.sandlock_ctx_t {
	if c == nil || c.ptr == nil {
		return nil
	}
	return (*C.sandlock_ctx_t)(c.ptr)
}

// IsCancelled reports sandbox shutdown. Approval loops must check this
// between bounded waits and return promptly when true.
func (c *PolicyContext) IsCancelled() bool {
	return bool(C.sandlock_ctx_is_cancelled(c.cptr()))
}

// Restrict permanently narrows the live and approvable network rules to p.
func (c *PolicyContext) Restrict(p Permissions) error {
	return withNetAllow(p.NetAllow, func(specs **C.char, n C.uint32_t) C.int {
		return C.sandlock_ctx_restrict_net_allow(c.cptr(), specs, n)
	})
}

// RestrictMaxMemory permanently restricts the live max-memory policy.
func (c *PolicyContext) RestrictMaxMemory(bytes uint64) {
	C.sandlock_ctx_restrict_max_memory(c.cptr(), C.uint64_t(bytes))
}

// RestrictMaxProcesses permanently restricts the live max-processes policy.
func (c *PolicyContext) RestrictMaxProcesses(n uint32) {
	C.sandlock_ctx_restrict_max_processes(c.cptr(), C.uint32_t(n))
}

// RestrictPID narrows one process's network below the live rules.
func (c *PolicyContext) RestrictPID(pid uint32, p Permissions) error {
	return withNetAllow(p.NetAllow, func(specs **C.char, n C.uint32_t) C.int {
		return C.sandlock_ctx_restrict_pid_net_allow(c.cptr(), C.uint32_t(pid), specs, n)
	})
}

func withNetAllow(specs []string, call func(**C.char, C.uint32_t) C.int) error {
	cspecs, err := cStringArray(specs)
	if err != nil {
		return err
	}
	defer freeArgv(cspecs)
	ptr, n := cStringArrayPtr(cspecs)
	switch rc := call(ptr, n); rc {
	case 0:
		return nil
	case -C.EPERM:
		return ErrNotApprovable
	default:
		return ErrInvalidRule
	}
}

// DenyPath dynamically denies access to path for mediated openat checks.
// It requires the PolicyFn to subscribe to CategoryFilesystem.
func (c *PolicyContext) DenyPath(path string) error {
	if hasNUL(path) {
		return ErrInvalidString
	}
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	if C.sandlock_ctx_deny_path(c.cptr(), cp) != 0 {
		return ErrFilesystemEventsRequired
	}
	return nil
}

// AllowPath removes a dynamic path denial previously added by DenyPath.
func (c *PolicyContext) AllowPath(path string) error {
	if hasNUL(path) {
		return ErrInvalidString
	}
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	C.sandlock_ctx_allow_path(c.cptr(), cp)
	return nil
}

// argvPtr returns the pointer/count pair for an argv slice.
func argvPtr(argv []*C.char) (**C.char, C.uint) {
	if len(argv) == 0 {
		return nil, 0
	}
	return (**C.char)(unsafe.Pointer(&argv[0])), C.uint(len(argv))
}

// cName converts the sandbox name to a C string, returning nil for the empty
// name (which tells the FFI to auto-generate one).
func (s *Sandbox) cName() *C.char {
	if s.Name == "" {
		return nil
	}
	return C.CString(s.Name)
}

func freeName(c *C.char) {
	if c != nil {
		C.free(unsafe.Pointer(c))
	}
}

// timeoutMs derives an FFI wait timeout from a context. A zero return means
// "no timeout"; a context with a deadline maps to the remaining milliseconds
// (at least 1, so an already-expired deadline does not become "no timeout").
func timeoutMs(ctx context.Context) C.uint64_t {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	d := time.Until(deadline)
	if d <= 0 {
		return 1
	}
	ms := d.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return C.uint64_t(ms)
}

func readResult(r *C.sandlock_result_t) *Result {
	res := &Result{
		ExitCode: int(C.sandlock_result_exit_code(r)),
		Reason:   ExitReason(C.sandlock_result_reason(r)),
		Signal:   int(C.sandlock_result_signal(r)),
		Success:  bool(C.sandlock_result_success(r)),
	}
	res.Stdout = readBytes(r, true)
	res.Stderr = readBytes(r, false)
	count := int(C.sandlock_result_changes_len(r))
	for i := 0; i < count; i++ {
		var path string
		if pc := C.sandlock_result_change_path(r, C.uintptr_t(i)); pc != nil {
			path = C.GoString(pc)
			C.sandlock_string_free(pc)
		}
		res.Changes = append(res.Changes, Change{
			Path:   path,
			Before: readChangeSide(r, i, C.SANDLOCK_CHANGE_BEFORE),
			After:  readChangeSide(r, i, C.SANDLOCK_CHANGE_AFTER),
		})
	}
	return res
}

func readChangeSide(r *C.sandlock_result_t, i int, side int) *Entry {
	var raw C.sandlock_entry_t
	if C.sandlock_result_change_entry(r, C.uintptr_t(i), C.int(side), &raw) != 0 {
		return nil
	}
	e := &Entry{
		Kind: EntryKind(raw.kind),
		Mode: fileMode(uint32(raw.mode)),
		Size: int64(raw.size),
	}
	if raw.has_digest != 0 {
		var d [32]byte
		for j := range d {
			d[j] = byte(raw.digest[j])
		}
		e.Digest = &d
	}
	if pc := C.sandlock_result_change_target(r, C.uintptr_t(i), C.int(side)); pc != nil {
		e.Target = C.GoString(pc)
		C.sandlock_string_free(pc)
	}
	return e
}

// os.FileMode keeps setuid, setgid, and sticky in its own high bits, so a
// raw st_mode cast would drop them into bits FileMode never reads.
func fileMode(raw uint32) os.FileMode {
	m := os.FileMode(raw & 0o777)
	if raw&syscall.S_ISUID != 0 {
		m |= os.ModeSetuid
	}
	if raw&syscall.S_ISGID != 0 {
		m |= os.ModeSetgid
	}
	if raw&syscall.S_ISVTX != 0 {
		m |= os.ModeSticky
	}
	return m
}

func readBytes(r *C.sandlock_result_t, stdout bool) []byte {
	var n C.uintptr_t
	var p *C.uint8_t
	if stdout {
		p = C.sandlock_result_stdout_bytes(r, &n)
	} else {
		p = C.sandlock_result_stderr_bytes(r, &n)
	}
	if p == nil || n == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n))
}

// Run executes cmd in the sandbox, capturing stdout and stderr, and waits for
// it to finish. If ctx carries a deadline, the process is killed and a result
// with ExitCode -1 is returned once it elapses. ctx cancellation without a
// deadline does not preempt an already-running child.
func (s *Sandbox) Run(ctx context.Context, cmd ...string) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(cmd) == 0 {
		return nil, fmt.Errorf("sandlock: empty command")
	}
	if s.OnExit == BranchActionDefer || s.OnError == BranchActionDefer {
		return nil, fmt.Errorf("sandlock: BranchActionDefer needs a Process to decide on; use Spawn or Popen")
	}
	policyPtr, err := s.buildPolicy()
	if err != nil {
		return nil, err
	}
	defer C.sandlock_sandbox_free(policyPtr)

	argv, err := cArgv(cmd)
	if err != nil {
		return nil, err
	}
	defer freeArgv(argv)
	ap, ac := argvPtr(argv)
	name := s.cName()
	defer freeName(name)

	h := C.sandlock_create_for_run(policyPtr, name, ap, ac)
	if h == nil {
		return nil, fmt.Errorf("sandlock: failed to create sandbox")
	}
	if C.sandlock_start(h) != 0 {
		C.sandlock_handle_free(h)
		return nil, fmt.Errorf("sandlock: failed to start sandbox")
	}
	var status *C.sandlock_result_t
	rc := C.sandlock_handle_wait(h, timeoutMs(ctx), &status)
	if rc < 0 {
		C.sandlock_handle_free(h)
		return nil, fmt.Errorf("sandlock: wait failed")
	}
	C.sandlock_result_free(status)
	r := C.sandlock_handle_shutdown(h)
	C.sandlock_handle_free(h)
	if r == nil {
		return nil, fmt.Errorf("sandlock: shutdown failed")
	}
	res := readResult(r)
	C.sandlock_result_free(r)
	if rc == 1 {
		res.ExitCode, res.Reason, res.Signal, res.Success = -1, ReasonTimeout, -1, false
	}
	return res, nil
}

// RunInteractive executes cmd with the calling process's stdio inherited (no
// capture) and returns the exit code. The context is honored only as a
// pre-run cancellation check; interactive runs are not interrupted by a
// deadline.
func (s *Sandbox) RunInteractive(ctx context.Context, cmd ...string) (int, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	if len(cmd) == 0 {
		return -1, fmt.Errorf("sandlock: empty command")
	}
	policyPtr, err := s.buildPolicy()
	if err != nil {
		return -1, err
	}
	defer C.sandlock_sandbox_free(policyPtr)

	argv, err := cArgv(cmd)
	if err != nil {
		return -1, err
	}
	defer freeArgv(argv)
	ap, ac := argvPtr(argv)
	name := s.cName()
	defer freeName(name)

	code := int(C.sandlock_run_interactive(policyPtr, name, ap, ac))
	return code, nil
}

// PullImage fetches and unpacks a container image, reusing the cache when
// the image is already there. reference uses skopeo's transport syntax:
// "docker://python:3.12" (registry), "docker-daemon:myapp:dev" (local Docker
// daemon), "oci:<dir>[:tag]" or "oci-archive:<file>[:tag]". An empty
// cacheDir selects the default cache.
func PullImage(reference, cacheDir string) (*Image, error) {
	if hasNUL(reference) || hasNUL(cacheDir) {
		return nil, ErrInvalidString
	}
	cRef := C.CString(reference)
	defer C.free(unsafe.Pointer(cRef))
	var cCache *C.char
	if cacheDir != "" {
		cCache = C.CString(cacheDir)
		defer C.free(unsafe.Pointer(cCache))
	}
	var errMsg *C.char
	out := C.sandlock_image_pull(cRef, cCache, &errMsg)
	if out == nil {
		msg := "failed to pull image"
		if errMsg != nil {
			msg = C.GoString(errMsg)
			C.sandlock_string_free(errMsg)
		}
		return nil, fmt.Errorf("sandlock: %s", msg)
	}
	defer C.sandlock_string_free(out)
	var img Image
	if err := json.Unmarshal([]byte(C.GoString(out)), &img); err != nil {
		return nil, fmt.Errorf("sandlock: decoding pulled image: %w", err)
	}
	return &img, nil
}

// Confine applies the Sandbox's Landlock filesystem rules to the current
// process, in place and irreversibly. Only filesystem fields are honored;
// configuration that requires a supervisor or a fresh child (seccomp,
// network, resource limits, environment, etc.) is rejected by the core rather
// than silently ignored.
func Confine(s *Sandbox) error {
	policyPtr, err := s.buildPolicy()
	if err != nil {
		return err
	}
	defer C.sandlock_sandbox_free(policyPtr)
	if C.sandlock_confine(policyPtr) != 0 {
		return fmt.Errorf("sandlock: confine failed")
	}
	return nil
}

// LandlockABIVersion returns the Landlock ABI version supported by the running
// kernel, or -1 if Landlock is unavailable.
func LandlockABIVersion() int { return int(C.sandlock_landlock_abi_version()) }

// MinLandlockABI returns the minimum Landlock ABI version this build requires.
func MinLandlockABI() int { return int(C.sandlock_min_landlock_abi()) }

// ProtectionMinABI returns the minimum Landlock ABI version the host kernel
// must support for the given protection to be available, or 0 for an unknown
// protection value.
func ProtectionMinABI(p Protection) int {
	return int(C.sandlock_protection_min_abi(C.uint32_t(p)))
}

// SyscallNr resolves a syscall name (e.g. "openat") to its kernel syscall
// number for the host architecture. It returns an error for names sandlock
// cannot resolve (syscalls outside the set it filters or supervises).
func SyscallNr(name string) (int, error) {
	if hasNUL(name) {
		return -1, ErrInvalidString
	}
	c := C.CString(name)
	defer C.free(unsafe.Pointer(c))
	nr := int64(C.sandlock_syscall_nr(c))
	if nr < 0 {
		return -1, fmt.Errorf("sandlock: unknown syscall %q", name)
	}
	return int(nr), nil
}

// Process is a sandbox session started by Spawn or Popen. Wait returns when
// the main process exits and leaves its background jobs supervised; Shutdown
// ends the session. A Process holds one session; create separate Spawns for
// concurrency.
//
// Handle operations are serialized by the mutex, except the native wait:
// native signals are safe beside it, so Kill, Pause and Resume reach a
// blocked Wait, while Shutdown and Close wait for it to return before they
// touch the handle. Ports is reported as empty while a Wait is in flight.
type Process struct {
	mu       sync.Mutex
	h        *C.sandlock_handle_t
	waiting  int           // Waits in the native call
	waitDone chan struct{} // closed when the last of them returns
	status   *ExitStatus   // main's status once a Wait has seen it
	result   *Result       // the session's result once Shutdown has run
	pending  bool          // the run exited under BranchActionDefer; Commit/Abort own the handle now

	// Caller-owned stdio for a process started by Popen. Each is non-nil only
	// for a stream wired StdioPiped; it owns the pipe fd (closing the file
	// closes the fd). Nil for Spawn'd processes and for inherit/null streams.
	Stdin  *os.File
	Stdout *os.File
	Stderr *os.File
}

// Spawn forks the sandboxed child, installs the policy, and releases it to
// exec cmd without waiting. Use the returned Process to manage its lifecycle.
func (s *Sandbox) Spawn(cmd ...string) (*Process, error) {
	if len(cmd) == 0 {
		return nil, fmt.Errorf("sandlock: empty command")
	}
	policyPtr, err := s.buildPolicy()
	if err != nil {
		return nil, err
	}
	defer C.sandlock_sandbox_free(policyPtr)

	argv, err := cArgv(cmd)
	if err != nil {
		return nil, err
	}
	defer freeArgv(argv)
	ap, ac := argvPtr(argv)
	name := s.cName()
	defer freeName(name)

	h := C.sandlock_create(policyPtr, name, ap, ac)
	if h == nil {
		return nil, fmt.Errorf("sandlock: failed to create sandbox")
	}
	if C.sandlock_start(h) != 0 {
		C.sandlock_handle_free(h)
		return nil, fmt.Errorf("sandlock: failed to start sandbox")
	}
	p := &Process{h: h}
	// Last-resort cleanup if the caller drops the Process without
	// Shutdown/Close: freeing the handle kills and reaps the session.
	// Shutdown and Close clear this once they have done the cleanup.
	runtime.SetFinalizer(p, (*Process).finalize)
	return p, nil
}

// fdFile wraps an fd owned by the caller (handed back by sandlock_popen) as an
// *os.File that closes the fd when closed or finalized, or nil for the -1
// sentinel of an inherit/null stream.
func fdFile(fd C.int, name string) *os.File {
	if fd < 0 {
		return nil
	}
	return os.NewFile(uintptr(fd), name)
}

// Popen forks the sandboxed child with per-stream stdio and returns a live
// Process without waiting — the streaming counterpart of Spawn. For each stream
// set to StdioPiped, the matching Process field (Stdin/Stdout/Stderr) is an
// *os.File the caller reads/writes while the child runs; inherit/null streams
// leave it nil. The zero Stdio inherits all three (identical to Spawn).
//
// Deadlock warning (as with os/exec pipes): a piped Stdin is yours — close it
// before Wait, or a child that reads to EOF (e.g. cat) never exits and Wait
// blocks. Likewise drain a piped Stdout/Stderr while waiting, or a child that
// fills the pipe buffer blocks on write. As an escape hatch, Kill from another
// goroutine interrupts a blocked Wait; Close ends the session and closes the
// streams. Wait closes a still-open piped Stdin for you to deliver EOF.
func (s *Sandbox) Popen(stdio Stdio, cmd ...string) (*Process, error) {
	if len(cmd) == 0 {
		return nil, fmt.Errorf("sandlock: empty command")
	}
	for _, m := range []StdioMode{stdio.Stdin, stdio.Stdout, stdio.Stderr} {
		if m > StdioNull {
			return nil, fmt.Errorf("sandlock: invalid StdioMode %d", uint32(m))
		}
	}
	policyPtr, err := s.buildPolicy()
	if err != nil {
		return nil, err
	}
	defer C.sandlock_sandbox_free(policyPtr)

	argv, err := cArgv(cmd)
	if err != nil {
		return nil, err
	}
	defer freeArgv(argv)
	ap, ac := argvPtr(argv)
	name := s.cName()
	defer freeName(name)

	fdIn, fdOut, fdErr := C.int(-1), C.int(-1), C.int(-1)
	h := C.sandlock_popen(
		policyPtr, name, ap, ac,
		C.uint32_t(stdio.Stdin), C.uint32_t(stdio.Stdout), C.uint32_t(stdio.Stderr),
		&fdIn, &fdOut, &fdErr,
	)
	if h == nil {
		return nil, fmt.Errorf("sandlock: popen failed")
	}
	p := &Process{
		h:      h,
		Stdin:  fdFile(fdIn, "sandlock-stdin"),
		Stdout: fdFile(fdOut, "sandlock-stdout"),
		Stderr: fdFile(fdErr, "sandlock-stderr"),
	}
	runtime.SetFinalizer(p, (*Process).finalize)
	return p, nil
}

// finalize is the SetFinalizer cleanup for a Process abandoned without
// Shutdown/Close. It can only run once the Process is unreachable, which implies
// no Wait is in flight (a blocked Wait keeps the Process reachable), so the
// handle is not concurrently borrowed and is safe to free here. The piped
// streams are intentionally left alone: once the Process is unreachable so are
// they, and each *os.File's own finalizer closes its fd — no fd leaks.
func (p *Process) finalize() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h == nil {
		return
	}
	C.sandlock_handle_free(p.h)
	p.h = nil
}

// Pid returns main's process ID until it exits, else 0: the number may then
// name another process.
func (p *Process) Pid() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h == nil || p.pending {
		return 0
	}
	return int(C.sandlock_handle_pid(p.h))
}

// Wait blocks until the main process exits and returns its status. Background
// jobs stay supervised until Shutdown. Repeated calls return the same status.
//
// Wait closes a still-open piped Stdin to deliver EOF, so do not write to Stdin
// from another goroutine while Wait runs — the write would race a closing fd.
func (p *Process) Wait() (*ExitStatus, error) { return p.wait(0, false) }

// WaitTimeout is Wait with a deadline. It returns ErrTimeout if main is still
// running when d elapses, leaving the session untouched.
func (p *Process) WaitTimeout(d time.Duration) (*ExitStatus, error) {
	return p.wait(timeoutMillis(d), false)
}

// Join is Wait that also waits until every background job has exited, so a
// following Shutdown has nothing to kill. It returns main's status.
func (p *Process) Join() (*ExitStatus, error) { return p.wait(0, true) }

// JoinTimeout is Join with a deadline. It returns ErrTimeout if the session
// still has a process when d elapses, leaving the session untouched.
func (p *Process) JoinTimeout(d time.Duration) (*ExitStatus, error) {
	return p.wait(timeoutMillis(d), true)
}

func timeoutMillis(d time.Duration) uint64 {
	ms := d.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return uint64(ms)
}

func (p *Process) wait(ms uint64, join bool) (*ExitStatus, error) {
	p.mu.Lock()
	if p.status != nil && (!join || p.result != nil) {
		s := *p.status
		p.mu.Unlock()
		return &s, nil
	}
	if p.h == nil || p.pending {
		p.mu.Unlock()
		return nil, ErrNotRunning
	}
	h := p.h
	if p.waiting == 0 {
		p.waitDone = make(chan struct{})
	}
	p.waiting++
	stdin := p.Stdin
	p.mu.Unlock()
	if stdin != nil {
		_ = stdin.Close()
	}

	var r *C.sandlock_result_t
	var rc C.int
	if join {
		rc = C.sandlock_handle_join(h, C.uint64_t(ms), &r)
	} else {
		rc = C.sandlock_handle_wait(h, C.uint64_t(ms), &r)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting--
	if p.waiting == 0 {
		close(p.waitDone)
	}
	switch rc {
	case 0:
	case 1:
		return nil, ErrTimeout
	default:
		return nil, fmt.Errorf("sandlock: wait failed")
	}
	s := ExitStatus{
		ExitCode: int(C.sandlock_result_exit_code(r)),
		Reason:   ExitReason(C.sandlock_result_reason(r)),
		Signal:   int(C.sandlock_result_signal(r)),
		Success:  bool(C.sandlock_result_success(r)),
	}
	C.sandlock_result_free(r)
	p.status = &s
	out := s
	return &out, nil
}

// Shutdown kills whatever is left of the session, waits until it has no
// process, and returns the result. The Result carries no Stdout/Stderr for a
// Popen'd process: read those off p.Stdout/p.Stderr. A Wait blocked in
// another goroutine is ended first. A deferred branch stays available for
// Commit or Abort. Repeated calls return the same result.
func (p *Process) Shutdown() (*Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.result != nil {
		return p.result, nil
	}
	if p.h == nil {
		return nil, ErrNotRunning
	}
	if p.waiting > 0 {
		C.sandlock_handle_kill(p.h)
		p.drainWaits()
		if p.result != nil {
			return p.result, nil
		}
		if p.h == nil {
			return nil, ErrNotRunning
		}
	}
	r := C.sandlock_handle_shutdown(p.h)
	if r == nil {
		return nil, fmt.Errorf("sandlock: shutdown failed")
	}
	p.result = readResult(r)
	C.sandlock_result_free(r)
	// A deferred branch keeps the handle alive until Commit/Abort/Close; the
	// finalizer stays armed so a leaked Process still preserves it.
	if C.sandlock_handle_pending(p.h) != 0 {
		p.pending = true
	} else {
		C.sandlock_handle_free(p.h)
		p.h = nil
		runtime.SetFinalizer(p, nil)
	}
	return p.result, nil
}

// drainWaits releases p.mu until no Wait is in flight; callers recheck state.
// A channel, not a Cond on p.mu, which would cycle into p and stall its finalizer.
func (p *Process) drainWaits() {
	for p.waiting > 0 {
		done := p.waitDone
		p.mu.Unlock()
		<-done
		p.mu.Lock()
	}
}

// ProcessGroups returns the sorted ids of the session's process groups that
// still have members.
func (p *Process) ProcessGroups() ([]int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h == nil || p.pending {
		return nil, ErrNotRunning
	}
	raw := C.sandlock_handle_process_groups(p.h)
	if raw == nil {
		return nil, fmt.Errorf("sandlock: process group inspection failed")
	}
	defer C.sandlock_string_free(raw)
	var groups []int
	if err := json.Unmarshal([]byte(C.GoString(raw)), &groups); err != nil {
		return nil, err
	}
	return groups, nil
}

// Pending reports whether the process exited under BranchActionDefer and its
// change set is waiting for Commit or Abort. Close on a pending Process
// preserves the branch on disk, the same as BranchActionKeep.
func (p *Process) Pending() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pending
}

// UpperDir is the pending branch's upper directory, laid out like Workdir and
// holding the new bytes of every added or modified file. Empty unless Pending.
func (p *Process) UpperDir() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pending {
		return ""
	}
	c := C.sandlock_handle_upper_dir(p.h)
	if c == nil {
		return ""
	}
	defer C.sandlock_string_free(c)
	return C.GoString(c)
}

// Commit merges the pending branch into Workdir and releases the handle. It
// blocks up to 5s on a workdir another sandbox is merging into; a failed merge
// leaves the branch preserved on disk. Last-writer-wins against anything that
// changed the workdir since the run.
func (p *Process) Commit() error {
	return p.dispose(func(h *C.sandlock_handle_t) C.int { return C.sandlock_handle_commit(h) }, "commit")
}

// Abort discards the pending branch and releases the handle.
func (p *Process) Abort() error {
	return p.dispose(func(h *C.sandlock_handle_t) C.int { return C.sandlock_handle_abort(h) }, "abort")
}

func (p *Process) dispose(op func(*C.sandlock_handle_t) C.int, name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pending {
		return fmt.Errorf("sandlock: no pending branch to %s", name)
	}
	rc := op(p.h)
	p.pending = false
	C.sandlock_handle_free(p.h)
	p.h = nil
	runtime.SetFinalizer(p, nil)
	if rc != 0 {
		return fmt.Errorf("sandlock: %s failed; the change set is preserved on disk", name)
	}
	return nil
}

func (p *Process) signal(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h == nil || p.pending {
		if sig == syscall.SIGKILL {
			return nil
		}
		return ErrNotRunning
	}
	var rc C.int
	switch sig {
	case syscall.SIGSTOP:
		rc = C.sandlock_handle_pause(p.h)
	case syscall.SIGCONT:
		rc = C.sandlock_handle_resume(p.h)
	default:
		rc = C.sandlock_handle_kill(p.h)
	}
	if rc != 0 {
		return fmt.Errorf("sandlock: signal failed")
	}
	return nil
}

// Pause sends SIGSTOP to every process group of the session.
func (p *Process) Pause() error { return p.signal(syscall.SIGSTOP) }

// Resume sends SIGCONT to every process group of the session.
func (p *Process) Resume() error { return p.signal(syscall.SIGCONT) }

// Kill sends SIGKILL to every process group of the session. It is idempotent:
// a session that already ended is not an error, so a Kill racing Shutdown in
// another goroutine still returns nil.
func (p *Process) Kill() error { return p.signal(syscall.SIGKILL) }

// PortMappings holds virtual-to-real port mappings per transport protocol.
type PortMappings struct {
	TCP map[int]int
	UDP map[int]int
}

// Ports returns the current virtual-to-real port mappings while the
// process is running. It is non-empty only when PortRemap is enabled and at
// least one port has been remapped.
func (p *Process) Ports() (PortMappings, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// While a Wait holds the handle, reading port mappings would alias it;
	// report empty rather than touch the handle concurrently.
	out := PortMappings{TCP: map[int]int{}, UDP: map[int]int{}}
	if p.h == nil || p.waiting > 0 {
		return out, nil
	}
	c := C.sandlock_handle_port_mappings(p.h)
	if c == nil {
		return out, nil
	}
	raw := C.GoString(c)
	C.sandlock_string_free(c)

	// encoding/json parses the decimal object keys into the int map keys.
	var m struct {
		TCP map[int]int `json:"tcp"`
		UDP map[int]int `json:"udp"`
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return out, fmt.Errorf("sandlock: parsing port mappings: %w", err)
	}
	for vp, rp := range m.TCP {
		out.TCP[vp] = rp
	}
	for vp, rp := range m.UDP {
		out.UDP[vp] = rp
	}
	return out, nil
}

// Close releases the process handle, ending the session if it is still
// running, without returning its result. It is safe to call multiple times.
func (p *Process) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Release caller-owned pipe fds regardless of handle state: a Close after
	// Wait still needs to close the piped stdout/stderr the caller drained.
	for _, f := range []*os.File{p.Stdin, p.Stdout, p.Stderr} {
		if f != nil {
			_ = f.Close()
		}
	}
	if p.h == nil {
		return nil
	}
	if p.waiting > 0 {
		C.sandlock_handle_kill(p.h)
		p.drainWaits()
		if p.h == nil {
			return nil
		}
	}
	C.sandlock_handle_free(p.h)
	p.h = nil
	p.pending = false
	runtime.SetFinalizer(p, nil)
	return nil
}
