//go:build linux

package sandlock_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	sandlock "github.com/multikernel/sandlock/go"
)

// rootfs is a minimal read-only set covering a typical dynamic binary,
// filtered to paths that actually exist on the host. sandlock errors on a
// readable path that does not exist, and the set differs across architectures
// (for example /lib64 is absent on arm64), so this is computed at startup.
var rootfs = existingPaths(
	"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev",
)

func existingPaths(candidates ...string) []string {
	var out []string
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// requireLandlock skips a test when the running kernel cannot satisfy
// sandlock's minimum Landlock ABI, so the suite stays green on older CI images.
func requireLandlock(t *testing.T) {
	t.Helper()
	have, want := sandlock.LandlockABIVersion(), sandlock.MinLandlockABI()
	if have < want {
		t.Skipf("kernel Landlock ABI v%d < required v%d", have, want)
	}
}

func TestLandlockABI(t *testing.T) {
	t.Logf("Landlock ABI: have v%d, require v%d", sandlock.LandlockABIVersion(), sandlock.MinLandlockABI())
	if sandlock.MinLandlockABI() < 1 {
		t.Fatalf("MinLandlockABI() = %d, want >= 1", sandlock.MinLandlockABI())
	}
}

func TestRunEcho(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	res, err := sb.Run(context.Background(), "echo", "hello")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || res.ExitCode != 0 {
		t.Fatalf("expected success, got exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if got := string(res.Stdout); got != "hello\n" {
		t.Fatalf("stdout = %q, want %q", got, "hello\n")
	}
}

func TestRunExitCode(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	res, err := sb.Run(context.Background(), "sh", "-c", "exit 3")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatalf("expected failure")
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", res.ExitCode)
	}
}

// TestExitReason pins the #131 terminating-reason surface across the four
// ExitStatus variants. SIGKILL folds into ReasonKilled in core (no signal
// number), distinct from a catchable signal (ReasonSignaled + number); a context
// deadline enforced by sandlock is ReasonTimeout.
func TestExitReason(t *testing.T) {
	requireLandlock(t)

	t.Run("exited", func(t *testing.T) {
		sb := &sandlock.Sandbox{FSReadable: rootfs}
		res, err := sb.Run(context.Background(), "sh", "-c", "exit 7")
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Reason != sandlock.ReasonExited || res.ExitCode != 7 || res.Signal != -1 {
			t.Fatalf("got reason=%d exit=%d signal=%d, want Exited/7/-1", res.Reason, res.ExitCode, res.Signal)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		sb := &sandlock.Sandbox{FSReadable: rootfs}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		res, err := sb.Run(ctx, "sleep", "60")
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Reason != sandlock.ReasonTimeout || res.Success {
			t.Fatalf("got reason=%d success=%v, want ReasonTimeout / not success", res.Reason, res.Success)
		}
	})

	t.Run("signaled", func(t *testing.T) {
		sb := &sandlock.Sandbox{FSReadable: rootfs}
		res, err := sb.Run(context.Background(), "sh", "-c", "kill -TERM $$")
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Reason != sandlock.ReasonSignaled || res.Signal != 15 {
			t.Fatalf("got reason=%d signal=%d, want ReasonSignaled/15", res.Reason, res.Signal)
		}
	})

	t.Run("killed", func(t *testing.T) {
		sb := &sandlock.Sandbox{FSReadable: rootfs}
		res, err := sb.Run(context.Background(), "sh", "-c", "kill -KILL $$")
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Reason != sandlock.ReasonKilled || res.Signal != -1 {
			t.Fatalf("got reason=%d signal=%d, want ReasonKilled/-1", res.Reason, res.Signal)
		}
	})
}

func TestRunEmptyCommand(t *testing.T) {
	sb := &sandlock.Sandbox{}
	if _, err := sb.Run(context.Background()); err == nil {
		t.Fatal("expected error for empty command")
	}
}

func TestUnameOverride(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs, Uname: map[string]string{"release": "8.0.0"}}
	res, err := sb.Run(context.Background(), "sh", "-c", "uname -r; cat /proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := string(res.Stdout); got != "8.0.0\n8.0.0\n" {
		t.Fatalf("stdout = %q, stderr = %q", got, res.Stderr)
	}

	bad := &sandlock.Sandbox{FSReadable: rootfs, Uname: map[string]string{"kernel": "8"}}
	if _, err := bad.Run(context.Background(), "true"); err == nil || !strings.Contains(err.Error(), "unknown uname field") {
		t.Fatalf("err = %v, want unknown uname field", err)
	}
}

func TestRunNULRejected(t *testing.T) {
	sb := &sandlock.Sandbox{}
	if _, err := sb.Run(context.Background(), "echo", "a\x00b"); err != sandlock.ErrInvalidString {
		t.Fatalf("err = %v, want ErrInvalidString", err)
	}
}

func TestCAFieldsNULRejected(t *testing.T) {
	for _, sb := range []*sandlock.Sandbox{
		{HTTPInjectCA: []string{"/ok.pem", "/a\x00b"}},
		{HTTPCAOut: "/a\x00b"},
	} {
		if _, err := sb.Run(context.Background(), "true"); err != sandlock.ErrInvalidString {
			t.Fatalf("err = %v, want ErrInvalidString", err)
		}
	}
}

func TestHTTPInjectCAReachesTheTrustBundles(t *testing.T) {
	requireLandlock(t)
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first.pem"), filepath.Join(dir, "second.pem")
	out := filepath.Join(dir, "mitm.pem")
	must(t, os.WriteFile(first, []byte("FIRST\n"), 0o644))
	must(t, os.WriteFile(second, []byte("SECOND\n"), 0o644))
	sb := &sandlock.Sandbox{
		FSReadable:   append([]string{dir}, rootfs...),
		HTTPAllow:    []string{"GET */*"},
		HTTPInjectCA: []string{first, second},
		HTTPCAOut:    out,
	}
	for bundle, original := range map[string]string{first: "FIRST\n", second: "SECOND\n"} {
		res, err := sb.Run(context.Background(), "cat", bundle)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !res.Success {
			t.Fatalf("exit=%d stderr=%q", res.ExitCode, res.Stderr)
		}
		// Each run generates its own CA, so compare with this run's export.
		ca, err := os.ReadFile(out)
		must(t, err)
		if !strings.Contains(string(ca), "BEGIN CERTIFICATE") || strings.Contains(string(ca), "PRIVATE KEY") {
			t.Fatalf("HTTPCAOut must hold only the public certificate, got %q", ca)
		}
		got := string(res.Stdout)
		if !strings.HasPrefix(got, original) || !strings.Contains(got, strings.TrimSpace(string(ca))) {
			t.Fatalf("sandboxed bundle = %q, want %q followed by the CA %q", got, original, ca)
		}
		onDisk, err := os.ReadFile(bundle)
		must(t, err)
		if string(onDisk) != original {
			t.Fatalf("bundle on disk changed to %q", onDisk)
		}
	}
}

func TestRunUnknownBranchActionRejected(t *testing.T) {
	for _, sb := range []*sandlock.Sandbox{
		{OnExit: sandlock.BranchActionDefer + 1},
		{OnError: sandlock.BranchAction(255)},
	} {
		if _, err := sb.Run(context.Background(), "true"); err == nil || !strings.Contains(err.Error(), "invalid BranchAction") {
			t.Fatalf("err = %v, want invalid BranchAction", err)
		}
	}
}

func TestSizeAndTimeRefusedByCore(t *testing.T) {
	cases := []struct {
		sb   *sandlock.Sandbox
		knob string
	}{
		{&sandlock.Sandbox{MaxMemory: "1.5G"}, "max_memory"},
		{&sandlock.Sandbox{MaxDisk: "1T"}, "max_disk"},
		{&sandlock.Sandbox{TimeStart: "1767225600"}, "time_start"},
	}
	for _, c := range cases {
		if _, err := c.sb.Run(context.Background(), "true"); err == nil || !strings.Contains(err.Error(), c.knob) {
			t.Fatalf("err = %v, want a %s refusal", err, c.knob)
		}
	}
}

func TestTimeStartBeforeEpoch(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs, MaxMemory: "64M", TimeStart: "1969-07-20T20:17:00Z"}
	res, err := sb.Run(context.Background(), "date", "-u", "+%Y")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got != "1969" {
		t.Fatalf("year = %q, want 1969 (stderr=%q)", got, res.Stderr)
	}
}

func TestSyscallEventArgvContains(t *testing.T) {
	ev := sandlock.SyscallEvent{Argv: []string{"python3", "-c", "print(1)"}}
	if !ev.ArgvContains("python") {
		t.Fatal("ArgvContains did not find substring")
	}
	if ev.ArgvContains("ruby") {
		t.Fatal("ArgvContains found absent substring")
	}
}

func TestPolicyDecisionValues(t *testing.T) {
	if sandlock.Allow() == sandlock.Deny() || sandlock.Audit() == sandlock.Allow() {
		t.Fatal("Allow, Deny and Audit must differ")
	}
	if got := sandlock.DenyWith(13); got == sandlock.Allow() || got == sandlock.Deny() {
		t.Fatal("DenyWith must carry a positive errno")
	}
	if sandlock.DenyWith(0) != sandlock.Deny() {
		t.Fatal("DenyWith(0) must deny with EPERM")
	}
}

func TestPolicyFnDenyByArgv(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			Callback: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext) sandlock.PolicyDecision {
				if event.Syscall == "execve" && event.ArgvContains("sandlock-go-deny-token") {
					return sandlock.Deny()
				}
				return sandlock.Allow()
			},
		},
	}
	res, err := sb.Run(context.Background(), "sh", "-c", "echo sandlock-go-deny-token")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatalf("expected policy_fn to deny execve, got success stdout=%q", res.Stdout)
	}
}

func TestPolicyFnReceivesExecveArgv(t *testing.T) {
	requireLandlock(t)
	seen := make(chan []string, 1)
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			Callback: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext) sandlock.PolicyDecision {
				if event.Syscall == "execve" && len(event.Argv) > 0 {
					select {
					case seen <- append([]string(nil), event.Argv...):
					default:
					}
				}
				return sandlock.Allow()
			},
		},
	}
	res, err := sb.Run(context.Background(), "echo", "policy-fn-ok")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected success, got exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	select {
	case argv := <-seen:
		if len(argv) == 0 {
			t.Fatal("empty argv")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("policy_fn did not receive execve argv")
	}
}

func TestAbortReportsChangesAndWritesNothing(t *testing.T) {
	requireLandlock(t)
	dir := t.TempDir()
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		FSWritable: []string{dir},
		Workdir:    dir,
		OnExit:     sandlock.BranchActionAbort,
	}
	res, err := sb.Run(context.Background(), "sh", "-c", "echo hi > "+dir+"/out.txt")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("run failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if _, statErr := os.Stat(dir + "/out.txt"); statErr == nil {
		t.Fatalf("an aborting run leaked a write to the host")
	}
	if len(res.Changes) != 1 || res.Changes[0].Kind() != sandlock.ChangeAdded || res.Changes[0].Path != "out.txt" {
		t.Fatalf("changes = %+v, want [A out.txt]", res.Changes)
	}
}

const sha256ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func TestChangesCarryBothSides(t *testing.T) {
	requireLandlock(t)
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/mod.txt", []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/old.txt", []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/suid.txt", []byte("suid"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir+"/suid.txt", os.ModeSetuid|0o755); err != nil {
		t.Fatal(err)
	}
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		FSWritable: []string{dir},
		Workdir:    dir,
		OnExit:     sandlock.BranchActionAbort,
	}
	res, err := sb.Run(context.Background(), "sh", "-c",
		"cd "+dir+" && echo xyz > mod.txt && mv old.txt new.txt && rm link && ln -s b link && rm suid.txt")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("run failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	byPath := map[string]sandlock.Change{}
	for _, c := range res.Changes {
		byPath[c.Path] = c
	}

	mod := byPath["mod.txt"]
	if mod.Kind() != sandlock.ChangeModified || mod.Before == nil || mod.After == nil {
		t.Fatalf("mod.txt = %+v", mod)
	}
	if mod.Before.Kind != sandlock.EntryFile || mod.Before.Size != 3 || mod.Before.Digest == nil {
		t.Fatalf("mod.txt before = %+v", mod.Before)
	}
	if got := fmt.Sprintf("%x", *mod.Before.Digest); got != sha256ABC {
		t.Fatalf("mod.txt before digest = %s", got)
	}
	if mod.After.Size != 4 || *mod.After.Digest == *mod.Before.Digest || mod.ContentUnchanged() {
		t.Fatalf("mod.txt after = %+v", mod.After)
	}

	link := byPath["link"]
	if link.Before == nil || link.Before.Kind != sandlock.EntrySymlink || link.Before.Target != "a" || link.After.Target != "b" {
		t.Fatalf("link = %+v", link)
	}
	if link.TypeChanged() || link.ContentUnchanged() {
		t.Fatalf("a retargeted link keeps its kind and changes content: %+v", link)
	}

	if suid := byPath["suid.txt"]; suid.Before == nil || suid.Before.Mode != os.ModeSetuid|0o755 {
		t.Fatalf("suid.txt before = %+v", suid.Before)
	}

	if got := sandlock.Renames(res.Changes); len(got) != 1 || got[0] != [2]string{"old.txt", "new.txt"} {
		t.Fatalf("renames = %v", got)
	}
}

func TestRunRejectsDefer(t *testing.T) {
	requireLandlock(t)
	dir := t.TempDir()
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		FSWritable: []string{dir},
		Workdir:    dir,
		OnExit:     sandlock.BranchActionDefer,
	}
	if _, err := sb.Run(context.Background(), "true"); err == nil {
		t.Fatal("Run must refuse a Defer policy: it has no Process to decide on")
	}
}

func TestDeferHoldsTheBranchForTheProcess(t *testing.T) {
	requireLandlock(t)
	dir := t.TempDir()
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		FSWritable: []string{dir},
		Workdir:    dir,
		OnExit:     sandlock.BranchActionDefer,
	}
	p, err := sb.Spawn("sh", "-c", "echo hi > "+dir+"/out.txt")
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer p.Close()
	if _, err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	res, err := p.Shutdown()
	if err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !res.Success || len(res.Changes) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !p.Pending() {
		t.Fatal("a Defer run must be pending after Shutdown")
	}
	if _, statErr := os.Stat(dir + "/out.txt"); statErr == nil {
		t.Fatal("nothing may land before Commit")
	}
	upper := p.UpperDir()
	if body, readErr := os.ReadFile(upper + "/out.txt"); readErr != nil || string(body) != "hi\n" {
		t.Fatalf("upper %q does not hold the write: %q, %v", upper, body, readErr)
	}
	if err := p.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if p.Pending() {
		t.Fatal("Commit must clear pending")
	}
	if body, readErr := os.ReadFile(dir + "/out.txt"); readErr != nil || string(body) != "hi\n" {
		t.Fatalf("workdir does not hold the committed write: %q, %v", body, readErr)
	}
	if err := p.Commit(); err == nil {
		t.Fatal("a second Commit has nothing to merge and must fail")
	}
}

func TestDeferAbortDiscards(t *testing.T) {
	requireLandlock(t)
	dir := t.TempDir()
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		FSWritable: []string{dir},
		Workdir:    dir,
		OnExit:     sandlock.BranchActionDefer,
	}
	p, err := sb.Spawn("sh", "-c", "echo hi > "+dir+"/out.txt")
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer p.Close()
	if _, err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if _, err := p.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := p.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if p.Pending() {
		t.Fatal("Abort must clear pending")
	}
	if _, statErr := os.Stat(dir + "/out.txt"); statErr == nil {
		t.Fatal("an aborted branch must not land")
	}
}

func TestProcessKillInterruptsWait(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Spawn("sleep", "60")
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	defer p.Close()

	done := make(chan error, 1)
	go func() {
		_, werr := p.Wait()
		done <- werr
	}()

	// Wait is now blocked in the native wait. Kill must acquire the mutex and
	// signal the process group even though Wait is in flight; if Wait still
	// held the mutex across the blocking call, this would block until timeout.
	if err := p.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}

	select {
	case <-done:
		// Wait returned promptly after the kill, as intended.
	case <-time.After(5 * time.Second):
		t.Fatal("Kill did not interrupt a blocked Wait within 5s")
	}
}

// --- streaming-stdio popen (RFC #67), mirrors the FFI/Python popen suites ---

func TestPopenStreamsStdout(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioPiped}, "echo", "go-hi")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	if p.Stdin != nil || p.Stderr != nil {
		t.Fatalf("inherited streams must be nil (stdin=%v stderr=%v)", p.Stdin, p.Stderr)
	}
	if p.Stdout == nil {
		t.Fatal("piped stdout must be non-nil")
	}
	out, err := io.ReadAll(p.Stdout)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if string(out) != "go-hi\n" {
		t.Fatalf("stdout = %q, want %q", out, "go-hi\n")
	}
	res, err := p.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if !res.Success || res.ExitCode != 0 {
		t.Fatalf("want success exit 0, got success=%v exit=%d", res.Success, res.ExitCode)
	}
}

func TestPopenStdinStdoutRoundtrip(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdin: sandlock.StdioPiped, Stdout: sandlock.StdioPiped}, "cat")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	if _, err := p.Stdin.Write([]byte("ping\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	p.Stdin.Close() // EOF so cat exits
	out, err := io.ReadAll(p.Stdout)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if string(out) != "ping\n" {
		t.Fatalf("roundtrip = %q, want %q", out, "ping\n")
	}
	if res, _ := p.Wait(); !res.Success {
		t.Fatalf("cat should succeed, got %+v", res)
	}
}

func TestPopenWaitClosesUnclosedStdin(t *testing.T) {
	// cat reads stdin to EOF. If the caller pipes stdin but never closes it,
	// Wait must close it to deliver EOF — else cat blocks forever and Wait hangs.
	// Run under a watchdog so a regression surfaces as a failure, not a hung job.
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdin: sandlock.StdioPiped, Stdout: sandlock.StdioPiped}, "cat")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	if _, err := p.Stdin.Write([]byte("data\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	// Deliberately do NOT close stdin — Wait is responsible for the EOF. Drain
	// stdout concurrently so a full pipe can never be the reason cat blocks.
	go io.ReadAll(p.Stdout)

	done := make(chan *sandlock.ExitStatus, 1)
	go func() {
		res, _ := p.Wait()
		done <- res
	}()
	select {
	case res := <-done:
		if res == nil || !res.Success {
			t.Fatalf("wait result not success: %+v", res)
		}
	case <-time.After(10 * time.Second):
		p.Kill()
		t.Fatal("Wait did not close unclosed piped stdin → cat blocked forever")
	}
}

func TestPopenStdoutAndStderrBothPiped(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(
		sandlock.Stdio{Stdout: sandlock.StdioPiped, Stderr: sandlock.StdioPiped},
		"sh", "-c", "echo out; echo err 1>&2",
	)
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	out, _ := io.ReadAll(p.Stdout)
	errb, _ := io.ReadAll(p.Stderr)
	if string(out) != "out\n" {
		t.Fatalf("stdout = %q, want %q", out, "out\n")
	}
	if string(errb) != "err\n" {
		t.Fatalf("stderr = %q, want %q", errb, "err\n")
	}
	if res, _ := p.Wait(); !res.Success {
		t.Fatalf("want success, got %+v", res)
	}
}

func TestPopenNullStdoutNoStream(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioNull}, "echo", "discarded")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	if p.Stdout != nil {
		t.Fatal("null stdout must yield no caller stream")
	}
	if res, _ := p.Wait(); res.ExitCode != 0 {
		t.Fatalf("want exit 0, got %d", res.ExitCode)
	}
}

func TestPopenZeroStdioInheritsAllLikeSpawn(t *testing.T) {
	// The zero Stdio value must wire all three streams as StdioInherit (the ABI
	// default StdioInherit == 0), identical to Spawn: no caller stream is handed
	// back and the child runs to success. Pins the zero-value contract the type
	// doc, the Popen doc, and the README all state but nothing exercised.
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{}, "true")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	if p.Stdin != nil || p.Stdout != nil || p.Stderr != nil {
		t.Fatalf("zero Stdio must inherit all three; got streams stdin=%v stdout=%v stderr=%v",
			p.Stdin != nil, p.Stdout != nil, p.Stderr != nil)
	}
	res, err := p.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if !res.Success || res.ExitCode != 0 {
		t.Fatalf("want success exit 0, got success=%v exit=%d", res.Success, res.ExitCode)
	}
}

func TestPopenKillAfterWaitIsNil(t *testing.T) {
	// Kill on an already-reaped Process must be nil (not ErrNotRunning), matching
	// the FFI (returns 0) and Python (no-op): a "Kill from another goroutine"
	// firing just as Wait reaps the child must not surface a spurious error.
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{}, "true")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	if _, err := p.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("Kill after Wait must return nil, got %v", err)
	}
}

func TestPopenInvalidStdioMode(t *testing.T) {
	// An out-of-range discriminant is rejected before the child is spawned, so
	// this needs no Landlock.
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	if _, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioMode(99)}, "echo", "x"); err == nil {
		t.Fatal("an out-of-range StdioMode must be rejected")
	}
}

func TestPopenKillInterruptsWait(t *testing.T) {
	// A piped stdout we never drain would block Wait on a child that never exits;
	// Kill from another goroutine must interrupt it (the Go escape hatch that
	// makes a wait-timeout unnecessary here).
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioPiped}, "sleep", "60")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	defer p.Close()
	done := make(chan error, 1)
	go func() {
		_, werr := p.Wait()
		done <- werr
	}()
	if err := p.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Kill did not interrupt a blocked Wait within 5s")
	}
}

func TestPopenCloseClosesStreamsAndReaps(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioPiped}, "sleep", "60")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	stdout := p.Stdout
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close must close the piped stream: a further read fails on the closed fd.
	if _, err := stdout.Read(make([]byte, 1)); err == nil {
		t.Fatal("Close must close the piped stdout stream")
	}
	// Close is idempotent.
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// procDead reports whether pid names no live process: its /proc entry is gone
// (reaped) or its state is zombie/dead. Robust to the reap-vs-zombie race a
// plain kill(pid, 0) would be sensitive to.
func procDead(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true // no /proc entry → reaped
	}
	// "pid (comm) STATE ..." — comm may contain spaces/parens, so the state is
	// the character two positions after the final ')'.
	s := string(data)
	j := strings.LastIndexByte(s, ')')
	if j < 0 || j+2 >= len(s) {
		return true
	}
	switch s[j+2] {
	case 'Z', 'X', 'x': // zombie / dead
		return true
	}
	return false
}

func TestPopenFinalizerReapsAbandonedProcess(t *testing.T) {
	// A Process dropped without Wait/Close must not leak: the finalizer kills the
	// child's process group and frees the handle. Capture the pid in a scope that
	// drops the Process, then force GC and confirm the child is gone.
	requireLandlock(t)
	pid := func() int {
		sb := &sandlock.Sandbox{FSReadable: rootfs}
		p, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioPiped}, "sleep", "60")
		if err != nil {
			t.Fatalf("Popen: %v", err)
		}
		return p.Pid() // p becomes unreachable when this closure returns
	}()
	if pid <= 0 {
		t.Fatalf("no pid, got %d", pid)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		runtime.GC()
		if procDead(pid) {
			return // finalizer reaped the abandoned child
		}
		if time.Now().After(deadline) {
			t.Fatalf("abandoned Popen child (pid %d) was not reaped by the finalizer", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPopenCloseAfterWaitClosesLeftoverStream(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{FSReadable: rootfs}
	p, err := sb.Popen(sandlock.Stdio{Stdout: sandlock.StdioPiped}, "echo", "leftover")
	if err != nil {
		t.Fatalf("Popen: %v", err)
	}
	stdout := p.Stdout

	// Wait without draining first (small output fits the pipe buffer); the stream
	// stays open so the caller can still read the buffered output afterward.
	if res, _ := p.Wait(); !res.Success {
		t.Fatalf("want success, got %+v", res)
	}
	got, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatalf("read after wait: %v", err)
	}
	if string(got) != "leftover\n" {
		t.Fatalf("post-wait read = %q, want %q", got, "leftover\n")
	}

	// Close after Wait must still release the leftover piped stream.
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := stdout.Read(make([]byte, 1)); err == nil {
		t.Fatal("Close after Wait must close the leftover piped stream")
	}
}

func TestSyscallNr(t *testing.T) {
	nr, err := sandlock.SyscallNr("openat")
	if err != nil {
		t.Fatalf("SyscallNr(openat): %v", err)
	}
	if nr < 0 {
		t.Fatalf("SyscallNr(openat) = %d, want >= 0", nr)
	}
	if _, err := sandlock.SyscallNr("definitely_not_a_real_syscall"); err == nil {
		t.Fatal("expected error for unknown syscall")
	}
}

func TestConfineRejectsSupervisorConfig(t *testing.T) {
	// Confine only honors Landlock fields; a field requiring a supervisor
	// must be rejected rather than silently ignored. Asserting the rejection
	// avoids irreversibly confining the test process.
	err := sandlock.Confine(&sandlock.Sandbox{
		FSReadable: rootfs,
		MaxMemory:  "256M",
	})
	if err == nil {
		t.Fatal("expected Confine to reject supervisor-only config")
	}
	if !strings.Contains(err.Error(), "confine") {
		t.Logf("Confine rejected with: %v", err)
	}
}

func TestProtectionMinABI(t *testing.T) {
	// Also pins the Protection discriminants: a wrong value would resolve to a
	// different protection (or 0 for unknown) and fail these expectations.
	cases := []struct {
		p    sandlock.Protection
		want int
	}{
		{sandlock.ProtectionFSRefer, 2},
		{sandlock.ProtectionFSTruncate, 3},
		{sandlock.ProtectionNetTCP, 4},
		{sandlock.ProtectionFSIoctlDev, 5},
		{sandlock.ProtectionSignalScope, 6},
		{sandlock.ProtectionAbstractUnixSocketScope, 6},
	}
	for _, c := range cases {
		if got := sandlock.ProtectionMinABI(c.p); got != c.want {
			t.Errorf("ProtectionMinABI(%d) = %d, want %d", c.p, got, c.want)
		}
	}
}

// TestRunDegradedBelowV6 exercises the Protection opt-out end to end: a
// fully-degradable policy must build and confine on any Landlock-capable
// kernel, degrading the protections the host cannot provide instead of failing
// the build the way the default strict posture does below ABI v6. It runs on
// the low-ABI CI image where the strict suite is skipped.
func TestRunDegradedBelowV6(t *testing.T) {
	if sandlock.LandlockABIVersion() < 1 {
		t.Skip("Landlock unavailable on this host")
	}
	// Negative control: below the v6 floor the default strict policy must fail
	// to build, so the degraded run's success is attributable to the opt-out
	// rather than to the protections being satisfiable on this host anyway.
	// On a v6+ host strict would succeed, so the contrast only applies below v6.
	if sandlock.LandlockABIVersion() < 6 {
		strict := &sandlock.Sandbox{FSReadable: rootfs}
		if _, err := strict.Run(context.Background(), "echo", "ok"); err == nil {
			t.Fatalf("default strict policy unexpectedly succeeded on Landlock ABI v%d (< v6); the degraded assertion would prove nothing", sandlock.LandlockABIVersion())
		}
	}
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		AllowDegraded: []sandlock.Protection{
			sandlock.ProtectionFSRefer,
			sandlock.ProtectionFSTruncate,
			sandlock.ProtectionNetTCP,
			sandlock.ProtectionFSIoctlDev,
			sandlock.ProtectionSignalScope,
			sandlock.ProtectionAbstractUnixSocketScope,
		},
	}
	res, err := sb.Run(context.Background(), "echo", "ok")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success || strings.TrimSpace(string(res.Stdout)) != "ok" {
		t.Fatalf("degraded run failed: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
}

// TestNetAllowBindWildcard pins the end-to-end `*` path through the Go SDK:
// NetAllowBind: ["*"] forwards to the native spec entry point and permits
// both a fixed-port and an ephemeral port-0 bind, while the no-allowlist
// control still denies TCP bind with EACCES (13). Mirrors the Rust
// integration test test_net_allow_bind_wildcard_permits_any_bind.
func TestNetAllowBindWildcard(t *testing.T) {
	requireLandlock(t)
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 not available")
	}
	script := `
import json, socket
res = {}
for key, port in (("fixed", 18493), ("ephemeral", 0)):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        res[key] = "ok"
    except OSError as e:
        res[key] = "err:%d" % e.errno
    s.close()
print(json.dumps(res))
`

	// Control: no allow-bind list means default-deny for TCP bind.
	ctrl := &sandlock.Sandbox{FSReadable: rootfs}
	res, err := ctrl.Run(context.Background(), "python3", "-c", script)
	if err != nil {
		t.Fatalf("control Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("control run failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if out := string(res.Stdout); !strings.Contains(out, `"fixed": "err:13"`) {
		t.Fatalf("default must deny TCP bind with EACCES; got stdout=%q", out)
	}

	// Wildcard: every bind succeeds.
	sb := &sandlock.Sandbox{FSReadable: rootfs, NetAllowBind: []string{"*"}}
	res, err = sb.Run(context.Background(), "python3", "-c", script)
	if err != nil {
		t.Fatalf("wildcard Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("wildcard run failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	out := string(res.Stdout)
	if !strings.Contains(out, `"fixed": "ok"`) {
		t.Fatalf("wildcard must allow a fixed-port bind; got stdout=%q", out)
	}
	if !strings.Contains(out, `"ephemeral": "ok"`) {
		t.Fatalf("wildcard must allow an ephemeral port-0 bind; got stdout=%q", out)
	}

	// Both allow and deny layers may be configured together through the Go API.
	combined := &sandlock.Sandbox{
		FSReadable:   rootfs,
		NetAllow:     []string{"127.0.0.1:443"},
		NetDeny:      []string{"10.0.0.0/8"},
		NetAllowBind: []string{"*"},
		NetDenyBind:  []string{"22"},
	}
	res, err = combined.Run(context.Background(), "echo", "combined")
	if err != nil {
		t.Fatalf("combined policy Run: %v", err)
	}
	if !res.Success || strings.TrimSpace(string(res.Stdout)) != "combined" {
		t.Fatalf("combined policy failed: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
}

func TestVerdictTimeoutDeniesLateAllow(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			VerdictTimeout: 20 * time.Millisecond,
			Callback: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext) sandlock.PolicyDecision {
				if event.Syscall == "execve" {
					time.Sleep(150 * time.Millisecond)
				}
				return sandlock.Allow()
			},
		},
	}
	res, err := sb.Run(context.Background(), "/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if res.Success {
		t.Fatal("late approval executed the command")
	}
}

func TestShutdownCancelsUnlimitedApproval(t *testing.T) {
	requireLandlock(t)
	entered := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			VerdictTimeout: sandlock.NoTimeout,
			Callback: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext) sandlock.PolicyDecision {
				if event.Syscall == "execve" {
					entered <- struct{}{}
					deadline := time.Now().Add(2 * time.Second)
					for !ctx.IsCancelled() && time.Now().Before(deadline) {
						time.Sleep(time.Millisecond)
					}
					if ctx.IsCancelled() {
						cancelled <- struct{}{}
					}
				}
				return sandlock.Allow()
			},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err := sb.Run(ctx, "/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if res.Success {
		t.Fatal("shutdown allowed the command")
	}
	select {
	case <-entered:
	default:
		t.Fatal("callback was not entered")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("shutdown did not cancel approval")
	}
}

func TestPolicyFnNetworkEventsOnly(t *testing.T) {
	requireLandlock(t)
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 not available")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var seen []sandlock.SyscallEvent
	var denyErrs []error
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		NetAllow:   []string{fmt.Sprintf("127.0.0.1:%d", port)},
		PolicyFn: &sandlock.PolicyFn{
			Events: []sandlock.SyscallCategory{sandlock.CategoryNetwork},
			Callback: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext) sandlock.PolicyDecision {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, event)
				denyErrs = append(denyErrs, ctx.DenyPath("/etc/hostname"))
				return sandlock.Allow()
			},
		},
	}
	script := fmt.Sprintf(`
import socket, subprocess
open('/etc/hostname').read()
subprocess.run(['/bin/true'], check=True)
socket.create_connection(('127.0.0.1', %d)).close()
`, port)
	res, err := sb.Run(context.Background(), "python3", "-c", script)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("run failed: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}

	mu.Lock()
	defer mu.Unlock()
	connected := false
	for i, event := range seen {
		if event.Category != sandlock.CategoryNetwork {
			t.Errorf("unsubscribed %s event for %s", event.Category, event.Syscall)
		}
		if !errors.Is(denyErrs[i], sandlock.ErrFilesystemEventsRequired) {
			t.Errorf("DenyPath without filesystem events returned %v", denyErrs[i])
		}
		connected = connected || event.Syscall == "connect"
	}
	if !connected {
		t.Fatal("connect event missing")
	}
}

func runApprovedConnect(t *testing.T, grant []string) (bool, error) {
	t.Helper()
	requireLandlock(t)
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 not available")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if grant == nil {
		grant = []string{fmt.Sprintf("127.0.0.1:%d", port)}
	}

	var mu sync.Mutex
	var grantErr error
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			Approvable: &sandlock.Permissions{NetAllow: []string{"127.0.0.1:*"}},
			Deferred: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext, approval *sandlock.Approval) {
				if approval == nil {
					return
				}
				if event.Syscall != "connect" {
					_ = approval.Resolve(sandlock.Allow())
					return
				}
				err := approval.Resolve(sandlock.Grant(sandlock.Permissions{NetAllow: grant}))
				mu.Lock()
				grantErr = err
				mu.Unlock()
			},
		},
	}
	script := fmt.Sprintf("import socket; socket.create_connection(('127.0.0.1', %d)).close()", port)
	res, err := sb.Run(context.Background(), "python3", "-c", script)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return res.Success, grantErr
}

func TestApprovalGrantOpensNetwork(t *testing.T) {
	ok, err := runApprovedConnect(t, nil)
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if !ok {
		t.Fatal("granted connect must succeed")
	}
}

func TestApprovalGrantOutsideApprovableDenies(t *testing.T) {
	ok, err := runApprovedConnect(t, []string{"10.0.0.1:443"})
	if !errors.Is(err, sandlock.ErrNotApprovable) {
		t.Fatalf("Grant = %v, want ErrNotApprovable", err)
	}
	if ok {
		t.Fatal("connect must stay refused")
	}
}

func TestSyncCallbackReturnsGrant(t *testing.T) {
	requireLandlock(t)
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 not available")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	grant := sandlock.Permissions{NetAllow: []string{"127.0.0.1:*"}}
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			Events:     []sandlock.SyscallCategory{sandlock.CategoryNetwork},
			Approvable: &grant,
			Callback: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext) sandlock.PolicyDecision {
				if event.Syscall == "connect" {
					return sandlock.Grant(grant)
				}
				return sandlock.Allow()
			},
		},
	}
	script := fmt.Sprintf("import socket; socket.create_connection(('127.0.0.1', %d)).close()", port)
	res, err := sb.Run(context.Background(), "python3", "-c", script)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("granted connect failed: stderr=%q", res.Stderr)
	}
}

func TestPolicyFnRequiresCallback(t *testing.T) {
	sb := &sandlock.Sandbox{PolicyFn: &sandlock.PolicyFn{}}
	if _, err := sb.Run(context.Background(), "/bin/true"); err == nil {
		t.Fatal("PolicyFn without a callback must be rejected")
	}
}

func runDeferred(t *testing.T, answer func(*sandlock.Approval)) bool {
	t.Helper()
	requireLandlock(t)
	approvals := make(chan *sandlock.Approval, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for a := range approvals {
			if a.IsCancelled() {
				t.Error("approval cancelled before it was answered")
			}
			answer(a)
		}
	}()
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			Deferred: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext, approval *sandlock.Approval) {
				if approval != nil {
					approvals <- approval
				}
			},
		},
	}
	res, err := sb.Run(context.Background(), "/bin/true")
	close(approvals)
	<-done
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res.Success
}

func TestDeferredApprovalResolvedFromGoroutine(t *testing.T) {
	if !runDeferred(t, func(a *sandlock.Approval) {
		if err := a.Resolve(sandlock.Allow()); err != nil {
			t.Error(err)
		}
		if err := a.Resolve(sandlock.Allow()); err != sandlock.ErrApprovalAnswered {
			t.Errorf("second Resolve = %v, want ErrApprovalAnswered", err)
		}
	}) {
		t.Fatal("allowed approval must let /bin/true run")
	}
	if runDeferred(t, func(a *sandlock.Approval) { _ = a.Resolve(sandlock.DenyWith(13)) }) {
		t.Fatal("denied approval must stop the exec")
	}
	if runDeferred(t, (*sandlock.Approval).Close) {
		t.Fatal("closed approval must deny")
	}
}

func TestDeferredCallbackPanicDenies(t *testing.T) {
	requireLandlock(t)
	sb := &sandlock.Sandbox{
		FSReadable: rootfs,
		PolicyFn: &sandlock.PolicyFn{
			Deferred: func(event sandlock.SyscallEvent, ctx *sandlock.PolicyContext, approval *sandlock.Approval) {
				if approval != nil {
					panic("approver failed")
				}
			},
		},
	}
	res, err := sb.Run(context.Background(), "/bin/true")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Success {
		t.Fatal("a panicking callback must deny")
	}
}

func TestPolicyFnRejectsBothCallbacks(t *testing.T) {
	sb := &sandlock.Sandbox{PolicyFn: &sandlock.PolicyFn{
		Callback: func(sandlock.SyscallEvent, *sandlock.PolicyContext) sandlock.PolicyDecision { return sandlock.Allow() },
		Deferred: func(sandlock.SyscallEvent, *sandlock.PolicyContext, *sandlock.Approval) {},
	}}
	if _, err := sb.Run(context.Background(), "/bin/true"); err == nil {
		t.Fatal("PolicyFn with both callbacks must be rejected")
	}
}
