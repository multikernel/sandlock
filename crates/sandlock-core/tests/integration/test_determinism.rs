use sandlock_core::{Sandbox, SandboxBuilder};
use std::time::{Duration, SystemTime};

/// Test that random_seed produces deterministic output from /dev/urandom.
/// Run the same command twice with the same seed — reads should match.
#[tokio::test]
async fn test_random_seed_deterministic() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .random_seed(42)
        .build()
        .unwrap();

    // Read 16 bytes from /dev/urandom via od — exercises the openat interception path.
    let r1 = policy
        .clone()
        .run(&["sh", "-c", "od -A n -N 16 -t x1 /dev/urandom"])
        .await
        .unwrap();
    let r2 = policy
        .clone()
        .run(&["sh", "-c", "od -A n -N 16 -t x1 /dev/urandom"])
        .await
        .unwrap();

    assert!(r1.success(), "First run failed");
    assert!(r2.success(), "Second run failed");

    let out1 = String::from_utf8_lossy(r1.stdout.as_deref().unwrap_or_default());
    let out2 = String::from_utf8_lossy(r2.stdout.as_deref().unwrap_or_default());
    assert!(
        !out1.trim().is_empty(),
        "Expected non-empty output from /dev/urandom read"
    );
    assert_eq!(
        out1.trim(),
        out2.trim(),
        "Two runs with same seed should produce identical /dev/urandom output"
    );
}

/// Test that different seeds produce different /dev/urandom output.
#[tokio::test]
async fn test_random_seed_different_seeds() {
    let p1 = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/dev")
        .random_seed(1)
        .build()
        .unwrap();
    let p2 = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/dev")
        .random_seed(999)
        .build()
        .unwrap();

    let cmd = &["sh", "-c", "od -A n -N 16 -t x1 /dev/urandom"];
    let r1 = p1.clone().run(cmd).await.unwrap();
    let r2 = p2.clone().run(cmd).await.unwrap();
    assert!(r1.success());
    assert!(r2.success());

    let out1 = String::from_utf8_lossy(r1.stdout.as_deref().unwrap_or_default());
    let out2 = String::from_utf8_lossy(r2.stdout.as_deref().unwrap_or_default());
    assert!(!out1.trim().is_empty(), "Expected non-empty output");
    assert_ne!(
        out1.trim(),
        out2.trim(),
        "Different seeds should produce different /dev/urandom output"
    );
}

/// Test that time_start sets frozen time.
/// The date command should show a year matching the frozen time.
#[tokio::test]
async fn test_time_start_frozen() {
    // Freeze to 2000-06-15T00:00:00Z (mid-year avoids timezone boundary issues)
    let y2k = SystemTime::UNIX_EPOCH + Duration::from_secs(961027200);
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .time_start(y2k)
        .build()
        .unwrap();

    let result = policy.clone().run(&["date", "+%Y"]).await.unwrap();
    assert!(result.success(), "date command failed");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    assert_eq!(
        stdout.trim(),
        "2000",
        "Expected year 2000, got: {:?}",
        stdout.trim()
    );
}

/// time(2) is a vDSO call on x86_64, and libc's time(), Python's argument-less
/// time.gmtime() and many C programs read the clock through it. It has to
/// report the shifted wall clock like clock_gettime and gettimeofday do.
#[tokio::test]
async fn test_time_start_shifts_time_call() {
    let y2k = SystemTime::UNIX_EPOCH + Duration::from_secs(961027200);
    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .time_start(y2k)
        .build()
        .unwrap();
    let script = r#"
import ctypes, time
libc = ctypes.CDLL(None)
libc.time.restype = ctypes.c_long
stored = ctypes.c_long()
returned = libc.time(ctypes.byref(stored))
print(time.gmtime(returned).tm_year, time.gmtime(stored.value).tm_year, time.gmtime().tm_year)
"#;
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    assert_eq!(result.stdout_str().unwrap_or("").trim(), "2000 2000 2000");
}

/// Test that time_start doesn't break basic command execution.
#[tokio::test]
async fn test_time_start_basic_commands_work() {
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1000000000); // 2001-09-09
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .time_start(past)
        .build()
        .unwrap();

    let result = policy.clone().run(&["echo", "hello"]).await.unwrap();
    assert!(result.success());
}

/// The time_start stubs are longer than some vDSO entry points: on recent
/// kernels __vdso_gettimeofday and __vdso_clock_gettime are a bare 5-byte jmp
/// with __vdso_time and __vdso_clock_getres right behind them. Patching the
/// stubs in place ran them into those neighbours, so gettimeofday returned
/// the time(2) result and clock_getres returned garbage without filling in
/// the resolution.
#[tokio::test]
async fn test_time_start_leaves_neighbouring_vdso_calls_working() {
    let y2k = SystemTime::UNIX_EPOCH + Duration::from_secs(961027200);
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .time_start(y2k)
        .build()
        .unwrap();
    let script = r#"
import ctypes, time
libc = ctypes.CDLL(None)
class Pair(ctypes.Structure):
    _fields_ = [('sec', ctypes.c_long), ('frac', ctypes.c_long)]
tv = Pair()
ret = libc.gettimeofday(ctypes.byref(tv), None)
print('gettimeofday', ret, time.gmtime(tv.sec).tm_year)
res = Pair(-1, -1)
ret = libc.clock_getres(time.CLOCK_MONOTONIC, ctypes.byref(res))
print('clock_getres', ret, res.sec == 0 and res.frac > 0)
print('clock_gettime', time.gmtime(time.time()).tm_year)
"#;
    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    let stdout = result.stdout_str().unwrap_or("");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        [
            "gettimeofday 0 2000",
            "clock_getres 0 True",
            "clock_gettime 2000"
        ]
    );
}

/// Test combining random_seed and time_start.
#[tokio::test]
async fn test_combined_determinism() {
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(946684800);
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .time_start(past)
        .random_seed(42)
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run(&["echo", "deterministic"])
        .await
        .unwrap();
    assert!(result.success());
}

/// Test that deterministic_dirs produces sorted directory listings.
/// Run directory iteration twice — output should match and be sorted.
#[tokio::test]
async fn test_deterministic_dirs() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .deterministic_dirs(true)
        .build()
        .unwrap();

    // Read directory entries without userland sorting so the assertion covers
    // the sandbox's getdents virtualization. Some minimal ls implementations
    // do not support `-f`, so avoid depending on ls option support here.
    let scan =
        "python3 - <<'PY'\nimport os\nprint('\\n'.join(e.name for e in os.scandir('/etc')))\nPY";
    let r1 = policy.clone().run(&["sh", "-c", scan]).await.unwrap();
    let r2 = policy.clone().run(&["sh", "-c", scan]).await.unwrap();
    assert!(
        r1.success(),
        "First directory scan failed: {}",
        String::from_utf8_lossy(r1.stderr.as_deref().unwrap_or_default())
    );
    assert!(
        r2.success(),
        "Second directory scan failed: {}",
        String::from_utf8_lossy(r2.stderr.as_deref().unwrap_or_default())
    );

    let out1 = String::from_utf8_lossy(r1.stdout.as_deref().unwrap_or_default());
    let out2 = String::from_utf8_lossy(r2.stdout.as_deref().unwrap_or_default());
    assert!(!out1.trim().is_empty(), "Expected non-empty ls output");
    assert_eq!(
        out1, out2,
        "Two directory scans should produce identical output with deterministic_dirs"
    );
}

/// Listing order must not depend on creation order, a directory reopened
/// after a partial read (as GNU rm does) must start over, and deleting
/// entries while reading must not skip the rest.
#[tokio::test]
async fn test_deterministic_dirs_stateless_listing() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().to_str().unwrap().to_string();
    std::fs::create_dir_all(tmp.path().join("victim/sub")).unwrap();
    for f in ["victim/a", "victim/b", "victim/sub/x"] {
        std::fs::write(tmp.path().join(f), b"").unwrap();
    }

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_write(&base)
        .deterministic_dirs(true)
        .build()
        .unwrap();

    let script = format!(
        "python3 - <<'PY'\n\
         import os\n\
         b = '{base}'\n\
         for d, names in (('fwd', 'abcdefgh'), ('rev', 'hgfedcba')):\n\
         \x20   os.mkdir(os.path.join(b, d))\n\
         \x20   for n in names: open(os.path.join(b, d, n), 'w').close()\n\
         fwd, rev = os.path.join(b, 'fwd'), os.path.join(b, 'rev')\n\
         print(os.listdir(fwd) == os.listdir(rev))\n\
         it = os.scandir(fwd); next(it); it.close()\n\
         print(len(os.listdir(fwd)))\n\
         big = os.path.join(b, 'big'); os.mkdir(big)\n\
         for i in range(3000): open(os.path.join(big, 'f%04d' % i), 'w').close()\n\
         for e in os.scandir(big): os.unlink(e.path)\n\
         print(len(os.listdir(big)))\n\
         PY\n\
         rm -rf {base}/victim"
    );
    let r = policy.clone().run(&["sh", "-c", &script]).await.unwrap();
    assert!(
        r.success(),
        "sandbox script failed: {}",
        String::from_utf8_lossy(r.stderr.as_deref().unwrap_or_default())
    );
    let out = String::from_utf8_lossy(r.stdout.as_deref().unwrap_or_default());
    assert_eq!(
        out.split_whitespace().collect::<Vec<_>>(),
        ["True", "8", "0"]
    );
    assert!(
        !tmp.path().join("victim").exists(),
        "rm -rf left the tree behind"
    );
}

/// The old getdents gets its own record layout, with the same entries in
/// the same order as getdents64.
#[tokio::test]
#[cfg(target_arch = "x86_64")]
async fn test_deterministic_dirs_legacy_getdents() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a"), b"").unwrap();
    std::fs::create_dir(tmp.path().join("d")).unwrap();
    std::os::unix::fs::symlink("a", tmp.path().join("l")).unwrap();

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read(tmp.path())
        .deterministic_dirs(true)
        .build()
        .unwrap();

    let script = r#"
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def listing(nr, name_offset):
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
    buf = ctypes.create_string_buffer(4096)
    n = libc.syscall(nr, fd, buf, 4096)
    assert n > 0, (n, ctypes.get_errno())
    out, offset = [], 0
    while offset < n:
        length = int.from_bytes(buf.raw[offset+16:offset+18], sys.byteorder)
        assert length >= 24 and offset + length <= n, (offset, length, n)
        name = buf.raw[offset+name_offset:offset+length].split(b'\0')[0].decode()
        kind = buf.raw[offset+18] if name_offset == 19 else buf.raw[offset+length-1]
        out.append((name, kind))
        offset += length
    os.close(fd)
    return out
legacy = listing(int(sys.argv[2]), 18)
modern = listing(int(sys.argv[3]), 19)
assert legacy == modern, (legacy, modern)
assert dict(legacy) == {'.': 4, '..': 4, 'a': 8, 'd': 4, 'l': 10}, legacy
"#;
    let dir = tmp.path().to_str().unwrap();
    let legacy = libc::SYS_getdents.to_string();
    let modern = libc::SYS_getdents64.to_string();
    let r = policy
        .clone()
        .run(&["python3", "-c", script, dir, &legacy, &modern])
        .await
        .unwrap();
    assert!(
        r.success(),
        "{}",
        String::from_utf8_lossy(r.stderr.as_deref().unwrap_or_default())
    );
}

/// Test that hostname virtualizes uname() and every file naming the host.
#[tokio::test]
async fn test_hostname_virtualization() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .build()
        .unwrap();

    // Unique per process so concurrent test binaries never collide on the
    // per-name control socket.
    let name = format!("mybox-{}", std::process::id());

    // Verify uname() returns the virtual hostname.
    let result = policy
        .clone()
        .with_name(&name)
        .run(&["hostname"])
        .await
        .unwrap();
    assert!(result.success(), "hostname command failed");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    assert_eq!(
        stdout.trim(),
        name,
        "Expected hostname {name:?}, got: {:?}",
        stdout.trim()
    );

    for file in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        let result = policy
            .clone()
            .with_name(&name)
            .run(&["cat", file])
            .await
            .unwrap();
        assert!(result.success(), "cat {file} failed");
        let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
        assert_eq!(
            stdout.trim(),
            name,
            "Expected {file} {name:?}, got: {:?}",
            stdout.trim()
        );
    }
}

/// A uname override must agree across uname() and every procfs file that
/// repeats the same field.
#[tokio::test]
async fn test_uname_override() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .uname("release", "8.0.0-sandlock")
        .uname("version", "#1 SMP fake")
        .uname("machine", "riscv64")
        .build()
        .unwrap();
    let script = "uname -r; uname -v; uname -m; \
                  cat /proc/sys/kernel/osrelease /proc/sys/kernel/version \
                  /proc/sys/kernel/arch /proc/version";
    let result = policy
        .with_name(&format!("uname-{}", std::process::id()))
        .run(&["sh", "-c", script])
        .await
        .unwrap();
    assert!(result.success(), "uname probe failed: {result:?}");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines[..6],
        [
            "8.0.0-sandlock",
            "#1 SMP fake",
            "riscv64",
            "8.0.0-sandlock",
            "#1 SMP fake",
            "riscv64"
        ]
    );
    assert_eq!(lines[6], "Linux version 8.0.0-sandlock #1 SMP fake");
}

/// The /etc/hostname shim used to do a literal `path == "/etc/hostname"`
/// match, so dirfd-relative and non-canonical spellings leaked the host's
/// real hostname. Exercise each bypass shape and assert the virtual
/// hostname comes back.
#[tokio::test]
async fn test_hostname_virtualization_resists_path_bypasses() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .build()
        .unwrap();

    let script = concat!(
        "import os\n",
        "results = {}\n",
        "etcfd = os.open('/etc', os.O_DIRECTORY | os.O_RDONLY)\n",
        "fd = os.open('hostname', os.O_RDONLY, dir_fd=etcfd)\n",
        "results['dirfd']  = os.read(fd, 4096).decode().strip()\n",
        "os.close(fd); os.close(etcfd)\n",
        "results['dotdot'] = open('/etc/../etc/hostname').read().strip()\n",
        "results['curdir'] = open('/etc/./hostname').read().strip()\n",
        "results['slash2'] = open('//etc/hostname').read().strip()\n",
        "print(results)\n",
    );

    // Unique per process and distinct from test_hostname_virtualization's
    // name; both tests run concurrently in this binary.
    let name = format!("mybox-bypass-{}", std::process::id());
    let result = policy
        .clone()
        .with_name(&name)
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    for label in ["dirfd", "dotdot", "curdir", "slash2"] {
        let needle = format!("'{label}': '{name}'");
        assert!(
            stdout.contains(&needle),
            "{label}: host /etc/hostname leaked. stdout: {stdout}"
        );
    }
}

/// Only the wall clock is shifted under time_start: the vDSO adds the offset
/// to CLOCK_REALTIME and leaves the monotonic clocks alone. An absolute
/// deadline therefore needs the offset taken back out only when it was
/// computed from CLOCK_REALTIME. Python's time.sleep() sleeps to an absolute
/// CLOCK_MONOTONIC deadline, so shifting that one hung it for decades.
#[tokio::test]
async fn test_time_start_absolute_deadlines() {
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(961027200);
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .time_start(past)
        .build()
        .unwrap();
    let script = r#"
import ctypes, errno, os, signal, threading, time
libc = ctypes.CDLL(None, use_errno=True)
CLOCK_REALTIME, CLOCK_MONOTONIC, TIMER_ABSTIME = 0, 1, 1
class Timespec(ctypes.Structure):
    _fields_ = [('sec', ctypes.c_long), ('nsec', ctypes.c_long)]
def deadline(clock, delay):
    t = time.clock_gettime_ns(clock) + int(delay * 1e9)
    return Timespec(t // 10**9, t % 10**9)
def elapsed(f):
    start = time.monotonic()
    f()
    return time.monotonic() - start
def nanosleep(clock):
    # The second deadline is the first one moved on in the same struct, as a
    # periodic loop does it.
    ts = deadline(clock, 0.1)
    for _ in range(2):
        assert libc.clock_nanosleep(clock, TIMER_ABSTIME, ctypes.byref(ts), None) == 0
        t = ts.sec * 10**9 + ts.nsec + 10**8
        ts.sec, ts.nsec = t // 10**9, t % 10**9
def interrupted():
    # A handled signal ends the sleep early, and the retry with the same
    # struct still ends at the deadline.
    ts = deadline(CLOCK_REALTIME, 0.3)
    main = threading.main_thread().ident
    threading.Timer(0.1, signal.pthread_kill, (main, signal.SIGUSR1)).start()
    assert libc.clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, ctypes.byref(ts), None) == errno.EINTR
    assert libc.clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, ctypes.byref(ts), None) == 0
def timerfd(clock):
    fd = libc.timerfd_create(clock, 0)
    assert fd >= 0, ctypes.get_errno()
    ts = (Timespec * 2)(Timespec(0, 0), deadline(clock, 0.2))
    assert libc.timerfd_settime(fd, TIMER_ABSTIME, ts, None) == 0, ctypes.get_errno()
    os.read(fd, 8)
    os.close(fd)
def posix_timer(clock):
    timer = ctypes.c_void_p()
    assert libc.timer_create(clock, None, ctypes.byref(timer)) == 0, ctypes.get_errno()
    ts = (Timespec * 2)(Timespec(0, 0), deadline(clock, 0.2))
    assert libc.timer_settime(timer, TIMER_ABSTIME, ts, None) == 0, ctypes.get_errno()
    signal.sigwait({signal.SIGALRM})
    libc.timer_delete(timer)
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
signal.signal(signal.SIGUSR1, lambda *_: None)
assert time.gmtime(time.time()).tm_year == 2000
# A deadline the kernel would refuse is still refused.
for sec, nsec in [(-1, 0), (0, 10**9)]:
    bad = Timespec(sec, nsec)
    assert libc.clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, ctypes.byref(bad), None) == errno.EINVAL, (sec, nsec)
for name, f in [('sleep', lambda: time.sleep(0.2)),
                ('nanosleep realtime', lambda: nanosleep(CLOCK_REALTIME)),
                ('nanosleep monotonic', lambda: nanosleep(CLOCK_MONOTONIC)),
                ('nanosleep interrupted', interrupted),
                ('timerfd realtime', lambda: timerfd(CLOCK_REALTIME)),
                ('timerfd monotonic', lambda: timerfd(CLOCK_MONOTONIC)),
                ('timer realtime', lambda: posix_timer(CLOCK_REALTIME)),
                ('timer monotonic', lambda: posix_timer(CLOCK_MONOTONIC))]:
    took = elapsed(f)
    assert 0.15 < took < 5, (name, took)
print('OK')
"#;
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        policy.clone().run(&["python3", "-c", script]),
    )
    .await
    .expect("an absolute deadline was shifted and the sleep never ended")
    .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    assert_eq!(result.stdout_str().unwrap_or("").trim(), "OK");
}

/// Without ASLR every exec maps its vDSO at the same address, so the address
/// cannot tell a fresh vDSO from a patched one.
#[tokio::test]
async fn test_time_start_without_aslr_reaches_every_exec() {
    let y2k = SystemTime::UNIX_EPOCH + Duration::from_secs(961027200);
    let mut policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .time_start(y2k)
        .no_randomize_memory(true)
        .build()
        .unwrap();
    let result = policy
        .run(&["sh", "-c", "date -u +%Y; date -u +%Y; date -u +%Y"])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    let years: Vec<&str> = result
        .stdout_str()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert_eq!(years, ["2000", "2000", "2000"]);
}

/// A parallel build starts its jobs in whatever order the last ones finish,
/// so a job's random bytes must not depend on when it ran.
#[tokio::test]
async fn test_random_seed_ignores_job_order() {
    let probes = [
        "sh -c \"echo $i \\$(od -A n -N 8 -t x1 /dev/urandom)\"",
        "python3 -c \"import os; print($i, os.urandom(8).hex())\"",
    ];
    for probe in probes {
        let script = format!("for i in $ORDER; do {probe}; done");
        let forward = seeded_jobs(&script, "1 2 3").await;
        let backward = seeded_jobs(&script, "3 2 1").await;
        assert_eq!(forward.len(), 3, "{forward:?}");
        assert_eq!(forward, backward);
    }
}

/// A script that runs one command twice expects two answers.
#[tokio::test]
async fn test_random_seed_repeated_command_differs() {
    let probe = "od -A n -N 8 -t x1 /dev/urandom";
    let out = seeded_jobs(&format!("{probe}; {probe}"), "").await;
    assert_eq!(out.len(), 2, "{out:?}");
    assert_ne!(out[0], out[1]);
}

/// Jobs that differ only in their directory, as in a recursive make, must not
/// swap bytes either, nor may the parents they run under.
#[tokio::test]
async fn test_random_seed_tells_directories_apart() {
    let probe = "python3 -c \"import os; print(os.getcwd(), os.urandom(8).hex())\"";
    for job in [probe.to_string(), format!("sh -c '{probe}; :'")] {
        let script = format!("for d in $ORDER; do (cd $d; {job}); done");
        let forward = seeded_jobs(&script, "/etc /usr").await;
        let backward = seeded_jobs(&script, "/usr /etc").await;
        assert_eq!(forward.len(), 2, "{forward:?}");
        assert_eq!(forward, backward);
    }
}

/// The kernel sees a directory made under COW at a path that is new on every
/// run, which must not reach the seed.
#[cfg(feature = "cow")]
#[tokio::test]
async fn test_random_seed_in_cow_created_directory() {
    let workdir = tempfile::tempdir().unwrap();
    let build = workdir.path().join("build");
    let script = format!(
        "mkdir {0} && cd {0} && od -A n -N 8 -t x1 /dev/urandom; :",
        build.display()
    );
    let mut runs = Vec::new();
    for _ in 0..2 {
        let builder = seeded_builder()
            .fs_write(workdir.path())
            .workdir(workdir.path())
            .on_exit(sandlock_core::sandbox::BranchAction::Abort);
        runs.push(sorted_output(builder, &script).await);
        assert!(!build.exists());
    }
    assert_eq!(runs[0].len(), 1, "{runs:?}");
    assert_eq!(runs[0], runs[1]);
}

/// `order` goes through the environment because argv is part of what picks a
/// random stream.
async fn seeded_jobs(script: &str, order: &str) -> Vec<String> {
    sorted_output(seeded_builder().env_var("ORDER", order), script).await
}

fn seeded_builder() -> SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .random_seed(42)
}

async fn sorted_output(builder: SandboxBuilder, script: &str) -> Vec<String> {
    let mut policy = builder.build().unwrap();
    let result = policy.run(&["sh", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    let mut lines: Vec<String> = result
        .stdout_str()
        .unwrap_or("")
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}
