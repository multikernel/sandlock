use sandlock_core::sandbox::ByteSize;
use sandlock_core::Sandbox;
use std::time::Duration;

/// Test that num_cpus virtualizes both /proc/cpuinfo and sched_getaffinity.
#[tokio::test]
async fn test_num_cpus_virtualization() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/sys")
        .num_cpus(2)
        .build()
        .unwrap();

    // Verify /proc/cpuinfo shows 2 processors.
    let result = policy
        .clone()
        .run(&["sh", "-c", "grep -c ^processor /proc/cpuinfo"])
        .await
        .unwrap();
    assert!(result.success(), "grep /proc/cpuinfo should succeed");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    assert_eq!(
        stdout.trim(),
        "2",
        "/proc/cpuinfo should show 2 processors, got: {:?}",
        stdout.trim()
    );

    // nproc reads the affinity mask, getconf the sysfs CPU lists.
    for cmd in [
        "nproc",
        "getconf _NPROCESSORS_ONLN",
        "getconf _NPROCESSORS_CONF",
        "cat /sys/devices/system/cpu/present",
        "grep -c '^cpu[0-9]' /proc/stat",
        "ls /sys/devices/system/cpu | grep -c '^cpu[0-9]'",
    ] {
        let result = policy.clone().run(&["sh", "-c", cmd]).await.unwrap();
        assert!(result.success(), "{cmd} should succeed");
        let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
        let want = if cmd.starts_with("cat") { "0-1" } else { "2" };
        assert_eq!(stdout.trim(), want, "{cmd} should report 2 CPUs");
    }
}

/// The virtual affinity mask is answered with the kernel's size checks and
/// only as many bytes as the kernel's own mask, however large the buffer.
#[tokio::test]
async fn test_sched_getaffinity_matches_kernel_lengths() {
    let mut policy = proc_grant().num_cpus(2).build().unwrap();
    let script = r#"
import ctypes, errno, mmap, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
nr = int(sys.argv[1])
page = mmap.PAGESIZE
base = libc.mmap(None, 2 * page, mmap.PROT_READ | mmap.PROT_WRITE,
                 mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
assert base and base != ctypes.c_void_p(-1).value
# Nothing is mapped past the first page.
assert libc.munmap(base + page, page) == 0
def call(size, addr, pid=0):
    n = libc.syscall(ctypes.c_long(nr), ctypes.c_long(pid),
                     ctypes.c_ulong(size), ctypes.c_void_p(addr))
    return n if n >= 0 else -ctypes.get_errno()
def cpus(addr, n):
    return sum(bin(b).count('1') for b in ctypes.string_at(addr, n))
ctypes.memset(base, 0xAA, page)
n = call(page, base)
assert 0 < n < page and n % ctypes.sizeof(ctypes.c_ulong) == 0, n
assert cpus(base, n) == 2, cpus(base, n)
assert ctypes.string_at(base + n, page - n) == b'\xaa' * (page - n), 'wrote past the mask'
# A buffer that ends where the mapping does still holds the answer.
m = call(page, base + page - n)
assert (m, cpus(base + page - n, m)) == (n, 2), m
assert call(n + 1, base) == -errno.EINVAL
assert call(0, base) == -errno.EINVAL
assert call(n, 0) == -errno.EFAULT
# The size is an unsigned int; the bits above it are not part of it.
assert call((1 << 40) | n, base) == n
# A pid is looked up as the kernel would, past any pid_max.
assert call(n, base, os.getpid()) == n
assert call(n, base, 0x7fffffff) == -errno.ESRCH
assert call(n, base, -1) == -errno.ESRCH
# A bad size is reported before a missing task.
assert call(n + 1, base, 0x7fffffff) == -errno.EINVAL
"#;
    let result = policy
        .run(&[
            "python3",
            "-c",
            script,
            &libc::SYS_sched_getaffinity.to_string(),
        ])
        .await
        .unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

async fn check_cpu_directory_stream(syscall: i64) {
    let mut policy = proc_grant().fs_read("/sys").num_cpus(2).build().unwrap();
    let script = r#"
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
nr, name_offset = map(int, sys.argv[1:])
buf = ctypes.create_string_buffer(4096)
def read(fd, count=4096, addr=None):
    n = libc.syscall(nr, fd, ctypes.byref(buf) if addr is None else addr, count)
    if n < 0:
        return n, ctypes.get_errno()
    records = []
    offset = 0
    while offset < n:
        length = int.from_bytes(buf.raw[offset+16:offset+18], sys.byteorder)
        assert length >= 24 and offset + length <= n, (offset, length, n)
        name = buf.raw[offset+name_offset:offset+length].split(b'\0')[0].decode()
        cookie = int.from_bytes(buf.raw[offset+8:offset+16], sys.byteorder, signed=True)
        kind = buf.raw[offset+18] if name_offset == 19 else buf.raw[offset+length-1]
        records.append((name, cookie, kind))
        offset += length
    return n, records
def open_dir():
    return os.open('/sys/devices/system/cpu', os.O_RDONLY | os.O_DIRECTORY)
fd = open_dir()
records = []
for _ in range(1000):
    n, batch = read(fd, 64)
    assert n >= 0, (n, batch)
    if n == 0:
        break
    records.extend(batch)
else:
    raise AssertionError('directory never reached EOF')
cpus = {name: kind for name, _, kind in records if name.startswith('cpu') and name[3:].isdigit()}
assert cpus == {'cpu0': 4, 'cpu1': 4}, cpus
assert read(fd) == (0, []), 'EOF must persist'
assert read(fd) == (0, []), 'EOF must persist across repeated reads'
os.lseek(fd, 0, os.SEEK_SET)
first = read(fd, 64)
assert first[0] > 0, first
other = os.dup(fd)
os.lseek(other, 0, os.SEEK_SET)
assert read(fd, 64) == first, 'rewind through dup must reset the shared cursor'
second = read(other, 64)
assert second[0] > 0, second
assert second[1][0][0] not in {r[0] for r in first[1]}, 'dup must share the cursor'
os.lseek(fd, first[1][-1][1], os.SEEK_SET)
assert read(other, 64) == second, 'd_off must be a usable seek cookie'
os.lseek(fd, 0, os.SEEK_SET)
assert read(fd, 1) == (-1, errno.EINVAL)
assert read(fd, 4096, ctypes.c_void_p(1)) == (-1, errno.EFAULT)
assert read(fd, 64) == first, 'failed reads must preserve the cursor'
os.lseek(fd, 0, os.SEEK_SET)
pid = os.fork()
if pid == 0:
    try:
        assert read(fd, 64) == first
    except BaseException:
        os._exit(1)
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert read(other, 64) == second, 'fork must share the cursor'
os.close(other)
old_fd = fd
os.close(fd)
fd = open_dir()
assert fd == old_fd, (fd, old_fd)
assert read(fd, 64) == first, 'reused fd must start a new stream'
os.close(fd)
"#;
    let name_offset = if syscall == libc::SYS_getdents64 {
        "19"
    } else {
        "18"
    };
    let result = policy
        .run(&["python3", "-c", script, &syscall.to_string(), name_offset])
        .await
        .unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

#[tokio::test]
async fn test_cpu_directory_stream() {
    check_cpu_directory_stream(libc::SYS_getdents64).await;
}

#[tokio::test]
#[cfg(target_arch = "x86_64")]
async fn test_cpu_directory_stream_legacy() {
    check_cpu_directory_stream(libc::SYS_getdents).await;
}

/// Test that max_memory virtualizes /proc/meminfo.
#[tokio::test]
async fn test_meminfo_virtualization() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .max_memory(ByteSize::mib(256))
        .build()
        .unwrap();

    // Read meminfo — should show virtualized values
    let result = policy.clone().run(&["cat", "/proc/meminfo"]).await.unwrap();
    assert!(result.success(), "cat /proc/meminfo should succeed");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    // 256 MiB = 262144 kB
    assert!(
        stdout.contains("MemTotal:       262144 kB"),
        "Expected MemTotal of 262144 kB (256 MiB), got: {:?}",
        stdout
    );
}

/// sysinfo(2) and sysconf(_SC_PHYS_PAGES) must agree with the virtual
/// /proc files instead of reporting the host's RAM, swap and tasks.
#[tokio::test]
async fn test_sysinfo_virtualization() {
    check_sysinfo_virtualization(false).await;
}

#[tokio::test]
async fn test_sysinfo_uptime_with_time_start() {
    check_sysinfo_virtualization(true).await;
}

async fn check_sysinfo_virtualization(shift_time: bool) {
    let mut builder = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .max_memory(ByteSize::mib(256));
    if shift_time {
        builder = builder.time_start(std::time::UNIX_EPOCH + Duration::from_secs(946_684_800));
    }
    let policy = builder.build().unwrap();

    let script = concat!(
        "import ctypes, os, time\n",
        "UL = ctypes.c_ulong\n",
        "class Sysinfo(ctypes.Structure):\n",
        "  _fields_ = [('uptime', ctypes.c_long), ('loads', UL * 3),\n",
        "    ('totalram', UL), ('freeram', UL), ('sharedram', UL), ('bufferram', UL),\n",
        "    ('totalswap', UL), ('freeswap', UL), ('procs', ctypes.c_ushort),\n",
        "    ('pad', ctypes.c_ushort), ('totalhigh', UL), ('freehigh', UL),\n",
        "    ('mem_unit', ctypes.c_uint)]\n",
        "si = Sysinfo()\n",
        "assert ctypes.CDLL(None, use_errno=True).sysinfo(ctypes.byref(si)) == 0\n",
        "print('total', si.totalram * si.mem_unit)\n",
        "print('swap', si.totalswap)\n",
        "print('uptime', si.uptime)\n",
        "print('procuptime', int(float(open('/proc/uptime').read().split()[0])))\n",
        "stat = open('/proc/self/stat').read().rsplit(') ', 1)[1].split()\n",
        "print('start', int(stat[19]) // os.sysconf('SC_CLK_TCK'))\n",
        "print('procs', si.procs)\n",
        "btime = next(int(l.split()[1]) for l in open('/proc/stat') if l.startswith('btime '))\n",
        "up = float(open('/proc/uptime').read().split()[0])\n",
        "print('bootskew', abs(round(time.time() - up) - btime))\n",
        "print('phys', os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'))\n",
    );
    let host_uptime = || {
        let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::sysinfo(&mut info) }, 0);
        info.uptime as u64
    };
    let before = host_uptime().saturating_sub(1);
    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    let after = host_uptime();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    assert!(result.success(), "sysinfo script failed: {stdout}");
    let field = |name: &str| -> u64 {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or_else(|| panic!("missing {name} in {stdout:?}"))
    };
    assert_eq!(field("total"), 256 << 20);
    assert_eq!(field("phys"), 256 << 20);
    assert_eq!(field("swap"), 0);
    for name in ["uptime", "procuptime"] {
        assert!(
            (before..=after).contains(&field(name)),
            "{name} must retain the kernel boot origin: {stdout}"
        );
        assert!(
            field(name) >= field("start"),
            "{name} gives a negative process age: {stdout}"
        );
    }
    assert!(
        field("bootskew") <= 2,
        "/proc/stat btime disagrees with the clock minus /proc/uptime: {stdout}"
    );
    let procs = field("procs");
    assert!(
        (1..100).contains(&procs),
        "host task count leaked: {stdout}"
    );
}

/// Test that sensitive /proc paths are blocked.
#[tokio::test]
async fn test_sensitive_proc_blocked() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .num_cpus(1) // activate proc virtualization
        .build()
        .unwrap();

    // /proc/kcore should be denied
    let result = policy.clone().run(&["cat", "/proc/kcore"]).await.unwrap();
    assert!(!result.success(), "/proc/kcore should be denied");
}

/// The sensitive-path deny used to do a literal `path == "/proc/kcore"`
/// (and `starts_with("/proc/kcore/")`) match, which any non-canonical or
/// dirfd-relative spelling sidestepped. Exercise each known bypass shape
/// and assert the deny still fires.
#[tokio::test]
async fn test_sensitive_proc_resists_bypasses() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .num_cpus(1)
        .build()
        .unwrap();

    // EACCES (errno 13) is what the handler returns for sensitive paths.
    // Each branch prints OK if the open was denied, FAIL otherwise.
    let script = concat!(
        "import os, errno\n",
        "results = []\n",
        "def must_deny(label, fn):\n",
        "  try:\n",
        "    fd = fn()\n",
        "    os.close(fd)\n",
        "    results.append(f'{label}:LEAKED')\n",
        "  except OSError as e:\n",
        "    results.append(f'{label}:DENIED' if e.errno == errno.EACCES else f'{label}:errno={e.errno}')\n",
        // 1. dirfd-relative: open(/proc), then open 'kcore' relative to it
        "procfd = os.open('/proc', os.O_DIRECTORY | os.O_RDONLY)\n",
        "must_deny('dirfd', lambda: os.open('kcore', os.O_RDONLY, dir_fd=procfd))\n",
        "os.close(procfd)\n",
        // 2. non-canonical absolutes
        "must_deny('dotdot', lambda: os.open('/proc/../proc/kcore', os.O_RDONLY))\n",
        "must_deny('curdir', lambda: os.open('/proc/./kcore', os.O_RDONLY))\n",
        "must_deny('slash2', lambda: os.open('//proc/kcore', os.O_RDONLY))\n",
        "print('|'.join(results))\n",
    );

    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    for label in ["dirfd", "dotdot", "curdir", "slash2"] {
        let needle = format!("{label}:DENIED");
        assert!(
            stdout.contains(&needle),
            "{label}: /proc/kcore leaked via this spelling. stdout: {stdout}"
        );
    }
}

/// The /proc/cpuinfo virtualization used to do a literal
/// `path == "/proc/cpuinfo"` match, so non-canonical and dirfd-relative
/// spellings fell through to the host's real cpuinfo and leaked the host's
/// real CPU count.
#[tokio::test]
async fn test_proc_virt_resists_bypasses() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .num_cpus(2)
        .build()
        .unwrap();

    // Every spelling must see exactly 2 `^processor` lines, matching the
    // synthetic cpuinfo. A leak to the host file would show this host's
    // real CPU count (almost certainly != 2).
    let script = concat!(
        "import os\n",
        "results = {}\n",
        "procfd = os.open('/proc', os.O_DIRECTORY | os.O_RDONLY)\n",
        "fd = os.open('cpuinfo', os.O_RDONLY, dir_fd=procfd)\n",
        "results['dirfd']  = os.read(fd, 4096).decode().count('processor\\t')\n",
        "os.close(fd); os.close(procfd)\n",
        "results['dotdot'] = open('/proc/../proc/cpuinfo').read().count('processor\\t')\n",
        "results['curdir'] = open('/proc/./cpuinfo').read().count('processor\\t')\n",
        "results['slash2'] = open('//proc/cpuinfo').read().count('processor\\t')\n",
        "print(results)\n",
    );

    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    for label in ["dirfd", "dotdot", "curdir", "slash2"] {
        let needle = format!("'{label}': 2");
        assert!(
            stdout.contains(&needle),
            "{label}: host cpuinfo leaked (expected 2 processors, virtualized). stdout: {stdout}"
        );
    }
}

/// Test basic sandbox still works without /proc virtualization.
#[tokio::test]
async fn test_no_proc_virt_still_works() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .build()
        .unwrap();

    let result = policy.clone().run(&["cat", "/proc/version"]).await.unwrap();
    assert!(result.success(), "Should work without proc virtualization");
}

/// Test that /proc/net/tcp is filtered with port_remap — only shows sandbox's own ports.
#[tokio::test]
async fn test_proc_net_tcp_filtered() {
    let out = std::env::temp_dir().join(format!("sandlock-test-procnet-{}", std::process::id()));

    // Pick a free port to avoid conflicts with parallel tests.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write("/tmp")
        .net_allow_bind_port(port)
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n",
            "s.bind(('127.0.0.1', {port}))\n",
            "s.listen(1)\n",
            "with open('/proc/net/tcp') as f:\n",
            "  lines = f.readlines()\n",
            "s.close()\n",
            "ports = []\n",
            "for line in lines[1:]:\n",
            "  parts = line.split()\n",
            "  if len(parts) >= 2:\n",
            "    port_hex = parts[1].split(':')[1]\n",
            "    ports.append(int(port_hex, 16))\n",
            "open('{out}', 'w').write(str(len(ports)))\n",
        ),
        port = port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let count: usize = content.parse().unwrap_or(999);
    assert!(
        count <= 2,
        "/proc/net/tcp should be filtered, got {} entries",
        count
    );

    let _ = std::fs::remove_file(&out);
}

/// Test that /proc/mounts is virtualized and only shows sandbox mounts.
#[tokio::test]
async fn test_proc_mounts_virtualized() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .build()
        .unwrap();

    let result = policy.clone().run(&["cat", "/proc/mounts"]).await.unwrap();
    assert!(result.success(), "cat /proc/mounts should succeed");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    // Should contain the root entry (no chroot → rootfs)
    assert!(
        stdout.contains("rootfs / rootfs rw 0 0"),
        "Should show root mount, got: {}",
        stdout
    );
    // Should NOT leak host mounts (e.g. /home, /boot, real device paths)
    assert!(
        !stdout.contains("/home"),
        "Should not leak host /home mount"
    );
    assert!(
        !stdout.contains("nvme"),
        "Should not leak host disk device names"
    );
}

/// Test that /proc/self/mountinfo is virtualized.
#[tokio::test]
async fn test_proc_self_mountinfo_virtualized() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run(&["cat", "/proc/self/mountinfo"])
        .await
        .unwrap();
    assert!(result.success(), "cat /proc/self/mountinfo should succeed");
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    // Should contain root entry in mountinfo format
    assert!(
        stdout.contains("/ / rw - rootfs rootfs rw"),
        "Should show root in mountinfo, got: {}",
        stdout
    );
    assert!(
        !stdout.contains("/home"),
        "Should not leak host /home mount in mountinfo"
    );
}

/// Test that /proc/{ppid}/ is blocked (non-sandbox PID isolation).
#[tokio::test]
async fn test_proc_parent_pid_blocked() {
    let out = std::env::temp_dir().join(format!("sandlock-test-procparent-{}", std::process::id()));

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write("/tmp")
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import os\n",
            "ppid = os.getppid()\n",
            "results = []\n",
            "for entry in ['cmdline', 'status']:\n",
            "  try:\n",
            "    open(f'/proc/{{ppid}}/{{entry}}').read()\n",
            "    results.append('LEAKED')\n",
            "  except PermissionError:\n",
            "    results.append('BLOCKED')\n",
            "  except Exception as e:\n",
            "    results.append(f'ERR:{{e}}')\n",
            "# Verify /proc/self still works\n",
            "try:\n",
            "  open('/proc/self/status').read()\n",
            "  results.append('SELF_OK')\n",
            "except Exception:\n",
            "  results.append('SELF_FAIL')\n",
            "open('{out}', 'w').write(','.join(results))\n",
        ),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "script should exit 0");
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    let parts: Vec<&str> = content.split(',').collect();
    assert_eq!(
        parts.get(0),
        Some(&"BLOCKED"),
        "/proc/ppid/cmdline should be blocked, got: {}",
        content
    );
    assert_eq!(
        parts.get(1),
        Some(&"BLOCKED"),
        "/proc/ppid/status should be blocked, got: {}",
        content
    );
    assert_eq!(
        parts.get(2),
        Some(&"SELF_OK"),
        "/proc/self/status should still work, got: {}",
        content
    );
}

/// Test that /proc/net/tcp hides host ports when sandbox has no bindings.
#[tokio::test]
async fn test_proc_net_tcp_hides_host_ports() {
    let out =
        std::env::temp_dir().join(format!("sandlock-test-procnet-hide-{}", std::process::id()));

    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write("/tmp")
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "with open('/proc/net/tcp') as f:\n",
            "  lines = f.readlines()\n",
            "ports = []\n",
            "for line in lines[1:]:\n",
            "  parts = line.split()\n",
            "  if len(parts) >= 2:\n",
            "    port_hex = parts[1].split(':')[1]\n",
            "    ports.append(int(port_hex, 16))\n",
            "open('{out}', 'w').write(str(len(ports)))\n",
        ),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let count: usize = content.parse().unwrap_or(999);
    assert_eq!(
        count, 0,
        "/proc/net/tcp should show 0 entries when sandbox has no bindings"
    );

    let _ = std::fs::remove_file(&out);
}

/// /proc/net is a link to self/net, and every task directory has the same
/// tree: none of those spellings may show the host's interfaces.
#[tokio::test]
async fn test_proc_net_virt_covers_per_task_spellings() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .build()
        .unwrap();

    let script = concat!(
        "for p in /proc/net/dev /proc/self/net/dev /proc/thread-self/net/dev ",
        "/proc/$$/net/dev /proc/$$/task/$$/net/dev; do ",
        "grep -c : $p; done",
    );
    let result = policy.clone().run(&["sh", "-c", script]).await.unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    let counts: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        counts, ["1"; 5],
        "only loopback should be listed under every spelling"
    );
}

fn proc_grant() -> sandlock_core::SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
}

async fn run_sh(policy: &Sandbox, script: &str) -> (bool, String) {
    let result = policy.clone().run(&["sh", "-c", script]).await.unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    (result.success(), stdout.trim().to_string())
}

/// Every task directory carries the mount files, so with /proc readable no
/// per-task spelling may show the host's table in place of the virtual one.
#[tokio::test]
async fn test_proc_mounts_virt_covers_per_task_spellings() {
    let policy = proc_grant().build().unwrap();
    let script = concat!(
        "for p in /proc/mounts /proc/self/mounts /proc/thread-self/mounts ",
        "/proc/$$/mounts /proc/self/task/$$/mounts /proc/self/mountinfo ",
        "/proc/thread-self/mountinfo /proc/$$/mountinfo /proc/$$/task/$$/mountinfo ",
        "/proc/self/mountstats /proc/$$/mountstats; do ",
        "wc -l < $p; done",
    );
    let (_, out) = run_sh(&policy, script).await;
    let counts: Vec<&str> = out.lines().map(str::trim).collect();
    assert_eq!(
        counts, ["1"; 11],
        "only the sandbox root should be listed under every spelling"
    );
}

/// mountstats is generated from the same --fs-mount list as /proc/mounts.
#[tokio::test]
async fn test_proc_mountstats_lists_fs_mounts() {
    let host = std::env::temp_dir();
    let policy = proc_grant()
        .fs_mount("/work", &host)
        .fs_mount_ro("/data", &host)
        .build()
        .unwrap();
    // Threads have no mountstats, and a cat that stats its operand first
    // would see that, so name the process and let the shell do the open.
    let script = "cat < /proc/mounts; echo; cat < /proc/$$/mountstats";
    let (_, out) = run_sh(&policy, script).await;
    let (mounts, mountstats) = out.split_once("\n\n").expect("both files should print");

    let mounted_on: Vec<&str> = mounts.lines().filter_map(|l| l.split(' ').nth(1)).collect();
    let stats_on: Vec<&str> = mountstats
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .collect();
    assert_eq!(mounted_on, ["/", "/work", "/data"], "got: {}", mounts);
    assert_eq!(
        stats_on, mounted_on,
        "mountstats should name the mounts /proc/mounts does, got: {}",
        mountstats
    );
    assert!(
        !out.contains(host.to_str().unwrap()),
        "host paths should not appear, got: {}",
        out
    );
}

/// /proc/self/cgroup names the host's slice and scope, so every spelling
/// shows the root of a cgroup namespace instead.
#[tokio::test]
async fn test_proc_cgroup_is_virtualized() {
    let policy = proc_grant().build().unwrap();
    // task/$$ exists only under the shell, so the shell does the open.
    let script = concat!(
        "for p in /proc/self/cgroup /proc/thread-self/cgroup /proc/$$/cgroup ",
        "/proc/self/task/$$/cgroup; do cat < $p; done",
    );
    let (_, out) = run_sh(&policy, script).await;
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines, ["0::/"; 4],
        "the host's cgroup path should not be visible"
    );
}

fn no_proc_grant() -> sandlock_core::SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
}

/// Prints 1 when the file can be opened, 0 otherwise. No pipeline and no
/// redirect to /dev/null: a first stage that is refused exits at once, which
/// can leave the last stage waiting forever until issue #235 is fixed, and
/// /dev/null is not writable in these sandboxes.
fn openable(path: &str) -> String {
    format!("if ( : < {} ); then echo 1; else echo 0; fi", path)
}

/// Issue #218: a Landlock rule for /proc/self/maps names the first pid, so a
/// forked child was denied the entry its parent could read.
#[tokio::test]
async fn test_listed_proc_self_entry_covers_every_process() {
    let policy = no_proc_grant().fs_read("/proc/self/maps").build().unwrap();

    let (ok, out) = run_sh(&policy, "exec grep -c . /proc/self/maps").await;
    assert!(ok, "the first process should read its maps, got: {:?}", out);

    // `; true` keeps sh from exec'ing grep in place of forking it.
    let (ok, out) = run_sh(&policy, "grep -c . /proc/self/maps; true").await;
    assert!(ok);
    assert!(
        out.parse::<u32>().unwrap_or(0) > 0,
        "a forked child should read its maps, got: {:?}",
        out
    );
}

#[tokio::test]
async fn test_unlisted_proc_self_entry_is_refused() {
    let policy = no_proc_grant().fs_read("/proc/self/maps").build().unwrap();
    let script = format!(
        "{}; {}",
        openable("/proc/self/status"),
        openable("/proc/self/maps")
    );
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(out, "0\n1", "only the listed entry should be served");

    let policy = no_proc_grant().build().unwrap();
    let script = format!(
        "{}; {}",
        openable("/proc/self/maps"),
        openable("/etc/passwd")
    );
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(
        out, "0\n1",
        "nothing under /proc/self should be served without a grant"
    );
}

/// The fd a child gets has to describe the child, not the first process.
#[tokio::test]
async fn test_own_proc_self_resolves_to_the_caller() {
    let policy = no_proc_grant().fs_read("/proc/self/stat").build().unwrap();
    let inner = r#"read -r line < /proc/self/stat; echo "${line%% *} $$""#;
    let (ok, out) = run_sh(&policy, &format!("sh -c '{}'; true", inner)).await;
    assert!(ok);
    let (from_stat, own_pid) = out.split_once(' ').unwrap_or_default();
    assert!(
        !own_pid.is_empty() && from_stat == own_pid,
        "stat should name the caller, got: {:?}",
        out
    );
}

#[tokio::test]
async fn test_own_proc_self_is_read_only() {
    let policy = no_proc_grant().fs_read("/proc/self/comm").build().unwrap();
    let script = "echo renamed > /proc/self/comm; read -r comm < /proc/self/comm; echo \"$comm\"";
    let (_, out) = run_sh(&policy, script).await;
    assert_eq!(out, "sh", "a read grant should not extend to writing");
}

#[tokio::test]
async fn test_proc_self_write_grant_covers_forked_children() {
    let policy = Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_write("/proc/self/comm")
        .build()
        .unwrap();
    let script = concat!(
        "echo parent > /proc/self/comm || exit 1; ",
        "sh -c 'echo child > /proc/self/comm && ",
        "read -r name < /proc/self/comm && test \"$name\" = child' || exit 2; ",
        "read -r name < /proc/self/comm && test \"$name\" = parent",
    );
    let (ok, out) = run_sh(&policy, script).await;
    assert!(ok, "each process should write only its own comm: {:?}", out);
}

#[tokio::test]
async fn test_proc_self_write_grant_honors_denies() {
    let policy = no_proc_grant()
        .fs_write("/proc/self")
        .fs_deny("/proc/self/comm")
        .build()
        .unwrap();
    let script = "for p in /proc/self/comm /proc/$$/comm; do if ( : > $p ); then exit 1; fi; done";
    let (ok, _) = run_sh(&policy, script).await;
    assert!(
        ok,
        "a write grant must not override a deny under either spelling"
    );
}

#[tokio::test]
async fn test_proc_self_task_write_grant_covers_threads() {
    let script = r#"
import ctypes, os, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
errors = []
def work():
    try:
        for path in ['/proc/thread-self/comm',
                     f'/proc/self/task/{threading.get_native_id()}/comm']:
            fd = libc.syscall(int(sys.argv[1]), -100, path.encode(), os.O_WRONLY, 0o600)
            assert fd >= 0, (path, ctypes.get_errno())
            os.write(fd, b'worker')
            os.close(fd)
            with open(path, 'w') as f:
                f.write('worker')
            with open(path) as f:
                assert f.read().strip() == 'worker'
    except Exception as e:
        errors.append(e)
t = threading.Thread(target=work)
t.start()
t.join()
assert not errors, errors
try:
    os.open('/proc/self/comm', os.O_WRONLY)
except PermissionError:
    pass
else:
    raise AssertionError('task grant allowed the process-level comm')
"#;
    for grant in ["/proc/self/task", "/proc/thread-self/comm"] {
        let policy = no_proc_grant().fs_write(grant).build().unwrap();
        let result = policy
            .clone()
            .run(&["python3", "-c", script, &libc::SYS_openat.to_string()])
            .await
            .unwrap();
        assert!(
            result.success(),
            "grant {}: {}",
            grant,
            String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
        );
    }
}

#[tokio::test]
async fn test_proc_self_write_honors_thread_self_deny() {
    let policy = no_proc_grant()
        .fs_write("/proc/self/task")
        .fs_deny("/proc/thread-self/comm")
        .build()
        .unwrap();
    let script = r#"
import os, threading
allowed = []
def work():
    for path in [f'/proc/self/task/{threading.get_native_id()}/comm',
                 f'/proc/{os.getpid()}/task/{threading.get_native_id()}/comm']:
        try:
            fd = os.open(path, os.O_WRONLY)
        except PermissionError:
            continue
        os.close(fd)
        allowed.append(path)
t = threading.Thread(target=work)
t.start()
t.join()
assert not allowed, allowed
"#;
    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

#[tokio::test]
async fn test_proc_self_write_grant_survives_no_supervisor() {
    let policy = no_proc_grant()
        .fs_write("/proc/self/comm")
        .no_supervisor(true)
        .build()
        .unwrap();
    let (ok, _) = run_sh(&policy, "echo parent > /proc/self/comm").await;
    assert!(
        ok,
        "the first process should retain its native Landlock write grant"
    );
}

#[tokio::test]
async fn test_proc_self_write_openat2_preserves_constraints() {
    let policy = no_proc_grant().fs_write("/proc/self/comm").build().unwrap();
    let script = r#"
import ctypes, errno, os, sys
class OpenHow(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64),
                ('resolve', ctypes.c_uint64)]
libc = ctypes.CDLL(None, use_errno=True)
os.chdir('/')
for flags, mode, resolve, expected in [
    (os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, 0, errno.EEXIST),
    (os.O_WRONLY, 0o600, 0, errno.EINVAL),
    (os.O_WRONLY, 0, 0x10, 0),
    (os.O_RDONLY, 0, 0x10, 0),
]:
    how = OpenHow(flags, mode, resolve)
    fd = libc.syscall(int(sys.argv[1]), -100, b'/proc/self/comm',
                      ctypes.byref(how), ctypes.sizeof(how))
    if expected:
        assert fd == -1 and ctypes.get_errno() == expected, (fd, ctypes.get_errno(), expected)
    else:
        assert fd >= 0, ctypes.get_errno()
        os.close(fd)
"#;
    let result = policy
        .clone()
        .run(&["python3", "-c", script, &libc::SYS_openat2.to_string()])
        .await
        .unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

#[tokio::test]
async fn test_proc_self_writes_refuse_opener_sensitive_entries() {
    let aliases = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/proc/self/mem", aliases.path().join("alias")).unwrap();
    let policy = no_proc_grant()
        .fs_write("/proc/self")
        .fs_write("/proc/thread-self")
        .fs_read(aliases.path())
        .build()
        .unwrap();
    let script = r#"
import errno, os, sys
pid = os.getpid()
bases = ['/proc/self', '/proc/thread-self', f'/proc/{pid}',
         f'/proc/self/task/{pid}', f'/proc/{pid}/task/{pid}']
entries = ['mem', 'attr/current', 'uid_map', 'gid_map', 'setgroups', 'projid_map']
paths = [f'{base}/{entry}' for base in bases for entry in entries]
paths.append(sys.argv[1] + '/alias')
for path in paths:
    for flags in [os.O_WRONLY, os.O_RDWR, os.O_RDONLY | os.O_TRUNC]:
        try:
            fd = os.open(path, flags)
        except OSError as e:
            assert e.errno in (errno.EACCES, errno.ENOENT), (path, flags, e)
        else:
            os.close(fd)
            raise AssertionError(f'write-open allowed: {path}, flags={flags}')
with open('/proc/self/uid_map') as f:
    assert f.read().strip()
print('ok')
"#;
    let result = policy
        .clone()
        .run(&["python3", "-c", script, aliases.path().to_str().unwrap()])
        .await
        .unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
    assert_eq!(result.stdout.as_deref(), Some(b"ok\n".as_slice()));
}

/// `root`, `cwd` and `fd/N` lead out of /proc; their targets stay under the policy.
#[tokio::test]
async fn test_own_proc_self_does_not_follow_links_out() {
    let secret =
        std::env::temp_dir().join(format!("sandlock-test-procself-{}", std::process::id()));
    std::fs::write(&secret, "secret").unwrap();

    let policy = no_proc_grant().fs_read("/proc/self").build().unwrap();
    let script = format!(
        "{}; {}",
        openable(&format!("/proc/self/root{}", secret.display())),
        openable("/proc/self/status")
    );
    let (_, out) = run_sh(&policy, &script).await;
    let _ = std::fs::remove_file(&secret);
    assert_eq!(out, "0\n1", "only the link's target should be refused");
}

/// /proc/self/net is the host's network namespace, not the task's own data.
#[tokio::test]
async fn test_own_proc_self_excludes_net() {
    let policy = no_proc_grant().fs_read("/proc/self").build().unwrap();
    let script = format!(
        "{}; {}",
        openable("/proc/self/net/arp"),
        openable("/proc/self/status")
    );
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(
        out, "0\n1",
        "a /proc/self grant should not reach the net subtree"
    );
}

/// The supervisor may hold capabilities the task lacks, and these files show
/// more to a privileged opener.
#[tokio::test]
async fn test_own_proc_self_excludes_opener_privileged_files() {
    let policy = no_proc_grant().fs_read("/proc/self").build().unwrap();
    let script = [
        openable("/proc/self/pagemap"),
        openable("/proc/self/stack"),
        openable("/proc/self/status"),
    ]
    .join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(
        out, "0\n0\n1",
        "pagemap and stack should not be opened on the task's behalf"
    );
}

#[tokio::test]
async fn test_own_proc_self_honors_fs_deny() {
    let policy = no_proc_grant()
        .fs_read("/proc/self")
        .fs_deny("/proc/self/maps")
        .build()
        .unwrap();
    // The shell reads the numeric path itself: for a forked reader, $$ would
    // name its parent rather than its own directory.
    let own_numeric = "if read -r line < /proc/$$/maps; then echo 1; else echo 0; fi";
    let script = [
        &openable("/proc/self/maps"),
        own_numeric,
        &openable("/proc/self/status"),
    ]
    .join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(
        out, "0\n0\n1",
        "the deny should hold under both spellings and nothing else"
    );
}

/// /proc/self names the thread group, /proc/thread-self the calling thread,
/// and a grant on the former reaches the latter as it does under Landlock.
#[tokio::test]
async fn test_own_proc_self_from_a_thread() {
    let policy = no_proc_grant().fs_read("/proc/self").build().unwrap();
    let script = concat!(
        "import os, threading\n",
        "def pid_of(path):\n",
        "  return int(open(path).read().split()[0])\n",
        "def work():\n",
        "  print(pid_of('/proc/self/stat') == os.getpid(),\n",
        "        pid_of('/proc/thread-self/stat') == threading.get_native_id())\n",
        "t = threading.Thread(target=work)\n",
        "t.start()\n",
        "t.join()\n",
    );
    let result = policy
        .clone()
        .run(&["python3", "-c", script])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    assert_eq!(
        stdout.trim(),
        "True True",
        "stderr: {}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

/// With a deny active, opens the handlers pass on are resolved by the
/// supervisor, where /proc/self would be the supervisor's own directory.
#[tokio::test]
async fn test_own_proc_self_is_the_caller_with_a_deny_active() {
    let policy = proc_grant()
        .fs_deny("/tmp/sandlock-test-no-such-file")
        .build()
        .unwrap();
    let (_, out) = run_sh(&policy, "cat /proc/self/comm; true").await;
    assert_eq!(out, "cat");
}

/// Without a supervisor nothing serves /proc/self, so a listed entry has to
/// remain a Landlock rule, first pid only as that is.
#[tokio::test]
async fn test_listed_proc_self_entry_survives_no_supervisor() {
    let policy = no_proc_grant()
        .fs_read("/proc/self/maps")
        .no_supervisor(true)
        .build()
        .unwrap();
    let (ok, out) = run_sh(&policy, "exec grep -c . /proc/self/maps").await;
    assert!(ok);
    assert!(out.parse::<u32>().unwrap_or(0) > 0, "got: {:?}", out);
}

/// A directory of links for the sandbox to open, removed on drop.
struct LinkDir(std::path::PathBuf);

impl LinkDir {
    fn new(tag: &str, links: &[(&str, &str)]) -> Self {
        let dir =
            std::env::temp_dir().join(format!("sandlock-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, target) in links {
            std::os::unix::fs::symlink(target, dir.join(name)).unwrap();
        }
        Self(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for LinkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// With a deny active the supervisor performs the open, and it could open what
/// the /proc handlers refuse: they only judged the string the child wrote.
#[tokio::test]
async fn test_deny_active_hides_proc_targets_behind_links() {
    let links = LinkDir::new(
        "proclinks",
        &[
            ("init", "/proc/1"),
            ("syms", "/proc/kallsyms"),
            ("passwd", "/etc/passwd"),
        ],
    );
    let policy = proc_grant()
        .fs_read(&links.0)
        .fs_deny("/tmp/sandlock-test-no-such-file")
        .build()
        .unwrap();
    // No pipelines here: a first stage that is refused exits at once, and
    // until issue #235 is fixed that can leave the last stage waiting forever.
    let script = [
        openable(&format!("{}/cmdline", links.path("init"))),
        openable(&links.path("syms")),
        openable(&links.path("passwd")),
    ]
    .join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(
        out, "0\n0\n1",
        "a link should not reach a /proc entry the direct path is refused"
    );
}

/// Issue #246: the supervisor walks the path when a deny is active, so
/// /proc/self would name the supervisor, and /dev/stdin, a link to
/// /proc/self/fd/0, would be refused as a magic link.
#[tokio::test]
async fn test_deny_active_reads_proc_self_as_the_caller() {
    let links = LinkDir::new(
        "selflinks",
        &[("self", "/proc/self"), ("thread", "/proc/thread-self")],
    );
    let policy = proc_grant()
        .fs_read("/dev")
        .fs_read(&links.0)
        .fs_deny("/tmp/sandlock-test-no-such-file")
        .build()
        .unwrap();
    // The pipes are made in the process itself: a shell pipeline whose first
    // stage exits at once can hang until issue #235 is fixed.
    let script = format!(
        concat!(
            "import os\n",
            "def piped(path_of, text):\n",
            "    r, w = os.pipe(); os.write(w, text); os.close(w)\n",
            "    return open(path_of(r)).read()\n",
            "print(open('{}/comm').read().strip(), open('{}/comm').read().strip())\n",
            "print(piped(lambda fd: '/proc/self/fd/%d' % fd, b'proc-fd'))\n",
            "print(piped(lambda fd: '/dev/fd/%d' % fd, b'dev-fd'))\n",
            "os.dup2(os.pipe()[0], 0)\n",
            "print('stdin', open('/dev/stdin').closed, flush=True)\n",
            "open('/dev/stdout', 'w').write('stdout\\n')\n",
        ),
        links.path("self"),
        links.path("thread"),
    );
    let result = policy
        .clone()
        .run(&["python3", "-c", &script])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or_default());
    assert_eq!(
        stdout.trim(),
        "python3 python3\nproc-fd\ndev-fd\nstdin False\nstdout",
        "stderr: {}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

/// A grant on /proc/self has to cover the caller's entry when the supervisor
/// reaches it under its numeric name, and a deny on it has to hold there too.
#[tokio::test]
async fn test_deny_active_matches_proc_self_under_its_pid() {
    let links = LinkDir::new("selfforms", &[("self", "/proc/self")]);
    let policy = no_proc_grant()
        .fs_read("/proc/self")
        .fs_read(&links.0)
        .fs_deny("/tmp/sandlock-test-no-such-file")
        .build()
        .unwrap();
    let (_, out) = run_sh(&policy, &format!("cat {}/comm; true", links.path("self"))).await;
    assert_eq!(
        out, "cat",
        "a /proc/self grant should cover the entry behind a link"
    );

    let policy = proc_grant().fs_deny("/proc/self/maps").build().unwrap();
    let own_numeric = "if read -r line < /proc/$$/maps; then echo 1; else echo 0; fi";
    let script = [own_numeric, &openable("/proc/self/status")].join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(
        out, "0\n1",
        "the deny should hold under the numeric spelling with /proc readable"
    );
}

/// A link to a magic link stays refused: only the kernel could say whose fd
/// it means.
#[tokio::test]
async fn test_deny_active_refuses_what_it_cannot_resolve_for_the_caller() {
    let links = LinkDir::new(
        "nslinks",
        &[("self", "/proc/self"), ("chain", "/proc/self/fd/0")],
    );
    let policy = proc_grant()
        .fs_read(&links.0)
        .fs_deny("/tmp/sandlock-test-no-such-file")
        .build()
        .unwrap();
    let script = [
        openable(&links.path("chain")),
        openable(&format!("{}/status", links.path("self"))),
    ]
    .join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(out, "0\n1");
}

/// Issue #236: Landlock granted all of /proc, so a link or /proc/self/root
/// took the kernel to entries the handlers refuse by name.
#[tokio::test]
async fn test_links_into_proc_cannot_reach_hidden_entries() {
    let links = LinkDir::new(
        "proc236",
        &[
            ("init", "/proc/1"),
            ("syms", "/proc/kallsyms"),
            ("self", "/proc/self"),
        ],
    );
    let policy = proc_grant().fs_read(&links.0).build().unwrap();
    let script = [
        openable(&format!("{}/cmdline", links.path("init"))),
        openable(&links.path("syms")),
        openable("/proc/self/root/proc/1/cmdline"),
        openable(&format!("{}/comm", links.path("self"))),
        openable("/proc/$$/status"),
        openable("/proc/sys/kernel/pid_max"),
        "ls /proc | grep -c '^cpuinfo$'".to_string(),
    ]
    .join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(out, "0\n0\n0\n1\n1\n1\n1");
}

/// A /proc grant covers the supported synthetic network files.
#[tokio::test]
async fn test_proc_grant_serves_virtual_net_entries() {
    let policy = proc_grant().build().unwrap();
    let script = [
        openable("/proc/net/unix"),
        openable("/proc/self/net/route"),
        openable("/proc/$$/net/arp"),
        "grep -c : /proc/net/dev".to_string(),
    ]
    .join("; ");
    let (_, out) = run_sh(&policy, &script).await;
    assert_eq!(out, "1\n1\n1\n1");
}

/// A link reaches the real file behind a virtual one, and the on-behalf open
/// used to hand that file out; the generated content is the only right answer.
#[tokio::test]
async fn test_links_to_virtual_files_show_the_virtual_content() {
    let links = LinkDir::new(
        "virtlinks",
        &[
            ("cpu", "/proc/cpuinfo"),
            ("self", "/proc/self"),
            ("host", "/etc/hostname"),
            ("hosts", "/etc/hosts"),
        ],
    );
    let script = format!(
        concat!(
            "grep -c ^processor {cpu}; wc -l < {self}/mounts; ",
            "[ \"$(cat /etc/hostname)\" = \"$(cat {host})\" ] && echo same-hostname; ",
            "[ \"$(cat /etc/hosts)\" = \"$(cat {hosts})\" ] && echo same-hosts"
        ),
        cpu = links.path("cpu"),
        self = links.path("self"),
        host = links.path("host"),
        hosts = links.path("hosts"),
    );
    for deny_active in [false, true] {
        let mut policy = proc_grant().fs_read(&links.0).num_cpus(2);
        if deny_active {
            policy = policy.fs_deny("/tmp/sandlock-test-no-such-file");
        }
        let (_, out) = run_sh(&policy.build().unwrap(), &script).await;
        assert_eq!(
            out, "2\n1\nsame-hostname\nsame-hosts",
            "deny active: {}",
            deny_active
        );
    }
}

/// The real /etc/hostname keeps no Landlock grant: a spelling the supervisor
/// cannot resolve, such as a magic link, goes to the kernel and must not
/// reach it. The rest of /etc stays readable and listable.
#[tokio::test]
async fn test_virtualized_etc_file_has_no_grant_on_its_real_inode() {
    let Ok(real) = std::fs::read_to_string("/etc/hostname") else {
        return;
    };
    let policy = proc_grant().build().unwrap();
    let script = concat!(
        "cd /etc && printf 'cwd:%s\n' \"$(cat /proc/self/cwd/hostname 2>&1)\"; ",
        "set -- /etc/pass*; echo $1; cat /etc/hostname"
    );
    let (_, out) = run_sh(&policy, script).await;
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{:?}", out);
    assert!(
        !lines[0].contains(real.trim()),
        "the real hostname leaked through a magic link: {:?}",
        out
    );
    assert_eq!(lines[1], "/etc/passwd");
    assert!(lines[2].starts_with("sandbox-"), "{:?}", out);
}

/// /proc/self/root is / for a sandbox without a chroot and cwd is where the
/// task is, so a spelling through them names the same file, virtual or hidden.
#[tokio::test]
async fn test_root_and_cwd_magic_links_name_the_virtual_file() {
    let policy = proc_grant().build().unwrap();
    let script = concat!(
        "[ \"$(cat /proc/self/root/etc/hostname)\" = \"$(cat /etc/hostname)\" ] && echo root-hostname; ",
        "grep -c : /proc/self/root/proc/net/dev; ",
        "cd /etc && [ \"$(cat /proc/self/cwd/hostname)\" = \"$(cat /etc/hostname)\" ] && echo cwd-hostname; ",
        "[ \"$(cat /proc/$$/root/etc/hosts)\" = \"$(cat /etc/hosts)\" ] && echo pid-root-hosts; ",
        "[ -d /proc/self/root ] && [ -f /proc/self/root/etc/passwd ] && [ -f /proc/self/cwd/hostname ] ",
        "&& [ -f /proc/self/./exe ] && [ -f /proc//self/root//etc/passwd ] ",
        "&& echo stat-through-links"
    );
    let (_, out) = run_sh(&policy, script).await;
    assert_eq!(
        out,
        "root-hostname\n1\ncwd-hostname\npid-root-hosts\nstat-through-links"
    );
}

/// /proc/self/fd/N is a magic link to what the task holds open, so a spelling
/// through it names the entry beneath that descriptor, as root and cwd do.
#[tokio::test]
async fn test_stat_through_a_descriptor_link() {
    let root = readlink_fixture();
    let script = r#"
import os, sys, errno
root = sys.argv[1]
dirfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)

def errno_of(call, path):
    try: call(path)
    except OSError as e: return e.errno
    return None

for spelling in ['/proc/self/fd/%d' % dirfd,
                 '/proc/self/task/%d/fd/%d' % (os.getpid(), dirfd)]:
    for call in (os.stat, os.lstat):
        assert call(spelling + '/file').st_ino == call(root + '/file').st_ino, (spelling, call)
        assert errno_of(call, spelling + '/missing') == errno.ENOENT, (spelling, call)
    assert os.stat(spelling + '/link').st_ino == os.stat(root + '/file').st_ino, spelling
    assert os.path.islink(spelling + '/link'), spelling
    assert os.readlink(spelling) == root, spelling
print('OK')
"#;
    let mut policy = proc_grant().fs_read(root.path()).build().unwrap();
    let result = policy
        .run(&["python3", "-c", script, root.path().to_str().unwrap()])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

#[tokio::test]
async fn test_proc_net_closed_view() {
    let mut policy = proc_grant().build().unwrap();
    let script = r#"
import os, errno, stat, time, ctypes, struct
libc = ctypes.CDLL(None, use_errno=True)
now = time.time()
expected = {'dev', 'if_inet6', 'route', 'ipv6_route', 'fib_trie', 'arp',
            'tcp', 'tcp6', 'udp', 'udp6', 'unix', 'sockstat', 'sockstat6'}
for base in ['/proc/net', '/proc/self/net', '/proc/thread-self/net',
             f'/proc/{os.getpid()}/net', f'/proc/{os.getpid()}/task/{os.getpid()}/net']:
    assert set(os.listdir(base)) == expected, (base, os.listdir(base))
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    for name in expected:
        assert stat.S_ISREG(os.stat(name, dir_fd=fd).st_mode), name
        child = os.open(name, os.O_RDONLY, dir_fd=fd)
        by_path, by_fd = os.stat(name, dir_fd=fd), os.fstat(child)
        assert (by_path.st_ino, by_path.st_mode, by_path.st_size) == (by_fd.st_ino, by_fd.st_mode, by_fd.st_size), name
        for attr in ['st_atime_ns', 'st_mtime_ns', 'st_ctime_ns']:
            timestamp = getattr(by_path, attr)
            assert abs(timestamp / 1e9 - now) < 60, (name, attr, timestamp, now)
            assert timestamp == getattr(by_fd, attr), (name, attr)
            assert timestamp == getattr(os.stat(name, dir_fd=fd), attr), (name, attr)
        buf = ctypes.create_string_buffer(256)
        assert libc.statx(fd, name.encode(), 0, 0x7ff, buf) == 0, ctypes.get_errno()
        for offset, attr in [(64, 'st_atime_ns'), (96, 'st_ctime_ns'), (112, 'st_mtime_ns')]:
            seconds, nanos = struct.unpack_from('=qI', buf.raw, offset)
            assert seconds * 1000000000 + nanos == getattr(by_path, attr), (name, attr)
        os.read(child, 8192)
        os.close(child)
    for name in ['snmp', 'netstat', 'dev_mcast', 'netfilter', 'unknown']:
        for operation in [lambda: os.open(name, os.O_RDONLY, dir_fd=fd),
                          lambda: os.stat(name, dir_fd=fd)]:
            try:
                operation()
            except OSError as e:
                assert e.errno == errno.ENOENT, (name, e)
            else:
                raise AssertionError(name)
    os.close(fd)
print('OK')
"#;
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

#[tokio::test]
async fn test_proc_net_owned_sockets_without_remap() {
    let host_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    use std::os::fd::AsRawFd;
    fn inode(fd: i32) -> u64 {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
        st.st_ino
    }
    let script = format!(
        r#"
import os, socket
sockets = []
for kind, table, foreign in [(socket.SOCK_STREAM, 'tcp', {tcp}), (socket.SOCK_DGRAM, 'udp', {udp})]:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(('127.0.0.1', 0))
    if kind == socket.SOCK_STREAM: s.listen()
    sockets.append(s)
    own = os.fstat(s.fileno()).st_ino
    rows = open('/proc/net/' + table).read().splitlines()[1:]
    found = {{int(row.split()[9]) for row in rows}}
    assert own in found, (table, own, rows)
    assert foreign not in found, (table, foreign, rows)
print('OK')
"#,
        tcp = inode(host_tcp.as_raw_fd()),
        udp = inode(host_udp.as_raw_fd())
    );
    let mut policy = proc_grant()
        .net_allow("udp://127.0.0.1:53")
        .net_allow_bind("0")
        .build()
        .unwrap();
    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

#[tokio::test]
async fn test_proc_net_directory_stream() {
    let mut policy = proc_grant().build().unwrap();
    let script = r#"
import os, ctypes, errno, platform
libc = ctypes.CDLL(None, use_errno=True)
nr = 217 if platform.machine() == 'x86_64' else 61
fd = os.open('/proc/net', os.O_RDONLY | os.O_DIRECTORY)
other = os.dup(fd)
buf = ctypes.create_string_buffer(4096)
def read(fd, count=4096, addr=None, syscall=nr):
    n = libc.syscall(syscall, fd, ctypes.byref(buf) if addr is None else addr, count)
    if n < 0: return n, ctypes.get_errno()
    names = []
    offset = 0
    while offset < n:
        length = int.from_bytes(buf.raw[offset+16:offset+18], 'little')
        start = 19 if syscall == nr else 18
        names.append(buf.raw[offset+start:offset+length].split(b'\0')[0].decode())
        offset += length
    return n, names
assert read(fd, 1) == (-1, errno.EINVAL)
assert read(fd, 4096, ctypes.c_void_p(1)) == (-1, errno.EFAULT)
assert read(fd, 24)[1] == ['.']
assert read(other, 24)[1] == ['..']
pid = os.fork()
if pid == 0:
    try:
        assert read(fd)[0] > 0
    except BaseException:
        os._exit(1)
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert read(fd) == (0, [])
assert read(other) == (0, [])
assert read(fd) == (0, [])
os.lseek(other, 0, os.SEEK_SET)
assert read(fd, 24)[1] == ['.']
if platform.machine() == 'x86_64':
    os.lseek(fd, 0, os.SEEK_SET)
    assert read(fd, 24, syscall=78)[1] == ['.']
os.close(other)
os.close(fd)
fd = os.open('/proc/net', os.O_RDONLY | os.O_DIRECTORY)
assert read(fd, 24)[1] == ['.']
os.close(fd)
fd = os.open('/usr/lib', os.O_RDONLY | os.O_DIRECTORY)
position = os.lseek(fd, 0, os.SEEK_CUR)
assert read(fd, 4096, ctypes.c_void_p(1)) == (-1, errno.EFAULT)
assert os.lseek(fd, 0, os.SEEK_CUR) == position
os.close(fd)
print('OK')
"#;
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(result.stderr.as_deref().unwrap_or_default())
    );
}

#[tokio::test]
#[cfg(feature = "cow")]
async fn test_proc_net_chroot_and_cow_aliases() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("proc")).unwrap();
    let python = std::fs::read("/usr/bin/python3").unwrap();
    let elf = goblin::elf::Elf::parse(&python).unwrap();
    let interpreter = elf.interpreter.unwrap();
    let target = root.path().join(interpreter.trim_start_matches('/'));
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::copy(interpreter, target).unwrap();
    std::os::unix::fs::symlink("/proc/self/net", root.path().join("network")).unwrap();
    let script = r#"
import os, errno, stat
assert stat.S_ISLNK(os.lstat('/proc/net').st_mode)
assert os.readlink('/proc/net') == 'self/net'
if os.path.exists('/p'):
    assert stat.S_ISLNK(os.lstat('/p/net').st_mode)
    assert os.readlink('/p/net') == 'self/net'
for base in ['/proc/net', '/network', '/mapped']:
    assert 'tcp' in os.listdir(base)
    assert 'snmp' not in os.listdir(base)
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    assert b'lo:' in os.read(os.open('dev', os.O_RDONLY, dir_fd=fd), 4096)
    assert stat.S_ISREG(os.stat('dev', dir_fd=fd).st_mode)
    try: os.open('snmp', os.O_RDONLY, dir_fd=fd)
    except OSError as e: assert e.errno == errno.ENOENT
    else: raise AssertionError('host snmp opened')
    os.close(fd)
print('OK')
"#;
    let mut builder = proc_grant()
        .chroot(root.path())
        .fs_read("/network")
        .fs_mount("/mapped", "/proc/net")
        .fs_mount("/proc", "/proc")
        .fs_mount("/p", "/proc");
    for path in ["/usr", "/lib", "/lib64", "/bin", "/etc"] {
        if std::path::Path::new(path).exists() {
            builder = builder.fs_mount(path, path);
        }
    }
    let result = builder
        .build()
        .unwrap()
        .run(&["/usr/bin/python3", "-c", script])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));

    let work = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/proc/self/net", work.path().join("network")).unwrap();
    let script = script
        .replace("'/network'", &format!("{:?}", work.path().join("network")))
        .replace(", '/mapped'", "");
    let mut policy = proc_grant()
        .workdir(work.path())
        .fs_write(work.path())
        .on_exit(sandlock_core::sandbox::BranchAction::Abort)
        .build()
        .unwrap();
    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

#[tokio::test]
async fn test_proc_net_open_flags_and_metadata() {
    let mut policy = proc_grant().build().unwrap();
    let script = r#"
import os, errno, stat, fcntl
assert os.readlink('/proc/net') == 'self/net'
assert stat.S_ISLNK(os.lstat('/proc/net').st_mode)
assert stat.S_ISDIR(os.stat('/proc/net').st_mode)
assert stat.S_ISDIR(os.lstat('/proc/net/.').st_mode)
assert not os.access('/proc/net/snmp', os.F_OK)
assert not os.access('/proc/net/tcp', os.W_OK)
for flags in [os.O_RDONLY, os.O_RDONLY | os.O_CLOEXEC]:
    fd = os.open('/proc/net/tcp', flags)
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH == flags & os.O_PATH
    if flags & os.O_PATH:
        try: os.read(fd, 1)
        except OSError as e: assert e.errno == errno.EBADF
        else: raise AssertionError('read O_PATH')
    os.close(fd)
for path, flags, expected in [('/proc/net', os.O_RDONLY | os.O_NOFOLLOW, errno.ELOOP),
                              ('/proc/net/tcp', os.O_DIRECTORY, errno.ENOTDIR),
                              ('/proc/net/tcp/', os.O_RDONLY, errno.ENOTDIR),
                              ('/proc/net/tcp', os.O_WRONLY, errno.EACCES),
                              ('/proc/net/snmp', os.O_PATH, errno.ENOENT),
                              ('/proc/net/tcp', os.O_PATH, errno.EOPNOTSUPP)]:
    try: os.open(path, flags)
    except OSError as e: assert e.errno == expected, (path, flags, e)
    else: raise AssertionError((path, flags))
print('OK')
"#;
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

#[tokio::test]
async fn test_proc_net_openat2_respects_resolution_root() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("proc/net")).unwrap();
    std::fs::write(root.path().join("proc/net/tcp"), b"ordinary file").unwrap();
    let script = format!(
        r#"
import os, ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
class How(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64), ('resolve', ctypes.c_uint64)]
def openat2(dirfd, path, resolve):
    how = How(os.O_RDONLY, 0, resolve)
    return libc.syscall(437, dirfd, path.encode(), ctypes.byref(how), ctypes.sizeof(how))
root = os.open({root:?}, os.O_RDONLY | os.O_DIRECTORY)
fd = openat2(root, '/proc/net/tcp', 0x10)
assert fd >= 0, ctypes.get_errno()
assert os.read(fd, 128) == b'ordinary file'
os.close(fd)
fd = openat2(-100, '/proc/net/dev', 4)
assert fd == -1 and ctypes.get_errno() == errno.ELOOP
fd = openat2(-100, '/proc/net/dev', 2)
assert fd >= 0, ctypes.get_errno()
assert b'lo:' in os.read(fd, 4096)
os.close(fd)
print('OK')
"#,
        root = root.path().to_str().unwrap()
    );
    let mut policy = proc_grant().fs_read(root.path()).build().unwrap();
    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

fn readlink_fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file"), b"").unwrap();
    std::fs::create_dir(root.path().join("dir")).unwrap();
    std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
    std::os::unix::fs::symlink("missing", root.path().join("dangling")).unwrap();
    root
}

/// readlink on an existing non-link must fail with EINVAL, as it does
/// natively, even though the handler reads through an empty-path readlinkat,
/// for which the kernel reports ENOENT.
#[tokio::test]
async fn test_readlink_errno_matches_native() {
    let root = readlink_fixture();
    let script = r#"
import os, sys, errno
root = sys.argv[1]
def check(path, expected, **kw):
    try: actual = os.readlink(path, **kw)
    except OSError as e: actual = e.errno
    assert actual == expected, (path, kw, actual, expected)
dirfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
for name, expected in [('file', errno.EINVAL), ('dir', errno.EINVAL), ('link', 'file'),
                       ('dangling', 'missing'), ('missing', errno.ENOENT),
                       ('file/child', errno.ENOTDIR)]:
    check(os.path.join(root, name), expected)
    check(name, expected, dir_fd=dirfd)
# An explicit empty path keeps the kernel's ENOENT for a non-link.
for name, expected in [('file', errno.ENOENT), ('dir', errno.ENOENT), ('link', 'file')]:
    fd = os.open(os.path.join(root, name), os.O_PATH | os.O_NOFOLLOW)
    check('', expected, dir_fd=fd)
    os.close(fd)
check('/proc/self', str(os.getpid()))
check('/proc/self/fd/%d' % dirfd, root)
print('OK')
"#;
    let mut policy = proc_grant().fs_read(root.path()).build().unwrap();
    let result = policy
        .run(&["python3", "-c", script, root.path().to_str().unwrap()])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

/// glibc realpath(3) takes EINVAL from readlink to mean "not a link" but
/// fails on ENOENT, so a wrong errno made existing paths unresolvable.
/// Python's os.path.realpath tolerates either, hence the libc call.
#[tokio::test]
async fn test_readlink_libc_realpath() {
    let root = readlink_fixture();
    let script = r#"
import ctypes, os, sys
root = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
libc.realpath.restype = ctypes.c_char_p
buf = ctypes.create_string_buffer(4096)
for name, target in [('file', 'file'), ('dir', 'dir'), ('link', 'file'),
                     ('dangling', None), ('missing', None)]:
    resolved = libc.realpath(os.fsencode(os.path.join(root, name)), buf)
    expected = target and os.fsencode(os.path.join(root, target))
    assert resolved == expected, (name, resolved, ctypes.get_errno())
print('OK')
"#;
    let mut policy = proc_grant().fs_read(root.path()).build().unwrap();
    let result = policy
        .run(&["python3", "-c", script, root.path().to_str().unwrap()])
        .await
        .unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
}

/// A virtual file comes back from a memfd the supervisor injects, and that
/// fd has to carry the child's own O_CLOEXEC choice. Forcing it on closed
/// the descriptor across exec, so a program that opened /etc/hosts,
/// /proc/cpuinfo or a seeded /dev/urandom for a child it was about to exec
/// handed over nothing.
#[tokio::test]
async fn test_virtual_files_keep_the_callers_cloexec_choice() {
    let script = r#"
import ctypes, fcntl, os
libc = ctypes.CDLL(None, use_errno=True)
out = []
for path in (b'/proc/cpuinfo', b'/etc/hosts', b'/dev/urandom'):
    for flags in (os.O_RDONLY, os.O_RDONLY | os.O_CLOEXEC):
        fd = libc.open(path, flags)
        assert fd >= 0, (path, ctypes.get_errno())
        out.append(str(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC))
        os.close(fd)
print(' '.join(out))
"#;
    let mut policy = proc_grant()
        .fs_read("/dev")
        .num_cpus(1)
        .random_seed(1)
        .build()
        .unwrap();
    let result = policy.run(&["python3", "-c", script]).await.unwrap();
    assert!(result.success(), "{}", result.stderr_str().unwrap_or(""));
    assert_eq!(result.stdout_str().unwrap_or("").trim(), "0 1 0 1 0 1");
}
