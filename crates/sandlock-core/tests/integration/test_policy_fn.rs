use sandlock_core::policy_fn::{
    Approval, Permissions, PolicyFn, PolicyFnError, SyscallCategory, Verdict,
};
use sandlock_core::sandbox::ByteSize;
use sandlock_core::Sandbox;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sandlock-test-policyfn-{}-{}",
        name,
        std::process::id()
    ))
}

/// A live TCP listener on `host:ephemeral`. Connecting to it *succeeds* when
/// allowed, so a deny-test can tell a real block from a connection that would
/// have failed anyway (e.g. ECONNREFUSED to a dead port).
fn loopback_listener(host: &str) -> (TcpListener, u16) {
    let l = TcpListener::bind((host, 0)).expect("bind loopback listener");
    let port = l.local_addr().unwrap().port();
    (l, port)
}

fn base_policy() -> sandlock_core::SandboxBuilder {
    Sandbox::builder()
        .fs_read("/usr")
        .fs_read("/lib")
        .fs_read_if_exists("/lib64")
        .fs_read("/bin")
        .fs_read("/etc")
        .fs_read("/proc")
        .fs_read("/dev")
        .fs_write("/tmp")
}

/// Test that the policy callback receives events with metadata.
#[tokio::test]
async fn test_policy_fn_receives_events_with_metadata() {
    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = events.clone();

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            events_clone.lock().unwrap().push(event.syscall.clone());
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", "print('hello')"])
        .await
        .unwrap();
    assert!(result.success());

    let captured = events.lock().unwrap();
    assert!(!captured.is_empty(), "should receive events");

    // Should have at least one openat (file syscall) and one execve.
    assert!(
        captured.iter().any(|n| n == "openat"),
        "should include openat, got: {:?}",
        &captured[..captured.len().min(5)]
    );
    assert!(
        captured.iter().any(|n| n == "execve"),
        "should include execve, got: {:?}",
        &captured[..captured.len().min(5)]
    );
}

/// Verdict::Deny blocks a connect syscall (with EPERM), attributable to the
/// callback. The previous version connected to a dead port (127.0.0.1:1) and
/// accepted any error as "blocked", so it passed even if the deny did nothing.
/// Target a live listener on an allowlisted port: Landlock permits it and the
/// listener would accept it, so the EPERM can only come from the policy_fn.
#[tokio::test]
async fn test_policy_fn_deny_connect() {
    let out = temp_file("deny-connect");
    let (_listener, port) = loopback_listener("127.0.0.1");

    let policy = base_policy()
        .net_allow(format!("127.0.0.1:{port}"))
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "connect" {
                return Verdict::Deny; // EPERM
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s.settimeout(3)\n",
            "try:\n",
            "  s.connect(('127.0.0.1', {port}))\n",
            "  open('{out}', 'w').write('CONNECTED')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write('BLOCKED:%d' % e.errno)\n",
        ),
        port = port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    // EPERM (1) from the policy_fn deny — not a dead-port ECONNREFUSED.
    assert_eq!(
        content, "BLOCKED:1",
        "connect should be denied by policy_fn (EPERM)"
    );
}

#[tokio::test]
async fn test_policy_fn_deny_connect_does_not_leave_socket_connected() {
    let out = temp_file("deny-connect-no-send");
    let (listener, port) = loopback_listener("127.0.0.1");
    listener.set_nonblocking(true).unwrap();

    let mut policy = base_policy()
        .net_allow(format!("127.0.0.1:{port}"))
        .policy_fn(PolicyFn::new(|event, _ctx| {
            if event.syscall == "connect" {
                Verdict::Deny
            } else {
                Verdict::Allow
            }
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s.settimeout(2)\n",
            "try:\n",
            "  s.connect(('127.0.0.1', {port}))\n",
            "  connect_result = 'CONNECTED'\n",
            "except OSError as e:\n",
            "  connect_result = 'DENIED:%d' % e.errno\n",
            "try:\n",
            "  s.sendall(b'escaped')\n",
            "  send_result = 'SENT'\n",
            "except OSError as e:\n",
            "  send_result = 'BLOCKED:%d' % e.errno\n",
            "open('{out}', 'w').write(connect_result + ';' + send_result)\n",
        ),
        port = port,
        out = out.display()
    );

    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert!(
        content.starts_with("DENIED:1;"),
        "connect should be denied, got {content:?}"
    );
    assert!(
        !content.ends_with(";SENT"),
        "denied socket still sent data: {content:?}"
    );
    assert!(
        listener.accept().is_err(),
        "denied connect reached the listener"
    );
}

/// restrict narrows outbound to the listed rules and is enforced. Two live
/// loopback listeners are both allowlisted up front, so either would connect;
/// restricting to 127.0.0.1 must permit the first and refuse the second
/// (ECONNREFUSED, errno 111).
#[tokio::test]
async fn test_policy_fn_restrict_takes_effect() {
    let out = temp_file("restrict-net-effect");
    let (_l1, p1) = loopback_listener("127.0.0.1");
    let (_l2, p2) = loopback_listener("127.0.0.2");

    let policy = base_policy()
        .net_allow(format!("127.0.0.1:{p1}"))
        .net_allow(format!("127.0.0.2:{p2}"))
        .policy_fn(PolicyFn::new(move |event, ctx| {
            if event.syscall == "execve" {
                ctx.restrict(&Permissions::new().net_allow("127.0.0.1:*"))
                    .unwrap();
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(concat!(
        "import socket\n",
        "def probe(ip, port):\n",
        "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)\n",
        "    try:\n",
        "        s.connect((ip, port)); return 'OK'\n",
        "    except OSError as e: return 'ERR%d' % e.errno\n",
        "    finally: s.close()\n",
        "open('{out}', 'w').write('allowed=' + probe('127.0.0.1', {p1}) + ' denied=' + probe('127.0.0.2', {p2}))\n",
    ), out = out.display(), p1 = p1, p2 = p2);

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert!(
        content.contains("allowed=OK"),
        "listed IP should still connect, got: {}",
        content
    );
    assert!(
        content.contains("denied=ERR111"),
        "non-listed IP should be refused, got: {}",
        content
    );
}

/// Test deny_path blocks filesystem access dynamically.
#[tokio::test]
async fn test_policy_fn_deny_path() {
    let out = temp_file("deny-path");

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, ctx| {
            if event.syscall == "execve" {
                ctx.deny_path("/etc/hostname").unwrap();
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "try:\n",
            "  with open('/etc/hostname') as f:\n",
            "    open('{out}', 'w').write('READ:' + f.read().strip())\n",
            "except (PermissionError, OSError) as e:\n",
            "  open('{out}', 'w').write(f'BLOCKED:{{e.errno}}')\n",
        ),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("BLOCKED"),
        "path should be denied, got: {}",
        content
    );

    let _ = std::fs::remove_file(&out);
}

/// Test passthrough — callback with Verdict::Allow doesn't interfere.
#[tokio::test]
async fn test_policy_fn_passthrough() {
    let call_count: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
    let count_clone = call_count.clone();

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |_event, _ctx| {
            *count_clone.lock().unwrap() += 1;
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", "print('hello')"])
        .await
        .unwrap();
    assert!(result.success());

    let count = *call_count.lock().unwrap();
    assert!(
        count > 0,
        "callback should have been called at least once, got {}",
        count
    );
}

/// Test execve events include argv (TOCTOU-safe via sibling freeze).
#[tokio::test]
async fn test_policy_fn_execve_argv() {
    let argvs: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let argvs_clone = argvs.clone();

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "execve" {
                if let Some(ref args) = event.argv {
                    argvs_clone.lock().unwrap().push(args.clone());
                }
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", "print('argv test')"])
        .await
        .unwrap();
    assert!(result.success());

    let captured = argvs.lock().unwrap();
    assert!(!captured.is_empty(), "should have captured execve argv");
    let has_python = captured
        .iter()
        .any(|args| args.iter().any(|a| a.contains("python3")));
    assert!(
        has_python,
        "argv should contain python3, got: {:?}",
        *captured
    );
}

/// Test argv_contains-based denial. The supervisor freezes sibling
/// threads of the calling tid before Continue, so the policy_fn's
/// argv inspection binds to what the kernel will run.
#[tokio::test]
async fn test_policy_fn_deny_by_argv() {
    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "execve" && event.argv_contains("malicious") {
                return Verdict::Deny;
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["echo", "malicious"])
        .await
        .unwrap();
    assert!(
        !result.success(),
        "execve with 'malicious' in argv should be denied"
    );
}

/// Test event has host/port metadata for connect.
#[tokio::test]
async fn test_policy_fn_connect_metadata() {
    let events: Arc<Mutex<Vec<(Option<std::net::IpAddr>, Option<u16>)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let events_clone = events.clone();

    let policy = base_policy()
        .net_allow("127.0.0.1:443")
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "connect" {
                events_clone.lock().unwrap().push((event.host, event.port));
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&[
            "python3",
            "-c",
            "import socket; s=socket.socket(); s.settimeout(0.1); \
         s.connect_ex(('127.0.0.1', 9999)); s.close()",
        ])
        .await
        .unwrap();
    let _ = result;

    let captured = events.lock().unwrap();
    if !captured.is_empty() {
        let (host, port) = &captured[0];
        assert!(host.is_some(), "connect event should have host");
        assert!(port.is_some(), "connect event should have port");
    }
}

// ============================================================
// Category tests
// ============================================================

/// Test that events have correct categories.
#[tokio::test]
async fn test_policy_fn_event_categories() {
    let categories: Arc<Mutex<Vec<(String, SyscallCategory)>>> = Arc::new(Mutex::new(Vec::new()));
    let cats_clone = categories.clone();

    let policy = base_policy()
        .net_allow("127.0.0.1:443")
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            cats_clone
                .lock()
                .unwrap()
                .push((event.syscall.clone(), event.category));
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", "print('categories')"])
        .await
        .unwrap();
    assert!(result.success());

    let captured = categories.lock().unwrap();
    // openat should be Filesystem
    let has_file = captured
        .iter()
        .any(|(_, c)| *c == SyscallCategory::Filesystem);
    assert!(
        has_file,
        "should have File category events, got: {:?}",
        *captured
    );
    let has_exec = captured
        .iter()
        .any(|(s, c)| s == "execve" && *c == SyscallCategory::Exec);
    assert!(
        has_exec,
        "execve should be an Exec event, got: {:?}",
        *captured
    );
}

/// Syscalls trapped only for the memory limit have no category and must not
/// reach the callback.
#[tokio::test]
async fn test_policy_fn_skips_memory_limit_syscalls() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen.clone();

    let mut policy = base_policy()
        .max_memory(ByteSize::mib(256))
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            seen_clone.lock().unwrap().push(event.syscall.clone());
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .run_interactive(&["python3", "-c", "print('memory')"])
        .await
        .unwrap();
    assert!(result.success());

    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(
        !seen.iter().any(|s| matches!(
            s.as_str(),
            "mmap" | "munmap" | "brk" | "mremap" | "mprotect"
        )),
        "memory syscalls reached the callback: {:?}",
        *seen
    );
}

#[tokio::test]
async fn test_policy_fn_network_events_only() {
    let (_listener, port) = loopback_listener("127.0.0.1");
    let seen: Arc<Mutex<Vec<(String, SyscallCategory)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen.clone();
    let denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let denied_clone = denied.clone();

    let mut policy = base_policy()
        .net_allow(format!("127.0.0.1:{port}"))
        .policy_fn(
            PolicyFn::new(move |event, ctx| {
                if ctx.deny_path("/etc/hostname").is_ok() {
                    denied_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                seen_clone
                    .lock()
                    .unwrap()
                    .push((event.syscall.clone(), event.category));
                Verdict::Allow
            })
            .events(&[SyscallCategory::Network]),
        )
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket, subprocess\n",
            "open('/etc/hostname').read()\n",
            "subprocess.run(['/bin/true'], check=True)\n",
            "s = socket.socket(); s.connect(('127.0.0.1', {port})); s.close()\n",
        ),
        port = port
    );
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    assert!(
        !denied.load(std::sync::atomic::Ordering::SeqCst),
        "deny_path must fail without filesystem events"
    );

    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().any(|(name, _)| name == "connect"),
        "connect event missing: {:?}",
        *seen
    );
    assert!(
        seen.iter().all(|(_, c)| *c == SyscallCategory::Network),
        "only network events expected: {:?}",
        *seen
    );
}

// ============================================================
// Parent PID tests
// ============================================================

/// Test that events include parent_pid.
#[tokio::test]
async fn test_policy_fn_parent_pid() {
    let ppids: Arc<Mutex<Vec<Option<u32>>>> = Arc::new(Mutex::new(Vec::new()));
    let ppids_clone = ppids.clone();

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "execve" {
                ppids_clone.lock().unwrap().push(event.parent_pid);
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", "print('ppid')"])
        .await
        .unwrap();
    assert!(result.success());

    let captured = ppids.lock().unwrap();
    assert!(!captured.is_empty(), "should have execve events");
    // At least one event should have a non-zero parent_pid
    let has_ppid = captured.iter().any(|p| p.map_or(false, |v| v > 0));
    assert!(
        has_ppid,
        "execve should have parent_pid > 0, got: {:?}",
        *captured
    );
}

// ============================================================
// DenyWith tests
// ============================================================

/// Test Verdict::DenyWith returns custom errno.
#[tokio::test]
async fn test_policy_fn_deny_with_eacces() {
    let out = temp_file("deny-eacces");

    let policy = base_policy()
        .net_allow("127.0.0.1:443")
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "connect" {
                return Verdict::DenyWith(libc::EACCES);
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket, errno\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s.settimeout(1)\n",
            "try:\n",
            "  s.connect(('127.0.0.1', 1))\n",
            "  open('{out}', 'w').write('CONNECTED')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write(f'ERR:{{e.errno}}')\n",
            "finally:\n",
            "  s.close()\n",
        ),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    // EACCES = 13
    assert!(
        content.contains("ERR:13"),
        "should get EACCES (13), got: {}",
        content
    );

    let _ = std::fs::remove_file(&out);
}

// ============================================================
// Audit tests
// ============================================================

/// Test Verdict::Audit allows the syscall but can be tracked.
#[tokio::test]
async fn test_policy_fn_audit() {
    let audited: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let audited_clone = audited.clone();

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.category == SyscallCategory::Filesystem {
                audited_clone.lock().unwrap().push(event.syscall.clone());
                return Verdict::Audit;
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let result = policy
        .clone()
        .run_interactive(&["cat", "/etc/hostname"])
        .await
        .unwrap();
    // Audit should allow the syscall — cat should succeed
    assert!(result.success(), "Audit should allow, not deny");

    let captured = audited.lock().unwrap();
    assert!(
        !captured.is_empty(),
        "should have audited filesystem events"
    );
}

/// restrict_pid narrows one process below the live rules: the listener is
/// allowlisted, so the refusal can only come from the per-process override.
#[tokio::test]
async fn test_policy_fn_restrict_pid_denies_connect() {
    let out = temp_file("restrict-pid-net");
    let (_listener, port) = loopback_listener("127.0.0.1");

    let policy = base_policy()
        .net_allow("127.0.0.1:*")
        .policy_fn(PolicyFn::new(move |event, ctx| {
            if event.syscall == "execve" {
                ctx.restrict_pid(event.pid, &Permissions::new().net_allow_none())
                    .unwrap();
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)\n",
            "try:\n",
            "  s.connect(('127.0.0.1', {port}))\n",
            "  open('{out}', 'w').write('CONNECTED')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write('ERR%d' % e.errno)\n",
        ),
        port = port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    // The listener is live, so a successful connect would read "CONNECTED";
    // ERR111 (ECONNREFUSED from the on-behalf deny) can only come from the
    // per-pid restriction.
    assert_eq!(
        content, "ERR111",
        "restrict_pid with no rules must deny the connect"
    );
}

/// With a policy_fn and no net_allow, nothing is reachable: the callback
/// allowing every event must not open the network.
#[tokio::test]
async fn policy_fn_without_net_allow_denies_connect() {
    let out = temp_file("policy-fn-no-net-allow");
    let (listener, port) = loopback_listener("127.0.0.1");
    listener.set_nonblocking(true).unwrap();

    let mut policy = base_policy()
        .policy_fn(PolicyFn::new(|_event, _ctx| Verdict::Allow))
        .build()
        .unwrap();
    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)\n",
            "try:\n",
            "  s.connect(('127.0.0.1', {port}))\n",
            "  open('{out}', 'w').write('CONNECTED')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write('ERR%d' % e.errno)\n",
        ),
        port = port,
        out = out.display()
    );
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert_eq!(content, "ERR111");
    assert!(
        listener.accept().is_err(),
        "connect reached the listener without net_allow"
    );
}

// ---------------------------------------------------------------------------
// Dynamic resource-limit enforcement + fork-tracking regression
// ---------------------------------------------------------------------------

/// restrict_max_memory tightens the static ceiling and is enforced. Set a
/// 256 MiB ceiling, restrict to 64 MiB on execve, then allocate 128 MiB: the
/// process is killed. The control (same ceiling, no restriction) allocates the
/// same 128 MiB fine — proving the kill is the dynamic limit, not the ceiling.
#[tokio::test]
async fn test_policy_fn_restrict_max_memory_enforced() {
    let alloc_128 = concat!(
        "import sys\n",
        "print('STARTED', flush=True)\n",
        "b = bytearray(128 * 1024 * 1024)\n",
        "b[::4096] = b'\\x01' * (len(b) // 4096)\n", // commit the pages
        "print('ALLOC_OK')\n",
    );

    let restricted = base_policy()
        .max_memory(ByteSize::mib(256))
        .policy_fn(PolicyFn::new(|event, ctx| {
            if event.syscall == "execve" {
                ctx.restrict_max_memory(64 * 1024 * 1024);
            }
            Verdict::Allow
        }))
        .build()
        .unwrap()
        .run(&["python3", "-c", alloc_128])
        .await
        .unwrap();
    let out = String::from_utf8_lossy(restricted.stdout.as_deref().unwrap_or(b""));
    assert!(out.contains("STARTED"), "should start, got: {}", out);
    assert!(
        !out.contains("ALLOC_OK"),
        "128 MiB must exceed the 64 MiB dynamic limit, got: {}",
        out
    );
    assert!(
        !restricted.success(),
        "process should be killed by the memory limit"
    );

    let baseline = base_policy()
        .max_memory(ByteSize::mib(256))
        .policy_fn(PolicyFn::new(|_e, _c| Verdict::Allow))
        .build()
        .unwrap()
        .run(&["python3", "-c", alloc_128])
        .await
        .unwrap();
    let out = String::from_utf8_lossy(baseline.stdout.as_deref().unwrap_or(b""));
    assert!(
        out.contains("ALLOC_OK"),
        "128 MiB under the 256 MiB ceiling should succeed, got: {}",
        out
    );
    assert!(baseline.success());
}

/// restrict_max_processes tightens the concurrent-process limit and is
/// enforced. Restrict to 1, then fork: the fork is denied with EAGAIN. The
/// control (no restriction) forks successfully.
#[tokio::test]
async fn test_policy_fn_restrict_max_processes_enforced() {
    let fork_once = concat!(
        "import os\n",
        "print('STARTED', flush=True)\n",
        "try:\n",
        "    pid = os.fork()\n",
        "    if pid == 0: os._exit(0)\n",
        "    os.waitpid(pid, 0); print('FORK_OK')\n",
        "except OSError as e: print('FORK_DENIED', e.errno)\n",
    );

    let restricted = base_policy()
        .policy_fn(PolicyFn::new(|event, ctx| {
            if event.syscall == "execve" {
                ctx.restrict_max_processes(1);
            }
            Verdict::Allow
        }))
        .build()
        .unwrap()
        .run(&["python3", "-c", fork_once])
        .await
        .unwrap();
    let out = String::from_utf8_lossy(restricted.stdout.as_deref().unwrap_or(b""));
    assert!(out.contains("STARTED"), "should start, got: {}", out);
    assert!(
        !out.contains("FORK_OK"),
        "fork must be denied under the limit, got: {}",
        out
    );
    assert!(
        out.contains("FORK_DENIED 11"),
        "fork should be denied with EAGAIN, got: {}",
        out
    );

    let baseline = base_policy()
        .policy_fn(PolicyFn::new(|_e, _c| Verdict::Allow))
        .build()
        .unwrap()
        .run(&["python3", "-c", fork_once])
        .await
        .unwrap();
    let out = String::from_utf8_lossy(baseline.stdout.as_deref().unwrap_or(b""));
    assert!(
        out.contains("FORK_OK"),
        "unrestricted fork should succeed, got: {}",
        out
    );
}

/// Regression: a workload that forks under an active policy_fn must not
/// deadlock the supervisor's fork-event ptrace tracking. Fork many times in one
/// run and require it to complete (bounded so a regression fails instead of
/// hanging the suite forever).
#[tokio::test]
async fn test_policy_fn_fork_does_not_deadlock() {
    let many_forks = concat!(
        "import os\n",
        "ok = 0\n",
        "for _ in range(30):\n",
        "    pid = os.fork()\n",
        "    if pid == 0: os._exit(0)\n",
        "    os.waitpid(pid, 0); ok += 1\n",
        "print('FORKS_OK', ok)\n",
    );

    let mut sb = base_policy()
        // count events so the fork path is exercised under an active callback
        .policy_fn(PolicyFn::new(|_e, _c| Verdict::Allow))
        .build()
        .unwrap();

    let result = tokio::time::timeout(
        Duration::from_secs(30),
        sb.run(&["python3", "-c", many_forks]),
    )
    .await
    .expect("policy_fn + fork() must not deadlock")
    .unwrap();

    assert!(result.success(), "run should complete");
    let out = String::from_utf8_lossy(result.stdout.as_deref().unwrap_or(b""));
    assert!(
        out.contains("FORKS_OK 30"),
        "all 30 forks should complete, got: {}",
        out
    );
}

/// A policy_fn-only sandbox (no COW, no network supervision) must receive
/// filesystem-mutation events with a resolved path: the policy_fn feature
/// itself puts these syscalls in the notif list, not other features.
#[tokio::test]
async fn test_policy_fn_fs_mutation_events() {
    let events: Arc<Mutex<Vec<(String, Option<PathBuf>)>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = events.clone();

    let policy = base_policy()
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            events_clone
                .lock()
                .unwrap()
                .push((event.syscall.clone(), event.path.clone()));
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let dir = temp_file("mutations-dir");
    let renamed = temp_file("mutations-renamed");
    let fifo = temp_file("mutations-fifo");
    let cmd = format!(
        "mkdir {dir} && mv {dir} {renamed} && rmdir {renamed} && mkfifo {fifo}",
        dir = dir.display(),
        renamed = renamed.display(),
        fifo = fifo.display(),
    );
    let result = policy.clone().run(&["sh", "-c", &cmd]).await.unwrap();
    assert!(result.success());
    let _ = std::fs::remove_file(&fifo);

    let captured = events.lock().unwrap();
    for name in ["mkdirat", "renameat2", "unlinkat", "mknodat"] {
        assert!(
            captured.iter().any(|(n, p)| n == name && p.is_some()),
            "expected a {name} event with a resolved path, got: {:?}",
            captured.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        );
    }
}

/// Verdict::Deny for an "openat" event must block openat2(2) too: openat2
/// emits the same event name, so a callback cannot tell them apart and a
/// held-gate that skipped openat2 would let opens bypass the deny.
#[tokio::test]
async fn test_policy_fn_deny_openat2() {
    let secret = temp_file("deny-openat2-secret");
    std::fs::write(&secret, "TOP_SECRET").unwrap();
    let out = temp_file("deny-openat2-out");
    let deny_path = secret.clone();

    let policy = base_policy()
        .fs_read("/tmp")
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "openat" && event.path.as_deref() == Some(deny_path.as_path()) {
                return Verdict::Deny; // EPERM
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    // SYS_openat2 = 437 on all supported arches; struct open_how { flags, mode, resolve }.
    let script = format!(
        concat!(
        "import ctypes, os\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "class How(ctypes.Structure):\n",
        "  _fields_ = [('f', ctypes.c_uint64), ('m', ctypes.c_uint64), ('r', ctypes.c_uint64)]\n",
        "how = How(f=os.O_RDONLY)\n",
        "fd = libc.syscall(437, -100, b'{secret}', ctypes.byref(how), ctypes.sizeof(how))\n",
        "if fd < 0:\n",
        "  open('{out}', 'w').write('BLOCKED:%d' % ctypes.get_errno())\n",
        "else:\n",
        "  open('{out}', 'w').write(os.read(fd, 32).decode())\n",
    ),
        secret = secret.display(),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&secret);
    assert_eq!(
        content, "BLOCKED:1",
        "openat2 must be denied by the policy_fn openat deny (EPERM)"
    );
}

/// Verdict::Deny for a "sendmsg" event must block the send: sendto is held,
/// so a datagram sent via sendmsg(2) must not bypass the verdict.
#[tokio::test]
async fn test_policy_fn_deny_sendmsg() {
    let out = temp_file("deny-sendmsg-out");
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let port = receiver.local_addr().unwrap().port();

    let policy = base_policy()
        .net_allow(format!("udp://127.0.0.1:{port}"))
        .policy_fn(PolicyFn::new(move |event, _ctx| {
            if event.syscall == "sendmsg" {
                return Verdict::Deny; // EPERM
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "try:\n",
            "  s.sendmsg([b'hi'], [], 0, ('127.0.0.1', {port}))\n",
            "  open('{out}', 'w').write('SENT')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write('BLOCKED:%d' % e.errno)\n",
        ),
        port = port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert_eq!(
        content, "BLOCKED:1",
        "sendmsg should be denied by policy_fn (EPERM)"
    );
    let mut buf = [0; 16];
    assert!(
        receiver.recv_from(&mut buf).is_err(),
        "denied sendmsg reached the receiver"
    );
}

#[tokio::test]
async fn test_policy_fn_deny_sendmmsg_has_no_side_effect() {
    let out = temp_file("deny-sendmmsg");
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let port = receiver.local_addr().unwrap().port();
    let mut policy = base_policy()
        .net_allow(format!("udp://127.0.0.1:{port}"))
        .policy_fn(PolicyFn::new(|event, _ctx| {
            if event.syscall == "sendmmsg" {
                Verdict::Deny
            } else {
                Verdict::Allow
            }
        }))
        .build()
        .unwrap();
    let script = format!(concat!(
        "import ctypes, socket, struct\n",
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
        "libc.sendmmsg.restype = ctypes.c_int\n",
        "\n",
        "class iovec(ctypes.Structure):\n",
        "    _fields_ = [('iov_base', ctypes.c_void_p), ('iov_len', ctypes.c_size_t)]\n",
        "\n",
        "class msghdr(ctypes.Structure):\n",
        "    _fields_ = [\n",
        "        ('msg_name', ctypes.c_void_p),\n",
        "        ('msg_namelen', ctypes.c_uint),\n",
        "        ('_p1', ctypes.c_uint),\n",
        "        ('msg_iov', ctypes.c_void_p),\n",
        "        ('msg_iovlen', ctypes.c_size_t),\n",
        "        ('msg_control', ctypes.c_void_p),\n",
        "        ('msg_controllen', ctypes.c_size_t),\n",
        "        ('msg_flags', ctypes.c_int),\n",
        "        ('_p2', ctypes.c_uint),\n",
        "    ]\n",
        "\n",
        "class mmsghdr(ctypes.Structure):\n",
        "    _fields_ = [('msg_hdr', msghdr), ('msg_len', ctypes.c_uint), ('_p', ctypes.c_uint)]\n",
        "\n",
        "def sai(ip, port):\n",
        "    return struct.pack('=HH4s8x', socket.AF_INET, socket.htons(port), socket.inet_aton(ip))\n",
        "\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "\n",
        "addr_ok = ctypes.create_string_buffer(sai('127.0.0.1', {port}))\n",
        "addr_blk = ctypes.create_string_buffer(sai('127.0.0.1', {port}))\n",
        "data = ctypes.create_string_buffer(b'x')\n",
        "\n",
        "iovs = (iovec * 2)()\n",
        "iovs[0].iov_base = ctypes.cast(data, ctypes.c_void_p).value\n",
        "iovs[0].iov_len = 1\n",
        "iovs[1].iov_base = ctypes.cast(data, ctypes.c_void_p).value\n",
        "iovs[1].iov_len = 1\n",
        "\n",
        "vec = (mmsghdr * 2)()\n",
        "vec[0].msg_hdr.msg_name = ctypes.cast(addr_ok, ctypes.c_void_p).value\n",
        "vec[0].msg_hdr.msg_namelen = 16\n",
        "vec[0].msg_hdr.msg_iov = ctypes.cast(ctypes.pointer(iovs[0]), ctypes.c_void_p).value\n",
        "vec[0].msg_hdr.msg_iovlen = 1\n",
        "vec[1].msg_hdr.msg_name = ctypes.cast(addr_blk, ctypes.c_void_p).value\n",
        "vec[1].msg_hdr.msg_namelen = 16\n",
        "vec[1].msg_hdr.msg_iov = ctypes.cast(ctypes.pointer(iovs[1]), ctypes.c_void_p).value\n",
        "vec[1].msg_hdr.msg_iovlen = 1\n",
        "\n",
        "ret = libc.sendmmsg(s.fileno(), vec, 2, 0)\n",
        "errno = ctypes.get_errno()\n",
        "msg0_len = vec[0].msg_len\n",
        "open('{out}', 'w').write(f'ret={{ret}} errno={{errno}} msg0_len={{msg0_len}}')\n",
        "s.close()\n",
    ), out = out.display(), port = port);

    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_file(out);
    assert_eq!(content, "ret=-1 errno=1 msg0_len=0");
    let mut buf = [0; 1];
    assert_eq!(
        receiver.recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

/// sendmmsg's vlen is an unsigned int the kernel caps at UIO_MAXIOV, so a
/// huge one must not make the supervisor decode an entry per unit of it.
#[tokio::test]
async fn test_policy_fn_sendmmsg_huge_vlen_is_bounded() {
    let out = temp_file("sendmmsg-vlen");
    // Without a net rule the sandbox refuses AF_INET SOCK_DGRAM sockets, so
    // allow one UDP destination; the send itself faults on the NULL vector.
    let mut policy = base_policy()
        .net_allow("udp://127.0.0.1:9")
        .policy_fn(PolicyFn::new(|_event, _ctx| Verdict::Allow))
        .build()
        .unwrap();
    let script = format!(
        concat!(
            "import ctypes, socket\n",
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "ret = libc.sendmmsg(s.fileno(), None, ctypes.c_uint(0xFFFFFFFF), 0)\n",
            "open('{out}', 'w').write(f'ret={{ret}} errno={{ctypes.get_errno()}}')\n",
        ),
        out = out.display()
    );
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        policy.run_interactive(&["python3", "-c", &script]),
    )
    .await
    .expect("a huge sendmmsg vlen held up the supervisor")
    .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert_eq!(content, format!("ret=-1 errno={}", libc::EFAULT));
}

#[tokio::test]
async fn verdict_timeout_denies_late_allow() {
    let policy = base_policy()
        .policy_fn(
            PolicyFn::new(|event, _ctx| {
                if event.syscall == "execve" {
                    std::thread::sleep(Duration::from_millis(150));
                }
                Verdict::Allow
            })
            .verdict_timeout(Some(Duration::from_millis(20))),
        )
        .build()
        .unwrap();
    let result = policy
        .clone()
        .run_interactive(&["/bin/true"])
        .await
        .unwrap();
    assert!(
        !result.success(),
        "a late approval must not execute the command"
    );
}

#[tokio::test]
async fn unlimited_approval_survives_old_five_second_limit() {
    let policy = base_policy()
        .policy_fn(
            PolicyFn::new(|event, _ctx| {
                if event.syscall == "execve" {
                    std::thread::sleep(Duration::from_millis(5200));
                }
                Verdict::Allow
            })
            .verdict_timeout(None),
        )
        .build()
        .unwrap();
    let mut sandbox = policy.clone();
    sandbox.spawn(&["/bin/sleep", "0.1"]).await.unwrap();
    let result = async {
        sandbox.wait().await?;
        sandbox.shutdown().await
    }
    .await
    .unwrap();
    assert!(
        result.success(),
        "unlimited approval must accept a late verdict"
    );
}

#[tokio::test]
async fn shutdown_cancels_unlimited_approval() {
    for shutdown in ["drop", "kill", "control"] {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = cancelled.clone();
        let name = format!("approval-shutdown-{}-{shutdown}", std::process::id());
        let mut sandbox = base_policy()
            .name(name.clone())
            .policy_fn(
                PolicyFn::new(move |event, ctx| {
                    if event.syscall == "execve" {
                        if let Some(tx) = entered_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        let deadline = std::time::Instant::now() + Duration::from_secs(2);
                        while !ctx.is_cancelled() && std::time::Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        observed.store(ctx.is_cancelled(), std::sync::atomic::Ordering::SeqCst);
                    }
                    Verdict::Allow
                })
                .verdict_timeout(None),
            )
            .build()
            .unwrap();
        sandbox.create(&["/bin/true"]).await.unwrap();
        sandbox.start().unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .unwrap()
            .unwrap();
        if shutdown != "drop" {
            if shutdown == "control" {
                let response = tokio::task::spawn_blocking(move || {
                    sandlock_core::control::send_control_request(
                        &name,
                        "kill",
                        serde_json::json!({}),
                    )
                })
                .await
                .unwrap()
                .unwrap();
                assert!(response.ok);
            } else {
                sandbox.kill().unwrap();
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while !cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("kill must cancel before wait or drop");
            tokio::time::timeout(Duration::from_secs(2), sandbox.wait())
                .await
                .unwrap()
                .unwrap();
        }
        drop(sandbox);
        assert!(cancelled.load(std::sync::atomic::Ordering::SeqCst));
    }
}

#[tokio::test]
async fn unlimited_approval_spawn_reports_denied_exec() {
    let mut sandbox = base_policy()
        .policy_fn(PolicyFn::new(|_, _| Verdict::Deny).verdict_timeout(None))
        .build()
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), sandbox.spawn(&["/bin/true"]))
        .await
        .expect("a denied exec must not wait forever");
    assert!(result.is_err());
}

/// A held connect waits for its verdict while another thread's supervised
/// syscall completes; the callback only approves once it saw that happen.
#[tokio::test]
async fn pending_approval_does_not_stall_supervisor() {
    let marker = temp_file("pending-marker");
    let _ = std::fs::remove_dir(&marker);
    let (_listener, port) = loopback_listener("127.0.0.1");
    let saw_marker = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = saw_marker.clone();
    let watched = marker.clone();

    let policy = base_policy()
        .net_allow(format!("127.0.0.1:{port}"))
        .policy_fn(
            PolicyFn::new(move |event, _ctx| {
                if event.syscall == "connect" && event.port == Some(port) {
                    let deadline = std::time::Instant::now() + Duration::from_secs(3);
                    while std::time::Instant::now() < deadline {
                        if watched.exists() {
                            observed.store(true, std::sync::atomic::Ordering::SeqCst);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                Verdict::Allow
            })
            .verdict_timeout(Some(Duration::from_secs(10))),
        )
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import os, socket, threading, time\n",
            "def dial():\n",
            "  socket.create_connection(('127.0.0.1', {port}), timeout=10)\n",
            "t = threading.Thread(target=dial)\n",
            "t.start()\n",
            "time.sleep(0.2)\n",
            "os.mkdir('{marker}')\n",
            "t.join()\n",
        ),
        port = port,
        marker = marker.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    let _ = std::fs::remove_dir(&marker);
    assert!(result.success());
    assert!(
        saw_marker.load(std::sync::atomic::Ordering::SeqCst),
        "mkdir must complete while the connect approval is pending"
    );
}

/// argv is judged without a freeze; a thread that rewrites it while the
/// approval is pending must not get the rewritten argv executed.
#[tokio::test]
async fn argv_rewritten_during_approval_is_refused() {
    let out = temp_file("argv-rewrite");
    let policy = base_policy()
        .fs_write(std::env::temp_dir())
        .policy_fn(PolicyFn::new(|event, _ctx| {
            if event.syscall == "execve" && event.argv_contains("safe") {
                std::thread::sleep(Duration::from_millis(300));
            }
            Verdict::Allow
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import ctypes, threading, time\n",
            "libc = ctypes.CDLL(None, use_errno=True)\n",
            "arg = ctypes.create_string_buffer(b'safe')\n",
            "argv = (ctypes.c_char_p * 3)(b'/bin/echo', ctypes.cast(arg, ctypes.c_char_p), None)\n",
            "def rewrite():\n",
            "  time.sleep(0.05)\n",
            "  ctypes.memmove(arg, b'evil', 4)\n",
            "threading.Thread(target=rewrite).start()\n",
            "libc.execv(b'/bin/echo', argv)\n",
            "open('{out}', 'w').write('ERRNO:%d' % ctypes.get_errno())\n",
        ),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert!(result.success());
    assert_eq!(
        content, "ERRNO:1",
        "exec of rewritten argv must fail with EPERM"
    );
}

/// Siblings frozen for an allowed exec die in de_thread as tracees; the
/// exec only completes once the supervisor reaps them.
#[tokio::test]
async fn exec_with_live_sibling_thread_completes() {
    let policy = base_policy()
        .policy_fn(PolicyFn::new(|_, _| Verdict::Allow))
        .build()
        .unwrap();
    let script = concat!(
        "import os, threading, time\n",
        "threading.Thread(target=time.sleep, args=(30,), daemon=True).start()\n",
        "os.execv('/bin/true', ['true'])\n",
    );
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        policy.clone().run_interactive(&["python3", "-c", script]),
    )
    .await
    .expect("exec hung behind a frozen sibling thread");
    assert!(result.unwrap().success());
}

/// A deferred callback keeps the connect's approval and answers it only
/// when a later event arrives, which needs both the callback thread and
/// the supervisor to keep going while the connect is held.
#[tokio::test]
async fn deferred_approval_resolved_by_later_event() {
    let marker = temp_file("deferred-marker");
    let _ = std::fs::remove_dir(&marker);
    let out = temp_file("deferred-out");
    let (_listener, port) = loopback_listener("127.0.0.1");
    let held: Arc<Mutex<Option<sandlock_core::policy_fn::Approval>>> = Arc::new(Mutex::new(None));
    let marker_name = marker.file_name().unwrap().to_owned();

    let policy = base_policy()
        .net_allow(format!("127.0.0.1:{port}"))
        .policy_fn(PolicyFn::deferred(move |event, _ctx, approval| {
            if event.syscall == "connect" && event.port == Some(port) {
                *held.lock().unwrap() = approval;
                return;
            }
            if event.syscall == "mkdirat"
                && event.path.as_ref().and_then(|p| p.file_name()) == Some(&marker_name)
            {
                if let Some(connect) = held.lock().unwrap().take() {
                    connect.allow();
                }
            }
            if let Some(approval) = approval {
                approval.allow();
            }
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import os, socket, threading, time\n",
            "def dial():\n",
            "  socket.create_connection(('127.0.0.1', {port}), timeout=10)\n",
            "  open('{out}', 'w').write('CONNECTED')\n",
            "t = threading.Thread(target=dial)\n",
            "t.start()\n",
            "time.sleep(0.2)\n",
            "os.mkdir('{marker}')\n",
            "t.join()\n",
        ),
        port = port,
        marker = marker.display(),
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir(&marker);
    let _ = std::fs::remove_file(&out);
    assert!(result.success());
    assert_eq!(content, "CONNECTED");
}

fn connect_probe(port: u16, out: &std::path::Path) -> String {
    format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)\n",
            "try:\n",
            "  s.connect(('127.0.0.1', {port}))\n",
            "  open('{out}', 'w').write('CONNECTED')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write('ERR%d' % e.errno)\n",
        ),
        port = port,
        out = out.display()
    )
}

/// Approvable rules bound what an approval may open; on their own they open
/// nothing. With only process events subscribed nobody can approve.
#[tokio::test]
async fn approvable_does_not_open_network_by_itself() {
    let out = temp_file("approvable-closed");
    let (listener, port) = loopback_listener("127.0.0.1");
    listener.set_nonblocking(true).unwrap();
    let mut policy = base_policy()
        .policy_fn(
            PolicyFn::new(|e, _c| {
                if is_network_send(&e.syscall) {
                    Verdict::Deny
                } else {
                    Verdict::Allow
                }
            })
            .events(&[SyscallCategory::Network])
            .approvable(Permissions::new().net_allow("*:*")),
        )
        .build()
        .unwrap();
    let script = connect_probe(port, &out);
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert_eq!(content, "ERR111");
    assert!(listener.accept().is_err(), "connect reached the listener");
}

/// The resolver needs UDP sockets, so an approvable sandbox that starts with
/// no network must still be able to create them.
#[tokio::test]
async fn approvable_allows_udp_socket_creation() {
    let out = temp_file("approvable-udp-socket");
    let mut policy = base_policy()
        .policy_fn(
            PolicyFn::new(|_e, _c| Verdict::Allow)
                .events(&[SyscallCategory::Network])
                .approvable(Permissions::new().net_allow("*:*")),
        )
        .build()
        .unwrap();
    let script = format!(
        "import socket\nsocket.socket(socket.AF_INET, socket.SOCK_DGRAM).close()\nopen('{}', 'w').write('OK')\n",
        out.display()
    );
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert_eq!(content, "OK");
}

// ---------------------------------------------------------------------------
// Approvable destinations held for approval
// ---------------------------------------------------------------------------

fn is_network_send(syscall: &str) -> bool {
    matches!(syscall, "connect" | "sendto" | "sendmsg" | "sendmmsg")
}

/// A deferred callback that hands every held network operation to `answer`
/// on another thread, and records whether live rules were empty at each one.
fn approver(
    answer: impl Fn(usize, Approval) + Send + 'static,
) -> (PolicyFn, Arc<Mutex<Vec<bool>>>) {
    let (tx, rx) = std::sync::mpsc::channel::<Approval>();
    let tx = Mutex::new(tx);
    let empty_live = Arc::new(Mutex::new(Vec::new()));
    let seen = empty_live.clone();
    std::thread::spawn(move || {
        for (i, approval) in rx.iter().enumerate() {
            answer(i, approval);
        }
    });
    let policy_fn = PolicyFn::deferred(move |event, ctx, approval| {
        let Some(approval) = approval else { return };
        if is_network_send(&event.syscall) {
            seen.lock()
                .unwrap()
                .push(ctx.current().net_allow.is_empty());
            let _ = tx.lock().unwrap().send(approval);
        } else {
            approval.allow();
        }
    })
    .events(&[SyscallCategory::Network])
    .verdict_timeout(Some(Duration::from_secs(10)));
    (policy_fn, empty_live)
}

fn connect_each(targets: &[(&str, u16)], out: &std::path::Path) -> String {
    let targets: Vec<String> = targets
        .iter()
        .map(|(ip, port)| format!("('{ip}', {port})"))
        .collect();
    format!(
        concat!(
            "import socket\n",
            "res = []\n",
            "for t in [{targets}]:\n",
            "  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(5)\n",
            "  try:\n",
            "    s.connect(t); res.append('OK')\n",
            "  except OSError as e:\n",
            "    res.append('ERR%d' % e.errno)\n",
            "  s.close()\n",
            "open('{out}', 'w').write(' '.join(res))\n",
        ),
        targets = targets.join(", "),
        out = out.display()
    )
}

async fn run_script(policy: &mut Sandbox, script: &str, out: &std::path::Path) -> String {
    let result = policy
        .run_interactive(&["python3", "-c", script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(out).unwrap_or_default();
    let _ = std::fs::remove_file(out);
    content
}

fn grant_first(specs: &'static str) -> impl Fn(usize, Approval) + Send + 'static {
    move |i, approval| {
        if i == 0 {
            approval
                .resolve(Verdict::Grant(Permissions::new().net_allow(specs)))
                .expect("grant within approvable");
        } else {
            approval.allow();
        }
    }
}

#[tokio::test]
async fn held_connect_granted_by_approval() {
    let out = temp_file("held-granted");
    let (_l, port) = loopback_listener("127.0.0.1");
    let (policy_fn, empty_live) = approver(grant_first("127.0.0.1:*"));
    let mut policy = base_policy()
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("127.0.0.1:*")))
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", port), ("127.0.0.1", port)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "OK OK");
    assert_eq!(*empty_live.lock().unwrap(), vec![true, false]);
}

#[tokio::test]
async fn held_connect_allowed_once() {
    let out = temp_file("held-once");
    let (_l1, p1) = loopback_listener("127.0.0.1");
    let (_l2, p2) = loopback_listener("127.0.0.1");
    let (policy_fn, empty_live) = approver(|_, approval| approval.allow());
    let mut policy = base_policy()
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("127.0.0.1:*")))
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", p1), ("127.0.0.1", p2)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "OK OK");
    assert_eq!(*empty_live.lock().unwrap(), vec![true, true]);
}

#[tokio::test]
async fn held_connect_timeout_reaches_no_peer() {
    let out = temp_file("held-timeout");
    let (listener, port) = loopback_listener("127.0.0.1");
    listener.set_nonblocking(true).unwrap();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let keep = kept.clone();
    let (policy_fn, _) = approver(move |_, approval| keep.lock().unwrap().push(approval));
    let mut policy = base_policy()
        .policy_fn(
            policy_fn
                .verdict_timeout(Some(Duration::from_millis(200)))
                .approvable(Permissions::new().net_allow("127.0.0.1:*")),
        )
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", port)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "ERR111");
    assert!(
        listener.accept().is_err(),
        "timed-out connect reached the peer"
    );
}

#[tokio::test]
async fn connect_outside_approvable_stays_refused() {
    let out = temp_file("outside-approvable");
    let (_l, port) = loopback_listener("127.0.0.1");
    let (policy_fn, _) = approver(|_, approval| approval.allow());
    let mut policy = base_policy()
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("127.0.0.1:1")))
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", port)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "ERR111");
}

#[tokio::test]
async fn grant_outside_approvable_denies() {
    let out = temp_file("grant-outside");
    let (_l, port) = loopback_listener("127.0.0.1");
    let refused = Arc::new(Mutex::new(Vec::new()));
    let record = refused.clone();
    let (policy_fn, _) = approver(move |_, approval| {
        let result = approval.resolve(Verdict::Grant(Permissions::new().net_allow("10.0.0.0/8:*")));
        record
            .lock()
            .unwrap()
            .push(matches!(result, Err(PolicyFnError::NotApprovable(_))));
    });
    let mut policy = base_policy()
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("127.0.0.1:*")))
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", port)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "ERR111");
    assert_eq!(*refused.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn grant_after_restrict_denies() {
    let out = temp_file("grant-restricted");
    let (_l, port) = loopback_listener("127.0.0.1");
    let (tx, rx) = std::sync::mpsc::channel::<Approval>();
    let tx = Mutex::new(tx);
    let refused = Arc::new(Mutex::new(Vec::new()));
    let record = refused.clone();
    std::thread::spawn(move || {
        for approval in rx.iter() {
            let result =
                approval.resolve(Verdict::Grant(Permissions::new().net_allow("127.0.0.1:*")));
            record
                .lock()
                .unwrap()
                .push(matches!(result, Err(PolicyFnError::NotApprovable(_))));
        }
    });
    let mut policy = base_policy()
        .policy_fn(
            PolicyFn::deferred(move |event, ctx, approval| {
                let Some(approval) = approval else { return };
                if event.syscall == "connect" {
                    ctx.restrict(&Permissions::new().net_allow("127.0.0.1:1"))
                        .unwrap();
                    let _ = tx.lock().unwrap().send(approval);
                } else {
                    approval.allow();
                }
            })
            .events(&[SyscallCategory::Network])
            .approvable(Permissions::new().net_allow("127.0.0.1:*")),
        )
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", port)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "ERR111");
    assert_eq!(*refused.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn sync_callback_grant_opens_network() {
    let out = temp_file("sync-grant");
    let (_l1, p1) = loopback_listener("127.0.0.1");
    let (_l2, p2) = loopback_listener("127.0.0.1");
    let empty_live = Arc::new(Mutex::new(Vec::new()));
    let seen = empty_live.clone();
    let mut policy = base_policy()
        .policy_fn(
            PolicyFn::new(move |event, ctx| {
                if !is_network_send(&event.syscall) {
                    return Verdict::Allow;
                }
                let empty = ctx.current().net_allow.is_empty();
                seen.lock().unwrap().push(empty);
                if empty {
                    Verdict::Grant(Permissions::new().net_allow("127.0.0.1:*"))
                } else {
                    Verdict::Allow
                }
            })
            .events(&[SyscallCategory::Network])
            .approvable(Permissions::new().net_allow("127.0.0.1:*")),
        )
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", p1), ("127.0.0.1", p2)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "OK OK");
    assert_eq!(*empty_live.lock().unwrap(), vec![true, false]);
}

#[tokio::test]
async fn net_deny_wins_over_grant() {
    let out = temp_file("deny-wins-grant");
    let (_l1, p1) = loopback_listener("127.0.0.1");
    let (_l2, p2) = loopback_listener("127.0.0.2");
    let (policy_fn, _) = approver(grant_first("*:*"));
    let mut policy = base_policy()
        .net_deny("127.0.0.2")
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("*:*")))
        .build()
        .unwrap();
    let script = connect_each(&[("127.0.0.1", p1), ("127.0.0.2", p2)], &out);
    assert_eq!(run_script(&mut policy, &script, &out).await, "OK ERR111");
}

#[tokio::test]
async fn held_udp_sendto_granted() {
    let out = temp_file("held-udp");
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = receiver.local_addr().unwrap().port();
    let (policy_fn, _) = approver(grant_first("udp://127.0.0.1:*"));
    let mut policy = base_policy()
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("udp://127.0.0.1:*")))
        .build()
        .unwrap();
    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "s.sendto(b'hi', ('127.0.0.1', {port}))\n",
            "open('{out}', 'w').write('SENT')\n",
        ),
        port = port,
        out = out.display()
    );
    assert_eq!(run_script(&mut policy, &script, &out).await, "SENT");
    let mut buf = [0; 2];
    assert_eq!(receiver.recv_from(&mut buf).unwrap().0, 2);
    assert_eq!(&buf, b"hi");
}

#[tokio::test]
async fn held_sendmmsg_mixed_batch() {
    let out = temp_file("held-sendmmsg");
    let r1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let r2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for r in [&r1, &r2] {
        r.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let (p1, p2) = (
        r1.local_addr().unwrap().port(),
        r2.local_addr().unwrap().port(),
    );
    let approvals = Arc::new(Mutex::new(0));
    let count = approvals.clone();
    let (policy_fn, _) = approver(move |_, approval| {
        *count.lock().unwrap() += 1;
        approval.allow();
    });
    let mut policy = base_policy()
        .net_allow(format!("udp://127.0.0.1:{p1}"))
        .policy_fn(policy_fn.approvable(Permissions::new().net_allow("udp://127.0.0.1:*")))
        .build()
        .unwrap();
    let script = format!(concat!(
        "import ctypes, socket, struct\n",
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
        "class iovec(ctypes.Structure):\n",
        "    _fields_ = [('iov_base', ctypes.c_void_p), ('iov_len', ctypes.c_size_t)]\n",
        "class msghdr(ctypes.Structure):\n",
        "    _fields_ = [('msg_name', ctypes.c_void_p), ('msg_namelen', ctypes.c_uint), ('_p1', ctypes.c_uint),\n",
        "        ('msg_iov', ctypes.c_void_p), ('msg_iovlen', ctypes.c_size_t), ('msg_control', ctypes.c_void_p),\n",
        "        ('msg_controllen', ctypes.c_size_t), ('msg_flags', ctypes.c_int), ('_p2', ctypes.c_uint)]\n",
        "class mmsghdr(ctypes.Structure):\n",
        "    _fields_ = [('msg_hdr', msghdr), ('msg_len', ctypes.c_uint), ('_p', ctypes.c_uint)]\n",
        "def sai(port):\n",
        "    return struct.pack('=HH4s8x', socket.AF_INET, socket.htons(port), socket.inet_aton('127.0.0.1'))\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "addrs = [ctypes.create_string_buffer(sai(p)) for p in ({p1}, {p2})]\n",
        "data = ctypes.create_string_buffer(b'x')\n",
        "iovs = (iovec * 2)()\n",
        "vec = (mmsghdr * 2)()\n",
        "for i in range(2):\n",
        "    iovs[i].iov_base = ctypes.cast(data, ctypes.c_void_p).value\n",
        "    iovs[i].iov_len = 1\n",
        "    vec[i].msg_hdr.msg_name = ctypes.cast(addrs[i], ctypes.c_void_p).value\n",
        "    vec[i].msg_hdr.msg_namelen = 16\n",
        "    vec[i].msg_hdr.msg_iov = ctypes.cast(ctypes.pointer(iovs[i]), ctypes.c_void_p).value\n",
        "    vec[i].msg_hdr.msg_iovlen = 1\n",
        "ret = libc.sendmmsg(s.fileno(), vec, 2, 0)\n",
        "open('{out}', 'w').write(f'ret={{ret}}')\n",
    ), out = out.display(), p1 = p1, p2 = p2);
    assert_eq!(run_script(&mut policy, &script, &out).await, "ret=2");
    let mut buf = [0; 1];
    assert!(r1.recv_from(&mut buf).is_ok());
    assert!(r2.recv_from(&mut buf).is_ok());
    assert_eq!(*approvals.lock().unwrap(), 1);
}

/// Issue #320: a thread parked in a held open while another process execs
/// must be left alone by the exec freeze, which cannot release it until
/// the supervisor answers that open.
#[tokio::test]
async fn exec_while_peer_parked_in_held_open() {
    let held_path = temp_file("parked-open");
    std::fs::write(&held_path, b"").unwrap();
    let marker = temp_file("parked-marker");
    let _ = std::fs::remove_dir(&marker);
    let out = temp_file("parked-out");
    let held_name = held_path.file_name().unwrap().to_owned();
    let marker_name = marker.file_name().unwrap().to_owned();
    let held: Arc<Mutex<Option<Approval>>> = Arc::new(Mutex::new(None));

    let policy = base_policy()
        .policy_fn(PolicyFn::deferred(move |event, _ctx, approval| {
            let name = event.path.as_ref().and_then(|p| p.file_name());
            if event.syscall == "openat" && name == Some(&held_name) {
                *held.lock().unwrap() = approval;
                return;
            }
            if event.syscall == "mkdirat" && name == Some(&marker_name) {
                if let Some(open) = held.lock().unwrap().take() {
                    open.allow();
                }
            }
            if let Some(approval) = approval {
                approval.allow();
            }
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import os, threading, time\n",
            "t = threading.Thread(target=lambda: open('{held}').close())\n",
            "t.start()\n",
            "time.sleep(0.2)\n",
            "pid = os.fork()\n",
            "if pid == 0:\n",
            "  os.execv('/bin/true', ['true'])\n",
            "_, st = os.waitpid(pid, 0)\n",
            "open('{out}', 'w').write('EXIT:%d' % st)\n",
            "os.mkdir('{marker}')\n",
            "t.join()\n",
        ),
        held = held_path.display(),
        out = out.display(),
        marker = marker.display()
    );

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        policy.clone().run_interactive(&["python3", "-c", &script]),
    )
    .await;
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&held_path);
    let _ = std::fs::remove_dir(&marker);
    let result = result.expect("supervisor hung on a thread parked in a held open");
    assert!(result.unwrap().success());
    assert_eq!(
        content, "EXIT:0",
        "exec beside a parked thread must succeed"
    );
}
