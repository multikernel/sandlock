use sandlock_core::http::{HttpEnd, HttpExchange, HttpResponseEvent};
use sandlock_core::Sandbox;
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sandlock-test-http-{}-{}",
        name,
        std::process::id()
    ))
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
        .fs_read("/tmp")
        .fs_write("/tmp")
}

/// Spawn a minimal HTTP server on 127.0.0.1:0 that accepts `n` requests.
/// Returns (port, join_handle). The server responds 200 with body "ok" to
/// every request regardless of method/path — ACL enforcement happens in
/// the proxy, not the origin server.
fn spawn_http_server(n: usize) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..n {
            if let Ok(mut stream) = listener.accept().map(|(s, _)| s) {
                handle_http_conn(&mut stream);
            }
        }
    });
    (port, handle)
}

/// Spawn a minimal HTTP server on [::1]:0 (IPv6 loopback).
fn spawn_http_server_v6(n: usize) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..n {
            if let Ok(mut stream) = listener.accept().map(|(s, _)| s) {
                handle_http_conn(&mut stream);
            }
        }
    });
    (port, handle)
}

/// Read one HTTP request and write a 200 OK response.
fn handle_http_conn(stream: &mut TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    // Read request line + headers until blank line.
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if line.to_lowercase().starts_with("content-length:") {
            content_length = line
                .split(':')
                .nth(1)
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    // Drain request body if any.
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        let _ = reader.read_exact(&mut body);
    }
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn http_script(url: &str, out: &std::path::Path) -> String {
    format!(
        concat!(
            "import urllib.request, urllib.error\n",
            "try:\n",
            "    resp = urllib.request.urlopen('{url}')\n",
            "    open('{out}', 'w').write('OK:' + str(resp.status))\n",
            "except urllib.error.HTTPError as e:\n",
            "    open('{out}', 'w').write('HTTP:' + str(e.code))\n",
            "except Exception as e:\n",
            "    open('{out}', 'w').write('ERR:' + str(e))\n",
        ),
        url = url,
        out = out.display(),
    )
}

fn post_script(url: &str, out: &std::path::Path) -> String {
    format!(
        concat!(
            "import urllib.request, urllib.error\n",
            "try:\n",
            "    req = urllib.request.Request('{url}', method='POST', data=b'test')\n",
            "    resp = urllib.request.urlopen(req)\n",
            "    open('{out}', 'w').write('OK:' + str(resp.status))\n",
            "except urllib.error.HTTPError as e:\n",
            "    open('{out}', 'w').write('HTTP:' + str(e.code))\n",
            "except Exception as e:\n",
            "    open('{out}', 'w').write('ERR:' + str(e))\n",
        ),
        url = url,
        out = out.display(),
    )
}

// ============================================================
// Tests using local HTTP server — no external network required
// ============================================================

/// Allowed GET request passes through the ACL proxy to local server.
#[tokio::test]
async fn test_http_allow_get() {
    let out = temp_file("allow-get");
    let (port, srv) = spawn_http_server(1);

    let policy = base_policy()
        .http_allow(&format!("GET 127.0.0.1/*"))
        .http_port(port)
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/get", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);
}

/// GET to a non-matching path should be blocked (403) by the proxy.
#[tokio::test]
async fn test_http_deny_non_matching() {
    let out = temp_file("deny-nonmatch");
    // Server won't receive a connection (blocked by proxy), so don't wait.
    let (port, _srv) = spawn_http_server(1);

    let policy = base_policy()
        .http_allow(&format!("GET 127.0.0.1/allowed"))
        .http_port(port)
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/denied", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403, got: {}",
        content
    );

    let _ = std::fs::remove_file(&out);
}

/// Deny rules take precedence over allow rules.
#[tokio::test]
async fn test_http_deny_precedence() {
    let out_allowed = temp_file("deny-prec-allowed");
    let out_denied = temp_file("deny-prec-denied");
    let (port, srv) = spawn_http_server(1); // only 1 request gets through

    let policy = base_policy()
        .http_allow(&format!("* 127.0.0.1/*"))
        .http_deny(&format!("* 127.0.0.1/secret"))
        .http_port(port)
        .build()
        .unwrap();

    // GET /public — should succeed
    let script = http_script(&format!("http://127.0.0.1:{}/public", port), &out_allowed);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_allowed).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 for /public, got: {}",
        content
    );

    // GET /secret — should be denied
    let script = http_script(&format!("http://127.0.0.1:{}/secret", port), &out_denied);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_denied).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403 for /secret, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out_allowed);
    let _ = std::fs::remove_file(&out_denied);
}

/// Without any HTTP ACL rules, traffic passes through normally
/// (provided the port is in net_connect).
#[tokio::test]
async fn test_http_no_acl_unrestricted() {
    let out = temp_file("no-acl");
    let (port, srv) = spawn_http_server(1);

    let policy = base_policy()
        .net_allow(format!(":{}", port))
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/get", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 (unrestricted), got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);
}

/// Allow GET but not POST to the same endpoint — verifies method-level ACL.
#[tokio::test]
async fn test_http_method_filtering() {
    let out_get = temp_file("method-get");
    let out_post = temp_file("method-post");
    let (port, srv) = spawn_http_server(1); // only GET goes through

    let policy = base_policy()
        .http_allow(&format!("GET 127.0.0.1/anything"))
        .http_port(port)
        .build()
        .unwrap();

    // GET should succeed
    let script = http_script(&format!("http://127.0.0.1:{}/anything", port), &out_get);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_get).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 for GET, got: {}",
        content
    );

    // POST should be denied
    let script = post_script(&format!("http://127.0.0.1:{}/anything", port), &out_post);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_post).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403 for POST, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out_get);
    let _ = std::fs::remove_file(&out_post);
}

/// Multiple allow rules — only matching ones pass.
#[tokio::test]
async fn test_http_multiple_allow_rules() {
    let out_get = temp_file("multi-get");
    let out_other = temp_file("multi-other");
    let (port, srv) = spawn_http_server(1);

    let policy = base_policy()
        .http_allow(&format!("GET 127.0.0.1/get"))
        .http_allow(&format!("POST 127.0.0.1/post"))
        .http_port(port)
        .build()
        .unwrap();

    // GET /get — should succeed (matches first rule)
    let script = http_script(&format!("http://127.0.0.1:{}/get", port), &out_get);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_get).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 for /get, got: {}",
        content
    );

    // GET /anything — should be denied (not in allow list)
    let script = http_script(&format!("http://127.0.0.1:{}/anything", port), &out_other);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_other).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403 for /anything, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out_get);
    let _ = std::fs::remove_file(&out_other);
}

/// Wildcard host allow with a specific deny — deny takes precedence.
#[tokio::test]
async fn test_http_wildcard_host() {
    let out_get = temp_file("wildcard-get");
    let out_denied = temp_file("wildcard-denied");
    let (port, srv) = spawn_http_server(1);

    let policy = base_policy()
        .http_allow(&format!("* 127.0.0.1/*"))
        .http_deny("* */admin/*")
        .http_port(port)
        .build()
        .unwrap();

    // GET /get — should succeed
    let script = http_script(&format!("http://127.0.0.1:{}/get", port), &out_get);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_get).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 for /get, got: {}",
        content
    );

    // GET /admin/settings — should be denied
    let script = http_script(
        &format!("http://127.0.0.1:{}/admin/settings", port),
        &out_denied,
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_denied).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403 for /admin/settings, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out_get);
    let _ = std::fs::remove_file(&out_denied);
}

/// Non-intercepted port traffic should NOT go through the proxy.
/// The port must be in `net_connect` (per AND semantics — see Network
/// Model in README); the proxy still leaves it alone because it is not
/// in `http_ports`.
#[tokio::test]
async fn test_http_non_intercepted_port() {
    let out = temp_file("non-intercept");

    // Bind the listener in the test process so we know the port up
    // front and can plumb it through `--net-allow`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let _ = std::io::Write::write_all(&mut conn, b"HELLO");
        }
    });

    let policy = base_policy()
        .http_allow("GET example.com/get")
        .net_allow(format!(":{}", port))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "try:\n",
            "    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    c.settimeout(2)\n",
            "    c.connect(('127.0.0.1', {port}))\n",
            "    data = c.recv(10)\n",
            "    c.close()\n",
            "    open('{out}', 'w').write('OK:' + data.decode())\n",
            "except Exception as e:\n",
            "    open('{out}', 'w').write('ERR:' + str(e))\n",
        ),
        out = out.display(),
        port = port,
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    srv.join().unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("OK:HELLO"),
        "expected OK:HELLO, got: {}",
        content
    );

    let _ = std::fs::remove_file(&out);
}

// ============================================================
// IPv6 tests
// ============================================================

/// IPv6 loopback: allowed GET via [::1] passes through the ACL proxy.
#[tokio::test]
async fn test_http_acl_ipv6_allow() {
    let out = temp_file("ipv6-allow");
    let (port, srv) = spawn_http_server_v6(1);

    let policy = base_policy()
        .http_allow("GET */*")
        .http_port(port)
        .build()
        .unwrap();

    let script = http_script(&format!("http://[::1]:{}/get", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 for IPv6 allow, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);
}

/// IPv6 loopback: non-matching path denied by ACL proxy.
#[tokio::test]
async fn test_http_acl_ipv6_deny() {
    let out = temp_file("ipv6-deny");
    let (port, _srv) = spawn_http_server_v6(1);

    let policy = base_policy()
        .http_allow("GET */allowed")
        .http_port(port)
        .build()
        .unwrap();

    let script = http_script(&format!("http://[::1]:{}/denied", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403 for IPv6 deny, got: {}",
        content
    );

    let _ = std::fs::remove_file(&out);
}

/// IPv6 non-intercepted port should pass through without proxy interference.
/// (Same AND-semantics requirement as the IPv4 sibling test.)
#[tokio::test]
async fn test_http_ipv6_non_intercepted_port() {
    let out = temp_file("ipv6-non-intercept");

    let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let _ = std::io::Write::write_all(&mut conn, b"HELLO6");
        }
    });

    let policy = base_policy()
        .http_allow("GET example.com/get")
        .net_allow(format!(":{}", port))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "try:\n",
            "    c = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
            "    c.settimeout(2)\n",
            "    c.connect(('::1', {port}))\n",
            "    data = c.recv(10)\n",
            "    c.close()\n",
            "    open('{out}', 'w').write('OK:' + data.decode())\n",
            "except Exception as e:\n",
            "    open('{out}', 'w').write('ERR:' + str(e))\n",
        ),
        out = out.display(),
        port = port,
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    srv.join().unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("OK:HELLO6"),
        "expected OK:HELLO6, got: {}",
        content
    );

    let _ = std::fs::remove_file(&out);
}

/// IPv6 method filtering: allow GET but deny POST via [::1].
#[tokio::test]
async fn test_http_acl_ipv6_method_filtering() {
    let out_get = temp_file("ipv6-method-get");
    let out_post = temp_file("ipv6-method-post");
    let (port, srv) = spawn_http_server_v6(1); // only GET goes through

    let policy = base_policy()
        .http_allow("GET */*")
        .http_port(port)
        .build()
        .unwrap();

    // GET should succeed
    let script = http_script(&format!("http://[::1]:{}/anything", port), &out_get);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_get).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "expected OK:200 for IPv6 GET, got: {}",
        content
    );

    // POST should be denied
    let script = post_script(&format!("http://[::1]:{}/anything", port), &out_post);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success());
    let content = std::fs::read_to_string(&out_post).unwrap_or_default();
    assert!(
        content.starts_with("HTTP:403"),
        "expected HTTP:403 for IPv6 POST, got: {}",
        content
    );

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out_get);
    let _ = std::fs::remove_file(&out_post);
}

/// Spawn a server that records the `Authorization` header of the one request it
/// receives, for credential-injection tests.
fn spawn_capturing_http_server() -> (
    u16,
    thread::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Option<String>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
    let cap = captured.clone();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.to_lowercase().starts_with("authorization:") {
                    *cap.lock().unwrap() = Some(line.split_once(':').unwrap().1.trim().to_string());
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (port, handle, captured)
}

/// A credential declared in the supervisor is injected into the outbound request
/// inside the proxy — the child never carries it in env/argv/headers — and
/// reaches the upstream, after the ACL check.
#[tokio::test]
async fn test_credential_injected_into_upstream() {
    let out = temp_file("cred-inject");
    let secret_file = temp_file("cred-secret");
    std::fs::write(&secret_file, "sk-phase1-secret\n").unwrap();
    let (port, srv, captured) = spawn_capturing_http_server();

    let mut policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .credential("api", &format!("file:{}", secret_file.display()))
        .fs_deny(&secret_file)
        .http_auth("GET 127.0.0.1/* bearer api")
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/data", port), &out);
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(
        content.starts_with("OK:200"),
        "child request should succeed, got: {}",
        content
    );

    srv.join().unwrap();
    let got = captured.lock().unwrap().clone();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&secret_file);

    // The child sent no Authorization header; the proxy injected the credential
    // by value while the child only ever knew its name.
    assert_eq!(
        got.as_deref(),
        Some("Bearer sk-phase1-secret"),
        "upstream must receive the injected credential (got {got:?})"
    );
}

/// Deny-path invariant: a request that matches an inject rule but is denied by
/// the ACL must be blocked (403) and the credential must never be rendered — the
/// upstream sees no connection at all. Proves injection sits strictly after the
/// ACL check.
#[tokio::test]
async fn test_denied_request_does_not_inject_credential() {
    let out = temp_file("cred-deny");
    let secret_file = temp_file("cred-deny-secret");
    std::fs::write(&secret_file, "sk-must-not-leak\n").unwrap();
    let (port, _srv, captured) = spawn_capturing_http_server();

    // ACL allows only /allowed; the inject rule matches every path. A GET to
    // /secret is denied by the ACL, so injection must not run.
    let mut policy = base_policy()
        .http_allow("GET 127.0.0.1/allowed")
        .http_port(port)
        .credential("api", &format!("file:{}", secret_file.display()))
        .fs_deny(&secret_file)
        .http_auth("GET 127.0.0.1/* bearer api")
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/secret", port), &out);
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    // Give the (never-reached) upstream a moment; it must not have been contacted.
    std::thread::sleep(std::time::Duration::from_millis(200));
    let got = captured.lock().unwrap().clone();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&secret_file);

    assert!(
        content.starts_with("HTTP:403"),
        "denied request should be 403, got: {}",
        content
    );
    assert_eq!(
        got, None,
        "credential must not reach the upstream on a denied request"
    );
}

/// An `env:`-sourced credential must be scrubbed from the child's environment,
/// otherwise the agent could read the real secret straight out of its own env
/// instead of relying on proxy-side injection. The child does no network here —
/// it just reports whether it can still see the variable.
#[tokio::test]
async fn test_env_sourced_credential_stripped_from_child() {
    std::env::set_var("SANDLOCK_TEST_SECRET_ENV", "sk-env-secret");
    let out = temp_file("cred-envstrip");
    let (port, _srv) = spawn_http_server(0); // just to obtain a valid intercept port
    let mut policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .credential("api", "env:SANDLOCK_TEST_SECRET_ENV")
        .http_auth("GET 127.0.0.1/* bearer api")
        .build()
        .unwrap();

    let script = format!(
        "import os; open('{}', 'w').write(os.environ.get('SANDLOCK_TEST_SECRET_ENV', 'ABSENT'))",
        out.display()
    );
    let result = policy
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());

    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    std::env::remove_var("SANDLOCK_TEST_SECRET_ENV");
    assert_eq!(
        content, "ABSENT",
        "env-sourced credential must be stripped from the child's environment, got {content:?}"
    );
}

// ============================================================
// Observation callback: http_observer
// ============================================================

fn post_bytes_script(url: &str, body: &str, out: &std::path::Path) -> String {
    let body_literal = format!("b'{}'", body);
    format!(
        concat!(
            "import urllib.request, urllib.error\n",
            "try:\n",
            "    req = urllib.request.Request('{url}', method='POST', data={body_literal})\n",
            "    resp = urllib.request.urlopen(req)\n",
            "    open('{out}', 'w').write('OK:' + str(resp.status))\n",
            "except urllib.error.HTTPError as e:\n",
            "    open('{out}', 'w').write('HTTP:' + str(e.code))\n",
            "except Exception as e:\n",
            "    open('{out}', 'w').write('ERR:' + str(e))\n",
        ),
        url = url,
        body_literal = body_literal,
        out = out.display(),
    )
}

/// Shared with the observer closure, so a test asserts after the run.
#[derive(Clone, Default)]
struct Recorded {
    req: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    resp: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    req_chunks: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
    status: std::sync::Arc<std::sync::Mutex<Option<u16>>>,
    ends: std::sync::Arc<std::sync::Mutex<Vec<HttpEnd>>>,
    thread: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

struct Recorder {
    rec: Recorded,
    wants_response: bool,
}

impl HttpExchange for Recorder {
    fn request_chunk(&mut self, chunk: &[u8]) {
        self.rec.req.lock().unwrap().extend_from_slice(chunk);
        self.rec.req_chunks.lock().unwrap().push(chunk.len());
    }

    fn response(&mut self, event: &HttpResponseEvent) -> bool {
        *self.rec.status.lock().unwrap() = Some(event.status);
        self.wants_response
    }

    fn response_chunk(&mut self, chunk: &[u8]) {
        self.rec.resp.lock().unwrap().extend_from_slice(chunk);
    }

    fn end(&mut self, end: HttpEnd) {
        self.rec.ends.lock().unwrap().push(end);
        *self.rec.thread.lock().unwrap() = std::thread::current().name().map(str::to_string);
    }
}

/// An observer returning `None` still sees the request line and headers.
#[tokio::test]
async fn test_http_observer_records_requests() {
    let out = temp_file("observer-records");
    let (port, srv) = spawn_http_server(1);

    let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_cb = seen.clone();

    let policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |event| {
            let ua = event.headers.contains_key("user-agent");
            seen_cb.lock().unwrap().push(format!(
                "{} {}{} allowed={} ua={}",
                event.method, event.host, event.path, event.allowed, ua
            ));
            None
        }))
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/get", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(content.starts_with("OK:200"), "got: {}", content);

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);

    assert_eq!(
        seen.lock().unwrap().as_slice(),
        ["GET 127.0.0.1/get allowed=true ua=true"]
    );
}

/// Records the body of the one request it receives, so a test can tell the
/// sink's view and the upstream's view apart.
fn spawn_body_capturing_http_server() -> (
    u16,
    thread::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
    let cap = captured.clone();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.to_lowercase().starts_with("content-length:") {
                    content_length = line
                        .split(':')
                        .nth(1)
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                let _ = reader.read_exact(&mut body);
            }
            *cap.lock().unwrap() = Some(body);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (port, handle, captured)
}

/// `request_chunk` receives the body, and the upstream receives it unmodified.
#[tokio::test]
async fn test_http_observer_receives_request_body() {
    let out = temp_file("observer-req-body");
    let (port, srv, upstream_got) = spawn_body_capturing_http_server();

    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("POST 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |event| {
            assert_eq!(event.method, "POST");
            assert_eq!(event.host, "127.0.0.1");
            assert_eq!(event.path, "/upload");
            assert!(event.allowed);
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: false,
            }))
        }))
        .build()
        .unwrap();

    let script = post_bytes_script(
        &format!("http://127.0.0.1:{}/upload", port),
        "hello-observer",
        &out,
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(content.starts_with("OK:200"), "got: {}", content);

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);

    assert_eq!(
        rec.req.lock().unwrap().as_slice(),
        b"hello-observer",
        "the exchange must see the body the child sent"
    );
    assert_eq!(
        upstream_got.lock().unwrap().as_deref(),
        Some(&b"hello-observer"[..]),
        "the upstream must receive it unmodified"
    );
    assert_eq!(
        rec.ends.lock().unwrap().as_slice(),
        [HttpEnd::Complete],
        "end must fire once, as Complete"
    );
    assert_eq!(
        rec.thread.lock().unwrap().as_deref(),
        Some("sandlock-http-observer"),
        "callbacks must not run on the proxy runtime"
    );
}

/// A blocked request is reported with `allowed` false, its body unread, and no
/// response.
#[tokio::test]
async fn test_http_observer_reports_denied_request() {
    let out = temp_file("observer-denied");
    let (port, srv) = spawn_http_server(1);

    let verdicts: std::sync::Arc<std::sync::Mutex<Vec<bool>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let verdicts_cb = verdicts.clone();
    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("POST 127.0.0.1/allowed")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |event| {
            verdicts_cb.lock().unwrap().push(event.allowed);
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: true,
            }))
        }))
        .build()
        .unwrap();

    let script = post_bytes_script(
        &format!("http://127.0.0.1:{}/blocked", port),
        "never-forwarded",
        &out,
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(content.contains("403"), "expected a 403, got: {}", content);

    drop(srv);
    let _ = std::fs::remove_file(&out);

    assert_eq!(verdicts.lock().unwrap().as_slice(), [false]);
    assert!(
        rec.req.lock().unwrap().is_empty(),
        "a denied request's body must not be read"
    );
    assert!(
        rec.status.lock().unwrap().is_none(),
        "a denied request has no upstream response"
    );
    assert_eq!(rec.ends.lock().unwrap().as_slice(), [HttpEnd::Complete]);
}

/// A large body arrives as several chunks, and the upstream gets all of it.
#[tokio::test]
async fn test_http_observer_receives_streamed_chunks() {
    let out = temp_file("observer-chunks");
    let (port, srv, upstream_got) = spawn_body_capturing_http_server();

    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("POST 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |_event| {
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: false,
            }))
        }))
        .build()
        .unwrap();

    let size = 1_000_000usize;
    let script = format!(
        concat!(
            "import urllib.request, urllib.error\n",
            "body = b'x' * {size}\n",
            "try:\n",
            "    req = urllib.request.Request('{url}', method='POST', data=body)\n",
            "    resp = urllib.request.urlopen(req)\n",
            "    open('{out}', 'w').write('OK:' + str(resp.status))\n",
            "except Exception as e:\n",
            "    open('{out}', 'w').write('ERR:' + str(e))\n",
        ),
        size = size,
        url = format!("http://127.0.0.1:{}/upload", port),
        out = out.display(),
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(content.starts_with("OK:200"), "got: {}", content);
    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);

    let seen = rec.req_chunks.lock().unwrap();
    assert_eq!(seen.iter().sum::<usize>(), size, "must see every byte");
    assert!(
        seen.len() > 1,
        "expected several chunks, got {}",
        seen.len()
    );
    assert_eq!(
        upstream_got.lock().unwrap().as_ref().map(|b| b.len()),
        Some(size),
        "upstream must receive the whole body"
    );
}

/// `response` sees the upstream status, and returning true streams its body.
#[tokio::test]
async fn test_http_observer_receives_response_body() {
    let out = temp_file("observer-response");
    let (port, srv, _upstream_got) = spawn_body_capturing_http_server();

    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("POST 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |_event| {
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: true,
            }))
        }))
        .build()
        .unwrap();

    let script = post_bytes_script(
        &format!("http://127.0.0.1:{}/upload", port),
        "hello-response",
        &out,
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(content.starts_with("OK:200"), "got: {}", content);

    srv.join().unwrap();
    let _ = std::fs::remove_file(&out);

    assert_eq!(*rec.status.lock().unwrap(), Some(200));
    assert_eq!(
        rec.resp.lock().unwrap().as_slice(),
        b"ok",
        "the exchange must see the response body"
    );
    assert_eq!(rec.ends.lock().unwrap().as_slice(), [HttpEnd::Complete]);
}

/// An unreachable upstream ends the exchange as `Error`, not `Complete`.
#[tokio::test]
async fn test_http_observer_reports_unreachable_upstream() {
    let out = temp_file("observer-upstream-error");
    // Bound then dropped, so the port is intercepted but nothing answers.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |_event| {
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: true,
            }))
        }))
        .build()
        .unwrap();

    let script = http_script(&format!("http://127.0.0.1:{}/gone", port), &out);
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert!(content.contains("502"), "expected a 502, got: {}", content);
    let _ = std::fs::remove_file(&out);

    assert!(
        rec.status.lock().unwrap().is_none(),
        "there is no upstream response to report"
    );
    assert_eq!(rec.ends.lock().unwrap().as_slice(), [HttpEnd::Error]);
}

const BIG_BODY: usize = 64 * 1024 * 1024;

/// One server for the observer tests, dispatching on the request path.
///
/// `/big` streams `BIG_BODY` bytes in 64 KiB blocks, `/idle` sends headers
/// whose promised body never arrives and holds the connection open, `/none`
/// answers 204, and anything else answers a complete 200.
fn spawn_observer_http_server() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        // Held so a stalled response stays open for the rest of the run.
        let mut stalled = Vec::new();
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            if reader.read_line(&mut request).unwrap_or(0) == 0 {
                continue;
            }
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            if request.contains("/idle") {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n",
                );
                stalled.push(stream);
                continue;
            }
            if request.contains("/none") {
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                return;
            }
            if request.contains("/big") {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {BIG_BODY}\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(head.as_bytes()).is_err() {
                    return;
                }
                // Stops early on EPIPE once the child is gone.
                let block = vec![b'x'; 64 * 1024];
                for _ in 0..(BIG_BODY / block.len()) {
                    if stream.write_all(&block).is_err() {
                        return;
                    }
                }
                return;
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            return;
        }
    });
    (port, handle)
}

/// A child that abandons a response mid-stream ends the exchange as `Aborted`,
/// so a truncated body is never recorded as a whole one.
#[tokio::test]
async fn test_http_observer_reports_abandoned_response() {
    let out = temp_file("observer-aborted");
    let (port, srv) = spawn_observer_http_server();

    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |_event| {
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: true,
            }))
        }))
        .build()
        .unwrap();

    // Reads a sliver of a 64 MiB body, then exits without draining it.
    let script = format!(
        concat!(
            "import urllib.request\n",
            "resp = urllib.request.urlopen('http://127.0.0.1:{port}/big')\n",
            "data = resp.read(16)\n",
            "resp.close()\n",
            "open('{out}', 'w').write('GOT:' + str(len(data)))\n",
        ),
        port = port,
        out = out.display(),
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(content, "GOT:16", "the child must stop reading early");

    drop(srv);
    let _ = std::fs::remove_file(&out);

    assert_eq!(*rec.status.lock().unwrap(), Some(200));
    assert!(
        rec.resp.lock().unwrap().len() < BIG_BODY,
        "the body was never fully streamed"
    );
    assert_eq!(rec.ends.lock().unwrap().as_slice(), [HttpEnd::Aborted]);
}

// NOTE (RFC #66 follow-up): injection over the HTTPS/MITM path is not covered
// here — this suite has no TLS upstream or ephemeral-CA harness. The rendering
// code is scheme-agnostic (service.rs runs the same `apply` after the ACL on the
// "https" path), and the plaintext tests above exercise it; a TLS end-to-end
// test needs a CA-trust harness and is tracked as a separate follow-up.

/// Idle observed bodies must not pin the observer queue. Each stalled stream
/// holds a reserved slot until the permit is released, so without that release
/// the final request never reaches the worker and the run hangs.
#[tokio::test]
async fn test_http_observer_idle_bodies_do_not_block_new_requests() {
    let out = temp_file("observer-idle-slots");
    let _ = std::fs::remove_file(&out);
    let (port, _srv) = spawn_observer_http_server();

    let policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(|_event| {
            Some(Box::new(Recorder {
                rec: Recorded::default(),
                wants_response: true,
            }))
        }))
        .build()
        .unwrap();

    // 70 stalled streams, more than the queue holds, then one ordinary request.
    let script = format!(
        concat!(
            "import socket\n",
            "keep = []\n",
            "for _ in range(70):\n",
            "    s = socket.create_connection(('127.0.0.1', {port}))\n",
            "    s.sendall(b'GET /idle HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n",
            "    s.recv(64)\n",
            "    keep.append(s)\n",
            "import urllib.request\n",
            "body = urllib.request.urlopen('http://127.0.0.1:{port}/ok').read()\n",
            "open('{out}', 'w').write(body.decode())\n",
        ),
        port = port,
        out = out.display(),
    );

    let mut sandbox = policy.clone();
    let argv = ["python3", "-I", "-c", script.as_str()];
    let run = sandbox.run_interactive(&argv);
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), run)
        .await
        .expect("the final request must not be blocked by idle bodies")
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    assert_eq!(std::fs::read_to_string(&out).unwrap_or_default(), "ok");
    let _ = std::fs::remove_file(&out);
}

/// A response with no body still completes. Nothing was truncated, so the
/// exchange must not be reported as abandoned.
#[tokio::test]
async fn test_http_observer_reports_empty_response_as_complete() {
    let out = temp_file("observer-empty-body");
    let _ = std::fs::remove_file(&out);
    let (port, srv) = spawn_observer_http_server();

    let rec = Recorded::default();
    let rec_cb = rec.clone();

    let policy = base_policy()
        .http_allow("GET 127.0.0.1/*")
        .http_port(port)
        .http_observer(std::sync::Arc::new(move |_event| {
            Some(Box::new(Recorder {
                rec: rec_cb.clone(),
                wants_response: true,
            }))
        }))
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import urllib.request\n",
            "resp = urllib.request.urlopen('http://127.0.0.1:{port}/none')\n",
            "open('{out}', 'w').write(str(resp.status))\n",
        ),
        port = port,
        out = out.display(),
    );
    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    assert_eq!(std::fs::read_to_string(&out).unwrap_or_default(), "204");
    let _ = srv.join();

    assert_eq!(*rec.status.lock().unwrap(), Some(204));
    assert!(rec.resp.lock().unwrap().is_empty(), "204 carries no body");
    assert_eq!(*rec.ends.lock().unwrap(), vec![HttpEnd::Complete]);
    let _ = std::fs::remove_file(&out);
}

/// Off-port Host headers must be rejected with HTTP 403 and never dialed or
/// given credentials by the transparent proxy.
#[tokio::test]
async fn test_http_off_port_host_header_blocked() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let out = temp_file("offport-host");
    let secret_file = temp_file("offport-secret");
    let _ = std::fs::remove_file(&out);
    std::fs::write(&secret_file, "sk-offport-secret\n").unwrap();

    let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    listener_a.set_nonblocking(true).unwrap();
    let captured_a = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cap_a = Arc::clone(&captured_a);
    let stop_a = Arc::new(AtomicBool::new(false));
    let stop_a_srv = Arc::clone(&stop_a);
    let srv_a = thread::spawn(move || {
        let mut conns = Vec::new();
        while !stop_a_srv.load(Ordering::Relaxed) {
            match listener_a.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
                    let cap_conn = Arc::clone(&cap_a);
                    let stop_conn = Arc::clone(&stop_a_srv);
                    conns.push(thread::spawn(move || {
                        let mut writer = match stream.try_clone() {
                            Ok(w) => w,
                            Err(_) => return,
                        };
                        let mut reader = BufReader::new(stream);
                        loop {
                            let mut line = String::new();
                            let got_first = loop {
                                if stop_conn.load(Ordering::Relaxed) {
                                    break false;
                                }
                                match reader.read_line(&mut line) {
                                    Ok(0) => break false,
                                    Ok(_) => break true,
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break false,
                                }
                            };
                            if !got_first {
                                break;
                            }
                            if line.trim().is_empty() {
                                continue;
                            }
                            let mut auth = None;
                            let mut close_requested = false;
                            let mut content_length = 0usize;
                            let mut eof = false;
                            loop {
                                line.clear();
                                match reader.read_line(&mut line) {
                                    Ok(0) => {
                                        eof = true;
                                        break;
                                    }
                                    Ok(_) => {}
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut =>
                                    {
                                        if stop_conn.load(Ordering::Relaxed) {
                                            eof = true;
                                            break;
                                        }
                                        continue;
                                    }
                                    Err(_) => {
                                        eof = true;
                                        break;
                                    }
                                }
                                let lower = line.to_ascii_lowercase();
                                if lower.starts_with("authorization:") {
                                    auth = line.split_once(':').map(|(_, v)| v.trim().to_string());
                                }
                                if lower.starts_with("connection:") && lower.contains("close") {
                                    close_requested = true;
                                }
                                if lower.starts_with("content-length:") {
                                    content_length = line
                                        .split(':')
                                        .nth(1)
                                        .and_then(|v| v.trim().parse().ok())
                                        .unwrap_or(0);
                                }
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                            }
                            if eof {
                                break;
                            }
                            if content_length > 0 {
                                let mut body = vec![0u8; content_length];
                                if reader.read_exact(&mut body).is_err() {
                                    break;
                                }
                            }
                            cap_conn.lock().unwrap().push(auth);
                            let resp = if close_requested {
                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            } else {
                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                            };
                            if writer.write_all(resp.as_bytes()).is_err()
                                || writer.flush().is_err()
                            {
                                break;
                            }
                            if close_requested {
                                break;
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for h in conns {
            let _ = h.join();
        }
    });

    let listener_c = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_c = listener_c.local_addr().unwrap().port();
    listener_c.set_nonblocking(true).unwrap();
    let hits_c = Arc::new(AtomicUsize::new(0));
    let hits_c_srv = Arc::clone(&hits_c);
    let stop_c = Arc::new(AtomicBool::new(false));
    let stop_c_srv = Arc::clone(&stop_c);
    let srv_c = thread::spawn(move || {
        while !stop_c_srv.load(Ordering::Relaxed) {
            match listener_c.accept() {
                Ok((mut stream, _)) => {
                    hits_c_srv.fetch_add(1, Ordering::SeqCst);
                    handle_http_conn(&mut stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut policy = base_policy()
        .net_allow_bind("*")
        .net_allow(format!("127.0.0.1:{port_a}"))
        .http_allow("GET 127.0.0.1/api/*")
        .http_port(port_a)
        .credential("api", &format!("file:{}", secret_file.display()))
        .fs_deny(&secret_file)
        .http_auth("GET 127.0.0.1/api/* bearer api")
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "def recv_one(s):\n",
            "    buf = b''\n",
            "    while True:\n",
            "        chunk = s.recv(4096)\n",
            "        if not chunk:\n",
            "            break\n",
            "        buf += chunk\n",
            "        if b'\\r\\n\\r\\n' in buf:\n",
            "            head, body = buf.split(b'\\r\\n\\r\\n', 1)\n",
            "            cl = 0\n",
            "            for ln in head.decode(errors='replace').split('\\r\\n'):\n",
            "                if ln.lower().startswith('content-length:'):\n",
            "                    cl = int(ln.split(':', 1)[1].strip())\n",
            "            if len(body) >= cl:\n",
            "                break\n",
            "    lines = buf.decode(errors='replace').splitlines()\n",
            "    return lines[0] if lines else '<empty>'\n",
            "def send(host_hdr, prebind=True):\n",
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    if prebind:\n",
            "        s.bind(('127.0.0.1', 0))\n",
            "    s.connect(('127.0.0.1', {port_a}))\n",
            "    s.sendall(f'GET /api/check HTTP/1.1\\r\\nHost: {{host_hdr}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())\n",
            "    line = recv_one(s)\n",
            "    s.close()\n",
            "    return line\n",
            "r_ok = send('127.0.0.1:{port_a}', True)\n",
            "r_off = send('127.0.0.1:{port_c}', True)\n",
            "r_unbound_ok = send('127.0.0.1:{port_a}', False)\n",
            "r_unbound_off = send('127.0.0.1:{port_c}', False)\n",
            "ska = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "ska.connect(('127.0.0.1', {port_a}))\n",
            "ska.sendall(b'GET /api/check HTTP/1.1\\r\\nHost: 127.0.0.1:{port_a}\\r\\n\\r\\n')\n",
            "r_ka1 = recv_one(ska)\n",
            "ska.sendall(b'GET /api/check HTTP/1.1\\r\\nHost: 127.0.0.1:{port_c}\\r\\n\\r\\n')\n",
            "r_ka2_off = recv_one(ska)\n",
            "ska.sendall(b'GET /api/check HTTP/1.1\\r\\nHost: 127.0.0.1:{port_a}\\r\\nConnection: close\\r\\n\\r\\n')\n",
            "r_ka3_ok = recv_one(ska)\n",
            "ska.close()\n",
            "s6_ok = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
            "s6_ok.connect(('::ffff:127.0.0.1', {port_a}))\n",
            "s6_ok.sendall(b'GET /api/check HTTP/1.1\\r\\nHost: 127.0.0.1:{port_a}\\r\\nConnection: close\\r\\n\\r\\n')\n",
            "r_v6_ok = recv_one(s6_ok)\n",
            "s6_ok.close()\n",
            "s6_off = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
            "s6_off.connect(('::ffff:127.0.0.1', {port_a}))\n",
            "s6_off.sendall(b'GET /api/check HTTP/1.1\\r\\nHost: 127.0.0.1:{port_c}\\r\\nConnection: close\\r\\n\\r\\n')\n",
            "r_v6_off = recv_one(s6_off)\n",
            "s6_off.close()\n",
            "open('{out}', 'w').write('||'.join([r_ok, r_off, r_unbound_ok, r_unbound_off, r_ka1, r_ka2_off, r_ka3_ok, r_v6_ok, r_v6_off]))\n",
        ),
        port_a = port_a,
        port_c = port_c,
        out = out.display(),
    );

    let result = policy.run(&["python3", "-c", &script]).await.unwrap();
    stop_a.store(true, Ordering::Relaxed);
    stop_c.store(true, Ordering::Relaxed);
    let _ = srv_a.join();
    let _ = srv_c.join();
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&secret_file);

    assert!(
        result.success(),
        "exit={:?}, stdout={:?}, stderr={:?}",
        result.code(),
        result.stdout_str(),
        result.stderr_str()
    );

    let parts: Vec<&str> = content.split("||").collect();
    assert_eq!(parts.len(), 9, "unexpected output: {content}");
    assert!(
        parts[0].starts_with("HTTP/1.1 200"),
        "matching port failed: {}",
        parts[0]
    );
    assert!(
        parts[1].starts_with("HTTP/1.1 403"),
        "prebound off-port must return 403: {}",
        parts[1]
    );
    assert!(
        parts[2].starts_with("HTTP/1.1 200"),
        "unbound matching port failed: {}",
        parts[2]
    );
    assert!(
        parts[3].starts_with("HTTP/1.1 403"),
        "unbound off-port must return 403: {}",
        parts[3]
    );
    assert!(
        parts[4].starts_with("HTTP/1.1 200"),
        "keep-alive req1 failed: {}",
        parts[4]
    );
    assert!(
        parts[5].starts_with("HTTP/1.1 403"),
        "keep-alive off-port req2 must return 403: {}",
        parts[5]
    );
    assert!(
        parts[6].starts_with("HTTP/1.1 200"),
        "keep-alive matching req3 failed: {}",
        parts[6]
    );
    assert!(
        parts[7].starts_with("HTTP/1.1 200"),
        "v6 dual-stack matching port failed: {}",
        parts[7]
    );
    assert!(
        parts[8].starts_with("HTTP/1.1 403"),
        "v6 dual-stack off-port must return 403: {}",
        parts[8]
    );
    assert_eq!(
        hits_c.load(Ordering::SeqCst),
        0,
        "off-port listener must not be contacted"
    );
    assert_eq!(
        captured_a.lock().unwrap().as_slice(),
        &[
            Some("Bearer sk-offport-secret".to_string()),
            Some("Bearer sk-offport-secret".to_string()),
            Some("Bearer sk-offport-secret".to_string()),
            Some("Bearer sk-offport-secret".to_string()),
            Some("Bearer sk-offport-secret".to_string()),
        ]
    );
}
