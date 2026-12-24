use sandlock_core::Sandbox;
use std::path::PathBuf;

/// Helper to find a free port.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sandlock-test-remap-{}-{}",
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
        .fs_write("/tmp")
}

/// Test that a sandboxed process can bind on an allowed port with port remapping.
#[tokio::test]
async fn test_port_remap_bind() {
    let port = free_port();
    let out = temp_file("bind");

    let policy = base_policy()
        .net_allow_bind_port(port)
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        "import socket\n\
         s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
         s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s.bind(('127.0.0.1', {port}))\n\
         s.listen(1)\n\
         s.close()\n\
         open('{out}', 'w').write('OK')\n",
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(content, "OK");
    let _ = std::fs::remove_file(&out);
}

/// Test loopback: bind + connect + echo within one sandbox.
#[tokio::test]
async fn test_port_remap_loopback() {
    let port = free_port();
    let out = temp_file("loopback");

    let policy = base_policy()
        .net_allow_bind_port(port)
        .net_allow(format!("127.0.0.1:{}", port))
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket, threading, time\n",
            "PORT = {port}\n",
            "def server():\n",
            "  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n",
            "  s.bind(('127.0.0.1', PORT))\n",
            "  s.listen(1)\n",
            "  conn, _ = s.accept()\n",
            "  data = conn.recv(64)\n",
            "  conn.sendall(data)\n",
            "  conn.close()\n",
            "  s.close()\n",
            "t = threading.Thread(target=server, daemon=True)\n",
            "t.start()\n",
            "time.sleep(0.1)\n",
            "c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "c.connect(('127.0.0.1', PORT))\n",
            "c.sendall(b'ECHO')\n",
            "resp = c.recv(64)\n",
            "c.close()\n",
            "t.join(timeout=2)\n",
            "open('{out}', 'w').write('PASS' if resp == b'ECHO' else 'FAIL')\n",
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
    assert_eq!(content, "PASS");
    let _ = std::fs::remove_file(&out);
}

/// Test that getsockname returns the bound port.
#[tokio::test]
async fn test_port_remap_getsockname() {
    let port = free_port();
    let out = temp_file("getsockname");

    let policy = base_policy()
        .net_allow_bind_port(port)
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        "import socket\n\
         s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
         s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s.bind(('127.0.0.1', {port}))\n\
         addr = s.getsockname()\n\
         s.close()\n\
         open('{out}', 'w').write(str(addr[1]))\n",
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(
        content,
        port.to_string(),
        "getsockname should return bound port"
    );
    let _ = std::fs::remove_file(&out);
}

/// Test port remapping under conflict (port already occupied on host).
#[tokio::test]
async fn test_port_remap_conflict() {
    // Occupy a port on the host
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = listener.local_addr().unwrap().port();
    let out = temp_file("conflict");

    let policy = base_policy()
        .net_allow_bind_port(occupied_port)
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n",
            "try:\n",
            "  s.bind(('127.0.0.1', {occupied_port}))\n",
            "  addr = s.getsockname()\n",
            "  open('{out}', 'w').write(f'BOUND:{{addr[1]}}')\n",
            "except OSError as e:\n",
            "  open('{out}', 'w').write(f'ERROR:{{e}}')\n",
            "finally:\n",
            "  s.close()\n",
        ),
        occupied_port = occupied_port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    // Remap must be transparent: child asked for occupied_port and must
    // see it back from getsockname, even though the kernel-side bind
    // landed on a different real port.
    assert_eq!(
        content,
        format!("BOUND:{}", occupied_port),
        "getsockname must return the virtual port the child asked for"
    );

    // Keep listener alive so the port stays occupied during the test
    drop(listener);
    let _ = std::fs::remove_file(&out);
}

/// A second bind of the same virtual port can land on a new real port while
/// the first socket is still open. getsockname on the first socket must still
/// report the virtual port.
#[tokio::test]
async fn test_port_remap_rebind_keeps_first_socket_mapping() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = listener.local_addr().unwrap().port();
    let out = temp_file("rebind-live");

    let policy = base_policy()
        .net_allow_bind_port(occupied_port)
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "PORT = {occupied_port}\n",
            "s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n",
            "s1.bind(('127.0.0.1', PORT))\n",
            "s1.listen(1)\n",
            "s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n",
            "s2.bind(('127.0.0.1', PORT))\n",
            "s2.listen(1)\n",
            "p1 = s1.getsockname()[1]\n",
            "p2 = s2.getsockname()[1]\n",
            "open('{out}', 'w').write(f'{{p1}}:{{p2}}')\n",
            "s1.close()\n",
            "s2.close()\n",
        ),
        occupied_port = occupied_port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(
        content,
        format!("{occupied_port}:{occupied_port}"),
        "getsockname must keep returning the virtual port for both sockets"
    );

    drop(listener);
    let _ = std::fs::remove_file(&out);
}

/// Test loopback under forced remap: the host pre-binds the port so the
/// supervisor must allocate a different real port, then the sandbox does
/// bind/listen/connect against the *virtual* port. Exercises both halves
/// of the port-remap transparency: handle_getsockname returning the
/// virtual port and connect_on_behalf translating it back to the real
/// port for the loopback dial.
#[tokio::test]
async fn test_port_remap_loopback_under_conflict() {
    // Occupy a port on the host to force the supervisor to remap.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = listener.local_addr().unwrap().port();
    let out = temp_file("loopback-conflict");

    let policy = base_policy()
        .net_allow_bind_port(occupied_port)
        .net_allow(format!("127.0.0.1:{}", occupied_port))
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket, threading, time\n",
            "PORT = {port}\n",
            "errs = []\n",
            "def server():\n",
            "  try:\n",
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n",
            "    s.bind(('127.0.0.1', PORT))\n",
            "    # getsockname must return the virtual port (PORT),\n",
            "    # not the real port the supervisor allocated.\n",
            "    bound = s.getsockname()[1]\n",
            "    if bound != PORT:\n",
            "      errs.append(f'getsockname={{bound}} want={{PORT}}')\n",
            "    s.listen(1)\n",
            "    conn, _ = s.accept()\n",
            "    data = conn.recv(64)\n",
            "    conn.sendall(data)\n",
            "    conn.close()\n",
            "    s.close()\n",
            "  except Exception as e:\n",
            "    errs.append(f'server:{{e}}')\n",
            "t = threading.Thread(target=server, daemon=True)\n",
            "t.start()\n",
            "time.sleep(0.2)\n",
            "try:\n",
            "  c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "  c.connect(('127.0.0.1', PORT))\n",
            "  c.sendall(b'ECHO')\n",
            "  resp = c.recv(64)\n",
            "  c.close()\n",
            "except Exception as e:\n",
            "  resp = b''\n",
            "  errs.append(f'client:{{e}}')\n",
            "t.join(timeout=3)\n",
            "if errs:\n",
            "  open('{out}', 'w').write('FAIL:' + ';'.join(errs))\n",
            "else:\n",
            "  open('{out}', 'w').write('PASS' if resp == b'ECHO' else 'FAIL:resp')\n",
        ),
        port = occupied_port,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(
        content, "PASS",
        "loopback under conflict failed: {}",
        content
    );

    drop(listener);
    let _ = std::fs::remove_file(&out);
}

/// Occupy a UDP port on the host so a sandbox bind of it must be remapped.
fn occupied_udp_port() -> (std::net::UdpSocket, u16) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

/// Run a UDP loopback exchange inside one sandbox against a host-occupied
/// port. `send` is the Python statement that sends b'PING' from socket `c`
/// to the virtual port `PORT`; `recv` is the one that receives the reply on
/// `c` as `reply` and its source address as `src`. Resolvers drop a reply
/// whose source is not the address they queried, so the source has to show
/// the virtual port.
async fn udp_loopback_under_conflict(name: &str, send: &str, recv: &str) {
    let (host_socket, port) = occupied_udp_port();
    let out = temp_file(name);

    let policy = base_policy()
        .net_allow("127.0.0.1:*")
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "PORT = {port}\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "s.settimeout(5)\n",
            "s.bind(('127.0.0.1', PORT))\n",
            "c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "c.settimeout(5)\n",
            "try:\n",
            "  bound = s.getsockname()[1]\n",
            "  {send}\n",
            "  data, peer = s.recvfrom(64)\n",
            "  s.sendto(b'PONG', peer)\n",
            "  {recv}\n",
            "  result = f'{{bound}}:{{data.decode()}}:{{reply.decode()}}:{{src[1]}}'\n",
            "except Exception as e:\n",
            "  result = f'FAIL:{{e!r}}'\n",
            "open('{out}', 'w').write(result)\n",
        ),
        port = port,
        send = send,
        recv = recv,
        out = out.display()
    );

    let result = policy
        .clone()
        .run_interactive(&["python3", "-c", &script])
        .await
        .unwrap();
    assert!(result.success(), "exit={:?}", result.code());
    let content = std::fs::read_to_string(&out).unwrap_or_default();
    assert_eq!(content, format!("{port}:PING:PONG:{port}"));

    let mut buf = [0u8; 16];
    assert!(
        host_socket.recv_from(&mut buf).is_err(),
        "the datagram reached the host socket that owns the real port"
    );
    let _ = std::fs::remove_file(&out);
}

#[tokio::test]
async fn test_port_remap_udp_sendto() {
    udp_loopback_under_conflict(
        "udp-sendto",
        "c.sendto(b'PING', ('127.0.0.1', PORT))",
        "reply, src = c.recvfrom(64)",
    )
    .await;
}

#[tokio::test]
async fn test_port_remap_udp_sendmsg() {
    udp_loopback_under_conflict(
        "udp-sendmsg",
        "c.sendmsg([b'PING'], [], 0, ('127.0.0.1', PORT))",
        "reply, _, _, src = c.recvmsg(64)",
    )
    .await;
}

#[tokio::test]
async fn test_port_remap_udp_connected() {
    udp_loopback_under_conflict(
        "udp-connected",
        "c.connect(('127.0.0.1', PORT)); c.send(b'PING')",
        "reply, src = c.recvfrom(64)",
    )
    .await;
}

/// A blocking socket gets the virtual source port for a datagram that is
/// already queued when it asks.
#[tokio::test]
async fn test_port_remap_udp_blocking_socket() {
    let (_host_socket, port) = occupied_udp_port();
    let out = temp_file("udp-blocking");

    let policy = base_policy()
        .net_allow("127.0.0.1:*")
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import select, socket\n",
            "PORT = {port}\n",
            "try:\n",
            "  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "  s.bind(('127.0.0.1', PORT))\n",
            "  c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "  c.bind(('127.0.0.1', 0))\n",
            "  s.sendto(b'PONG', c.getsockname())\n",
            "  select.select([c], [], [], 5)\n",
            "  data, src = c.recvfrom(64)\n",
            "  result = f'{{data.decode()}}:{{src[1]}}'\n",
            "except Exception as e:\n",
            "  result = f'FAIL:{{e!r}}'\n",
            "open('{out}', 'w').write(result)\n",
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
    assert_eq!(content, format!("PONG:{port}"));
    let _ = std::fs::remove_file(&out);
}

/// A TCP and a UDP bind of the same virtual port each keep their own real
/// port: the host occupies the TCP port only, so the two real ports differ.
#[tokio::test]
async fn test_port_remap_tcp_and_udp_share_a_virtual_port() {
    let (listener, port) = loop {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            break (listener, port);
        }
    };
    let out = temp_file("tcp-udp-shared");

    let policy = base_policy()
        .net_allow_bind_port(port)
        .net_allow(format!("127.0.0.1:{}", port))
        .port_remap(true)
        .build()
        .unwrap();

    let script = format!(
        concat!(
            "import socket\n",
            "PORT = {port}\n",
            "try:\n",
            "  t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "  t.bind(('127.0.0.1', PORT))\n",
            "  t.listen(1)\n",
            "  u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "  u.settimeout(5)\n",
            "  u.bind(('127.0.0.1', PORT))\n",
            "  names = (t.getsockname()[1], u.getsockname()[1])\n",
            "  c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "  c.sendto(b'UDP', ('127.0.0.1', PORT))\n",
            "  datagram = u.recv(64)\n",
            "  k = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "  k.settimeout(5)\n",
            "  k.connect(('127.0.0.1', PORT))\n",
            "  conn, _ = t.accept()\n",
            "  k.sendall(b'TCP')\n",
            "  stream = conn.recv(64)\n",
            "  result = f'{{names}}:{{datagram.decode()}}:{{stream.decode()}}'\n",
            "except Exception as e:\n",
            "  result = f'FAIL:{{e!r}}'\n",
            "open('{out}', 'w').write(result)\n",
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
    assert_eq!(content, format!("({port}, {port}):UDP:TCP"));

    drop(listener);
    let _ = std::fs::remove_file(&out);
}
