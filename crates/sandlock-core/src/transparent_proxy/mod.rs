mod ca;
mod observer;
mod service;
mod tls;
mod upstream;

use std::net::SocketAddr;
use std::sync::Arc;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::LazyConfigAcceptor;

use self::service::AclService;
use self::tls::CertSigner;
use self::upstream::Forwarder;
use crate::http::HttpRule;

pub(crate) use self::ca::resolve_ca;

pub(crate) type ProxyObserver = Option<crate::http::HttpObserver>;
pub(crate) use self::service::OrigDestMap;

/// Handle returned by [`spawn_transparent_proxy`]. Dropping it shuts the proxy down.
pub(crate) struct HttpAclProxyHandle {
    pub(crate) addr: SocketAddr,
    pub(crate) orig_dest: OrigDestMap,
    shutdown_tx: Option<oneshot::Sender<()>>,
    /// Never read: held so its `Drop` drains the queue and joins the thread.
    _observer: Option<self::observer::ObserverWorker>,
}

impl Drop for HttpAclProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// A TLS record/handshake always begins with content-type 0x16 (handshake).
/// A plaintext HTTP request never does (it starts with an ASCII method letter).
fn is_tls_client_hello(first_byte: u8) -> bool {
    first_byte == 0x16
}

/// Spawn the transparent HTTP/HTTPS ACL proxy. When `ca_cert_pem`/`ca_key_pem`
/// are provided, TLS connections are MITM-terminated with a per-SNI leaf cert
/// minted from that CA; otherwise TLS connections are closed (443 is only
/// redirected here when a CA is configured) and plaintext HTTP is served.
pub(crate) async fn spawn_transparent_proxy(
    allow: Vec<HttpRule>,
    deny: Vec<HttpRule>,
    inject: Arc<Vec<crate::credential::InjectRule>>,
    ca_cert_pem: Option<&str>,
    ca_key_pem: Option<&str>,
    observer: ProxyObserver,
) -> std::io::Result<HttpAclProxyHandle> {
    let orig_dest: OrigDestMap = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let forwarder = Forwarder::new()?;
    let observer_worker = observer.map(self::observer::spawn_observer);
    let svc = AclService::new(
        allow,
        deny,
        inject,
        Arc::clone(&orig_dest),
        forwarder,
        observer_worker.as_ref().map(|w| w.sender()),
    );

    let signer = match (ca_cert_pem, ca_key_pem) {
        (Some(c), Some(k)) => Some(Arc::new(CertSigner::new(c, k)?)),
        _ => None,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = &mut shutdown_rx => break,
                r = listener.accept() => r,
            };
            let (stream, peer) = match accept {
                Ok(v) => v,
                Err(_) => continue,
            };
            let svc = svc.clone();
            let signer = signer.clone();
            tokio::spawn(async move {
                let _ = serve_conn(stream, peer, svc, signer).await;
            });
        }
    });

    Ok(HttpAclProxyHandle {
        addr,
        orig_dest,
        shutdown_tx: Some(shutdown_tx),
        _observer: observer_worker,
    })
}

async fn serve_conn(
    stream: TcpStream,
    peer: SocketAddr,
    svc: AclService,
    signer: Option<Arc<CertSigner>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Consume the per-connection orig-dest entry once at accept time so all
    // HTTP/1.1 keep-alive requests on this socket validate against the same
    // origin (IP, port) and stale entries do not accumulate.
    let conn_orig_dest = {
        let mut map = svc.orig_dest.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&peer)
    };

    let mut first = [0u8; 1];
    let n = stream.peek(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    if is_tls_client_hello(first[0]) {
        let signer = match signer {
            Some(s) => s,
            None => return Ok(()), // no CA: cannot MITM
        };
        // LazyConfigAcceptor reads the ClientHello so we can choose a config by
        // SNI before completing the handshake. First arg is a fresh Acceptor.
        let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
        let start = acceptor.await?;
        let sni = match start.client_hello().server_name() {
            Some(s) => s.to_string(),
            None => return Ok(()), // fail closed: no SNI
        };
        let cfg = signer.server_config_for(&sni)?;
        let tls = start.into_stream(cfg).await?;
        serve_http(TokioIo::new(tls), conn_orig_dest, svc, "https").await
    } else {
        serve_http(TokioIo::new(stream), conn_orig_dest, svc, "http").await
    }
}

async fn serve_http<I>(
    io: I,
    conn_orig_dest: Option<(std::net::IpAddr, u16)>,
    svc: AclService,
    scheme: &'static str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    let service = service_fn(move |req| {
        let svc = svc.clone();
        async move { Ok::<_, std::convert::Infallible>(svc.handle(scheme, conn_orig_dest, req).await) }
    });
    http1::Builder::new().serve_connection(io, service).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifies_tls_vs_plaintext() {
        assert!(is_tls_client_hello(0x16));
        assert!(!is_tls_client_hello(b'G')); // "GET ..."
        assert!(!is_tls_client_hello(b'P')); // "POST ..."
    }

    // Extract the first certificate DER from a PEM string.
    fn first_cert_der(pem: &str) -> rustls::pki_types::CertificateDer<'static> {
        let mut rd = std::io::BufReader::new(pem.as_bytes());
        let der = rustls_pemfile::certs(&mut rd)
            .next()
            .expect("at least one CERTIFICATE block")
            .expect("valid certificate");
        der
    }

    // Hermetic proof of the MITM path, no upstream network:
    //   1. the proxy terminates TLS,
    //   2. a client trusting the generated CA completes the handshake against
    //      the proxy's per-SNI minted leaf,
    //   3. a request that does not match the ACL gets HTTP 403 with the
    //      sandlock body (the deny path never contacts an upstream).
    #[tokio::test]
    async fn https_mitm_denies_disallowed_request() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpSocket;
        use tokio_rustls::TlsConnector;

        // Ephemeral CA, plus an allow rule that will NOT match our request.
        let ca = resolve_ca(None, None, true)
            .expect("resolve_ca ok")
            .expect("ephemeral CA generated");
        let allow = vec![crate::http::HttpRule::parse("GET allowed.test/*").expect("rule parses")];
        let handle = super::spawn_transparent_proxy(
            allow,
            vec![],
            Arc::new(vec![]),
            Some(&ca.cert_pem),
            Some(&ca.key_pem),
            None,
        )
        .await
        .expect("proxy spawns");
        let addr = handle.addr;

        // rustls client that trusts only the generated CA.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(first_cert_der(&ca.cert_pem))
            .expect("add CA root");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        // Register orig-dest for this connection so verify_host passes localhost:443
        // and reaches the HTTP ACL check offline.
        let sock = TcpSocket::new_v4().expect("socket");
        sock.bind("127.0.0.1:0".parse().unwrap())
            .expect("bind local");
        let local = sock.local_addr().expect("local addr");
        handle
            .orig_dest
            .write()
            .unwrap()
            .insert(local, (IpAddr::V4(Ipv4Addr::LOCALHOST), 443));

        // Connect and complete the TLS handshake with SNI "localhost". A
        // successful handshake proves termination plus trust of the minted leaf.
        let tcp = sock.connect(addr).await.expect("tcp connect");
        let server_name =
            rustls::pki_types::ServerName::try_from("localhost").expect("valid server name");
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .expect("TLS handshake against minted leaf");

        // A disallowed request: GET localhost/secret.
        tls.write_all(b"GET /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");

        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut buf))
            .await
            .expect("response within timeout")
            .expect("read response");
        let resp = String::from_utf8_lossy(&buf);

        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403, got: {resp}"
        );
        assert!(
            resp.contains("Blocked by sandlock HTTP ACL policy"),
            "body: {resp}"
        );
    }

    #[tokio::test]
    async fn http_proxy_blocks_off_port_host_and_preserves_matching_port() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{TcpListener, TcpSocket};

        use crate::credential::{AuthShape, InjectRule, OnExistingHeader, SecretString};
        use crate::http::HttpRule;

        let allowed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind A");
        let allowed_port = allowed_listener.local_addr().unwrap().port();
        let captured_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured_auth);
        let srv_a = tokio::spawn(async move {
            if let Ok((mut stream, _)) = allowed_listener.accept().await {
                let (rd, mut wr) = stream.split();
                let mut reader = BufReader::new(rd);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        if let Some((_, v)) = line.split_once(':') {
                            *cap_clone.lock().unwrap() = Some(v.trim().to_string());
                        }
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let _ = wr
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nFROM_A",
                    )
                    .await;
            }
        });

        let off_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind C");
        let off_port = off_listener.local_addr().unwrap().port();
        let off_hits = Arc::new(AtomicUsize::new(0));
        let off_hits_clone = Arc::clone(&off_hits);
        let srv_c = tokio::spawn(async move {
            while let Ok((mut stream, _)) = off_listener.accept().await {
                off_hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nFROM_C",
                    )
                    .await;
            }
        });

        let inject = Arc::new(vec![InjectRule {
            name: "tok".into(),
            matcher: HttpRule::parse("GET 127.0.0.1/api/*").unwrap(),
            auth: AuthShape::Bearer,
            secret: Arc::new(SecretString::new(b"SYNTH_SECRET_000".to_vec())),
            on_existing: OnExistingHeader::Replace,
        }]);
        let handle = super::spawn_transparent_proxy(
            vec![HttpRule::parse("GET 127.0.0.1/api/*").unwrap()],
            vec![],
            inject,
            None,
            None,
            None,
        )
        .await
        .expect("proxy spawns");

        // 1. Off-port Host header must be rejected with 403 and never reach off_port or inject secret.
        let sock_off = TcpSocket::new_v4().expect("socket");
        sock_off
            .bind("127.0.0.1:0".parse().unwrap())
            .expect("bind local");
        let local_off = sock_off.local_addr().expect("local addr");
        handle
            .orig_dest
            .write()
            .unwrap()
            .insert(local_off, (IpAddr::V4(Ipv4Addr::LOCALHOST), allowed_port));
        let mut stream_off = sock_off.connect(handle.addr).await.expect("connect proxy");
        let req_off = format!(
            "GET /api/check HTTP/1.1\r\nHost: 127.0.0.1:{off_port}\r\nConnection: close\r\n\r\n"
        );
        stream_off
            .write_all(req_off.as_bytes())
            .await
            .expect("write");
        let mut buf_off = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream_off.read_to_end(&mut buf_off))
            .await
            .expect("timeout")
            .expect("read");
        let resp_off = String::from_utf8_lossy(&buf_off);
        assert!(resp_off.starts_with("HTTP/1.1 403"), "got: {resp_off}");
        assert!(
            resp_off.contains("Host header does not match connection destination"),
            "got: {resp_off}"
        );

        // 2. Matching origin port must still pass through and receive injected Authorization header.
        let sock_ok = TcpSocket::new_v4().expect("socket");
        sock_ok
            .bind("127.0.0.1:0".parse().unwrap())
            .expect("bind local");
        let local_ok = sock_ok.local_addr().expect("local addr");
        handle
            .orig_dest
            .write()
            .unwrap()
            .insert(local_ok, (IpAddr::V4(Ipv4Addr::LOCALHOST), allowed_port));
        let mut stream_ok = sock_ok.connect(handle.addr).await.expect("connect proxy");
        let req_ok = format!(
            "GET /api/check HTTP/1.1\r\nHost: 127.0.0.1:{allowed_port}\r\nConnection: close\r\n\r\n"
        );
        stream_ok.write_all(req_ok.as_bytes()).await.expect("write");
        let mut buf_ok = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream_ok.read_to_end(&mut buf_ok))
            .await
            .expect("timeout")
            .expect("read");
        let resp_ok = String::from_utf8_lossy(&buf_ok);
        assert!(resp_ok.starts_with("HTTP/1.1 200"), "got: {resp_ok}");
        assert!(resp_ok.ends_with("FROM_A"), "got: {resp_ok}");

        srv_a.await.expect("srv_a");
        tokio::time::sleep(Duration::from_millis(50)).await;
        srv_c.abort();
        assert_eq!(off_hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            captured_auth.lock().unwrap().as_deref(),
            Some("Bearer SYNTH_SECRET_000")
        );
    }

    #[tokio::test]
    async fn http_proxy_fails_closed_without_orig_dest_and_on_keepalive_off_port() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{TcpListener, TcpSocket};

        use crate::credential::{AuthShape, InjectRule, OnExistingHeader, SecretString};
        use crate::http::HttpRule;

        let allowed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind A");
        let allowed_port = allowed_listener.local_addr().unwrap().port();
        let captured_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured_auth);
        let srv_a = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = allowed_listener.accept().await {
                    let (rd, mut wr) = stream.split();
                    let mut reader = BufReader::new(rd);
                    let mut line = String::new();
                    let mut auth = None;
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line.to_ascii_lowercase().starts_with("authorization:") {
                            if let Some((_, v)) = line.split_once(':') {
                                auth = Some(v.trim().to_string());
                            }
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    cap_clone.lock().unwrap().push(auth);
                    let _ = wr
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nFROM_A")
                        .await;
                }
            }
        });

        let off_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind C");
        let off_port = off_listener.local_addr().unwrap().port();
        let off_hits = Arc::new(AtomicUsize::new(0));
        let off_hits_clone = Arc::clone(&off_hits);
        let srv_c = tokio::spawn(async move {
            while let Ok((mut stream, _)) = off_listener.accept().await {
                off_hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nFROM_C",
                    )
                    .await;
            }
        });

        let inject = Arc::new(vec![InjectRule {
            name: "tok".into(),
            matcher: HttpRule::parse("GET 127.0.0.1/api/*").unwrap(),
            auth: AuthShape::Bearer,
            secret: Arc::new(SecretString::new(b"SYNTH_SECRET_000".to_vec())),
            on_existing: OnExistingHeader::Replace,
        }]);
        let handle = super::spawn_transparent_proxy(
            vec![HttpRule::parse("GET 127.0.0.1/api/*").unwrap()],
            vec![],
            inject,
            None,
            None,
            None,
        )
        .await
        .expect("proxy spawns");

        // 1. Unmapped direct connection (no orig_dest entry) must fail closed (403).
        let sock_unmapped = TcpSocket::new_v4().expect("socket");
        let mut stream_unmapped = sock_unmapped
            .connect(handle.addr)
            .await
            .expect("connect proxy");
        let req_unmapped = format!(
            "GET /api/check HTTP/1.1\r\nHost: 127.0.0.1:{off_port}\r\nConnection: close\r\n\r\n"
        );
        stream_unmapped
            .write_all(req_unmapped.as_bytes())
            .await
            .expect("write");
        let mut buf_unmapped = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            stream_unmapped.read_to_end(&mut buf_unmapped),
        )
        .await
        .expect("timeout")
        .expect("read");
        let resp_unmapped = String::from_utf8_lossy(&buf_unmapped);
        assert!(
            resp_unmapped.starts_with("HTTP/1.1 403"),
            "got: {resp_unmapped}"
        );
        assert!(
            resp_unmapped.contains("Host header does not match connection destination"),
            "got: {resp_unmapped}"
        );

        // 2. HTTP/1.1 keep-alive connection: Request 1 matching port -> 200;
        // Request 2 off-port on SAME socket -> 403; Request 3 matching port -> 200.
        let sock_ka = TcpSocket::new_v4().expect("socket");
        sock_ka
            .bind("127.0.0.1:0".parse().unwrap())
            .expect("bind local");
        let local_ka = sock_ka.local_addr().expect("local addr");
        handle
            .orig_dest
            .write()
            .unwrap()
            .insert(local_ka, (IpAddr::V4(Ipv4Addr::LOCALHOST), allowed_port));
        let mut stream_ka = sock_ka.connect(handle.addr).await.expect("connect proxy");

        async fn read_http_msg(stream: &mut tokio::net::TcpStream) -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
                    .await
                    .expect("timeout")
                    .expect("read");
                assert!(
                    n > 0,
                    "unexpected EOF before complete HTTP response: {}",
                    String::from_utf8_lossy(&buf)
                );
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    let cl = head
                        .lines()
                        .find_map(|ln| {
                            let (k, v) = ln.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        return String::from_utf8_lossy(&buf).into_owned();
                    }
                }
            }
        }

        let ka_req1 = format!("GET /api/ka1 HTTP/1.1\r\nHost: 127.0.0.1:{allowed_port}\r\n\r\n");
        stream_ka
            .write_all(ka_req1.as_bytes())
            .await
            .expect("write ka1");
        let resp_ka1 = read_http_msg(&mut stream_ka).await;
        assert!(resp_ka1.starts_with("HTTP/1.1 200"), "got: {resp_ka1}");
        assert!(resp_ka1.contains("FROM_A"), "got: {resp_ka1}");

        let ka_req2 = format!("GET /api/ka2 HTTP/1.1\r\nHost: 127.0.0.1:{off_port}\r\n\r\n");
        stream_ka
            .write_all(ka_req2.as_bytes())
            .await
            .expect("write ka2");
        let resp_ka2 = read_http_msg(&mut stream_ka).await;
        assert!(resp_ka2.starts_with("HTTP/1.1 403"), "got: {resp_ka2}");
        assert!(
            resp_ka2.contains("Host header does not match connection destination"),
            "got: {resp_ka2}"
        );

        let ka_req3 = format!(
            "GET /api/ka3 HTTP/1.1\r\nHost: 127.0.0.1:{allowed_port}\r\nConnection: close\r\n\r\n"
        );
        stream_ka
            .write_all(ka_req3.as_bytes())
            .await
            .expect("write ka3");
        let mut buf_ka3 = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream_ka.read_to_end(&mut buf_ka3))
            .await
            .expect("timeout")
            .expect("read ka3");
        let resp_ka3 = String::from_utf8_lossy(&buf_ka3);
        assert!(resp_ka3.starts_with("HTTP/1.1 200"), "got: {resp_ka3}");
        assert!(resp_ka3.contains("FROM_A"), "got: {resp_ka3}");

        srv_a.await.expect("srv_a");
        tokio::time::sleep(Duration::from_millis(50)).await;
        srv_c.abort();
        assert_eq!(off_hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            captured_auth.lock().unwrap().as_slice(),
            &[
                Some("Bearer SYNTH_SECRET_000".to_string()),
                Some("Bearer SYNTH_SECRET_000".to_string()),
            ]
        );
    }
}
