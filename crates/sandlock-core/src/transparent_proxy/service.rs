// Per-request handling shared by the plaintext and TLS-terminated paths:
// reconstruct the absolute URL, verify the claimed host against the orig-dest
// IP, apply the HTTP ACL, and forward allowed requests upstream.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use tokio::sync::Mutex;

use super::observer::{set_outcome, EndGuard, ObsMsg, ObsSender, OwnedRequest, TeeBody};
use super::upstream::{box_incoming, Forwarder};
use crate::credential::InjectRule;
use crate::http::{http_acl_check, HttpEnd, HttpRule};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type OrigDestMap = Arc<std::sync::RwLock<HashMap<SocketAddr, (IpAddr, u16)>>>;

const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

struct DnsEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

/// Shared, cloneable state for the request handler.
#[derive(Clone)]
pub(crate) struct AclService {
    pub(crate) allow: Arc<Vec<HttpRule>>,
    pub(crate) deny: Arc<Vec<HttpRule>>,
    pub(crate) inject: Arc<Vec<InjectRule>>,
    pub(crate) orig_dest: OrigDestMap,
    pub(crate) forwarder: Forwarder,
    dns_cache: Arc<Mutex<HashMap<String, DnsEntry>>>,
    /// Latched once the first cleartext (`http`) credential injection is warned,
    /// so a library/API caller gets the warning once per run instead of per
    /// request. See [`first_cleartext_warn`].
    cleartext_warned: Arc<AtomicBool>,
    /// Messages to the observer thread, and the exchange ids they refer to.
    pub(crate) observer: Option<ObsSender>,
    next_id: Arc<std::sync::atomic::AtomicU64>,
}

/// Whether this cleartext injection should emit the one-per-run warning: true the
/// first time a credential is injected over plaintext `http` (and latches `seen`),
/// false afterwards and always false for `https`. Split out so the warn-once
/// contract is unit-tested without capturing the supervisor's stderr.
fn first_cleartext_warn(scheme: &str, seen: &AtomicBool) -> bool {
    scheme == "http" && !seen.swap(true, Ordering::Relaxed)
}

fn default_port(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    }
}

fn format_upstream_authority(host: &str, port: u16, scheme: &str) -> String {
    let host_fmt = if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port(scheme) {
        host_fmt
    } else {
        format!("{host_fmt}:{port}")
    }
}

/// The single upstream authority for a request, or `Err` if it is missing,
/// malformed, or ambiguous.
///
/// Both the absolute-form URI authority and the `Host` header are parsed as an
/// [`Authority`] (not split on the first `:`, which mis-handles userinfo and
/// IPv6). Userinfo (`user@host`) and duplicate `Host` headers are rejected,
/// and when an explicit URI scheme/authority and `Host` header are present,
/// their scheme, host, and effective port must all agree. The returned
/// authority — never the raw Host header — drives `verify_host`, the ACL, the
/// credential match, AND the outbound request, so the host a credential is
/// matched for is exactly the host it is sent to. Split out so it is
/// unit-tested without a live `Incoming` body.
fn request_authority(
    uri: &hyper::Uri,
    headers: &hyper::HeaderMap,
    scheme: &str,
) -> Result<hyper::http::uri::Authority, ()> {
    use hyper::http::uri::Authority;

    if let Some(uri_scheme) = uri.scheme_str() {
        if !uri_scheme.eq_ignore_ascii_case(scheme) {
            return Err(());
        }
    }

    let mut host_values = headers.get_all("host").iter();
    let hdr_auth: Option<Authority> = match host_values.next() {
        Some(v) => {
            if host_values.next().is_some() {
                return Err(());
            }
            Some(
                v.to_str()
                    .map_err(|_| ())?
                    .parse::<Authority>()
                    .map_err(|_| ())?,
            )
        }
        None => None,
    };
    let uri_auth: Option<Authority> = uri.authority().cloned();

    let has_userinfo = |a: &Authority| a.as_str().contains('@');
    if hdr_auth.as_ref().is_some_and(has_userinfo) || uri_auth.as_ref().is_some_and(has_userinfo) {
        return Err(());
    }

    match (uri_auth, hdr_auth) {
        (Some(u), Some(h)) if u.host().eq_ignore_ascii_case(h.host()) => {
            let u_port = u.port_u16().unwrap_or_else(|| default_port(scheme));
            let h_port = h.port_u16().unwrap_or_else(|| default_port(scheme));
            if u_port != h_port {
                return Err(());
            }
            Ok(u)
        }
        (Some(_), Some(_)) => Err(()), // split host: URI authority vs Host header
        (Some(u), None) => Ok(u),
        (None, Some(h)) => Ok(h),
        (None, None) => Err(()), // no host at all
    }
}

impl AclService {
    pub(crate) fn new(
        allow: Vec<HttpRule>,
        deny: Vec<HttpRule>,
        inject: Arc<Vec<InjectRule>>,
        orig_dest: OrigDestMap,
        forwarder: Forwarder,
        observer: Option<ObsSender>,
    ) -> Self {
        Self {
            allow: Arc::new(allow),
            deny: Arc::new(deny),
            inject,
            orig_dest,
            forwarder,
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            cleartext_warned: Arc::new(AtomicBool::new(false)),
            observer,
            next_id: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    async fn resolve_cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        {
            let cache = self.dns_cache.lock().await;
            if let Some(e) = cache.get(host) {
                if e.expires > Instant::now() {
                    return Some(e.ips.clone());
                }
            }
        }
        let resolved = tokio::net::lookup_host(format!("{host}:0")).await.ok()?;
        let ips: Vec<IpAddr> = resolved.map(|sa| sa.ip()).collect();
        let mut cache = self.dns_cache.lock().await;
        cache.insert(
            host.to_string(),
            DnsEntry {
                ips: ips.clone(),
                expires: Instant::now() + DNS_CACHE_TTL,
            },
        );
        Some(ips)
    }

    async fn verify_host(
        &self,
        client_addr: &SocketAddr,
        claimed_host: &str,
        claimed_port: u16,
    ) -> Result<Option<u16>, ()> {
        let orig_dest = {
            let map = self.orig_dest.read().unwrap_or_else(|e| e.into_inner());
            map.get(client_addr).copied()
        };
        let (orig_ip, orig_port) = match orig_dest {
            Some(dest) => dest,
            None => return Ok(None),
        };
        if claimed_port != orig_port {
            return Err(());
        }
        let bare_host = claimed_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(claimed_host);
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
            return if ip == orig_ip {
                Ok(Some(orig_port))
            } else {
                Err(())
            };
        }
        match self.resolve_cached(bare_host).await {
            Some(ips) if ips.iter().any(|ip| *ip == orig_ip) => Ok(Some(orig_port)),
            _ => Err(()),
        }
    }

    /// Handle one request. `scheme` is "https" for the MITM path, "http" for plaintext.
    pub(crate) async fn handle(
        &self,
        client_addr: SocketAddr,
        scheme: &str,
        req: Request<hyper::body::Incoming>,
    ) -> Response<BoxBody<Bytes, BoxError>> {
        let method = req.method().as_str().to_string();

        // Resolve ONE authority for the whole request (see `request_authority`).
        // `verify_host`, the ACL, the credential match, and the outbound request
        // are all keyed off this single parsed value, so the host a credential is
        // matched for is exactly the host it is forwarded to. This closes the
        // split-host exfiltration where a child sends an allowed URI/Host but
        // smuggles a different forward host (e.g. via userinfo `a:b@attacker`).
        let authority = match request_authority(req.uri(), req.headers(), scheme) {
            Ok(a) => a,
            Err(()) => {
                if let Ok(mut m) = self.orig_dest.write() {
                    m.remove(&client_addr);
                }
                return text_response(
                    StatusCode::FORBIDDEN,
                    "Blocked by sandlock: missing, malformed, or mismatched request host",
                );
            }
        };
        let host = authority.host().to_string();
        let claimed_port = authority.port_u16().unwrap_or_else(|| default_port(scheme));
        let path = req.uri().path().to_string();

        let verified_port = match self.verify_host(&client_addr, &host, claimed_port).await {
            Ok(port) => port,
            Err(()) => {
                if let Ok(mut m) = self.orig_dest.write() {
                    m.remove(&client_addr);
                }
                return text_response(
                    StatusCode::FORBIDDEN,
                    "Blocked by sandlock: Host header does not match connection destination",
                );
            }
        };
        if let Ok(mut m) = self.orig_dest.write() {
            m.remove(&client_addr);
        }

        let allowed = http_acl_check(&self.allow, &self.deny, &method, &host, &path);

        // Waits for the observer thread
        let mut tracked: Option<(ObsSender, u64)> = None;
        if let Some(tx) = self.observer.as_ref() {
            let id = self
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (reply, answer) = tokio::sync::oneshot::channel();
            let sent = tx
                .send(ObsMsg::Begin {
                    id,
                    request: Box::new(OwnedRequest {
                        method: method.clone(),
                        host: host.clone(),
                        path: path.clone(),
                        headers: req.headers().clone(),
                        allowed,
                    }),
                    reply,
                })
                .await;
            if sent.is_ok() && answer.await.unwrap_or(false) {
                tracked = Some((tx.clone(), id));
            }
        }

        let mut end = tracked
            .as_ref()
            .map(|(tx, id)| EndGuard::new(tx.clone(), *id));

        if !allowed {
            // Nothing further will stream, so the exchange is over here.
            set_outcome(&mut end, HttpEnd::Complete);
            return text_response(StatusCode::FORBIDDEN, "Blocked by sandlock HTTP ACL policy");
        }

        let (mut parts, body) = req.into_parts();
        let body = match tracked.as_ref() {
            Some((tx, id)) => TeeBody::new(body, tx.clone(), *id, false, None)
                .map_err(|e| Box::new(e) as BoxError)
                .boxed(),
            None => box_incoming(body),
        };

        // Rebuild an absolute-URI request for the upstream client from the SAME
        // validated authority — never the raw Host header — so the forward host
        // equals the host the ACL/credential match ran against.
        let pq = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        let target_port = verified_port.unwrap_or(claimed_port);
        let upstream_authority = format_upstream_authority(&host, target_port, scheme);
        parts.uri = match format!("{scheme}://{upstream_authority}{pq}").parse() {
            Ok(u) => u,
            Err(_) => {
                set_outcome(&mut end, HttpEnd::Error);
                return text_response(StatusCode::BAD_GATEWAY, "bad upstream URI");
            }
        };

        // ACL passed: attach a credential if a rule matches. First match wins.
        // The secret is rendered into the outbound request only here — never on
        // the deny path above — and only its name is recorded, never the value.
        for r in self.inject.iter() {
            if r.matches(&method, &host, &path) {
                match r.apply(&mut parts) {
                    Err(()) => {
                        // Rendering failed (e.g. the secret has bytes illegal in a
                        // header) — fail the request rather than forward it with no
                        // credential, which would look like an auth bug to the caller.
                        log::warn!(
                            "credential {:?} could not be rendered for {} {}{} — rejecting",
                            r.name,
                            method,
                            host,
                            path
                        );
                        set_outcome(&mut end, HttpEnd::Error);
                        return text_response(
                            StatusCode::BAD_GATEWAY,
                            "Blocked by sandlock: credential could not be applied",
                        );
                    }
                    Ok(crate::credential::Applied::Skipped) => {
                        // add-only and the caller already set the target — keep
                        // theirs and record it truthfully (not as an injection).
                        log::info!(
                            "kept caller-supplied credential {:?} for {} {}{} (add-only)",
                            r.name,
                            method,
                            host,
                            path
                        );
                    }
                    Ok(crate::credential::Applied::Injected) => {
                        log::info!(
                            "injected credential {:?} for {} {}{}",
                            r.name,
                            method,
                            host,
                            path
                        );
                        // Fires for any caller (library/API, not just the CLI) since the
                        // proxy is in core: the scheme is only known here at request time.
                        // Once per run — over cleartext the secret is exposed on the wire.
                        if first_cleartext_warn(scheme, &self.cleartext_warned) {
                            log::warn!(
                                "credential {:?} injected over cleartext HTTP (no TLS) \
                                 to {} — the secret is exposed on the wire; prefer an HTTPS host \
                                 (configure MITM via --http-ca / --http-inject-ca)",
                                r.name,
                                host
                            );
                        }
                    }
                }
                // First match wins whether it injected or deliberately kept the
                // caller's value.
                break;
            }
        }

        let out_req = Request::from_parts(parts, body);

        let resp = match self.forwarder.forward(out_req).await {
            Ok(resp) => resp,
            Err(_) => {
                set_outcome(&mut end, HttpEnd::Error);
                return text_response(StatusCode::BAD_GATEWAY, "upstream error");
            }
        };

        let Some((tx, id)) = tracked else {
            return resp;
        };
        let (parts, body) = resp.into_parts();
        let (reply, answer) = tokio::sync::oneshot::channel();
        let sent = tx
            .send(ObsMsg::Response {
                id,
                status: parts.status.as_u16(),
                headers: Box::new(parts.headers.clone()),
                reply,
            })
            .await;
        let wants_body = sent.is_ok() && answer.await.unwrap_or(false);

        if !wants_body {
            // Nothing more is reported, so the guard ends it as this returns.
            set_outcome(&mut end, HttpEnd::Complete);
            return Response::from_parts(parts, body);
        }
        // Nothing is left to stream, so the outcome is settled here.
        if hyper::body::Body::is_end_stream(&body) {
            set_outcome(&mut end, HttpEnd::Complete);
        }
        let body = TeeBody::new(body, tx, id, true, end.take()).boxed();
        Response::from_parts(parts, body)
    }
}

fn text_response(status: StatusCode, msg: &str) -> Response<BoxBody<Bytes, BoxError>> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::from(msg.to_string()))
                .map_err(|e| match e {})
                .boxed(),
        )
        .expect("response build")
}

#[cfg(test)]
mod tests {
    use super::{first_cleartext_warn, format_upstream_authority, request_authority};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn cleartext_warns_once_and_https_never() {
        let seen = AtomicBool::new(false);
        // First cleartext injection warns and latches; later ones are silent.
        assert!(first_cleartext_warn("http", &seen));
        assert!(!first_cleartext_warn("http", &seen));
        // https never warns, and must not consume a fresh latch.
        let fresh = AtomicBool::new(false);
        assert!(!first_cleartext_warn("https", &fresh));
        assert!(!fresh.load(Ordering::Relaxed));
        assert!(first_cleartext_warn("http", &fresh));
    }

    fn authority_of_scheme(uri: &str, host: Option<&str>, scheme: &str) -> Result<String, ()> {
        let uri: hyper::Uri = uri.parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        if let Some(h) = host {
            headers.insert("host", h.parse().unwrap());
        }
        request_authority(&uri, &headers, scheme).map(|a| a.to_string())
    }

    fn authority_of(uri: &str, host: Option<&str>) -> Result<String, ()> {
        authority_of_scheme(uri, host, "http")
    }

    #[test]
    fn request_authority_collapses_to_one_safe_host() {
        // Agreement, origin-form, a port, and a case-only difference all resolve.
        assert_eq!(
            authority_of("http://allowed.example/v1", Some("allowed.example")).unwrap(),
            "allowed.example"
        );
        assert_eq!(
            authority_of("/v1", Some("allowed.example")).unwrap(),
            "allowed.example"
        );
        assert_eq!(
            authority_of("http://allowed.example/v1", Some("ALLOWED.EXAMPLE")).unwrap(),
            "allowed.example"
        );
        assert_eq!(
            authority_of("/v1", Some("allowed.example:443")).unwrap(),
            "allowed.example:443"
        );

        // The exfiltration vectors are all rejected:
        // absolute-form URI host vs a spoofed Host header,
        assert!(authority_of("http://allowed.example/v1", Some("attacker.example")).is_err());
        // and userinfo smuggling that hides the real forward host behind `@`,
        // in both origin-form and absolute-form.
        assert!(authority_of("/v1", Some("allowed.example:x@attacker.example")).is_err());
        assert!(authority_of(
            "http://allowed.example/v1",
            Some("allowed.example:x@attacker.example")
        )
        .is_err());

        // A request with no host at all is rejected (fail closed).
        assert!(authority_of("/v1", None).is_err());
    }

    #[test]
    fn request_authority_enforces_port_and_scheme_agreement() {
        assert_eq!(
            authority_of_scheme(
                "http://allowed.example:8080/v1",
                Some("allowed.example:8080"),
                "http"
            )
            .unwrap(),
            "allowed.example:8080"
        );
        assert_eq!(
            authority_of_scheme(
                "http://allowed.example/v1",
                Some("allowed.example:80"),
                "http"
            )
            .unwrap(),
            "allowed.example"
        );
        assert_eq!(
            authority_of_scheme(
                "https://allowed.example/v1",
                Some("allowed.example:443"),
                "https"
            )
            .unwrap(),
            "allowed.example"
        );

        assert!(authority_of_scheme(
            "http://allowed.example:8080/v1",
            Some("allowed.example:9090"),
            "http"
        )
        .is_err());
        assert!(authority_of_scheme(
            "http://allowed.example:8080/v1",
            Some("allowed.example"),
            "http"
        )
        .is_err());
        assert!(authority_of_scheme(
            "http://allowed.example/v1",
            Some("allowed.example:8080"),
            "http"
        )
        .is_err());
        assert!(authority_of_scheme(
            "https://allowed.example/v1",
            Some("allowed.example:443"),
            "http"
        )
        .is_err());

        let uri: hyper::Uri = "/v1".parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        headers.append("host", "allowed.example".parse().unwrap());
        headers.append("host", "allowed.example:8080".parse().unwrap());
        assert!(request_authority(&uri, &headers, "http").is_err());
    }

    #[test]
    fn format_upstream_authority_handles_ports_and_ipv6() {
        assert_eq!(
            format_upstream_authority("example.com", 80, "http"),
            "example.com"
        );
        assert_eq!(
            format_upstream_authority("example.com", 8080, "http"),
            "example.com:8080"
        );
        assert_eq!(
            format_upstream_authority("example.com", 443, "https"),
            "example.com"
        );
        assert_eq!(
            format_upstream_authority("example.com", 8443, "https"),
            "example.com:8443"
        );
        assert_eq!(
            format_upstream_authority("[::1]", 18080, "http"),
            "[::1]:18080"
        );
        assert_eq!(format_upstream_authority("[::1]", 80, "http"), "[::1]");
        assert_eq!(
            format_upstream_authority("::1", 18080, "http"),
            "[::1]:18080"
        );
    }
}
