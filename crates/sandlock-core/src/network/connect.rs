// IP connect handler: parse the destination from child memory, decide
// (policy verdict plus a ConnectPlan computed as data: redirect to the
// HTTP ACL proxy, remap a loopback port, or pass through), then execute
// on the dup'd socket. Named AF_UNIX connects are delegated to `unix`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;

use crate::seccomp::ctx::SupervisorCtx;
use crate::seccomp::notif::NotifAction;
use crate::sys::structs::{SeccompNotif, ECONNREFUSED};

use super::materialize::{
    classify_dest_shape, parse_ip_from_sockaddr, parse_port_from_sockaddr, set_port_in_sockaddr,
    sockaddr_is_ipv6,
};
use super::query_socket_protocol;
use super::unix::{connect_named_unix_on_behalf, connect_ungated_unix_on_behalf};
use super::verdict::{classify_destination, DestShape, Destination};

// ============================================================
// connect_on_behalf — perform connect() on behalf of the child (TOCTOU-safe)
// ============================================================

/// Perform connect() on behalf of the child process (TOCTOU-safe).
///
/// 1. Copy sockaddr from child memory (our copy — immune to TOCTOU)
/// 2. Check IP against the effective allow/deny policy on our copy
/// 3. Duplicate child's socket fd via pidfd_getfd
/// 4. connect() in supervisor with our validated sockaddr
/// 5. Return result to child
pub(super) async fn connect_on_behalf(
    notif: &SeccompNotif,
    ctx: &Arc<SupervisorCtx>,
    notif_fd: RawFd,
) -> NotifAction {
    let args = &notif.data.args;
    let sockfd = args[0] as i32;
    let addr_ptr = args[1];
    let addr_len = args[2] as u32;

    // 1. Copy sockaddr from child memory
    let addr_bytes =
        match super::read_destination(notif_fd, notif.id, notif.pid, addr_ptr, addr_len as usize) {
            Ok(b) => b,
            Err(e) => return NotifAction::Errno(e),
        };

    // 2. Check destination against the per-protocol allow/deny layers.
    // The dup we'd need anyway for the on-behalf connect doubles as
    // our SO_PROTOCOL probe — one pidfd_getfd, one getsockopt. The
    // per-protocol policy is keyed on whether the socket is TCP / UDP
    // / kernel ping (ICMP). Unknown protocol (raw, SCTP, etc.) fails
    // closed: the BPF should have prevented socket creation, so
    // reaching here with one is an unexpected case worth refusing.
    if let Some(ip) = parse_ip_from_sockaddr(&addr_bytes) {
        // Same invariant as the sendto/sendmsg handlers above: `connect()` is
        // trapped whenever the named-`AF_UNIX` gate is on (any fs grant), for
        // every address family, but with no network destination policy there
        // is nothing to enforce on an IP destination. Return it to the kernel
        // so the child's own Landlock `CONNECT_TCP` rules govern it — handling
        // it on-behalf in the unconfined supervisor would bypass that decision
        // (an empty `net_allow` deny-all would silently permit egress). See
        // `NotifPolicy::ip_connect_supervised`.
        if !ctx.policy.ip_connect_supervised(ip.is_loopback()) {
            return NotifAction::Continue;
        }
        let dest_port = parse_port_from_sockaddr(&addr_bytes);
        let dup_fd = match crate::seccomp::notif::dup_fd_from_pid(notif.pid, sockfd) {
            Ok(fd) => fd,
            Err(e) => return NotifAction::Errno(e.raw_os_error().unwrap_or(libc::EBADF)),
        };
        let protocol = match query_socket_protocol(dup_fd.as_raw_fd()) {
            Some(p) => p,
            None => return NotifAction::Errno(ECONNREFUSED),
        };
        // Decide: verdict on the immune copy, then compute the connect plan
        // (redirect / remap / passthrough) as data while the policy state is
        // locked. Everything after the lock drops is execute-only.
        let ns = ctx.network.lock().await;
        let held = match classify_destination(ctx, &ns, notif.pid, protocol, ip, dest_port).await {
            Destination::Allowed => false,
            Destination::Held => true,
            Destination::Rejected(e) => return NotifAction::Errno(e),
        };
        let proxy = ns
            .http_acl_addr
            .filter(|_| dest_port.map_or(false, |p| ns.http_acl_ports.contains(&p)));
        if proxy.is_none() {
            if let Some(proxy_addr) = ns.http_acl_addr {
                if ip == proxy_addr.ip() && dest_port == Some(proxy_addr.port()) {
                    return NotifAction::Errno(ECONNREFUSED);
                }
            }
        }
        let remap_port = if ctx.policy.features.port_remap && ip.is_loopback() {
            dest_port.and_then(|p| ns.port_map.get_real(protocol, p))
        } else {
            None
        };
        let orig_dest_map = ns.http_acl_orig_dest.clone();
        drop(ns);

        let plan = match plan_connect_target(&addr_bytes, proxy, remap_port) {
            Ok(p) => p,
            Err(e) => return NotifAction::Errno(e),
        };

        let metadata_addr = addr_bytes.clone();
        NotifAction::prepare(&metadata_addr, dup_fd.as_raw_fd(), move || {
            // A blocking connect waits on the peer, which must not stall the loop.
            NotifAction::native(move || {
                // Record the original destination before connect so the proxy
                // cannot receive the connection before its mapping is available.
                let recorded_key = if plan.record_orig_dest {
                    let Some(orig_port) = dest_port else {
                        return NotifAction::Errno(ECONNREFUSED);
                    };
                    let Some(proxy_addr) = proxy else {
                        return NotifAction::Errno(ECONNREFUSED);
                    };
                    let Some(ref map) = orig_dest_map else {
                        return NotifAction::Errno(ECONNREFUSED);
                    };
                    match record_orig_dest(
                        map,
                        dup_fd.as_raw_fd(),
                        sockaddr_is_ipv6(&addr_bytes),
                        proxy_addr,
                        ip,
                        orig_port,
                    ) {
                        Some(key) => Some(key),
                        None => return NotifAction::Errno(ECONNREFUSED),
                    }
                } else {
                    None
                };
                let action = connect_dup(dup_fd.as_raw_fd(), &plan.addr);
                if let (Some(key), Some(ref map), NotifAction::Errno(err)) =
                    (recorded_key, &orig_dest_map, &action)
                {
                    if *err != libc::EINPROGRESS {
                        if let Ok(mut m) = map.write() {
                            m.remove(&key);
                        }
                    }
                }
                action
            })
        })
        .held_if(held)
    } else {
        // Non-IP family. A NAMED (pathname) AF_UNIX connect is a gap Landlock
        // before ABI v9 cannot close (it has no access right for unix-socket
        // connect), so a netns-less sandbox could reach a host service socket
        // and escape. Connecting on-behalf hands the peer the supervisor's
        // SO_PEERCRED: with RESOLVE_UNIX the kernel gates the child's own
        // connect instead, so the peer sees the real caller.
        // Connecting is a WRITE on the socket inode (kernel: unix_find_other ->
        // path_permission(MAY_WRITE)), so require the path to be covered by an
        // fs-write grant, mirroring the kernel's own DAC; otherwise deny with
        // EACCES. The decision is made on `addr_bytes` (our immune copy) and we
        // never return Continue on the deny path, so it is TOCTOU-safe.
        // Abstract sockets (no path) are handled by the Landlock abstract scope.
        match classify_dest_shape(&addr_bytes) {
            // Resolve the symlink-followed target and connect on-behalf to
            // the pinned inode, so a symlink inside a granted dir cannot
            // redirect to an ungranted socket.
            DestShape::UnixNamed(path) if ctx.policy.supervises_named_unix() => {
                connect_named_unix_on_behalf(notif, ctx, sockfd, &path)
            }
            _ if !ctx.policy.features.network_destination_policy => NotifAction::Continue,
            // From here a Continue is a way around the destination policy: the
            // kernel looks the fd and the address up again, and a sibling
            // thread can have put an IP socket and a forbidden IP there.
            DestShape::UnixNamed(path) => connect_ungated_unix_on_behalf(notif, sockfd, &path),
            DestShape::NotUnix => {
                let dup_fd = match crate::seccomp::notif::dup_fd_from_pid(notif.pid, sockfd) {
                    Ok(fd) => fd,
                    Err(e) => return NotifAction::Errno(e.raw_os_error().unwrap_or(libc::EBADF)),
                };
                NotifAction::prepare(&addr_bytes.clone(), dup_fd.as_raw_fd(), move || {
                    NotifAction::native(move || connect_dup(dup_fd.as_raw_fd(), &addr_bytes))
                })
            }
            // Only the child's own connect is held to its Landlock abstract
            // scope, so this one still continues and the race stays open.
            DestShape::UnixNoPath => NotifAction::Continue,
        }
    }
}

/// Execute-phase plan for one IP connect, computed as data by the decide
/// phase: where to actually connect and whether the original destination
/// must be recorded for the HTTP ACL proxy before connecting.
struct ConnectPlan {
    /// Sockaddr bytes to connect to: the child's original destination, the
    /// HTTP ACL proxy, or the original with a remapped loopback port.
    addr: Vec<u8>,
    /// Record (local addr, original (dest IP, dest port)) before connecting so the proxy
    /// can resolve the intended destination (redirect only).
    record_orig_dest: bool,
}

/// Decide phase: pick the connect target from the validated destination and
/// the redirect/remap policy. Pure: no I/O, no locks.
///
/// `proxy` is `Some` when the HTTP ACL intercepts this destination port; the
/// connect is redirected to the proxy and the original destination must be
/// recorded first. `remap_port` is the real bound port when loopback port
/// remap applies; the child sees virtual ports via getsockname(), so the
/// connect targets the real one. Remap never applies to a redirected
/// connect.
fn plan_connect_target(
    addr_bytes: &[u8],
    proxy: Option<std::net::SocketAddr>,
    remap_port: Option<u16>,
) -> Result<ConnectPlan, i32> {
    // Family of the sockaddr (== the socket's family on a valid connect):
    // a v4-mapped destination on a dual-stack socket still needs an
    // AF_INET6 sockaddr, so this must not come from the canonical IP.
    let is_ipv6 = sockaddr_is_ipv6(addr_bytes);
    if let Some(proxy_addr) = proxy {
        let addr = if is_ipv6 {
            // IPv6 socket: redirect via the IPv4-mapped IPv6 address
            // (::ffff:127.0.0.1) so it connects to the IPv4 proxy.
            let mut sa6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa6.sin6_family = libc::AF_INET6 as u16;
            sa6.sin6_port = proxy_addr.port().to_be();
            let mapped = match proxy_addr {
                std::net::SocketAddr::V4(v4) => v4.ip().to_ipv6_mapped(),
                std::net::SocketAddr::V6(v6) => *v6.ip(),
            };
            sa6.sin6_addr.s6_addr = mapped.octets();
            unsafe {
                std::slice::from_raw_parts(
                    &sa6 as *const _ as *const u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                )
            }
            .to_vec()
        } else {
            // IPv4 socket: redirect directly.
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_port = proxy_addr.port().to_be();
            match proxy_addr {
                std::net::SocketAddr::V4(v4) => {
                    sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                }
                std::net::SocketAddr::V6(_) => {
                    // Proxy always binds to 127.0.0.1.
                    return Err(libc::EAFNOSUPPORT);
                }
            }
            unsafe {
                std::slice::from_raw_parts(
                    &sa as *const _ as *const u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                )
            }
            .to_vec()
        };
        return Ok(ConnectPlan {
            addr,
            record_orig_dest: true,
        });
    }
    let mut addr = addr_bytes.to_vec();
    if let Some(real_port) = remap_port {
        set_port_in_sockaddr(&mut addr, real_port);
    }
    Ok(ConnectPlan {
        addr,
        record_orig_dest: false,
    })
}

/// Execute-phase helper for a proxy redirect: bind an ephemeral local address
/// on `fd` (if not already bound) and read it back with getsockname(), then
/// normalize the key to match the peer address observed by the proxy listener
/// and record `(local_addr, (orig_ip, orig_port))`. Returns `None` on failure
/// so the caller fails closed rather than opening an unverified proxy channel.
fn record_orig_dest(
    map: &crate::transparent_proxy::OrigDestMap,
    fd: RawFd,
    is_ipv6: bool,
    proxy_addr: std::net::SocketAddr,
    orig_ip: IpAddr,
    orig_port: u16,
) -> Option<std::net::SocketAddr> {
    let proxy_ip = proxy_addr.ip();
    let local_addr = if is_ipv6 {
        let mut bind_sa6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        // port 0 + IN6ADDR_ANY = kernel picks the ephemeral port.
        bind_sa6.sin6_family = libc::AF_INET6 as u16;
        unsafe {
            libc::bind(
                fd,
                &bind_sa6 as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            );
        }
        let mut local_sa6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut local_len: libc::socklen_t =
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let gs_ret = unsafe {
            libc::getsockname(
                fd,
                &mut local_sa6 as *mut _ as *mut libc::sockaddr,
                &mut local_len,
            )
        };
        if gs_ret != 0 {
            return None;
        }
        let local_port = u16::from_be(local_sa6.sin6_port);
        if local_port == 0 {
            return None;
        }
        let raw_ip = Ipv6Addr::from(local_sa6.sin6_addr.s6_addr);
        let mapped_ip = match IpAddr::V6(raw_ip).to_canonical() {
            IpAddr::V4(v4) => {
                if v4.is_unspecified() {
                    proxy_ip
                } else {
                    IpAddr::V4(v4)
                }
            }
            IpAddr::V6(v6) if v6.is_unspecified() => proxy_ip,
            other => other,
        };
        std::net::SocketAddr::new(mapped_ip, local_port)
    } else {
        let mut bind_sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        // Bind loopback explicitly when unbound so getsockname() matches the
        // peer address accepted by the 127.0.0.1 proxy listener.
        bind_sa.sin_family = libc::AF_INET as u16;
        let bind_v4 = match proxy_ip {
            IpAddr::V4(p4) => p4,
            IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
        };
        bind_sa.sin_addr.s_addr = u32::from_ne_bytes(bind_v4.octets());
        unsafe {
            libc::bind(
                fd,
                &bind_sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
        let mut local_sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut local_len: libc::socklen_t =
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let gs_ret = unsafe {
            libc::getsockname(
                fd,
                &mut local_sa as *mut _ as *mut libc::sockaddr,
                &mut local_len,
            )
        };
        if gs_ret != 0 {
            return None;
        }
        let local_port = u16::from_be(local_sa.sin_port);
        if local_port == 0 {
            return None;
        }
        let raw_ip = Ipv4Addr::from(u32::from_be(local_sa.sin_addr.s_addr));
        let mapped_ip = if raw_ip.is_unspecified() {
            proxy_ip
        } else {
            IpAddr::V4(raw_ip)
        };
        std::net::SocketAddr::new(mapped_ip, local_port)
    };
    if let Ok(mut m) = map.write() {
        m.insert(local_addr, (orig_ip, orig_port));
        Some(local_addr)
    } else {
        None
    }
}

/// Execute-phase tail: connect(2) on the dup'd socket to the planned target.
/// On failure, a stale orig_dest entry is harmless: the proxy never sees this
/// connection, and the entry is overwritten by the next successful request
/// from the same local address (or dropped on shutdown).
fn connect_dup(fd: RawFd, addr: &[u8]) -> NotifAction {
    let ret = unsafe {
        libc::connect(
            fd,
            addr.as_ptr() as *const libc::sockaddr,
            addr.len() as libc::socklen_t,
        )
    };
    if ret == 0 {
        NotifAction::ReturnValue(0)
    } else {
        NotifAction::Errno(unsafe { *libc::__errno_location() })
    }
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::super::materialize::v4_sockaddr;
    use super::*;

    // --- plan_connect_target tests (connect decide phase) ---

    fn v6_sockaddr(port: u16) -> Vec<u8> {
        let mut sa6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        sa6.sin6_family = libc::AF_INET6 as u16;
        sa6.sin6_port = port.to_be();
        sa6.sin6_addr.s6_addr = std::net::Ipv6Addr::LOCALHOST.octets();
        unsafe {
            std::slice::from_raw_parts(
                &sa6 as *const _ as *const u8,
                std::mem::size_of::<libc::sockaddr_in6>(),
            )
        }
        .to_vec()
    }

    #[test]
    fn plan_passthrough_keeps_original_bytes() {
        let a = v4_sockaddr([10, 0, 0, 1], 443);
        let plan = plan_connect_target(&a, None, None).unwrap();
        assert_eq!(plan.addr, a);
        assert!(!plan.record_orig_dest);
    }

    #[test]
    fn plan_remap_rewrites_only_the_port() {
        let a = v4_sockaddr([127, 0, 0, 1], 8080);
        let plan = plan_connect_target(&a, None, Some(41234)).unwrap();
        assert_eq!(parse_port_from_sockaddr(&plan.addr), Some(41234));
        assert_eq!(
            parse_ip_from_sockaddr(&plan.addr),
            parse_ip_from_sockaddr(&a)
        );
        assert!(!plan.record_orig_dest);
    }

    #[test]
    fn plan_v4_proxy_redirects_v4_destination() {
        let a = v4_sockaddr([93, 184, 216, 34], 80);
        let proxy: std::net::SocketAddr = "127.0.0.1:3128".parse().unwrap();
        let plan = plan_connect_target(&a, Some(proxy), None).unwrap();
        assert_eq!(
            parse_ip_from_sockaddr(&plan.addr),
            Some("127.0.0.1".parse().unwrap())
        );
        assert_eq!(parse_port_from_sockaddr(&plan.addr), Some(3128));
        assert!(plan.record_orig_dest);
    }

    #[test]
    fn plan_proxy_on_v6_destination_uses_mapped_address() {
        let a = v6_sockaddr(80);
        let proxy: std::net::SocketAddr = "127.0.0.1:3128".parse().unwrap();
        let plan = plan_connect_target(&a, Some(proxy), None).unwrap();
        // The rewritten sockaddr stays AF_INET6 (the socket's family) and
        // carries ::ffff:127.0.0.1; the parser reports the canonical V4.
        let family = u16::from_ne_bytes([plan.addr[0], plan.addr[1]]);
        assert_eq!(family, libc::AF_INET6 as u16);
        assert_eq!(
            plan.addr[8..24],
            "::ffff:127.0.0.1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(
            parse_ip_from_sockaddr(&plan.addr),
            Some("127.0.0.1".parse().unwrap())
        );
        assert_eq!(parse_port_from_sockaddr(&plan.addr), Some(3128));
        assert!(plan.record_orig_dest);
    }

    #[test]
    fn plan_v6_proxy_on_v4_destination_fails_closed() {
        let a = v4_sockaddr([93, 184, 216, 34], 80);
        let proxy: std::net::SocketAddr = "[::1]:3128".parse().unwrap();
        assert_eq!(
            plan_connect_target(&a, Some(proxy), None).map(|p| p.addr),
            Err(libc::EAFNOSUPPORT)
        );
    }

    #[test]
    fn plan_proxy_on_v6_socket_with_mapped_v4_destination_keeps_v6_family() {
        // A dual-stack v6 socket connecting to ::ffff:a.b.c.d must be
        // redirected with an AF_INET6 sockaddr (family follows the socket,
        // not the canonicalized destination IP).
        let mut a = v6_sockaddr(80);
        let mapped: std::net::Ipv6Addr = "::ffff:93.184.216.34".parse().unwrap();
        a[8..24].copy_from_slice(&mapped.octets());
        let proxy: std::net::SocketAddr = "127.0.0.1:3128".parse().unwrap();
        let plan = plan_connect_target(&a, Some(proxy), None).unwrap();
        let family = u16::from_ne_bytes([plan.addr[0], plan.addr[1]]);
        assert_eq!(family, libc::AF_INET6 as u16);
        assert_eq!(parse_port_from_sockaddr(&plan.addr), Some(3128));
        assert!(plan.record_orig_dest);
    }

    #[test]
    fn plan_remap_does_not_apply_to_redirect() {
        let a = v4_sockaddr([127, 0, 0, 1], 8080);
        let proxy: std::net::SocketAddr = "127.0.0.1:3128".parse().unwrap();
        let plan = plan_connect_target(&a, Some(proxy), Some(41234)).unwrap();
        assert_eq!(parse_port_from_sockaddr(&plan.addr), Some(3128));
        assert!(plan.record_orig_dest);
    }
}
