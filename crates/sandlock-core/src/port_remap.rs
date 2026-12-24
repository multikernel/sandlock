// Port remapping for multi-sandbox isolation via seccomp notification.
//
// Intercepts bind and getsockname syscalls to track and remap TCP and UDP
// ports.
// When a sandbox binds to a port that conflicts with another sandbox,
// the supervisor can transparently remap it to an available port.
//
// Continue safety (issue #27):
//   - handle_bind performs the bind on-behalf via pidfd_getfd (kernel
//     object, not racy user-memory string) and returns ReturnValue/Errno.
//     No security decision returns Continue.
//   - handle_getsockname performs the getsockname on-behalf and writes
//     the translated sockaddr back to the child, so remapped real ports
//     never leak through the virtual interface.

use std::collections::{HashMap, HashSet};
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

/// Socket ids at or above this value are synthetic holders used when the
/// caller has no kernel socket, such as unit tests. They are not dropped by
/// scanning `/proc` for live socket inodes.
const SYNTHETIC_SOCKET: u64 = 1 << 63;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::network::materialize::{parse_port_from_sockaddr, set_port_in_sockaddr};
use crate::network::Protocol;
use crate::seccomp::notif::{read_child_mem, write_child_mem, NotifAction};
use crate::seccomp::state::NetworkState;
use crate::sys::structs::SeccompNotif;

// ============================================================
// PortMap — tracks virtual-to-real port mappings
// ============================================================

/// Virtual-to-real port mappings of a sandbox, per transport protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMappings {
    pub tcp: HashMap<u16, u16>,
    pub udp: HashMap<u16, u16>,
}

impl PortMappings {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

/// Ports held by one bound socket.
#[derive(Clone, Copy, Debug)]
struct Holder {
    virtual_port: u16,
    real_port: u16,
}

#[derive(Default)]
struct ProtocolPorts {
    virtual_to_real: HashMap<u16, u16>,
    real_to_virtual: HashMap<u16, u16>,
    /// Ports actually bound on the host by this sandbox.
    bound_ports: HashSet<u16>,
    /// Which socket currently holds which ports.
    holders: HashMap<u64, Holder>,
    next_synthetic: u64,
}

impl ProtocolPorts {
    /// Every bound port, identity binds included.
    fn all_bound(&self) -> HashMap<u16, u16> {
        self.bound_ports
            .iter()
            .map(|&p| (self.real_to_virtual.get(&p).copied().unwrap_or(p), p))
            .chain(self.virtual_to_real.iter().map(|(&v, &r)| (v, r)))
            .collect()
    }

    fn synthetic_socket(&mut self) -> u64 {
        let id = SYNTHETIC_SOCKET | self.next_synthetic;
        self.next_synthetic = self.next_synthetic.saturating_add(1);
        id
    }

    fn record(&mut self, socket: u64, virtual_port: u16, real_port: u16) {
        self.holders.insert(
            socket,
            Holder {
                virtual_port,
                real_port,
            },
        );
        self.rebuild();
        if virtual_port != real_port {
            self.virtual_to_real.insert(virtual_port, real_port);
        }
    }

    #[cfg(test)]
    fn release(&mut self, socket: u64) {
        if self.holders.remove(&socket).is_some() {
            self.rebuild();
        }
    }

    fn drop_closed(&mut self, live: &HashSet<u64>) {
        let before = self.holders.len();
        self.holders
            .retain(|socket, _| *socket >= SYNTHETIC_SOCKET || live.contains(socket));
        if self.holders.len() != before {
            self.rebuild();
        }
    }

    /// Rebuild the port tables from the sockets that still hold a bind.
    /// A reverse mapping stays as long as any live socket still owns that
    /// real port, so a second bind of the same virtual port cannot hide
    /// the first socket's real port.
    fn rebuild(&mut self) {
        self.bound_ports.clear();
        self.real_to_virtual.clear();
        let mut remapped = HashMap::new();
        for holder in self.holders.values() {
            self.bound_ports.insert(holder.real_port);
            if holder.virtual_port != holder.real_port {
                self.real_to_virtual
                    .insert(holder.real_port, holder.virtual_port);
                remapped
                    .entry(holder.virtual_port)
                    .or_insert(holder.real_port);
            }
        }
        self.virtual_to_real.retain(|virtual_port, real_port| {
            self.holders.values().any(|holder| {
                holder.virtual_port == *virtual_port
                    && holder.real_port == *real_port
                    && holder.virtual_port != holder.real_port
            })
        });
        for (virtual_port, real_port) in remapped {
            self.virtual_to_real
                .entry(virtual_port)
                .or_insert(real_port);
        }
    }
}

/// Tracks port bindings for a sandbox. TCP and UDP port spaces are
/// independent on the host, so each protocol has its own tables.
#[derive(Default)]
pub struct PortMap {
    tcp: ProtocolPorts,
    udp: ProtocolPorts,
    /// Invoked after each recorded bind with every bound port.
    #[allow(clippy::type_complexity)]
    pub on_bind: Option<Box<dyn Fn(&PortMappings) + Send + Sync>>,
}

impl PortMap {
    pub fn new() -> Self {
        Self::default()
    }

    fn ports(&self, protocol: Protocol) -> Option<&ProtocolPorts> {
        match protocol {
            Protocol::Tcp => Some(&self.tcp),
            Protocol::Udp => Some(&self.udp),
            Protocol::Icmp => None,
        }
    }

    fn ports_mut(&mut self, protocol: Protocol) -> Option<&mut ProtocolPorts> {
        match protocol {
            Protocol::Tcp => Some(&mut self.tcp),
            Protocol::Udp => Some(&mut self.udp),
            Protocol::Icmp => None,
        }
    }

    /// Record a port binding. If the port was remapped, records both directions.
    ///
    /// The bind is stored against a synthetic socket id, so a later bind of
    /// the same virtual port does not drop this mapping. Production binds
    /// should call [`Self::record_bind_socket`] with the socket inode.
    pub fn record_bind(&mut self, protocol: Protocol, virtual_port: u16, real_port: u16) {
        let socket = {
            let Some(ports) = self.ports_mut(protocol) else {
                return;
            };
            ports.synthetic_socket()
        };
        self.record_bind_socket(protocol, virtual_port, real_port, socket);
    }

    /// Record a bind owned by `socket`. Replacing that socket's previous
    /// ports drops a mapping only when no other live socket still holds it.
    pub fn record_bind_socket(
        &mut self,
        protocol: Protocol,
        virtual_port: u16,
        real_port: u16,
        socket: u64,
    ) {
        let Some(ports) = self.ports_mut(protocol) else {
            return;
        };
        ports.record(socket, virtual_port, real_port);
        self.notify_bind();
    }

    /// Drop every mapping whose socket is no longer open.
    pub fn drop_closed_sockets(&mut self) {
        let Some(live) = live_socket_inodes() else {
            return;
        };
        self.tcp.drop_closed(&live);
        self.udp.drop_closed(&live);
    }

    fn notify_bind(&self) {
        if let Some(ref cb) = self.on_bind {
            cb(&PortMappings {
                tcp: self.tcp.all_bound(),
                udp: self.udp.all_bound(),
            });
        }
    }

    /// Look up the real port for a virtual port.
    pub fn get_real(&self, protocol: Protocol, virtual_port: u16) -> Option<u16> {
        self.ports(protocol)?
            .virtual_to_real
            .get(&virtual_port)
            .copied()
    }

    /// Look up the virtual port for a real port.
    pub fn get_virtual(&self, protocol: Protocol, real_port: u16) -> Option<u16> {
        self.ports(protocol)?
            .real_to_virtual
            .get(&real_port)
            .copied()
    }

    /// Whether any bind of `protocol` landed on a port other than the one asked for.
    pub fn has_remaps(&self, protocol: Protocol) -> bool {
        self.ports(protocol)
            .is_some_and(|ports| !ports.real_to_virtual.is_empty())
    }

    /// The remapped ports, virtual to real.
    pub fn mappings(&self) -> PortMappings {
        PortMappings {
            tcp: self.tcp.virtual_to_real.clone(),
            udp: self.udp.virtual_to_real.clone(),
        }
    }

    /// The remapped ports of one protocol, real to virtual.
    pub fn real_to_virtual(&self, protocol: Protocol) -> HashMap<u16, u16> {
        self.ports(protocol)
            .map(|ports| ports.real_to_virtual.clone())
            .unwrap_or_default()
    }

    /// True when the sandbox has bound no port.
    pub fn is_empty(&self) -> bool {
        self.tcp.bound_ports.is_empty() && self.udp.bound_ports.is_empty()
    }

    #[cfg(test)]
    fn release_socket(&mut self, protocol: Protocol, socket: u64) {
        if let Some(ports) = self.ports_mut(protocol) {
            ports.release(socket);
        }
        self.notify_bind();
    }
}

/// Inode of the socket behind `fd`, used as the owner of a port bind.
fn socket_inode(fd: RawFd) -> Option<u64> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    Some(st.st_ino)
}

/// Socket inodes currently open on the host. `None` means `/proc` could not
/// be read, so callers should leave existing holders alone.
fn live_socket_inodes() -> Option<HashSet<u64>> {
    let procs = std::fs::read_dir("/proc").ok()?;
    let mut live = HashSet::new();
    for proc in procs.flatten() {
        let name = proc.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse().ok())
            else {
                continue;
            };
            live.insert(inode);
        }
    }
    Some(live)
}

// ============================================================
// handle_bind — intercept bind to track/remap ports
// ============================================================

/// Handle bind syscalls on behalf of the child process (TOCTOU-safe).
///
/// Performs bind() in the supervisor using a duplicated copy of the child's
/// socket fd (via pidfd_getfd). For AF_INET/AF_INET6 with a non-zero port:
///
///   1. Pick a first-attempt port: the cached real port if `port_map` has
///      one for this virtual port, else the virtual port itself.
///   2. Bind the child's socket to that port. On `EADDRINUSE`, retry with
///      port 0 so the kernel picks a fresh real port. The retry covers
///      both the first-time host conflict and the stale-cache case where
///      our previously-allocated real port was reclaimed by another
///      process after the prior socket was closed.
///   3. The successful bind is recorded against this socket. A later bind
///      of the same virtual port keeps the earlier socket's reverse
///      mapping until that socket is closed.
///
/// bind(sockfd, addr, addrlen): args[0]=fd, args[1]=addr_ptr, args[2]=addrlen
pub(crate) async fn handle_bind(
    notif: &SeccompNotif,
    network: &Arc<Mutex<NetworkState>>,
    notif_fd: RawFd,
) -> NotifAction {
    let sockfd = notif.data.args[0] as i32;
    let addr_ptr = notif.data.args[1];
    let addr_len = notif.data.args[2] as usize;

    if addr_ptr == 0 || addr_len < 4 {
        return NotifAction::Continue;
    }

    let mut bytes =
        match crate::network::read_sockaddr(notif_fd, notif.id, notif.pid, addr_ptr, addr_len) {
            Ok(b) => b,
            Err(e) => return NotifAction::Errno(e),
        };

    let dup_fd = match crate::seccomp::notif::dup_fd_from_pid(notif.pid, sockfd) {
        Ok(fd) => fd,
        Err(e) => return NotifAction::Errno(e.raw_os_error().unwrap_or(libc::EBADF)),
    };

    let protocol = crate::network::query_socket_protocol(dup_fd.as_raw_fd());

    // A UDP bind is an inbound grant that Landlock cannot express
    // (BIND_TCP is TCP-only). With no UDP rule the protocol is
    // send-time deny-all, and a bound socket would still be a
    // receive-only channel — so the bind is refused outright. Checked
    // before the port extraction so ephemeral (port 0) binds are
    // covered too.
    let (udp_deny_all, bind_allow_ports, bind_deny_ports) = {
        let ns = network.lock().await;
        let udp_deny_all = protocol == Some(crate::network::Protocol::Udp)
            && ns
                .effective_network_policy(notif.pid, crate::network::Protocol::Udp, None)
                .denies_everything();
        (
            udp_deny_all,
            ns.bind_allow_ports.clone(),
            ns.bind_deny_ports.clone(),
        )
    };
    if udp_deny_all {
        return NotifAction::Errno(libc::EACCES);
    }

    // Non-IP families: bind verbatim: there is no TCP port policy to apply.
    // A port of zero is still a meaningful requested TCP port and must pass
    // through both bind policy layers before the kernel selects an ephemeral
    // real port.
    let virtual_port = match parse_port_from_sockaddr(&bytes) {
        Some(p) => p,
        None => return bind_verbatim(&dup_fd, &bytes, addr_len),
    };

    // Bind allow/deny rules are TCP-only and are evaluated against the
    // virtual port before any port remapping. Deny is checked first so an
    // overlapping allow/deny pair cannot be widened by the allow layer.
    // The on-behalf `bind()` runs in the supervisor, outside the child's
    // Landlock domain, so these checks are the only allow enforcer here,
    // the allowlist (including the default deny-all) must not be skipped.
    if protocol == Some(crate::network::Protocol::Tcp) {
        if bind_deny_ports.contains(&virtual_port) {
            return NotifAction::Errno(libc::EACCES);
        }
        if bind_allow_ports
            .as_ref()
            .is_some_and(|allow| !allow.allows_port(virtual_port))
        {
            return NotifAction::Errno(libc::EACCES);
        }
    }

    // Ephemeral binds do not create a virtual-to-real mapping, but they still
    // pass the policy checks above. Neither does a ping socket, whose "port"
    // is an ICMP id.
    let protocol = match protocol {
        Some(p @ (Protocol::Tcp | Protocol::Udp)) if virtual_port != 0 => p,
        _ => return bind_verbatim(&dup_fd, &bytes, addr_len),
    };

    // Pick a first-attempt port: cached real port if known, else the
    // virtual port itself. The cached real port keeps repeat binds of
    // the same virtual port consistent across the sandbox; the virtual
    // port itself is the natural identity-bind target.
    let socket = socket_inode(dup_fd.as_raw_fd());
    let cached_real = {
        let mut ns = network.lock().await;
        ns.port_map.drop_closed_sockets();
        ns.port_map.get_real(protocol, virtual_port)
    };
    let attempt_port = cached_real.unwrap_or(virtual_port);
    set_port_in_sockaddr(&mut bytes, attempt_port);

    let ret = unsafe {
        libc::bind(
            dup_fd.as_raw_fd(),
            bytes.as_ptr() as *const libc::sockaddr,
            addr_len as libc::socklen_t,
        )
    };
    if ret == 0 {
        // Record this socket even when the cached mapping is unchanged.
        // A second bind of the same virtual port can share the real port,
        // and the reverse mapping must stay until every holder is gone.
        let mut ns = network.lock().await;
        match socket {
            Some(socket) => {
                ns.port_map
                    .record_bind_socket(protocol, virtual_port, attempt_port, socket)
            }
            None => ns
                .port_map
                .record_bind(protocol, virtual_port, attempt_port),
        }
        return NotifAction::ReturnValue(0);
    }
    let err = unsafe { *libc::__errno_location() };
    if err != libc::EADDRINUSE {
        return NotifAction::Errno(err);
    }

    // EADDRINUSE on the chosen real port. Two cases:
    //   - First-time bind: another process owns the virtual port on the
    //     host.
    //   - Cached bind: our previously-allocated real port was reclaimed
    //     while the sandbox's earlier socket was closed.
    // In both cases let the kernel pick a fresh real port via bind(0).
    set_port_in_sockaddr(&mut bytes, 0);
    let ret = unsafe {
        libc::bind(
            dup_fd.as_raw_fd(),
            bytes.as_ptr() as *const libc::sockaddr,
            addr_len as libc::socklen_t,
        )
    };
    if ret != 0 {
        return NotifAction::Errno(unsafe { *libc::__errno_location() });
    }
    let real_port = match query_local_port(&dup_fd) {
        Some(p) => p,
        None => return NotifAction::Errno(libc::EIO),
    };
    let mut ns = network.lock().await;
    match socket {
        Some(socket) => ns
            .port_map
            .record_bind_socket(protocol, virtual_port, real_port, socket),
        None => ns.port_map.record_bind(protocol, virtual_port, real_port),
    }
    NotifAction::ReturnValue(0)
}

/// Run `bind(2)` on a duplicated child fd, propagating success or errno.
fn bind_verbatim(fd: &OwnedFd, addr: &[u8], len: usize) -> NotifAction {
    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            addr.as_ptr() as *const libc::sockaddr,
            len as libc::socklen_t,
        )
    };
    if ret == 0 {
        NotifAction::ReturnValue(0)
    } else {
        NotifAction::Errno(unsafe { *libc::__errno_location() })
    }
}

/// Read the local port from a bound socket via `getsockname(2)`.
fn query_local_port(fd: &OwnedFd) -> Option<u16> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            &mut storage as *mut _ as *mut libc::sockaddr,
            &mut len,
        )
    };
    if ret != 0 {
        return None;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(&storage as *const _ as *const u8, len as usize) };
    parse_port_from_sockaddr(bytes)
}

// ============================================================
// handle_getsockname — translate real port back to virtual port
// ============================================================

/// Handle getsockname to translate real ports back to virtual ports.
///
/// Performs getsockname() in the supervisor using a duplicated copy of the
/// child's socket fd, rewrites the returned real port to the virtual port
/// when a mapping exists, and copies the result back to child memory.
///
/// getsockname(sockfd, addr, addrlen): args[0]=fd, args[1]=addr_ptr, args[2]=addrlen_ptr
pub(crate) async fn handle_getsockname(
    notif: &SeccompNotif,
    network: &Arc<Mutex<NetworkState>>,
    notif_fd: RawFd,
) -> NotifAction {
    let sockfd = notif.data.args[0] as i32;
    let addr_ptr = notif.data.args[1];
    let addrlen_ptr = notif.data.args[2];

    if addr_ptr == 0 || addrlen_ptr == 0 {
        return NotifAction::Errno(libc::EFAULT);
    }

    // Read the caller-provided buffer length.
    let addrlen_bytes = match read_child_mem(notif_fd, notif.id, notif.pid, addrlen_ptr, 4) {
        Ok(b) if b.len() >= 4 => b,
        _ => return NotifAction::Errno(libc::EFAULT),
    };
    let addr_len = u32::from_ne_bytes(addrlen_bytes[..4].try_into().unwrap()) as usize;

    let dup_fd = match crate::seccomp::notif::dup_fd_from_pid(notif.pid, sockfd) {
        Ok(fd) => fd,
        Err(e) => return NotifAction::Errno(e.raw_os_error().unwrap_or(libc::EBADF)),
    };

    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let storage_len = std::mem::size_of::<libc::sockaddr_storage>();
    let mut actual_len = addr_len.min(storage_len) as libc::socklen_t;
    let ret = unsafe {
        libc::getsockname(
            dup_fd.as_raw_fd(),
            &mut storage as *mut _ as *mut libc::sockaddr,
            &mut actual_len,
        )
    };
    if ret != 0 {
        return NotifAction::Errno(unsafe { *libc::__errno_location() });
    }

    let actual_len_usize = actual_len as usize;
    let to_write = addr_len.min(actual_len_usize).min(storage_len);
    let mut bytes = if to_write == 0 {
        Vec::new()
    } else {
        let storage_bytes =
            unsafe { std::slice::from_raw_parts(&storage as *const _ as *const u8, storage_len) };
        storage_bytes[..to_write].to_vec()
    };

    if let (Some(real_port), Some(protocol)) = (
        parse_port_from_sockaddr(&bytes),
        crate::network::query_socket_protocol(dup_fd.as_raw_fd()),
    ) {
        let mut ns = network.lock().await;
        ns.port_map.drop_closed_sockets();
        if let Some(virtual_port) = ns.port_map.get_virtual(protocol, real_port) {
            set_port_in_sockaddr(&mut bytes, virtual_port);
        }
    }

    if !bytes.is_empty()
        && write_child_mem(notif_fd, notif.id, notif.pid, addr_ptr, &bytes).is_err()
    {
        return NotifAction::Errno(libc::EFAULT);
    }

    let actual = (actual_len as u32).to_ne_bytes();
    if write_child_mem(notif_fd, notif.id, notif.pid, addrlen_ptr, &actual).is_err() {
        return NotifAction::Errno(libc::EFAULT);
    }

    NotifAction::ReturnValue(0)
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_port_map_identity() {
        let mut pm = PortMap::new();
        pm.record_bind(Protocol::Tcp, 8080, 8080);
        assert!(!pm.is_empty());
        assert_eq!(pm.get_real(Protocol::Tcp, 8080), None);
        assert_eq!(pm.get_virtual(Protocol::Tcp, 8080), None);
        assert!(pm.mappings().is_empty());
    }

    #[test]
    fn test_port_map_remap() {
        let mut pm = PortMap::new();
        pm.record_bind(Protocol::Tcp, 8080, 9090);
        assert_eq!(pm.get_real(Protocol::Tcp, 8080), Some(9090));
        assert_eq!(pm.get_virtual(Protocol::Tcp, 9090), Some(8080));
    }

    #[test]
    fn test_port_map_keeps_protocols_apart() {
        let mut pm = PortMap::new();
        pm.record_bind(Protocol::Tcp, 53, 40000);
        pm.record_bind(Protocol::Udp, 53, 40001);
        assert_eq!(pm.get_real(Protocol::Tcp, 53), Some(40000));
        assert_eq!(pm.get_real(Protocol::Udp, 53), Some(40001));
        assert_eq!(pm.get_virtual(Protocol::Udp, 40000), None);
        assert_eq!(
            pm.real_to_virtual(Protocol::Udp),
            HashMap::from([(40001, 53)])
        );
        let mappings = pm.mappings();
        assert_eq!(mappings.tcp, HashMap::from([(53, 40000)]));
        assert_eq!(mappings.udp, HashMap::from([(53, 40001)]));
    }

    #[test]
    fn test_port_map_ignores_ping_sockets() {
        let mut pm = PortMap::new();
        pm.record_bind(Protocol::Icmp, 7, 9);
        assert!(pm.is_empty());
        assert_eq!(pm.get_real(Protocol::Icmp, 7), None);
    }

    #[test]
    fn test_on_bind_reports_identity_and_remapped_ports() {
        let seen = Arc::new(std::sync::Mutex::new(PortMappings::default()));
        let sink = Arc::clone(&seen);
        let mut pm = PortMap::new();
        pm.on_bind = Some(Box::new(move |m| *sink.lock().unwrap() = m.clone()));
        pm.record_bind(Protocol::Tcp, 8080, 8080);
        pm.record_bind(Protocol::Udp, 53, 40001);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.tcp, HashMap::from([(8080, 8080)]));
        assert_eq!(seen.udp, HashMap::from([(53, 40001)]));
    }

    #[test]
    fn test_rebind_keeps_mapping_while_first_socket_is_open() {
        let mut pm = PortMap::new();
        pm.record_bind_socket(Protocol::Tcp, 8080, 40001, 11);
        pm.record_bind_socket(Protocol::Tcp, 8080, 40002, 12);
        assert_eq!(pm.get_real(Protocol::Tcp, 8080), Some(40002));
        assert_eq!(pm.get_virtual(Protocol::Tcp, 40001), Some(8080));
        assert_eq!(pm.get_virtual(Protocol::Tcp, 40002), Some(8080));
    }

    #[test]
    fn test_rebind_clears_mapping_after_socket_is_released() {
        let mut pm = PortMap::new();
        pm.record_bind_socket(Protocol::Tcp, 8080, 40001, 11);
        pm.release_socket(Protocol::Tcp, 11);
        pm.record_bind_socket(Protocol::Tcp, 8080, 40002, 12);
        assert_eq!(pm.get_real(Protocol::Tcp, 8080), Some(40002));
        assert_eq!(pm.get_virtual(Protocol::Tcp, 40002), Some(8080));
        assert_eq!(pm.get_virtual(Protocol::Tcp, 40001), None);

        pm.release_socket(Protocol::Tcp, 12);
        pm.record_bind_socket(Protocol::Tcp, 8080, 8080, 13);
        assert_eq!(pm.get_real(Protocol::Tcp, 8080), None);
        assert_eq!(pm.get_virtual(Protocol::Tcp, 40002), None);
    }
}
