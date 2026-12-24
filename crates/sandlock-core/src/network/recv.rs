// Datagram receive handler (recvfrom / recvmsg) for port remap. A datagram
// sent from a remapped socket carries the real port as its source, and
// resolvers drop a reply whose source is not the address they queried. The
// kernel writes the source address after the syscall is past seccomp, so the
// receive runs here and the child is handed the virtual port.

use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use crate::seccomp::ctx::SupervisorCtx;
use crate::seccomp::notif::{read_child_mem, write_child_mem, NotifAction};
use crate::seccomp::state::NetworkState;
use crate::sys::structs::SeccompNotif;

use super::materialize::{
    parse_ip_from_sockaddr, parse_port_from_sockaddr, set_port_in_sockaddr, ChildMsghdr,
    MAX_CONTROL_BUF, MSGHDR_CONTROLLEN, MSGHDR_FLAGS, MSGHDR_NAMELEN,
};
use super::send_engine::wants_blocking;
use super::{query_socket_protocol, Protocol};

/// No UDP datagram is larger.
const MAX_DATAGRAM: usize = 1 << 16;

/// Where the results of one receive go in the child. A recvfrom is a recvmsg
/// with one buffer, no control space and a separate length word.
struct Target {
    buffers: Vec<(u64, usize)>,
    name_ptr: u64,
    name_cap: usize,
    control_ptr: u64,
    control_cap: usize,
    lengths: Lengths,
}

enum Lengths {
    Recvfrom { addrlen_ptr: u64 },
    Recvmsg { msghdr_ptr: u64 },
}

/// One received datagram, owned by the supervisor.
struct Datagram {
    ret: usize,
    data: Vec<u8>,
    name: Vec<u8>,
    control: Vec<u8>,
    flags: i32,
}

pub(crate) async fn handle_recv(
    notif: &SeccompNotif,
    ctx: &Arc<SupervisorCtx>,
    notif_fd: RawFd,
) -> NotifAction {
    {
        let mut network = ctx.network.lock().await;
        network.port_map.drop_closed_sockets();
        if !network.port_map.has_remaps(Protocol::Udp) {
            return NotifAction::Continue;
        }
    }
    let (target, flags) = match decode(notif, notif_fd) {
        // The error queue never waits and holds no datagram of a peer.
        Ok(Some((_, flags))) if flags & libc::MSG_ERRQUEUE != 0 => return NotifAction::Continue,
        Ok(Some(decoded)) => decoded,
        Ok(None) => return NotifAction::Continue,
        Err(errno) => return NotifAction::Errno(errno),
    };
    // Whatever is wrong with the fd, the kernel reports it best.
    let Ok(socket) = crate::seccomp::notif::dup_fd_from_pid(notif.pid, notif.data.args[0] as i32)
    else {
        return NotifAction::Continue;
    };
    if query_socket_protocol(socket.as_raw_fd()) != Some(Protocol::Udp) {
        return NotifAction::Continue;
    }

    match receive(&socket, &target, flags) {
        // Only the kernel can wait for the child and still honor its signals
        // and SO_RCVTIMEO, so a receive that has to wait keeps the real port.
        Err(libc::EAGAIN) if wants_blocking(socket.as_raw_fd(), flags) => NotifAction::Continue,
        Ok(mut datagram) => {
            let mut network = ctx.network.lock().await;
            network.port_map.drop_closed_sockets();
            virtualize_source(&mut datagram.name, &network);
            match write_back(&datagram, &target, notif, notif_fd) {
                Ok(()) => NotifAction::ReturnValue(datagram.ret as i64),
                Err(errno) => NotifAction::Errno(errno),
            }
        }
        Err(errno) => NotifAction::Errno(errno),
    }
}

/// `None` when the caller does not ask for the source address: the kernel
/// can run that receive itself.
fn decode(notif: &SeccompNotif, notif_fd: RawFd) -> Result<Option<(Target, i32)>, i32> {
    let args = &notif.data.args;
    if notif.data.nr as i64 == libc::SYS_recvfrom {
        let (name_ptr, addrlen_ptr) = (args[4], args[5]);
        if name_ptr == 0 || addrlen_ptr == 0 {
            return Ok(None);
        }
        let name_cap = read_child_mem(notif_fd, notif.id, notif.pid, addrlen_ptr, 4)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes)
            .ok_or(libc::EFAULT)?;
        let target = Target {
            buffers: vec![(args[1], args[2] as usize)],
            name_ptr,
            name_cap: name_cap as usize,
            control_ptr: 0,
            control_cap: 0,
            lengths: Lengths::Recvfrom { addrlen_ptr },
        };
        return Ok(Some((target, args[3] as i32)));
    }

    let msghdr_ptr = args[1];
    let hdr = ChildMsghdr::read(notif, notif_fd, msghdr_ptr)?;
    if hdr.connected() {
        return Ok(None);
    }
    let target = Target {
        buffers: hdr.iovecs(notif, notif_fd)?,
        name_ptr: hdr.name_ptr,
        name_cap: hdr.namelen as usize,
        control_ptr: hdr.control_ptr,
        control_cap: (hdr.controllen as usize).min(MAX_CONTROL_BUF),
        lengths: Lengths::Recvmsg { msghdr_ptr },
    };
    Ok(Some((target, args[2] as i32)))
}

/// One non-blocking `recvmsg` into supervisor buffers sized like the child's.
fn receive(socket: &OwnedFd, target: &Target, flags: i32) -> Result<Datagram, i32> {
    let wanted: usize = target
        .buffers
        .iter()
        .fold(0, |sum, &(_, len)| sum.saturating_add(len));
    let mut data = vec![0u8; wanted.min(MAX_DATAGRAM)];
    let mut control = vec![0u8; target.control_cap];
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !control.is_empty() {
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
    }
    let ret = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, flags | libc::MSG_DONTWAIT) };
    if ret < 0 {
        return Err(unsafe { *libc::__errno_location() });
    }
    control.truncate(msg.msg_controllen as usize);
    let name_len = (msg.msg_namelen as usize).min(std::mem::size_of::<libc::sockaddr_storage>());
    let name =
        unsafe { std::slice::from_raw_parts(&name as *const _ as *const u8, name_len) }.to_vec();
    Ok(Datagram {
        ret: ret as usize,
        data,
        name,
        control,
        flags: msg.msg_flags,
    })
}

/// Put the virtual port back into a source address that names a remapped
/// bind of this sandbox. Only this sandbox's sockets hold those real ports on
/// loopback; elsewhere the same number is somebody else's port.
fn virtualize_source(name: &mut [u8], network: &NetworkState) {
    let loopback = parse_ip_from_sockaddr(name).is_some_and(|ip| ip.is_loopback());
    let virtual_port = parse_port_from_sockaddr(name)
        .filter(|_| loopback)
        .and_then(|real| network.port_map.get_virtual(Protocol::Udp, real));
    if let Some(port) = virtual_port {
        set_port_in_sockaddr(name, port);
    }
}

fn write_back(
    datagram: &Datagram,
    target: &Target,
    notif: &SeccompNotif,
    notif_fd: RawFd,
) -> Result<(), i32> {
    let write = |addr: u64, bytes: &[u8]| {
        if bytes.is_empty() {
            return Ok(());
        }
        write_child_mem(notif_fd, notif.id, notif.pid, addr, bytes).map_err(|_| libc::EFAULT)
    };

    // MSG_TRUNC reports the datagram's full length, which can exceed the buffers.
    let mut rest = &datagram.data[..datagram.ret.min(datagram.data.len())];
    for &(base, len) in &target.buffers {
        let (chunk, tail) = rest.split_at(len.min(rest.len()));
        write(base, chunk)?;
        rest = tail;
    }
    write(
        target.name_ptr,
        &datagram.name[..datagram.name.len().min(target.name_cap)],
    )?;
    let name_len = (datagram.name.len() as u32).to_ne_bytes();
    match target.lengths {
        Lengths::Recvfrom { addrlen_ptr } => write(addrlen_ptr, &name_len),
        Lengths::Recvmsg { msghdr_ptr } => {
            write(target.control_ptr, &datagram.control)?;
            write(msghdr_ptr + MSGHDR_NAMELEN as u64, &name_len)?;
            write(
                msghdr_ptr + MSGHDR_CONTROLLEN as u64,
                &(datagram.control.len() as u64).to_ne_bytes(),
            )?;
            write(
                msghdr_ptr + MSGHDR_FLAGS as u64,
                &datagram.flags.to_ne_bytes(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn target(buffers: &[usize]) -> Target {
        Target {
            buffers: buffers.iter().map(|&len| (0, len)).collect(),
            name_ptr: 0,
            name_cap: 0,
            control_ptr: 0,
            control_cap: 0,
            lengths: Lengths::Recvfrom { addrlen_ptr: 0 },
        }
    }

    fn remapped(real: u16, virtual_port: u16) -> NetworkState {
        let mut network = NetworkState::new();
        network
            .port_map
            .record_bind(Protocol::Udp, virtual_port, real);
        network
    }

    fn pair() -> (OwnedFd, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        (receiver.into(), sender)
    }

    #[test]
    fn receive_reports_the_source_and_never_blocks() {
        let (receiver, sender) = pair();
        assert_eq!(
            receive(&receiver, &target(&[8, 8]), 0).err(),
            Some(libc::EAGAIN)
        );
        sender.send(b"hello").unwrap();
        let datagram = receive(&receiver, &target(&[8, 8]), 0).unwrap();
        assert_eq!(&datagram.data[..datagram.ret], b"hello");
        assert_eq!(
            parse_port_from_sockaddr(&datagram.name),
            Some(sender.local_addr().unwrap().port())
        );
    }

    #[test]
    fn receive_truncates_to_the_callers_buffers() {
        let (receiver, sender) = pair();
        sender.send(b"hello").unwrap();
        let datagram = receive(&receiver, &target(&[2]), libc::MSG_TRUNC).unwrap();
        assert_eq!(datagram.ret, 5);
        assert_eq!(datagram.data, b"he");
        assert_ne!(datagram.flags & libc::MSG_TRUNC, 0);
    }

    #[test]
    fn only_a_loopback_source_is_virtualized() {
        let network = remapped(40000, 53);
        let sockaddr = super::super::materialize::v4_sockaddr;

        let mut own = sockaddr([127, 0, 0, 1], 40000);
        virtualize_source(&mut own, &network);
        assert_eq!(parse_port_from_sockaddr(&own), Some(53));

        let mut remote = sockaddr([8, 8, 8, 8], 40000);
        virtualize_source(&mut remote, &network);
        assert_eq!(parse_port_from_sockaddr(&remote), Some(40000));

        let mut unmapped = sockaddr([127, 0, 0, 1], 40001);
        virtualize_source(&mut unmapped, &network);
        assert_eq!(parse_port_from_sockaddr(&unmapped), Some(40001));
    }
}
