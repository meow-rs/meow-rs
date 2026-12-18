//! Per-query addressing for wildcard Linux DNS sockets. The source of a
//! reply must match the local address *after* REDIRECT, or conntrack cannot
//! restore the original resolver address and port. Never set a shared socket
//! source: lookups for different local addresses can finish out of order.
use std::io;
use std::mem::{self, size_of, size_of_val};
use std::os::fd::AsRawFd;
use tokio::io::Interest;
use tokio::net::UdpSocket;

pub(super) struct Reply {
    peer: libc::sockaddr_storage,
    len: libc::socklen_t,
    local: Local,
}

enum Local {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

pub(super) fn enable(socket: &UdpSocket) -> io::Result<()> {
    let enable = |level, option| {
        let one: libc::c_int = 1;
        // SAFETY: the fd belongs to this live socket and the option is an int.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&one as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        if rc == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    // Dual-stack sockets can receive IPv4-mapped peers. Their replies use
    // the IPv4 output path and need IP_PKTINFO even on an AF_INET6 fd.
    enable(libc::IPPROTO_IP, libc::IP_PKTINFO)?;
    if socket.local_addr()?.is_ipv6() {
        enable(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)?;
    }
    Ok(())
}

pub(super) async fn recv(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Reply)> {
    socket
        .async_io(Interest::READABLE, || receive(socket, buf))
        .await
}

// cmsghdr::cmsg_len is usize on glibc but u32 on musl.
fn control_len(len: impl TryInto<usize>) -> usize {
    len.try_into().unwrap_or_default()
}

fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Reply)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // Aligned for cmsghdr, with room for both families on a dual-stack fd.
    let mut control = [0usize; 32];
    // SAFETY: zero is valid for the C message and address buffers. Their
    // backing storage and the exclusive payload slice live through recvmsg.
    unsafe {
        let mut peer: libc::sockaddr_storage = mem::zeroed();
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_name = (&mut peer as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || msg.msg_namelen as usize > size_of_val(&peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS datagram or packet info",
            ));
        }
        // Only read complete, kernel-generated packet info records. Treat
        // v4-mapped IPV6_PKTINFO as secondary to the IPv4 record.
        let mut local = None;
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let len = control_len((*c).cmsg_len);
            match ((*c).cmsg_level, (*c).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if len == libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) as usize =>
                {
                    let mut info = libc::CMSG_DATA(c)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    // Let routing choose the egress. An explicit IPv4 interface
                    // index can override the selected local source address.
                    info.ipi_ifindex = 0;
                    local = Some(Local::V4(info));
                    break;
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if len == libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) as usize =>
                {
                    let mut info = libc::CMSG_DATA(c)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    // Preserve the zone of a link-local address. Elsewhere
                    // routing policy still chooses the egress interface.
                    if !std::net::Ipv6Addr::from(info.ipi6_addr.s6_addr).is_unicast_link_local() {
                        info.ipi6_ifindex = 0;
                    }
                    local = Some(Local::V6(info));
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        let local = local
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing UDP packet info"))?;
        Ok((
            n as usize,
            Reply {
                peer,
                len: msg.msg_namelen,
                local,
            },
        ))
    }
}

impl Reply {
    pub(super) fn peer_ip(&self) -> Option<std::net::IpAddr> {
        match i32::from(self.peer.ss_family) {
            libc::AF_INET if (self.len as usize) >= size_of::<libc::sockaddr_in>() => {
                // SAFETY: `ss_family == AF_INET` and `len` covers `sockaddr_in`.
                let sin = unsafe {
                    (&self.peer as *const libc::sockaddr_storage)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned()
                };
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    sin.sin_addr.s_addr.to_ne_bytes(),
                )))
            }
            libc::AF_INET6 if (self.len as usize) >= size_of::<libc::sockaddr_in6>() => {
                // SAFETY: `ss_family == AF_INET6` and `len` covers `sockaddr_in6`.
                let sin6 = unsafe {
                    (&self.peer as *const libc::sockaddr_storage)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned()
                };
                Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    sin6.sin6_addr.s6_addr,
                )))
            }
            _ => None,
        }
    }

    pub(super) fn try_send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        socket.try_io(Interest::WRITABLE, || self.send_once(socket, bytes))
    }

    pub(super) async fn send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        socket
            .async_io(Interest::WRITABLE, || self.send_once(socket, bytes))
            .await
    }

    fn send_once(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let mut control = [0usize; 16];
        // SAFETY: storage is aligned and large enough for a single packet
        // info cmsg on Linux. sendmsg only reads the payload and peer and
        // retains no pointers to any of these buffers on return.
        unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_name = (&self.peer as *const libc::sockaddr_storage)
                .cast_mut()
                .cast();
            msg.msg_namelen = self.len;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            let c = control.as_mut_ptr().cast::<libc::cmsghdr>();
            let size = match &self.local {
                Local::V4(info) => {
                    (*c).cmsg_level = libc::IPPROTO_IP;
                    (*c).cmsg_type = libc::IP_PKTINFO;
                    libc::CMSG_DATA(c)
                        .cast::<libc::in_pktinfo>()
                        .write_unaligned(*info);
                    size_of_val(info)
                }
                Local::V6(info) => {
                    (*c).cmsg_level = libc::IPPROTO_IPV6;
                    (*c).cmsg_type = libc::IPV6_PKTINFO;
                    libc::CMSG_DATA(c)
                        .cast::<libc::in6_pktinfo>()
                        .write_unaligned(*info);
                    size_of_val(info)
                }
            };
            (*c).cmsg_len = libc::CMSG_LEN(size as _) as _;
            msg.msg_controllen = libc::CMSG_SPACE(size as _) as _;
            let n = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT);
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }
}
