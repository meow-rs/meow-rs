//! Kernel-confirmed Linux TUN address ownership.
//!
//! `netconfig-rs` sends address changes without requesting or reading the
//! kernel acknowledgement. The guard cannot build ownership on that fire and
//! forget operation: an exclusive create is the evidence that a particular
//! address object was created by this process, and only that exact set may be
//! retired later.

use std::io;

use ipnet::IpNet;
use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL,
    NLM_F_REQUEST,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{LinkFlags, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use tracing::warn;

const ADD_ADDRESS_FLAGS: u16 = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AddressAddOutcome {
    Created,
    AlreadyPresent,
}

pub(super) struct AddressSocket {
    socket: Socket,
    sequence: u32,
}

impl AddressSocket {
    pub(super) fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            sequence: 0,
        })
    }

    pub(super) fn add_address_exclusive(
        &mut self,
        if_index: u32,
        network: IpNet,
    ) -> io::Result<AddressAddOutcome> {
        let result = self.request(
            RouteNetlinkMessage::NewAddress(address_message(if_index, network)),
            ADD_ADDRESS_FLAGS,
        );
        match result {
            Ok(_) => Ok(AddressAddOutcome::Created),
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                Ok(AddressAddOutcome::AlreadyPresent)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn remove_address(&mut self, if_index: u32, network: IpNet) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::DelAddress(address_message(if_index, network)),
            NLM_F_ACK,
        )
        .map(|_| ())
    }

    /// Read the current flags of exactly this interface index. This evidence
    /// is gathered before the first mutation; an enumeration failure must
    /// abort configuration before the kernel state is changed.
    pub(super) fn link_flags(&mut self, if_index: u32) -> io::Result<LinkFlags> {
        self.request(
            RouteNetlinkMessage::GetLink(LinkMessage::default()),
            NLM_F_DUMP,
        )?
        .into_iter()
        .find_map(|message| match message {
            RouteNetlinkMessage::NewLink(link) if link.header.index == if_index => {
                Some(link.header.flags)
            }
            _ => None,
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface index {if_index} disappeared"),
            )
        })
    }

    /// Send one request and collect its reply. The kernel's `NLM_ERROR` reply
    /// is the operation result: a zero error is an acknowledgement, while a
    /// nonzero errno means the address change was rejected and therefore must
    /// never enter the ownership set.
    fn request(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        self.sequence += 1;
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
        packet.finalize();
        let mut buf = vec![0; packet.header.length as usize];
        packet.serialize(&mut buf);
        self.socket.send(&buf, 0)?;

        let mut replies = Vec::new();
        let mut buf = vec![0; 64 * 1024];
        loop {
            let len = self.socket.recv(&mut &mut buf[..], 0)?;
            let mut offset = 0;
            while offset < len {
                let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[offset..len])
                    .map_err(|error| io::Error::other(format!("netlink: {error}")))?;
                let msg_len = msg.header.length as usize;
                if msg_len == 0 {
                    break;
                }
                offset += (msg_len + 3) & !3;
                if msg.header.sequence_number != self.sequence {
                    continue;
                }
                match msg.payload {
                    NetlinkPayload::Done(_) => return Ok(replies),
                    NetlinkPayload::Error(error) => {
                        return match error.code {
                            None => Ok(replies),
                            Some(_) => Err(error.to_io()),
                        };
                    }
                    NetlinkPayload::InnerMessage(message) => replies.push(message),
                    _ => {}
                }
            }
        }
    }
}

fn address_message(if_index: u32, network: IpNet) -> AddressMessage {
    let mut message = AddressMessage::default();
    message.header.prefix_len = network.prefix_len();
    message.header.index = if_index;
    let address = network.addr();
    message.header.family = if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };

    if let std::net::IpAddr::V6(address) = address {
        if address.is_multicast() {
            message
                .attributes
                .push(AddressAttribute::Multicast(address));
            return message;
        }
    }

    message.attributes.push(AddressAttribute::Address(address));
    if let IpNet::V4(network_v4) = network {
        message.attributes.push(AddressAttribute::Local(address));
        message
            .attributes
            .push(AddressAttribute::Broadcast(network_v4.broadcast()));
    }
    message
}

/// RAII owner for exactly the addresses whose exclusive creation the kernel
/// acknowledged. It is constructed before the first addition so every error
/// and cancellation path after that point retires confirmed meow-owned state.
pub(super) struct TunAddressOwnership {
    if_index: u32,
    owned_networks: Vec<IpNet>,
    retire_on_drop: bool,
}

impl TunAddressOwnership {
    pub(super) fn new(if_index: u32) -> Self {
        Self {
            if_index,
            owned_networks: Vec::new(),
            retire_on_drop: true,
        }
    }

    /// Unit tests need to exercise the recording algebra without making the
    /// process emit a real RTM_DELADDR for an interface index it invented.
    #[cfg(test)]
    fn new_recording_only_for_test(if_index: u32) -> Self {
        Self {
            if_index,
            owned_networks: Vec::new(),
            retire_on_drop: false,
        }
    }

    pub(super) fn record_created(&mut self, network: IpNet) {
        if !self.owned_networks.contains(&network) {
            self.owned_networks.push(network);
        }
    }

    #[cfg(test)]
    pub(super) fn owned_networks(&self) -> &[IpNet] {
        &self.owned_networks
    }
}

impl Drop for TunAddressOwnership {
    fn drop(&mut self) {
        if self.owned_networks.is_empty() || !self.retire_on_drop {
            return;
        }
        let mut socket = match AddressSocket::new() {
            Ok(socket) => socket,
            Err(error) => {
                warn!(
                    "tun: unable to open netlink socket while retiring device addresses: {error}"
                );
                return;
            }
        };
        for network in self.owned_networks.drain(..) {
            if let Err(error) = socket.remove_address(self.if_index, network) {
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::EADDRNOTAVAIL | libc::ESRCH)
                ) {
                    warn!(
                        "tun: failed to retire meow-owned address {network} on ifindex {}: {error}",
                        self.if_index
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ownership must come from the kernel's exclusive-create result. The
    /// netconfig-rs legacy request used dump flags and never read the reply,
    /// making every externally supplied address indistinguishable from one
    /// meow created.
    #[test]
    fn exclusive_create_requests_an_acknowledgement() {
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_ACK, 0);
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_CREATE, 0);
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_EXCL, 0);
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_DUMP, NLM_F_DUMP);
    }

    #[test]
    fn ownership_records_only_confirmed_creates() {
        let network: IpNet = "198.18.0.1/30".parse().unwrap();
        let mut ownership = TunAddressOwnership::new_recording_only_for_test(42);
        assert!(!ownership.retire_on_drop);
        assert!(ownership.owned_networks().is_empty());
        ownership.record_created(network);
        ownership.record_created(network);
        assert_eq!(ownership.owned_networks(), &[network]);
    }
}
