//! Kernel-confirmed Linux TUN address creation.
//!
//! `netconfig-rs` sends address changes without requesting or reading the
//! kernel acknowledgement. Creation here is explicit and exclusive, but its
//! result is used only for startup evidence: rtnetlink cannot later prove
//! creator or object continuity, so this module deliberately has no
//! delete-on-drop ownership machine.

use std::io;

use ipnet::IpNet;
use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

const ADD_ADDRESS_FLAGS: u16 = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

/// Real-device tests can make every exclusive-create reply path for one
/// address fail with ENOBUFS. The kernel mutation itself has already been
/// sent, reproducing the ACK-loss state which must fail startup without
/// claiming ownership of the visible object.
#[cfg(test)]
static INJECT_RECV_FAILURE_NETWORK: std::sync::Mutex<Option<IpNet>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(super) fn inject_recv_failure_on_create_for_test(network: IpNet) {
    *INJECT_RECV_FAILURE_NETWORK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(network);
}

#[cfg(test)]
pub(super) fn clear_recv_failure_injection_for_test() {
    *INJECT_RECV_FAILURE_NETWORK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

#[cfg(test)]
fn injected_recv_failure_for_test(payload: &RouteNetlinkMessage) -> bool {
    let RouteNetlinkMessage::NewAddress(message) = payload else {
        return false;
    };
    let Some(entry) = address_entry(message.clone()) else {
        return false;
    };
    INJECT_RECV_FAILURE_NETWORK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some_and(|network| network == entry.network)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LinkInfo {
    pub(super) flags: LinkFlags,
    pub(super) mtu: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AddressEntry {
    pub(super) network: IpNet,
}

#[derive(Debug)]
pub(super) enum AddressAddOutcome {
    Created,
    AlreadyPresent,
    /// The request reached the socket, but the reply path failed before the
    /// kernel either acknowledged or rejected the mutation. Presence of the
    /// address afterward cannot identify its creator, so callers must fail
    /// closed rather than recording the object as meow-owned.
    CommitUnknown(io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestFailureKind {
    /// The request never reached the kernel, so no mutation can exist.
    BeforeSend,
    /// The kernel returned an explicit nonzero nlmsgerr result: the mutation
    /// was rejected and no post-send reconciliation may claim it.
    Rejected,
    /// The request was sent, but the receipt path itself failed before a
    /// definitive acknowledgement or rejection arrived.
    UnknownCommit,
}

#[derive(Debug)]
struct RequestFailure {
    error: io::Error,
    kind: RequestFailureKind,
}

impl RequestFailure {
    fn before_send(error: io::Error) -> Self {
        Self {
            error,
            kind: RequestFailureKind::BeforeSend,
        }
    }

    fn rejected(error: io::Error) -> Self {
        Self {
            error,
            kind: RequestFailureKind::Rejected,
        }
    }

    fn unknown_commit(error: io::Error) -> Self {
        Self {
            error,
            kind: RequestFailureKind::UnknownCommit,
        }
    }
}

fn classify_add_failure(failure: RequestFailure) -> io::Result<AddressAddOutcome> {
    match failure.kind {
        RequestFailureKind::Rejected if failure.error.raw_os_error() == Some(libc::EEXIST) => {
            Ok(AddressAddOutcome::AlreadyPresent)
        }
        RequestFailureKind::Rejected | RequestFailureKind::BeforeSend => Err(failure.error),
        RequestFailureKind::UnknownCommit => Ok(AddressAddOutcome::CommitUnknown(failure.error)),
    }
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
            Ok(_) => match self.address_entry(if_index, network)? {
                Some(_) => Ok(AddressAddOutcome::Created),
                None => Err(io::Error::other(format!(
                    "kernel acknowledged TUN address {network} but it is absent from the confirmation dump"
                ))),
            },
            Err(error) => classify_add_failure(error),
        }
    }

    /// Read the current flags and MTU of exactly this interface index. A
    /// single-ifindex RTM_GETLINK avoids treating an interrupted or failed
    /// whole-table dump as successful evidence.
    pub(super) fn link_info(&mut self, if_index: u32) -> io::Result<LinkInfo> {
        let mut query = LinkMessage::default();
        query.header.index = if_index;
        let replies = self
            .request(RouteNetlinkMessage::GetLink(query), NLM_F_ACK)
            .map_err(|failure| failure.error)?;
        replies
            .into_iter()
            .find_map(|message| match message {
                RouteNetlinkMessage::NewLink(link) if link.header.index == if_index => {
                    let mtu = link
                        .attributes
                        .iter()
                        .find_map(|attribute| match attribute {
                            LinkAttribute::Mtu(mtu) => Some(*mtu),
                            _ => None,
                        });
                    Some(LinkInfo {
                        flags: link.header.flags,
                        mtu,
                    })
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

    /// Enumerate addresses by ifindex through rtnetlink rather than
    /// `getifaddrs`. IPv4 aliases can carry an `IFA_LABEL` that is not the
    /// interface name; the kernel message's ifindex is the only stable key.
    pub(super) fn addresses(&mut self, if_index: u32) -> io::Result<Vec<AddressEntry>> {
        let replies = self
            .request(
                RouteNetlinkMessage::GetAddress(AddressMessage::default()),
                NLM_F_DUMP,
            )
            .map_err(|failure| failure.error)?;
        Ok(replies
            .into_iter()
            .filter_map(|message| match message {
                RouteNetlinkMessage::NewAddress(address) if address.header.index == if_index => {
                    address_entry(address)
                }
                _ => None,
            })
            .collect())
    }

    pub(super) fn networks(&mut self, if_index: u32) -> io::Result<Vec<IpNet>> {
        Ok(self
            .addresses(if_index)?
            .into_iter()
            .map(|entry| entry.network)
            .collect())
    }

    pub(super) fn address_entry(
        &mut self,
        if_index: u32,
        network: IpNet,
    ) -> io::Result<Option<AddressEntry>> {
        Ok(self
            .addresses(if_index)?
            .into_iter()
            .find(|entry| entry.network == network))
    }

    /// Send one request and collect its reply. The kernel's `NLM_ERROR` reply
    /// is the operation result: a zero error is an acknowledgement, while a
    /// nonzero errno means the address change was rejected and therefore must
    /// never enter the ownership set. Receive-path errors are explicitly
    /// marked post-send because the kernel may already have committed the
    /// mutation before its ACK allocation failed.
    fn request(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> Result<Vec<RouteNetlinkMessage>, RequestFailure> {
        #[cfg(test)]
        let inject_recv_failure = injected_recv_failure_for_test(&payload);
        self.sequence += 1;
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
        packet.finalize();
        let mut buf = vec![0; packet.header.length as usize];
        packet.serialize(&mut buf);
        self.socket
            .send(&buf, 0)
            .map_err(RequestFailure::before_send)?;

        #[cfg(test)]
        if flags & NLM_F_CREATE != 0 && inject_recv_failure {
            return Err(RequestFailure::unknown_commit(
                io::Error::from_raw_os_error(libc::ENOBUFS),
            ));
        }

        let mut replies = Vec::new();
        let mut buf = vec![0; 64 * 1024];
        loop {
            let len = self
                .socket
                .recv(&mut &mut buf[..], 0)
                .map_err(RequestFailure::unknown_commit)?;
            let mut offset = 0;
            while offset < len {
                let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[offset..len])
                    .map_err(|error| {
                        RequestFailure::unknown_commit(io::Error::other(format!(
                            "netlink: {error}"
                        )))
                    })?;
                let msg_len = msg.header.length as usize;
                if msg_len == 0 {
                    break;
                }
                offset += (msg_len + 3) & !3;
                if msg.header.sequence_number != self.sequence {
                    continue;
                }
                match msg.payload {
                    NetlinkPayload::Done(done) => {
                        return match validate_dump_done(done.code, msg.header.flags) {
                            Ok(()) => Ok(replies),
                            Err(error) => Err(RequestFailure::unknown_commit(error)),
                        };
                    }
                    NetlinkPayload::Error(error) => {
                        return match error.code {
                            None => Ok(replies),
                            Some(_) => Err(RequestFailure::rejected(error.to_io())),
                        };
                    }
                    NetlinkPayload::InnerMessage(message) => replies.push(message),
                    NetlinkPayload::Overrun(_) => {
                        return Err(RequestFailure::unknown_commit(io::Error::new(
                            io::ErrorKind::OutOfMemory,
                            "netlink socket overran its receive queue",
                        )));
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Validate the terminal status of a netlink dump. `NLMSG_DONE` is not
/// inherently success: modern kernels can carry an error code, and a dump
/// interrupted by concurrent table mutation sets NLM_F_DUMP_INTR. Either
/// shape is evidence failure, never an empty or partial enumeration.
fn validate_dump_done(code: i32, flags: u16) -> io::Result<()> {
    if code != 0 {
        return Err(io::Error::from_raw_os_error(
            code.checked_abs().unwrap_or(libc::EIO),
        ));
    }
    if flags & NLM_F_DUMP_INTR != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "netlink dump was interrupted while it was enumerated",
        ));
    }
    Ok(())
}

fn address_entry(message: AddressMessage) -> Option<AddressEntry> {
    let mut address = None;
    let mut local = None;
    for attribute in message.attributes {
        match attribute {
            AddressAttribute::Address(value) => address = Some(value),
            AddressAttribute::Local(value) => local = Some(value),
            _ => {}
        }
    }
    let ip = if message.header.family == AddressFamily::Inet {
        local.or(address)?
    } else {
        address.or(local)?
    };
    Some(AddressEntry {
        network: IpNet::new(ip, message.header.prefix_len).ok()?,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Ownership of a mutation result starts with an exclusive create and a
    /// kernel acknowledgement. The result is startup evidence only; no later
    /// deletion is built on it because rtnetlink cannot prove object continuity.
    #[test]
    fn exclusive_create_requests_an_acknowledgement() {
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_ACK, 0);
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_CREATE, 0);
        assert_ne!(ADD_ADDRESS_FLAGS & NLM_F_EXCL, 0);
    }

    #[test]
    fn explicit_netlink_rejection_is_not_an_unknown_commit() {
        let rejected = classify_add_failure(RequestFailure::rejected(
            io::Error::from_raw_os_error(libc::EPERM),
        ));
        assert!(
            matches!(rejected, Err(error) if error.raw_os_error() == Some(libc::EPERM)),
            "a nonzero nlmsgerr receipt is the kernel's definite rejection, not a missing receipt"
        );

        let exists = classify_add_failure(RequestFailure::rejected(io::Error::from_raw_os_error(
            libc::EEXIST,
        )))
        .unwrap();
        assert!(matches!(exists, AddressAddOutcome::AlreadyPresent));
    }

    #[test]
    fn only_receipt_loss_is_an_unknown_commit() {
        let unknown = classify_add_failure(RequestFailure::unknown_commit(
            io::Error::from_raw_os_error(libc::ENOBUFS),
        ))
        .unwrap();
        assert!(matches!(unknown, AddressAddOutcome::CommitUnknown(_)));

        let before_send = classify_add_failure(RequestFailure::before_send(
            io::Error::from_raw_os_error(libc::ENETDOWN),
        ));
        assert!(
            matches!(before_send, Err(error) if error.raw_os_error() == Some(libc::ENETDOWN)),
            "a send failure cannot have committed an address mutation"
        );
    }

    #[test]
    fn dump_done_status_and_interruption_are_evidence_failures() {
        assert!(validate_dump_done(0, 0).is_ok());
        assert_eq!(
            validate_dump_done(-libc::EINTR, 0)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINTR)
        );
        assert_eq!(
            validate_dump_done(libc::EIO, 0).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        assert_eq!(
            validate_dump_done(0, NLM_F_DUMP_INTR).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }
}
