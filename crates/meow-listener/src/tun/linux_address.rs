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
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST,
};
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage, CacheInfo};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use tracing::warn;

const ADD_ADDRESS_FLAGS: u16 = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

/// Real-device tests can make every exclusive-create reply path for one
/// address fail with ENOBUFS. The kernel mutation itself has already been
/// sent, reproducing the ACK-loss state for which commit reconciliation exists.
#[cfg(test)]
static INJECT_RECV_FAILURE_NETWORK: std::sync::Mutex<Option<IpNet>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(super) fn inject_recv_failure_on_create_for_test(network: IpNet) {
    *INJECT_RECV_FAILURE_NETWORK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(network);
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
    /// IPv4 cascade identity uses the kernel's `ifa_address`, which is the
    /// peer/destination attribute on a point-to-point address rather than
    /// `IFA_LOCAL`. IPv6 has no separate local/peer split here.
    cascade_network: IpNet,
    cache_info: Option<CacheInfo>,
    flags: AddressFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OwnedAddress {
    network: IpNet,
    cache_info: Option<CacheInfo>,
}

impl From<AddressEntry> for OwnedAddress {
    fn from(entry: AddressEntry) -> Self {
        Self {
            network: entry.network,
            cache_info: entry.cache_info,
        }
    }
}

#[derive(Debug)]
pub(super) enum AddressAddOutcome {
    Created(AddressEntry),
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
            Ok(_) => match self.address_entry(if_index, network) {
                Ok(Some(entry)) => Ok(AddressAddOutcome::Created(entry)),
                Ok(None) => Err(io::Error::other(format!(
                    "kernel acknowledged TUN address {network} but it is absent from the confirmation dump"
                ))),
                Err(error) => Err(io::Error::other(format!(
                    "kernel acknowledged TUN address {network} but its confirmation dump failed: {error}"
                ))),
            },
            Err(error) => classify_add_failure(error),
        }
    }

    pub(super) fn remove_address(&mut self, if_index: u32, network: IpNet) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::DelAddress(address_message(if_index, network)),
            NLM_F_ACK,
        )
        .map(|_| ())
        .map_err(|failure| failure.error)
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
    let mut cache_info = None;
    let mut flags = AddressFlags::from_bits_retain(u32::from(message.header.flags.bits()));
    for attribute in message.attributes {
        match attribute {
            AddressAttribute::Address(value) => address = Some(value),
            AddressAttribute::Local(value) => local = Some(value),
            AddressAttribute::CacheInfo(value) => cache_info = Some(value),
            AddressAttribute::Flags(value) => flags = value,
            _ => {}
        }
    }
    let (ip, cascade_ip) = if message.header.family == AddressFamily::Inet {
        (local.or(address)?, address.or(local)?)
    } else {
        let ip = address.or(local)?;
        (ip, ip)
    };
    Some(AddressEntry {
        network: IpNet::new(ip, message.header.prefix_len).ok()?,
        cascade_network: IpNet::new(cascade_ip, message.header.prefix_len).ok()?,
        cache_info,
        flags,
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

/// RAII owner for exactly the addresses whose exclusive creation the kernel
/// acknowledged. It is constructed before the first addition so every error
/// and cancellation path after that point retires confirmed meow-owned state.
///
/// rtnetlink exposes no object generation and no compare-and-delete primitive,
/// so replacement safety cannot be absolute: the cacheinfo revalidation below
/// rejects ordinary delete/recreate replacements, while the tiny window after
/// that read is a documented Linux API lower bound rather than a claim of
/// mathematical closure.
pub(super) struct TunAddressOwnership {
    if_index: u32,
    owned_networks: Vec<OwnedAddress>,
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

    pub(super) fn record_created(&mut self, entry: AddressEntry) {
        if !self
            .owned_networks
            .iter()
            .any(|owned| owned.network == entry.network)
        {
            self.owned_networks.push(entry.into());
        }
    }

    #[cfg(test)]
    pub(super) fn owned_networks(&self) -> Vec<IpNet> {
        self.owned_networks
            .iter()
            .map(|owned| owned.network)
            .collect()
    }
}

fn same_ipv4_subnet(a: ipnet::Ipv4Net, b: ipnet::Ipv4Net) -> bool {
    a.prefix_len() == b.prefix_len() && a.network() == b.network()
}

fn entry_is_matching_object(entry: &AddressEntry, owned: &OwnedAddress) -> bool {
    entry.network == owned.network && entry.cache_info == owned.cache_info
}

fn retirement_has_ipv4_secondary_cascade(entries: &[AddressEntry], network: IpNet) -> bool {
    let IpNet::V4(primary) = network else {
        return false;
    };
    entries.iter().any(|entry| {
        entry.flags.contains(AddressFlags::Secondary)
            && match entry.cascade_network {
                IpNet::V4(secondary) => {
                    secondary.addr() != primary.addr() && same_ipv4_subnet(primary, secondary)
                }
                IpNet::V6(_) => false,
            }
    })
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
        let entries = match socket.addresses(self.if_index) {
            Ok(entries) => entries,
            Err(error) => {
                warn!(
                    "tun: unable to re-verify meow-owned addresses on ifindex {} before retirement: {error}; leaving them in place",
                    self.if_index
                );
                return;
            }
        };
        for owned in self.owned_networks.drain(..) {
            let Some(current) = entries
                .iter()
                .find(|entry| entry.network == owned.network)
                .copied()
            else {
                continue;
            };
            if !entry_is_matching_object(&current, &owned) {
                warn!(
                    "tun: not retiring address {} on ifindex {}: the current kernel object no longer matches the confirmed creation evidence",
                    owned.network, self.if_index
                );
                continue;
            }
            if retirement_has_ipv4_secondary_cascade(&entries, owned.network) {
                warn!(
                    "tun: leaving meow-created IPv4 address {} on ifindex {} in place: deleting its primary would cascade into operator secondary addresses",
                    owned.network, self.if_index
                );
                continue;
            }
            if let Err(error) = socket.remove_address(self.if_index, owned.network) {
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::EADDRNOTAVAIL | libc::ESRCH)
                ) {
                    warn!(
                        "tun: failed to retire meow-owned address {} on ifindex {}: {error}",
                        owned.network, self.if_index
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
        // NLM_F_EXCL numerically overlaps one of the GET-only NLM_F_DUMP
        // bits; rtnetlink interprets flag bits per message type, so the
        // meaningful contract here is ACK+CREATE+EXCL on RTM_NEWADDR.
    }

    fn entry(network: IpNet, cstamp: u32) -> AddressEntry {
        let mut cache_info = CacheInfo::default();
        cache_info.ifa_preferred = u32::MAX;
        cache_info.ifa_valid = u32::MAX;
        cache_info.cstamp = cstamp;
        cache_info.tstamp = cstamp;
        AddressEntry {
            network,
            cascade_network: network,
            cache_info: Some(cache_info),
            flags: AddressFlags::empty(),
        }
    }

    #[test]
    fn ownership_records_only_confirmed_creates() {
        let network: IpNet = "198.18.0.1/30".parse().unwrap();
        let mut ownership = TunAddressOwnership::new_recording_only_for_test(42);
        assert!(!ownership.retire_on_drop);
        assert!(ownership.owned_networks().is_empty());
        ownership.record_created(entry(network, 10));
        ownership.record_created(entry(network, 10));
        assert_eq!(ownership.owned_networks(), vec![network]);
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
    fn retirement_revalidation_rejects_recreated_object_evidence() {
        let network: IpNet = "198.18.0.1/30".parse().unwrap();
        let owned = OwnedAddress::from(entry(network, 10));
        assert!(!entry_is_matching_object(&entry(network, 11), &owned));
        assert!(entry_is_matching_object(&entry(network, 10), &owned));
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

    #[test]
    fn ipv4_secondary_cascade_is_part_of_the_delete_decision() {
        let primary: ipnet::Ipv4Net = "198.18.0.1/30".parse().unwrap();
        let mut secondary = entry("198.18.0.2/30".parse().unwrap(), 20);
        secondary.flags = AddressFlags::Secondary;
        assert!(retirement_has_ipv4_secondary_cascade(
            &[secondary],
            IpNet::V4(primary)
        ));
        assert!(!retirement_has_ipv4_secondary_cascade(
            &[],
            IpNet::V4(primary)
        ));
    }

    #[test]
    fn ipv4_point_to_point_cascade_uses_kernel_address_not_local() {
        let primary: ipnet::Ipv4Net = "198.18.0.1/30".parse().unwrap();
        let mut secondary = entry("192.0.2.10/30".parse().unwrap(), 20);
        secondary.cascade_network = "198.18.0.2/30".parse().unwrap();
        secondary.flags = AddressFlags::Secondary;
        assert!(
            retirement_has_ipv4_secondary_cascade(&[secondary], IpNet::V4(primary)),
            "devinet groups point-to-point secondaries by ifa_address; the distinct IFA_LOCAL subnet must not hide the cascade"
        );
    }
}
