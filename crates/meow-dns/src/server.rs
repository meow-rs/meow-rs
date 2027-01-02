use crate::resolver::{AddressLookupResult, HostsLookup, Resolver};
use crate::response_policy::ResponseAction;
use futures::FutureExt;
use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Weak};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, error, info, warn};

#[cfg(target_os = "linux")]
#[path = "udp_reply.rs"]
mod udp_reply;
#[cfg(not(target_os = "linux"))]
mod udp_reply {
    use std::{io, net::SocketAddr};
    use tokio::net::{TcpListener, UdpSocket};
    pub(super) struct RecvContext;
    pub(super) struct Reply(SocketAddr);

    pub(super) async fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        UdpSocket::bind(addr).await
    }

    pub(super) async fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        TcpListener::bind(addr).await
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "matches the fallible Linux udp_reply::enable signature"
    )]
    pub(super) fn enable(_socket: &UdpSocket) -> io::Result<RecvContext> {
        Ok(RecvContext)
    }

    pub(super) async fn recv(
        socket: &UdpSocket,
        _ctx: &RecvContext,
        buf: &mut [u8],
    ) -> io::Result<(usize, Reply)> {
        socket
            .recv_from(buf)
            .await
            .map(|(n, peer)| (n, Reply(peer)))
    }

    impl Reply {
        pub(super) fn try_send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
            socket.try_send_to(bytes, self.0)
        }

        pub(super) async fn send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
            socket.send_to(bytes, self.0).await
        }
    }
}

/// TTL stamped on regular (non-fake-IP) A/AAAA answers built by this server.
const DEFAULT_ANSWER_TTL_SECS: u32 = 60;

/// Hard bound on concurrent upstream-bound query tasks (issue #515).
/// Queries decidable from local state (hosts, fake-IP, fresh cache) are
/// answered inline and never consume a permit; beyond this cap additional
/// upstream-bound queries are dropped and counted — UDP semantics, the
/// client retries. Tests use a small cap so saturation is exercised
/// deterministically.
#[cfg(not(test))]
pub const MAX_IN_FLIGHT: usize = 512;
#[cfg(test)]
pub const MAX_IN_FLIGHT: usize = 8;

/// Bound idle/partial-frame connections separately from active DNS work.
#[cfg(not(test))]
const MAX_TCP_CONNECTIONS: usize = 128;
#[cfg(test)]
const MAX_TCP_CONNECTIONS: usize = 4;
const TCP_EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Minimal EDNS0 OPT pseudo-record (11 bytes) appended to responses when the
/// query carried one in the additional section.  Windows DNS Client (used by
/// `Resolve-DnsName` and `curl`) sends EDNS0 queries and may reject or time
/// out on responses that strip the OPT record.
///
/// Layout: root name (1) + OPT type 41 (2) + UDP size 512 (2) + TTL 0 (4) +
/// RDLENGTH 0 (2).
const OPT_RECORD: &[u8] = &[
    0x00, // NAME: root
    0x00, 0x29, // TYPE: OPT (41)
    0x02, 0x00, // CLASS: UDP payload size 512
    0x00, 0x00, 0x00, 0x00, // TTL: ext-rcode=0, version=0, DO=0
    0x00, 0x00, // RDLENGTH: 0
];

/// One published resolver generation: the resolver itself plus whether
/// the `dns:` section that produced it is enabled (issue #974). A
/// `type: dns` outbound reads `enabled` to answer SERVFAIL on a disabled
/// generation — `parse_dns` still builds a stub resolver there, and
/// serving it would leak a real upstream dial. Availability rides in the
/// same write as the resolver so a commit swaps both atomically.
pub struct ResolverGen {
    pub resolver: Arc<Resolver>,
    pub enabled: bool,
}

/// Shared resolver slot behind `RwLock<ResolverGen>` so a config reload
/// can swap the generation every live server reads per query — no socket
/// rebind, no in-flight query disruption (issue #514).
pub type ResolverSlot = Arc<parking_lot::RwLock<ResolverGen>>;

/// Build a fresh slot holding `resolver` as an enabled generation. Every
/// component that should observe resolver hot-swaps (DNS servers, the
/// built-in DIRECT adapter, the TUN loopback DNS) must share the *same*
/// slot — pass clones of the returned `Arc`, not freshly wrapped copies
/// of the resolver.
pub fn new_resolver_slot(resolver: Arc<Resolver>) -> ResolverSlot {
    new_resolver_slot_state(resolver, true)
}

/// [`new_resolver_slot`] with an explicit `enabled` verdict — `parse_dns`
/// uses it to mark the stub generation it still builds when `dns:` is
/// absent or disabled, so a `type: dns` leaf answers SERVFAIL instead of
/// dialling the stub's fallback upstream (issue #974).
pub fn new_resolver_slot_state(resolver: Arc<Resolver>, enabled: bool) -> ResolverSlot {
    Arc::new(parking_lot::RwLock::new(ResolverGen { resolver, enabled }))
}

/// The indirection a `type: dns` leaf resolves its live [`ResolverSlot`]
/// through (issue #974): provider-sourced nodes are parsed before the
/// DNS build installs a slot, and the objects persist across config
/// rebuilds, so the adapter binds the cell the build populates rather
/// than a slot alive at parse time. `None` inside — no resolver
/// installed yet — means the leaf serves SERVFAIL, never a real upstream.
pub type DnsOutboundCell = Arc<parking_lot::RwLock<Option<ResolverSlot>>>;

/// A fresh, empty [`DnsOutboundCell`] — the config layer populates it
/// with the tunnel's slot once a DNS build exists.
pub fn new_dns_outbound_cell() -> DnsOutboundCell {
    Arc::new(parking_lot::RwLock::new(None))
}

/// Outcome of [`DnsServer::try_answer_local`] — the synchronous probe the
/// receive loop runs before dispatching a query (issue #515).
#[derive(Debug)]
pub enum LocalAnswer {
    /// Fully answered from local state — send it per [`LocalResponse`].
    Answer(LocalResponse),
    /// Malformed or otherwise unanswerable — drop silently, exactly what
    /// [`DnsServer::handle_query`]'s error path does, but without spending
    /// an in-flight permit or a task spawn on guaranteed-failure packets.
    Drop,
    /// Needs the upstream pipeline (or a full `handle_query` pass) —
    /// dispatch a bounded task.
    Upstream,
}

/// A locally-decided answer: wire-ready bytes plus the deferred
/// answer-hook work (`dns.nftset`) that must complete before they are
/// sent. The hook can block on a netlink ack, so the caller runs `hook`
/// off the receive loop — `response` goes out only after it completes;
/// unrelated answers do not queue behind it.
#[derive(Debug)]
pub struct LocalResponse {
    /// The response to put on the wire.
    pub response: Vec<u8>,
    /// Deferred hook work; `None` whenever no hook is installed.
    pub hook: Option<crate::answer_hook::PendingHook>,
}

impl LocalResponse {
    /// An answer with no hook work — the overwhelmingly common shape.
    fn plain(response: Vec<u8>) -> Self {
        Self {
            response,
            hook: None,
        }
    }
}

/// A synthesized response-rule answer: the wire response plus, when it
/// carries an address record, the `(ip, ttl)` it emitted —
/// `try_answer_local` hands that to the `dns.nftset` answer hook. Error
/// replies report no emitted address.
struct RuleAnswer {
    response: Vec<u8>,
    emitted: Option<(IpAddr, u32)>,
}

/// Simple DNS server that handles queries by forwarding to our resolver.
pub struct DnsServer {
    resolver: ResolverSlot,
    listen_addr: SocketAddr,
}

impl DnsServer {
    pub fn new(resolver: Arc<Resolver>, listen_addr: SocketAddr) -> Self {
        Self {
            resolver: new_resolver_slot(resolver),
            listen_addr,
        }
    }

    /// The slot the bound server reads per query. Store the returned `Arc`
    /// and write the rebuilt resolver into it on config reload (issue #514).
    pub fn resolver_slot(&self) -> ResolverSlot {
        Arc::clone(&self.resolver)
    }

    /// Bind the listen socket eagerly and return a [`BoundDnsServer`] ready to
    /// [`BoundDnsServer::run`]. Splitting bind from serve lets embedders treat
    /// a bind failure (EADDRINUSE, missing address, sandbox denial) as a hard
    /// startup error instead of discovering it as a silently dead resolver:
    /// with the old `run()`-binds-internally shape, a caller that spawned
    /// `run()` fire-and-forget had no way to distinguish "listening" from
    /// "bind failed, every query will be dropped".
    pub async fn bind(&self) -> std::io::Result<BoundDnsServer> {
        // Windows reserves excluded port ranges per protocol (Hyper-V/WINNAT):
        // a port one protocol's allocator hands out can sit inside the
        // other's exclusion, and when the two ranges partition the ephemeral
        // space every same-direction retry fails identically — so :0
        // attempts alternate which protocol picks the port. A configured
        // port keeps its single fail-fast attempt; a bind failure on the
        // picking protocol always surfaces (the OS never hands out a port
        // it excludes for that protocol).
        const BIND_ATTEMPTS: u32 = 8;
        let mut last_err = None;
        for attempt in 0..BIND_ATTEMPTS {
            let pair = if attempt % 2 == 0 {
                let socket = Arc::new(udp_reply::bind_udp(self.listen_addr).await?);
                udp_reply::bind_tcp(socket.local_addr()?)
                    .await
                    .map(|tcp| (socket, tcp))
            } else {
                let tcp = udp_reply::bind_tcp(self.listen_addr).await?;
                udp_reply::bind_udp(tcp.local_addr()?)
                    .await
                    .map(|udp| (Arc::new(udp), tcp))
            };
            match pair {
                Ok((socket, tcp)) => {
                    let bound = socket.local_addr()?;
                    info!("DNS server listening on {bound}");
                    let (shutdown, shutdown_rx) = new_dns_shutdown();
                    return Ok(BoundDnsServer {
                        resolver: Arc::clone(&self.resolver),
                        socket,
                        tcp: Some(tcp),
                        dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                        shutdown,
                        shutdown_rx,
                    });
                }
                Err(error) => {
                    if self.listen_addr.port() != 0 {
                        return Err(error);
                    }
                    last_err = Some(error);
                }
            }
        }
        Err(last_err.expect("bind loop ran at least once"))
    }

    /// Bind and serve in one call. Kept for callers that await `run()`
    /// directly and can observe its error; embedders that spawn the serve
    /// loop should use [`DnsServer::bind`] + [`BoundDnsServer::run`] so bind
    /// failures surface at startup.
    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.bind().await?.run().await
    }

    /// Answer one UDP query, fitted to the client hop's advertised payload.
    /// TCP callers use `Self::handle_query_charged` through the stream
    /// serving path instead, where the 512-byte/EDNS datagram ceiling does
    /// not apply.
    pub async fn handle_query(
        data: &[u8],
        resolver: &Resolver,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        Self::handle_query_charged_udp(data, resolver, None).await
    }

    pub(crate) async fn handle_query_charged(
        data: &[u8],
        resolver: &Resolver,
        charge: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        Self::handle_query_inner(data, resolver, charge).await
    }

    /// [`Self::handle_query_charged`] plus UDP payload fitting. Kept
    /// separate from the TCP-facing charged entry point: the truncation
    /// decision is a datagram-transport property, not a property of the
    /// upstream answer itself.
    pub(crate) async fn handle_query_charged_udp(
        data: &[u8],
        resolver: &Resolver,
        charge: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let response = Self::handle_query_inner(data, resolver, charge).await?;
        Ok(fit_udp_response_wire(data, response))
    }

    async fn handle_query_inner(
        data: &[u8],
        resolver: &Resolver,
        charge: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        // Minimal DNS parsing: extract the query name and type
        if data.len() < 12 {
            return Err("DNS packet too short".into());
        }

        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = u16::from_be_bytes([data[2], data[3]]);
        let qdcount = u16::from_be_bytes([data[4], data[5]]);
        let arcount = u16::from_be_bytes([data[10], data[11]]);

        // A packet with QR=1 is a response, not a query — drop it
        // silently like every resolver does on its query socket.
        // Replying at all would ping-pong forever between two forwarding
        // resolvers: each error reply is itself QR=1, and a spoofed
        // source could even point the loop back at this socket.
        if flags & 0x8000 != 0 {
            return Err("response packet received on the query socket".into());
        }
        // A forwarding resolver serves opcode QUERY only. Status, Update,
        // Notify and friends get NOTIMP rather than a lookup result echoed
        // under an opcode it doesn't answer.
        if flags & 0x7800 != 0 {
            return Ok(Self::build_notimp(id, flags, arcount > 0));
        }

        if qdcount == 0 {
            return Err("No questions in DNS query".into());
        }
        // The hand-rolled response builders answer exactly one question, and
        // multi-question queries are wire-legal but unsupported by essentially
        // every real resolver. Answer FORMERR instead of emitting a response
        // whose header counts don't match its body.
        if qdcount != 1 {
            return Ok(Self::build_formerr(id, flags, arcount > 0));
        }

        // Parse the question name
        let (domain, qtype, question_len) = Self::parse_question(&data[12..]).map_err(|e| {
            debug!(
                "DNS query parse_question failed: {e} | bytes: {}",
                hex_prefix(&data[12..], 64)
            );
            e
        })?;
        debug!(
            "DNS query: id={id:#06x} flags={flags:#06x} arcount={arcount} domain={domain} qtype={qtype}"
        );

        // Only class IN resolves through this pipeline — the forward query
        // hardcodes IN, so a CH/HS question would be answered from the IN
        // class while echoing the original one back: a mixed-class lie.
        // qclass is the last two bytes of the question section.
        let qclass = u16::from_be_bytes([data[12 + question_len - 2], data[12 + question_len - 1]]);
        if qclass != 1 {
            return Ok(Self::build_notimp(id, flags, arcount > 0));
        }

        // Non-address queries (TXT, MX, SRV, HTTPS, SOA, PTR, …) go through
        // the same nameserver pipeline as A/AAAA — an `exclusive` policy
        // match first, then domain-gate → policy → main → fallback — and
        // the upstream `Message` is relayed back on the wire with only
        // per-hop identity rewritten. We deliberately stop short of
        // fake-IP synthesis here: only address records ever get a
        // synthetic answer.
        if qtype != 1 && qtype != 28 {
            return Self::handle_generic_forward(
                id,
                data,
                flags,
                question_len,
                &domain,
                qtype,
                resolver,
            )
            .await;
        }

        // Take one hosts decision for the entire A/AAAA evaluation so a
        // concurrent system-hosts refresh cannot split response-rule
        // suppression from address selection.
        let hosts_entry = resolver.lookup_hosts_entry(&domain);
        if hosts_entry.is_none() {
            if let Some(answer) =
                Self::try_response_rule(data, question_len, &domain, qtype, resolver)
            {
                // A static-address answer feeds the nftset hook exactly like
                // the hosts arm below — run it inline. Normally unreachable
                // (`try_answer_local` answers matching rules first), but a
                // resolver-generation swap mid-dispatch or a future caller
                // skipping the probe must not skip the element add.
                if let Some((addr, ttl)) = answer.emitted {
                    if let Some(work) = crate::answer_hook::pending(
                        resolver,
                        &domain,
                        addr,
                        std::time::Duration::from_secs(u64::from(ttl)),
                    ) {
                        crate::answer_hook::run_blocking(work, charge.clone()).await;
                    }
                }
                return Ok(answer.response);
            }
        }

        // Check hosts entry first. If the domain is present in the hosts table
        // but has no IPs of the queried family, return NOERROR with zero answers
        // rather than NXDOMAIN — clients may retry on NXDOMAIN but not on an
        // empty-answer NOERROR response.
        if let Some(HostsLookup::Addresses(all_ips, _)) = hosts_entry {
            // When IPv6 is disabled, an AAAA query for a hosts entry that
            // *does* have a v6 address still returns that address — the
            // hosts file is an explicit user override that takes priority
            // over the global ipv6 toggle. Only fall through to the
            // empty-answer short-circuit below when the hosts table has no
            // matching entry at all.
            let ip = if qtype == 1 {
                all_ips.iter().find(|ip| ip.is_ipv4()).copied()
            } else {
                all_ips.iter().find(|ip| ip.is_ipv6()).copied()
            };
            drop(all_ips);
            return Ok(match ip {
                Some(addr) => {
                    // The answer hook runs on the blocking pool (it can
                    // wait on a netlink ack); awaiting it here keeps the
                    // ordering — the element is in before this answer is
                    // sent.
                    if let Some(work) = crate::answer_hook::pending(
                        resolver,
                        &domain,
                        addr,
                        std::time::Duration::from_secs(u64::from(DEFAULT_ANSWER_TTL_SECS)),
                    ) {
                        crate::answer_hook::run_blocking(work, charge.clone()).await;
                    }
                    Self::build_response(
                        id,
                        data,
                        flags,
                        question_len,
                        qtype,
                        addr,
                        DEFAULT_ANSWER_TTL_SECS,
                    )
                }
                None => Self::build_noerror_empty(id, data, flags, question_len),
            });
        }

        // AAAA short-circuit when IPv6 is disabled: return an empty NOERROR
        // so clients don't wait for an upstream response that would be
        // filtered anyway. This comes *after* the hosts check so a hosts
        // override for the disabled family is still honored.
        if qtype == 28 && !resolver.ipv6_enabled() {
            return Ok(Self::build_noerror_empty(id, data, flags, question_len));
        }

        // Resolve using our resolver (cache + upstream + fake-IP synthesis).
        // The resolver reports the TTL each answer should carry: the short
        // fake-IP TTL for synthesised addresses (clients must re-query after
        // pool eviction), and the upstream's real TTL — decayed by time spent
        // in cache — for everything else, so redir-host / normal-mode clients
        // expire their own caches on the upstream's schedule instead of a
        // synthetic constant.
        let lookup = if qtype == 1 {
            resolver
                .lookup_ipv4_result_with_hosts(&domain, hosts_entry)
                .await
        } else {
            resolver
                .lookup_ipv6_result_with_hosts(&domain, hosts_entry)
                .await
        };

        Ok(match lookup {
            AddressLookupResult::Answer(addr, ttl) => {
                if let Some(work) = crate::answer_hook::pending(resolver, &domain, addr, ttl) {
                    crate::answer_hook::run_blocking(work, charge.clone()).await;
                }
                // Sub-second remainders round up to 1 — a 0-TTL answer means
                // "never cache", which is stricter than the entry deserves.
                let ttl_secs = ttl.as_secs().clamp(1, u64::from(u32::MAX)) as u32;
                Self::build_response(id, data, flags, question_len, qtype, addr, ttl_secs)
            }
            AddressLookupResult::NoData => Self::build_noerror_empty(id, data, flags, question_len),
            AddressLookupResult::NxDomain => Self::build_nxdomain(id, data, flags, question_len),
            AddressLookupResult::UpstreamError(message) => {
                // The hot address path normally never hickory-decodes the
                // inbound packet. Relaying needs the question and EDNS for
                // per-hop rewriting; this cold error path can afford that
                // decode. If it fails, keep the pre-existing local SERVFAIL
                // rather than guessing at the client's question echo.
                match Self::parse_request(data, question_len) {
                    Ok(req) => {
                        Self::relay_upstream_response(message.as_ref().clone(), &req, resolver)
                            .to_vec()
                            .unwrap_or_else(|_| Self::build_servfail(id, data, flags, question_len))
                    }
                    // Validation responses (FORMERR/BADVERS) are already
                    // wire-ready and must not be replaced by the upstream
                    // error being relayed.
                    Err(response) => response,
                }
            }
            AddressLookupResult::Failed => Self::build_servfail(id, data, flags, question_len),
        })
    }

    /// Answer a query entirely from local resolver state — hosts entries,
    /// fake-IP synthesis, IPv6-disabled AAAA suppression, and fresh cache
    /// hits — without spending an in-flight permit or a task spawn. The
    /// serve loop calls this before dispatching so a warm-cache query never
    /// queues behind a slow upstream (issue #515).
    ///
    /// Mirrors the decidable prefix of [`Self::handle_query`] step for step:
    /// non-query packets (QR=1) classify as [`LocalAnswer::Drop`] — a
    /// response packet gets wire silence on both paths — non-QUERY opcodes,
    /// non-IN classes and multi-question queries get the same header-only
    /// error answers inline, `qdcount == 0` and malformed packets classify
    /// as [`LocalAnswer::Drop`] so garbage under flood never spends a
    /// permit, and the hosts trie is checked BEFORE the IPv6-disable
    /// short-circuit (a hosts entry is an explicit user override that
    /// outranks the global toggle — including for AAAA).
    ///
    /// `pub` for the TUN dns-hijack path (`meow-listener`), which answers
    /// locally-decidable queries inline instead of spending a task spawn.
    pub fn try_answer_local(data: &[u8], resolver: &Resolver) -> LocalAnswer {
        if data.len() < 12 {
            return LocalAnswer::Drop; // handle_query errs — silently dropped
        }
        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = u16::from_be_bytes([data[2], data[3]]);
        let qdcount = u16::from_be_bytes([data[4], data[5]]);
        let arcount = u16::from_be_bytes([data[10], data[11]]);
        // Same rules as handle_query: a response packet is dropped
        // silently (answering it would ping-pong between resolvers),
        // and only opcode QUERY is served.
        if flags & 0x8000 != 0 {
            return LocalAnswer::Drop;
        }
        if flags & 0x7800 != 0 {
            return LocalAnswer::Answer(LocalResponse::plain(Self::build_notimp(
                id,
                flags,
                arcount > 0,
            )));
        }
        if qdcount == 0 {
            return LocalAnswer::Drop; // handle_query errs — silently dropped
        }
        // Same rule as handle_query: multi-question queries get FORMERR.
        if qdcount != 1 {
            return LocalAnswer::Answer(LocalResponse::plain(Self::build_formerr(
                id,
                flags,
                arcount > 0,
            )));
        }
        let Ok((domain, qtype, question_len)) = Self::parse_question(&data[12..]) else {
            // Parity with handle_query's per-error debug log — the inline
            // path would otherwise swallow malformed questions silently.
            debug!("DNS query: malformed question section — dropped");
            return LocalAnswer::Drop;
        };
        // Same rule as handle_query: only class IN is served.
        let qclass = u16::from_be_bytes([data[12 + question_len - 2], data[12 + question_len - 1]]);
        if qclass != 1 {
            return LocalAnswer::Answer(LocalResponse::plain(Self::build_notimp(
                id,
                flags,
                arcount > 0,
            )));
        }
        if qtype != 1 && qtype != 28 {
            // Response rules are checked BEFORE escalating generic queries: a
            // REFUSED/NODATA/static-address verdict on a generic qtype (TXT,
            // MX, …) is fully locally answerable, so it must never draw an
            // upstream permit or queue behind a saturated in-flight pool — the
            // same ordering `handle_generic_forward` keeps before forwarding
            // (issue #974 review).
            if let Some(answer) =
                Self::try_response_rule(data, question_len, &domain, qtype, resolver)
            {
                return LocalAnswer::Answer(LocalResponse {
                    response: answer.response,
                    hook: answer.emitted.and_then(|(addr, ttl)| {
                        crate::answer_hook::pending(
                            resolver,
                            &domain,
                            addr,
                            std::time::Duration::from_secs(u64::from(ttl)),
                        )
                    }),
                });
            }
            // Generic queries escalate to the task path — the remaining
            // gates there (record-count FORMERR, hickory-parse FORMERR,
            // BADVERS) may not even reach upstream, and they are not
            // evaluated on this probe path.
            return LocalAnswer::Upstream;
        }

        // Take one hosts decision for the entire A/AAAA local evaluation so a
        // concurrent system-hosts refresh cannot split response-rule
        // suppression from address selection.
        let hosts_entry = resolver.lookup_hosts_entry(&domain);
        if hosts_entry.is_none() {
            if let Some(answer) =
                Self::try_response_rule(data, question_len, &domain, qtype, resolver)
            {
                return LocalAnswer::Answer(LocalResponse {
                    response: answer.response,
                    // A static-address answer emits an IP the client will
                    // connect to — `dns.nftset` must see it exactly like a
                    // hosts answer. NODATA/REFUSED and error answers emit no
                    // address; `pending` drops fake-IP answers by design.
                    hook: answer.emitted.and_then(|(addr, ttl)| {
                        crate::answer_hook::pending(
                            resolver,
                            &domain,
                            addr,
                            std::time::Duration::from_secs(u64::from(ttl)),
                        )
                    }),
                });
            }
        }

        let outcome = {
            // Mirror handle_query's ordering exactly: check the hosts entry
            // BEFORE the IPv6-disable short-circuit — an AAAA query for a
            // hosts entry with a v6 address must still be answered under
            // `ipv6: false`. (The resolver-internal `lookup_ipv6_local`
            // suppresses v6 first, which is correct for name resolution but
            // not on the wire.)
            if let Some(HostsLookup::Addresses(all_ips, _)) = hosts_entry {
                let ip = if qtype == 1 {
                    all_ips.iter().find(|ip| ip.is_ipv4()).copied()
                } else {
                    all_ips.iter().find(|ip| ip.is_ipv6()).copied()
                };
                LocalAnswer::Answer(match ip {
                    // The hook's `(domain, addr, ttl)` is captured for the
                    // caller to run off the loop — the response bytes are
                    // built here as usual.
                    Some(addr) => LocalResponse {
                        response: Self::build_response(
                            id,
                            data,
                            flags,
                            question_len,
                            qtype,
                            addr,
                            DEFAULT_ANSWER_TTL_SECS,
                        ),
                        hook: crate::answer_hook::pending(
                            resolver,
                            &domain,
                            addr,
                            std::time::Duration::from_secs(u64::from(DEFAULT_ANSWER_TTL_SECS)),
                        ),
                    },
                    None => LocalResponse::plain(Self::build_noerror_empty(
                        id,
                        data,
                        flags,
                        question_len,
                    )),
                })
            } else if qtype == 28 && !resolver.ipv6_enabled() {
                LocalAnswer::Answer(LocalResponse::plain(Self::build_noerror_empty(
                    id,
                    data,
                    flags,
                    question_len,
                )))
            } else {
                // lookup_*_local_with_hosts covers the remaining local
                // decisions: hosts alias → upstream, fake-IP synthesis, and
                // fresh per-family cache hits.
                let local = if qtype == 1 {
                    resolver.lookup_ipv4_local_with_hosts(&domain, hosts_entry)
                } else {
                    resolver.lookup_ipv6_local_with_hosts(&domain, hosts_entry)
                };
                match local {
                    crate::resolver::LocalLookup::Decided(lookup) => {
                        LocalAnswer::Answer(match lookup {
                            AddressLookupResult::Answer(addr, ttl) => {
                                let ttl_secs = ttl.as_secs().clamp(1, u64::from(u32::MAX)) as u32;
                                LocalResponse {
                                    response: Self::build_response(
                                        id,
                                        data,
                                        flags,
                                        question_len,
                                        qtype,
                                        addr,
                                        ttl_secs,
                                    ),
                                    hook: crate::answer_hook::pending(resolver, &domain, addr, ttl),
                                }
                            }
                            AddressLookupResult::NoData => LocalResponse::plain(
                                Self::build_noerror_empty(id, data, flags, question_len),
                            ),
                            AddressLookupResult::NxDomain => LocalResponse::plain(
                                Self::build_nxdomain(id, data, flags, question_len),
                            ),
                            // Local probes never yield either failure shape
                            // today (they produce `Upstream` instead); kept
                            // so a future `Decided` variant can't silently
                            // change wire semantics.
                            AddressLookupResult::UpstreamError(_) | AddressLookupResult::Failed => {
                                LocalResponse::plain(Self::build_servfail(
                                    id,
                                    data,
                                    flags,
                                    question_len,
                                ))
                            }
                        })
                    }
                    crate::resolver::LocalLookup::Upstream(_) => LocalAnswer::Upstream,
                }
            }
        };
        // Observability parity with handle_query's per-query debug log —
        // the inline path would otherwise drop the most common query class.
        if let LocalAnswer::Answer(_) = &outcome {
            debug!("DNS query: id={id:#06x} domain={domain} qtype={qtype} answered locally");
        }
        outcome
    }

    /// Forward a non-A/AAAA query through the resolver pipeline and relay the
    /// upstream response verbatim — answer, authority and additional sections
    /// all travel intact so negative-cache SOAs, MX/SRV glue and upstream
    /// flag semantics (AA, and AD for clients that asked) survive the hop
    /// (issue #632). The rewrites are per-hop identity (transaction id,
    /// opcode, question echo, RD/CD echo, EDNS), plus `recursion_available`
    /// forced on, the RFC 6840 AD gate, hop-level TSIG/SIG stripping and
    /// fake-IP SVC hint stripping. Impossible declared record counts are
    /// FORMERR-ed before the hickory decode can reserve memory for them,
    /// requests hickory rejects get FORMERR, EDNS versions newer than 0
    /// get BADVERS, and an upstream extended rcode the client cannot
    /// express (no EDNS) becomes SERVFAIL. Without
    /// an upstream response, return SERVFAIL — clients may negative-cache
    /// NXDOMAIN against the bare name, which would poison subsequent
    /// A/AAAA lookups.
    async fn handle_generic_forward(
        id: u16,
        query: &[u8],
        flags: u16,
        question_len: usize,
        domain: &str,
        qtype: u16,
        resolver: &Resolver,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let record_type = RecordType::from(qtype);
        debug!("DNS forward (generic): {} type={:?}", domain, record_type);
        // Sole caller guarantees this — `question_len` comes from a
        // successful `parse_question` over `query[12..]`.
        debug_assert!(12 + question_len <= query.len());

        let req = match Self::parse_request(query, question_len) {
            Ok(req) => req,
            Err(response) => return Ok(response),
        };
        if let Some(action) = resolver.match_response_rule(domain, qtype) {
            if let Some(answer) =
                Self::build_rule_response(&req, flags, domain, qtype, action, resolver)
            {
                return Ok(answer.response);
            }
        }

        // The name sent upstream is the wire-faithful `Name` hickory decoded
        // from the client's question — a label containing a literal '.'
        // byte or non-UTF-8 bytes would be re-split or mangled if the
        // lossy text form in `domain` were re-parsed instead. `domain`
        // still feeds the text-keyed gates (`domain_gated`/`policy.lookup`)
        // inside `forward_generic`, matching the A/AAAA arm.
        let Some(query_name) = req.queries.first().map(|q| q.name.clone()) else {
            return Ok(Self::build_formerr(id, flags, req.edns.is_some()));
        };
        let lookup = resolver
            .forward_generic(domain, &query_name, record_type)
            .await;

        let resp = match lookup {
            Some(l) => Self::relay_upstream_response(l, &req, resolver),
            None => {
                let mut resp = Message::new(id, MessageType::Response, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.checking_disabled = req.metadata.checking_disabled;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::ServFail;
                resp.add_queries(req.queries.iter().cloned());
                resp.edns = req.edns.as_ref().map(Self::response_edns);
                resp
            }
        };

        Ok(resp
            .to_vec()
            .unwrap_or_else(|_| Self::build_servfail(id, query, flags, question_len)))
    }

    /// Rewrite a validated upstream response for relay to this server's
    /// client. The answer/authority/additional sections are upstream-owned
    /// and pass through, while transaction identity, request bits, hop
    /// signatures and EDNS are local to this hop.
    fn relay_upstream_response(
        mut response: Message,
        req: &Message,
        resolver: &Resolver,
    ) -> Message {
        response.metadata.id = req.metadata.id;
        // `validate_response` already guarantees this — pinned anyway since
        // the field drives what we emit.
        response.metadata.message_type = MessageType::Response;
        // RFC 1035: the opcode is copied from the request into the response
        // — `validate_response` guarantees the upstream's is Query, so echo
        // the client's to keep exotic opcodes consistent with the A/AAAA
        // builders.
        response.metadata.op_code = req.metadata.op_code;
        // RD and CD are request bits — the response must echo the client's
        // values, not whatever our own forward query sent.
        response.metadata.recursion_desired = req.metadata.recursion_desired;
        response.metadata.checking_disabled = req.metadata.checking_disabled;
        // This server does recursion for the client regardless of what the
        // upstream asserted about itself.
        response.metadata.recursion_available = true;
        // AD asserts "the data authenticated"; RFC 6840 §5.8 only lets it
        // reach a client that asked for DNSSEC processing (AD or DO bit).
        // Our upstream query never carries DO, so the upstream's bit is an
        // unverifiable assertion besides.
        response.metadata.authentic_data &=
            req.metadata.authentic_data || req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
        response.queries = req.queries.clone();
        // Hop signatures cannot verify client-side. TSIG/SIG(0) records
        // arrive inside `additionals` — hickory's `signature` slot only
        // fills under its `__dnssec` feature — so strip them there too; a
        // relayed TSIG would also illegally precede our synthesized OPT.
        response.signature = None;
        response
            .additionals
            .retain(|r| !matches!(r.record_type(), RecordType::TSIG | RecordType::SIG));
        // Drop ipv4hint/ipv6hint from HTTPS/SVCB records whose owner is a
        // faked name, so an HTTP/3 client cannot read a real origin IP out
        // of the hint and bypass the fake-IP routing the tunnel depends on.
        // The gate follows the RECORD's owner, not the qname: a faked CNAME
        // target leaks the same way, and unrelated glue keeps its hints.
        // The ipv6 hint additionally drops whenever the client cannot use
        // IPv6 anyway.
        let strip_ipv6_hint = !resolver.ipv6_enabled();
        for rec in response
            .answers
            .iter_mut()
            .chain(&mut response.authorities)
            .chain(&mut response.additionals)
        {
            // `strip_svc_ip_hints` rebuilds unconditionally — gate on rdata
            // so ordinary records pass through untouched (this runs for
            // every relayed response whenever ipv6 is off, which is the
            // default).
            if !matches!(&rec.data, RData::HTTPS(_) | RData::SVCB(_)) {
                continue;
            }
            let strip_v4_hint = resolver.fake_ip_active_for(&record_owner_text(&rec.name));
            let strip_v6_hint = strip_v4_hint || strip_ipv6_hint;
            if strip_v6_hint {
                *rec = strip_svc_ip_hints(rec, strip_v4_hint, strip_v6_hint);
            }
        }

        // EDNS is strictly per-hop: the upstream's OPT describes our hop to
        // it, not ours to the client. Replace it with a minimal response
        // OPT, and only when the inbound query carried one (RFC 6891
        // §6.1.1). Upstream options (EDE, COOKIE, …) are hop-bound and
        // dropped; extended-rcode high bits still reach the client —
        // `to_vec` writes `response_code.high()` into this OPT.
        response.edns = req.edns.as_ref().map(Self::response_edns);

        // Without a response OPT the extended rcode's high bits cannot be
        // expressed and the surviving low nibble lies — BADVERS(16)
        // masquerades as NOERROR, BADCOOKIE(23) as YXRRSet. Answer SERVFAIL
        // instead of an rcode the client cannot interpret.
        if response.edns.is_none() && response.metadata.response_code.high() != 0 {
            response.metadata.response_code = ResponseCode::ServFail;
        }
        response
    }

    /// Decode once before a rule can synthesize a reply. Both address serve
    /// arms share the generic path's bounds, FORMERR and BADVERS checks.
    fn parse_request(query: &[u8], question_len: usize) -> Result<Message, Vec<u8>> {
        let id = u16::from_be_bytes([query[0], query[1]]);
        let flags = u16::from_be_bytes([query[2], query[3]]);
        let arcount = u16::from_be_bytes([query[10], query[11]]);
        if !declared_records_fit(query, Some(question_len)) {
            return Err(Self::build_formerr(id, flags, arcount > 0));
        }

        // Parse the inbound query before spending an upstream round-trip:
        // the question echo, RD/CD request bits and EDNS presence all come
        // from it. A query hickory rejects where `parse_question` succeeded
        // (duplicate OPT, OPT outside the additional section, malformed
        // trailing records — RFC 6891 §6.1.1) is malformed input and gets
        // FORMERR, never a forwarded lookup.
        let Ok(req) = Message::from_vec(query) else {
            // The request's EDNS presence is undecodable here — fall back
            // to the raw ARCOUNT heuristic the preamble uses.
            return Err(Self::build_formerr(id, flags, arcount > 0));
        };

        // Defense in depth: the preamble already drops QR=1, so this arm
        // is unreachable — kept so the private function cannot silently
        // forward a response packet if it ever gains another caller.
        // Replying to a response at all would risk the resolver
        // ping-pong the preamble's silent drop exists to prevent; the
        // assert makes a future caller who skipped that gate loud.
        if req.metadata.message_type != MessageType::Query {
            debug_assert!(false, "response packet reached parse_request");
            return Err(Self::build_formerr(id, flags, arcount > 0));
        }

        // RFC 6891 §6.1.3: an EDNS version newer than implemented (0) gets
        // BADVERS — the extended rcode rides in a version-0 response OPT.
        if req.edns.as_ref().is_some_and(|e| e.version() > 0) {
            let resp = Self::response_message(&req, ResponseCode::BADVERS);
            return Err(resp
                .to_vec()
                .unwrap_or_else(|_| Self::build_servfail(id, query, flags, question_len)));
        }

        Ok(req)
    }

    fn response_message(req: &Message, code: ResponseCode) -> Message {
        let mut response =
            Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
        response.metadata.recursion_desired = req.metadata.recursion_desired;
        response.metadata.checking_disabled = req.metadata.checking_disabled;
        response.metadata.recursion_available = true;
        response.metadata.response_code = code;
        response.add_queries(req.queries.iter().cloned());
        response.edns = req.edns.as_ref().map(Self::response_edns);
        response
    }

    /// Probe `dns.response-rules` once the caller has already handled hosts
    /// suppression for A/AAAA (or for non-address qtypes where hosts never
    /// applies). A `forward` verdict and no-match leave without decoding the
    /// wire bytes; [`Self::parse_request`] only runs when a rule will
    /// synthesize the reply.
    fn try_response_rule(
        data: &[u8],
        question_len: usize,
        domain: &str,
        qtype: u16,
        resolver: &Resolver,
    ) -> Option<RuleAnswer> {
        if !resolver.has_response_rules() {
            return None;
        }
        let action = resolver.match_response_rule(domain, qtype)?;
        if action == ResponseAction::Forward {
            return None;
        }
        let req = match Self::parse_request(data, question_len) {
            // A matching rule over a malformed packet is still an error
            // answer, never an upstream forward.
            Ok(req) => req,
            Err(response) => {
                return Some(RuleAnswer {
                    response,
                    emitted: None,
                })
            }
        };
        let flags = u16::from_be_bytes([data[2], data[3]]);
        Self::build_rule_response(&req, flags, domain, qtype, action, resolver)
    }

    /// Synthesize the rule's reply — the wire bytes plus, when the answer
    /// section actually carries an address record, the `(ip, ttl)` it
    /// emitted (for the `dns.nftset` answer hook; `answer_hook::pending`
    /// drops fake-IP addresses by design). A family-mismatched `address`
    /// action answers NODATA and reports nothing. `action` comes from the
    /// caller's `match_response_rule` scan so a matching query pays one rule
    /// walk, not two.
    fn build_rule_response(
        req: &Message,
        flags: u16,
        domain: &str,
        qtype: u16,
        action: ResponseAction,
        resolver: &Resolver,
    ) -> Option<RuleAnswer> {
        let mut response = Self::response_message(req, ResponseCode::NoError);
        let address = match action {
            ResponseAction::Forward => return None,
            ResponseAction::FakeIp if !matches!(qtype, 1 | 28) => return None,
            ResponseAction::FakeIp => resolver.response_fake_ip(domain, qtype).map(|ip| {
                (
                    ip,
                    resolver
                        .fake_ip_ttl()
                        .as_secs()
                        .clamp(1, u64::from(u32::MAX)) as u32,
                )
            }),
            ResponseAction::Address { address, ttl } => Some((address, ttl)),
            ResponseAction::NoData => None,
            ResponseAction::Refused => {
                response.metadata.response_code = ResponseCode::Refused;
                None
            }
        };
        let mut emitted = None;
        if let Some((address, ttl)) = address {
            let rdata = match (address, qtype) {
                (IpAddr::V4(ip), 1) => Some(RData::A(ip.into())),
                (IpAddr::V6(ip), 28) => Some(RData::AAAA(ip.into())),
                _ => None,
            };
            if let Some(rdata) = rdata {
                // `qdcount == 1` + a successful decode guarantees a
                // question — `.first()` mirrors `handle_generic_forward`
                // so a hypothetical empty parse degrades to NODATA, not
                // a panic through the probe path's bare call.
                if let Some(query) = req.queries.first() {
                    response.add_answer(Record::from_rdata(query.name.clone(), ttl, rdata));
                    emitted = Some((address, ttl));
                }
            }
        }
        Some(RuleAnswer {
            response: response.to_vec().unwrap_or_else(|_| {
                Self::build_header_error(req.metadata.id, flags, 2, req.edns.is_some())
            }),
            emitted,
        })
    }

    /// Minimal per-hop response OPT synthesized from the client's request
    /// EDNS: version 0, the 2020 DNS-flag-day payload, echoing only DO.
    fn response_edns(req_edns: &Edns) -> Edns {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(req_edns.flags().dnssec_ok);
        edns.set_max_payload(1232);
        edns
    }

    fn parse_question(
        data: &[u8],
    ) -> Result<(String, u16, usize), Box<dyn std::error::Error + Send + Sync>> {
        // First pass: validate label framing and find the QNAME wire length,
        // so the domain buffer below is allocated exactly once.
        let mut pos = 0;
        loop {
            if pos >= data.len() {
                return Err("DNS question truncated".into());
            }
            let len = data[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            // A leading QNAME can never legally carry a compression pointer
            // or an extended label — both take the top two bits of the
            // length byte — and treating them as literal label lengths lets
            // this parser see a different name than hickory does on the
            // same packet.
            if len & 0xC0 != 0 {
                return Err("DNS question label uses pointer/extended encoding".into());
            }
            if pos + 1 + len > data.len() {
                return Err("DNS label truncated".into());
            }
            pos += 1 + len;
        }

        // Second pass: append labels separated by '.' into one pre-sized
        // String. `from_utf8_lossy` only allocates on invalid UTF-8, so the
        // lossy semantics are preserved without per-label Strings.
        let mut domain = String::with_capacity(pos.saturating_sub(2));
        let mut lpos = 0;
        loop {
            let len = data[lpos] as usize;
            if len == 0 {
                break;
            }
            if !domain.is_empty() {
                domain.push('.');
            }
            domain.push_str(&String::from_utf8_lossy(&data[lpos + 1..lpos + 1 + len]));
            lpos += 1 + len;
        }

        if pos + 4 > data.len() {
            return Err("DNS question type/class truncated".into());
        }
        let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 4; // skip type and class

        Ok((domain, qtype, pos))
    }

    /// Copy the single question (validated by `parse_question`, which
    /// returned its wire length) from `query` into `buf`. `handle_query`
    /// rejects `qdcount != 1` with FORMERR before any builder runs, so the
    /// hardcoded `QDCOUNT=1` in the response headers always matches the body.
    fn copy_question(buf: &mut Vec<u8>, query: &[u8], question_len: usize) {
        let end = (12 + question_len).min(query.len());
        buf.extend_from_slice(&query[12..end]);
    }

    /// Echo the query flags into response header bytes, preserving the
    /// OPCODE, RD, and CD bits while setting QR=1 and RA=1.
    fn response_flags(query_flags: u16) -> [u8; 2] {
        let hi = (query_flags >> 8) as u8;
        let lo = query_flags as u8;
        // Byte 0: QR=1 | OPCODE(echo) | AA=0 | TC=0 | RD(echo)
        let byte0: u8 = 0x80 | (hi & 0x79); // 0x79 = bits 6,5,4,3 (OPCODE) + bit 0 (RD)
                                            // Byte 1: RA=1 | Z=0 | AD=0 | CD(echo) | RCODE=0
        let byte1: u8 = 0x80 | (lo & 0x10); // 0x10 = bit 4 (CD)
        [byte0, byte1]
    }

    /// Append the EDNS0 OPT record when the query had one (ARCOUNT > 0),
    /// bumping the `arcount` field in the previously-written header.
    fn append_opt_record(buf: &mut Vec<u8>, header_pos: usize) {
        // Patch ARCOUNT at header_pos+10..12 from 0 to 1.
        let len = buf.len();
        buf[header_pos + 10] = 0x00;
        buf[header_pos + 11] = 0x01;
        buf.extend_from_slice(OPT_RECORD);
        debug_assert_eq!(buf.len(), len + OPT_RECORD.len());
    }

    fn build_response(
        id: u16,
        query: &[u8],
        flags: u16,
        question_len: usize,
        qtype: u16,
        addr: std::net::IpAddr,
        ttl_secs: u32,
    ) -> Vec<u8> {
        let arcount = u16::from_be_bytes([query[10], query[11]]);
        let mut response = Vec::with_capacity(512);

        let header_pos = response.len();

        // Header
        response.extend_from_slice(&id.to_be_bytes()); // ID
        response.extend_from_slice(&Self::response_flags(flags));
        response.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        response.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
        response.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
        response.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0 (patched below)

        // Copy the question
        Self::copy_question(&mut response, query, question_len);

        // Answer: pointer to name in question
        response.extend_from_slice(&[0xc0, 0x0c]); // Name pointer to offset 12
        response.extend_from_slice(&qtype.to_be_bytes()); // TYPE
        response.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        response.extend_from_slice(&ttl_secs.to_be_bytes()); // TTL

        match addr {
            std::net::IpAddr::V4(v4) => {
                response.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
                response.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                response.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
                response.extend_from_slice(&v6.octets());
            }
        }

        if arcount > 0 {
            Self::append_opt_record(&mut response, header_pos);
        }

        response
    }

    fn build_nxdomain(id: u16, query: &[u8], flags: u16, question_len: usize) -> Vec<u8> {
        let arcount = u16::from_be_bytes([query[10], query[11]]);
        let mut response = Vec::with_capacity(512);

        let header_pos = response.len();

        // Header: NXDOMAIN (rcode=3), QR=1, RD=echo, RA=1
        let [byte0, byte1] = Self::response_flags(flags);
        let byte1_rcode = (byte1 & 0xF0) | 0x03; // NXDOMAIN

        response.extend_from_slice(&id.to_be_bytes());
        response.extend_from_slice(&[byte0, byte1_rcode]);
        response.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        response.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
        response.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
        response.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0 (patched below)

        // Copy the question
        Self::copy_question(&mut response, query, question_len);

        if arcount > 0 {
            Self::append_opt_record(&mut response, header_pos);
        }

        response
    }

    /// Header-only error response (no question echo — clients match on ID).
    /// `request_edns` carries a minimal response OPT when the request had
    /// one (RFC 6891 §6.1.1 — error responses are not exempt, and Windows
    /// stubs reject OPT-less answers).
    fn build_header_error(id: u16, flags: u16, rcode: u8, request_edns: bool) -> Vec<u8> {
        let [byte0, byte1] = Self::response_flags(flags);
        let byte1_rcode = (byte1 & 0xF0) | (rcode & 0x0F);

        let mut response = Vec::with_capacity(12 + OPT_RECORD.len());
        response.extend_from_slice(&id.to_be_bytes());
        response.extend_from_slice(&[byte0, byte1_rcode]);
        response.extend_from_slice(&[0x00; 8]); // QD/AN/NS/AR = 0
        if request_edns {
            Self::append_opt_record(&mut response, 0);
        }
        response
    }

    /// Header-only FORMERR (rcode=1) for queries this server cannot answer
    /// coherently — `qdcount > 1`, impossible record counts, a packet the
    /// full hickory parse rejects, or a parsed query with zero questions.
    fn build_formerr(id: u16, flags: u16, request_edns: bool) -> Vec<u8> {
        Self::build_header_error(id, flags, 1, request_edns)
    }

    /// Header-only NOTIMP (rcode=4): the question asks for something a
    /// forwarding resolver does not serve — a non-IN class or a non-QUERY
    /// opcode.
    fn build_notimp(id: u16, flags: u16, request_edns: bool) -> Vec<u8> {
        Self::build_header_error(id, flags, 4, request_edns)
    }

    #[cfg(test)]
    fn question_len_for_test(query: &[u8]) -> usize {
        Self::parse_question(&query[12..])
            .expect("valid test query")
            .2
    }

    #[cfg(test)]
    pub(crate) fn build_response_for_test(
        id: u16,
        query: &[u8],
        qtype: u16,
        addr: std::net::IpAddr,
        ttl_secs: u32,
    ) -> Vec<u8> {
        Self::build_response(
            id,
            query,
            0x0100,
            Self::question_len_for_test(query),
            qtype,
            addr,
            ttl_secs,
        )
    }

    #[cfg(test)]
    pub(crate) fn build_nxdomain_for_test(id: u16, query: &[u8]) -> Vec<u8> {
        Self::build_nxdomain(id, query, 0x0100, Self::question_len_for_test(query))
    }

    #[cfg(test)]
    pub(crate) fn build_noerror_empty_for_test(id: u16, query: &[u8]) -> Vec<u8> {
        Self::build_noerror_empty(id, query, 0x0100, Self::question_len_for_test(query))
    }

    #[cfg(test)]
    pub(crate) fn parse_question_for_test(
        data: &[u8],
    ) -> Result<(String, u16, usize), Box<dyn std::error::Error + Send + Sync>> {
        Self::parse_question(data)
    }

    /// NOERROR with zero answers: hosts entry matched but no IPs of the queried
    /// address family. Clients must not retry on an empty-answer NOERROR.
    fn build_noerror_empty(id: u16, query: &[u8], flags: u16, question_len: usize) -> Vec<u8> {
        let arcount = u16::from_be_bytes([query[10], query[11]]);
        let mut response = Vec::with_capacity(512);

        let header_pos = response.len();

        // Header: NOERROR (rcode=0), QR=1, RD=echo, RA=1
        let flag_bytes = Self::response_flags(flags);

        response.extend_from_slice(&id.to_be_bytes());
        response.extend_from_slice(&flag_bytes);
        response.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        response.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
        response.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
        response.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0 (patched below)

        // Copy the question
        Self::copy_question(&mut response, query, question_len);

        if arcount > 0 {
            Self::append_opt_record(&mut response, header_pos);
        }

        response
    }

    fn build_servfail(id: u16, query: &[u8], flags: u16, question_len: usize) -> Vec<u8> {
        let mut response = Self::build_noerror_empty(id, query, flags, question_len);
        response[3] = (response[3] & 0xF0) | 0x02;
        response
    }
}

/// Bound time to drain in-flight DNS work after a graceful stop before
/// remaining tasks are cancelled. Kept short: shutdown persists fake-IP state
/// only after this drain, and shutdown requests should stay responsive.
const DNS_SHUTDOWN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Handle that stops a [`BoundDnsServer`] accepting new queries and lets its
/// already-started work drain within the bounded shutdown-drain window.
#[derive(Clone)]
pub struct DnsServerShutdown {
    stop: tokio::sync::watch::Sender<bool>,
}

impl DnsServerShutdown {
    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

fn new_dns_shutdown() -> (DnsServerShutdown, tokio::sync::watch::Receiver<bool>) {
    let (stop, rx) = tokio::sync::watch::channel(false);
    (DnsServerShutdown { stop }, rx)
}

async fn wait_for_dns_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

/// A [`DnsServer`] whose listen socket is already bound. Produced by
/// [`DnsServer::bind`]; consumed by [`Self::run`].
pub struct BoundDnsServer {
    resolver: ResolverSlot,
    socket: Arc<UdpSocket>,
    tcp: Option<TcpListener>,
    /// Queries dropped because `MAX_IN_FLIGHT` upstream-bound tasks were
    /// already running. Exposed for stats/observability (issue #515).
    dropped: Arc<std::sync::atomic::AtomicU64>,
    shutdown: DnsServerShutdown,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
}

impl BoundDnsServer {
    /// Wrap an externally bound socket so embedders reuse this hardened serve
    /// loop (locally-decidable answers inline, upstream-bound queries under a
    /// bounded in-flight semaphore, counted drops) instead of hand-rolling
    /// their own — e.g. the TUN loopback DNS servers
    /// on Windows, which must bind `127.0.0.1:53`/`[::1]:53` *before* the OS
    /// resolver is repointed at them.
    /// The resolver is captured as a fixed `Arc` — it does NOT track a later
    /// `Tunnel::set_resolver` generation swap. Callers that must follow
    /// runtime DNS reloads should use [`BoundDnsServer::from_slot`] instead
    /// (issue #514).
    pub fn from_socket(socket: UdpSocket, resolver: Arc<Resolver>) -> Self {
        let (shutdown, shutdown_rx) = new_dns_shutdown();
        Self {
            resolver: new_resolver_slot(resolver),
            socket: Arc::new(socket),
            tcp: None,
            dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            shutdown,
            shutdown_rx,
        }
    }

    /// Variant taking a shared slot directly, for callers that hot-swap the
    /// resolver across generations (issue #514).
    pub fn from_slot(socket: UdpSocket, resolver: ResolverSlot) -> Self {
        let (shutdown, shutdown_rx) = new_dns_shutdown();
        Self {
            resolver,
            socket: Arc::new(socket),
            tcp: None,
            dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            shutdown,
            shutdown_rx,
        }
    }

    /// Handle for graceful stop: stops accepting new queries, drains active
    /// work up to the bounded drain window, then releases the sockets.
    pub fn shutdown_handle(&self) -> DnsServerShutdown {
        self.shutdown.clone()
    }

    /// Queries dropped at admission since this server started — for want of
    /// an in-flight slot, a truncated datagram, or a full local-answer send buffer (issue #515 — a
    /// drop was previously invisible). A query lost mid-task (e.g. a panic)
    /// is not counted here.
    pub fn dropped_queries(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Shared handle to the drop counter. [`Self::run`] consumes the
    /// server, so embedders that want live observability must clone this
    /// `Arc` beforehand.
    pub fn dropped_counter(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.dropped)
    }

    /// The slot the serve loop reads per query.
    pub fn resolver_slot(&self) -> ResolverSlot {
        Arc::clone(&self.resolver)
    }

    /// Local address of the bound listen socket (useful with a port-0 bind).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Weak handle to the UDP listen socket for teardown observation: the
    /// serve loop is its sole strong owner, so `upgrade` failing proves
    /// the port was released. An in-flight reply can hold an upgraded ref
    /// briefly past the serve task's death — a same-address rebind must
    /// wait this probe out, not just the task's join.
    pub fn socket_weak(&self) -> Weak<UdpSocket> {
        Arc::downgrade(&self.socket)
    }

    /// Serve queries until the future is dropped.
    ///
    /// Dispatch model (issue #515): queries the resolver can fully decide
    /// without an upstream round-trip — hosts, fake-IP, fresh cache,
    /// IPv6-disabled AAAA — are answered inline on the receive loop, so a
    /// cache hit never queues behind a slow upstream. Everything else gets
    /// one task per query, bounded by `MAX_IN_FLIGHT` permits; on
    /// exhaustion the query is dropped and counted (UDP semantics: the
    /// client retries). This replaces the 4-worker serial pool whose fixed
    /// concurrency let four slow upstreams stall the whole server.
    ///
    /// Ownership contract: the serve loop holds the ONLY strong `Arc` to the
    /// listen socket — query tasks hold `Weak` refs and upgrade per reply.
    /// When an embedder aborts the task running this future, the socket
    /// drops with the future's frame and the port is released immediately,
    /// even while a task is still parked inside `handle_query` awaiting an
    /// upstream (previously worker-held strong clones kept the port bound
    /// for up to the ~5 s query timeout after an abort, so an immediate
    /// stop→start rebind of a fixed port hit EADDRINUSE).
    pub async fn run(mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let in_flight = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
        // Keep the stop sender alive for the whole serve future: embedders
        // without an external handle (TUN loopback DNS) never stop it.
        let _shutdown_keepalive = self.shutdown.clone();
        let udp_shutdown = self.shutdown_rx.clone();
        if let Some(tcp) = self.tcp.take() {
            let tcp_shutdown = self.shutdown_rx.clone();
            let resolver = Arc::clone(&self.resolver);
            let udp_inflight = Arc::clone(&in_flight);
            let tcp_inflight = Arc::clone(&in_flight);
            tokio::try_join!(
                self.run_udp(udp_inflight, udp_shutdown),
                run_tcp_listener(tcp, resolver, tcp_inflight, tcp_shutdown),
            )
            .map(|_| ())
        } else {
            self.run_udp(in_flight, udp_shutdown).await
        }
    }

    async fn run_udp(
        self,
        in_flight: Arc<tokio::sync::Semaphore>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let BoundDnsServer {
            resolver,
            socket,
            dropped,
            tcp: _,
            shutdown: _,
            shutdown_rx: _,
        } = self;
        let mut buf = vec![0u8; 4096];
        // Separate from `in_flight` (which is shared with TCP) so draining
        // UDP tasks neither starves draining TCP queries behind a FIFO
        // `acquire_many` nor releases the UDP socket before `reply.send`.
        struct UdpTaskGuard(Arc<(std::sync::atomic::AtomicUsize, tokio::sync::Notify)>);
        impl Drop for UdpTaskGuard {
            fn drop(&mut self) {
                if self.0 .0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) == 1 {
                    self.0 .1.notify_one();
                }
            }
        }
        let udp_tasks = Arc::new((
            std::sync::atomic::AtomicUsize::new(0),
            tokio::sync::Notify::new(),
        ));
        let track_udp = |state: &Arc<(std::sync::atomic::AtomicUsize, tokio::sync::Notify)>| {
            state.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            UdpTaskGuard(Arc::clone(state))
        };
        // A persistent recv failure must not spin the loop or flood the log;
        // a transient one must not be delayed meaningfully.
        let recv_ctx = udp_reply::enable(&socket)?;
        let mut recv_backoff = meow_common::ErrorBackoff::new();
        loop {
            let (len, reply) = tokio::select! {
                biased;
                _ = wait_for_dns_shutdown(&mut shutdown) => break,
                recv = udp_reply::recv(&socket, &recv_ctx, &mut buf) => match recv {
                    Ok(v) => {
                        recv_backoff.succeeded();
                        v
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                        // recvmsg consumed one unusable datagram. A later
                        // query can still succeed immediately.
                        recv_backoff.succeeded();
                        dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        continue;
                    }
                    Err(e) => {
                        // Loud only when the backoff engaged — per-packet
                        // async-ICMP errors stay at debug!.
                        if recv_backoff.failed(&e).await {
                            error!("DNS recv error: {}", e);
                        } else {
                            debug!("DNS recv error: {}", e);
                        }
                        continue;
                    }
                },
            };

            // Fast path: answer entirely from local state (hosts, fake-IP,
            // fresh cache) without spending an in-flight permit. The read
            // guard is scoped to the probe so no lock is held across .await.
            let local = {
                let resolver_guard = resolver.read();
                DnsServer::try_answer_local(&buf[..len], &resolver_guard.resolver)
            };
            match local {
                LocalAnswer::Answer(LocalResponse { response, hook }) => {
                    match hook {
                        // `dns.nftset` ordering: the element must be in
                        // before this answer reaches the client. The add
                        // blocks on netlink, so it runs on the blocking
                        // pool with the send chained after it — unrelated
                        // answers don't queue behind it.
                        Some(work) => {
                            // Weak, like the query tasks: the loop stays
                            // the sole strong owner so an abort still
                            // releases the port. A dead socket means no
                            // listener is left to answer anyway.
                            let sock = Arc::downgrade(&socket);
                            let dropped = Arc::clone(&dropped);
                            let _udp_guard = track_udp(&udp_tasks);
                            tokio::task::spawn_blocking(move || {
                                let _udp_guard = _udp_guard;
                                work.run();
                                if let Some(sock) = sock.upgrade() {
                                    send_local_answer(&sock, &response, &reply, &dropped);
                                }
                            });
                        }
                        None => send_local_answer(&socket, &response, &reply, &dropped),
                    }
                    continue;
                }
                // Malformed/unanswerable — exactly what the task's
                // handle_query error path does, minus the task.
                LocalAnswer::Drop => continue,
                LocalAnswer::Upstream => {}
            }

            // Acquire the permit BEFORE copying the payload: under
            // saturation a dropped query must not pay the alloc either.
            let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
                let n = dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                // Power-of-two warn cadence: first drop is loud, sustained
                // saturation stays bounded in the log.
                if n.is_power_of_two() {
                    warn!(
                        "DNS server saturated: {n} queries dropped ({MAX_IN_FLIGHT} in-flight cap)"
                    );
                }
                continue;
            };

            let data = buf[..len].to_vec();
            let resolver_slot = Arc::clone(&resolver);
            let sock: Weak<UdpSocket> = Arc::downgrade(&socket);
            let _udp_guard = track_udp(&udp_tasks);
            tokio::spawn(async move {
                let _udp_guard = _udp_guard;
                let charge = Arc::new(permit);
                // Snapshot the current resolver generation per query —
                // a `PUT /configs` DNS reload swaps the slot (issue #514).
                // The read guard must drop before `.await`: it is !Send.
                let resolver = Arc::clone(&resolver_slot.read().resolver);
                // Panic guard: a panicked task would drop the query, so keep
                // the panic scoped to this one request and log it loudly.
                let outcome = AssertUnwindSafe(DnsServer::handle_query_charged_udp(
                    &data,
                    &resolver,
                    Some(charge),
                ))
                .catch_unwind()
                .await;
                match outcome {
                    Ok(Ok(response)) => {
                        // Upgrade per reply; hold the strong ref only across
                        // the send so the serve loop stays the socket owner.
                        let Some(sock) = sock.upgrade() else {
                            // Server dropped — exit so the port stays free.
                            return;
                        };
                        if let Err(e) = reply.send(&sock, &response).await {
                            warn!("DNS send error: {}", e);
                        }
                    }
                    Ok(Err(e)) => {
                        debug!("DNS query handling error: {}", e);
                    }
                    Err(_) => {
                        error!("DNS query task survived a panic");
                    }
                }
            });
        }

        // Wait for spawned UDP query + local-hook tasks (including reply send)
        // within the bounded drain window before releasing the socket.
        let drain = async {
            let notified = udp_tasks.1.notified();
            tokio::pin!(notified);
            loop {
                notified.as_mut().enable();
                if udp_tasks.0.load(std::sync::atomic::Ordering::Acquire) == 0 {
                    break;
                }
                notified.as_mut().await;
                notified.set(udp_tasks.1.notified());
            }
        };
        if tokio::time::timeout(DNS_SHUTDOWN_DRAIN_TIMEOUT, drain)
            .await
            .is_err()
        {
            warn!(
                "DNS shutdown drain timed out after {} ms; proceeding",
                DNS_SHUTDOWN_DRAIN_TIMEOUT.as_millis()
            );
        }
        drop(socket);
        Ok(())
    }
}

// This task set owns every accepted stream: dropping the listener future
// cancels idle clients, partial frames and in-flight queries together.
async fn run_tcp_listener(
    listener: TcpListener,
    resolver: ResolverSlot,
    budget: Arc<tokio::sync::Semaphore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut clients = tokio::task::JoinSet::new();
    let mut backoff = meow_common::ErrorBackoff::new();
    loop {
        tokio::select! {
            biased;
            _ = wait_for_dns_shutdown(&mut shutdown) => break,
            completed = clients.join_next(), if !clients.is_empty() => {
                if let Some(Err(error)) = completed {
                    warn!("DNS TCP client task failed: {error}");
                }
            }
            accepted = listener.accept(), if clients.len() < MAX_TCP_CONNECTIONS => {
                match accepted {
                    Ok((stream, _)) => {
                        backoff.succeeded();
                        let resolver = Arc::clone(&resolver);
                        let budget = Arc::clone(&budget);
                        let mut client_shutdown = shutdown.clone();
                        clients.spawn(async move {
                            if let Err(error) = serve_tcp_listener_stream(
                                stream,
                                resolver,
                                budget,
                                &mut client_shutdown,
                            )
                            .await
                            {
                                debug!("DNS TCP exchange failed: {error}");
                            }
                        });
                    }
                    Err(error) => {
                        if backoff.failed(&error).await {
                            error!("DNS TCP accept failed: {error}");
                        } else {
                            debug!("DNS TCP accept failed: {error}");
                        }
                    }
                }
            }
        }
    }

    // Stop accepting immediately; drain active exchanges up to the bound.
    drop(listener);
    let drain = async {
        while let Some(joined) = clients.join_next().await {
            if let Err(error) = joined {
                warn!("DNS TCP client failed during shutdown: {error}");
            }
        }
    };
    if tokio::time::timeout(DNS_SHUTDOWN_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        warn!(
            "DNS TCP shutdown drain timed out after {} ms; aborting clients",
            DNS_SHUTDOWN_DRAIN_TIMEOUT.as_millis()
        );
        clients.abort_all();
    }
    Ok(())
}

async fn serve_tcp_listener_stream(
    mut stream: tokio::net::TcpStream,
    resolver: ResolverSlot,
    budget: Arc<tokio::sync::Semaphore>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    loop {
        let exchange = async {
            let frame = tokio::select! {
                biased;
                _ = wait_for_dns_shutdown(shutdown) => return Ok(false),
                frame = read_dns_frame(&mut stream, usize::from(u16::MAX)) => frame?,
            };
            let Some(query) = frame else {
                stream.shutdown().await?;
                return Ok(false);
            };
            let current = Arc::clone(&resolver.read().resolver);
            let Some(response) = answer_wire(&query, &current, &budget).await? else {
                return Ok(false);
            };
            write_dns_frame(&mut stream, &response).await?;
            Ok(true)
        };
        match tokio::time::timeout(TCP_EXCHANGE_TIMEOUT, exchange).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DNS TCP exchange",
                ))
            }
        }
    }
}

/// Serve length-prefixed DNS queries on a caller-owned byte stream (for
/// example a userspace TUN TCP connection). The caller bounds concurrent
/// connections and cancels this future when its connection/session ends.
///
/// Each exchange has a 30-second deadline and at most one 65535-byte query.
/// Share `budget` across streams to bound upstream queries; locally answerable
/// queries bypass it. Resolver reloads take effect between complete queries.
/// Dropping this future drops the stream and pending asynchronous query work;
/// an already-running blocking response hook retains its own permit until done.
pub async fn serve_tcp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    resolver: ResolverSlot,
    budget: Arc<tokio::sync::Semaphore>,
) -> std::io::Result<()> {
    loop {
        let exchange = async {
            let frame = read_dns_frame(&mut stream, usize::from(u16::MAX)).await?;
            // Distinguish orderly EOF between queries from truncated frames.
            let Some(query) = frame else {
                // Queue FIN after the response; dropping lwIP without shutdown
                // aborts unsent and unacknowledged data. This shares the deadline.
                stream.shutdown().await?;
                return Ok(false);
            };
            let current = Arc::clone(&resolver.read().resolver);
            let Some(response) = answer_wire(&query, &current, &budget).await? else {
                return Ok(false);
            };
            write_dns_frame(&mut stream, &response).await?;
            Ok(true)
        };
        match tokio::time::timeout(TCP_EXCHANGE_TIMEOUT, exchange).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DNS TCP exchange",
                ))
            }
        }
    }
}

/// The request-size ceiling a `type: dns` outbound enforces per frame
/// (issue #974): 16 KiB — well above the 512-byte classic UDP message and
/// every EDNS payload, while a larger frame cannot be a legitimate stub
/// query. The standalone listener keeps the wire-imposed 65535 bound.
const OUTBOUND_TCP_FRAME_MAX: usize = 16 * 1024;

/// What a `type: dns` leaf's per-query resolver snapshot resolves to
/// (issue #974).
enum OutboundView {
    /// Serve through the current generation's resolver.
    Resolver(Arc<Resolver>),
    /// No slot installed yet, or the published generation's `dns:` section
    /// is disabled — answer SERVFAIL, never an OS/public fallback.
    Disabled,
}

/// Snapshot the [`DnsOutboundCell`]'s view for one query. Both locks are
/// released before the returned `Arc` is awaited on: the cell guard drops
/// once the slot is cloned, and the slot guard ends with the read.
fn outbound_resolver_view(cell: &DnsOutboundCell) -> OutboundView {
    let slot = cell.read().clone();
    slot.and_then(|slot| {
        let gen = slot.read();
        gen.enabled
            .then(|| OutboundView::Resolver(Arc::clone(&gen.resolver)))
    })
    .unwrap_or(OutboundView::Disabled)
}

/// Serve DNS-over-TCP on a `type: dns` outbound's caller-owned in-process
/// stream (issue #974). Same wire contract as [`serve_tcp_stream`] —
/// 2-byte big-endian length prefix, exactly one message per frame,
/// requests and replies both framed — with the outbound's own limits:
///
/// - frames cap at 16 KiB (`OUTBOUND_TCP_FRAME_MAX`); a short prefix,
///   short body, undecodable message or oversize frame closes the stream
///   without a fabricated answer;
/// - no per-exchange deadline — the caller (the tunnel) owns connection
///   lifetime;
/// - the resolver comes from the shared [`DnsOutboundCell`], so a config
///   reload reaches live conns; a disabled or unbound generation answers
///   SERVFAIL rather than any upstream fallback.
///
/// `budget` is shared across every conn the adapter hands out, bounding
/// in-flight upstream queries without per-query task spawning.
pub async fn serve_dns_outbound_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cell: DnsOutboundCell,
    budget: Arc<tokio::sync::Semaphore>,
) -> std::io::Result<()> {
    loop {
        let Some(query) = read_dns_frame(&mut stream, OUTBOUND_TCP_FRAME_MAX).await? else {
            // Orderly EOF between frames: shut down the in-process half so
            // the client side sees FIN instead of a dropped writer.
            stream.shutdown().await?;
            return Ok(());
        };
        // Full-wire validation BEFORE any answer path: the local fast path
        // only parses the question section, so a frame whose header claims
        // records that are absent (e.g. ARCOUNT=1 with no additional) would
        // otherwise earn a NOERROR/SERVFAIL reply to a malformed message.
        // Check `declared_records_fit` first so spoofed header counts cannot
        // trigger huge `Vec::with_capacity` pre-allocations in hickory.
        if !declared_records_fit(&query, None) || Message::from_vec(&query).is_err() {
            stream.shutdown().await?;
            return Ok(());
        }
        let response = match outbound_resolver_view(&cell) {
            OutboundView::Resolver(current) => {
                match answer_wire(&query, &current, &budget).await? {
                    Some(response) => response,
                    None => return Ok(()),
                }
            }
            OutboundView::Disabled => match disabled_answer(&query) {
                Some(response) => response,
                None => return Ok(()),
            },
        };
        write_dns_frame(&mut stream, &response).await?;
    }
}

/// Read one length-prefixed DNS frame from `stream`. `Ok(None)` is an
/// orderly EOF before the first prefix byte — the caller closes cleanly;
/// anything shorter than a header or longer than `max_len` is a protocol
/// error that ends the stream without an answer.
async fn read_dns_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_len: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut prefix = [0; 2];
    if stream.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut prefix[1..]).await?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if length < 12 || length > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS TCP query length",
        ));
    }
    let mut query = vec![0; length];
    stream.read_exact(&mut query).await?;
    Ok(Some(query))
}

/// Write `response` as one length-prefixed DNS frame.
async fn write_dns_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    response: &[u8],
) -> std::io::Result<()> {
    let length = u16::try_from(response.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "DNS TCP response length")
    })?;
    // One contiguous write avoids a tiny prefix segment waiting on
    // delayed ACKs before Nagle allows the response body through.
    let mut framed = Vec::with_capacity(response.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(response);
    stream.write_all(&framed).await?;
    stream.flush().await
}

/// Resolve one already-framed DNS query against `resolver`: the local
/// fast path first (hosts, fake-IP, fresh cache — uncharged, hook work
/// included), then the bounded upstream pipeline. `Ok(None)` means no
/// answer is owed — non-query traffic is a protocol event the caller
/// ends the exchange on, exactly like the listener.
async fn answer_wire(
    query: &[u8],
    resolver: &Resolver,
    budget: &Arc<tokio::sync::Semaphore>,
) -> std::io::Result<Option<Vec<u8>>> {
    match DnsServer::try_answer_local(query, resolver) {
        LocalAnswer::Answer(LocalResponse { response, hook }) => {
            if let Some(work) = hook {
                // Mirror the UDP path: locally answerable queries bypass
                // the upstream budget entirely — a saturated in-flight
                // pool must not delay an answer that needs no upstream,
                // so the hook runs uncharged.
                tokio::task::spawn_blocking(move || work.run())
                    .await
                    .map_err(std::io::Error::other)?;
            }
            Ok(Some(response))
        }
        LocalAnswer::Drop => Ok(None),
        LocalAnswer::Upstream => {
            let charge = Arc::new(
                Arc::clone(budget)
                    .acquire_owned()
                    .await
                    .map_err(std::io::Error::other)?,
            );
            DnsServer::handle_query_charged(query, resolver, Some(charge))
                .await
                .map(Some)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "DNS TCP query"))
        }
    }
}

/// A SERVFAIL answer for a `type: dns` leaf whose resolver view is
/// disabled or unbound (issue #974): the kernel answers failure in-band
/// and never falls back to an OS/public resolver. Mirrors the error
/// taxonomy `handle_query` produces for header-level defects — a
/// response packet (QR=1) or truncated frame earns silence, a
/// non-QUERY opcode NOTIMP, multi-question FORMERR — so `None` means
/// "no answer owed", the same verdict the serve loop gives a drop.
fn disabled_answer(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    let arcount = u16::from_be_bytes([data[10], data[11]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    if flags & 0x7800 != 0 {
        return Some(DnsServer::build_notimp(id, flags, arcount > 0));
    }
    if qdcount == 0 {
        return None;
    }
    if qdcount != 1 {
        return Some(DnsServer::build_formerr(id, flags, arcount > 0));
    }
    let (_, _, question_len) = DnsServer::parse_question(&data[12..]).ok()?;
    Some(DnsServer::build_servfail(id, data, flags, question_len))
}

/// Reject packets whose header declares more questions/resource records than
/// can physically fit in `wire`, preventing `hickory-proto`'s `Vec::with_capacity`
/// from pre-allocating megabytes on a 12-byte spoofed frame.
fn declared_records_fit(wire: &[u8], question_len: Option<usize>) -> bool {
    if wire.len() < 12 {
        return false;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let declared_records = u16::from_be_bytes([wire[6], wire[7]]) as usize
        + u16::from_be_bytes([wire[8], wire[9]]) as usize
        + u16::from_be_bytes([wire[10], wire[11]]) as usize;
    let min_question_bytes = question_len.unwrap_or(qdcount * 5);
    let Some(remaining) = wire.len().checked_sub(12 + min_question_bytes) else {
        return false;
    };
    declared_records.saturating_mul(11) <= remaining
}

/// Reply ceiling a `type: dns` leaf honours per datagram (issue #974):
/// RFC 6891's advertised-payload cap. A query without OPT gets the
/// classic 512-byte bound, exactly like a real UDP resolver.
const MAX_OUTBOUND_UDP_REPLY: usize = 2048;

/// Answer one raw DNS datagram for a `type: dns` leaf (issue #974) — the
/// UDP counterpart of [`serve_dns_outbound_stream`]'s exchange. The
/// reply is fit to the client's EDNS-advertised payload (512 without
/// OPT, capped at `MAX_OUTBOUND_UDP_REPLY`) by dropping whole records
/// back-to-front and setting TC — what a stub resolver expects a real
/// UDP server to do. `None` is a silent drop (undecodable wire,
/// saturated budget), matching `handle_query`'s error verdicts and the
/// listener's UDP semantics: the client retries.
///
/// `budget` is *try*-acquired — a saturated pool drops rather than
/// queues a datagram. Resolver state comes from the shared
/// [`DnsOutboundCell`] per datagram, so a config reload's new generation
/// reaches live conns and a disabled generation answers SERVFAIL.
pub async fn answer_outbound_datagram(
    wire: &[u8],
    cell: &DnsOutboundCell,
    budget: &Arc<tokio::sync::Semaphore>,
) -> Option<Vec<u8>> {
    // Full-wire validation BEFORE any answer path: check header record counts
    // first so a 12-byte spoofed datagram cannot induce multi-MB allocations
    // inside hickory's `Message::from_vec`.
    if !declared_records_fit(wire, None) {
        return None;
    }
    let Ok(query) = Message::from_vec(wire) else {
        return None;
    };
    let response = match outbound_resolver_view(cell) {
        OutboundView::Disabled => disabled_answer(wire)?,
        OutboundView::Resolver(resolver) => match DnsServer::try_answer_local(wire, &resolver) {
            LocalAnswer::Answer(LocalResponse { response, hook }) => {
                if let Some(work) = hook {
                    // Same ordering the listener keeps: a deferred hook
                    // (nftset adds, fake-IP bookkeeping) runs on the
                    // blocking pool and completes before the reply goes
                    // out — locally answerable queries never draw a
                    // permit.
                    tokio::task::spawn_blocking(move || work.run()).await.ok()?;
                }
                response
            }
            LocalAnswer::Drop => return None,
            LocalAnswer::Upstream => {
                let charge = Arc::new(Arc::clone(budget).try_acquire_owned().ok()?);
                DnsServer::handle_query_charged(wire, &resolver, Some(charge))
                    .await
                    .ok()?
            }
        },
    };
    Some(fit_udp_response(&query, response))
}

/// Bound `response` to the payload the query's OPT record advertised
/// (no OPT → the classic 512 floor), at most `MAX_OUTBOUND_UDP_REPLY`.
/// Responses at or under the 512-byte classic UDP floor bypass query
/// decoding and cloning altogether; undecodable requests pass through
/// unchanged because the serving path's ordinary parse gates own that verdict.
fn fit_udp_response_wire(query_wire: &[u8], response: Vec<u8>) -> Vec<u8> {
    if response.len() <= 512 {
        return response;
    }
    match Message::from_vec(query_wire) {
        Ok(query) => fit_udp_response(&query, response),
        Err(_) => response,
    }
}

/// Drop whole additional/authority/answer records and set TC — the
/// truncation a stub retries over TCP on. A response that cannot be
/// re-decoded passes through unfit rather than being silently mauled.
fn fit_udp_response(query: &Message, response: Vec<u8>) -> Vec<u8> {
    // `Message::max_payload` reads the OPT's advertised size, defaulting
    // to (and flooring at) the classic 512 without one.
    let bound = usize::from(query.max_payload()).min(MAX_OUTBOUND_UDP_REPLY);
    if response.len() <= bound {
        return response;
    }
    let Ok(mut msg) = Message::from_vec(&response) else {
        return response;
    };
    let answer_total = msg.answers.len();
    let authority_total = msg.authorities.len();
    let additional_total = msg.additionals.len();
    if answer_total + authority_total + additional_total == 0 {
        return msg.to_vec().unwrap_or(response);
    }
    msg.metadata.truncation = true;

    // Records are removed only from the tail of a section, and DNS name
    // compression never refers forwards. Truncating a suffix therefore
    // cannot make the retained prefix encode larger, so the number of
    // records that fit is monotone and can be binary-searched. The old
    // pop-and-reencode loop turned a large upstream error relay into
    // hundreds of increasingly large serializations; this does at most a
    // few logarithmic trials per section and re-encodes once at the end.
    let encoded_len = |answers: usize, authorities: usize, additionals: usize| {
        let mut trial = msg.clone();
        trial.answers.truncate(answers);
        trial.authorities.truncate(authorities);
        trial.additionals.truncate(additionals);
        trial.to_vec().ok().map(|bytes| bytes.len())
    };
    let max_fitting = |total: usize, fits: &mut dyn FnMut(usize) -> bool| -> Option<usize> {
        if !fits(0) {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = total;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if fits(mid) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        Some(lo)
    };

    // The legacy pop loop always removed the final record of a non-empty
    // section before its first size check in that section. Batch each
    // section the same way: entering it already costs one record, then the
    // fitting suffix is binary-searched. Only when even zero records there
    // overshoot the bound does fitting move to the next section.
    let mut answer_keep = answer_total;
    let mut authority_keep = authority_total;
    let mut additional_keep = additional_total;
    let mut fitted = false;

    if additional_total > 0 {
        match max_fitting(additional_total - 1, &mut |keep| {
            encoded_len(answer_keep, authority_keep, keep).is_some_and(|len| len <= bound)
        }) {
            Some(keep) => {
                additional_keep = keep;
                fitted = true;
            }
            None => additional_keep = 0,
        }
    }
    if !fitted && authority_total > 0 {
        match max_fitting(authority_total - 1, &mut |keep| {
            encoded_len(answer_keep, keep, 0).is_some_and(|len| len <= bound)
        }) {
            Some(keep) => {
                authority_keep = keep;
                fitted = true;
            }
            None => authority_keep = 0,
        }
    }
    if !fitted && answer_total > 0 {
        answer_keep = max_fitting(answer_total - 1, &mut |keep| {
            encoded_len(keep, 0, 0).is_some_and(|len| len <= bound)
        })
        .unwrap_or(0);
    }

    msg.answers.truncate(answer_keep);
    msg.authorities.truncate(authority_keep);
    msg.additionals.truncate(additional_keep);
    msg.to_vec().unwrap_or(response)
}

/// A nonblocking send avoids waiting on a transiently full buffer, which
/// would stall every later query behind one slow reply
/// (UDP semantics — the stub resolver retries). The drop is counted like
/// the saturation drops so `dropped_queries` stays a truthful
/// "no response was sent" signal. Called from the serve loop or from a
/// `spawn_blocking` worker carrying a deferred answer hook.
///
/// Tradeoff: in Linux TPROXY mode, `try_send` creates, binds, connects, and
/// sends on a short-lived transparent reply socket inline here to avoid
/// spawning a task on the local fast path; a `WouldBlock` drops the reply
/// and lets the stub resolver retry rather than awaiting writability.
fn send_local_answer(
    socket: &UdpSocket,
    response: &[u8],
    reply: &udp_reply::Reply,
    dropped: &std::sync::atomic::AtomicU64,
) {
    match reply.try_send(socket, response) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Err(e) => warn!("DNS send error: {e}"),
        Ok(_) => {}
    }
}

/// Return a copy of `rec` with `ipv4hint` / `ipv6hint` SvcParams removed when
/// it is an HTTPS or SVCB record; any other record type is cloned unchanged.
///
/// In fake-IP mode both address hints are removed. When IPv6 is disabled,
/// only `ipv6hint` is removed so clients can still use `ipv4hint`. All other
/// SvcParams (alpn, port, ech, …) are preserved.
/// See ADR-0013 for the dual-stack correctness analysis.
fn strip_svc_ip_hints(rec: &Record, strip_ipv4: bool, strip_ipv6: bool) -> Record {
    use hickory_proto::rr::rdata::svcb::{Mandatory, SvcParamKey, SvcParamValue, SVCB};
    use hickory_proto::rr::rdata::HTTPS;
    use hickory_proto::rr::RData;

    fn is_hint(k: SvcParamKey, strip_ipv4: bool, strip_ipv6: bool) -> bool {
        (strip_ipv4 && k == SvcParamKey::Ipv4Hint) || (strip_ipv6 && k == SvcParamKey::Ipv6Hint)
    }

    fn strip(svcb: &SVCB, strip_ipv4: bool, strip_ipv6: bool) -> SVCB {
        let mut params = Vec::with_capacity(svcb.svc_params.len());
        for (key, value) in &svcb.svc_params {
            // Drop the address hints themselves.
            if is_hint(*key, strip_ipv4, strip_ipv6) {
                continue;
            }
            // RFC 9460 §8: a key listed in `mandatory` that is absent from the
            // RR makes the whole record malformed, so the client discards it —
            // which would take the `alpn` (HTTP/3) and `ech` params we want to
            // keep with it. Scrub the hint keys out of the mandatory list, and
            // drop `mandatory` entirely if nothing else remains (an empty
            // mandatory list is itself malformed).
            if let (SvcParamKey::Mandatory, SvcParamValue::Mandatory(Mandatory(keys))) =
                (key, value)
            {
                let kept: Vec<SvcParamKey> = keys
                    .iter()
                    .copied()
                    .filter(|k| !is_hint(*k, strip_ipv4, strip_ipv6))
                    .collect();
                if kept.is_empty() {
                    continue;
                }
                params.push((
                    SvcParamKey::Mandatory,
                    SvcParamValue::Mandatory(Mandatory(kept)),
                ));
                continue;
            }
            params.push((*key, value.clone()));
        }
        SVCB::new(svcb.svc_priority, svcb.target_name.clone(), params)
    }

    let new_rdata = match &rec.data {
        RData::HTTPS(https) => RData::HTTPS(HTTPS(strip(&https.0, strip_ipv4, strip_ipv6))),
        RData::SVCB(svcb) => RData::SVCB(strip(svcb, strip_ipv4, strip_ipv6)),
        // Not an HTTPS/SVCB record (e.g. a CNAME in the chain) — leave intact.
        _ => return rec.clone(),
    };
    let mut stripped = Record::from_rdata(rec.name.clone(), rec.ttl, new_rdata);
    // `from_rdata` defaults class to IN — preserve the original.
    stripped.dns_class = rec.dns_class;
    stripped
}

/// Text form of a record owner name in the same representation
/// `parse_question` produces: raw label bytes lossy-UTF-8 joined on '.'.
/// This is the form the fake-IP pool, hosts trie and skipper key on —
/// `Name::to_utf8` would IDNA-decode `xn--` labels, so a unicode-form
/// `hosts:` entry could mask the gate for a wire name the A/AAAA path
/// still fakes (ADR-0013).
fn record_owner_text(name: &Name) -> String {
    let mut out = String::new();
    for label in name {
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
    }
    out
}

/// Hex-dump the first `max` bytes of `data` for diagnostics. Allocates —
/// only call it from inside a `debug!`/`trace!` macro invocation so the cost
/// is paid exclusively when that level is enabled.
pub fn hex_prefix(data: &[u8], max: usize) -> String {
    let n = data.len().min(max);
    data[..n]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::OpCode;
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, DecodeError};
    use meow_common::DnsMode;
    use std::net::Ipv4Addr;

    /// Build a minimal valid DNS query: header + single QNAME (`example.com`)
    /// + QTYPE A + QCLASS IN.
    fn sample_query(id: u16, qtype: u16) -> Vec<u8> {
        let mut q = Vec::with_capacity(64);
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00]); // standard query, RD=1
        q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR = 0
                                                                    // QNAME: 7"example" 3"com" 0
        q.push(7);
        q.extend_from_slice(b"example");
        q.push(3);
        q.extend_from_slice(b"com");
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
        q.extend_from_slice(&[0x00, 0x01]); // QCLASS IN
        q
    }

    fn https_record_with_hints_named(name: &str) -> Record {
        use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SvcParamKey, SvcParamValue, SVCB};
        use hickory_proto::rr::rdata::{A, AAAA, HTTPS};
        use hickory_proto::rr::{Name, RData};
        use std::str::FromStr;

        let params = vec![
            (
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(vec!["h3".to_string(), "h2".to_string()])),
            ),
            (SvcParamKey::Port, SvcParamValue::Port(443)),
            (
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A::new(1, 2, 3, 4)])),
            ),
            (
                SvcParamKey::Ipv6Hint,
                SvcParamValue::Ipv6Hint(IpHint(vec![AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)])),
            ),
        ];
        let name = Name::from_str(name).unwrap();
        let svcb = SVCB::new(1, name.clone(), params);
        Record::from_rdata(name, 300, RData::HTTPS(HTTPS(svcb)))
    }

    fn https_record_with_hints() -> Record {
        https_record_with_hints_named("example.com.")
    }

    #[test]
    fn strip_hints_drops_ip_hints_keeps_alpn_and_port() {
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        use hickory_proto::rr::RData;

        let stripped = strip_svc_ip_hints(&https_record_with_hints(), true, true);
        let RData::HTTPS(https) = &stripped.data else {
            panic!("expected HTTPS rdata");
        };
        let keys: Vec<&SvcParamKey> = https.0.svc_params.iter().map(|(k, _)| k).collect();
        assert!(
            !keys.contains(&&SvcParamKey::Ipv4Hint),
            "ipv4hint must be stripped"
        );
        assert!(
            !keys.contains(&&SvcParamKey::Ipv6Hint),
            "ipv6hint must be stripped"
        );
        assert!(keys.contains(&&SvcParamKey::Alpn), "alpn must be preserved");
        assert!(keys.contains(&&SvcParamKey::Port), "port must be preserved");
    }

    #[test]
    fn strip_ipv6_hint_preserves_ipv4_hint() {
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        use hickory_proto::rr::RData;

        let stripped = strip_svc_ip_hints(&https_record_with_hints(), false, true);
        let RData::HTTPS(https) = &stripped.data else {
            panic!("expected HTTPS rdata");
        };
        let keys: Vec<_> = https.0.svc_params.iter().map(|(key, _)| *key).collect();
        assert!(keys.contains(&SvcParamKey::Ipv4Hint));
        assert!(!keys.contains(&SvcParamKey::Ipv6Hint));
    }

    #[test]
    fn strip_hints_preserves_ech_and_scrubs_mandatory_list() {
        use hickory_proto::rr::rdata::svcb::{
            Alpn, EchConfigList, IpHint, Mandatory, SvcParamKey, SvcParamValue, SVCB,
        };
        use hickory_proto::rr::rdata::{A, AAAA, HTTPS};
        use hickory_proto::rr::{Name, RData};
        use std::str::FromStr;

        // `mandatory` lists ipv4hint, so a naive strip would leave a dangling
        // mandatory key → malformed RR → client discards it, losing ech (which
        // is only ever delivered via the HTTPS record). Verify we scrub it.
        let params = vec![
            (
                SvcParamKey::Mandatory,
                SvcParamValue::Mandatory(Mandatory(vec![SvcParamKey::Alpn, SvcParamKey::Ipv4Hint])),
            ),
            (
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(vec!["h3".to_string()])),
            ),
            (
                SvcParamKey::EchConfigList,
                SvcParamValue::EchConfigList(EchConfigList(vec![0xab, 0xcd])),
            ),
            (
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A::new(1, 2, 3, 4)])),
            ),
            (
                SvcParamKey::Ipv6Hint,
                SvcParamValue::Ipv6Hint(IpHint(vec![AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)])),
            ),
        ];
        let name = Name::from_str("example.com.").unwrap();
        let rec = Record::from_rdata(
            name.clone(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(1, name, params))),
        );

        let RData::HTTPS(https) = &strip_svc_ip_hints(&rec, true, true).data else {
            panic!("expected HTTPS rdata");
        };
        let p = &https.0.svc_params;

        // Hints gone.
        assert!(!p.iter().any(|(k, _)| *k == SvcParamKey::Ipv4Hint));
        assert!(!p.iter().any(|(k, _)| *k == SvcParamKey::Ipv6Hint));
        // ECH and ALPN preserved — the whole point of not returning empty.
        assert!(p.iter().any(|(k, _)| *k == SvcParamKey::EchConfigList));
        assert!(p.iter().any(|(k, _)| *k == SvcParamKey::Alpn));
        // `mandatory` survives but with the stripped hint scrubbed out, so the
        // record stays well-formed (mandatory = [alpn] only).
        let mandatory = p
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (SvcParamKey::Mandatory, SvcParamValue::Mandatory(Mandatory(keys))) => Some(keys),
                _ => None,
            })
            .expect("mandatory must remain");
        assert_eq!(mandatory, &vec![SvcParamKey::Alpn]);
    }

    #[test]
    fn strip_hints_drops_mandatory_when_only_hints_were_mandatory() {
        use hickory_proto::rr::rdata::svcb::{IpHint, Mandatory, SvcParamKey, SvcParamValue, SVCB};
        use hickory_proto::rr::rdata::{A, HTTPS};
        use hickory_proto::rr::{Name, RData};
        use std::str::FromStr;

        let params = vec![
            (
                SvcParamKey::Mandatory,
                SvcParamValue::Mandatory(Mandatory(vec![SvcParamKey::Ipv4Hint])),
            ),
            (
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A::new(1, 2, 3, 4)])),
            ),
        ];
        let name = Name::from_str("example.com.").unwrap();
        let rec = Record::from_rdata(
            name.clone(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(1, name, params))),
        );

        let RData::HTTPS(https) = &strip_svc_ip_hints(&rec, true, true).data else {
            panic!("expected HTTPS rdata");
        };
        // An empty mandatory list is itself malformed, so it must be dropped.
        assert!(
            https.0.svc_params.is_empty(),
            "mandatory must be removed when only hint keys were listed"
        );
    }

    #[test]
    fn strip_hints_passes_through_non_svc_records() {
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{Name, RData};
        use std::str::FromStr;

        let rec = Record::from_rdata(
            Name::from_str("example.com.").unwrap(),
            300,
            RData::A(A::new(93, 184, 216, 34)),
        );
        let out = strip_svc_ip_hints(&rec, true, true);
        assert_eq!(out, rec, "non-HTTPS/SVCB records must be unchanged");
    }

    #[test]
    fn strip_hints_preserves_record_dns_class() {
        use hickory_proto::rr::DNSClass;

        // The rebuild path (`Record::from_rdata`) defaults the class to IN —
        // a record carrying another class must keep it through the strip.
        let mut rec = https_record_with_hints();
        rec.dns_class = DNSClass::CH;
        let stripped = strip_svc_ip_hints(&rec, true, true);
        assert_eq!(
            stripped.dns_class,
            DNSClass::CH,
            "rebuild must preserve the record's DNS class"
        );
    }

    #[test]
    fn strip_hints_handles_svcb_rdata() {
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        use hickory_proto::rr::RData;

        // The SVCB arm shares the strip logic with HTTPS but is a distinct
        // rdata variant — pin it so the match arm can't silently pass
        // SVCB records through unstripped.
        let mut rec = https_record_with_hints_named("svc.example.com.");
        let RData::HTTPS(https) = rec.data else {
            panic!("fixture must be HTTPS");
        };
        rec.data = RData::SVCB(https.0);

        let stripped = strip_svc_ip_hints(&rec, true, true);
        let RData::SVCB(svcb) = &stripped.data else {
            panic!("expected SVCB rdata");
        };
        let keys: Vec<&SvcParamKey> = svcb.svc_params.iter().map(|(k, _)| k).collect();
        assert!(!keys.contains(&&SvcParamKey::Ipv4Hint));
        assert!(!keys.contains(&&SvcParamKey::Ipv6Hint));
        assert!(keys.contains(&&SvcParamKey::Alpn));
    }

    #[test]
    fn record_owner_text_keeps_wire_labels_unlike_to_utf8() {
        // `Name::to_utf8` IDNA-decodes `xn--` labels, but the fake-IP
        // pool, hosts trie and skipper all key on the raw wire text that
        // `parse_question` produces — a unicode-form gate key would let
        // an `xn--` owner's hints leak past `fake_ip_active_for`.
        let name = Name::from_utf8("bücher.example").unwrap();
        let wire = record_owner_text(&name);
        assert_eq!(wire, "xn--bcher-kva.example");
        assert_ne!(
            wire,
            name.to_utf8().trim_end_matches('.'),
            "the unicode form must NOT be the gate key"
        );
    }

    #[test]
    fn parse_question_reads_qname_and_qtype() {
        let q = sample_query(0xbeef, 0x0001);
        let (name, qtype, _) = DnsServer::parse_question_for_test(&q[12..]).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(qtype, 1);
    }

    #[test]
    fn parse_question_rejects_malformed_input_table() {
        // Each row exercises a distinct rejection branch in `parse_question`.
        let cases: &[(&str, &[u8])] = &[
            // Label length byte 5 but only 2 bytes follow -> label-truncated error.
            ("truncated label", &[5u8, b'a', b'b']),
            // Just a name terminator, no type/class.
            ("missing qtype/qclass", &[3u8, b'a', b'b', b'c', 0x00]),
        ];

        // Collect instead of asserting per row so every case still runs and a
        // failure names every row that wrongly parsed.
        let accepted: Vec<&str> = cases
            .iter()
            .filter(|(_, bytes)| DnsServer::parse_question_for_test(bytes).is_ok())
            .map(|(label, _)| *label)
            .collect();

        assert!(
            accepted.is_empty(),
            "malformed questions must be rejected, but these parsed: {accepted:?}"
        );
    }

    #[test]
    fn build_response_a_record_has_correct_header_and_rdata() {
        let q = sample_query(0xabcd, 1);
        let resp = DnsServer::build_response_for_test(
            0xabcd,
            &q,
            1,
            std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            300,
        );
        // ID echoed
        assert_eq!(&resp[0..2], &[0xab, 0xcd]);
        // Flags = response + RA
        assert_eq!(&resp[2..4], &[0x81, 0x80]);
        // QDCOUNT=1, ANCOUNT=1
        assert_eq!(&resp[4..8], &[0x00, 0x01, 0x00, 0x01]);
        // Last 4 bytes of RDATA = the IPv4 octets.
        assert_eq!(&resp[resp.len() - 4..], &[192, 0, 2, 7]);
        // TTL is the four bytes immediately before RDLENGTH(2)+RDATA(4) = -10..-6
        assert_eq!(
            &resp[resp.len() - 10..resp.len() - 6],
            &300u32.to_be_bytes()
        );
    }

    #[test]
    fn build_response_aaaa_record_uses_16_byte_rdlength() {
        let q = sample_query(1, 28);
        let v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let resp = DnsServer::build_response_for_test(1, &q, 28, v6, 60);
        // The last 16 bytes are the v6 octets.
        if let std::net::IpAddr::V6(v6_addr) = v6 {
            assert_eq!(&resp[resp.len() - 16..], &v6_addr.octets());
        }
        // RDLENGTH at -18..-16 = 16.
        assert_eq!(&resp[resp.len() - 18..resp.len() - 16], &[0x00, 0x10]);
    }

    #[test]
    fn build_nxdomain_sets_rcode_3_and_zero_answers() {
        let q = sample_query(0x4242, 1);
        let resp = DnsServer::build_nxdomain_for_test(0x4242, &q);
        assert_eq!(&resp[0..2], &[0x42, 0x42], "ID echoed");
        // Flags low byte 0x83 → RA=1 + rcode=3 (NXDOMAIN)
        assert_eq!(resp[2], 0x81);
        assert_eq!(resp[3], 0x83);
        // ANCOUNT = 0
        assert_eq!(&resp[6..8], &[0x00, 0x00]);
    }

    #[test]
    fn build_noerror_empty_has_rcode_0_and_zero_answers() {
        let q = sample_query(7, 28);
        let resp = DnsServer::build_noerror_empty_for_test(7, &q);
        assert_eq!(resp[2], 0x81);
        assert_eq!(
            resp[3], 0x80,
            "low flag byte = RA=1, rcode=0 (NoError) — not NXDOMAIN"
        );
        assert_eq!(&resp[6..8], &[0x00, 0x00], "ANCOUNT must be zero");
    }

    #[tokio::test]
    async fn dns_tcp_bind_claims_same_port_as_udp() {
        let server = DnsServer::new(Arc::new(empty_resolver()), "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.unwrap();
        let addr = bound.local_addr().unwrap();
        let competing = tokio::net::TcpListener::bind(addr).await;
        assert!(
            competing.is_err(),
            "DNS bind must reserve TCP as well as UDP"
        );
        drop(bound);
        assert!(tokio::net::TcpListener::bind(addr).await.is_ok());
        assert!(UdpSocket::bind(addr).await.is_ok());
    }

    #[tokio::test]
    async fn dns_tcp_bind_failure_rolls_back_udp() {
        // The port must be provably bindable over both protocols before the
        // TCP listener takes it. Windows reserves excluded port ranges per
        // protocol (Hyper-V/WINNAT) — either protocol's allocator can walk
        // into the other's exclusion band. Alternate which side picks the
        // :0 port (matching DnsServer::bind()'s mechanism) so both allocators
        // sample independent counter positions. The kept socket is always a
        // TcpListener: DnsServer::bind() attempt 0 is UDP-first and tries to
        // TCP-bind the configured address; an occupied TCP port therefore
        // trips the rollback path regardless of which arm found the port.
        let mut occupied = None;
        let mut addr = None;
        'probe: for attempt in 0..16u32 {
            if attempt % 2 == 0 {
                // Even: TCP picks, UDP verifies. Keep the TCP listener as the
                // blocker — DnsServer::bind() attempt 0 (UDP-first) will try
                // to TCP-bind this port and fail, exercising the rollback path.
                let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let candidate = probe.local_addr().unwrap();
                if UdpSocket::bind(candidate).await.is_ok() {
                    occupied = Some(probe);
                    addr = Some(candidate);
                    break 'probe;
                }
            } else {
                // Odd: UDP picks, TCP verifies. Keep the TCP verify listener
                // (not the UDP pick socket) — same blocker invariant applies.
                // Cross-protocol independence means dropping the UDP socket
                // does not affect the TCP listener that holds the port.
                let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let candidate = probe_udp.local_addr().unwrap();
                if let Ok(probe_tcp) = tokio::net::TcpListener::bind(candidate).await {
                    drop(probe_udp);
                    occupied = Some(probe_tcp);
                    addr = Some(candidate);
                    break 'probe;
                }
            }
        }
        let addr = addr.expect("no port bindable over UDP and TCP after 16 alternating attempts");
        let _occupied = occupied.unwrap();
        let server = DnsServer::new(Arc::new(empty_resolver()), addr);
        let result = server.bind().await;
        assert!(
            result.is_err(),
            "occupied TCP port must fail the whole DNS bind"
        );
        // Windows defers closesocket of a reactor-registered socket to a
        // later poll drain — the rollback drop is issued but the port may not
        // be free until the runtime ticks, and under CI load that drain can
        // be starved for well over a second. Yield to pump the reactor, then
        // retry within a generous bound; a genuine leak never frees at all,
        // and any other error kind surfaces in the failure message.
        let mut freed = false;
        let mut last_err = None;
        for _ in 0..300 {
            match UdpSocket::bind(addr).await {
                Ok(_) => {
                    freed = true;
                    break;
                }
                Err(e) => last_err = Some(e),
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            freed,
            "failed bind leaked UDP port; last bind error: {last_err:?}"
        );
    }

    async fn tcp_frame(stream: &mut TcpStream, query: &[u8]) {
        stream.write_u16(query.len() as u16).await.unwrap();
        stream.write_all(query).await.unwrap();
    }

    async fn tcp_reply(stream: &mut TcpStream) -> Message {
        let length = stream.read_u16().await.unwrap() as usize;
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await.unwrap();
        Message::from_vec(&bytes).unwrap()
    }

    #[tokio::test]
    async fn dns_tcp_pipeline_reload_and_abort() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let mut bytes = [0; 512];
            for _ in 0..2 {
                let (len, source) = upstream.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..len]).unwrap();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_queries(request.queries.iter().cloned());
                response.metadata.response_code = ResponseCode::Refused;
                upstream
                    .send_to(&response.to_bytes().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        let resolver = Arc::new(crate::resolver::Resolver::new(
            vec![upstream_addr],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let bound = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap())
            .bind()
            .await
            .unwrap();
        let addr = bound.local_addr().unwrap();
        let slot = bound.resolver_slot();
        let task = tokio::spawn(bound.run());
        let mut stream = TcpStream::connect(addr).await.unwrap();
        tcp_frame(&mut stream, &sample_query(10, 16)).await;
        tcp_frame(&mut stream, &sample_query(11, 16)).await;
        for id in [10, 11] {
            let reply = tcp_reply(&mut stream).await;
            assert_eq!(reply.metadata.id, id);
            assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        }
        peer.await.unwrap();
        *slot.write() = ResolverGen {
            resolver: Arc::new(resolver_with_upstream_rcode(ResponseCode::NXDomain).await),
            enabled: true,
        };
        tcp_frame(&mut stream, &sample_query(12, 16)).await;
        assert_eq!(
            tcp_reply(&mut stream).await.metadata.response_code,
            ResponseCode::NXDomain
        );
        // Leave a partial prefix parked when the owner goes away.
        stream.write_all(&[0]).await.unwrap();
        task.abort();
        let _ = task.await;
        let mut byte = [0];
        let ended = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap();
        assert!(
            matches!(ended, Ok(0) | Err(_)),
            "client survived listener cancellation"
        );
        assert!(TcpListener::bind(addr).await.is_ok());
        assert!(UdpSocket::bind(addr).await.is_ok());
    }

    #[tokio::test]
    async fn dns_tcp_shared_budget_blocks_upstream_but_not_local_answers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let resolver = Arc::new(resolver_with_upstream_rcode(ResponseCode::Refused).await);
        let slot = new_resolver_slot(resolver);
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let held = budget.acquire().await.unwrap();
        let task = tokio::spawn(serve_tcp_stream(
            stream,
            Arc::clone(&slot),
            Arc::clone(&budget),
        ));
        tcp_frame(&mut client, &sample_query(30, 16)).await;
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), tcp_reply(&mut client))
                .await
                .is_err()
        );
        drop(held);
        assert_eq!(
            tcp_reply(&mut client).await.metadata.response_code,
            ResponseCode::Refused
        );
        let held = budget.acquire().await.unwrap();
        // IPv6-disabled answers are local even when all upstream slots are busy.
        *slot.write() = ResolverGen {
            resolver: Arc::new(crate::resolver::Resolver::new(
                Vec::new(),
                Vec::new(),
                DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                false,
            )),
            enabled: true,
        };
        tcp_frame(&mut client, &sample_query(31, 28)).await;
        let reply =
            tokio::time::timeout(std::time::Duration::from_secs(1), tcp_reply(&mut client)).await;
        drop(held);
        task.abort();
        let _ = task.await;
        assert!(reply.is_ok(), "local answer consumed upstream budget");
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn serve_tcp_stream_frames_queries_and_reloads_resolver() {
        let make = |ip| {
            let mut hosts = meow_trie::DomainTrie::new();
            hosts.insert(
                "example.com",
                crate::resolver::HostEntry::Addresses(vec![ip]),
            );
            Arc::new(crate::resolver::Resolver::new(
                Vec::new(),
                Vec::new(),
                DnsMode::Normal,
                hosts,
                true,
                true,
            ))
        };
        let slot = new_resolver_slot(make("10.0.0.1".parse().unwrap()));
        let (mut client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(serve_tcp_stream(
            server,
            Arc::clone(&slot),
            Arc::new(tokio::sync::Semaphore::new(1)),
        ));
        for octet in [1, 2] {
            *slot.write() = ResolverGen {
                resolver: make(format!("10.0.0.{octet}").parse().unwrap()),
                enabled: true,
            };
            let query = sample_query(octet as u16, 1);
            client.write_u16(query.len() as u16).await.unwrap();
            // Split input framing like a TCP fallback after a truncated UDP answer.
            client.write_all(&query[..5]).await.unwrap();
            client.write_all(&query[5..]).await.unwrap();
            let n = client.read_u16().await.unwrap();
            let mut response = vec![0; n as usize];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response[..2], &(octet as u16).to_be_bytes());
            assert_eq!(&response[response.len() - 4..], &[10, 0, 0, octet]);
            assert_eq!(response[2] & 2, 0, "TCP answer not truncated");
        }
        client.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn serve_tcp_clean_eof_shuts_down_after_response() {
        // A queued writer like lwIP needs ordered shutdown; flush alone is not
        // delivery. Record the ordering without requiring a privileged TUN.
        struct Queued {
            input: std::io::Cursor<Vec<u8>>,
            written: Vec<u8>,
            shut: bool,
        }
        impl AsyncRead for Queued {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.input).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for Queued {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                assert!(!self.shut);
                self.written.extend_from_slice(buf);
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                assert!(self.written.len() > 2);
                self.shut = true;
                std::task::Poll::Ready(Ok(()))
            }
        }
        let mut query = sample_query(42, 1);
        query[2] |= 0x08; // unsupported opcode is answered locally (NOTIMP)
        let mut frame = (query.len() as u16).to_be_bytes().to_vec();
        frame.extend(query);
        let mut stream = Queued {
            input: std::io::Cursor::new(frame),
            written: Vec::new(),
            shut: false,
        };
        serve_tcp_stream(
            &mut stream,
            new_resolver_slot(Arc::new(empty_resolver())),
            Arc::new(tokio::sync::Semaphore::new(1)),
        )
        .await
        .unwrap();
        assert!(
            stream.shut,
            "clean EOF must shut down queued output before drop"
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([stream.written[0], stream.written[1]])),
            stream.written.len() - 2
        );
        assert_eq!(&stream.written[2..4], &42u16.to_be_bytes());
    }

    #[tokio::test]
    async fn serve_tcp_buffered_stream_flushes_before_next_query() {
        let make = |ip| {
            let mut hosts = meow_trie::DomainTrie::new();
            hosts.insert(
                "example.com",
                crate::resolver::HostEntry::Addresses(vec![ip]),
            );
            Arc::new(crate::resolver::Resolver::new(
                Vec::new(),
                Vec::new(),
                DnsMode::Normal,
                hosts,
                true,
                true,
            ))
        };
        let slot = new_resolver_slot(make("10.0.0.1".parse().unwrap()));
        let (mut client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(serve_tcp_stream(
            tokio::io::BufStream::new(server),
            Arc::clone(&slot),
            Arc::new(tokio::sync::Semaphore::new(1)),
        ));
        for octet in [1, 2] {
            *slot.write() = ResolverGen {
                resolver: make(format!("10.0.0.{octet}").parse().unwrap()),
                enabled: true,
            };
            let query = sample_query(octet as u16, 1);
            client.write_u16(query.len() as u16).await.unwrap();
            // Split input framing like a TCP fallback after a truncated UDP answer.
            client.write_all(&query[..5]).await.unwrap();
            client.write_all(&query[5..]).await.unwrap();
            let n = tokio::time::timeout(std::time::Duration::from_millis(100), client.read_u16())
                .await
                .expect("buffered response must be flushed")
                .unwrap();
            let mut response = vec![0; n as usize];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response[..2], &(octet as u16).to_be_bytes());
            assert_eq!(&response[response.len() - 4..], &[10, 0, 0, octet]);
            assert_eq!(response[2] & 2, 0, "TCP answer not truncated");
        }
        client.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dns_tcp_partial_frame_times_out_and_releases_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        client.write_all(&[0]).await.unwrap();
        tokio::time::pause();
        let result = serve_tcp_stream(
            stream,
            new_resolver_slot(Arc::new(empty_resolver())),
            Arc::new(tokio::sync::Semaphore::new(1)),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn dns_tcp_truncated_frame_is_not_clean_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        client.write_all(&[0, 12, 1]).await.unwrap();
        client.shutdown().await.unwrap();
        let result = serve_tcp_stream(
            stream,
            new_resolver_slot(Arc::new(empty_resolver())),
            Arc::new(tokio::sync::Semaphore::new(1)),
        )
        .await;
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn dns_tcp_connection_cap_keeps_udp_responsive_and_releases_slots() {
        let resolver = Arc::new(crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            false,
        ));
        let bound = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap())
            .bind()
            .await
            .unwrap();
        let addr = bound.local_addr().unwrap();
        let task = tokio::spawn(bound.run());
        let mut clients = Vec::new();
        for id in 0..MAX_TCP_CONNECTIONS {
            let mut client = TcpStream::connect(addr).await.unwrap();
            tcp_frame(&mut client, &sample_query(id as u16, 28)).await;
            assert_eq!(tcp_reply(&mut client).await.metadata.id, id as u16);
            clients.push(client);
        }
        let mut waiting = TcpStream::connect(addr).await.unwrap();
        tcp_frame(&mut waiting, &sample_query(100, 28)).await;
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(50),
            tcp_reply(&mut waiting)
        )
        .await
        .is_err());
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&sample_query(101, 28), addr).await.unwrap();
        let mut bytes = [0; 512];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(1), udp.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(Message::from_vec(&bytes[..len]).unwrap().metadata.id, 101);
        drop(clients.pop());
        let reply =
            tokio::time::timeout(std::time::Duration::from_secs(1), tcp_reply(&mut waiting))
                .await
                .unwrap();
        assert_eq!(reply.metadata.id, 100);
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn ordered_refusal_visits_each_candidate_once_per_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let visits = Arc::new(AtomicUsize::new(0));
        let mut resolver = empty_resolver();
        resolver
            .set_response_rules(
                (0..32)
                    .map(|index| {
                        let visits = Arc::clone(&visits);
                        crate::response_policy::ResponseRule {
                            matcher: Arc::new(move |_| {
                                visits.fetch_add(1, Ordering::Relaxed);
                                index == 31
                            }),
                            query_types: vec![],
                            action: crate::response_policy::ResponseAction::Refused,
                        }
                    })
                    .collect(),
            )
            .unwrap();
        let query = sample_query(7, 1);
        let LocalAnswer::Answer(inline) = DnsServer::try_answer_local(&query, &resolver) else {
            panic!("expected local refusal");
        };
        assert_eq!(visits.swap(0, Ordering::Relaxed), 32);
        let asynchronous = DnsServer::handle_query(&query, &resolver).await.unwrap();
        assert_eq!(visits.load(Ordering::Relaxed), 32);
        assert_eq!(inline.response, asynchronous);
        assert_eq!(inline.response[3] & 15, 5);
    }

    #[tokio::test]
    async fn generic_policy_checks_edns_before_refusing_a_query() {
        let mut resolver = empty_resolver();
        resolver
            .set_response_rules(vec![crate::response_policy::ResponseRule {
                matcher: Arc::new(|_| true),
                query_types: vec![65],
                action: crate::response_policy::ResponseAction::Refused,
            }])
            .unwrap();
        let query = sample_edns_query(17, RecordType::HTTPS, false);
        let mut newer = Message::from_vec(&query).unwrap();
        newer.edns.as_mut().unwrap().set_version(1);
        let mut truncated = query.clone();
        truncated.truncate(truncated.len() - 1);
        for (packet, expected) in [
            (newer.to_vec().unwrap(), 16_u16),
            (truncated, 1),
            (query, 5),
        ] {
            // A matching rule makes even a generic-qtype packet locally
            // answerable (issue #974): `try_response_rule` runs
            // `parse_request` before the refusal, so FORMERR/BADVERS still
            // win — without spending an upstream permit.
            let LocalAnswer::Answer(inline) = DnsServer::try_answer_local(&packet, &resolver)
            else {
                panic!("a rule-matched generic query must answer locally");
            };
            let reply = DnsServer::handle_query(&packet, &resolver).await.unwrap();
            assert_eq!(inline.response, reply);
            let msg = Message::from_vec(&reply).unwrap();
            assert_eq!(u16::from(msg.metadata.response_code), expected);
        }
    }

    fn empty_resolver() -> crate::resolver::Resolver {
        crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        )
    }

    async fn resolver_with_upstream_rcode(code: ResponseCode) -> crate::resolver::Resolver {
        resolver_with_upstream_response(code, None).await
    }

    async fn resolver_with_upstream_response(
        code: ResponseCode,
        answer: Option<Record>,
    ) -> crate::resolver::Resolver {
        resolver_with_upstream_message(move |response| {
            response.metadata.response_code = code;
            if let Some(answer) = answer {
                response.add_answer(answer);
            }
        })
        .await
    }

    /// Bind a loopback UDP socket that answers the first query it receives
    /// with a response shaped by `build`, and return its address.
    async fn spawn_dns_responder(build: impl FnOnce(&mut Message) + Send + 'static) -> SocketAddr {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_queries(request.queries.iter().cloned());
            build(&mut response);
            upstream
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });
        addr
    }

    /// Spawn a loopback UDP "upstream" that answers the first query it
    /// receives with a response shaped by `build`, then exits.
    async fn resolver_with_upstream_message(
        build: impl FnOnce(&mut Message) + Send + 'static,
    ) -> crate::resolver::Resolver {
        let addr = spawn_dns_responder(build).await;
        crate::resolver::Resolver::new(
            vec![addr],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        )
    }

    async fn resolver_with_system_upstream_message(
        build: impl FnOnce(&mut Message) + Send + 'static,
    ) -> crate::resolver::Resolver {
        let addr = spawn_dns_responder(build).await;
        crate::system::update_system_nameservers(Some(vec![addr]));
        crate::resolver::Resolver::new_with_bootstrap(
            vec![crate::NameServerUrl::System],
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
            None,
            None,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn handle_query_rejects_malformed_packets_table() {
        // Malformed inputs must be rejected outright — no response is emitted.
        let short = vec![0u8; 5];
        let zero_questions = {
            // Valid 12-byte header but QDCOUNT (bytes [4..6]) left at zero.
            let mut q = vec![0u8; 12];
            q[0] = 0x12;
            q[1] = 0x34;
            q
        };
        let cases: [(&str, &[u8]); 2] = [
            ("packet shorter than the 12-byte header", &short),
            ("valid header with qdcount=0", &zero_questions),
        ];

        let resolver = empty_resolver();
        // Collect rather than assert per-case, so a failure in one case does
        // not stop the loop and hide the other case's result.
        let mut failures = Vec::new();
        for (label, packet) in cases {
            if DnsServer::handle_query(packet, &resolver).await.is_ok() {
                failures.push(label);
            }
        }
        assert!(
            failures.is_empty(),
            "handle_query must reject these malformed packets: {failures:?}"
        );
    }

    #[tokio::test]
    async fn handle_query_answers_formerr_for_multi_question() {
        // The hand-rolled builders answer exactly one question; a qdcount=2
        // query must get a FORMERR, never a response whose header counts
        // contradict its body.
        let mut q = sample_query(0x77aa, 1);
        q[5] = 2; // QDCOUNT = 2 (only one question actually present)
        let resolver = empty_resolver();
        let resp = DnsServer::handle_query(&q, &resolver)
            .await
            .expect("FORMERR response, not an error");
        assert_eq!(&resp[0..2], &[0x77, 0xaa], "ID echoed");
        assert_eq!(resp[2] & 0x80, 0x80, "QR=1");
        assert_eq!(resp[3] & 0x0F, 1, "RCODE=FORMERR");
        assert!(
            resp[4..12].iter().all(|&b| b == 0),
            "all header counts zero — no body follows"
        );
        assert_eq!(resp.len(), 12, "header-only response");
    }

    #[tokio::test]
    async fn handle_query_distinguishes_nodata_nxdomain_and_failure() {
        for (upstream, expected) in [
            (ResponseCode::NoError, ResponseCode::NoError),
            (ResponseCode::NXDomain, ResponseCode::NXDomain),
            (ResponseCode::ServFail, ResponseCode::ServFail),
        ] {
            let resolver = resolver_with_upstream_rcode(upstream).await;
            let response = DnsServer::handle_query(&sample_query(7, 1), &resolver)
                .await
                .unwrap();
            assert_eq!(response[3] & 0x0f, expected.low());
            assert_eq!(&response[6..8], &[0, 0]);
        }
    }

    #[tokio::test]
    async fn handle_query_address_without_upstream_returns_empty_servfail() {
        for qtype in [1, 28] {
            let response = DnsServer::handle_query(&sample_query(7, qtype), &empty_resolver())
                .await
                .unwrap();
            let response = Message::from_vec(&response).unwrap();
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert!(response.answers.is_empty());
            assert!(response.authorities.is_empty());
            assert!(
                response.additionals.is_empty(),
                "a local lookup failure must not masquerade as an upstream reply"
            );
        }
    }

    #[tokio::test]
    async fn handle_query_generic_preserves_upstream_response_code() {
        use hickory_proto::rr::rdata::TXT;
        use hickory_proto::rr::{Name, RData};

        for qtype in [RecordType::TXT, RecordType::MX, RecordType::HTTPS] {
            for code in [
                ResponseCode::NoError,
                ResponseCode::NXDomain,
                ResponseCode::ServFail,
                ResponseCode::Refused,
            ] {
                // A marker record in the upstream additional section proves
                // the response went through the relay — the local
                // SERVFAIL/FORMERR branches emit empty sections, so the
                // ServFail leg cannot pass vacuously.
                let resolver = resolver_with_upstream_message(move |response| {
                    response.metadata.response_code = code;
                    response.add_additional(Record::from_rdata(
                        Name::from_ascii("marker.example.").unwrap(),
                        60,
                        RData::TXT(TXT::new(vec!["upstream-marker".to_string()])),
                    ));
                })
                .await;
                let query = sample_query(7, u16::from(qtype));
                let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
                let response = Message::from_vec(&response).unwrap();
                assert_eq!(
                    response.metadata.response_code, code,
                    "query type {qtype}, upstream response {code}"
                );
                assert_eq!(response.metadata.id, 7);
                assert_eq!(response.queries, Message::from_vec(&query).unwrap().queries);
                assert!(response.answers.is_empty());
                assert_eq!(
                    response.additionals.len(),
                    1,
                    "upstream marker survived the relay for rcode {code}"
                );
            }
        }
    }

    #[tokio::test]
    async fn handle_query_generic_preserves_system_upstream_error_response() {
        use hickory_proto::rr::rdata::TXT;
        use hickory_proto::rr::{Name, RData};

        let _lock = crate::system::HOST_TEST.lock().await;
        let _restore = crate::system::RestoreHostServers;
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            // The additional-section marker distinguishes a relayed upstream
            // error response from the listener's local empty SERVFAIL.
            let resolver = resolver_with_system_upstream_message(move |response| {
                response.metadata.response_code = code;
                response.add_additional(Record::from_rdata(
                    Name::from_ascii("marker.example.").unwrap(),
                    60,
                    RData::TXT(TXT::new(vec!["upstream-marker".to_string()])),
                ));
            })
            .await;
            let query = sample_query(7, u16::from(RecordType::TXT));
            let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
            let response = Message::from_vec(&response).unwrap();
            assert_eq!(response.metadata.response_code, code);
            assert_eq!(
                response.additionals.len(),
                1,
                "system upstream sections must survive the relay for rcode {code}"
            );
        }
    }

    #[tokio::test]
    async fn handle_query_address_preserves_system_upstream_error_response() {
        use hickory_proto::rr::rdata::TXT;
        use hickory_proto::rr::{Name, RData};

        let _lock = crate::system::HOST_TEST.lock().await;
        let _restore = crate::system::RestoreHostServers;
        for qtype in [RecordType::A, RecordType::AAAA] {
            for code in [ResponseCode::ServFail, ResponseCode::Refused] {
                // The additional-section marker distinguishes a relayed
                // upstream error response from the listener's local empty
                // SERVFAIL, which is what REFUSED otherwise collapses into.
                let resolver = resolver_with_system_upstream_message(move |response| {
                    response.metadata.response_code = code;
                    response.add_additional(Record::from_rdata(
                        Name::from_ascii("marker.example.").unwrap(),
                        60,
                        RData::TXT(TXT::new(vec!["upstream-marker".to_string()])),
                    ));
                })
                .await;
                let query = sample_query(7, u16::from(qtype));
                let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
                let response = Message::from_vec(&response).unwrap();
                assert_eq!(
                    response.metadata.response_code, code,
                    "query type {qtype}, upstream response {code}"
                );
                assert_eq!(response.metadata.id, 7);
                assert_eq!(response.queries, Message::from_vec(&query).unwrap().queries);
                assert_eq!(
                    response.additionals.len(),
                    1,
                    "system upstream sections must survive the address relay for rcode {code}"
                );
            }
        }
    }

    /// A system upstream that truncates every UDP answer, then serves a
    /// large REFUSED over TCP. The two query types keep the two listener
    /// probes below in separate cache buckets.
    async fn resolver_with_truncating_system_refused() -> crate::resolver::Resolver {
        use hickory_proto::rr::rdata::TXT;
        use hickory_proto::rr::{Name, RData};

        let (tcp, udp, addr) = crate::system::bind_dual_loopback().await;
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_queries(request.queries.iter().cloned());
                response.metadata.truncation = true;
                udp.send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let len = stream.read_u16().await.unwrap() as usize;
                let mut wire = vec![0u8; len];
                stream.read_exact(&mut wire).await.unwrap();
                let request = Message::from_bytes(&wire).unwrap();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_queries(request.queries.iter().cloned());
                response.metadata.response_code = ResponseCode::Refused;
                for i in 0..24u8 {
                    response.add_additional(Record::from_rdata(
                        Name::from_ascii(format!("extra{i}.example.")).unwrap(),
                        60,
                        RData::TXT(TXT::new(vec!["large-upstream-error-section".into()])),
                    ));
                }
                let wire = response.to_bytes().unwrap();
                assert!(
                    wire.len() > 512,
                    "fixture must exceed the classic UDP bound"
                );
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            }
        });
        crate::system::update_system_nameservers(Some(vec![addr]));
        crate::resolver::Resolver::new_with_bootstrap(
            vec![crate::NameServerUrl::System],
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
            None,
            None,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn udp_error_relay_is_truncated_but_tcp_stays_full_sized() {
        let _lock = crate::system::HOST_TEST.lock().await;
        let _restore = crate::system::RestoreHostServers;
        let resolver = resolver_with_truncating_system_refused().await;

        let udp = DnsServer::handle_query(&sample_query(7, u16::from(RecordType::A)), &resolver)
            .await
            .unwrap();
        assert!(
            udp.len() <= 512,
            "plain-UDP relay exceeded the classic bound: {} bytes",
            udp.len()
        );
        assert_ne!(udp[2] & 0x02, 0, "truncated UDP relay must set TC");
        assert_eq!(udp[3] & 0x0f, ResponseCode::Refused.low());

        // The fitting decision belongs to the datagram hop. The same upstream
        // error relayed on the TCP serving path remains the full response.
        let tcp = DnsServer::handle_query_charged(
            &sample_query(8, u16::from(RecordType::AAAA)),
            &resolver,
            None,
        )
        .await
        .unwrap();
        assert!(tcp.len() > 512, "TCP relay must remain full-sized");
        assert_eq!(tcp[2] & 0x02, 0, "TCP relay must not be marked truncated");
    }

    #[tokio::test]
    async fn address_error_relay_preserves_badvers_validation() {
        let _lock = crate::system::HOST_TEST.lock().await;
        let _restore = crate::system::RestoreHostServers;
        let resolver = resolver_with_system_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::Refused;
        })
        .await;
        let mut query = Message::from_vec(&sample_edns_query(7, RecordType::A, false)).unwrap();
        query.edns.as_mut().unwrap().set_version(1);
        let query = query.to_vec().unwrap();

        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert!(
            matches!(
                response.metadata.response_code,
                ResponseCode::BADVERS | ResponseCode::BADSIG
            ),
            "EDNS version validation must win over relaying REFUSED, got {:?}",
            response.metadata.response_code
        );
        assert_eq!(response.edns.unwrap().version(), 0);
    }

    #[tokio::test]
    async fn handle_query_generic_preserves_txt_answer() {
        use hickory_proto::rr::rdata::TXT;
        use hickory_proto::rr::{Name, RData};

        let answer = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            123,
            RData::TXT(TXT::new(vec!["forwarded TXT answer".to_string()])),
        );
        let resolver =
            resolver_with_upstream_response(ResponseCode::NoError, Some(answer.clone())).await;
        let query = sample_query(7, u16::from(RecordType::TXT));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();

        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0], answer);
        // Record equality ignores TTL.
        assert_eq!(response.answers[0].ttl, answer.ttl);
    }

    #[tokio::test]
    async fn handle_query_generic_without_upstream_returns_servfail() {
        let query = sample_query(7, u16::from(RecordType::TXT));
        let response = DnsServer::handle_query(&query, &empty_resolver())
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn handle_query_generic_forwards_wire_faithful_name() {
        // A QNAME label containing a literal '.' byte is ONE label on the
        // wire, and a label may carry bytes that are not valid UTF-8.
        // Re-parsing the lossy text form would ask the upstream for a
        // different name than the question echoed back, so the relay
        // forwards the decoded `Name` itself.
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let _ = tx.send(request.queries[0].name.clone());
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_queries(request.queries.iter().cloned());
            response.metadata.response_code = ResponseCode::NoError;
            upstream
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });
        let resolver = crate::resolver::Resolver::new(
            vec![addr],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        );

        // QNAME: 3"a.b" 2<0xFF 0xFE> 7"example" 3"com" 0 — the dot lives
        // INSIDE label 1, and label 2 carries bytes that are not valid
        // UTF-8 at all. The lossy text form `parse_question` produces
        // would render it as "a.b.\u{FFFD}\u{FFFD}.example.com" —
        // re-parsing that would ask the upstream for a different name
        // than the question echoed back. The relay forwards the decoded
        // `Name` instead, so the upstream sees the label boundaries and
        // bytes the client actually sent.
        let mut query = Vec::new();
        query.extend_from_slice(&0xBEEFu16.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00]); // RD=1
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        query.push(3);
        query.extend_from_slice(b"a.b");
        query.push(2);
        query.extend_from_slice(&[0xFF, 0xFE]);
        query.push(7);
        query.extend_from_slice(b"example");
        query.push(3);
        query.extend_from_slice(b"com");
        query.push(0);
        query.extend_from_slice(&u16::from(RecordType::TXT).to_be_bytes());
        query.extend_from_slice(&[0x00, 0x01]);

        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NoError,
            "upstream answered — the relay ran"
        );
        // The echoed question must also carry the true wire name.
        let echoed_labels: Vec<&[u8]> = response.queries[0].name.iter().collect();
        assert_eq!(echoed_labels[0], b"a.b");

        let upstream_name = rx.await.expect("upstream saw the query");
        let labels: Vec<&[u8]> = upstream_name.iter().collect();
        assert_eq!(
            labels,
            [b"a.b".as_slice(), &[0xFF, 0xFE], b"example", b"com"],
            "label boundaries and raw bytes must reach upstream byte-for-byte"
        );
    }

    #[tokio::test]
    async fn handle_query_generic_gates_on_text_domain_but_sends_wire_name() {
        use crate::resolver::FallbackFilter;
        use crate::upstream::{HostOrIp, NameServerUrl};

        // `forward_generic`'s central invariant: `domain` — the lossy
        // text form `parse_question` produces — keys the text gates
        // (fallback-filter domain trie, nameserver-policy), while
        // `query_name` is the wire-faithful `Name` sent upstream. A
        // fallback-filter entry matching the TEXT form of a
        // literal-dot-label name must route the query to the fallback
        // pool, and the fallback upstream must still see `a.b` as one
        // label — not two labels re-split from the text.
        let fallback_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_sock.local_addr().unwrap();
        let main_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let main_addr = main_sock.local_addr().unwrap();

        // Any datagram reaching the main pool means the gate keyed on
        // the wrong form.
        let (hit_tx, mut hit_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if main_sock.recv_from(&mut buf).await.is_ok() {
                let _ = hit_tx.send(());
            }
        });
        let (name_tx, name_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = fallback_sock.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let _ = name_tx.send(request.queries[0].name.clone());
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_queries(request.queries.iter().cloned());
            response.metadata.response_code = ResponseCode::NoError;
            fallback_sock
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let mut ff_domain = meow_trie::DomainTrie::new();
        // Exact match against the TEXT form parse_question yields for
        // the wire name "a.b"."example"."com".
        ff_domain.insert("a.b.example.com", ());
        let resolver = crate::resolver::Resolver::new_with_bootstrap(
            vec![NameServerUrl::Udp {
                addr: HostOrIp::Ip(main_addr.ip()),
                port: main_addr.port(),
            }],
            vec![NameServerUrl::Udp {
                addr: HostOrIp::Ip(fallback_addr.ip()),
                port: fallback_addr.port(),
            }],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
            None,
            Some(FallbackFilter {
                geoip_enabled: false,
                geoip_code: "CN".to_string(),
                ipcidr: vec![],
                domain: ff_domain,
                geoip_reader: None,
            }),
        )
        .await
        .unwrap();

        // QNAME: 3"a.b" 7"example" 3"com" 0 — one label holding a dot.
        let mut query = Vec::new();
        query.extend_from_slice(&0xCAFEu16.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00]);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        query.push(3);
        query.extend_from_slice(b"a.b");
        query.push(7);
        query.extend_from_slice(b"example");
        query.push(3);
        query.extend_from_slice(b"com");
        query.push(0);
        query.extend_from_slice(&u16::from(RecordType::TXT).to_be_bytes());
        query.extend_from_slice(&[0x00, 0x01]);

        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NoError,
            "the fallback tier answered — the text gate routed correctly"
        );
        let upstream_name = name_rx.await.expect("fallback upstream saw the query");
        let labels: Vec<&[u8]> = upstream_name.iter().collect();
        assert_eq!(
            labels[0], b"a.b",
            "the fallback upstream must receive the wire-faithful name"
        );
        assert!(
            hit_rx.try_recv().is_err(),
            "the domain gate must key on the text form — main pool untouched"
        );
    }

    /// Build a wire-format query with an EDNS OPT record attached.
    fn sample_edns_query(id: u16, qtype: RecordType, dnssec_ok: bool) -> Vec<u8> {
        sample_edns_query_named(id, "example.com.", qtype, dnssec_ok)
    }

    fn sample_edns_query_named(id: u16, name: &str, qtype: RecordType, dnssec_ok: bool) -> Vec<u8> {
        use hickory_proto::op::Query;
        use hickory_proto::rr::Name;

        let mut q = Message::new(id, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        let mut edns = Edns::new();
        edns.set_dnssec_ok(dnssec_ok);
        edns.set_max_payload(1400);
        q.edns = Some(edns);
        q.to_vec().unwrap()
    }

    #[tokio::test]
    async fn handle_query_generic_relays_authority_and_additionals() {
        use hickory_proto::rr::rdata::{A, MX, SOA};
        use hickory_proto::rr::{Name, RData};

        let mx = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::MX(MX::new(10, Name::from_ascii("mail.example.com.").unwrap())),
        );
        let soa = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.com.").unwrap(),
                Name::from_ascii("hostmaster.example.com.").unwrap(),
                1,
                7200,
                3600,
                1209600,
                300,
            )),
        );
        let glue = Record::from_rdata(
            Name::from_ascii("mail.example.com.").unwrap(),
            300,
            RData::A(A::new(192, 0, 2, 1)),
        );
        let expected_soa = soa.clone();
        let expected_glue = glue.clone();
        let resolver = resolver_with_upstream_message(move |response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.add_answer(mx);
            response.add_authority(soa);
            response.add_additional(glue);
        })
        .await;

        let query = sample_query(7, u16::from(RecordType::MX));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();

        // Assert the upstream path actually answered before checking
        // sections — a local SERVFAIL emits empty sections and would make
        // the checks below vacuous.
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.authorities.len(),
            1,
            "authority section (negative-cache SOA) must be relayed verbatim"
        );
        assert_eq!(
            response.additionals.len(),
            1,
            "additional section (MX/SRV glue) must be relayed verbatim"
        );
        assert_eq!(response.authorities[0], expected_soa);
        assert_eq!(response.additionals[0], expected_glue);
    }

    #[tokio::test]
    async fn handle_query_generic_relays_upstream_flags() {
        // TC is deliberately left out: the DNS client layer retries
        // truncated UDP answers over TCP before `handle_generic_forward`
        // ever sees them (client.rs exchange), so no message with TC set
        // reaches this path over a UDP-only upstream. Whatever TC a
        // post-retry message still carries is relayed verbatim like the
        // rest of the flag word.
        let resolver = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.metadata.authoritative = true;
            response.metadata.authentic_data = true;
        })
        .await;

        let query = sample_query(7, u16::from(RecordType::TXT));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();

        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NoError,
            "upstream answered — the local SERVFAIL path clears AA anyway"
        );
        assert!(response.metadata.authoritative, "AA relayed");
        assert!(
            !response.metadata.authentic_data,
            "AD is gated on the client asking for DNSSEC (RFC 6840 §5.8)"
        );
        assert!(response.metadata.recursion_available, "RA=1");
    }

    #[tokio::test]
    async fn handle_query_generic_passes_ad_when_client_asked() {
        for (label, query) in [
            (
                "DO bit in request EDNS",
                sample_edns_query(7, RecordType::TXT, true),
            ),
            // AD bit set directly in the request flag word.
            ("AD bit in request flags", {
                let mut q = sample_query(8, u16::from(RecordType::TXT));
                q[3] |= 0x20;
                q
            }),
        ] {
            let resolver = resolver_with_upstream_message(|response| {
                response.metadata.response_code = ResponseCode::NoError;
                response.metadata.authentic_data = true;
            })
            .await;
            let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
            let response = Message::from_vec(&response).unwrap();
            assert!(
                response.metadata.authentic_data,
                "{label}: upstream AD must reach a client that asked"
            );
        }

        // The gate is `&=`, not assignment: an upstream that never asserted
        // AD must not have it fabricated just because the client asked.
        let resolver = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.metadata.authentic_data = false;
        })
        .await;
        let query = sample_edns_query(9, RecordType::TXT, true);
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            !response.metadata.authentic_data,
            "AD must not be fabricated when the upstream never asserted it"
        );
    }

    #[tokio::test]
    async fn handle_query_notimp_for_non_query_opcode() {
        // A forwarding resolver serves opcode QUERY only — a Status packet
        // gets NOTIMP, answered in the preamble without an upstream lookup.
        // The response still echoes the request's opcode (RFC 1035).
        let mut q = sample_query(9, u16::from(RecordType::TXT));
        // 0x87 clears the 4-bit opcode field, preserving QR/AA/TC/RD.
        q[2] = (q[2] & 0x87) | (2 << 3); // opcode=Status(2)
        for resolver in [
            resolver_with_upstream_message(|response| {
                response.metadata.response_code = ResponseCode::NoError;
            })
            .await,
            empty_resolver(),
        ] {
            let response = DnsServer::handle_query(&q, &resolver).await.unwrap();
            let response = Message::from_vec(&response).unwrap();
            assert_eq!(
                response.metadata.response_code,
                ResponseCode::NotImp,
                "non-QUERY opcodes get NOTIMP"
            );
            assert_eq!(
                response.metadata.op_code,
                OpCode::Status,
                "the response echoes the request's opcode"
            );
        }
    }

    #[tokio::test]
    async fn handle_query_generic_echoes_request_rd_and_cd() {
        // Upstream claims RD=0/CD=0 (it echoes whatever our forward query
        // sent); the client asked RD=1, so the response must reflect the
        // client's request bits, not the upstream hop's.
        let resolver = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.metadata.recursion_desired = false;
            response.metadata.checking_disabled = false;
        })
        .await;

        // sample_query sets flags 0x0100 → RD=1, CD=0.
        let query = sample_query(7, u16::from(RecordType::TXT));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.metadata.recursion_desired, "RD echoes request");
        assert!(!response.metadata.checking_disabled, "CD echoes request");

        // CD=1 in the request must likewise echo through.
        let mut cd_query = sample_query(8, u16::from(RecordType::TXT));
        cd_query[3] |= 0x10; // CD bit
        let resolver2 = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::NoError;
        })
        .await;
        let response = DnsServer::handle_query(&cd_query, &resolver2)
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.metadata.checking_disabled, "CD=1 echoes request");
    }

    #[tokio::test]
    async fn handle_query_generic_drops_upstream_edns_when_request_has_none() {
        let resolver = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            response.edns = Some(edns);
        })
        .await;

        // sample_query has ARCOUNT=0 — no OPT record.
        let query = sample_query(7, u16::from(RecordType::TXT));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NoError,
            "upstream answer must have arrived — SERVFAIL also yields edns=None here"
        );
        assert!(
            response.edns.is_none(),
            "upstream OPT is hop-bound and must not leak to a non-EDNS client"
        );
    }

    #[tokio::test]
    async fn handle_query_generic_synthesizes_edns_when_request_has_one() {
        let resolver = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            // Upstream OPT advertises a big buffer and DO=0 — none of that
            // describes our hop to the client.
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            response.edns = Some(edns);
        })
        .await;

        let query = sample_edns_query(7, RecordType::TXT, true);
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NoError,
            "upstream answer must have arrived — the SERVFAIL branch synthesizes the same OPT"
        );
        let edns = response
            .edns
            .expect("request had EDNS → response OPT required (RFC 6891)");
        assert!(
            edns.flags().dnssec_ok,
            "response DO echoes the request's DO bit"
        );
        assert_eq!(
            edns.max_payload(),
            1232,
            "synthesized OPT advertises the flag-day payload, not the upstream's hop-bound size"
        );
        assert_eq!(edns.version(), 0, "EDNS version 0");
    }

    #[tokio::test]
    async fn handle_query_generic_badvers_for_newer_edns_version() {
        // RFC 6891 §6.1.3: a request with EDNS version > 0 gets BADVERS
        // (extended rcode 16) with a version-0 OPT — never a lookup.
        use hickory_proto::op::Query;
        use hickory_proto::rr::Name;

        let mut q = Message::new(7, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.metadata.checking_disabled = true;
        q.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::TXT,
        ));
        let mut edns = Edns::new();
        edns.set_version(1);
        edns.set_dnssec_ok(true);
        q.edns = Some(edns);
        let query = q.to_vec().unwrap();

        // No upstream configured — the BADVERS path must not even try.
        let response = DnsServer::handle_query(&query, &empty_resolver())
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        // BADVERS and BADSIG share wire value 16; hickory decodes it as
        // BADSIG. The wire encoding is what matters.
        assert!(
            matches!(
                response.metadata.response_code,
                ResponseCode::BADVERS | ResponseCode::BADSIG
            ),
            "extended rcode 16 (BADVERS)"
        );
        let edns = response
            .edns
            .expect("BADVERS carries a response OPT for an EDNS request");
        assert_eq!(edns.version(), 0, "BADVERS carries a version-0 OPT");
        assert_eq!(
            edns.max_payload(),
            1232,
            "BADVERS OPT uses the same synthesized shape as the relay path"
        );
        assert!(edns.flags().dnssec_ok, "request DO bit echoes");
        assert_eq!(response.metadata.id, 7);
        assert!(
            response.metadata.recursion_desired
                && response.metadata.checking_disabled
                && response.metadata.recursion_available,
            "request bits echo on the BADVERS path too"
        );
        assert_eq!(response.queries.len(), 1, "question echoed");
    }

    #[tokio::test]
    async fn handle_query_generic_formerr_for_hickory_rejected_request() {
        // `parse_question` only validates the question; a malformed record
        // section makes `Message::from_vec` fail — the answer is FORMERR,
        // and no upstream round-trip is spent on it.
        //
        // Case 1: ARCOUNT=1 with truncated record bytes. Note this
        // particular fixture now trips the impossible-count pre-gate
        // (1 RR cannot fit in 3 trailing bytes) rather than the hickory
        // parse — same FORMERR on the wire; kept to pin the OPT echo.
        let mut q = sample_query(9, u16::from(RecordType::TXT));
        q[11] = 1; // ARCOUNT = 1
        q.extend_from_slice(&[0xC0, 0x0C, 0xFF]); // truncated record
        let response = DnsServer::handle_query(&q, &empty_resolver())
            .await
            .unwrap();
        assert_eq!(response[3] & 0x0F, 1, "RCODE=FORMERR");
        assert_eq!(&response[0..2], &[0x00, 0x09], "ID echoed");
        // The request carried an additional record, so the header-only
        // FORMERR must still carry a minimal response OPT — a 12-byte
        // header plus the 11-byte canned OPT, nothing more.
        assert_eq!(
            response.len(),
            23,
            "FORMERR = 12-byte header + minimal response OPT"
        );
        let parsed = Message::from_vec(&response).unwrap();
        assert!(
            parsed.edns.is_some(),
            "request had an additional section — the error must echo an OPT"
        );

        // Case 2: gate-legal counts (one 11-byte record exactly fits the
        // tail) but malformed CONTENT hickory rejects — an OPT-typed
        // record in the answer section (OPT is legal only in additional).
        // This keeps the `Message::from_vec` FORMERR arm itself covered.
        let mut q = sample_query(10, u16::from(RecordType::TXT));
        q[7] = 1; // ANCOUNT = 1
                  // root name + OPT type + class + ttl + rdlen=0 — 11 bytes, the
                  // record fits the byte budget but fails section validation.
        q.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        // Both FORMERR producers emit identical bytes, so pin directly
        // that this fixture reaches the hickory arm, not the count gate.
        assert!(matches!(
            Message::from_vec(&q),
            Err(DecodeError::RecordNotInAdditionalSection(RecordType::OPT))
        ));
        let response = DnsServer::handle_query(&q, &empty_resolver())
            .await
            .unwrap();
        assert_eq!(response[3] & 0x0F, 1, "RCODE=FORMERR");
        assert_eq!(&response[0..2], &[0x00, 0x0A], "ID echoed");
        assert_eq!(response.len(), 12, "no additional section → no OPT");
    }

    #[tokio::test]
    async fn handle_query_generic_formerr_for_impossible_record_counts() {
        // AN/NS/AR counts feed a `Vec::with_capacity` inside the hickory
        // decode. A record needs at least 11 wire bytes (one-byte root
        // name + 10-byte record header), so a count that exceeds the
        // datagram's capacity is malformed input — FORMERR before the
        // decoder reserves megabytes. (The wire outcome matches what
        // hickory would produce at record-read EOF; the gate just fails
        // without the allocation.)
        let mut q = sample_query(10, u16::from(RecordType::TXT));
        q[6] = 0xFF;
        q[7] = 0xFF; // ANCOUNT = 65535
        let response = DnsServer::handle_query(&q, &empty_resolver())
            .await
            .unwrap();
        assert_eq!(response[3] & 0x0F, 1, "RCODE=FORMERR");
        assert_eq!(&response[0..2], &[0x00, 0x0A], "ID echoed");
    }

    #[tokio::test]
    async fn handle_query_drops_response_packets_silently() {
        // A stray QR=1 datagram with a well-formed question is a response,
        // not a query — it must not spend an upstream round-trip, and it
        // must not be *answered* either: every reply is itself QR=1, so
        // answering a response would ping-pong forever between two
        // forwarding resolvers (or self-loop via a spoofed source). Wire
        // silence is the correct behavior on both the task path and the
        // inline probe.
        for qtype in [u16::from(RecordType::TXT), 1] {
            let mut q = sample_query(9, qtype);
            q[2] |= 0x80; // QR=1
            let resolver = empty_resolver();
            assert!(
                DnsServer::handle_query(&q, &resolver).await.is_err(),
                "qtype {qtype}: a response packet must be dropped, not answered"
            );
            assert!(
                matches!(
                    DnsServer::try_answer_local(&q, &resolver),
                    LocalAnswer::Drop
                ),
                "qtype {qtype}: the inline probe must drop it identically"
            );
        }
    }

    #[tokio::test]
    async fn handle_query_notimp_for_non_in_class() {
        // A CHAOS-class question (version.bind et al.) cannot be forwarded
        // as IN and echoed back as CH — answer NOTIMP instead of a
        // mixed-class lie.
        for qtype in [u16::from(RecordType::TXT), 1] {
            let mut q = sample_query(11, qtype);
            let n = q.len();
            q[n - 2] = 0x00;
            q[n - 1] = 0x03; // QCLASS CH
            let response = DnsServer::handle_query(&q, &empty_resolver())
                .await
                .unwrap();
            assert_eq!(
                response[3] & 0x0F,
                4,
                "RCODE=NOTIMP for qclass CH (qtype {qtype})"
            );
        }
    }

    #[tokio::test]
    async fn handle_query_drops_compressed_qname() {
        // A leading QNAME cannot legally contain a compression pointer —
        // there is nothing before it to point at. `parse_question` rejects
        // the top-two-bits length bytes so it cannot see a different name
        // than hickory would on the same packet.
        let mut q = sample_query(12, u16::from(RecordType::TXT));
        q[12] = 0xC0; // label-length byte becomes a pointer marker
        assert!(
            DnsServer::handle_query(&q, &empty_resolver())
                .await
                .is_err(),
            "compressed qname is dropped like other malformed questions"
        );
    }

    #[tokio::test]
    async fn handle_query_generic_servfail_for_extended_rcode_without_edns() {
        // The extended rcode's high bits only travel inside an OPT record.
        // A non-EDNS client asking a resolver that answered BADVERS/BADCOOKIE
        // would otherwise read the meaningless low nibble (BADVERS.low()=0
        // → NOERROR). SERVFAIL is honest instead.
        let resolver = resolver_with_upstream_message(|response| {
            response.metadata.response_code = ResponseCode::BADVERS;
            // The upstream needs its own OPT for the high bits to reach us
            // on the wire — without it emit only writes the low nibble.
            response.edns = Some(Edns::new());
        })
        .await;

        // sample_query carries no EDNS → no response OPT can hold rcode_high.
        let query = sample_query(7, u16::from(RecordType::TXT));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert!(response.edns.is_none(), "non-EDNS client gets no OPT");
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::ServFail,
            "an inexpressible extended rcode becomes SERVFAIL, not a lying low nibble"
        );
    }

    #[tokio::test]
    async fn handle_query_generic_drops_tsig_and_sig_records() {
        // Without hickory's `__dnssec` feature an upstream TSIG rides
        // through `additionals` — it must not reach the client (the MAC
        // describes our hop, and a TSIG may not precede the OPT record).
        use hickory_proto::rr::rdata::tsig::{TsigAlgorithm, TSIG};
        use hickory_proto::rr::{Name, RData};

        let tsig = Record::from_rdata(
            Name::from_ascii("key.example.").unwrap(),
            0,
            RData::TSIG(TSIG::new(
                TsigAlgorithm::HmacSha256,
                0,
                300,
                vec![0xAA; 16],
                0,
                None,
                vec![],
            )),
        );
        // A wire SIG(24) decodes as `RData::Unknown` without `__dnssec` —
        // its `record_type()` is still SIG and must hit the same strip.
        let sig = Record::from_rdata(
            Name::from_ascii("sig.example.").unwrap(),
            0,
            RData::Unknown {
                code: RecordType::SIG,
                rdata: hickory_proto::rr::rdata::NULL::with(vec![0x01, 0x02]),
            },
        );
        // Benign glue must survive — only hop signatures get stripped.
        let glue = Record::from_rdata(
            Name::from_ascii("ns.example.com.").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 53))),
        );
        let resolver = resolver_with_upstream_message(move |response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.add_additional(tsig);
            response.add_additional(sig);
            response.add_additional(glue);
        })
        .await;

        let query = sample_edns_query(7, RecordType::TXT, false);
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NoError,
            "upstream answer must have arrived — SERVFAIL shows empty additionals too"
        );
        assert!(
            response
                .additionals
                .iter()
                .all(|r| !matches!(r.record_type(), RecordType::TSIG | RecordType::SIG)),
            "upstream TSIG/SIG records must not be relayed to the client"
        );
        assert!(
            response
                .additionals
                .iter()
                .any(|r| matches!(r.data, RData::A(_))),
            "benign glue records pass the strip untouched"
        );
        assert!(
            response.edns.is_some(),
            "the per-hop OPT is still synthesized after the strip"
        );
    }

    #[tokio::test]
    async fn handle_query_generic_servfail_echoes_request_cd() {
        // The no-upstream SERVFAIL branch echoes CD like the relay branch.
        let mut q = sample_query(8, u16::from(RecordType::TXT));
        q[3] |= 0x10; // CD=1
        let response = DnsServer::handle_query(&q, &empty_resolver())
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(response.metadata.checking_disabled, "SERVFAIL echoes CD");
        assert_eq!(response.queries, Message::from_vec(&q).unwrap().queries);
    }

    /// Fake-IP mode: HTTPS/SVCB records carrying `ipv4hint`/`ipv6hint`
    /// leak the real origin IP — the strip must reach records in the
    /// authority and additional sections, not just the answer section.
    #[tokio::test]
    async fn handle_query_generic_strips_svc_hints_across_sections() {
        use crate::fakeip::MemoryStore;
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        use hickory_proto::rr::RData;

        let addr = spawn_dns_responder(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.add_answer(https_record_with_hints());
            response.add_authority(https_record_with_hints());
            response.add_additional(https_record_with_hints());
            // An HTTPS record owned by a hosts-mapped (non-faked) name —
            // its hints are legitimate and must survive the strip.
            response.add_additional(https_record_with_hints_named("static.test."));
        })
        .await;
        // A hosts-trie mapping is an explicit override: "static.test" is
        // never faked even in FakeIp mode.
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "static.test",
            vec![std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))].into(),
        );
        let mut resolver = crate::resolver::Resolver::new(
            vec![addr],
            Vec::new(),
            DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        resolver.set_fakeip_v4(Arc::new(
            crate::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));

        let query = sample_query(7, u16::from(RecordType::HTTPS));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();

        for (section, records) in [
            ("answers", &response.answers),
            ("authorities", &response.authorities),
        ] {
            assert_eq!(records.len(), 1, "{section}");
            let RData::HTTPS(https) = &records[0].data else {
                panic!("{section}: expected HTTPS rdata");
            };
            let keys: Vec<&SvcParamKey> = https.0.svc_params.iter().map(|(k, _)| k).collect();
            assert!(
                !keys.contains(&&SvcParamKey::Ipv4Hint) && !keys.contains(&&SvcParamKey::Ipv6Hint),
                "{section}: ip hints must be stripped in fake-IP mode"
            );
            assert!(
                keys.contains(&&SvcParamKey::Alpn),
                "{section}: non-hint params are preserved"
            );
        }

        // The additionals carry two records: the faked example.com one is
        // stripped, the hosts-mapped (non-faked) static.test one keeps its
        // hints — the gate follows the record's owner, not the qname.
        assert_eq!(response.additionals.len(), 2);
        for rec in &response.additionals {
            let RData::HTTPS(https) = &rec.data else {
                panic!("expected HTTPS rdata");
            };
            let keys: Vec<&SvcParamKey> = https.0.svc_params.iter().map(|(k, _)| k).collect();
            if rec.name.to_utf8() == "example.com." {
                assert!(
                    !keys.contains(&&SvcParamKey::Ipv4Hint),
                    "faked record's hints stripped"
                );
            } else {
                assert_eq!(rec.name.to_utf8(), "static.test.");
                assert!(
                    keys.contains(&&SvcParamKey::Ipv4Hint),
                    "non-faked record keeps its legitimate hints"
                );
            }
        }
    }

    #[tokio::test]
    async fn response_rule_fake_ip_strips_hints_even_when_filter_bypasses_name() {
        use crate::fakeip::{MemoryStore, Pool, Skipper, SkipperMode};
        use crate::response_policy::ResponseRule;
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        for block_a in [false, true] {
            let upstream = spawn_dns_responder(|response| {
                response.add_answer(https_record_with_hints());
            })
            .await;
            let mut resolver = Resolver::new(
                vec![upstream],
                vec![],
                DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                true,
                true,
            );
            resolver.set_fakeip_v4(Arc::new(
                Pool::new(
                    "198.18.0.0/16".parse().unwrap(),
                    Arc::new(MemoryStore::new(32)),
                )
                .unwrap(),
            ));
            resolver.set_fakeip_skipper(Skipper::new(
                &["example.com".to_string()],
                SkipperMode::BlackList,
            ));
            let mut rules = vec![ResponseRule {
                matcher: Arc::new(|name| name == "example.com"),
                query_types: vec![],
                action: ResponseAction::FakeIp,
            }];
            if block_a {
                rules.insert(
                    0,
                    ResponseRule {
                        matcher: Arc::new(|name| name == "example.com"),
                        query_types: vec![1],
                        action: ResponseAction::NoData,
                    },
                );
            }
            resolver.set_response_rules(rules).unwrap();
            let wire = DnsServer::handle_query(&sample_query(42, 65), &resolver)
                .await
                .unwrap();
            let response = Message::from_vec(&wire).unwrap();
            let RData::HTTPS(record) = &response.answers[0].data else {
                panic!("HTTPS required");
            };
            let keys: Vec<_> = record.0.svc_params.iter().map(|(key, _)| *key).collect();
            assert!(keys.contains(&SvcParamKey::Alpn));
            assert!(!keys.contains(&SvcParamKey::Ipv4Hint));
            assert!(!keys.contains(&SvcParamKey::Ipv6Hint));
        }
    }

    #[tokio::test]
    async fn response_rule_implicit_fake_ip_suppression_strips_hints() {
        use crate::fakeip::{MemoryStore, Pool, Skipper, SkipperMode};
        use crate::response_policy::ResponseRule;
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        for forward_aaaa in [false, true] {
            for bypass in [false, true] {
                let upstream = spawn_dns_responder(|response| {
                    response.add_answer(https_record_with_hints());
                    response.add_authority(https_record_with_hints());
                    response.add_additional(https_record_with_hints());
                })
                .await;
                let mut resolver = Resolver::new(
                    vec![upstream],
                    vec![],
                    DnsMode::FakeIp,
                    meow_trie::DomainTrie::new(),
                    true,
                    true,
                );
                resolver.set_fakeip_v4(Arc::new(
                    Pool::new(
                        "198.18.0.0/16".parse().unwrap(),
                        Arc::new(MemoryStore::new(32)),
                    )
                    .unwrap(),
                ));
                if bypass {
                    resolver.set_fakeip_skipper(Skipper::new(
                        &["example.com".to_string()],
                        SkipperMode::BlackList,
                    ));
                }
                let mut rules = vec![ResponseRule {
                    matcher: Arc::new(|name| name == "example.com"),
                    query_types: vec![1],
                    action: ResponseAction::NoData,
                }];
                if forward_aaaa {
                    rules.push(ResponseRule {
                        matcher: Arc::new(|name| name == "example.com"),
                        query_types: vec![28],
                        action: ResponseAction::Forward,
                    });
                }
                resolver.set_response_rules(rules).unwrap();
                if !bypass {
                    for qtype in [1, 28] {
                        let wire = DnsServer::handle_query(&sample_query(42, qtype), &resolver)
                            .await
                            .unwrap();
                        let response = Message::from_vec(&wire).unwrap();
                        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
                        assert!(
                            response.answers.is_empty(),
                            "both address families are suppressed"
                        );
                    }
                }
                let wire = DnsServer::handle_query(&sample_query(42, 65), &resolver)
                    .await
                    .unwrap();
                let response = Message::from_vec(&wire).unwrap();
                for rec in response
                    .answers
                    .iter()
                    .chain(&response.authorities)
                    .chain(&response.additionals)
                {
                    let RData::HTTPS(record) = &rec.data else {
                        panic!("HTTPS required")
                    };
                    let keys: Vec<_> = record.0.svc_params.iter().map(|(key, _)| *key).collect();
                    assert!(keys.contains(&SvcParamKey::Alpn));
                    assert_eq!(
                        keys.contains(&SvcParamKey::Ipv4Hint),
                        bypass,
                        "forward={forward_aaaa}, bypass={bypass}"
                    );
                    assert_eq!(
                        keys.contains(&SvcParamKey::Ipv6Hint),
                        bypass,
                        "forward={forward_aaaa}, bypass={bypass}"
                    );
                }
            }
        }
    }

    /// With `ipv6` disabled, only `ipv6hint` is stripped — `ipv4hint`
    /// stays usable (ADR-0013), and only in the sections that need it.
    #[tokio::test]
    async fn handle_query_generic_strips_ipv6_hint_when_ipv6_disabled() {
        use hickory_proto::rr::rdata::svcb::SvcParamKey;
        use hickory_proto::rr::RData;

        let addr = spawn_dns_responder(|response| {
            response.metadata.response_code = ResponseCode::NoError;
            response.add_answer(https_record_with_hints());
            response.add_authority(https_record_with_hints());
            response.add_additional(https_record_with_hints());
        })
        .await;
        let resolver = crate::resolver::Resolver::new(
            vec![addr],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            false,
        );

        let query = sample_query(7, u16::from(RecordType::HTTPS));
        let response = DnsServer::handle_query(&query, &resolver).await.unwrap();
        let response = Message::from_vec(&response).unwrap();

        for (section, records) in [
            ("answers", &response.answers),
            ("authorities", &response.authorities),
            ("additionals", &response.additionals),
        ] {
            let RData::HTTPS(https) = &records[0].data else {
                panic!("{section}: expected HTTPS rdata");
            };
            let keys: Vec<&SvcParamKey> = https.0.svc_params.iter().map(|(k, _)| k).collect();
            assert!(
                keys.contains(&&SvcParamKey::Ipv4Hint),
                "{section}: ipv4hint survives when only ipv6 is disabled"
            );
            assert!(
                !keys.contains(&&SvcParamKey::Ipv6Hint),
                "{section}: ipv6hint stripped when ipv6 is disabled"
            );
        }
    }

    #[tokio::test]
    async fn handle_query_generic_servfail_echoes_request_edns() {
        // Upstream unreachable → local SERVFAIL; an EDNS-speaking client
        // still gets the minimal response OPT it requires.
        let query = sample_edns_query(7, RecordType::TXT, false);
        let response = DnsServer::handle_query(&query, &empty_resolver())
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(
            response.edns.is_some(),
            "SERVFAIL still echoes a response OPT to EDNS clients"
        );
    }

    #[test]
    fn build_response_echoes_single_question_verbatim() {
        let q = sample_query(9, 1);
        let resp = DnsServer::build_response_for_test(
            9,
            &q,
            1,
            std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
            60,
        );
        assert_eq!(&resp[4..6], &[0x00, 0x01], "QDCOUNT always 1");
        let qlen = q.len() - 12;
        assert_eq!(
            &resp[12..12 + qlen],
            &q[12..],
            "question section copied byte-for-byte"
        );
    }

    #[tokio::test]
    async fn bind_propagates_addr_in_use() {
        // Occupy a loopback port, then DnsServer::bind on the same address
        // must surface the error instead of deferring it to a spawned run().
        let holder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap();
        let server = DnsServer::new(Arc::new(empty_resolver()), addr);
        let err = server.bind().await;
        assert!(err.is_err(), "bind on an in-use port must error eagerly");
    }

    /// The embedder contract behind `BoundDnsServer::run`: aborting the serve
    /// task releases the listen port immediately, even while a worker is still
    /// parked in `handle_query` awaiting an unresponsive upstream. Regression
    /// test for the stop→start EADDRINUSE window (workers used to hold strong
    /// socket clones for up to the ~5 s query timeout past an abort).
    #[tokio::test]
    async fn port_released_on_abort_with_inflight_query() {
        // Resolver whose only upstream is TEST-NET-1: handle_query for any
        // uncached name parks in the UDP client until its 5 s timeout.
        let resolver = Arc::new(crate::resolver::Resolver::new(
            vec!["192.0.2.1:53".parse().unwrap()],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let server = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.unwrap();
        let addr = bound.local_addr().unwrap();
        let serve = tokio::spawn(bound.run());

        // Park a worker: send a real A query and give the pipeline a moment
        // to hand it into handle_query.
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&sample_query(7, 1), addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        serve.abort();
        let _ = serve.await;

        // The port must be immediately rebindable — the aborted serve future
        // held the only strong Arc to the socket.
        let rebind = tokio::net::UdpSocket::bind(addr).await;
        assert!(
            rebind.is_ok(),
            "port must be released at abort, got {:?}",
            rebind.err()
        );
    }

    /// Wire-format A/AAAA query for an arbitrary name (`sample_query` is
    /// fixed to example.com).
    fn query_named(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::with_capacity(64);
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00]); // standard query, RD=1
        q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        q.extend_from_slice(&[0x00; 6]); // AN/NS/AR = 0
        for label in name.split('.') {
            q.push(u8::try_from(label.len()).unwrap());
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0x00, 0x01]); // QCLASS IN
        q
    }

    /// Spawn a loopback upstream that swallows every datagram and never
    /// replies — clients park for the full query timeout (a TEST-NET address
    /// would fail fast on ICMP unreachable instead of parking).
    async fn spawn_blackhole_upstream() -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while socket.recv_from(&mut buf).await.is_ok() {}
        });
        addr
    }

    /// Extract the answer bytes from a probe, asserting it was locally
    /// decided.
    fn answered(outcome: super::LocalAnswer) -> Vec<u8> {
        match outcome {
            super::LocalAnswer::Answer(local) => local.response,
            other => panic!("expected a local answer, got {other:?}"),
        }
    }

    #[test]
    fn try_answer_local_answers_hosts_entry_without_upstream() {
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "myhost.test",
            crate::resolver::HostEntry::Addresses(vec![std::net::IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 7,
            ))]),
        );
        let resolver = crate::resolver::Resolver::new(
            vec!["192.0.2.1:53".parse().unwrap()],
            Vec::new(),
            DnsMode::Normal,
            hosts,
            true,
            true,
        );
        let q = query_named(0x1234, "myhost.test", 1);
        let resp = answered(DnsServer::try_answer_local(&q, &resolver));
        assert_eq!(&resp[0..2], &[0x12, 0x34], "ID echoed");
        assert_eq!(&resp[resp.len() - 4..], &[10, 0, 0, 7], "hosts A record");
    }

    #[test]
    fn try_answer_local_answers_fresh_cache_hit() {
        let resolver = empty_resolver();
        resolver.preload_cache(
            "example.com",
            &[std::net::IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            std::time::Duration::from_secs(300),
        );
        let q = sample_query(9, 1);
        let resp = answered(DnsServer::try_answer_local(&q, &resolver));
        assert_eq!(&resp[resp.len() - 4..], &[1, 2, 3, 4]);
        // TTL is the remaining cache lifetime, not the fixed default.
        let ttl = u32::from_be_bytes(resp[resp.len() - 10..resp.len() - 6].try_into().unwrap());
        assert!(
            (290..=300).contains(&ttl),
            "cache TTL carried through, got {ttl}"
        );
    }

    #[test]
    fn try_answer_local_returns_upstream_when_upstream_needed() {
        let resolver = empty_resolver();
        assert!(
            matches!(
                DnsServer::try_answer_local(&sample_query(1, 1), &resolver),
                super::LocalAnswer::Upstream
            ),
            "uncached name needs the upstream pipeline"
        );
        assert!(
            matches!(
                DnsServer::try_answer_local(&sample_query(1, 16), &resolver),
                super::LocalAnswer::Upstream
            ),
            "non-A/AAAA types always go through generic forward"
        );
    }

    #[test]
    fn try_answer_local_drops_malformed_without_permit() {
        let resolver = empty_resolver();
        // Every shape where handle_query errs (→ the task logs and drops)
        // classifies as Drop — garbage must not spend a permit (issue #515).
        for (label, q) in [
            ("truncated header", vec![0u8; 8]),
            ("zero questions", {
                let mut q = sample_query(1, 1);
                q[4] = 0;
                q[5] = 0;
                q
            }),
            ("unparseable question", {
                let mut q = sample_query(1, 1);
                q.truncate(13); // question label chopped mid-length
                q
            }),
        ] {
            assert!(
                matches!(
                    DnsServer::try_answer_local(&q, &resolver),
                    super::LocalAnswer::Drop
                ),
                "{label} must classify as Drop"
            );
        }
        // Multi-question is wire-legal and gets FORMERR, not a drop.
        let mut q = sample_query(1, 1);
        q[5] = 2; // qdcount = 2
        let resp = answered(DnsServer::try_answer_local(&q, &resolver));
        assert_eq!(resp[3] & 0x0f, 1, "FORMERR rcode");
    }

    #[test]
    fn try_answer_local_suppresses_aaaa_when_ipv6_disabled() {
        let resolver = crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            /* ipv6 = */ false,
        );
        let q = sample_query(2, 28);
        let resp = answered(DnsServer::try_answer_local(&q, &resolver));
        assert_eq!(resp[3] & 0x0f, 0, "NOERROR, not an error rcode");
        assert_eq!(&resp[6..8], &[0, 0], "ANCOUNT = 0");
    }

    /// Regression for the probe-vs-`handle_query` ordering divergence: a
    /// hosts entry is an explicit user override checked BEFORE the IPv6
    /// short-circuit, so an AAAA query for a hosts v6 address must be
    /// answered even under `ipv6: false` (issue #515).
    #[test]
    fn try_answer_local_hosts_v6_outranks_ipv6_disable() {
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "v6host.test",
            crate::resolver::HostEntry::Addresses(vec![
                std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
                "::1".parse().unwrap(),
            ]),
        );
        let resolver = crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            hosts,
            true,
            /* ipv6 = */ false,
        );
        let q = query_named(0x1234, "v6host.test", 28);
        let resp = answered(DnsServer::try_answer_local(&q, &resolver));
        assert_eq!(resp[3] & 0x0f, 0, "NOERROR");
        assert_eq!(&resp[6..8], &[0, 1], "ANCOUNT = 1 — hosts v6 answered");
        assert_eq!(
            &resp[resp.len() - 16..],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            "hosts AAAA ::1"
        );
        // Same query for a non-hosts name still gets the empty NOERROR.
        let resp = answered(DnsServer::try_answer_local(&sample_query(3, 28), &resolver));
        assert_eq!(&resp[6..8], &[0, 0], "non-hosts AAAA: ANCOUNT = 0");
    }

    /// Byte-level parity (issue #515): every locally-decidable query must
    /// produce exactly the response `handle_query` would have produced.
    #[tokio::test]
    async fn try_answer_local_matches_handle_query_bytes() {
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "myhost.test",
            crate::resolver::HostEntry::Addresses(vec![std::net::IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 7,
            ))]),
        );
        let resolver = crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            hosts,
            true,
            true,
        );
        resolver.preload_cache(
            "example.com",
            &[std::net::IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            std::time::Duration::from_secs(300),
        );

        for (label, q) in [
            ("hosts A", query_named(0x1111, "myhost.test", 1)),
            ("cache hit", sample_query(0x2222, 1)),
            // A hosts entry holding only a v4 address answers AAAA with
            // NOERROR-empty — decided by the hosts arm, not the ipv6 gate.
            (
                "hosts v4-only under AAAA",
                query_named(0x3333, "myhost.test", 28),
            ),
            // An EDNS request answered from the hosts arm exercises the
            // A/AAAA arm's `append_opt_record` path — the OPT echo must
            // be byte-identical between the inline and task paths.
            (
                "hosts A with EDNS",
                sample_edns_query_named(0x8888, "myhost.test.", RecordType::A, false),
            ),
            // The classification gates must answer byte-identically on both
            // paths too — a non-QUERY opcode and a non-IN class get NOTIMP
            // (with the EDNS echo). A QR=1 response packet produces wire
            // silence instead — asserted below since it yields no bytes.
            ("Status opcode", {
                let mut q = sample_edns_query(0x5555, RecordType::TXT, false);
                q[2] = (q[2] & 0x87) | (2 << 3);
                q
            }),
            ("CH qclass", {
                let mut q = sample_edns_query(0x6666, RecordType::TXT, false);
                // QCLASS is the last field of the question; with EDNS
                // attached it is not at the tail — locate it via
                // parse_question's offset instead.
                let qlen = DnsServer::question_len_for_test(&q);
                q[12 + qlen - 2] = 0x00;
                q[12 + qlen - 1] = 0x03;
                q
            }),
        ] {
            let local = answered(DnsServer::try_answer_local(&q, &resolver));
            let full = DnsServer::handle_query(&q, &resolver)
                .await
                .expect("handle_query must succeed");
            assert_eq!(local, full, "{label}: local answer diverged");
        }

        // A QR=1 response packet gets wire silence on both paths — a
        // FORMERR reply would ping-pong forever between two forwarding
        // resolvers, so the packet is dropped like a malformed one.
        let mut q = sample_edns_query(0x7777, RecordType::TXT, false);
        q[2] |= 0x80; // QR=1
        assert!(matches!(
            DnsServer::try_answer_local(&q, &resolver),
            LocalAnswer::Drop
        ));
        assert!(DnsServer::handle_query(&q, &resolver).await.is_err());
    }

    /// The fake-IP synthesis branch — the dominant `Decided` path under
    /// TUN — must produce byte-identical responses to `handle_query`.
    #[tokio::test]
    async fn try_answer_local_matches_handle_query_bytes_fakeip() {
        use crate::fakeip::MemoryStore;

        let mut resolver = crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            true,
            true,
        );
        resolver.set_fakeip_v4(Arc::new(
            crate::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));

        for (label, q, want_ancount) in [
            ("fake-IP A synthesis", sample_query(0x4444, 1), 1u8),
            // v4-only pool: AAAA is suppressed to NOERROR-empty so a
            // dual-stack client falls back to the v4 fake.
            ("fake-IP AAAA suppression", sample_query(0x5555, 28), 0u8),
        ] {
            let local = answered(DnsServer::try_answer_local(&q, &resolver));
            let full = DnsServer::handle_query(&q, &resolver)
                .await
                .expect("handle_query must succeed");
            assert_eq!(local, full, "{label}: local answer diverged");
            assert_eq!(local[3] & 0x0f, 0, "{label}: NOERROR");
            assert_eq!(local[7], want_ancount, "{label}: ANCOUNT");
        }
    }

    /// The spawned-task path end-to-end (issue #515): an upstream-bound
    /// query must be answered through the `Weak<UdpSocket>` upgrade +
    /// `send_to`, not just counted.
    #[tokio::test]
    async fn spawned_task_delivers_upstream_answer() {
        // Echo upstream: flips the header to a NOERROR response (QR|RA),
        // returns the query unchanged — an empty-answer response.
        let upstream_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = upstream_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = upstream_socket.recv_from(&mut buf).await {
                buf[2] = 0x81;
                buf[3] = 0x80;
                let _ = upstream_socket.send_to(&buf[..len], src).await;
            }
        });

        let resolver = Arc::new(crate::resolver::Resolver::new(
            vec![upstream],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let server = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.unwrap();
        let addr = bound.local_addr().unwrap();
        let serve = tokio::spawn(bound.run());

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&sample_query(0xbeef, 1), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.recv_from(&mut buf),
        )
        .await
        .expect("upstream-bound query must be answered by the task")
        .unwrap();
        assert_eq!(&buf[0..2], &[0xbe, 0xef], "response id echoed");
        assert!(len >= 12);
        serve.abort();
    }

    /// Saturation contract (issue #515): once `MAX_IN_FLIGHT` queries are
    /// parked on upstream, further upstream-bound queries are dropped and
    /// counted rather than queueing unboundedly.
    #[tokio::test]
    async fn saturated_server_drops_and_counts_upstream_queries() {
        let upstream = spawn_blackhole_upstream().await;
        let resolver = Arc::new(crate::resolver::Resolver::new(
            vec![upstream],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let server = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.unwrap();
        let dropped = Arc::clone(&bound.dropped);
        let addr = bound.local_addr().unwrap();
        let serve = tokio::spawn(bound.run());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Exact accounting: the receive loop is serial and loopback
        // preserves order, so the first MAX_IN_FLIGHT queries park on
        // permits and the next OVER are each dropped once — no more, no
        // fewer.
        const OVER: u16 = 3;
        for i in 0..MAX_IN_FLIGHT as u16 + OVER {
            client.send_to(&sample_query(i, 1), addr).await.unwrap();
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            // AtomicU is u64 on 64-bit and u32 on 32-bit targets.
            let n = u128::from(dropped.load(std::sync::atomic::Ordering::Relaxed));
            if n == u128::from(OVER) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "expected exactly {OVER} drops, got {n}"
            );
            assert!(n < u128::from(OVER), "over-counted drops: {n} > {OVER}");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        serve.abort();
    }

    /// Head-of-line guarantee (issue #515): with the upstream cap fully
    /// parked, a locally-decidable query (hosts) is still answered inline on
    /// the receive loop — it never waits for a permit.
    #[tokio::test]
    async fn local_answer_bypasses_saturated_upstream_cap() {
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "local.test",
            crate::resolver::HostEntry::Addresses(vec![std::net::IpAddr::V4(Ipv4Addr::new(
                10, 9, 9, 9,
            ))]),
        );
        let upstream = spawn_blackhole_upstream().await;
        let resolver = Arc::new(crate::resolver::Resolver::new(
            vec![upstream],
            Vec::new(),
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let server = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.unwrap();
        let dropped = Arc::clone(&bound.dropped);
        let addr = bound.local_addr().unwrap();
        let serve = tokio::spawn(bound.run());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Park exactly MAX_IN_FLIGHT uncached queries on the blackhole
        // upstream — permits exhausted, nothing dropped yet.
        for i in 0..MAX_IN_FLIGHT as u16 {
            client.send_to(&sample_query(i, 1), addr).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // The hosts query is answered inline despite zero free permits.
        client
            .send_to(&query_named(0xfeed, "local.test", 1), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("hosts answer must not wait for a permit")
        .unwrap();
        assert_eq!(&buf[0..2], &[0xfe, 0xed]);
        assert_eq!(&buf[len - 4..len], &[10, 9, 9, 9]);
        // Exactly the cap's worth of queries were sent; none should have
        // been dropped.
        assert_eq!(
            dropped.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "the first MAX_IN_FLIGHT queries all got permits"
        );
        serve.abort();
    }

    /// A response-rule verdict on a GENERIC qtype is locally decidable:
    /// a TXT query matching a REFUSED rule must answer without an
    /// upstream permit, even with the in-flight pool fully parked — the
    /// rule check precedes the A/AAAA escalation gate (issue #974
    /// review).
    #[tokio::test]
    async fn response_rule_answers_under_saturated_upstream_cap() {
        let upstream = spawn_blackhole_upstream().await;
        let mut resolver = crate::resolver::Resolver::new(
            vec![upstream],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            true,
        );
        resolver
            .set_response_rules(vec![crate::response_policy::ResponseRule {
                matcher: Arc::new(|_| true),
                query_types: vec![16],
                action: crate::response_policy::ResponseAction::Refused,
            }])
            .unwrap();
        let resolver = Arc::new(resolver);
        let server = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.unwrap();
        let dropped = Arc::clone(&bound.dropped);
        let addr = bound.local_addr().unwrap();
        let serve = tokio::spawn(bound.run());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Park every permit on the blackhole upstream.
        for i in 0..MAX_IN_FLIGHT as u16 {
            client.send_to(&sample_query(i, 1), addr).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // The TXT REFUSED verdict answers inline despite zero permits.
        client
            .send_to(&sample_query(0xfe16, 16), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let (_, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("a response-rule verdict must not wait for a permit")
        .unwrap();
        assert_eq!(&buf[0..2], &[0xfe, 0x16]);
        assert_eq!(buf[3] & 15, 5, "REFUSED");
        assert_eq!(
            dropped.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "nothing should have been dropped"
        );
        serve.abort();
    }

    /// The outbound lane's own gate: with ZERO free permits a TXT query
    /// matching a REFUSED response rule still answers on both the
    /// datagram exchange and the stream's `answer_wire` — escalation
    /// would hang on the semaphore instead (issue #974 review).
    #[tokio::test]
    async fn outbound_response_rule_bypasses_a_zero_permit_budget() {
        let mut resolver = crate::resolver::Resolver::new(
            vec!["127.0.0.1:9".parse().unwrap()],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            true,
        );
        resolver
            .set_response_rules(vec![crate::response_policy::ResponseRule {
                matcher: Arc::new(|_| true),
                query_types: vec![16],
                action: crate::response_policy::ResponseAction::Refused,
            }])
            .unwrap();
        let resolver = Arc::new(resolver);
        let cell = new_dns_outbound_cell();
        *cell.write() = Some(new_resolver_slot(Arc::clone(&resolver)));
        let budget = Arc::new(tokio::sync::Semaphore::new(0));

        let reply = answer_outbound_datagram(&sample_query(0xf0, 16), &cell, &budget)
            .await
            .expect("a response-rule verdict never draws a permit");
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::Refused
        );

        let reply = answer_wire(&sample_query(0xf1, 16), &resolver, &budget)
            .await
            .unwrap()
            .expect("the stream lane takes the same local verdict");
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::Refused
        );
    }

    // ---- `type: dns` outbound exchange (issue #974) ----

    fn make(ip: IpAddr) -> Arc<Resolver> {
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "example.com",
            crate::resolver::HostEntry::Addresses(vec![ip]),
        );
        Arc::new(crate::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            hosts,
            true,
            true,
        ))
    }

    async fn outbound_exchange(
        client: &mut tokio::io::DuplexStream,
        query: &[u8],
    ) -> Option<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let len = (query.len() as u16).to_be_bytes();
        client.write_all(&len).await.unwrap();
        client.write_all(query).await.unwrap();
        client.flush().await.unwrap();
        let mut prefix = [0u8; 2];
        client.read_exact(&mut prefix).await.ok()?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        client.read_exact(&mut body).await.ok()?;
        Some(body)
    }

    /// A `type: dns` leaf serves length-prefixed DNS on the caller's
    /// in-process stream through the cell's current generation.
    #[tokio::test]
    async fn outbound_stream_answers_and_follows_generation_swaps() {
        let cell = new_dns_outbound_cell();
        *cell.write() = Some(new_resolver_slot(make("10.0.0.1".parse().unwrap())));
        let (mut client, server) = tokio::io::duplex(4096);
        let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
        let serve = tokio::spawn(serve_dns_outbound_stream(server, Arc::clone(&cell), budget));

        let reply = outbound_exchange(&mut client, &sample_query(1, 1))
            .await
            .unwrap();
        let msg = Message::from_vec(&reply).unwrap();
        assert_eq!(msg.metadata.id, 1);
        assert_eq!(msg.answers[0].data, RData::A("10.0.0.1".parse().unwrap()));

        // A reload's new slot reaches the already-open stream.
        *cell.write() = Some(new_resolver_slot(make("10.0.0.2".parse().unwrap())));
        let reply = outbound_exchange(&mut client, &sample_query(2, 1))
            .await
            .unwrap();
        let msg = Message::from_vec(&reply).unwrap();
        assert_eq!(msg.metadata.id, 2);
        assert_eq!(msg.answers[0].data, RData::A("10.0.0.2".parse().unwrap()));

        drop(client);
        serve.await.unwrap().unwrap();
    }

    /// Disabled and unbound views both answer SERVFAIL in-band — the leaf
    /// never substitutes an OS or public resolver.
    #[tokio::test]
    async fn outbound_stream_disabled_and_unbound_answer_servfail() {
        for cell in [
            {
                let cell = new_dns_outbound_cell();
                *cell.write() = Some(new_resolver_slot_state(
                    make("10.0.0.1".parse().unwrap()),
                    false,
                ));
                cell
            },
            new_dns_outbound_cell(),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
            let serve = tokio::spawn(serve_dns_outbound_stream(server, cell, budget));
            let reply = outbound_exchange(&mut client, &sample_query(0x55, 1))
                .await
                .expect("SERVFAIL is still an answer");
            let msg = Message::from_vec(&reply).unwrap();
            assert_eq!(msg.metadata.id, 0x55);
            assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
            drop(client);
            serve.await.unwrap().unwrap();
        }
    }

    /// The enabled→disabled verdict travels with the generation: an open
    /// stream serves SERVFAIL as soon as a disabled slot lands, then
    /// recovers when a re-enabled one follows — the cell keeps them
    /// atomic (issue #974).
    #[tokio::test]
    async fn outbound_stream_enabled_bit_swaps_atomically() {
        let cell = new_dns_outbound_cell();
        let slot = new_resolver_slot(make("10.0.0.1".parse().unwrap()));
        *cell.write() = Some(Arc::clone(&slot));
        let (mut client, server) = tokio::io::duplex(4096);
        let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
        let serve = tokio::spawn(serve_dns_outbound_stream(server, cell, budget));

        let reply = outbound_exchange(&mut client, &sample_query(1, 1))
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::NoError
        );
        *slot.write() = ResolverGen {
            resolver: make("10.0.0.1".parse().unwrap()),
            enabled: false,
        };
        let reply = outbound_exchange(&mut client, &sample_query(2, 1))
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        *slot.write() = ResolverGen {
            resolver: make("10.0.0.3".parse().unwrap()),
            enabled: true,
        };
        let reply = outbound_exchange(&mut client, &sample_query(3, 1))
            .await
            .unwrap();
        let msg = Message::from_vec(&reply).unwrap();
        assert_eq!(msg.answers[0].data, RData::A("10.0.0.3".parse().unwrap()));
        drop(client);
        serve.await.unwrap().unwrap();
    }

    /// Datagram path: a query through `answer_outbound_datagram` resolves
    /// through the cell's current generation, and a disabled one SERVFAILs.
    #[tokio::test]
    async fn outbound_datagram_answers_and_follows_swaps() {
        let cell = new_dns_outbound_cell();
        *cell.write() = Some(new_resolver_slot(make("10.0.0.5".parse().unwrap())));
        let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));

        let reply = answer_outbound_datagram(&sample_query(9, 1), &cell, &budget)
            .await
            .unwrap();
        let msg = Message::from_vec(&reply).unwrap();
        assert_eq!(msg.metadata.id, 9);
        assert_eq!(msg.answers[0].data, RData::A("10.0.0.5".parse().unwrap()));

        *cell.write() = Some(new_resolver_slot_state(
            make("10.0.0.6".parse().unwrap()),
            false,
        ));
        let reply = answer_outbound_datagram(&sample_query(10, 1), &cell, &budget)
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
    }

    /// The datagram path never waits on a saturated upstream budget — a
    /// full semaphore drops the exchange like a lost packet.
    #[tokio::test]
    async fn outbound_datagram_saturated_budget_drops() {
        let cell = new_dns_outbound_cell();
        // The resolver has no upstream it could reach anyway; the permit
        // check must fire before the query ever looks at it.
        *cell.write() = Some(new_resolver_slot(make("10.0.0.1".parse().unwrap())));
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let _held = Arc::clone(&budget).acquire_owned().await.unwrap();
        // A locally answerable query bypasses the budget entirely.
        assert!(
            answer_outbound_datagram(&sample_query(1, 1), &cell, &budget)
                .await
                .is_some(),
            "local answers never draw a permit"
        );
        // An upstream-bound query — `uncached.example` is not in hosts —
        // drops when no permit is free.
        let upstream_query = {
            let mut q = Vec::new();
            q.extend_from_slice(&3u16.to_be_bytes());
            q.extend_from_slice(&[0x01, 0x00]);
            q.extend_from_slice(&[0x00, 0x01]);
            q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            q.push(8);
            q.extend_from_slice(b"uncached");
            q.push(7);
            q.extend_from_slice(b"example");
            q.push(0);
            q.extend_from_slice(&1u16.to_be_bytes());
            q.extend_from_slice(&1u16.to_be_bytes());
            q
        };
        assert!(
            answer_outbound_datagram(&upstream_query, &cell, &budget)
                .await
                .is_none(),
            "a saturated budget drops upstream-bound datagrams"
        );
    }

    /// An undecodable datagram earns a silent drop — UDP semantics, the
    /// client retries — never a NOERROR/SERVFAIL fabricated for wire that
    /// is not a message. The verdict precedes even the enabled/disabled
    /// view: an unbound cell drops malformed wire too. Well-formed
    /// datagrams still answer (issue #974 review).
    #[tokio::test]
    async fn outbound_datagram_undecodable_drops_valid_answers() {
        let cell = new_dns_outbound_cell();
        *cell.write() = Some(new_resolver_slot(make("10.0.0.7".parse().unwrap())));
        let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));

        // A valid-shaped A question whose ARCOUNT claims an additional
        // record the datagram does not carry — the header parses, the
        // message does not.
        let mut malformed = sample_query(0x77, 1);
        malformed[11] = 1;
        assert!(
            answer_outbound_datagram(&malformed, &cell, &budget)
                .await
                .is_none(),
            "a header-consistent but undecodable datagram must drop"
        );
        assert!(
            answer_outbound_datagram(&[0xde, 0xad], &cell, &budget)
                .await
                .is_none(),
            "a sub-header datagram must drop"
        );

        let reply = answer_outbound_datagram(&sample_query(0x77, 1), &cell, &budget)
            .await
            .expect("a well-formed query still answers");
        let msg = Message::from_vec(&reply).unwrap();
        assert_eq!(msg.answers[0].data, RData::A("10.0.0.7".parse().unwrap()));

        // The same malformed wire against an unbound view drops rather
        // than earning the disabled generation's SERVFAIL.
        let unbound = new_dns_outbound_cell();
        assert!(
            answer_outbound_datagram(&malformed, &unbound, &budget)
                .await
                .is_none(),
            "undecodable wire drops before the disabled verdict runs"
        );
    }

    /// Malformed framing on the outbound TCP lane is a protocol event:
    /// a prefix beyond the 16 KiB cap is rejected the moment it is read —
    /// the body is never touched and no answer is fabricated — while a
    /// one-byte prefix or a body that ends early close the stream the
    /// same way (issue #974 review).
    #[tokio::test]
    async fn outbound_stream_malformed_framing_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Live-client case: the oversize prefix is a protocol verdict
        // before any body byte — the peer sees the close immediately.
        {
            let cell = new_dns_outbound_cell();
            *cell.write() = Some(new_resolver_slot(make("10.0.0.1".parse().unwrap())));
            let (mut client, server) = tokio::io::duplex(4096);
            let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
            let serve = tokio::spawn(serve_dns_outbound_stream(server, cell, budget));
            client
                .write_all(&(OUTBOUND_TCP_FRAME_MAX as u16 + 1).to_be_bytes())
                .await
                .unwrap();
            client.flush().await.unwrap();
            assert_eq!(
                client.read(&mut [0u8; 1]).await.unwrap(),
                0,
                "an oversize prefix must close without fabricating an answer"
            );
            assert!(serve.await.unwrap().is_err());
        }

        // EOF cases: a partial prefix and a partial body each end the
        // stream on the read error — the client dropping is what makes
        // the truncation visible.
        for bytes in [vec![0x00], {
            // A prefix promising 64 bytes with only 4 arriving.
            let mut q = Vec::new();
            q.extend_from_slice(&64u16.to_be_bytes());
            q.extend_from_slice(&sample_query(1, 1)[..4]);
            q
        }] {
            let cell = new_dns_outbound_cell();
            *cell.write() = Some(new_resolver_slot(make("10.0.0.1".parse().unwrap())));
            let (mut client, server) = tokio::io::duplex(4096);
            let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
            let serve = tokio::spawn(serve_dns_outbound_stream(server, cell, budget));
            client.write_all(&bytes).await.unwrap();
            drop(client);
            assert!(
                serve.await.unwrap().is_err(),
                "a truncated frame must end the stream"
            );
        }
    }

    /// The 16 KiB cap is a boundary, not a rounding: exactly 16384 bytes
    /// still crosses the prefix gate and — decodable here — earns an
    /// answer, while 16385 closes the stream unread (issue #974 review).
    /// Undecodable wire at any size closes without an answer.
    #[tokio::test]
    async fn outbound_stream_undecodable_and_frame_cap_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cell = new_dns_outbound_cell();
        *cell.write() = Some(new_resolver_slot(make("10.0.0.1".parse().unwrap())));
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
        let serve = tokio::spawn(serve_dns_outbound_stream(server, cell, budget));

        // Exactly the cap: a decodable query carrying a ~16 KiB
        // private-use additional record (opaque rdata, nothing to parse)
        // — the frame passes the prefix gate and answers, proving 16384
        // is served.
        let mut big = sample_query(0x41, 1);
        big[11] = 1; // ARCOUNT=1
        let rdlen = OUTBOUND_TCP_FRAME_MAX - big.len() - 11;
        big.push(0); // additional: root name
        big.extend_from_slice(&65280u16.to_be_bytes()); // private QTYPE range
        big.extend_from_slice(&1u16.to_be_bytes()); // class IN
        big.extend_from_slice(&0u32.to_be_bytes()); // TTL
        big.extend_from_slice(&(rdlen as u16).to_be_bytes());
        big.resize(OUTBOUND_TCP_FRAME_MAX, 0);
        assert_eq!(big.len(), OUTBOUND_TCP_FRAME_MAX);
        let reply = outbound_exchange(&mut client, &big)
            .await
            .expect("a 16 KiB decodable frame must be served");
        assert_eq!(Message::from_vec(&reply).unwrap().metadata.id, 0x41);

        // ARCOUNT=1 with no additional record: header-consistent,
        // undecodable — a protocol event like the short body, not a
        // query. The stream closes without NOERROR or SERVFAIL.
        let mut malformed = sample_query(0x66, 1);
        malformed[11] = 1;
        client
            .write_all(&(malformed.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&malformed).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(
            client.read(&mut [0u8; 1]).await.unwrap(),
            0,
            "undecodable wire must close without fabricating an answer"
        );
        drop(client);
        serve.await.unwrap().unwrap();
    }

    /// A client half-close is not abandonment: the pending frame still
    /// earns its answer, then the stream finishes on the drained EOF
    /// (issue #974 review).
    #[tokio::test]
    async fn outbound_stream_half_close_drains_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cell = new_dns_outbound_cell();
        *cell.write() = Some(new_resolver_slot(make("10.0.0.1".parse().unwrap())));
        let (mut client, server) = tokio::io::duplex(4096);
        let budget = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
        let serve = tokio::spawn(serve_dns_outbound_stream(server, cell, budget));

        let query = sample_query(0x33, 1);
        client
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&query).await.unwrap();
        client.shutdown().await.unwrap();

        let mut prefix = [0u8; 2];
        client.read_exact(&mut prefix).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        client.read_exact(&mut body).await.unwrap();
        let msg = Message::from_vec(&body).unwrap();
        assert_eq!(msg.metadata.id, 0x33);
        assert_eq!(msg.answers[0].data, RData::A("10.0.0.1".parse().unwrap()));

        // After the drained answer, FIN — no further frames, no hang.
        assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
        serve.await.unwrap().unwrap();
    }

    /// `disabled_answer` mirrors `handle_query`'s taxonomy: silence for a
    /// response packet or a truncated frame, NOTIMP for a non-QUERY
    /// opcode, FORMERR for a multi-question, SERVFAIL for a good query.
    #[test]
    fn disabled_answer_matches_handle_query_taxonomy() {
        // Response packets and truncated frames earn silence.
        let mut as_response = sample_query(1, 1);
        as_response[2] |= 0x80;
        assert!(disabled_answer(&as_response).is_none());
        assert!(disabled_answer(&[0u8; 5]).is_none());
        // Non-QUERY opcode → NOTIMP.
        let mut iquery = sample_query(2, 1);
        iquery[2] |= 0x08; // opcode 1 (IQUERY)
        let reply = disabled_answer(&iquery).unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::NotImp
        );
        // QDCOUNT 0 is a no-answer; multi-question is FORMERR.
        let mut no_question = sample_query(3, 1);
        no_question[5] = 0;
        assert!(disabled_answer(&no_question).is_none());
        let mut two_questions = sample_query(4, 1);
        two_questions[5] = 2;
        assert_eq!(
            Message::from_vec(&disabled_answer(&two_questions).unwrap())
                .unwrap()
                .metadata
                .response_code,
            ResponseCode::FormErr
        );
        // A normal query answers SERVFAIL with the id echoed.
        let reply = disabled_answer(&sample_query(0x77, 1)).unwrap();
        let msg = Message::from_vec(&reply).unwrap();
        assert_eq!(msg.metadata.id, 0x77);
        assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
    }

    /// Large upstream error relays are fitted in bounded work. This is a
    /// performance regression test as much as a correctness one: dropping
    /// one record at a time re-encodes the whole message hundreds of times.
    #[test]
    fn fit_udp_response_large_additional_is_fast_and_correct() {
        use hickory_proto::rr::rdata::A;
        use std::str::FromStr;
        let mut response = Message::new(42, MessageType::Response, OpCode::Query);
        response.metadata.response_code = ResponseCode::Refused;
        for i in 0..1200u32 {
            response.add_additional(Record::from_rdata(
                hickory_proto::rr::Name::from_str(&format!("a{i}.example.com.")).unwrap(),
                300,
                RData::A(A::new(192, 0, 2, (i % 250 + 1) as u8)),
            ));
        }
        let response = response.to_vec().unwrap();
        assert!(response.len() > 512);
        let query = Message::from_vec(&sample_query(42, 1)).unwrap();
        let start = std::time::Instant::now();
        let fitted = fit_udp_response(&query, response);
        let elapsed = start.elapsed();
        eprintln!("fit 1200-additional response in {elapsed:?}");
        let msg = Message::from_vec(&fitted).unwrap();
        assert!(fitted.len() <= 512, "fitted {} bytes", fitted.len());
        assert!(msg.metadata.truncation);
        assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
        assert!(msg.additionals.len() < 1200);
        // Emulated QEMU-user runs are CPU-bound; keep the regression guard
        // while allowing the slower TCG budget. Native runs keep 75 ms.
        let budget = if std::env::var_os("MEOW_QEMU_TEST").is_some() {
            std::time::Duration::from_secs(2)
        } else {
            std::time::Duration::from_millis(75)
        };
        assert!(
            elapsed < budget,
            "fitting took {elapsed:?} (budget {budget:?}); record-at-a-time re-encoding is quadratic"
        );
    }

    /// `fit_udp_response` honours the advertised EDNS bound — an oversize
    /// answer drops records back-to-front and sets TC like a real UDP
    /// server, and a query without OPT keeps the classic 512 ceiling.
    #[test]
    fn fit_udp_response_truncates_to_the_advertised_bound() {
        use hickory_proto::rr::rdata::TXT;
        use std::str::FromStr;
        // ~700 bytes: one TXT answer carrying three near-max
        // character-strings (255 is the per-string cap).
        let build = |id: u16| {
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            let chunk = "x".repeat(250);
            msg.add_answer(Record::from_rdata(
                hickory_proto::rr::Name::from_str("example.com.").unwrap(),
                300,
                RData::TXT(TXT::new(vec![chunk.clone(), chunk.clone(), chunk])),
            ));
            msg.to_vec().unwrap()
        };
        let response = build(1);
        assert!(response.len() > 512);
        // No OPT on the query → 512 bound, TC set, still decodable.
        let plain_query = Message::from_vec(&sample_query(1, 1)).unwrap();
        let fitted = fit_udp_response(&plain_query, response.clone());
        assert!(fitted.len() <= 512);
        let msg = Message::from_vec(&fitted).unwrap();
        assert!(msg.metadata.truncation);
        // An EDNS 2048 payload passes unmodified.
        let mut edns_query = Message::from_vec(&sample_query(1, 1)).unwrap();
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(2048);
        edns_query.set_edns(edns);
        let fitted = fit_udp_response(&edns_query, response.clone());
        assert_eq!(fitted, response);
    }

    #[tokio::test]
    async fn system_hosts_wire_parity_across_local_and_full_server_paths() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "meow-dns-server-hosts-{}-{id}.hosts",
            std::process::id()
        ));
        std::fs::write(&path, "10.5.0.1 app.test\n2001:db8::5 v6only.test\n").unwrap();

        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());

        let store = Arc::new(
            crate::SystemHosts::from_path(&path).with_refresh_interval(std::time::Duration::ZERO),
        );
        let mut resolver = crate::resolver::Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            true,
            /* ipv6 = */ false,
        )
        .with_system_hosts(Some(store));
        resolver.set_fakeip_v4(Arc::new(
            crate::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(crate::fakeip::MemoryStore::new(128)),
            )
            .unwrap(),
        ));
        resolver
            .set_response_rules(vec![crate::response_policy::ResponseRule {
                matcher: Arc::new(|name| name.ends_with(".test")),
                query_types: vec![1, 28, 16],
                action: crate::response_policy::ResponseAction::Refused,
            }])
            .unwrap();

        let assert_both = |q: &[u8]| answered(DnsServer::try_answer_local(q, &resolver));

        // 1. A query for system hosts v4 entry: rule suppressed, returns 10.5.0.1 TTL 60.
        let q_a = query_named(0x1001, "app.test", 1);
        let local_a = Message::from_vec(&assert_both(&q_a)).unwrap();
        let full_a =
            Message::from_vec(&DnsServer::handle_query(&q_a, &resolver).await.unwrap()).unwrap();
        for msg in [&local_a, &full_a] {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            assert_eq!(msg.answers.len(), 1);
            assert_eq!(msg.answers[0].data, RData::A("10.5.0.1".parse().unwrap()));
            assert_eq!(msg.answers[0].ttl, DEFAULT_ANSWER_TTL_SECS);
        }

        // 2. AAAA query for v4-only system hosts entry: NOERROR/NODATA (not Refused).
        let q_aaaa = query_named(0x1002, "app.test", 28);
        let local_aaaa = Message::from_vec(&assert_both(&q_aaaa)).unwrap();
        let full_aaaa =
            Message::from_vec(&DnsServer::handle_query(&q_aaaa, &resolver).await.unwrap()).unwrap();
        for msg in [&local_aaaa, &full_aaaa] {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            assert!(msg.answers.is_empty());
        }

        // 3. AAAA query for v6 system hosts entry wins on wire even under ipv6: false.
        let q_v6 = query_named(0x1003, "v6only.test", 28);
        let local_v6 = Message::from_vec(&assert_both(&q_v6)).unwrap();
        let full_v6 =
            Message::from_vec(&DnsServer::handle_query(&q_v6, &resolver).await.unwrap()).unwrap();
        for msg in [&local_v6, &full_v6] {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            assert_eq!(msg.answers.len(), 1);
            assert_eq!(
                msg.answers[0].data,
                RData::AAAA("2001:db8::5".parse().unwrap())
            );
            assert_eq!(msg.answers[0].ttl, DEFAULT_ANSWER_TTL_SECS);
        }

        // 4. Non-address TXT query still obeys response rule (Refused).
        let q_txt = query_named(0x1004, "app.test", 16);
        let local_txt = Message::from_vec(&assert_both(&q_txt)).unwrap();
        let full_txt =
            Message::from_vec(&DnsServer::handle_query(&q_txt, &resolver).await.unwrap()).unwrap();
        for msg in [&local_txt, &full_txt] {
            assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
        }

        // 5. Runtime edit updates answer; runtime removal restores Refused rule.
        std::fs::write(&path, "10.5.0.2 app.test\n").unwrap();
        let local_edit = Message::from_vec(&assert_both(&q_a)).unwrap();
        let full_edit =
            Message::from_vec(&DnsServer::handle_query(&q_a, &resolver).await.unwrap()).unwrap();
        for msg in [&local_edit, &full_edit] {
            assert_eq!(msg.answers[0].data, RData::A("10.5.0.2".parse().unwrap()));
        }

        // Removed v6only.test now hits Refused rule in both local and full paths.
        let local_rm = Message::from_vec(&assert_both(&q_v6)).unwrap();
        let full_rm =
            Message::from_vec(&DnsServer::handle_query(&q_v6, &resolver).await.unwrap()).unwrap();
        for msg in [&local_rm, &full_rm] {
            assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
        }

        // Clearing the file restores FakeIP/rule behavior for app.test too.
        assert!(!resolver.fake_ip_active_for("app.test"));
        std::fs::write(&path, "").unwrap();
        let local_cleared = Message::from_vec(&assert_both(&q_a)).unwrap();
        let full_cleared =
            Message::from_vec(&DnsServer::handle_query(&q_a, &resolver).await.unwrap()).unwrap();
        for msg in [&local_cleared, &full_cleared] {
            assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
        }

        // Without a Refused rule, fake_ip_active_for flips back to true once removed
        // (so HTTPS/SVCB ipv4hint/ipv6hint stripping tracks runtime system hosts).
        resolver.set_response_rules(vec![]).unwrap();
        assert!(resolver.fake_ip_active_for("app.test"));
        std::fs::write(&path, "10.5.0.3 app.test\n").unwrap();
        assert!(!resolver.fake_ip_active_for("app.test"));
    }

    #[test]
    fn fit_udp_response_wire_short_circuits_at_classic_512_floor() {
        let payload = vec![0xAB; 512];
        let ptr_before = payload.as_ptr();
        let fitted = fit_udp_response_wire(b"not-a-dns-query", payload);
        assert_eq!(fitted.len(), 512);
        assert_eq!(
            fitted.as_ptr(),
            ptr_before,
            "<= 512 B responses must return the owned buffer untouched without cloning"
        );
    }

    #[test]
    fn declared_records_fit_rejects_inflated_header_counts() {
        // 12-byte header claiming ANCOUNT=65535 with zero trailing bytes.
        let mut pkt = [0u8; 12];
        pkt[6] = 0xFF;
        pkt[7] = 0xFF;
        assert!(!declared_records_fit(&pkt, None));

        // 12-byte header claiming ARCOUNT=1 with zero trailing bytes.
        let mut ar = [0u8; 12];
        ar[11] = 1;
        assert!(!declared_records_fit(&ar, None));

        // Header shorter than 12 bytes.
        assert!(!declared_records_fit(&[0u8; 11], None));

        // Minimal 1-question packet (12-byte header + 5-byte root question) fits.
        let mut valid = [0u8; 17];
        valid[5] = 1; // QDCOUNT=1
        assert!(declared_records_fit(&valid, None));
    }
}

#[cfg(test)]
#[path = "server_admission_tests.rs"]
mod admission_tests;
#[cfg(test)]
#[path = "server_budget_tests.rs"]
mod budget_tests;
