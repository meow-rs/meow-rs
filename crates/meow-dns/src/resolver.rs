use crate::cache::{DnsCache, DnsCacheSnapshotEntry, FamilyCacheHit, FamilyNeg, QueryFamilies};
use crate::client::{
    active_query_deadline, prefer_errno, ClientError, DnsClient, FamilyAnswer, FamilySet,
    DEFAULT_QUERY_TIMEOUT,
};
use crate::fakeip::{Pool, Skipper};
use crate::response_policy::{ResponseAction, ResponseRule};
use crate::system_hosts::SystemHosts;
use crate::upstream::{H3Policy, HostOrIp, NameServerEntry, NameServerUrl};
use dashmap::DashMap;
use futures::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RecordType};
use ipnet::IpNet;
use meow_common::conn_note;
use meow_common::DnsMode;
use meow_trie::DomainTrie;
use smol_str::SmolStr;
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// A mihomo-compatible `hosts:` value.
///
/// A mapping may pin a host to one or more addresses, or redirect it to a
/// different domain. Domain redirects are followed before consulting the DNS
/// cache/upstreams, so they also apply to outbound proxy server resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostEntry {
    Addresses(Vec<IpAddr>),
    Alias(SmolStr),
}

impl From<Vec<IpAddr>> for HostEntry {
    fn from(value: Vec<IpAddr>) -> Self {
        Self::Addresses(value)
    }
}

/// Read-only view of a matched hosts entry's IP addresses.
///
/// Borrows directly from the static YAML `hosts:` trie or holds a shared slice
/// from [`SystemHosts`] without copying the address list on lookup.
#[derive(Clone, Debug)]
pub enum HostsIps<'a> {
    /// Borrowed from the static YAML `hosts:` trie.
    Borrowed(&'a [IpAddr]),
    /// Shared from the current runtime [`SystemHosts`] snapshot.
    Shared(Arc<[IpAddr]>),
}

impl Deref for HostsIps<'_> {
    type Target = [IpAddr];

    fn deref(&self) -> &[IpAddr] {
        match self {
            Self::Borrowed(ips) => ips,
            Self::Shared(ips) => ips,
        }
    }
}

impl AsRef<[IpAddr]> for HostsIps<'_> {
    fn as_ref(&self) -> &[IpAddr] {
        self
    }
}

impl PartialEq for HostsIps<'_> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for HostsIps<'_> {}

impl PartialEq<[IpAddr]> for HostsIps<'_> {
    fn eq(&self, other: &[IpAddr]) -> bool {
        **self == *other
    }
}

impl PartialEq<&[IpAddr]> for HostsIps<'_> {
    fn eq(&self, other: &&[IpAddr]) -> bool {
        **self == **other
    }
}

impl PartialEq<Vec<IpAddr>> for HostsIps<'_> {
    fn eq(&self, other: &Vec<IpAddr>) -> bool {
        **self == *other.as_slice()
    }
}

/// Which reverse-mapping table answered [`Resolver::reverse_lookup_with_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReverseLookupSource {
    /// A live allocation in the IPv4 or IPv6 fake-IP pool.
    FakeIpPool,
    /// The ordinary DNS reverse-mapping cache (snooping / prior resolution).
    OrdinaryCache,
}

/// Hostname and provenance returned by [`Resolver::reverse_lookup_with_source`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverseLookupHit {
    pub host: SmolStr,
    pub source: ReverseLookupSource,
}

/// Outcome of a single-decision hosts override lookup for UDP routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostsOverride {
    /// `host` has no hosts entry (or `use-hosts: false`).
    None,
    /// `host` matched a hosts override and resolved to an enabled IP address.
    Resolved(IpAddr),
    /// `host` matched a hosts override, but it produced no enabled address.
    NoEnabledAddress,
}

impl HostsOverride {
    /// Convert into `Option<Option<IpAddr>>` for callers accessing
    /// [`Resolver`] transitively without naming `meow_dns::HostsOverride`:
    /// `None` means no hosts entry matched, `Some(Some(ip))` means an enabled
    /// override address was resolved, and `Some(None)` means an override
    /// matched but yielded no enabled address.
    pub fn into_option(self) -> Option<Option<IpAddr>> {
        match self {
            Self::None => None,
            Self::Resolved(ip) => Some(Some(ip)),
            Self::NoEnabledAddress => Some(None),
        }
    }
}

/// Error returned by `Resolver::new_with_bootstrap`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BootstrapError {
    #[error(
        "default-nameserver entry '{entry}' must use an IP literal — a bootstrap root cannot carry a hostname that itself needs resolving"
    )]
    DefaultNameserverNotPlain { entry: String },
    #[error("cannot resolve '{host}' via bootstrap nameserver: {source}")]
    CannotResolve { host: String, source: BoxError },
    #[error("failed to parse nameserver '{input}': {source}")]
    ParseError {
        input: String,
        source: crate::upstream::NameServerParseError,
    },
    #[error("nameserver '{nameserver}' references proxy '{proxy}', which is not defined")]
    UnknownProxy { nameserver: String, proxy: String },
}

/// Broadcast channel used to share a singleflight lookup result.
/// Capacity 1 is enough — subscribers call `recv()` at most once.
///
/// The `Err` arm is `Arc<ClientError>` so every subscriber sees the
/// same errno-bearing cause when the whole flight failed (#682);
/// `Ok(None)` means the flight produced no answer.
type InflightTx = tokio::sync::broadcast::Sender<Result<Option<FamilySet>, Arc<ClientError>>>;

/// Singleflight registry: one map per queried family set (keyed by
/// `Arc<str>` so lookups go through a borrowed `&str` via
/// `Arc<str>: Borrow<str>`).
///
/// Splitting by family set (review issue B: a concurrent A query
/// coalesces with other A queries, an AAAA query with other AAAA
/// queries, a genuinely different set starts its own flight) also
/// removes the old `(Arc<str>, QueryFamilies)` tuple key, which had no
/// `Borrow<(&str, QueryFamilies)>` implementation and forced an
/// `Arc::from(host)` allocation on *every* lookup — including the
/// subscriber fast path (review issue M1). With the split maps the
/// `Arc<str>` is only cloned once, when a new flight is inserted.
type InflightMap = DashMap<Arc<str>, InflightTx>;

/// Index of a family set inside [`Resolver::inflight`]. Callers must
/// ensure the set is non-empty; `run_pipeline` early-returns on
/// `QueryFamilies::NONE` (review N2), so the `unreachable!` below is a
/// defensive backstop, not a reachable branch.
fn inflight_slot(want: QueryFamilies) -> usize {
    if want == QueryFamilies::IPV4 {
        0
    } else if want == QueryFamilies::IPV6 {
        1
    } else if want == QueryFamilies::BOTH {
        2
    } else {
        unreachable!("singleflight requires a non-empty family set, got {want:?}")
    }
}

/// A single entry in `NameserverPolicy`: one or more pre-built upstream DNS
/// clients, one per configured nameserver URL.
#[derive(Clone)]
pub struct PolicyEntry {
    pub nameservers: Vec<Arc<DnsClient>>,
}

pub type NameserverPolicyMatcher = Arc<dyn Fn(&str) -> bool + Send + Sync + 'static>;

struct MatcherPolicyEntry {
    matcher: NameserverPolicyMatcher,
    entry: PolicyEntry,
}

/// One arm of a [`NameserverPolicy`]: either a run of consecutive domain
/// keys merged into a single trie, or one `geosite:`/`rule-set:` matcher
/// closure — the direct translation of mihomo `makePolicy`'s
/// `domainTriePolicy` / `domainMatcherPolicy` pair.
enum PolicyArm {
    Domains(DomainTrie<PolicyEntry>),
    Matcher(MatcherPolicyEntry),
}

/// Per-domain nameserver routing as a DOCUMENT-ORDERED arm list (mihomo
/// `makePolicy` parity): consecutive domain keys (`bare`, `+.`, `*.`,
/// `.`) share one `PolicyArm::Domains` trie; each `geosite:`/`rule-set:`
/// key appends a `PolicyArm::Matcher` and closes the open domain block.
/// [`NameserverPolicy::lookup`] scans the arms in order and the first
/// match wins — a matcher written before a domain key shadows it.
///
/// Within one domain arm, trie specificity decides between keys on
/// different slots (exact > `*.` > `.` at the deepest matching node); two
/// keys colliding on the SAME slot resolve to the document-last writer
/// (`insert_overwrite` — mihomo `node.setData` parity). Queries are
/// case-folded by the trie's CI path, so a bare key matches an
/// uppercase query — the old exact-`HashMap` lookup missed those.
pub struct NameserverPolicy {
    arms: Vec<PolicyArm>,
    /// Every client inserted under any arm — the domain tries cannot
    /// be iterated, and [`Resolver::reset_connections`] must reach each
    /// policy upstream's connection pool (issue #695).
    clients: Vec<Arc<DnsClient>>,
    /// Whether the next domain key may join a trailing `Domains` arm;
    /// [`Self::close_domain_arm`] clears it so the next one opens a new arm.
    domain_arm_open: bool,
    /// `nameserver-policy-exclusive`: a matched entry owns its query
    /// end-to-end — see [`Self::with_exclusive`].
    exclusive: bool,
}

impl Default for NameserverPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl NameserverPolicy {
    /// Start with tiered resolution for compatibility with programmatic callers.
    /// The YAML parser defaults `nameserver-policy-exclusive` to `true` and
    /// applies it via [`Self::with_exclusive`].
    pub fn new() -> Self {
        Self {
            arms: Vec::new(),
            clients: Vec::new(),
            domain_arm_open: false,
            exclusive: false,
        }
    }

    /// Make a matched policy the sole source for a query
    /// (`nameserver-policy-exclusive`): the matched entry's nameservers
    /// answer or the query fails — the fallback-filter domain gate, its
    /// `ipcidr`/geoip rejection, and the main/fallback tiers are all
    /// skipped. This is mihomo `ipExchange` parity: upstream returns
    /// right after `matchPolicy`, so a matched domain's answer is never
    /// filtered either. The flag is policy-wide (per-key exclusivity is
    /// not offered); confining a zone to a private upstream means
    /// trusting that upstream's answers as-is.
    pub fn with_exclusive(mut self, exclusive: bool) -> Self {
        self.exclusive = exclusive;
        self
    }

    /// End the open domain arm without adding a matcher: the next domain
    /// key starts a new arm. The config builder calls this for a
    /// matcher-shaped key it skips (no geosite DB loaded, an unsupported
    /// prefix), so the domain keys on either side keep the precedence they
    /// have when that key's matcher arm sits between them.
    pub fn close_domain_arm(&mut self) {
        self.domain_arm_open = false;
    }

    /// Compatibility shim kept from the pre-arm-list API: despite the
    /// name there is no separate exact tier any more — the key is
    /// normalized into the CURRENT domain arm's [`DomainTrie`] via
    /// `insert_overwrite`, so `+.x`/`*.x`/`.x`/bare inputs are all
    /// accepted here exactly as through [`Self::insert_wildcard`]. The
    /// historic exact-map → wildcard-trie → matcher-list layering is
    /// gone; only the published signatures remain.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the `String` parameter is part of the published signature, kept for API compatibility — the domain arm's trie only consumes `&str` labels"
    )]
    pub fn insert_exact(&mut self, domain: String, entry: PolicyEntry) {
        self.track_clients(&entry);
        self.open_domain_arm().insert_overwrite(&domain, entry);
    }

    fn track_clients(&mut self, entry: &PolicyEntry) {
        for client in &entry.nameservers {
            if !self.clients.iter().any(|known| Arc::ptr_eq(known, client)) {
                self.clients.push(Arc::clone(client));
            }
        }
    }

    /// Every distinct upstream client this policy can route to.
    pub fn clients(&self) -> &[Arc<DnsClient>] {
        &self.clients
    }

    /// Insert a wildcard-pattern policy key into the current domain arm's
    /// `DomainTrie`: `+.x` covers the apex plus any-depth subdomains,
    /// `*.x` exactly one label, `.x` any-depth subdomains excluding the
    /// apex — upstream `parseNameServerPolicy` routes all three (and bare
    /// keys) through one `domainTriePolicy`.
    ///
    /// Like [`Self::insert_exact`], the method name survives for API
    /// compatibility only: the historic exact/wildcard/matcher layering
    /// is gone and every pattern kind — bare, `+.`, `*.`, `.` — is
    /// normalized into the open domain arm's trie by the same
    /// `insert_overwrite` path, so either method accepts any key.
    pub fn insert_wildcard(&mut self, pattern: &str, entry: PolicyEntry) {
        self.track_clients(&entry);
        self.open_domain_arm().insert_overwrite(pattern, entry);
    }

    /// The open domain arm: the last arm when it is a `Domains` block not
    /// ended by [`Self::close_domain_arm`], else a freshly pushed one —
    /// mihomo `makePolicy` flushes the pending trie into an arm when a
    /// matcher policy arrives.
    fn open_domain_arm(&mut self) -> &mut DomainTrie<PolicyEntry> {
        if !self.domain_arm_open || !matches!(self.arms.last(), Some(PolicyArm::Domains(_))) {
            self.arms.push(PolicyArm::Domains(DomainTrie::new()));
            self.domain_arm_open = true;
        }
        let Some(PolicyArm::Domains(trie)) = self.arms.last_mut() else {
            unreachable!("a Domains arm was just pushed");
        };
        trie
    }

    pub fn insert_matcher(&mut self, matcher: NameserverPolicyMatcher, entry: PolicyEntry) {
        self.track_clients(&entry);
        self.arms
            .push(PolicyArm::Matcher(MatcherPolicyEntry { matcher, entry }));
    }

    /// Whether a matched entry confines its query to its own nameservers
    /// (`nameserver-policy-exclusive`) — see [`Self::with_exclusive`].
    pub fn is_exclusive(&self) -> bool {
        self.exclusive
    }

    /// First-match-wins scan over the document-ordered arms: a `Domains`
    /// arm answers with a trie `search` (which case-folds the query), a
    /// `Matcher` arm calls its closure.
    pub fn lookup(&self, domain: &str) -> Option<&PolicyEntry> {
        self.arms.iter().find_map(|arm| match arm {
            PolicyArm::Domains(trie) => trie.search(domain),
            PolicyArm::Matcher(entry) => (entry.matcher)(domain).then_some(&entry.entry),
        })
    }
}

/// Fallback-filter gates: controls when the fallback nameservers replace the
/// primary result.
pub struct FallbackFilter {
    pub geoip_enabled: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<IpNet>,
    /// Domain patterns — match means skip primary entirely, go straight to fallback.
    pub domain: DomainTrie<()>,
    pub geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
}

impl FallbackFilter {
    /// True if the domain pattern gate matches (primary should be skipped).
    pub fn domain_gated(&self, domain: &str) -> bool {
        self.domain.search(domain).is_some()
    }

    /// True if the resolved IPs should be discarded and fallback used.
    /// Does not re-check the domain gate (caller handles that separately).
    pub fn ip_gated(&self, addrs: &[IpAddr]) -> bool {
        for addr in addrs {
            if self.ipcidr.iter().any(|net| net.contains(addr)) {
                return true;
            }
        }
        if self.geoip_enabled {
            if let Some(reader) = &self.geoip_reader {
                // Path straight to `country.iso_code`, skipping the continent /
                // localized-names / traits sub-maps that `geoip2::Country`
                // would deserialize (matching `meow-rules::CountryIndex`).
                let path = [
                    maxminddb::PathElement::Key("country"),
                    maxminddb::PathElement::Key("iso_code"),
                ];
                for addr in addrs {
                    if let Ok(lookup) = reader.lookup(*addr) {
                        if lookup.has_data() {
                            match lookup.decode_path::<&str>(&path) {
                                Ok(Some(c)) if c == self.geoip_code.as_str() => {}
                                Ok(_) => return true,
                                Err(_) => {}
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

fn has_socket_protector() -> bool {
    #[cfg(any(target_os = "android", target_env = "ohos"))]
    {
        meow_common::socket_protector().is_some()
    }
    #[cfg(not(any(target_os = "android", target_env = "ohos")))]
    {
        false
    }
}

fn must_use_protected_system_dns() -> bool {
    cfg!(any(target_os = "android", target_os = "ios"))
        || has_socket_protector()
        || meow_common::outbound_interface().is_some()
        || meow_common::routing_mark() != 0
        || meow_common::global_interface_name().is_some()
        || crate::client::has_custom_socket_factory()
        || crate::system::has_explicit_system_nameservers()
}

fn is_os_name_not_found(e: &io::Error) -> bool {
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(11001..=11004)) {
        return true;
    }
    !meow_common::MeowError::io_errno_backed(e)
        && !matches!(
            e.kind(),
            io::ErrorKind::NotConnected | io::ErrorKind::Unsupported
        )
        && !meow_common::MeowError::io_local_resource_error(e)
}

type BoxedIpsFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = io::Result<Option<Vec<IpAddr>>>> + Send + 'a>,
>;

pub struct Resolver {
    main: Vec<Arc<DnsClient>>,
    fallback: Option<Vec<Arc<DnsClient>>>,
    cache: DnsCache,
    mode: DnsMode,
    hosts: Arc<DomainTrie<HostEntry>>,
    system_hosts: Option<Arc<SystemHosts>>,
    use_hosts: bool,
    /// Singleflight registries, one per queried family set — see
    /// [`InflightMap`].
    inflight: [InflightMap; 3],
    // A policy or fallback can select system DNS after admission. Scope
    // the whole flight whenever any tier can reach it.
    uses_system: bool,
    policy: Option<NameserverPolicy>,
    response_rules: Vec<ResponseRule>,
    fallback_filter: Option<FallbackFilter>,
    /// IPv4 fake-IP pool (None when fake-ip mode is disabled or only v6 is configured).
    fakeip_v4: Option<Arc<Pool>>,
    /// IPv6 fake-IP pool.
    fakeip_v6: Option<Arc<Pool>>,
    /// Optional bypass filter (BlackList by default). Hosts that match are
    /// resolved normally instead of being assigned a fake IP.
    fakeip_skipper: Option<Skipper>,
    /// TTL stamped on synthesised A/AAAA responses. Short by design so
    /// clients re-query rather than caching a fake IP after pool eviction.
    fakeip_ttl: Duration,
    /// Whether IPv6 resolution is enabled. Driven by the top-level `ipv6`
    /// config flag and fixed at construction time.
    ipv6: bool,
    /// Dedicated resolver built from `dns.direct-nameserver` (mihomo
    /// `DirectHostResolver`). Carried by this generation so a config swap
    /// replaces main and direct lookups together.
    direct: Option<Arc<Resolver>>,
    os_fallback: bool,
    #[cfg(feature = "tailscale")]
    tailscale_registry: parking_lot::RwLock<Arc<meow_common::TailscaleRegistry>>,
}

impl Resolver {
    /// Bind this resolver and every upstream `DnsClient` it owns to `registry`
    /// for `ts://<node>`, Quad100 interception, and FakeIP bypass.
    pub fn bind_tailscale_registry(&self, registry: Arc<meow_common::TailscaleRegistry>) {
        #[cfg(not(feature = "tailscale"))]
        drop(registry);
        #[cfg(feature = "tailscale")]
        {
            let fallback = self.fallback.as_deref().unwrap_or_default();
            let policy = self
                .policy
                .as_ref()
                .map_or(&[][..], NameserverPolicy::clients);
            for client in self.main.iter().chain(fallback).chain(policy) {
                client.bind_tailscale_registry(&registry);
            }
            if let Some(direct) = &self.direct {
                direct.bind_tailscale_registry(Arc::clone(&registry));
            }
            *self.tailscale_registry.write() = registry;
        }
    }

    /// Override the Tailscale registry consulted for FakeIP bypass and
    /// `ts://<node>` / Quad100 queries.
    pub fn set_tailscale_registry(&mut self, registry: Arc<meow_common::TailscaleRegistry>) {
        self.bind_tailscale_registry(registry);
    }

    /// When `host` belongs to an active Tailscale node's authoritative MagicDNS or
    /// Split-DNS domain table and this resolver has a matching `ts://<node>` or
    /// Quad100 upstream in `main` or `fallback`, return only those owning Tailscale
    /// clients so internal Tailnet queries fail closed locally without racing or
    /// falling back to public nameservers.
    #[cfg(feature = "tailscale")]
    fn authoritative_tailscale_clients(&self, host: &str) -> Option<Vec<Arc<DnsClient>>> {
        let reg = Arc::clone(&self.tailscale_registry.read());
        let mut owning_nodes = reg.matching_magic_dns_nodes(host);
        if owning_nodes.is_empty() {
            owning_nodes = meow_common::global_tailscale_registry().matching_magic_dns_nodes(host);
        }
        if owning_nodes.is_empty() {
            return None;
        }
        let fallback = self.fallback.as_deref().unwrap_or_default();
        let exact: Vec<Arc<DnsClient>> = self
            .main
            .iter()
            .chain(fallback)
            .filter(|c| {
                c.tailscale_node()
                    .is_some_and(|n| owning_nodes.iter().any(|own| own.as_str() == n))
            })
            .cloned()
            .collect();
        if !exact.is_empty() {
            return Some(exact);
        }
        let quad100: Vec<Arc<DnsClient>> = self
            .main
            .iter()
            .chain(fallback)
            .filter(|c| c.is_quad100_client())
            .cloned()
            .collect();
        if !quad100.is_empty() {
            return Some(quad100);
        }
        None
    }
    /// Install wire-response rules after configuring the fake-IP pools.
    pub fn set_response_rules(&mut self, rules: Vec<ResponseRule>) -> Result<(), &'static str> {
        if rules
            .iter()
            .any(|rule| rule.action == ResponseAction::FakeIp)
            && (self.mode != DnsMode::FakeIp
                || (self.fakeip_v4.is_none() && self.fakeip_v6.is_none()))
        {
            return Err("dns.response-rules: fake-ip requires enhanced-mode: fake-ip and a pool");
        }
        self.response_rules = rules;
        Ok(())
    }

    pub(crate) fn has_response_rules(&self) -> bool {
        !self.response_rules.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn response_action(&self, host: &str, qtype: u16) -> Option<ResponseAction> {
        // Address aliases and system hosts entries are explicit hosts overrides
        // too. Generic types still use response rules, because the hosts table
        // cannot answer them.
        if matches!(qtype, 1 | 28) && self.has_hosts_entry(host) {
            return None;
        }
        self.match_response_rule(host, qtype)
    }

    /// Evaluate `dns.response-rules` without re-checking hosts presence.
    /// Callers have already suppressed A/AAAA when a hosts entry matched (or
    /// are evaluating a non-address query type where hosts never applies), so
    /// a concurrent system-hosts refresh cannot split rule suppression from
    /// address selection.
    pub(crate) fn match_response_rule(&self, host: &str, qtype: u16) -> Option<ResponseAction> {
        self.response_rules
            .iter()
            .find(|rule| rule.matches(host, qtype))
            .map(|rule| rule.action)
    }

    pub(crate) fn response_fake_ip(&self, host: &str, qtype: u16) -> Option<IpAddr> {
        match qtype {
            1 => self.fakeip_v4.as_ref().and_then(|pool| pool.lookup(host)),
            28 if self.ipv6 => self.fakeip_v6.as_ref().and_then(|pool| pool.lookup(host)),
            _ => None,
        }
    }

    /// The global (main) upstream clients — exposed so config-layer tests
    /// can assert which adapters `#PROXY`-tagged nameserver entries
    /// captured.
    /// Test-only swap of the main pool — sibling-module tests inject mock
    /// upstream clients (the field itself stays private to this module).
    #[cfg(test)]
    pub(crate) fn replace_main_for_test(&mut self, clients: Vec<Arc<DnsClient>>) {
        self.uses_system |= clients.iter().any(|client| client.uses_system());
        self.main = clients;
    }

    #[cfg(test)]
    pub(crate) fn inflight_v4_subscribers(&self) -> usize {
        self.inflight[inflight_slot(QueryFamilies::IPV4)]
            .iter()
            .map(|entry| entry.value().receiver_count())
            .sum()
    }

    pub fn main_nameservers(&self) -> &[Arc<DnsClient>] {
        &self.main
    }
}

pub(crate) enum HostsLookup<'a> {
    Addresses(HostsIps<'a>, Option<&'a str>),
    Alias(&'a str),
}

struct InflightGuard<'a> {
    map: &'a InflightMap,
    key: Arc<str>,
    _armed: (),
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.map.remove(self.key.as_ref());
    }
}

/// Default TTL stamped on synthesised fake-IP responses. Upstream Go mihomo
/// uses 1 s — same default here. Short TTL keeps clients honest after pool
/// wrap evictions.
pub const DEFAULT_FAKE_IP_TTL: Duration = Duration::from_secs(1);

/// TTL stamped on answers that have no upstream TTL to honor: hosts-trie
/// mappings. Matches the DNS server's pre-TTL-propagation default so hosts
/// answers behave exactly as before.
pub const HOSTS_ANSWER_TTL: Duration = Duration::from_secs(60);

fn clamp_ttl(raw: Duration) -> Duration {
    const MIN_TTL: Duration = Duration::from_secs(10);
    const MAX_TTL: Duration = Duration::from_secs(3600);
    raw.clamp(MIN_TTL, MAX_TTL)
}

/// Read the platform's configured recursive resolvers, used as bootstrap
/// nameservers when `default-nameserver` is absent but an encrypted upstream
/// (DoH/DoT) carries a hostname that must be resolved first.
///
/// Unix uses the shared backup-aware `/etc/resolv.conf` scan (port 53, UDP):
/// while the Linux TUN dns-guard owns that file, its pre-hijack backup is the
/// host configuration. Other platforms — or a scan yielding no addresses —
/// fall back to well-known public resolvers so bootstrap still succeeds in an
/// unconfigured environment. This mirrors mihomo's behaviour.
async fn system_nameservers() -> Vec<SocketAddr> {
    let mut out = crate::system::resolv_conf_nameservers().await;
    if out.is_empty() {
        // Fallback: well-known public resolvers.
        out.push(SocketAddr::from(([1, 1, 1, 1], 53)));
        out.push(SocketAddr::from(([8, 8, 8, 8], 53)));
    }
    out
}

#[derive(Clone, Debug)]
pub(crate) enum AddressLookupResult {
    Answer(IpAddr, Duration),
    NoData,
    NxDomain,
    /// A validated upstream response carrying an error rcode. The DNS
    /// server relays its rcode and sections; the positive/negative lookup
    /// arms above still build their specialized address answers locally.
    UpstreamError(Arc<Message>),
    Failed,
}

/// Outcome of the synchronous, upstream-free portion of a family lookup
/// (`lookup_ipv4_local` / `lookup_ipv6_local`).
pub(crate) enum LocalLookup<'a> {
    /// Fully answered without an upstream round-trip (hosts, fake-IP, or a
    /// fresh cache entry).
    Decided(AddressLookupResult),
    /// Requires the upstream pipeline, queried under this name — the
    /// queried host itself, or a hosts-alias target.
    Upstream(&'a str),
}

impl FamilySet {
    /// True when at least one queried family has a non-empty answer — the
    /// signal that a pool/tier result is a positive resolution.
    fn has_positive(&self) -> bool {
        self.v4
            .as_ref()
            .is_some_and(|a| matches!(a, FamilyAnswer::Answer { ips, .. } if !ips.is_empty()))
            || self
                .v6
                .as_ref()
                .is_some_and(|a| matches!(a, FamilyAnswer::Answer { ips, .. } if !ips.is_empty()))
    }

    /// Every IP carried by a positive (`Answer`) family — used by the
    /// fallback-filter's `ip_gated` check and by the bootstrap path.
    fn positive_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for ans in [&self.v4, &self.v6].into_iter().flatten() {
            if let FamilyAnswer::Answer { ips, .. } = ans {
                out.extend_from_slice(ips);
            }
        }
        out
    }

    /// A definitive negative **for the requested family set `want`**: no
    /// positive answer, and every requested family has a real `NoData`/`NxDomain`
    /// answer (not `None` — "never queried" — and not `Failed`). A `None`
    /// family means the client never got that far (e.g. the prefer-IPv4 path
    /// skipped AAAA after A failed, or AAAA itself errored), so the set is
    /// *not* a definitive answer for a `BOTH` query and must not short-circuit
    /// the race — another client may still supply the missing family. This is
    /// what `query_pool_set` uses to return on the first definitive negative
    /// instead of draining a dead upstream's full timeout (review issue C).
    fn is_definitive_negative(&self, want: QueryFamilies) -> bool {
        if want.is_empty() {
            return false;
        }
        let family_ok = |ans: &Option<FamilyAnswer>| {
            matches!(
                ans,
                Some(FamilyAnswer::NoData(_)) | Some(FamilyAnswer::NxDomain(_))
            )
        };
        let v4_ok = !want.contains(QueryFamilies::IPV4) || family_ok(&self.v4);
        let v6_ok = !want.contains(QueryFamilies::IPV6) || family_ok(&self.v6);
        // No positive (an `Answer` is always non-empty by construction) and
        // every requested family answered definitively.
        !self.has_positive() && v4_ok && v6_ok
    }

    /// Clamp every carried TTL into the cache's `[MIN, MAX]` window. The client
    /// returns raw upstream TTLs; the resolver owns the clamp policy so it is
    /// applied exactly once, both for the answer and the cache write.
    fn clamped(mut self) -> Self {
        for ans in [&mut self.v4, &mut self.v6].into_iter().flatten() {
            match ans {
                FamilyAnswer::Answer { ttl, .. }
                | FamilyAnswer::NoData(ttl)
                | FamilyAnswer::NxDomain(ttl) => {
                    *ttl = clamp_ttl(*ttl);
                }
                _ => {}
            }
        }
        self
    }
}

/// Grace period after receiving the first definitive negative from one
/// upstream in a tier before committing to it. A slower upstream may still
/// deliver a positive answer (split-horizon DNS, mixed upstream quality), so
/// we race the remaining futures briefly rather than cancelling them
/// immediately. The period is short enough that a truly dead upstream (5 s
/// client timeout) does not stall the lookup — the definitive-negative test
/// still completes well under 1 s.
///
/// The grace period is counted **per tier**: a lookup that runs the full
/// policy → main → fallback chain and receives a fast negative in every tier
/// accrues up to ~3× this period (≈900 ms) of extra latency before the
/// negative is returned.
const NEGATIVE_GRACE_PERIOD: Duration = Duration::from_millis(300);

/// Bootstrap is only the first of three operations that must fit in the
/// caller's query or dial timeout: the bootstrap tiers, the system-resolver
/// fallback, and the exchange waiting for this dial. Give the tiers at most
/// one third of the earliest remaining deadline so an unresponsive bootstrap
/// server cannot eat the enclosing budget. With no enclosing deadline, use
/// the default query timeout as the budget.
fn bootstrap_tier_budget() -> Duration {
    let now = tokio::time::Instant::now();
    let deadline = [active_query_deadline(), meow_common::dial::dial_deadline()]
        .into_iter()
        .flatten()
        .min();
    match deadline {
        // An installed but expired enclosing deadline must not be mistaken
        // for no deadline at all: expiry means there is no bootstrap budget.
        Some(deadline) => deadline
            .checked_duration_since(now)
            .map_or(Duration::ZERO, |remaining| remaining / 3),
        None => DEFAULT_QUERY_TIMEOUT / 3,
    }
}

/// Equal per-tier shares keep every applicable bootstrap tier reachable inside
/// the aggregate cap: a silent earlier tier may spend only its own share
/// before the pipeline advances.
fn bootstrap_per_tier_budget(budget: Duration, tiers: u32) -> Duration {
    budget / tiers.max(1)
}

/// Exact node `ip-version` modes make a wrong-family-only bootstrap answer a
/// miss. Prefer modes intentionally admit either family because the fallback
/// family remains a valid dial candidate.
fn filter_bootstrap_ip_version(
    ips: Vec<IpAddr>,
    ip_version: meow_common::IpVersion,
) -> Option<Vec<IpAddr>> {
    let filtered = match ip_version {
        meow_common::IpVersion::Ipv4 => ips
            .into_iter()
            .filter(|ip| ip.to_canonical().is_ipv4())
            .collect(),
        meow_common::IpVersion::Ipv6 => ips
            .into_iter()
            .filter(|ip| ip.to_canonical().is_ipv6())
            .collect(),
        meow_common::IpVersion::Dual
        | meow_common::IpVersion::Ipv4Prefer
        | meow_common::IpVersion::Ipv6Prefer => ips,
    };
    (!filtered.is_empty()).then_some(filtered)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UpstreamRouting {
    All,
    UnproxiedOnly,
}

/// Query a pool of clients in parallel for the requested family set `want`,
/// returning `(set, error)`: the first positive resolution or, after a short
/// grace period, the first definitive negative (review issue C: a fast
/// NODATA/NXDOMAIN from a healthy upstream no longer waits out a dead
/// upstream's full 5 s timeout), plus the most informative client failure
/// seen (errno-bearing preferred, #682). An upstream `Err` is not definitive
/// — keep racing the remaining clients. The grace period prevents a fast
/// negative from suppressing a slow positive in split-horizon /
/// multi-upstream configurations. Both slots may be `None` (empty pool); a
/// failure observed alongside a partial answer is reported alongside so the
/// caller can cache the partial *and* still surface the cause when no
/// complete answer arrives.
async fn query_pool_set(
    clients: &[Arc<DnsClient>],
    host: &str,
    want: QueryFamilies,
    ipv6_enabled: bool,
    routing: UpstreamRouting,
) -> (Option<FamilySet>, Option<ClientError>) {
    if clients.is_empty() {
        return (None, None);
    }
    let started = tokio::time::Instant::now();
    let mut pending = FuturesUnordered::new();
    for client in clients {
        if routing == UpstreamRouting::UnproxiedOnly && client.proxy().is_some() {
            continue;
        }
        pending.push(async move {
            let result = client.lookup_set(host, want, ipv6_enabled).await;
            (client, result)
        });
    }
    let mut negative: Option<FamilySet> = None;
    let mut upstream_err: Option<ClientError> = None;
    let mut negative_deadline: Option<tokio::time::Instant> = None;
    loop {
        // Once we have a definitive negative, wait for the remaining futures
        // with a bounded grace period instead of blocking indefinitely on a
        // dead upstream.
        let next = if let Some(deadline) = negative_deadline {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout_at(deadline, pending.next()).await {
                Ok(result) => result,
                Err(_) => break, // grace period elapsed
            }
        } else {
            pending.next().await
        };
        let Some((client, result)) = next else {
            break;
        };
        let set = match result {
            Ok(set) => set.clamped(),
            Err(error) => {
                // Upstream failures are otherwise invisible: the pool
                // returns `None` and the caller reports "no address" with
                // no hint of which server failed or why.
                debug!(
                    host,
                    upstream = %client.upstream_label(),
                    %error,
                    "DNS upstream query failed"
                );
                conn_note!(
                    Dns,
                    "{} failed for {host} after {} ms: {error}",
                    client.upstream_label(),
                    started.elapsed().as_millis()
                );
                upstream_err = prefer_errno(upstream_err, Some(error));
                continue;
            }
        };
        if set.has_positive() {
            conn_note!(
                Dns,
                "{} answered {host} → {} in {} ms",
                client.upstream_label(),
                IpList(&set.positive_ips()),
                started.elapsed().as_millis()
            );
            // A positive answer always wins, regardless of grace state.
            return (Some(set), upstream_err);
        }
        conn_note!(
            Dns,
            "{} has no address for {host} ({} ms)",
            client.upstream_label(),
            started.elapsed().as_millis()
        );
        let definitive = set.is_definitive_negative(want);
        if negative.is_none() {
            // First negative — definitive or partial. Don't return yet: a
            // slower upstream in this tier may still deliver a positive
            // answer. Start the grace timer for *either* kind so we don't
            // stall on a dead upstream (review issue C + M2: a partial
            // failure used to leave the timer unset, and a later
            // definitive negative could then never enter this branch —
            // the tier would wait out every upstream's full timeout).
            negative = Some(set);
            negative_deadline = Some(tokio::time::Instant::now() + NEGATIVE_GRACE_PERIOD);
        } else if definitive
            && !negative
                .as_ref()
                .is_some_and(|kept| kept.is_definitive_negative(want))
        {
            // A definitive negative strictly improves on a partial failure
            // kept as the last-resort answer. First-wins still applies
            // between two answers of equal quality.
            negative = Some(set);
        }
    }
    (negative, upstream_err)
}

/// [`query_pool_set`] with an optional tier share. A timeout is just another
/// upstream failure for tier traversal: bootstrap must advance to the next
/// unproxied tier instead of letting a silent tier consume the aggregate cap.
async fn query_pool_maybe_bounded(
    clients: &[Arc<DnsClient>],
    host: &str,
    want: QueryFamilies,
    ipv6_enabled: bool,
    routing: UpstreamRouting,
    tier_budget: Option<Duration>,
) -> (Option<FamilySet>, Option<ClientError>) {
    let query = query_pool_set(clients, host, want, ipv6_enabled, routing);
    let Some(budget) = tier_budget else {
        return query.await;
    };
    let own_deadline = tokio::time::Instant::now().checked_add(budget);
    let deadline = match (active_query_deadline(), own_deadline) {
        (Some(outer), Some(own)) => Some(outer.min(own)),
        (Some(outer), None) => Some(outer),
        (None, own) => own,
    };
    let Some(deadline) = deadline else {
        return query.await;
    };

    // Use one exact deadline for the collector scope and the backstop, and
    // poll the query first when both are ready. A dual-family client can then
    // return the positive family it completed at that deadline; the timer
    // remains only the cancellation backstop for a client that cannot finish.
    let scoped = crate::client::query_deadline_at_scope(deadline, query);
    tokio::pin!(scoped);
    let timer = tokio::time::sleep_until(deadline);
    tokio::pin!(timer);
    tokio::select! {
        biased;
        outcome = &mut scoped => outcome,
        _ = &mut timer => (None, Some(ClientError::Timeout(budget))),
    }
}

/// At most four addresses, then a count of the rest, for connection notes.
struct IpList<'a>(&'a [IpAddr]);

impl std::fmt::Display for IpList<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SHOWN: usize = 4;
        for (i, ip) in self.0.iter().take(SHOWN).enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ip}")?;
        }
        if self.0.len() > SHOWN {
            write!(f, " (+{} more)", self.0.len() - SHOWN)?;
        }
        Ok(())
    }
}

/// Fold a tier chain's raw `(set, error)` outcome into the caller-facing
/// `Result`. A positive or definitive-negative set is a real verdict and
/// wins outright; otherwise an observed upstream failure is the honest
/// answer — returning `None` ("unresolvable") would reclassify e.g. an
/// `EMFILE` opening the upstream socket as a member-health failure (#682).
/// A partial set reported alongside an error is still merged into the
/// cache by `run_pipeline` before this collapses.
fn collapse_outcome(
    set: Option<FamilySet>,
    err: Option<ClientError>,
    want: QueryFamilies,
) -> Result<Option<FamilySet>, ClientError> {
    let verdict = set
        .as_ref()
        .is_some_and(|s| s.has_positive() || s.is_definitive_negative(want));
    if verdict {
        return Ok(set);
    }
    match err {
        Some(e) => Err(e),
        None => Ok(set),
    }
}

fn encrypted_upstream_label(url: &NameServerUrl) -> Option<String> {
    match url {
        NameServerUrl::Tls { addr, port, sni } => {
            let mut label = format!("tls://{}", authority_label(addr, *port, 853));
            if sni != &addr.to_string() {
                label.push('#');
                label.push_str(sni);
            }
            Some(label)
        }
        NameServerUrl::Https {
            addr,
            port,
            path,
            sni,
            h3,
        } => {
            let mut label = format!("https://{}{}", authority_label(addr, *port, 443), path);
            match h3 {
                H3Policy::Off => {}
                H3Policy::Prefer => {
                    label.push_str(crate::upstream::h3_parameter_separator(path));
                    label.push_str("h3=prefer");
                }
                H3Policy::Force => {
                    label.push_str(crate::upstream::h3_parameter_separator(path));
                    label.push_str("h3=true");
                }
            }
            if sni != &addr.to_string() {
                label.push('#');
                label.push_str(sni);
            }
            Some(label)
        }
        NameServerUrl::Quic { addr, port, sni } => {
            let mut label = format!("quic://{}", authority_label(addr, *port, 853));
            if sni != &addr.to_string() {
                label.push('#');
                label.push_str(sni);
            }
            Some(label)
        }
        _ => None,
    }
}

fn authority_label(addr: &HostOrIp, port: u16, default_port: u16) -> String {
    let host = match addr {
        HostOrIp::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => addr.to_string(),
    };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Typed-record counterpart of `query_pool_set`: queries a client pool for an
/// arbitrary `RecordType` (TXT, MX, SRV, HTTPS, …) and returns the first
/// successful `Message`. Callers relay or consume the whole message — the
/// server forwards all three sections verbatim, the API serializes them.
///
/// `name` is the wire-faithful query name; unlike `query_pool_set` this
/// races first-Ok-wins — any validated `Message` (including a negative
/// rcode) answers, so pool semantics differ from the address pipeline's
/// positive-preference and grace period.
async fn query_pool_generic(
    clients: &[Arc<DnsClient>],
    name: &Name,
    record_type: RecordType,
) -> Option<Message> {
    match clients.len() {
        0 => None,
        1 => clients[0].query_name(name, record_type).await.ok(),
        2 => {
            let f1 = clients[0].query_name(name, record_type);
            let f2 = clients[1].query_name(name, record_type);
            tokio::pin!(f1);
            tokio::pin!(f2);
            tokio::select! {
                r = &mut f1 => match r {
                    Ok(m) => Some(m),
                    Err(_) => (&mut f2).await.ok(),
                },
                r = &mut f2 => match r {
                    Ok(m) => Some(m),
                    Err(_) => (&mut f1).await.ok(),
                },
            }
        }
        _ => {
            let futs: Vec<_> = clients
                .iter()
                .map(|c| {
                    Box::pin(async move { c.query_name(name, record_type).await.map_err(|_| ()) })
                })
                .collect();
            futures::future::select_ok(futs).await.ok().map(|(m, _)| m)
        }
    }
}

impl Resolver {
    /// Attach a shared runtime [`SystemHosts`] store before publishing this
    /// resolver.
    pub fn with_system_hosts(mut self, system_hosts: Option<Arc<SystemHosts>>) -> Self {
        self.set_system_hosts(system_hosts);
        self
    }

    /// Install a shared runtime [`SystemHosts`] store in place before
    /// publishing this resolver.
    pub fn set_system_hosts(&mut self, system_hosts: Option<Arc<SystemHosts>>) {
        self.system_hosts = system_hosts;
    }

    /// Follow a mihomo-style hosts alias chain across the YAML `hosts:` trie
    /// and optional runtime [`SystemHosts`] store.
    ///
    /// YAML wins as a whole entry at every hop (including wildcards and
    /// redirects); system hosts is consulted only when YAML misses at the
    /// current name. Config parsing rejects cycles; the depth guard is a
    /// defensive backstop for programmatically-built tries passed to the public
    /// constructors.
    pub(crate) fn lookup_hosts_entry<'a>(&'a self, host: &str) -> Option<HostsLookup<'a>> {
        if !self.use_hosts {
            return None;
        }
        let mut current = host;
        let mut terminal_alias = None;
        for _ in 0..64 {
            match self.hosts.search(current) {
                Some(HostEntry::Addresses(ips)) => {
                    return Some(HostsLookup::Addresses(
                        HostsIps::Borrowed(ips.as_slice()),
                        terminal_alias,
                    ));
                }
                Some(HostEntry::Alias(alias)) => {
                    terminal_alias = Some(alias.as_str());
                    current = alias.as_str();
                }
                None => {
                    if let Some(ips) = self.system_hosts.as_ref().and_then(|sh| sh.lookup(current))
                    {
                        return Some(HostsLookup::Addresses(
                            HostsIps::Shared(ips),
                            terminal_alias,
                        ));
                    }
                    return terminal_alias.map(HostsLookup::Alias);
                }
            }
        }
        tracing::error!(host, "hosts alias chain exceeded 64 entries");
        None
    }

    #[allow(clippy::needless_pass_by_value)] // Vec<SocketAddr> is conventional for public constructors
    pub fn new(
        main_servers: Vec<SocketAddr>,
        fallback_servers: Vec<SocketAddr>,
        mode: DnsMode,
        hosts: impl Into<Arc<DomainTrie<HostEntry>>>,
        use_hosts: bool,
        ipv6: bool,
    ) -> Self {
        let main = Self::build_clients(&main_servers);
        let fallback = if fallback_servers.is_empty() {
            None
        } else {
            Some(Self::build_clients(&fallback_servers))
        };
        Self {
            uses_system: false,
            main,
            fallback,
            cache: DnsCache::new(4096),
            mode,
            hosts: hosts.into(),
            system_hosts: None,
            use_hosts,
            inflight: [DashMap::new(), DashMap::new(), DashMap::new()],
            policy: None,
            response_rules: Vec::new(),
            fallback_filter: None,
            fakeip_v4: None,
            fakeip_v6: None,
            fakeip_skipper: None,
            fakeip_ttl: DEFAULT_FAKE_IP_TTL,
            ipv6,
            direct: None,
            os_fallback: false,
            #[cfg(feature = "tailscale")]
            tailscale_registry: parking_lot::RwLock::new(meow_common::active_tailscale_registry()),
        }
    }

    pub fn from_clients(main: Vec<Arc<DnsClient>>, ipv6: bool) -> Self {
        let mut hosts = DomainTrie::new();
        hosts.seal();
        Self {
            uses_system: main.iter().any(|client| client.uses_system()),
            main,
            fallback: None,
            cache: DnsCache::new(4096),
            mode: DnsMode::Normal,
            hosts: Arc::new(hosts),
            system_hosts: None,
            use_hosts: false,
            inflight: [DashMap::new(), DashMap::new(), DashMap::new()],
            policy: None,
            response_rules: Vec::new(),
            fallback_filter: None,
            fakeip_v4: None,
            fakeip_v6: None,
            fakeip_skipper: None,
            fakeip_ttl: DEFAULT_FAKE_IP_TTL,
            ipv6,
            direct: None,
            os_fallback: false,
            #[cfg(feature = "tailscale")]
            tailscale_registry: parking_lot::RwLock::new(meow_common::active_tailscale_registry()),
        }
    }

    /// Construct the system-backed fallback resolver used when `dns.enable` is
    /// `false` (or the `dns:` section is omitted). Standard desktop/server
    /// lookups delegate to the OS stub resolver after consulting `hosts:`,
    /// while TUN/VPN/protected-socket environments query platform nameservers
    /// through `DnsClient::system` so DNS sockets stay loop-free.
    pub fn new_system(
        hosts: impl Into<Arc<DomainTrie<HostEntry>>>,
        use_hosts: bool,
        ipv6: bool,
    ) -> Self {
        Self {
            uses_system: true,
            main: vec![Arc::new(DnsClient::system())],
            fallback: None,
            cache: DnsCache::new(4096),
            mode: DnsMode::Normal,
            hosts: hosts.into(),
            system_hosts: None,
            use_hosts,
            inflight: [DashMap::new(), DashMap::new(), DashMap::new()],
            policy: None,
            response_rules: Vec::new(),
            fallback_filter: None,
            fakeip_v4: None,
            fakeip_v6: None,
            fakeip_skipper: None,
            fakeip_ttl: DEFAULT_FAKE_IP_TTL,
            ipv6,
            direct: None,
            os_fallback: true,
            #[cfg(feature = "tailscale")]
            tailscale_registry: parking_lot::RwLock::new(meow_common::active_tailscale_registry()),
        }
    }

    /// Build one UDP `DnsClient` per address. Used by the simple `new()`
    /// constructor and tests.
    fn build_clients(servers: &[SocketAddr]) -> Vec<Arc<DnsClient>> {
        servers
            .iter()
            .map(|addr| Arc::new(DnsClient::udp(*addr)))
            .collect()
    }

    /// Build a `Resolver` from `NameServerUrl` lists with no `#PROXY`
    /// support. Equivalent to
    /// [`Resolver::new_with_bootstrap_with_proxies`] with an empty
    /// registry; convenient for tests and call sites that don't need
    /// proxy-routed DNS.
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_bootstrap(
        main_urls: Vec<NameServerUrl>,
        fallback_urls: Vec<NameServerUrl>,
        default_ns: Vec<NameServerUrl>,
        mode: DnsMode,
        hosts: impl Into<Arc<DomainTrie<HostEntry>>>,
        use_hosts: bool,
        ipv6: bool,
        policy: Option<NameserverPolicy>,
        fallback_filter: Option<FallbackFilter>,
    ) -> Result<Self, BootstrapError> {
        Self::new_with_bootstrap_with_proxies(
            main_urls.into_iter().map(Into::into).collect(),
            fallback_urls.into_iter().map(Into::into).collect(),
            default_ns.into_iter().map(Into::into).collect(),
            mode,
            hosts,
            use_hosts,
            ipv6,
            policy,
            fallback_filter,
            &HashMap::new(),
            false,
        )
        .await
    }

    /// Build a `Resolver` from structured nameserver entries, running a
    /// bootstrap DNS lookup for any encrypted upstream that uses a
    /// hostname.
    ///
    /// `proxy_registry` resolves any `#PROXY` references on plain
    /// (`udp://`/`tcp://`) entries (issue #67 phase 2). Pass an empty map
    /// when proxies aren't yet built — entries that reference proxies
    /// will then be rejected with `BootstrapError::UnknownProxy`.
    ///
    /// `skip_bootstrap` is for offline validation (`-t`): all structural
    /// checks still run, but the bootstrap lookups are skipped and each
    /// hostname upstream is built against a placeholder address instead —
    /// validation must not perform network I/O (issue #716), and the
    /// resulting resolver is never queried because the process exits.
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_bootstrap_with_proxies(
        main_urls: Vec<NameServerEntry>,
        fallback_urls: Vec<NameServerEntry>,
        default_ns: Vec<NameServerEntry>,
        mode: DnsMode,
        hosts: impl Into<Arc<DomainTrie<HostEntry>>>,
        use_hosts: bool,
        ipv6: bool,
        policy: Option<NameserverPolicy>,
        fallback_filter: Option<FallbackFilter>,
        proxy_registry: &HashMap<SmolStr, Arc<dyn meow_common::Proxy>>,
        skip_bootstrap: bool,
    ) -> Result<Self, BootstrapError> {
        // ── Validate proxy references up front so misconfig fails loud.
        // `default_ns` entries are forbidden from carrying a proxy tag —
        // they are the bootstrap path that resolves the proxy server's own
        // hostname, so routing them through a proxy would create the
        // chicken-and-egg loop ADR-0012 warns about.
        for entry in &default_ns {
            if let Some(p) = entry.proxy.as_ref() {
                return Err(BootstrapError::UnknownProxy {
                    nameserver: entry.url.to_string(),
                    proxy: format!("{p} (default-nameserver may not use #PROXY or ?proxy=)"),
                });
            }
        }
        for entry in main_urls.iter().chain(fallback_urls.iter()) {
            if let Some(p) = entry.proxy.as_ref() {
                if !proxy_registry.contains_key(p.as_str()) {
                    return Err(BootstrapError::UnknownProxy {
                        nameserver: entry.url.to_string(),
                        proxy: p.clone(),
                    });
                }
                continue;
            }
            // Migration aid: `#name` on a tls:///https:// entry is SNI
            // here, not a proxy name — a config migrated from mihomo that
            // meant `#X` as a proxy tag silently loses its routing intent
            // when `X` happens to be a real proxy name. Warn loudly so the
            // user can switch to `?proxy=X`.
            let sni = match &entry.url {
                NameServerUrl::Tls { sni, .. }
                | NameServerUrl::Https { sni, .. }
                | NameServerUrl::Quic { sni, .. } => sni.as_str(),
                _ => continue,
            };
            if proxy_registry.contains_key(sni) {
                tracing::warn!(
                    "nameserver '{entry}' looks like it tags proxy '{sni}' with '#': \
                     `#X` on encrypted entries is SNI — did you mean `?proxy=X`?",
                    entry = entry.url
                );
            }
        }

        // Split out the bare URLs (for the existing match-arm helpers
        // below) and a parallel proxy-handle vector (Some when the entry
        // carried a validated #PROXY tag).
        let resolve_proxy =
            |entries: &[NameServerEntry]| -> Vec<Option<Arc<dyn meow_common::Proxy>>> {
                entries
                    .iter()
                    .map(|e| {
                        e.proxy
                            .as_ref()
                            .and_then(|p| proxy_registry.get(p.as_str()).cloned())
                    })
                    .collect()
            };
        let main_proxies = resolve_proxy(&main_urls);
        let fallback_proxies = resolve_proxy(&fallback_urls);
        let main_urls: Vec<NameServerUrl> = main_urls.into_iter().map(|e| e.url).collect();
        let fallback_urls: Vec<NameServerUrl> = fallback_urls.into_iter().map(|e| e.url).collect();
        let default_ns: Vec<NameServerUrl> = default_ns.into_iter().map(|e| e.url).collect();
        // Step 1: default nameservers are themselves the bootstrap roots, so
        // every entry must use an IP literal regardless of transport.
        for ns in &default_ns {
            if ns.needs_bootstrap().is_some() {
                return Err(BootstrapError::DefaultNameserverNotPlain {
                    entry: ns.to_string(),
                });
            }
        }

        // Step 2: Collect all URLs that need bootstrap (main + fallback only).
        // Policy resolvers are pre-built by the caller with IP literals.
        let mut hostnames_needing_bootstrap: BTreeSet<String> = BTreeSet::new();
        let mut first_encrypted_with_hostname: Option<String> = None;
        for (url, proxy) in main_urls
            .iter()
            .zip(main_proxies.iter())
            .chain(fallback_urls.iter().zip(fallback_proxies.iter()))
        {
            if let Some(host) = url.needs_bootstrap() {
                // A proxied hostname upstream is resolved *remotely* by
                // the proxy (mihomo `newDNSDialer` semantics) — the local
                // bootstrap path never needs its IP, and trying to get one
                // would defeat the point (the name may be unresolvable
                // locally by design).
                if proxy.is_some() {
                    continue;
                }
                if first_encrypted_with_hostname.is_none()
                    && matches!(
                        url,
                        NameServerUrl::Tls { .. }
                            | NameServerUrl::Https { .. }
                            | NameServerUrl::Quic { .. }
                    )
                {
                    first_encrypted_with_hostname = Some(url.to_string());
                }
                hostnames_needing_bootstrap.insert(host.to_string());
            }
        }

        // Step 3: Short-circuit if no bootstrap needed — or defer it
        // entirely under offline validation (`-t`), where no network I/O
        // is allowed. Hostname upstreams get an unreachable placeholder
        // so client construction still succeeds; `-t` exits without ever
        // querying the resolver, so the placeholder is never dialed.
        let resolved_map: HashMap<String, IpAddr> = if hostnames_needing_bootstrap.is_empty() {
            HashMap::new()
        } else if skip_bootstrap {
            for host in &hostnames_needing_bootstrap {
                tracing::debug!("offline validation: deferred DNS bootstrap for '{host}'");
            }
            // RFC 5737 TEST-NET-1 — strictly unroutable, unlike
            // UNSPECIFIED which aliases to localhost on POSIX stacks.
            let placeholder = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            hostnames_needing_bootstrap
                .iter()
                .map(|host| (host.clone(), placeholder))
                .collect()
        } else {
            // Step 4: Build throwaway bootstrap clients. When `default-nameserver`
            // is configured, use it. When absent, fall back to the system
            // resolvers (mihomo reads /etc/resolv.conf here rather than erroring).
            let bootstrap_clients: Vec<Arc<DnsClient>> = if default_ns.is_empty() {
                let system = system_nameservers().await;
                tracing::warn!(
                    "default-nameserver not configured; bootstrapping '{}' via system DNS ({} server(s) from /etc/resolv.conf or hardcoded fallback)",
                    first_encrypted_with_hostname.as_deref().unwrap_or("?"),
                    system.len(),
                );
                system
                    .into_iter()
                    .map(|addr| Arc::new(DnsClient::udp(addr).with_timeout(Duration::from_secs(3))))
                    .collect()
            } else {
                default_ns
                    .iter()
                    .map(|ns| {
                        Arc::new(
                            Self::build_resolver_client(ns, &HashMap::new(), None)
                                .with_timeout(Duration::from_secs(3)),
                        )
                    })
                    .collect()
            };

            // Resolve sequentially — fail-fast on first failure. Bootstrap
            // is deliberately dual-stack and **ignores the `ipv6`
            // preference** (the `true` below is not a placeholder): a
            // hostname-based encrypted upstream must be reachable at boot
            // even when its name only has an AAAA record, so filtering
            // v6 answers here by the user's `ipv6: false` would make such
            // upstreams unbootstrappable. The `ipv6` flag governs
            // resolution for proxied/direct traffic, not DNS
            // infrastructure connectivity.
            let mut map = HashMap::new();
            for host in &hostnames_needing_bootstrap {
                let (set, err) = query_pool_set(
                    &bootstrap_clients,
                    host,
                    QueryFamilies::BOTH,
                    true,
                    UpstreamRouting::All,
                )
                .await;
                let first = set.and_then(|set| set.positive_ips().into_iter().next());
                match first {
                    Some(ip) => {
                        map.insert(host.clone(), ip);
                    }
                    // The upstream failure is the honest `source` — e.g.
                    // "io: Too many open files" beats a context-less
                    // "no addresses returned" when bootstrap is the thing
                    // that ran out of fds (#682).
                    None => {
                        return Err(BootstrapError::CannotResolve {
                            host: host.clone(),
                            source: err.map_or_else(
                                || "no addresses returned".into(),
                                |e| -> BoxError { Box::new(e) },
                            ),
                        });
                    }
                }
            }
            map
        };

        // Steps 5 & 6: Build main + fallback — one resolver per URL for parallel dispatch.
        let main: Vec<Arc<DnsClient>> = main_urls
            .iter()
            .zip(main_proxies)
            .map(|(url, proxy)| Self::build_single_resolver_with_proxy(url, &resolved_map, proxy))
            .collect();
        let fallback: Option<Vec<_>> = if fallback_urls.is_empty() {
            None
        } else {
            Some(
                fallback_urls
                    .iter()
                    .zip(fallback_proxies)
                    .map(|(url, proxy)| {
                        Self::build_single_resolver_with_proxy(url, &resolved_map, proxy)
                    })
                    .collect(),
            )
        };

        Ok(Self {
            uses_system: main
                .iter()
                .chain(fallback.as_deref().unwrap_or_default())
                .chain(policy.as_ref().map_or(&[][..], NameserverPolicy::clients))
                .any(|client| client.uses_system()),
            main,
            fallback,
            cache: DnsCache::new(4096),
            mode,
            hosts: hosts.into(),
            system_hosts: None,
            use_hosts,
            inflight: [DashMap::new(), DashMap::new(), DashMap::new()],
            policy,
            response_rules: Vec::new(),
            fallback_filter,
            fakeip_v4: None,
            fakeip_v6: None,
            fakeip_skipper: None,
            fakeip_ttl: DEFAULT_FAKE_IP_TTL,
            ipv6,
            direct: None,
            os_fallback: false,
            #[cfg(feature = "tailscale")]
            tailscale_registry: parking_lot::RwLock::new(meow_common::active_tailscale_registry()),
        })
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6
    }

    /// The nameserver-policy matcher built from `dns.nameserver-policy`,
    /// `None` when the section was absent. Read-only — policy entries are
    /// immutable for the resolver's lifetime.
    pub fn nameserver_policy(&self) -> Option<&NameserverPolicy> {
        self.policy.as_ref()
    }

    /// Build a single `DnsClient` for one `NameServerUrl`, using `resolved`
    /// to substitute hostnames that needed bootstrap. Pass an empty map for
    /// IP-literal URLs (no hostname substitution needed).
    pub fn build_single_resolver(
        url: &NameServerUrl,
        resolved: &HashMap<String, IpAddr>,
    ) -> Arc<DnsClient> {
        Self::build_single_resolver_with_proxy(url, resolved, None)
    }

    /// Like [`Resolver::build_single_resolver`] but also attaches an optional
    /// proxy adapter so queries route via `proxy.dial_tcp` (issue #67
    /// phase 2). Pass `None` to get the unrouted client.
    ///
    /// A proxied upstream whose configured address is a **hostname** keeps
    /// the hostname in `DnsClient::proxy_target` (remote resolution by the
    /// proxy) and gets an unroutable placeholder `SocketAddr` — nothing
    /// ever dials it because every proxied exchange goes through
    /// `proxy.dial_tcp` with `Metadata.host` = the domain.
    pub fn build_single_resolver_with_proxy(
        url: &NameServerUrl,
        resolved: &HashMap<String, IpAddr>,
        proxy: Option<Arc<dyn meow_common::Proxy>>,
    ) -> Arc<DnsClient> {
        Arc::new(Self::build_resolver_client(url, resolved, proxy))
    }

    pub fn try_build_single_resolver_with_proxy(
        url: &NameServerUrl,
        resolved: &HashMap<String, IpAddr>,
        proxy: Option<Arc<dyn meow_common::Proxy>>,
    ) -> Result<Arc<DnsClient>, String> {
        Self::try_build_resolver_client(url, resolved, proxy).map(Arc::new)
    }

    fn build_resolver_client(
        url: &NameServerUrl,
        resolved: &HashMap<String, IpAddr>,
        proxy: Option<Arc<dyn meow_common::Proxy>>,
    ) -> DnsClient {
        Self::try_build_resolver_client(url, resolved, proxy).unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn validate_nameserver_features(url: &NameServerUrl) -> Result<(), String> {
        match url {
            NameServerUrl::Tls { .. } => {
                #[cfg(not(feature = "encrypted"))]
                {
                    return Err(
                        "nameserver uses scheme 'tls' which requires the 'encrypted' \
                        Cargo feature; rebuild with --features encrypted"
                            .into(),
                    );
                }
            }
            NameServerUrl::Https { h3, .. } => {
                #[cfg(feature = "quic-dns")]
                let _ = h3;
                #[cfg(not(feature = "encrypted"))]
                {
                    let _ = h3;
                    return Err(
                        "nameserver uses scheme 'https' which requires the 'encrypted' \
                        Cargo feature; rebuild with --features encrypted"
                            .into(),
                    );
                }
                #[cfg(all(feature = "encrypted", not(feature = "quic-dns")))]
                if h3.is_enabled() {
                    return Err(
                        "nameserver requests HTTP/3 (prefer-h3 / ?h3=) which requires \
                        the 'quic-dns' Cargo feature; rebuild with --features quic-dns"
                            .into(),
                    );
                }
            }
            NameServerUrl::Quic { .. } => {
                #[cfg(not(feature = "quic-dns"))]
                {
                    return Err(
                        "nameserver uses scheme 'quic' which requires the 'quic-dns' \
                        Cargo feature; rebuild with --features quic-dns"
                            .into(),
                    );
                }
            }
            NameServerUrl::Udp { .. }
            | NameServerUrl::Tcp { .. }
            | NameServerUrl::System
            | NameServerUrl::RCode { .. }
            | NameServerUrl::Tailscale { .. } => {}
        }
        Ok(())
    }

    pub fn try_build_resolver_client(
        url: &NameServerUrl,
        resolved: &HashMap<String, IpAddr>,
        proxy: Option<Arc<dyn meow_common::Proxy>>,
    ) -> Result<DnsClient, String> {
        Self::validate_nameserver_features(url)?;
        let (socket_addr, proxy_target) = match url {
            NameServerUrl::Udp { addr, port }
            | NameServerUrl::Tcp { addr, port }
            | NameServerUrl::Tls { addr, port, .. }
            | NameServerUrl::Https { addr, port, .. }
            | NameServerUrl::Quic { addr, port, .. } => {
                let proxy_target = match (addr, proxy.is_some()) {
                    (HostOrIp::Host(host), true) => Some((Arc::from(host.as_str()), *port)),
                    _ => None,
                };
                let ip = match addr {
                    HostOrIp::Ip(ip) => *ip,
                    // A proxied hostname's dial target lives in
                    // `proxy_target` — `proxy_dial` consults it first and
                    // this socket addr is never dialed, so it always gets
                    // the TEST-NET-1 placeholder even when `resolved`
                    // happens to carry a real IP for the same name (a
                    // non-proxied entry may share the hostname).
                    HostOrIp::Host(_) if proxy_target.is_some() => {
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
                    }
                    HostOrIp::Host(host) => resolved.get(host).copied().unwrap_or_else(|| {
                        // Reaching this arm is a bug — non-proxied
                        // hostnames were either resolved in the bootstrap
                        // map or rejected upstream, and proxied ones took
                        // the placeholder arm above. RFC 5737 TEST-NET-1:
                        // strictly unroutable, so a bug that reaches a
                        // *direct* dial fails fast rather than silently
                        // contacting 0.0.0.0/localhost.
                        debug_assert!(
                            proxy.is_some(),
                            "non-proxied nameserver hostname '{host}' escaped bootstrap"
                        );
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
                    }),
                };
                (SocketAddr::new(ip, *port), proxy_target)
            }
            NameServerUrl::System => {
                let client = DnsClient::system();
                // The structured parser rejects this combination. Keep a
                // programmatically supplied adapter attached so the exchange
                // fails explicitly instead of silently falling back to a
                // direct system-network query.
                return Ok(match proxy {
                    Some(p) => client.with_proxy(p),
                    None => client,
                });
            }
            NameServerUrl::RCode { code, .. } => {
                let client = DnsClient::rcode(*code);
                let client = match proxy {
                    Some(p) => client.with_proxy(p),
                    None => client,
                };
                return Ok(client);
            }
            NameServerUrl::Tailscale { node } => {
                #[cfg(feature = "tailscale")]
                {
                    let client =
                        DnsClient::tailscale(node, meow_common::active_tailscale_registry());
                    return Ok(match proxy {
                        Some(p) => client.with_proxy(p),
                        None => client,
                    });
                }
                #[cfg(not(feature = "tailscale"))]
                {
                    let _ = (node, proxy);
                    return Err(
                        "nameserver uses scheme 'ts' which requires the 'tailscale'                         Cargo feature; rebuild with --features tailscale"
                            .into(),
                    );
                }
            }
        };
        let label = encrypted_upstream_label(url);
        let client = match url {
            NameServerUrl::Udp { .. } => DnsClient::udp(socket_addr),
            NameServerUrl::Tcp { .. } => DnsClient::tcp(socket_addr),
            NameServerUrl::Tls { sni, .. } => {
                #[cfg(feature = "encrypted")]
                {
                    DnsClient::dot(socket_addr, sni)
                }
                #[cfg(not(feature = "encrypted"))]
                {
                    let _ = sni;
                    return Err(
                        "nameserver uses scheme 'tls' which requires the 'encrypted' \
                        Cargo feature; rebuild with --features encrypted"
                            .into(),
                    );
                }
            }
            NameServerUrl::Https { sni, path, h3, .. } => {
                #[cfg(feature = "quic-dns")]
                {
                    match h3 {
                        H3Policy::Off => DnsClient::doh(socket_addr, sni, path),
                        H3Policy::Prefer => DnsClient::doh3(socket_addr, sni, path),
                        H3Policy::Force => DnsClient::doh3_force(socket_addr, sni, path),
                    }
                }
                #[cfg(all(feature = "encrypted", not(feature = "quic-dns")))]
                {
                    let _ = h3;
                    if h3.is_enabled() {
                        return Err(
                            "nameserver requests HTTP/3 (prefer-h3 / ?h3=) which requires \
                            the 'quic-dns' Cargo feature; rebuild with --features quic-dns"
                                .into(),
                        );
                    }
                    DnsClient::doh(socket_addr, sni, path)
                }
                #[cfg(not(feature = "encrypted"))]
                {
                    let _ = (sni, path, h3);
                    return Err(
                        "nameserver uses scheme 'https' which requires the 'encrypted' \
                        Cargo feature; rebuild with --features encrypted"
                            .into(),
                    );
                }
            }
            NameServerUrl::Quic { sni, .. } => {
                #[cfg(feature = "quic-dns")]
                {
                    DnsClient::doq(socket_addr, sni)
                }
                #[cfg(not(feature = "quic-dns"))]
                {
                    let _ = sni;
                    return Err(
                        "nameserver uses scheme 'quic' which requires the 'quic-dns' \
                        Cargo feature; rebuild with --features quic-dns"
                            .into(),
                    );
                }
            }
            NameServerUrl::System
            | NameServerUrl::RCode { .. }
            | NameServerUrl::Tailscale { .. } => {
                unreachable!("address-free nameservers return before socket client construction")
            }
        };
        let client = match label {
            Some(label) => client.with_upstream_label(label),
            None => client,
        };
        Ok(match (proxy, proxy_target) {
            (Some(p), Some((host, port))) => client.with_proxy(p).with_proxy_target(host, port),
            (Some(p), None) => client.with_proxy(p),
            (None, _) => client,
        })
    }

    /// Resolve `host` through bootstrap-safe sources only: `hosts:` and the
    /// shared cache first, then the applicable policy/main/fallback tiers
    /// with every proxied client removed. The tier pass bypasses
    /// single-flight and never writes the shared cache — the caller may be
    /// the outer lookup for this same name — and it runs under the global
    /// DNS socket scope because upstream connections are shared resolver
    /// plumbing, not the dialing node's egress. `None` means the bootstrap
    /// sources produced no usable positive answer; whether to try the system
    /// resolver is the caller's decision.
    pub(crate) async fn resolve_ips_bootstrap_only(
        &self,
        host: &str,
        ip_version: meow_common::IpVersion,
    ) -> Option<Vec<IpAddr>> {
        // Perform ONE hosts lookup so a concurrent system-hosts refresh cannot
        // split the local address check from the redirect target name.
        let lookup_host = match self.lookup_hosts_entry(host) {
            Some(HostsLookup::Addresses(ips, target)) => {
                if let Some(matched) = self
                    .filter_enabled_ips(&ips)
                    .and_then(|enabled| filter_bootstrap_ip_version(enabled, ip_version))
                {
                    return Some(matched);
                }
                // Wrong-family-only hosts pin (e.g. IPv6-only entry under
                // `ip-version: ipv4`): fall through rather than short-circuiting
                // straight to the system resolver (issue #1077).
                target.unwrap_or(host)
            }
            Some(HostsLookup::Alias(alias)) => alias,
            None => host,
        };
        self.resolve_ips_bootstrap_only_after_hosts(lookup_host, ip_version)
            .await
    }

    async fn resolve_ips_bootstrap_only_after_hosts(
        &self,
        lookup_host: &str,
        ip_version: meow_common::IpVersion,
    ) -> Option<Vec<IpAddr>> {
        let want = self.bootstrap_want_families(ip_version);
        if want.is_empty() {
            return None;
        }
        let mut missing = want;
        if let Some(cached) = self.cache.get_lookup(lookup_host) {
            if let Some(matched) = self
                .filter_enabled_ips(&cached.ips)
                .and_then(|enabled| filter_bootstrap_ip_version(enabled, ip_version))
            {
                return Some(matched);
            }
            // Do not re-query a family the cache already proves definitively
            // negative (fresh NODATA/NXDOMAIN), but fall through to unproxied
            // bootstrap tiers for any requested family that is still uncached
            // (issue #1077).
            if cached.v4.is_fresh() {
                missing = missing.minus(QueryFamilies::IPV4);
            }
            if cached.v6.is_fresh() {
                missing = missing.minus(QueryFamilies::IPV6);
            }
            if missing.is_empty() {
                return None;
            }
        }
        self.resolve_ips_bootstrap_tiers(lookup_host, ip_version, missing)
            .await
    }

    fn bootstrap_want_families(&self, ip_version: meow_common::IpVersion) -> QueryFamilies {
        match ip_version {
            meow_common::IpVersion::Ipv6 if self.ipv6 => QueryFamilies::IPV6,
            meow_common::IpVersion::Ipv6 => QueryFamilies::NONE,
            meow_common::IpVersion::Dual
            | meow_common::IpVersion::Ipv4Prefer
            | meow_common::IpVersion::Ipv6Prefer
                if self.ipv6 =>
            {
                QueryFamilies::BOTH
            }
            _ => QueryFamilies::IPV4,
        }
    }

    async fn resolve_ips_bootstrap_tiers(
        &self,
        lookup_host: &str,
        ip_version: meow_common::IpVersion,
        want: QueryFamilies,
    ) -> Option<Vec<IpAddr>> {
        let budget = bootstrap_tier_budget();
        if budget.is_zero() {
            return None;
        }
        // The outer query may already hold this name's single-flight
        // entry. Run the tiers directly so this lookup neither waits on
        // that entry nor publishes its bootstrap answer to the shared cache.
        let bootstrap = meow_common::dialer_opts_scope(
            meow_common::DialerOpts::global_only(),
            meow_common::brutal_carrier_scope(
                None,
                self.pipeline_inner_tier_bounded(
                    lookup_host,
                    want,
                    UpstreamRouting::UnproxiedOnly,
                    Some(bootstrap_per_tier_budget(
                        budget,
                        self.bootstrap_tier_count(lookup_host),
                    )),
                ),
            ),
        );
        let Ok((set, _)) = tokio::time::timeout(budget, bootstrap).await else {
            return None;
        };
        set.and_then(|set| self.filter_enabled_ips(&set.positive_ips()))
            .and_then(|ips| filter_bootstrap_ip_version(ips, ip_version))
    }

    /// Resolve `host` to every enabled address.
    ///
    /// `Ok(Some(ips))` — at least one dialable address; `Ok(None)` — the
    /// lookup completed but the name is unresolvable (definitive negative
    /// or exhausted cache); `Err` — the lookup itself *failed*: no
    /// upstream produced a complete answer. The `Err` arm carries the
    /// upstream failure's `io::Error` — including `raw_os_error` — so a
    /// local `EMFILE` while opening the resolver socket reaches
    /// `is_local_resource_error` intact instead of decaying into a
    /// "host unresolvable" member-health failure (#682).
    pub async fn resolve_ips(&self, host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        if meow_common::socket_protect::in_dns_via_proxy_dial()
            && !(self.os_fallback && !must_use_protected_system_dns())
        {
            return self.resolve_ips_in_proxy_fence(host, true).await;
        }
        self.resolve_ips_unfenced(host).await
    }

    #[cold]
    #[inline(never)]
    fn resolve_ips_in_proxy_fence<'a>(
        &'a self,
        host: &'a str,
        check_hosts: bool,
    ) -> BoxedIpsFuture<'a> {
        Box::pin(async move {
            let ip_version = meow_common::socket_protect::requested_ip_version();
            let bootstrap = if check_hosts {
                self.resolve_ips_bootstrap_only(host, ip_version).await
            } else {
                self.resolve_ips_bootstrap_only_after_hosts(host, ip_version)
                    .await
            };
            if let Some(ips) = bootstrap {
                return Ok(Some(ips));
            }
            let mut ips: Vec<IpAddr> = tokio::net::lookup_host((host, 0u16))
                .await?
                .map(|addr| addr.ip())
                .collect();
            ips.sort();
            ips.dedup();
            Ok(self.filter_enabled_ips(&ips))
        })
    }

    pub async fn resolve_ips_direct(&self, host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        self.resolve_ips_unfenced(host).await
    }

    fn resolve_hosts_step<'a>(&'a self, host: &'a str) -> Result<Vec<IpAddr>, &'a str> {
        match self.lookup_hosts_entry(host) {
            Some(HostsLookup::Addresses(ips, target)) => {
                // A hosts entry with no enabled IPs (e.g. IPv6-only under
                // `ipv6: false`) falls through to upstream rather than
                // short-circuiting to `None`.
                if let Some(enabled) = self.filter_enabled_ips(&ips) {
                    conn_note!(Dns, "hosts: {host} → {}", IpList(&enabled));
                    return Ok(enabled);
                }
                Err(target.unwrap_or(host))
            }
            Some(HostsLookup::Alias(alias)) => Err(alias),
            None => Err(host),
        }
    }

    /// Resolve `host` for a disabled `ResolverSlot` (`dns.enable: false`): consults
    /// `hosts:` first, then delegates to the OS stub resolver or protected
    /// `DnsClient::system` without ever contacting custom `self.main` upstreams.
    pub async fn resolve_ips_system(&self, host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        let lookup_host = match self.resolve_hosts_step(host) {
            Ok(enabled) => return Ok(Some(enabled)),
            Err(lookup_host) => lookup_host,
        };
        self.resolve_ips_system_boxed(lookup_host).await
    }

    #[cold]
    #[inline(never)]
    fn resolve_ips_system_boxed<'a>(&'a self, lookup_host: &'a str) -> BoxedIpsFuture<'a> {
        Box::pin(async move {
            if !must_use_protected_system_dns() {
                return self.resolve_ips_via_os(lookup_host).await;
            }
            let fut = async move {
                if self.os_fallback {
                    self.resolve_ips_protected_pipeline(lookup_host).await
                } else {
                    self.query_system_pool_ips(lookup_host).await
                }
            };
            meow_common::dialer_opts_scope(
                meow_common::DialerOpts::global_only(),
                meow_common::brutal_carrier_scope(None, fut),
            )
            .await
        })
    }

    async fn query_system_pool_ips(&self, lookup_host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        let required = if self.ipv6 {
            QueryFamilies::BOTH
        } else {
            QueryFamilies::IPV4
        };
        let system_pool = [Arc::new(DnsClient::system())];
        let (set, err) = query_pool_set(
            &system_pool,
            lookup_host,
            required,
            self.ipv6,
            UpstreamRouting::UnproxiedOnly,
        )
        .await;
        match collapse_outcome(set, err, required) {
            Ok(Some(set)) => Ok(self.filter_enabled_ips(&set.positive_ips())),
            Ok(None) => Ok(None),
            Err(e) => Err(e.to_io()),
        }
    }

    async fn resolve_ips_via_os(&self, lookup_host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        let addrs = match meow_common::resolve_host_all_system(lookup_host, 0).await {
            Ok(addrs) => addrs,
            Err(e) if is_os_name_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut ips = Vec::with_capacity(addrs.len());
        for addr in addrs {
            let ip = addr.ip().to_canonical();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        Ok(self.filter_enabled_ips(&ips))
    }

    /// [`Self::resolve_ips`] with the DNS-via-proxy fence bypassed — the
    /// proxy-server path only. See [`Self::resolve_ips_for_proxy_server`].
    async fn resolve_ips_unfenced(&self, host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        let lookup_host = match self.resolve_hosts_step(host) {
            Ok(enabled) => return Ok(Some(enabled)),
            Err(lookup_host) => lookup_host,
        };
        self.resolve_ips_unfenced_after_hosts(lookup_host).await
    }

    async fn resolve_ips_unfenced_after_hosts(
        &self,
        lookup_host: &str,
    ) -> io::Result<Option<Vec<IpAddr>>> {
        if self.os_fallback {
            return self.resolve_ips_system_boxed(lookup_host).await;
        }
        self.resolve_ips_protected_pipeline(lookup_host).await
    }

    async fn resolve_ips_protected_pipeline(
        &self,
        lookup_host: &str,
    ) -> io::Result<Option<Vec<IpAddr>>> {
        let required = if self.ipv6 {
            QueryFamilies::BOTH
        } else {
            QueryFamilies::IPV4
        };
        // Only query the families the cache cannot already answer. Fresh
        // families (Answer or NoData) are dropped from the query set so a
        // short-TTL AAAA re-query doesn't redundantly re-fetch a still-fresh A.
        //
        // We must NOT short-circuit when *some* enabled IPs are cached but a
        // required family is still `Miss` — doing so would starve
        // `DirectAdapter` of the missing family's addresses and remove its
        // connection-fallback capability (e.g. A cached, AAAA not yet queried
        // → only IPv4 returned → IPv6 fallback lost).
        let mut want = required;
        if let Some(cached) = self.cache.get_lookup(lookup_host) {
            if cached.v4.is_fresh() && required.contains(QueryFamilies::IPV4) {
                want = want.minus(QueryFamilies::IPV4);
            }
            if cached.v6.is_fresh() && required.contains(QueryFamilies::IPV6) {
                want = want.minus(QueryFamilies::IPV6);
            }
        }
        // A pipeline failure is deferred, not returned immediately: a sibling
        // family already fresh in the cache may still produce a usable
        // answer below. The error is only reported when nothing else can.
        let mut lookup_err: Option<io::Error> = None;
        let pipeline_set = if want.is_empty() {
            None
        } else {
            match self.run_pipeline(lookup_host, want).await {
                Ok(set) => set,
                Err(e) => {
                    lookup_err = Some(e.to_io());
                    None
                }
            }
        };
        // Prefer the pipeline's own result over re-reading the shared
        // cache: the entry can be LRU-evicted (1024 forward entries under
        // load) between the merge and a re-read, which would turn a
        // just-successful lookup into "host unresolvable" (review H3).
        // A full-set, definitive result covers every required family, so
        // it is returned directly; anything less definitive (a subset
        // result — some family was already fresh in the cache — or a
        // partial failure) is combined with the cache below.
        if let Some(set) = &pipeline_set {
            if want == required {
                if let Some(enabled) = self.filter_enabled_ips(&set.positive_ips()) {
                    return Ok(Some(enabled));
                }
                if set.is_definitive_negative(want) {
                    // Every required family answered definitively (no
                    // usable addresses) — the name is genuinely
                    // unresolvable.
                    return Ok(None);
                }
            }
        }
        // Re-read the cache to merge the families that were already fresh
        // (not re-queried) with the freshly queried ones.
        if let Some(cached) = self.cache.get_lookup(lookup_host) {
            if let Some(enabled) = self.filter_enabled_ips(&cached.ips) {
                if want.is_empty() {
                    conn_note!(Dns, "Cached: {lookup_host} → {}", IpList(&enabled));
                }
                return Ok(Some(enabled));
            }
            // No usable IPs. If every required family is now fresh (cached or
            // just queried), the name is genuinely unresolvable — return `None`
            // rather than looping or masking the negative as a transient fail.
            let all_required_fresh = (!required.contains(QueryFamilies::IPV4)
                || cached.v4.is_fresh())
                && (!required.contains(QueryFamilies::IPV6) || cached.v6.is_fresh());
            if all_required_fresh {
                return Ok(None);
            }
        }
        // The cache re-read missed (e.g. the entry was evicted between the
        // merge and the read). If the pipeline still produced addresses for
        // the families it queried, hand those back rather than reporting the
        // host unresolvable.
        if let Some(set) = &pipeline_set {
            if let Some(enabled) = self.filter_enabled_ips(&set.positive_ips()) {
                return Ok(Some(enabled));
            }
        }
        match lookup_err {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }

    /// [`Self::resolve_ips`] restricted to answers this resolver already
    /// holds — the `hosts:` trie and the DNS cache. Never queries an
    /// upstream, so it can never dial a proxy.
    ///
    /// This is the answer offered when the host-resolver hook is re-entered
    /// (a `#PROXY` nameserver dialing the very proxy whose server hostname
    /// is being looked up). Going upstream there would re-enter the resolver
    /// and stall on its own single-flight entry; returning what is already
    /// known keeps `hosts:` mappings and warm cache entries authoritative
    /// for proxy-server hostnames even on that path.
    pub fn resolve_ips_local(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.resolve_ips_local_with_hosts(host, self.lookup_hosts_entry(host))
            .ok()
    }

    fn resolve_ips_local_with_hosts<'a>(
        &'a self,
        host: &'a str,
        hosts: Option<HostsLookup<'a>>,
    ) -> Result<Vec<IpAddr>, &'a str> {
        let lookup_host = match hosts {
            Some(HostsLookup::Addresses(ips, target)) => {
                if let Some(enabled) = self.filter_enabled_ips(&ips) {
                    return Ok(enabled);
                }
                target.unwrap_or(host)
            }
            Some(HostsLookup::Alias(alias)) => alias,
            None => host,
        };
        if let Some(cached) = self.cache.get_lookup(lookup_host) {
            if let Some(enabled) = self.filter_enabled_ips(&cached.ips) {
                return Ok(enabled);
            }
        }
        Err(lookup_host)
    }

    async fn resolve_ips_after_hosts(&self, lookup_host: &str) -> io::Result<Option<Vec<IpAddr>>> {
        if meow_common::socket_protect::in_dns_via_proxy_dial()
            && !(self.os_fallback && !must_use_protected_system_dns())
        {
            return self.resolve_ips_in_proxy_fence(lookup_host, false).await;
        }
        self.resolve_ips_unfenced_after_hosts(lookup_host).await
    }

    /// Evaluate a hosts override for UDP routing from a single hosts lookup so
    /// a concurrent runtime system-hosts refresh cannot split override presence
    /// from address resolution.
    pub async fn resolve_hosts_override(&self, host: &str) -> HostsOverride {
        let lookup_host = match self.lookup_hosts_entry(host) {
            None => return HostsOverride::None,
            Some(HostsLookup::Addresses(ips, target)) => {
                if let Some(ip) = ips.iter().copied().find(|&ip| self.is_enabled_ip(ip)) {
                    conn_note!(Dns, "hosts: {host} → {}", IpList(&[ip]));
                    return HostsOverride::Resolved(ip);
                }
                // Matches `resolve_ips_unfenced` (Review issue E): a hosts
                // entry carrying only disabled-family IPs (e.g. IPv6-only under
                // `ipv6: false`) falls through to cache/upstream for `host`
                // without re-entering hosts.
                target.unwrap_or(host)
            }
            Some(HostsLookup::Alias(alias)) => alias,
        };
        match self.resolve_ips_after_hosts(lookup_host).await {
            Ok(Some(ips)) => match ips.into_iter().next() {
                Some(ip) => HostsOverride::Resolved(ip),
                None => HostsOverride::NoEnabledAddress,
            },
            Ok(None) => HostsOverride::NoEnabledAddress,
            Err(e) => {
                debug!("hosts override {host} -> {lookup_host} dropped upstream error: {e}");
                HostsOverride::NoEnabledAddress
            }
        }
    }

    /// [`Self::resolve_ips`] first address. Same `Ok`/`Err` contract —
    /// `Err` keeps the upstream failure's `io::Error` (errno intact, #682).
    pub async fn resolve_ip(&self, host: &str) -> io::Result<Option<IpAddr>> {
        Ok(self
            .resolve_ips(host)
            .await?
            .and_then(|ips| ips.into_iter().next()))
    }

    /// Resolve a **proxy server** hostname (`meow_common::HostResolver` hook
    /// path) with one level of fence exemption.
    ///
    /// The dedicated `dns.proxy-server-nameserver` resolver has its own
    /// single-flight entries and preserves its configured upstream routing,
    /// cache and error behavior inside a DNS-via-proxy dial.
    /// [`meow_common::socket_protect::in_proxy_server_resolution`] bounds
    /// the exemption to one level.
    pub async fn resolve_ips_for_proxy_server(
        &self,
        host: &str,
    ) -> io::Result<Option<Vec<IpAddr>>> {
        if meow_common::socket_protect::in_dns_via_proxy_dial()
            && !meow_common::socket_protect::in_proxy_server_resolution()
        {
            return meow_common::socket_protect::proxy_server_resolution_scope(
                self.resolve_ips_unfenced(host),
            )
            .await;
        }
        self.resolve_ips(host).await
    }

    /// [`Self::resolve_ips_for_proxy_server`] first address.
    pub async fn resolve_ip_for_proxy_server(&self, host: &str) -> io::Result<Option<IpAddr>> {
        Ok(self
            .resolve_ips_for_proxy_server(host)
            .await?
            .and_then(|ips| ips.into_iter().next()))
    }

    /// Best-effort resolution for the pre-resolve hint paths (`dst_ip`
    /// seeding). Callers have no error destination — the errno-bearing
    /// failure re-surfaces on the real dial's own `resolve_ips`, so the
    /// `Err` arm decays to `None` here (logged at debug so a persistent
    /// local-resource failure is still visible in traces).
    pub async fn resolve_ip_real(&self, host: &str) -> Option<IpAddr> {
        match self.resolve_ip(host).await {
            Ok(ip) => ip,
            Err(e) => {
                debug!("pre-resolve hint for {host} dropped upstream error: {e}");
                None
            }
        }
    }

    pub async fn lookup_ipv4(&self, host: &str) -> Option<IpAddr> {
        self.lookup_ipv4_with_ttl(host).await.map(|(ip, _)| ip)
    }

    /// Like [`Self::lookup_ipv4`], but also returns the TTL the answer should
    /// carry: the fake-IP TTL for synthesised addresses, the entry's remaining
    /// lifetime for cache hits, and the upstream's (clamped) TTL for fresh
    /// lookups. Hosts-trie hits get [`HOSTS_ANSWER_TTL`] — static mappings
    /// have no upstream TTL to honor.
    pub async fn lookup_ipv4_with_ttl(&self, host: &str) -> Option<(IpAddr, Duration)> {
        match self.lookup_ipv4_result(host).await {
            AddressLookupResult::Answer(ip, ttl) => Some((ip, ttl)),
            AddressLookupResult::NoData
            | AddressLookupResult::NxDomain
            | AddressLookupResult::UpstreamError(_)
            | AddressLookupResult::Failed => None,
        }
    }

    /// The synchronously-decidable prefix of [`Self::lookup_ipv4_result`]:
    /// hosts trie, fake-IP synthesis, and fresh cache entries. The DNS
    /// serve loop uses this to answer warm queries inline instead of
    /// queueing them behind slow upstream lookups (issue #515).
    #[cfg(test)]
    pub(crate) fn lookup_ipv4_local<'a>(&'a self, host: &'a str) -> LocalLookup<'a> {
        self.lookup_ipv4_local_with_hosts(host, self.lookup_hosts_entry(host))
    }

    pub(crate) fn lookup_ipv4_local_with_hosts<'a>(
        &'a self,
        host: &'a str,
        hosts: Option<HostsLookup<'a>>,
    ) -> LocalLookup<'a> {
        match hosts {
            Some(HostsLookup::Addresses(ips, _)) => {
                return LocalLookup::Decided(
                    ips.iter()
                        .find(|ip| ip.is_ipv4())
                        .copied()
                        .map_or(AddressLookupResult::NoData, |ip| {
                            AddressLookupResult::Answer(ip, HOSTS_ANSWER_TTL)
                        }),
                );
            }
            Some(HostsLookup::Alias(alias)) => {
                return LocalLookup::Upstream(alias);
            }
            None => {}
        }
        // Fake-IP mode: synthesise from the v4 pool unless the skipper says
        // bypass. The hosts trie above still wins — explicit user mappings
        // never get rewritten to a fake address.
        if self.mode == DnsMode::FakeIp {
            if let Some(pool) = &self.fakeip_v4 {
                if !self.skipper_bypasses(host) {
                    return LocalLookup::Decided(match pool.lookup(host) {
                        Some(ip) => AddressLookupResult::Answer(ip, self.fakeip_ttl),
                        // Frozen by shutdown: never synthesise an unpersisted
                        // allocation; answer NODATA instead.
                        None => AddressLookupResult::NoData,
                    });
                }
            }
        }
        if let Some(hit) = self.fresh_family_hit(host, QueryFamilies::IPV4) {
            return LocalLookup::Decided(hit);
        }
        LocalLookup::Upstream(host)
    }

    pub(crate) async fn lookup_ipv4_result(&self, host: &str) -> AddressLookupResult {
        self.lookup_ipv4_result_with_hosts(host, self.lookup_hosts_entry(host))
            .await
    }

    pub(crate) async fn lookup_ipv4_result_with_hosts(
        &self,
        host: &str,
        hosts: Option<HostsLookup<'_>>,
    ) -> AddressLookupResult {
        let target = match self.lookup_ipv4_local_with_hosts(host, hosts) {
            LocalLookup::Decided(r) => return r,
            LocalLookup::Upstream(name) => name,
        };
        self.lookup_real_with_ttl(target, RecordType::A).await
    }

    pub async fn lookup_ipv6(&self, host: &str) -> Option<IpAddr> {
        self.lookup_ipv6_with_ttl(host).await.map(|(ip, _)| ip)
    }

    /// AAAA counterpart of [`Self::lookup_ipv4_with_ttl`] — same TTL contract.
    pub async fn lookup_ipv6_with_ttl(&self, host: &str) -> Option<(IpAddr, Duration)> {
        match self.lookup_ipv6_result(host).await {
            AddressLookupResult::Answer(ip, ttl) => Some((ip, ttl)),
            AddressLookupResult::NoData
            | AddressLookupResult::NxDomain
            | AddressLookupResult::UpstreamError(_)
            | AddressLookupResult::Failed => None,
        }
    }

    /// The synchronously-decidable prefix of [`Self::lookup_ipv6_result`]:
    /// IPv6-disable short-circuit, hosts trie, fake-IP synthesis, and fresh
    /// cache entries (issue #515).
    #[cfg(test)]
    pub(crate) fn lookup_ipv6_local<'a>(&'a self, host: &'a str) -> LocalLookup<'a> {
        if !self.ipv6 {
            return LocalLookup::Decided(AddressLookupResult::NoData);
        }
        self.lookup_ipv6_local_with_hosts(host, self.lookup_hosts_entry(host))
    }

    pub(crate) fn lookup_ipv6_local_with_hosts<'a>(
        &'a self,
        host: &'a str,
        hosts: Option<HostsLookup<'a>>,
    ) -> LocalLookup<'a> {
        if !self.ipv6 {
            return LocalLookup::Decided(AddressLookupResult::NoData);
        }
        match hosts {
            Some(HostsLookup::Addresses(ips, _)) => {
                return LocalLookup::Decided(
                    ips.iter()
                        .find(|ip| ip.is_ipv6())
                        .copied()
                        .map_or(AddressLookupResult::NoData, |ip| {
                            AddressLookupResult::Answer(ip, HOSTS_ANSWER_TTL)
                        }),
                );
            }
            Some(HostsLookup::Alias(alias)) => {
                return LocalLookup::Upstream(alias);
            }
            None => {}
        }
        // Fake-IP mode for AAAA: synthesise from the v6 pool if configured.
        // If only a v4 pool is configured (the common case — upstream
        // default is `198.18.0.1/16` only), report NODATA so the server emits
        // a NOERROR with zero answers and clients fall back to IPv4.
        if self.mode == DnsMode::FakeIp {
            if let Some(pool) = &self.fakeip_v6 {
                if !self.skipper_bypasses(host) {
                    return LocalLookup::Decided(match pool.lookup(host) {
                        Some(ip) => AddressLookupResult::Answer(ip, self.fakeip_ttl),
                        None => AddressLookupResult::NoData,
                    });
                }
            } else if self.fakeip_v4.is_some() && !self.skipper_bypasses(host) {
                // v4-only fake-ip config: suppress AAAA so clients fall back.
                return LocalLookup::Decided(AddressLookupResult::NoData);
            }
        }
        if let Some(hit) = self.fresh_family_hit(host, QueryFamilies::IPV6) {
            return LocalLookup::Decided(hit);
        }
        LocalLookup::Upstream(host)
    }

    pub(crate) async fn lookup_ipv6_result(&self, host: &str) -> AddressLookupResult {
        if !self.ipv6 {
            return AddressLookupResult::NoData;
        }
        self.lookup_ipv6_result_with_hosts(host, self.lookup_hosts_entry(host))
            .await
    }

    pub(crate) async fn lookup_ipv6_result_with_hosts(
        &self,
        host: &str,
        hosts: Option<HostsLookup<'_>>,
    ) -> AddressLookupResult {
        let target = match self.lookup_ipv6_local_with_hosts(host, hosts) {
            LocalLookup::Decided(r) => return r,
            LocalLookup::Upstream(name) => name,
        };
        self.lookup_real_with_ttl(target, RecordType::AAAA).await
    }

    /// Fresh cache hit for one family — `None` when the cache cannot answer
    /// and the caller must run the upstream pipeline.
    fn fresh_family_hit(&self, host: &str, family: QueryFamilies) -> Option<AddressLookupResult> {
        let cached = self.cache.get_lookup(host)?;
        let hit = if family == QueryFamilies::IPV4 {
            &cached.v4
        } else {
            &cached.v6
        };
        match hit {
            FamilyCacheHit::Answer(ips, ttl) => Some(AddressLookupResult::Answer(ips[0], *ttl)),
            FamilyCacheHit::NoData => Some(AddressLookupResult::NoData),
            FamilyCacheHit::NxDomain => Some(AddressLookupResult::NxDomain),
            FamilyCacheHit::Miss => None,
        }
    }

    /// Cache-then-upstream address lookup carrying the answer TTL. A cache hit
    /// for the queried family reports that family's own remaining lifetime
    /// (per-family expiry — review issue D); a cache miss re-queries just that
    /// family through the unified single-flight pipeline and returns the
    /// upstream's clamped TTL. NXDOMAIN is cached per RFC 2308 (aligns with
    /// mihomo `putMsgToCache`), so a cached NXDOMAIN is re-served with its real
    /// rcode instead of collapsing to NODATA — damping DGA/retry-loop load.
    async fn lookup_real_with_ttl(
        &self,
        host: &str,
        record_type: RecordType,
    ) -> AddressLookupResult {
        let family = QueryFamilies::from_record_type(record_type);
        if family.is_empty() {
            return AddressLookupResult::Failed;
        }
        if let Some(hit) = self.fresh_family_hit(host, family) {
            return hit;
        }

        let set = match self.run_pipeline(host, family).await {
            Ok(Some(set)) => set,
            Ok(None) => {
                // A missed single-flight broadcast means the publisher sent
                // and closed before this subscriber subscribed. It has
                // already merged its result into the cache — re-read it here
                // so the missed broadcast doesn't surface as a transient
                // `Failed` (which would make the DNS server return SERVFAIL).
                return self
                    .fresh_family_hit(host, family)
                    .unwrap_or(AddressLookupResult::Failed);
            }
            Err(error) => {
                // The same cache re-read applies here: a concurrent lookup
                // may have populated the entry while this pipeline ran. Only
                // then inspect the failure itself: a validated upstream error
                // response is wire evidence the server relays, while a local
                // transport failure must still become the server's own empty
                // SERVFAIL rather than a fabricated upstream reply.
                if let Some(hit) = self.fresh_family_hit(host, family) {
                    return hit;
                }
                if let Some(message) = error.upstream_error_message() {
                    return AddressLookupResult::UpstreamError(Arc::clone(message));
                }
                return AddressLookupResult::Failed;
            }
        };
        let answer = if family == QueryFamilies::IPV4 {
            &set.v4
        } else {
            &set.v6
        };
        match answer {
            Some(FamilyAnswer::Answer { ips, ttl }) => ips
                .iter()
                .copied()
                .find(|ip| family.contains_ip(*ip))
                .map_or(AddressLookupResult::NoData, |ip| {
                    AddressLookupResult::Answer(ip, *ttl)
                }),
            Some(FamilyAnswer::NoData(_)) => AddressLookupResult::NoData,
            Some(FamilyAnswer::NxDomain(_)) => AddressLookupResult::NxDomain,
            Some(FamilyAnswer::Failed) | None => AddressLookupResult::Failed,
        }
    }

    fn skipper_bypasses(&self, host: &str) -> bool {
        if self
            .fakeip_skipper
            .as_ref()
            .is_some_and(|s| s.should_skip(host))
        {
            return true;
        }
        #[cfg(feature = "tailscale")]
        {
            let reg = Arc::clone(&self.tailscale_registry.read());
            reg.should_bypass_fake_ip(host)
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = host;
            false
        }
    }

    /// Keep only addresses a dial can actually use: the enabled address
    /// family, and never an address inside our own fake-IP ranges. An
    /// upstream answer that lands inside a local pool range (a chained
    /// fake-IP resolver sharing the range, or a poisoned answer) is not a
    /// dialable target — handing it out re-enters fake-IP-routed inbounds
    /// and re-sustains the #618 self-dial loop.
    fn filter_enabled_ips(&self, ips: &[IpAddr]) -> Option<Vec<IpAddr>> {
        let ips: Vec<_> = ips
            .iter()
            .copied()
            .filter(|&ip| self.is_enabled_ip(ip))
            .collect();
        (!ips.is_empty()).then_some(ips)
    }

    fn is_enabled_ip(&self, ip: IpAddr) -> bool {
        (self.ipv6 || ip.is_ipv4()) && !self.in_fake_ip_range(ip)
    }

    /// Whether `host` has an explicit hosts entry (a YAML address list or alias
    /// first hop, or a runtime system-hosts entry). This is presence
    /// information only; resolving an alias may still require the ordinary
    /// lookup pipeline when the alias terminates at a name outside the hosts
    /// tables.
    pub fn has_hosts_entry(&self, host: &str) -> bool {
        if !self.use_hosts {
            return false;
        }
        if self.hosts.search(host).is_some() {
            return true;
        }
        self.system_hosts
            .as_ref()
            .is_some_and(|sh| sh.lookup(host).is_some())
    }

    /// Return the first dialable hosts address (YAML or runtime system hosts),
    /// including through YAML aliases. Does not consult the cache or upstreams.
    pub fn lookup_hosts_ip(&self, host: &str) -> Option<IpAddr> {
        self.lookup_hosts_all(host)?
            .iter()
            .copied()
            .find(|&ip| self.is_enabled_ip(ip))
    }

    /// Returns all IPs for `host` from the YAML hosts trie or runtime system
    /// hosts (respecting `use_hosts`), or `None` if neither matches an address
    /// entry.
    ///
    /// Use this in the DNS server to distinguish "no hosts match" (continue to
    /// upstream) from "hosts matched but no IPs of queried family" (return
    /// NOERROR with zero answers per DNS spec).
    pub fn lookup_hosts_all(&self, host: &str) -> Option<HostsIps<'_>> {
        match self.lookup_hosts_entry(host) {
            Some(HostsLookup::Addresses(ips, _)) => Some(ips),
            Some(HostsLookup::Alias(_)) | None => None,
        }
    }

    /// One unified resolution pipeline parameterized by the queried family set
    /// (review issue J): the old code carried two parallel pipelines —
    /// `do_lookup`/`query_pool`/`try_fallback` for the "every enabled address"
    /// path and `lookup_actual_family`/`query_pool_family`/`try_fallback_family`
    /// for the per-family DNS-server path — and they had already diverged
    /// (single-flight and negative bookkeeping existed in only one each). Both
    /// now share domain-gate → policy → main → fallback, single-flight, and
    /// symmetric negative bookkeeping.
    ///
    /// `want` selects which families to fetch: `BOTH` uses the concurrent
    /// A+AAAA client path (for `resolve_ips`); a single family uses the
    /// per-family client path (for the DNS server's A/AAAA answers, which must
    /// distinguish NXDOMAIN/NODATA). The publisher merges positives and NODATA
    /// into the cache (per-family expiry) before broadcasting; subscribers
    /// receive the same `FamilySet` with the cache already populated.
    ///
    /// The `Err` arm shares the upstream `ClientError` unchanged. Callers
    /// that only expose `io::Error` re-express it there — `raw_os_error`
    /// included — so a local `EMFILE` while opening an upstream socket
    /// reaches them as an errno-bearing failure rather than a context-less
    /// "no answer" (#682); the DNS-server path instead inspects the original
    /// error so a validated upstream error response can be relayed.
    async fn run_pipeline(
        &self,
        host: &str,
        want: QueryFamilies,
    ) -> Result<Option<FamilySet>, Arc<ClientError>> {
        use dashmap::mapref::entry::Entry;
        // Both current callers filter `want` before calling. The
        // debug_assert keeps the invariant loud in dev; the release path
        // returns instead of reaching `inflight_slot`'s `unreachable!()`,
        // which would abort the whole proxy over a future unguarded
        // call site (review N2). "Asks for nothing" maps to "no
        // dedicated result", the same answer a cache miss gives.
        debug_assert!(!want.is_empty(), "singleflight requires a non-empty set");
        if want.is_empty() {
            return Ok(None);
        }
        let inflight = &self.inflight[inflight_slot(want)];
        loop {
            // Re-sample generation on every iteration so a subscriber whose
            // publisher was cancelled across a network change retries on the
            // current network instead of a doomed stale generation.
            let generation = self.uses_system.then(crate::system::generation);
            // A distinct key also keeps an old publisher's drop guard from
            // removing a newer flight. Leave ordinary borrowed keys untouched.
            let scoped = generation.map(|g| format!("{g}:{host}"));
            let key = scoped.as_deref().unwrap_or(host);
            // Borrowed-key fast path: `Arc<str>: Borrow<str>` lets both the
            // subscriber check and the guard removal below run without ever
            // allocating — the host is only cloned into an `Arc<str>` once a
            // new flight is actually inserted (review issue M1).
            if let Some(entry) = inflight.get(key) {
                let mut rx = entry.subscribe();
                drop(entry);
                conn_note!(Dns, "Waiting for a lookup of {host} already in flight");
                match rx.recv().await {
                    Ok(result) => return result,
                    // A capacity-1 channel can only close *empty* when the
                    // publisher died (cancel/panic) before `send` — nothing
                    // was merged, so `Ok(None)` here would fabricate
                    // "unresolvable" out of an errno-bearing failure (#682).
                    // Loop back: the guard has removed the dead entry, so
                    // the next iteration takes over as publisher.
                    Err(_) => continue,
                }
            }
            // `entry()` consumes an owned key; keep one Arc for the guard so
            // it can remove the inflight slot on drop — the map stores a
            // second reference to the same allocation, so this is one
            // allocation total, only on the insert path.
            let guard_key: Arc<str> = Arc::from(key);
            let tx = match inflight.entry(Arc::clone(&guard_key)) {
                Entry::Occupied(existing) => {
                    let mut rx = existing.get().subscribe();
                    drop(existing);
                    conn_note!(Dns, "Waiting for a lookup of {host} already in flight");
                    match rx.recv().await {
                        Ok(result) => return result,
                        // Same dead-publisher case as above (#682).
                        Err(_) => continue,
                    }
                }
                Entry::Vacant(v) => {
                    let (tx, _) = tokio::sync::broadcast::channel(1);
                    v.insert(tx.clone());
                    tx
                }
            };
            let _guard = InflightGuard {
                map: inflight,
                key: guard_key,
                _armed: (),
            };
            let lookup = self.pipeline_inner(host, want, UpstreamRouting::All);
            let (set, err) = match generation {
                Some(g) => crate::system::LOOKUP_GENERATION.scope(g, lookup).await,
                None => lookup.await,
            };
            // Only the publisher writes to the cache — including a partial
            // set observed alongside a failure, which a subscriber's cache
            // re-read can still pick up.
            if let Some(set) = &set {
                let publish = || self.merge_set_into_cache(host, set);
                match generation {
                    Some(g) => crate::system::publish_if_current(g, publish),
                    None => publish(),
                }
            }
            let result = collapse_outcome(set, err, want).map_err(Arc::new);
            let _ = tx.send(result.clone());
            return result;
        }
    }

    /// First-match-wins nameserver-policy lookup shared by the address
    /// and generic pipelines: the matched entry plus the policy-wide
    /// `exclusive` flag. Holding the returned `&PolicyEntry` across the
    /// query awaits below is sound: policy entries are immutable for the
    /// resolver's lifetime — a config reload swaps the whole `Resolver`
    /// generation rather than mutating one — and the entry is `Sync`,
    /// which `Arc<Resolver>` sharing across tasks already requires.
    fn policy_match(&self, host: &str) -> Option<(&PolicyEntry, bool)> {
        self.policy
            .as_ref()
            .and_then(|p| p.lookup(host).map(|entry| (entry, p.exclusive)))
    }

    /// Number of serial bootstrap tiers that may run for `host`. Only tiers
    /// with at least one unproxied upstream consume time under
    /// `UpstreamRouting::UnproxiedOnly`; a tier made wholly of `#PROXY`
    /// clients is skipped by the pool filter and must not dilute the shares
    /// of tiers that can actually answer.
    fn bootstrap_tier_count(&self, host: &str) -> u32 {
        fn eligible(clients: &[Arc<DnsClient>]) -> bool {
            clients.iter().any(|client| client.proxy().is_none())
        }

        let matched = self.policy_match(host);
        if matches!(matched, Some((_, true)))
            || self
                .fallback_filter
                .as_ref()
                .is_some_and(|ff| ff.domain_gated(host))
        {
            return 1;
        }
        let policy =
            u32::from(matches!(matched, Some((entry, false)) if eligible(&entry.nameservers)));
        let main = u32::from(eligible(&self.main));
        let fallback = u32::from(self.fallback.as_deref().is_some_and(eligible));
        (policy + main + fallback).max(1)
    }

    /// A `debug!`/`conn_note!` pair for an exclusive match on a pool-less
    /// entry: `query_pool_*` on an empty slice returns no answer and no
    /// error, so without this line the query vanishes silently. Only
    /// reachable through a programmatically-built policy — the config
    /// builder hard-errors an entry with no valid nameservers (ADR-0002
    /// Class A), and the non-exclusive arm needs no note: an empty pool
    /// there is just a negative that falls through to the global tier.
    fn note_empty_exclusive_pool(host: &str) {
        debug!(
            host,
            "exclusive nameserver-policy entry has no nameservers; dropping the query"
        );
        conn_note!(
            Dns,
            "exclusive nameserver-policy for {host} has no nameservers — query dropped"
        );
    }

    /// The tier chain's raw outcome: the best `FamilySet` seen paired
    /// with the most informative upstream failure observed anywhere
    /// along the chain — `run_pipeline` caches the set and collapses the
    /// pair. The fall-through return below is always non-positive since
    /// positives exit early; an `exclusive` policy match exits before
    /// the chain even starts and may return a positive set directly.
    async fn pipeline_inner(
        &self,
        host: &str,
        want: QueryFamilies,
        routing: UpstreamRouting,
    ) -> (Option<FamilySet>, Option<ClientError>) {
        self.pipeline_inner_tier_bounded(host, want, routing, None)
            .await
    }

    async fn pipeline_inner_tier_bounded(
        &self,
        host: &str,
        want: QueryFamilies,
        routing: UpstreamRouting,
        tier_budget: Option<Duration>,
    ) -> (Option<FamilySet>, Option<ClientError>) {
        debug!(host, ?want, "DNS lookup");

        // An exclusive policy match owns the query end-to-end (mihomo
        // `ipExchange` parity — upstream returns right after `matchPolicy`):
        // no domain gate, no IP gate on its answers, no other tier.
        let matched = self.policy_match(host);
        if let Some((entry, true)) = matched {
            conn_note!(Dns, "nameserver-policy exclusively handles {host}");
            if entry.nameservers.is_empty() {
                Self::note_empty_exclusive_pool(host);
            }
            return query_pool_maybe_bounded(
                &entry.nameservers,
                host,
                want,
                self.ipv6,
                routing,
                tier_budget,
            )
            .await;
        }

        #[cfg(feature = "tailscale")]
        if matched.is_none() {
            if let Some(ts_clients) = self.authoritative_tailscale_clients(host) {
                conn_note!(Dns, "tailscale MagicDNS exclusively handles {host}");
                return query_pool_maybe_bounded(
                    &ts_clients,
                    host,
                    want,
                    self.ipv6,
                    routing,
                    tier_budget,
                )
                .await;
            }
        }

        // Domain-gate: skip primary entirely, go straight to fallback.
        if let Some(ff) = &self.fallback_filter {
            if ff.domain_gated(host) {
                conn_note!(Dns, "fallback-filter sends {host} to the fallback servers");
                return self
                    .query_fallback_set(host, want, routing, tier_budget)
                    .await;
            }
        }

        // Symmetric first-wins negative bookkeeping (review issue F): the first
        // tier's definitive negative is kept and later tiers' negatives never
        // overwrite it, so the rcode the client sees depends on tier order
        // (policy → main → fallback), not on an asymmetric clobber rule.
        let mut negative: Option<FamilySet> = None;
        let mut upstream_err: Option<ClientError> = None;

        // Nameserver-policy lookup.
        if let Some((entry, _)) = matched {
            conn_note!(Dns, "nameserver-policy matched {host}");
            let (set, err) = query_pool_maybe_bounded(
                &entry.nameservers,
                host,
                want,
                self.ipv6,
                routing,
                tier_budget,
            )
            .await;
            upstream_err = prefer_errno(upstream_err, err);
            if let Some(set) = set {
                if set.has_positive() {
                    if self
                        .fallback_filter
                        .as_ref()
                        .is_some_and(|ff| ff.ip_gated(&set.positive_ips()))
                    {
                        conn_note!(
                            Dns,
                            "fallback-filter rejects {}; asking the fallback servers",
                            IpList(&set.positive_ips())
                        );
                        let (set, err) = self
                            .query_fallback_set(host, want, routing, tier_budget)
                            .await;
                        return (set, prefer_errno(err, upstream_err));
                    }
                    return (Some(set), upstream_err);
                }
                if negative.is_none() {
                    negative = Some(set);
                }
            }
            // Policy negative: fall through to global nameservers.
        }

        // Global nameservers (parallel, first-positive / first-definitive-negative).
        {
            let (set, err) =
                query_pool_maybe_bounded(&self.main, host, want, self.ipv6, routing, tier_budget)
                    .await;
            upstream_err = prefer_errno(upstream_err, err);
            if let Some(set) = set {
                if set.has_positive() {
                    if self
                        .fallback_filter
                        .as_ref()
                        .is_some_and(|ff| ff.ip_gated(&set.positive_ips()))
                    {
                        conn_note!(
                            Dns,
                            "fallback-filter rejects {}; asking the fallback servers",
                            IpList(&set.positive_ips())
                        );
                        let (set, err) = self
                            .query_fallback_set(host, want, routing, tier_budget)
                            .await;
                        return (set, prefer_errno(err, upstream_err));
                    }
                    return (Some(set), upstream_err);
                }
                if negative.is_none() {
                    negative = Some(set);
                }
            }
        }

        {
            let (set, err) = self
                .query_fallback_set(host, want, routing, tier_budget)
                .await;
            upstream_err = prefer_errno(upstream_err, err);
            if let Some(set) = set {
                if set.has_positive() {
                    return (Some(set), upstream_err);
                }
                if negative.is_none() {
                    negative = Some(set);
                }
            }
        }
        (negative, upstream_err)
    }

    async fn query_fallback_set(
        &self,
        host: &str,
        want: QueryFamilies,
        routing: UpstreamRouting,
        tier_budget: Option<Duration>,
    ) -> (Option<FamilySet>, Option<ClientError>) {
        match self.fallback.as_deref() {
            Some(clients) => {
                query_pool_maybe_bounded(clients, host, want, self.ipv6, routing, tier_budget).await
            }
            None => (None, None),
        }
    }

    /// Write a pipeline result's per-family answers into the cache. Positives,
    /// NODATA, and NXDOMAIN are all cached (per-family expiry) so repeat queries
    /// are served from cache — damping DGA/retry-loop load and preserving the
    /// NXDOMAIN rcode on a cache hit (RFC 2308, aligns with mihomo
    /// `putMsgToCache`). Only `Failed` (a transient network/timeout error, not
    /// a definitive answer) is left out, so a flapping upstream doesn't pin a
    /// name as unreachable. SERVFAIL is intentionally not cached here either —
    /// a deliberate divergence from mihomo (which caches SERVFAIL for 5 s):
    /// SERVFAIL is a server error, not an authoritative negative, and caching
    /// it would need careful handling of the multi-upstream race (a cached
    /// SERVFAIL must not short-circuit a live upstream's later success).
    fn merge_set_into_cache(&self, host: &str, set: &FamilySet) {
        for (family, answer) in [
            (QueryFamilies::IPV4, &set.v4),
            (QueryFamilies::IPV6, &set.v6),
        ] {
            let Some(answer) = answer else { continue };
            match answer {
                FamilyAnswer::Answer { ips, ttl } => {
                    self.cache.merge_family(
                        host,
                        family,
                        ips,
                        *ttl,
                        Some(&set.source),
                        FamilyNeg::None,
                    );
                }
                FamilyAnswer::NoData(ttl) => {
                    self.cache.merge_family(
                        host,
                        family,
                        &[],
                        *ttl,
                        Some(&set.source),
                        FamilyNeg::NoData,
                    );
                }
                FamilyAnswer::NxDomain(ttl) => {
                    self.cache.merge_family(
                        host,
                        family,
                        &[],
                        *ttl,
                        Some(&set.source),
                        FamilyNeg::NxDomain,
                    );
                }
                FamilyAnswer::Failed => {}
            }
        }
    }

    /// Forward a non-A/AAAA query (TXT, MX, SRV, HTTPS, SOA, PTR, …) through
    /// the nameserver tiers — domain-gate → policy → main → fallback — and
    /// return the upstream `Message` so callers can relay all of its
    /// sections — answer, authority and additional — to their own client
    /// with per-hop identity rewritten.
    ///
    /// `domain` keys the text-based gates (`domain_gated`, `policy.lookup`)
    /// in the same form the A/AAAA arm feeds them; `query_name` is the
    /// wire-faithful `Name` sent upstream. Unlike the address pipeline the
    /// first pool answer wins outright — a negative rcode from a gated
    /// tier does not escalate to the next tier.
    ///
    /// An `exclusive` policy match short-circuits all of it — domain gate
    /// included — exactly like the address pipeline.
    ///
    /// Skips the `ip_gated` fallback hop — the fallback-filter's IP-CIDR /
    /// GeoIP gates only apply to address records.
    pub async fn forward_generic(
        &self,
        domain: &str,
        query_name: &Name,
        record_type: RecordType,
    ) -> Option<Message> {
        let matched = self.policy_match(domain);
        if let Some((entry, true)) = matched {
            if entry.nameservers.is_empty() {
                Self::note_empty_exclusive_pool(domain);
            }
            return query_pool_generic(&entry.nameservers, query_name, record_type).await;
        }
        #[cfg(feature = "tailscale")]
        if matched.is_none() {
            if let Some(ts_clients) = self.authoritative_tailscale_clients(domain) {
                return query_pool_generic(&ts_clients, query_name, record_type).await;
            }
        }
        if let Some(ff) = &self.fallback_filter {
            if ff.domain_gated(domain) {
                return self.try_fallback_generic(query_name, record_type).await;
            }
        }
        if let Some((entry, _)) = matched {
            if let Some(l) = query_pool_generic(&entry.nameservers, query_name, record_type).await {
                return Some(l);
            }
        }
        if let Some(l) = query_pool_generic(&self.main, query_name, record_type).await {
            return Some(l);
        }
        self.try_fallback_generic(query_name, record_type).await
    }

    async fn try_fallback_generic(
        &self,
        query_name: &Name,
        record_type: RecordType,
    ) -> Option<Message> {
        let fb = self.fallback.as_deref()?;
        query_pool_generic(fb, query_name, record_type).await
    }

    /// Capture the live reverse (IP → host) table with remaining lifetimes,
    /// for persistence across an engine restart. Fake-IP pool mappings are
    /// not included — the pools have their own [`crate::fakeip::Store`]
    /// persistence.
    pub fn reverse_cache_snapshot(&self) -> Vec<crate::cache::ReverseSnapshotEntry> {
        self.cache.reverse_snapshot()
    }

    /// Restore reverse (IP → host) entries captured by
    /// [`Self::reverse_cache_snapshot`] in a previous run. Call at startup,
    /// before traffic: in redir-host (Mapping) mode this is what lets
    /// connections dialed from pre-restart DNS answers still recover their
    /// hostname for rule matching.
    pub fn restore_reverse_cache(
        &self,
        entries: impl IntoIterator<Item = crate::cache::ReverseSnapshotEntry>,
    ) {
        self.cache.restore_reverse(entries);
    }

    /// Reverse lookup returning both the recovered hostname and which table
    /// supplied it — a live fake-IP pool allocation vs the ordinary DNS
    /// reverse cache — from the same lookup (issue #1074).
    pub fn reverse_lookup_with_source(&self, ip: IpAddr) -> Option<ReverseLookupHit> {
        if let Some(pool) = &self.fakeip_v4 {
            if let Some(host) = pool.look_back(ip) {
                return Some(ReverseLookupHit {
                    host,
                    source: ReverseLookupSource::FakeIpPool,
                });
            }
        }
        if let Some(pool) = &self.fakeip_v6 {
            if let Some(host) = pool.look_back(ip) {
                return Some(ReverseLookupHit {
                    host,
                    source: ReverseLookupSource::FakeIpPool,
                });
            }
        }
        self.cache.reverse_lookup(ip).map(|host| ReverseLookupHit {
            host,
            source: ReverseLookupSource::OrdinaryCache,
        })
    }

    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<SmolStr> {
        self.reverse_lookup_with_source(ip).map(|hit| hit.host)
    }

    /// True when fake-IP synthesis applies to `host` — i.e. its A/AAAA
    /// answers will be synthetic. Mirrors the gating in [`Self::lookup_ipv4`] /
    /// [`Self::lookup_ipv6`]: fake-IP mode, at least one pool configured, the
    /// host is not an explicit hosts-trie mapping, and the skipper does not
    /// bypass it.
    ///
    /// The DNS server uses this to strip `ipv4hint` / `ipv6hint` SvcParams
    /// from HTTPS/SVCB records — in any response section — for the same
    /// host. Those hints carry the origin's *real* addresses; an HTTP/3
    /// client that reads them connects straight to the real IP, bypassing
    /// the fake-IP mapping the tunnel relies on for domain-based routing
    /// and sniffing.
    pub fn fake_ip_active_for(&self, host: &str) -> bool {
        if self.mode != DnsMode::FakeIp {
            return false;
        }
        // Explicit hosts mappings (YAML or runtime system hosts) are never
        // rewritten to fake IPs.
        if self.has_hosts_entry(host) {
            return false;
        }
        if self.response_rules.is_empty() {
            return (self.fakeip_v4.is_some() || self.fakeip_v6.is_some())
                && !self.skipper_bypasses(host);
        }
        [
            (1, self.fakeip_v4.is_some()),
            // The ordinary v4-only fake-IP path suppresses AAAA too
            // (lookup_ipv6_local), even without an explicit fake-ip rule.
            (
                28,
                self.ipv6 && (self.fakeip_v6.is_some() || self.fakeip_v4.is_some()),
            ),
        ]
        .into_iter()
        .any(
            |(qtype, enabled)| match self.match_response_rule(host, qtype) {
                // A forced family without a pool answers NODATA. Real hints
                // must not bypass that decision, even if the other family was
                // already suppressed by an earlier rule.
                Some(ResponseAction::FakeIp) => true,
                Some(ResponseAction::Forward) | None => enabled && !self.skipper_bypasses(host),
                _ => false,
            },
        )
    }

    /// True if `ip` is an active fake-IP allocation (either family).
    /// Stale or never-mapped addresses inside the range return `false` —
    /// for range membership regardless of allocation state (e.g. deciding
    /// whether a destination is dialable) see [`Self::in_fake_ip_range`].
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if let Some(pool) = &self.fakeip_v4 {
            if pool.is_fake_ip(ip) {
                return true;
            }
        }
        if let Some(pool) = &self.fakeip_v6 {
            if pool.is_fake_ip(ip) {
                return true;
            }
        }
        false
    }

    /// True if `ip` lies inside any configured fake-IP pool range,
    /// regardless of allocation state. An in-range IP that is *not*
    /// [`Self::is_fake_ip`] is stale or never mapped — a restart wiping the
    /// pool, a wrap eviction, or a literal connect into the range — and must
    /// be dropped rather than dialed: a fake-IP-routed inbound (TUN
    /// `auto-route`) would loop the dial back into itself (issue #618).
    pub fn in_fake_ip_range(&self, ip: IpAddr) -> bool {
        if let Some(pool) = &self.fakeip_v4 {
            if pool.in_range(ip) {
                return true;
            }
        }
        if let Some(pool) = &self.fakeip_v6 {
            if pool.in_range(ip) {
                return true;
            }
        }
        false
    }

    /// Clear every fake-IP allocation; resets cursors. No-op when fake-ip
    /// is disabled. Returns `Ok` unless persistence fails (currently
    /// infallible — failures are logged, not returned).
    pub fn flush_fake_ip(&self) -> Result<(), std::io::Error> {
        if let Some(p) = &self.fakeip_v4 {
            p.flush();
        }
        if let Some(p) = &self.fakeip_v6 {
            p.flush();
        }
        Ok(())
    }

    /// Freeze fake-IP mutations and persist the final snapshots. Called after
    /// DNS intake has stopped and in-flight queries have drained; any error is
    /// returned so shutdown can report it rather than treating it as success.
    pub fn shutdown_fake_ip(&self) -> std::io::Result<()> {
        let mut first_error = None;
        for pool in [self.fakeip_v4.as_ref(), self.fakeip_v6.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Err(e) = pool.shutdown() {
                if let Some(existing) = &first_error {
                    tracing::warn!(
                        "fakeip: shutdown persist failed: {existing}; additionally: {e}"
                    );
                } else {
                    first_error = Some(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Claim the persistent backing paths for this resolver's fake-IP pools.
    /// Must run when the generation becomes live (startup or reload commit),
    /// not while it is merely a candidate.
    pub fn activate_fake_ip_persistence(&self) {
        for pool in [self.fakeip_v4.as_ref(), self.fakeip_v6.as_ref()]
            .into_iter()
            .flatten()
        {
            pool.activate_persistence();
        }
    }

    /// Retire fake-IP pools from a replaced resolver generation after `keep`
    /// has activated its own pools. Shared pools (config reloads that reuse
    /// the live mapping table) stay alive; every other old pool is frozen
    /// synchronously (so no late mutation can land) and its dirty final flush
    /// runs on the blocking pool under the shared per-path persist lock.
    /// On a shared path the new owner already claimed persistence, so the old
    /// generation's flush skips the file instead of overwriting it.
    pub fn retire_replaced_fake_ip(&self, keep: Option<&Resolver>) {
        let mut retired = Vec::new();
        for pool in [self.fakeip_v4.as_ref(), self.fakeip_v6.as_ref()]
            .into_iter()
            .flatten()
        {
            let reused = keep.is_some_and(|kept| {
                kept.fakeip_v4
                    .as_ref()
                    .is_some_and(|p| Arc::ptr_eq(p, pool))
                    || kept
                        .fakeip_v6
                        .as_ref()
                        .is_some_and(|p| Arc::ptr_eq(p, pool))
            });
            if !reused {
                pool.freeze();
                retired.push(Arc::clone(pool));
            }
        }
        if retired.is_empty() {
            return;
        }
        fn persist_retired(pools: Vec<Arc<Pool>>) {
            for pool in pools {
                if let Err(e) = pool.persist_final() {
                    tracing::warn!("fakeip: retiring replaced generation failed: {e}");
                }
            }
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || persist_retired(retired));
        } else {
            persist_retired(retired);
        }
    }

    /// Fake-IP A/AAAA response TTL (used by the UDP DNS server).
    pub fn fake_ip_ttl(&self) -> Duration {
        self.fakeip_ttl
    }

    /// The v4 fake-IP pool prefix, when fake-IP mode is active. The TUN
    /// inbound's auto-route uses this to route only the fake range into the
    /// device (loop-free capture — real IPs never re-enter the tun).
    pub fn fake_ip_v4_net(&self) -> Option<ipnet::IpNet> {
        self.fakeip_v4.as_ref().map(|p| p.ipnet())
    }

    /// The optional IPv6 fake-IP pool prefix. TUN main-table routes need
    /// this too: Linux's policy rules capture host-originated traffic only.
    pub fn fake_ip_v6_net(&self) -> Option<ipnet::IpNet> {
        self.fakeip_v6.as_ref().map(|p| p.ipnet())
    }

    /// The v4 fake-IP pool gateway (network + 1, e.g. `198.18.0.1`), which
    /// the pool never hands out. The TUN device takes it by default; with
    /// `dns-hijack` the OS resolver is pointed at it, or at the reserved
    /// address above it when the device holds it, so that DNS queries
    /// enter the TUN and are answered with fake IPs.
    pub fn fake_ip_v4_gateway(&self) -> Option<std::net::IpAddr> {
        self.fakeip_v4.as_ref().map(|p| p.gateway())
    }

    /// The installed fake-IP pool covering exactly `prefix`, if any.
    /// Config reload uses this to carry the live mapping table into a
    /// rebuilt resolver: the pool (store + allocation cursor) IS the
    /// fake-IP state — dropping it strands clients holding
    /// `host → 198.18.x.y` answers and lets the cursor reissue their
    /// addresses to other hosts (issue #514 review follow-up).
    pub fn fakeip_pool_over(&self, prefix: ipnet::IpNet) -> Option<Arc<Pool>> {
        [&self.fakeip_v4, &self.fakeip_v6]
            .into_iter()
            .flatten()
            .find(|p| {
                // Semantic range equality: `198.18.0.1/16` and
                // `198.18.0.0/16` describe the same pool (anchors derive
                // from network()/broadcast()), but `IpNet`'s PartialEq
                // compares the stored address literally — compare the
                // network base and prefix length instead.
                let n = p.ipnet();
                n.network() == prefix.network() && n.prefix_len() == prefix.prefix_len()
            })
            .cloned()
    }

    /// Install a v4 fake-IP pool. Caller wires this after `new_with_bootstrap`.
    pub fn set_fakeip_v4(&mut self, pool: Arc<Pool>) {
        self.fakeip_v4 = Some(pool);
    }
    /// Install a v6 fake-IP pool.
    pub fn set_fakeip_v6(&mut self, pool: Arc<Pool>) {
        self.fakeip_v6 = Some(pool);
    }
    /// Install a bypass skipper.
    pub fn set_fakeip_skipper(&mut self, skipper: Skipper) {
        self.fakeip_skipper = Some(skipper);
    }
    /// Override the synthesised-answer TTL (default `DEFAULT_FAKE_IP_TTL`).
    pub fn set_fakeip_ttl(&mut self, ttl: Duration) {
        self.fakeip_ttl = ttl;
    }

    /// Install the `dns.direct-nameserver` resolver used by `DIRECT`
    /// outbounds to resolve their destination hostnames.
    pub fn set_direct_resolver(&mut self, resolver: Arc<Resolver>) {
        self.direct = Some(resolver);
    }

    /// The `dns.direct-nameserver` resolver, or `None` when `DIRECT`
    /// resolves through this resolver.
    pub fn direct_resolver(&self) -> Option<&Arc<Resolver>> {
        self.direct.as_ref()
    }

    pub fn mode(&self) -> DnsMode {
        self.mode
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
        if let Some(direct) = &self.direct {
            direct.clear_cache();
        }
    }

    /// Drop pooled upstream connections so the next query dials a fresh
    /// socket — mihomo's `resolver.ResetConnection()`, which `ApplyConfig`
    /// runs on every config apply. Used when the outbound-interface binding
    /// changes (issue #695): a pooled socket created before the binding
    /// stays unbound and, under `tun.auto-route: global`, loops into the TUN.
    ///
    /// Resets every upstream this resolver queries — main, fallback,
    /// nameserver-policy and `direct-nameserver` clients
    /// ([`DnsClient::reset_connections`]).
    /// Pools in other resolvers (the `proxy-server-nameserver` host hook)
    /// are reached by [`crate::client::reset_pooled_connections`].
    /// Non-blocking. In-flight queries finish on the connection they already
    /// hold, bounded by the per-query timeout, and close it afterwards
    /// instead of pooling it; the cache is untouched. Returns the number of
    /// idle connections closed now.
    pub fn reset_connections(&self) -> usize {
        let fallback = self.fallback.as_deref().unwrap_or_default();
        let policy = self
            .policy
            .as_ref()
            .map_or(&[][..], NameserverPolicy::clients);
        let own: usize = self
            .main
            .iter()
            .chain(fallback)
            .chain(policy)
            .map(|client| client.reset_connections())
            .sum();
        own + self
            .direct
            .as_ref()
            .map_or(0, |direct| direct.reset_connections())
    }

    pub fn dns_results(&self, search: Option<&str>, limit: usize) -> Vec<DnsCacheSnapshotEntry> {
        let search = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        self.cache
            .snapshot()
            .into_iter()
            .filter(|entry| {
                search.as_ref().is_none_or(|needle| {
                    entry.name.to_ascii_lowercase().contains(needle)
                        || entry.ips.iter().any(|ip| ip.to_string().contains(needle))
                        || entry
                            .source
                            .as_ref()
                            .is_some_and(|source| source.to_ascii_lowercase().contains(needle))
                })
            })
            .take(limit)
            .collect()
    }

    /// Seed the positive-resolution cache directly with a known mapping.
    ///
    /// Production lookups populate the cache from upstream queries; this is for
    /// preloading known answers (and for tests) without a round-trip. Mirrors
    /// the bound used by ordinary cached entries via `ttl`.
    pub fn preload_cache(&self, host: &str, ips: &[IpAddr], ttl: std::time::Duration) {
        self.cache.put(host, ips, ttl);
    }

    /// Seed the positive-resolution cache with a source label for API tests
    /// and callers that already know the upstream answer source.
    pub fn preload_cache_with_source(
        &self,
        host: &str,
        ips: &[IpAddr],
        ttl: std::time::Duration,
        source: Option<&str>,
    ) {
        self.cache.put_with_source(host, ips, ttl, source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA, SOA};
    use hickory_proto::rr::{RData, Record};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use std::future::Future;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn one_shot_a_upstream(
        response_code: ResponseCode,
        answer: Option<Ipv4Addr>,
    ) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.metadata.response_code = response_code;
            response.add_query(query.clone());
            if let Some(ip) = answer {
                response.add_answer(Record::from_rdata(query.name, 60, RData::A(A(ip))));
            }
            socket
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });
        addr
    }

    /// Persistent `tcp://` upstream answering every query with one A record,
    /// counting accepted connections and queries.
    async fn answering_tcp_a_upstream(
        answer: Ipv4Addr,
        accepted: Arc<AtomicUsize>,
        queries: Arc<AtomicUsize>,
    ) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                let queries = Arc::clone(&queries);
                tokio::spawn(async move {
                    loop {
                        let mut len = [0u8; 2];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut request = vec![0u8; u16::from_be_bytes(len) as usize];
                        if stream.read_exact(&mut request).await.is_err() {
                            return;
                        }
                        queries.fetch_add(1, Ordering::SeqCst);
                        let request = Message::from_bytes(&request).unwrap();
                        let query = request.queries[0].clone();
                        let mut response =
                            Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                        response.add_query(query.clone());
                        response.add_answer(Record::from_rdata(
                            query.name,
                            60,
                            RData::A(A(answer)),
                        ));
                        let wire = response.to_bytes().unwrap();
                        let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&wire);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    tokio::task_local! {
        static CAPTURE_DIALER_OPTS: ();
    }

    #[derive(Default)]
    struct DialerOptsCaptureFactory {
        seen: parking_lot::Mutex<Vec<meow_common::DialerOpts>>,
    }

    impl DialerOptsCaptureFactory {
        fn capture(&self) {
            if CAPTURE_DIALER_OPTS.try_with(|()| ()).is_ok() {
                self.seen.lock().push(meow_common::dialer_opts());
            }
        }
    }

    impl crate::SocketFactory for DialerOptsCaptureFactory {
        fn bind_udp(
            &self,
        ) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::UdpSocket>> + Send + '_>> {
            self.capture();
            Box::pin(meow_common::bind_udp(SocketAddr::from(([0u8; 4], 0))))
        }

        fn bind_udp_for_peer(
            &self,
            peer: IpAddr,
        ) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::UdpSocket>> + Send + '_>> {
            self.capture();
            Box::pin(meow_common::bind_udp_for_peer(peer))
        }

        fn connect_tcp(
            &self,
            addr: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::TcpStream>> + Send + '_>> {
            self.capture();
            Box::pin(async move { meow_common::connect_tcp(addr).await })
        }
    }

    /// Persistent `tcp://` upstream answering every query with an empty
    /// NOERROR, counting accepted connections.
    async fn counting_tcp_upstream(accepted: Arc<AtomicUsize>) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    loop {
                        let mut len = [0u8; 2];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut request = vec![0u8; u16::from_be_bytes(len) as usize];
                        if stream.read_exact(&mut request).await.is_err() {
                            return;
                        }
                        let request = Message::from_bytes(&request).unwrap();
                        let mut response =
                            Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                        response.add_queries(request.queries.iter().cloned());
                        let wire = response.to_bytes().unwrap();
                        let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&wire);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    /// Issue #695: `reset_connections` reaches every upstream the resolver
    /// can query — main, fallback, and a nameserver-policy client held
    /// only inside the (non-iterable) domain-arm trie.
    #[tokio::test]
    async fn reset_connections_reaches_main_fallback_and_policy_pools() {
        let accepted = Arc::new(AtomicUsize::new(0));
        let addr = counting_tcp_upstream(Arc::clone(&accepted)).await;
        let main = Arc::new(DnsClient::tcp(addr));
        let fallback = Arc::new(DnsClient::tcp(addr));
        let policy_client = Arc::new(DnsClient::tcp(addr));
        let mut policy = NameserverPolicy::new();
        policy.insert_wildcard(
            "+.corp.example",
            PolicyEntry {
                nameservers: vec![Arc::clone(&policy_client)],
            },
        );
        assert_eq!(
            policy.clients().len(),
            1,
            "the wildcard's root-domain alias must not double-track the client"
        );
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        resolver.main = vec![Arc::clone(&main)];
        resolver.fallback = Some(vec![Arc::clone(&fallback)]);
        resolver.policy = Some(policy);

        let clients = [&main, &fallback, &policy_client];
        for client in clients {
            client.query("warm.example", RecordType::A).await.unwrap();
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 3);

        assert_eq!(resolver.reset_connections(), 3);
        for client in clients {
            client.query("fresh.example", RecordType::A).await.unwrap();
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            6,
            "every upstream must redial after the reset"
        );
    }

    #[cfg(feature = "encrypted")]
    #[test]
    fn build_single_resolver_preserves_configured_dot_label() {
        let url = NameServerUrl::parse("tls://dns.google:853").unwrap();
        let mut resolved = HashMap::new();
        resolved.insert(
            "dns.google".to_string(),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        );

        let client = Resolver::build_single_resolver(&url, &resolved);

        assert_eq!(client.upstream_label(), "tls://dns.google");
    }

    #[cfg(feature = "encrypted")]
    #[test]
    fn build_single_resolver_preserves_configured_dot_sni_label() {
        let url = NameServerUrl::parse("tls://8.8.8.8:853#dns.google").unwrap();
        let resolved = HashMap::new();

        let client = Resolver::build_single_resolver(&url, &resolved);

        assert_eq!(client.upstream_label(), "tls://8.8.8.8#dns.google");
    }

    #[cfg(feature = "encrypted")]
    #[test]
    fn build_single_resolver_preserves_configured_doh_label() {
        let url = NameServerUrl::parse("https://1.1.1.1/dns-query#cloudflare-dns.com").unwrap();
        let resolved = HashMap::new();

        let client = Resolver::build_single_resolver(&url, &resolved);

        assert_eq!(
            client.upstream_label(),
            "https://1.1.1.1/dns-query#cloudflare-dns.com"
        );
    }

    #[tokio::test]
    async fn resolve_ip_uses_hosts_file() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let real = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        hosts.insert("example.test", vec![real].into());
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);
        assert_eq!(
            resolver.resolve_ip("example.test").await.unwrap(),
            Some(real)
        );
        assert_eq!(resolver.resolve_ip_real("example.test").await, Some(real));
    }

    #[tokio::test]
    async fn resolve_ips_preserves_all_hosts_file_addresses() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let ips = vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        ];
        hosts.insert("example.test", ips.clone().into());
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);

        assert_eq!(
            resolver.resolve_ips("example.test").await.unwrap(),
            Some(ips)
        );
        assert_eq!(
            resolver.resolve_ip("example.test").await.unwrap(),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
    }

    #[tokio::test]
    async fn ipv6_disabled_filters_hosts_and_aaaa_lookup() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let ipv4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        hosts.insert(
            "example.test",
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST), ipv4].into(),
        );
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, false);

        assert_eq!(
            resolver.resolve_ips("example.test").await.unwrap(),
            Some(vec![ipv4])
        );
        assert_eq!(resolver.lookup_ipv6("example.test").await, None);
    }

    /// Review issue E: a hosts entry that pins only the *disabled* family
    /// (v6-only under `ipv6: false`) must fall through to upstream DNS instead
    /// of short-circuiting to `None` — otherwise DirectAdapter treats the host
    /// as unresolvable even though a usable A record exists upstream. The old
    /// code returned early whenever the hosts trie matched, regardless of
    /// whether any enabled IP remained.
    #[tokio::test]
    async fn v6_only_hosts_entry_falls_through_to_upstream_when_ipv6_disabled() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert("v6only.test", vec![IpAddr::V6(Ipv6Addr::LOCALHOST)].into());

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name,
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
            ));
            socket
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let resolver = Resolver::new(vec![addr], vec![], DnsMode::Normal, hosts, true, false);
        // The v6-only hosts pin is ignored for the disabled family and the
        // resolver falls through to the upstream A record.
        assert_eq!(
            resolver.resolve_ips("v6only.test").await.unwrap(),
            Some(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))])
        );
    }

    /// Review issue C: a definitive negative (NODATA/NXDOMAIN) from a healthy
    /// upstream must not wait out a dead upstream's full 5 s timeout. With two
    /// main upstreams — one black-holed (never responds) and one answering
    /// AAAA NODATA in ~1 ms — `query_pool_set` returns on the first definitive
    /// negative and cancels the straggler, so the whole lookup finishes in well
    /// under the per-query timeout.
    #[tokio::test]
    async fn definitive_negative_does_not_stall_on_dead_upstream() {
        // Dead upstream: bind but never answer.
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // Hold the socket open for the test's duration; never reply.
            let _ = dead.recv_from(&mut buf).await;
        });

        // Healthy upstream: answer AAAA with NOERROR + zero answers (NODATA).
        let healthy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = healthy.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_query(query);
            // No answers → NOERROR-empty (NODATA).
            healthy
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let resolver = Resolver::new(
            vec![dead_addr, healthy_addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );
        let start = std::time::Instant::now();
        let result = resolver.lookup_ipv6_result("v4only.example").await;
        let elapsed = start.elapsed();
        assert!(
            matches!(result, AddressLookupResult::NoData),
            "expected NoData, got {result:?}"
        );
        // The per-query timeout is 5 s; first-definitive-negative must return
        // in well under that. 1 s is a generous upper bound for a local UDP
        // round-trip plus scheduling jitter.
        assert!(
            elapsed < Duration::from_secs(1),
            "AAAA NODATA took {elapsed:?} — definitive negative stalled on the dead upstream"
        );
    }

    /// Companion to issue C for the dual-stack (`BOTH`) path: a client whose A
    /// is NODATA and whose AAAA *errored* (so the family is `None`, never
    /// answered) is **not** a definitive negative for a `BOTH` query. The pool
    /// must keep racing instead of short-circuiting, so a second client that
    /// does return a v6 address wins. A naive "no `Failed` ⇒ definitive" rule
    /// would treat `v6 = None` as definitive and wrongly return the empty
    /// result, dropping the available v6 address.
    #[tokio::test]
    async fn both_query_keeps_racing_when_one_family_is_unknown() {
        // Client A: A -> NODATA, AAAA -> malformed reply (so AAAA errors fast,
        // yielding v4=NoData, v6=None — a *partial*, not a definitive negative).
        let client_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_a_addr = client_a.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for round in 0..2u32 {
                let (len, peer) = client_a.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                if round == 0 {
                    // A: NOERROR with zero answers (NODATA).
                    let mut response =
                        Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                    response.add_query(query);
                    client_a
                        .send_to(&response.to_bytes().unwrap(), peer)
                        .await
                        .unwrap();
                } else {
                    // AAAA: garbage that fails to parse -> lookup_family Err.
                    client_a.send_to(&[0u8; 4], peer).await.unwrap();
                    break;
                }
            }
        });

        // Client B: A -> NODATA, AAAA -> v6 address (a positive for BOTH).
        let client_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b_addr = client_b.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = client_b.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                if query.query_type == RecordType::AAAA {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                    ));
                }
                client_b
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![client_a_addr, client_b_addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );
        let ips = resolver.resolve_ips("v6available.example").await.unwrap();
        let has_v6 = ips.as_ref().is_some_and(|v| v.iter().any(IpAddr::is_ipv6));
        assert!(
            has_v6,
            "dual-stack query must keep racing past the partial (A=NODATA, AAAA=unknown)              result and return the v6 address from the second client, got {ips:?}"
        );
    }

    #[tokio::test]
    async fn resolve_ips_follows_hosts_domain_alias_chain() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let real = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        hosts.insert("alias.test", HostEntry::Alias("middle.test".into()));
        hosts.insert("middle.test", HostEntry::Alias("origin.test".into()));
        hosts.insert("origin.test", HostEntry::Addresses(vec![real]));
        let resolver = Resolver::new(vec![], vec![], DnsMode::FakeIp, hosts, true, true);

        assert_eq!(
            resolver.resolve_ips("alias.test").await.unwrap(),
            Some(vec![real])
        );
        assert_eq!(
            resolver.lookup_ipv4("alias.test").await,
            Some(real),
            "an explicit alias must bypass fake-IP synthesis"
        );
    }

    #[tokio::test]
    async fn dual_stack_cache_queries_missing_aaaa_family() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                let record = match query.query_type {
                    RecordType::A => Record::from_rdata(
                        query.name.clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                    ),
                    RecordType::AAAA => Record::from_rdata(
                        query.name.clone(),
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                    ),
                    other => panic!("unexpected query type {other:?}"),
                };
                response.add_answer(record);
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );
        assert_eq!(
            resolver.lookup_ipv4("dual.example").await,
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(
            resolver.lookup_ipv6("dual.example").await,
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
    }

    /// Regression: `resolve_ips` must query the missing family when one family
    /// is already cached. The old code short-circuited on the first available
    /// enabled IP, so an A-only cache prevented AAAA from being queried —
    /// starving `DirectAdapter` of IPv6 fallback addresses.
    #[tokio::test]
    async fn resolve_ips_queries_missing_family_after_a_only_cache() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let query_count = Arc::new(AtomicUsize::new(0));
        let qc = Arc::clone(&query_count);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok(Ok((len, peer))) =
                    tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                qc.fetch_add(1, Ordering::SeqCst);
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                match query.query_type {
                    RecordType::A => {
                        response.add_answer(Record::from_rdata(
                            query.name,
                            60,
                            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                        ));
                    }
                    RecordType::AAAA => {
                        response.add_answer(Record::from_rdata(
                            query.name,
                            60,
                            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                        ));
                    }
                    _ => {}
                }
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );

        // Step 1: cache only A via the single-family path.
        assert_eq!(
            resolver.lookup_ipv4("dual.example").await,
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        let queries_after_ipv4 = query_count.load(Ordering::SeqCst);
        assert_eq!(queries_after_ipv4, 1, "lookup_ipv4 should query only A");

        // Step 2: resolve_ips with ipv6=true should query the missing AAAA,
        // not short-circuit on the cached A.
        let ips = resolver.resolve_ips("dual.example").await.unwrap();
        let has_v6 = ips.as_ref().is_some_and(|v| v.iter().any(IpAddr::is_ipv6));
        assert!(has_v6, "resolve_ips must return both families, got {ips:?}");
        let queries_after_resolve = query_count.load(Ordering::SeqCst);
        assert!(
            queries_after_resolve > queries_after_ipv4,
            "resolve_ips must have queried the missing AAAA family"
        );
    }

    /// Regression: `resolve_ips` with `ipv6: true` must return both IPv4 and
    /// IPv6 addresses for a dual-stack domain, with IPv4 first (prefer-IPv4
    /// ordering). This is the address list `DirectAdapter::dial_tcp` iterates
    /// to try connection fallback.
    #[tokio::test]
    async fn resolve_ips_returns_both_families_for_dual_stack() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok(Ok((len, peer))) =
                    tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                match query.query_type {
                    RecordType::A => {
                        response.add_answer(Record::from_rdata(
                            query.name,
                            60,
                            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                        ));
                    }
                    RecordType::AAAA => {
                        response.add_answer(Record::from_rdata(
                            query.name,
                            60,
                            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                        ));
                    }
                    _ => {}
                }
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );

        let ips = resolver.resolve_ips("dual.example").await.unwrap().unwrap();
        let has_v4 = ips.iter().any(IpAddr::is_ipv4);
        let has_v6 = ips.iter().any(IpAddr::is_ipv6);
        assert!(has_v4, "must include IPv4: {ips:?}");
        assert!(has_v6, "must include IPv6: {ips:?}");
        // Prefer-IPv4: the first address should be IPv4.
        assert!(
            ips.first().is_some_and(IpAddr::is_ipv4),
            "IPv4 must come first (prefer-IPv4): {ips:?}"
        );
    }

    /// Regression (P2): a fast NXDOMAIN from one upstream in a tier must not
    /// suppress a slow positive answer from another. `query_pool_set` now
    /// waits briefly (grace period) after the first definitive negative
    /// before committing, so a split-horizon upstream that returns a real
    /// address slightly later wins.
    #[tokio::test]
    async fn fast_negative_does_not_suppress_slow_positive() {
        // Fast upstream: returns NXDOMAIN immediately.
        let fast = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok(Ok((len, peer))) =
                    tokio::time::timeout(Duration::from_millis(500), fast.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.metadata.response_code = ResponseCode::NXDomain;
                response.add_query(query);
                fast.send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        // Slow upstream: returns a positive A answer after a short delay.
        let slow = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok(Ok((len, peer))) =
                    tokio::time::timeout(Duration::from_millis(500), slow.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                tokio::time::sleep(Duration::from_millis(50)).await;
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                response.add_answer(Record::from_rdata(
                    query.name,
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 99))),
                ));
                slow.send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![fast_addr, slow_addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );

        let result = resolver.lookup_ipv4_result("split.example").await;
        assert!(
            matches!(result, AddressLookupResult::Answer(ip, _) if ip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
            "slow positive must win over fast NXDOMAIN, got {result:?}"
        );
    }

    /// Unlike a definitive negative, an upstream error rcode remains an
    /// upstream failure while the pool races: it must neither start the
    /// negative-answer grace period nor veto a sibling's later success.
    #[tokio::test(start_paused = true)]
    async fn fast_upstream_error_does_not_suppress_slow_positive() {
        let slow = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = slow.recv_from(&mut buf).await.unwrap();
            tokio::time::sleep(NEGATIVE_GRACE_PERIOD + Duration::from_millis(50)).await;
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name,
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 99))),
            ));
            slow.send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let clients = vec![
            Arc::new(DnsClient::rcode(ResponseCode::Refused)),
            Arc::new(DnsClient::udp(slow_addr)),
        ];
        let (set, error) = query_pool_set(
            &clients,
            "split-error.example",
            QueryFamilies::IPV4,
            true,
            UpstreamRouting::All,
        )
        .await;
        let set = set.expect("the slow positive sibling must win the race");
        assert!(
            set.has_positive(),
            "upstream error rcode must not become a negative verdict: {set:?}"
        );
        assert_eq!(
            set.positive_ips(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))]
        );
        assert!(
            error
                .as_ref()
                .and_then(ClientError::upstream_error_message)
                .is_some(),
            "the validated error reply remains attached as a failure, not a verdict"
        );
    }

    #[tokio::test]
    async fn nodata_family_is_cached_without_discarding_other_family() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                if query.query_type == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                    ));
                }
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );
        assert!(matches!(
            resolver.lookup_ipv4_result("nodata.example").await,
            AddressLookupResult::Answer(IpAddr::V4(_), _)
        ));
        assert!(matches!(
            resolver.lookup_ipv6_result("nodata.example").await,
            AddressLookupResult::NoData
        ));
        assert!(matches!(
            resolver.lookup_ipv6_result("nodata.example").await,
            AddressLookupResult::NoData
        ));
        assert!(matches!(
            resolver.lookup_ipv4_result("nodata.example").await,
            AddressLookupResult::Answer(IpAddr::V4(_), _)
        ));
    }

    #[tokio::test]
    async fn family_lookup_uses_fallback_after_primary_nxdomain() {
        let main = one_shot_a_upstream(ResponseCode::NXDomain, None).await;
        let fallback_ip = Ipv4Addr::new(192, 0, 2, 9);
        let fallback = one_shot_a_upstream(ResponseCode::NoError, Some(fallback_ip)).await;
        let resolver = Resolver::new(
            vec![main],
            vec![fallback],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );

        assert!(matches!(
            resolver.lookup_ipv4_result("fallback.example").await,
            AddressLookupResult::Answer(IpAddr::V4(ip), _) if ip == fallback_ip
        ));
    }

    /// A connection that records notes sees which upstream answered, and
    /// then that the answer came from the cache.
    #[tokio::test]
    async fn connection_notes_record_upstream_answers_and_cache_hits() {
        use meow_common::conn_notes::ConnNotes;
        let upstream =
            one_shot_a_upstream(ResponseCode::NoError, Some(Ipv4Addr::new(192, 0, 2, 7))).await;
        let resolver = Resolver::new(
            vec![upstream],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            false,
        );
        let notes = ConnNotes::new();
        for _ in 0..2 {
            let ip = ConnNotes::scope(Some(notes.clone()), resolver.resolve_ip("notes.example"))
                .await
                .unwrap();
            assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))));
        }
        let texts = notes.texts();
        assert_eq!(texts.len(), 2, "{texts:?}");
        assert!(
            texts[0].starts_with(&format!(
                "{upstream} answered notes.example → 192.0.2.7 in "
            )),
            "{texts:?}"
        );
        assert_eq!(texts[1], "Cached: notes.example → 192.0.2.7");
    }

    #[tokio::test]
    async fn resolve_ip_returns_cached_entry() {
        let hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);
        let real = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        resolver
            .cache
            .put("cached.test", &[real], Duration::from_secs(60));
        assert_eq!(
            resolver.resolve_ip("cached.test").await.unwrap(),
            Some(real)
        );
    }

    #[tokio::test]
    async fn resolve_ips_preserves_all_cached_addresses() {
        let hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);
        let ips = vec![
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        resolver
            .cache
            .put("cached.test", &ips, Duration::from_secs(60));

        assert_eq!(
            resolver.resolve_ips("cached.test").await.unwrap(),
            Some(ips)
        );
    }

    #[test]
    fn resolve_ips_local_answers_from_hosts_and_cache_only() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let via_hosts = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        hosts.insert("node.test", vec![via_hosts].into());
        hosts.insert("alias.test", HostEntry::Alias("cached.test".into()));
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);

        let via_cache = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        resolver
            .cache
            .put("cached.test", &[via_cache], Duration::from_secs(60));

        assert_eq!(
            resolver.resolve_ips_local("node.test"),
            Some(vec![via_hosts])
        );
        assert_eq!(
            resolver.resolve_ips_local("cached.test"),
            Some(vec![via_cache])
        );
        assert_eq!(
            resolver.resolve_ips_local("alias.test"),
            Some(vec![via_cache]),
            "a hosts alias must resolve through to the cached target"
        );
        assert_eq!(
            resolver.resolve_ips_local("unknown.test"),
            None,
            "an unknown host must not trigger an upstream query"
        );
    }

    #[test]
    fn resolve_ips_local_ignores_hosts_when_use_hosts_is_off() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert(
            "node.test",
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))].into(),
        );
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, false, true);

        assert_eq!(resolver.resolve_ips_local("node.test"), None);
    }

    #[test]
    fn fake_ip_active_for_gates_on_mode_pool_and_skipper() {
        use crate::fakeip::{MemoryStore, SkipperMode};

        let new_hosts = || -> DomainTrie<HostEntry> { DomainTrie::new() };

        // Normal mode: never active.
        let normal = Resolver::new(vec![], vec![], DnsMode::Normal, new_hosts(), true, true);
        assert!(!normal.fake_ip_active_for("example.com"));

        // Fake-IP mode but no pool configured: not active.
        let no_pool = Resolver::new(vec![], vec![], DnsMode::FakeIp, new_hosts(), true, true);
        assert!(!no_pool.fake_ip_active_for("example.com"));

        // Fake-IP mode with a v4 pool: active.
        let mut faked = Resolver::new(vec![], vec![], DnsMode::FakeIp, new_hosts(), true, true);
        let pool = Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        faked.set_fakeip_v4(pool);
        assert!(faked.fake_ip_active_for("example.com"));

        // A skipper-bypassed host falls back to real resolution → not faked.
        faked.set_fakeip_skipper(Skipper::new(
            &["+.direct.example".to_string()],
            SkipperMode::BlackList,
        ));
        assert!(!faked.fake_ip_active_for("api.direct.example"));
        assert!(faked.fake_ip_active_for("example.com"));
    }

    /// Dual-stack contract that the stripped-HTTPS path relies on: with the
    /// IP hints removed, the client falls back to A/AAAA, so the per-family
    /// fake synthesis must do the right thing for each pool configuration.
    #[tokio::test]
    async fn fake_ip_dual_stack_synthesis_is_per_family() {
        use crate::fakeip::MemoryStore;

        let v4_pool = || {
            Arc::new(
                Pool::new(
                    "198.18.0.0/16".parse().unwrap(),
                    Arc::new(MemoryStore::new(1024)),
                )
                .unwrap(),
            )
        };

        // v4-only pool (the common default): A synthesises a v4 fake; AAAA is
        // suppressed (None → server emits NOERROR-empty) so a dual-stack
        // client cleanly falls back to the v4 fake instead of stalling.
        let mut v4_only = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            true,
        );
        v4_only.set_fakeip_v4(v4_pool());
        let a = v4_only.lookup_ipv4("example.com").await;
        assert!(
            a.is_some_and(|ip| ip.is_ipv4() && v4_only.is_fake_ip(ip)),
            "A must return a v4 fake IP"
        );
        assert_eq!(
            v4_only.lookup_ipv6("example.com").await,
            None,
            "v4-only pool must suppress AAAA so the client uses the v4 fake"
        );

        // Dual pool: both families synthesise → Happy Eyeballs picks between
        // two fakes, both of which route through the tunnel.
        let mut dual = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            true,
        );
        dual.set_fakeip_v4(v4_pool());
        dual.set_fakeip_v6(Arc::new(
            Pool::new(
                "fc00::/64".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));
        let a = dual.lookup_ipv4("example.com").await;
        let aaaa = dual.lookup_ipv6("example.com").await;
        assert!(
            a.is_some_and(|ip| ip.is_ipv4() && dual.is_fake_ip(ip)),
            "A must return a v4 fake IP"
        );
        assert!(
            aaaa.is_some_and(|ip| ip.is_ipv6() && dual.is_fake_ip(ip)),
            "AAAA must return a v6 fake IP when a v6 pool is configured"
        );
    }

    #[tokio::test]
    async fn lookup_with_ttl_reports_remaining_cache_lifetime() {
        let resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Mapping,
            DomainTrie::new(),
            true,
            true,
        );
        let real = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        resolver
            .cache
            .put("cached.test", &[real], Duration::from_secs(300));
        let (ip, ttl) = resolver
            .lookup_ipv4_with_ttl("cached.test")
            .await
            .expect("cache hit");
        assert_eq!(ip, real);
        assert!(ttl <= Duration::from_secs(300));
        assert!(
            ttl > Duration::from_secs(295),
            "ttl {ttl:?} should be the remaining lifetime, not a constant"
        );
    }

    #[tokio::test]
    async fn lookup_with_ttl_uses_hosts_ttl_for_static_mappings() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let pinned = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        hosts.insert("pinned.test", vec![pinned].into());
        let resolver = Resolver::new(vec![], vec![], DnsMode::Mapping, hosts, true, true);
        assert_eq!(
            resolver.lookup_ipv4_with_ttl("pinned.test").await,
            Some((pinned, HOSTS_ANSWER_TTL))
        );
    }

    #[tokio::test]
    async fn lookup_with_ttl_reports_fake_ip_ttl_for_synthesised_answers() {
        use crate::fakeip::MemoryStore;
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            true,
        );
        resolver.set_fakeip_v4(Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));
        let (ip, ttl) = resolver
            .lookup_ipv4_with_ttl("example.com")
            .await
            .expect("fake-IP synthesis");
        assert!(resolver.is_fake_ip(ip));
        assert_eq!(ttl, DEFAULT_FAKE_IP_TTL);
    }

    /// `in_fake_ip_range` vs `is_fake_ip`: range membership ignores
    /// allocation state — the distinction issue #618's drop relies on.
    #[tokio::test]
    async fn in_fake_ip_range_covers_unallocated_addresses() {
        use crate::fakeip::MemoryStore;
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            true,
        );
        resolver.set_fakeip_v4(Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));
        resolver.set_fakeip_v6(Arc::new(
            Pool::new(
                "fc00::/64".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));

        let live = resolver.lookup_ipv4("example.com").await.unwrap();
        assert!(resolver.is_fake_ip(live));
        assert!(resolver.in_fake_ip_range(live));

        // In range, never allocated — is_fake_ip false, in_range true.
        for stale in ["198.18.0.0", "198.18.0.1", "198.18.255.255"] {
            let ip: IpAddr = stale.parse().unwrap();
            assert!(!resolver.is_fake_ip(ip), "{stale} is not allocated");
            assert!(resolver.in_fake_ip_range(ip), "{stale} is in range");
        }

        // v6 pool arm, and out-of-range literals.
        assert!(resolver.in_fake_ip_range("fc00::9".parse().unwrap()));
        assert!(!resolver.in_fake_ip_range("8.8.8.8".parse().unwrap()));
        assert!(!resolver.in_fake_ip_range("fd00::1".parse().unwrap()));
    }

    /// An upstream answer inside a local fake-IP range is not a dialable
    /// target — `resolve_ips`/`resolve_ips_local` filter it via
    /// `filter_enabled_ips`, so a rescued or poisoned name can never
    /// resolve back into the range and re-sustain the #618 loop.
    #[tokio::test]
    async fn resolve_ips_filters_in_range_answers() {
        use crate::fakeip::MemoryStore;
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            true,
        );
        resolver.set_fakeip_v4(Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(1024)),
            )
            .unwrap(),
        ));

        let fake = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 9));
        let real = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        // Mixed answer: the in-range address is stripped, the real one
        // survives — both on the cache-only and the full resolve path.
        resolver
            .cache
            .put("mixed.test", &[fake, real], Duration::from_secs(300));
        assert_eq!(
            resolver.resolve_ips_local("mixed.test"),
            Some(vec![real]),
            "in-range answer must be filtered, not dialed"
        );
        assert_eq!(
            resolver.resolve_ips("mixed.test").await.unwrap(),
            Some(vec![real])
        );

        // All-filtered: report unresolvable rather than hand out the
        // fake IP the dial would loop on.
        resolver
            .cache
            .put("poisoned.test", &[fake], Duration::from_secs(300));
        assert_eq!(resolver.resolve_ips_local("poisoned.test"), None);
        assert_eq!(resolver.resolve_ips("poisoned.test").await.unwrap(), None);
    }

    #[test]
    fn reverse_cache_snapshot_restore_round_trips_via_resolver() {
        let resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Mapping,
            DomainTrie::new(),
            true,
            true,
        );
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        resolver
            .cache
            .put("persist.test", &[ip], Duration::from_secs(60));
        let snap = resolver.reverse_cache_snapshot();
        assert_eq!(snap.len(), 1);

        let restarted = Resolver::new(
            vec![],
            vec![],
            DnsMode::Mapping,
            DomainTrie::new(),
            true,
            true,
        );
        assert!(restarted.reverse_lookup(ip).is_none());
        restarted.restore_reverse_cache(snap);
        assert_eq!(
            restarted.reverse_lookup(ip).as_deref(),
            Some("persist.test")
        );
    }

    #[test]
    fn clamp_ttl_table_driven() {
        // (label, raw TTL, expected clamped TTL) — MIN_TTL 10s, MAX_TTL 3600s.
        let cases: [(&str, Duration, Duration); 4] = [
            ("zero returns min", Duration::ZERO, Duration::from_secs(10)),
            (
                "below min returns min",
                Duration::from_secs(3),
                Duration::from_secs(10),
            ),
            (
                "in range returns raw",
                Duration::from_secs(120),
                Duration::from_secs(120),
            ),
            (
                "above max returns max",
                Duration::from_secs(99_999),
                Duration::from_secs(3600),
            ),
        ];

        // Collect instead of asserting inline so every case runs and all
        // mismatches are reported in one failure.
        let mut failures: Vec<String> = Vec::new();
        for (label, raw, expected) in cases {
            let got = clamp_ttl(raw);
            if got != expected {
                failures.push(format!(
                    "{label}: clamp_ttl({raw:?}) = {got:?}, expected {expected:?}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "clamp_ttl cases failed:\n{}",
            failures.join("\n")
        );
    }

    #[tokio::test]
    async fn inflight_entry_cleared_after_lookup_miss() {
        let hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);
        // `resolve_ips` routes the cache/host miss through the unified
        // single-flight pipeline; the inflight slot must be released on drop.
        let _ = resolver.resolve_ips("nonexistent.test").await;
        assert!(
            resolver.inflight.iter().all(DashMap::is_empty),
            "inflight maps must be empty after lookup, had {} entries total",
            resolver.inflight.iter().map(DashMap::len).sum::<usize>()
        );
    }

    #[tokio::test]
    async fn inflight_concurrent_callers_share_one_lookup() {
        let hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let resolver = std::sync::Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let r1 = Arc::clone(&resolver);
        let r2 = Arc::clone(&resolver);
        // Two concurrent callers for the same host/family-set coalesce onto a
        // single upstream flight (keyed per family set by host — review
        // issue B) and observe the same result.
        let (a, b) = tokio::join!(
            r1.resolve_ips("concurrent.test"),
            r2.resolve_ips("concurrent.test"),
        );
        assert_eq!(
            a.unwrap(),
            b.unwrap(),
            "concurrent callers must see the same result"
        );
        assert!(resolver.inflight.iter().all(DashMap::is_empty));
    }

    // B2: IP-literal upstreams → bootstrap never called, even with empty default_ns.
    // Upstream: Go mihomo still attempts bootstrap for IP-literal entries. NOT a call here.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_ip_literal_shortcircuits() {
        let main = vec![
            NameServerUrl::parse("tls://8.8.8.8:853#dns.google").unwrap(),
            NameServerUrl::parse("https://1.1.1.1/dns-query#cloudflare-dns.com").unwrap(),
        ];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await;
        assert!(
            result.is_ok(),
            "IP-literal upstreams must not require default-nameserver"
        );
    }

    // B5: Tls hostname in default_ns → DefaultNameserverNotPlain (bootstrap loop).
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_rejects_encrypted_hostname_default_ns() {
        let default_ns = vec![NameServerUrl::parse("tls://dns.google:853").unwrap()];
        let hosts = DomainTrie::new();
        let err = Resolver::new_with_bootstrap(
            vec![],
            vec![],
            default_ns,
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await
        .err()
        .expect("expected error");
        assert!(
            matches!(err, BootstrapError::DefaultNameserverNotPlain { .. }),
            "expected DefaultNameserverNotPlain, got: {err}"
        );
    }

    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_rejects_plain_hostname_default_ns() {
        let default_ns = vec![NameServerUrl::parse("dns.google").unwrap()];
        let err = Resolver::new_with_bootstrap(
            vec![NameServerUrl::parse("tls://cloudflare-dns.com").unwrap()],
            vec![],
            default_ns,
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
            None,
            None,
        )
        .await
        .err()
        .expect("expected error");
        assert!(matches!(
            err,
            BootstrapError::DefaultNameserverNotPlain { .. }
        ));
    }

    // B5b: Tls IP-literal in default_ns → accepted (no bootstrap loop).
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_accepts_encrypted_ip_literal_default_ns() {
        let default_ns = vec![NameServerUrl::parse("tls://8.8.8.8:853#dns.google").unwrap()];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            vec![],
            vec![],
            default_ns,
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await;
        assert!(
            result.is_ok(),
            "tls:// IP-literal in default_ns must be accepted"
        );
    }

    // B6: Https hostname in default_ns → same error.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_rejects_https_hostname_in_default_ns() {
        let default_ns =
            vec![NameServerUrl::parse("https://cloudflare-dns.com/dns-query").unwrap()];
        let hosts = DomainTrie::new();
        let err = Resolver::new_with_bootstrap(
            vec![],
            vec![],
            default_ns,
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await
        .err()
        .expect("expected error");
        assert!(matches!(
            err,
            BootstrapError::DefaultNameserverNotPlain { .. }
        ));
    }

    // B6b: Https IP-literal in default_ns → accepted.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_accepts_https_ip_literal_default_ns() {
        let default_ns =
            vec![NameServerUrl::parse("https://1.1.1.1/dns-query#cloudflare-dns.com").unwrap()];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            vec![],
            vec![],
            default_ns,
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await;
        assert!(
            result.is_ok(),
            "https:// IP-literal in default_ns must be accepted"
        );
    }

    // B7: tcp:// in default_ns is accepted (useful behind middleboxes blocking UDP/53).
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_accepts_tcp_in_default_ns() {
        let default_ns = vec![NameServerUrl::parse("tcp://8.8.8.8:53").unwrap()];
        let main = vec![NameServerUrl::parse("tls://8.8.8.8:853#dns.google").unwrap()];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            main,
            vec![],
            default_ns,
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await;
        assert!(result.is_ok(), "tcp in default_ns must be accepted");
    }

    // B8: encrypted hostname upstream with empty default_ns falls back to
    // system DNS (mihomo-compat, issue #201 item 3) instead of hard-erroring.
    // Outcome is network-dependent: Ok when the system resolvers answer, or
    // CannotResolve when offline. We must never see a DefaultNameserver* error.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_falls_back_to_system_dns_when_encrypted_has_hostname() {
        let main = vec![NameServerUrl::parse("https://cloudflare-dns.com/dns-query").unwrap()];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await
        .map(|_| ());
        assert!(
            matches!(result, Ok(()) | Err(BootstrapError::CannotResolve { .. })),
            "expected Ok or CannotResolve (offline), got: {result:?}"
        );
    }

    // B9: encrypted IP-literal with empty default_ns → Ok.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_ok_encrypted_ip_literal_empty_default_ns() {
        let main = vec![NameServerUrl::parse("tls://8.8.8.8:853#dns.google").unwrap()];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await;
        assert!(result.is_ok());
    }

    // C8: a fallback (not just main) encrypted hostname with empty default_ns
    // also bootstraps via system DNS rather than erroring (issue #201 item 3).
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_falls_back_to_system_dns_when_fallback_encrypted_has_hostname() {
        let main = vec![NameServerUrl::parse("8.8.8.8").unwrap()];
        let fallback = vec![NameServerUrl::parse("https://dns.quad9.net/dns-query").unwrap()];
        let hosts = DomainTrie::new();
        let result = Resolver::new_with_bootstrap(
            main,
            fallback,
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
            None,
            None,
        )
        .await
        .map(|_| ());
        assert!(
            matches!(result, Ok(()) | Err(BootstrapError::CannotResolve { .. })),
            "expected Ok or CannotResolve (offline), got: {result:?}"
        );
    }

    // system_nameservers always yields at least one bootstrap address (resolv.conf
    // entries on Unix, or the hardcoded public-resolver fallback otherwise).
    #[tokio::test]
    async fn system_nameservers_never_empty() {
        let ns = system_nameservers().await;
        assert!(!ns.is_empty(), "system_nameservers must never be empty");
        assert!(
            ns.iter().all(|a| a.port() == 53),
            "bootstrap nameservers must use port 53"
        );
    }

    // use_hosts=false bypasses the hosts trie.
    // Upstream: use-hosts is always on in upstream. NOT a bypass here — Class B per ADR-0002 (deferred config option).
    #[tokio::test]
    async fn use_hosts_false_bypasses_hosts_trie() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let hosts_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        hosts.insert("example.test", vec![hosts_ip].into());
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, false, true);
        // With use_hosts=false, hosts lookup is bypassed, no upstream → None.
        assert_eq!(
            resolver.resolve_ip("example.test").await.unwrap(),
            None,
            "use_hosts=false must skip hosts trie"
        );
    }

    // lookup_hosts_all returns None when use_hosts=false.
    #[test]
    fn lookup_hosts_all_respects_use_hosts_flag() {
        let make_hosts = || {
            let mut h: DomainTrie<HostEntry> = DomainTrie::new();
            h.insert(
                "example.test",
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))].into(),
            );
            h
        };
        let r_on = Resolver::new(vec![], vec![], DnsMode::Normal, make_hosts(), true, true);
        let r_off = Resolver::new(vec![], vec![], DnsMode::Normal, make_hosts(), false, true);
        assert!(r_on.lookup_hosts_all("example.test").is_some());
        assert!(r_off.lookup_hosts_all("example.test").is_none());
    }

    struct TempSystemHostsFile {
        path: std::path::PathBuf,
    }

    impl TempSystemHostsFile {
        fn new(content: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "meow-dns-resolver-hosts-{}-{id}.hosts",
                std::process::id()
            ));
            std::fs::write(&path, content).expect("write temp hosts file");
            Self { path }
        }

        fn write(&self, content: &str) {
            std::fs::write(&self.path, content).expect("update temp hosts file");
        }
    }

    impl Drop for TempSystemHostsFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[tokio::test]
    async fn system_hosts_shadows_cache_and_fakeip_without_mutating_and_removal_restores() {
        let file = TempSystemHostsFile::new("");
        let store =
            Arc::new(SystemHosts::from_path(&file.path).with_refresh_interval(Duration::ZERO));
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            true,
        )
        .with_system_hosts(Some(store));

        let pool = Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(crate::fakeip::MemoryStore::new(128)),
            )
            .unwrap(),
        );
        resolver.set_fakeip_v4(Arc::clone(&pool));
        resolver.set_fakeip_skipper(Skipper::new(
            &["shadow.test".to_string()],
            crate::fakeip::SkipperMode::BlackList,
        ));
        resolver
            .set_response_rules(vec![ResponseRule {
                matcher: Arc::new(|name| name == "faked.test"),
                query_types: vec![1, 16],
                action: ResponseAction::Refused,
            }])
            .unwrap();

        // Preload distinguishable cache entry and fake-IP allocation.
        let cached_ip: IpAddr = "198.51.100.1".parse().unwrap();
        resolver
            .cache
            .put("shadow.test", &[cached_ip], Duration::from_secs(300));
        let fake_ip = pool.lookup("faked.test").unwrap();

        assert_eq!(
            resolver.resolve_ips_local("shadow.test"),
            Some(vec![cached_ip])
        );
        assert_eq!(
            resolver.reverse_lookup(fake_ip).as_deref(),
            Some("faked.test")
        );
        assert_eq!(
            resolver.response_action("faked.test", 1),
            Some(ResponseAction::Refused)
        );
        assert!(!resolver.has_hosts_entry("faked.test"));

        // Add both names to system hosts: must shadow cache, fake-IP, and A response rules
        // without mutating cache or fake-IP reverse state.
        file.write("10.0.1.1 shadow.test\n10.0.1.2 faked.test\n");
        let sys_shadow: IpAddr = "10.0.1.1".parse().unwrap();
        let sys_faked: IpAddr = "10.0.1.2".parse().unwrap();

        assert_eq!(
            resolver.resolve_ips_local("shadow.test"),
            Some(vec![sys_shadow])
        );
        assert_eq!(
            resolver.resolve_ips("shadow.test").await.unwrap(),
            Some(vec![sys_shadow])
        );
        assert!(matches!(
            resolver.lookup_ipv4_local("shadow.test"),
            LocalLookup::Decided(AddressLookupResult::Answer(ip, ttl))
                if ip == sys_shadow && ttl == HOSTS_ANSWER_TTL
        ));
        assert_eq!(
            resolver
                .cache
                .get_lookup("shadow.test")
                .map(|c| c.ips.to_vec()),
            Some(vec![cached_ip]),
            "system hosts hit must not overwrite or flush DNS cache"
        );

        assert!(resolver.has_hosts_entry("faked.test"));
        assert!(!resolver.fake_ip_active_for("faked.test"));
        assert_eq!(resolver.response_action("faked.test", 1), None);
        assert_eq!(
            resolver.response_action("faked.test", 16),
            Some(ResponseAction::Refused),
            "non-address response rules stay active even when hosts matches"
        );
        assert!(matches!(
            resolver.lookup_ipv4_local("faked.test"),
            LocalLookup::Decided(AddressLookupResult::Answer(ip, ttl))
                if ip == sys_faked && ttl == HOSTS_ANSWER_TTL
        ));
        assert_eq!(
            resolver.reverse_lookup(fake_ip).as_deref(),
            Some("faked.test"),
            "existing fake-IP reverse mapping must stay intact"
        );

        // Remove entries: cached answer, fake-IP, and response rules resume immediately.
        file.write("");
        assert_eq!(
            resolver.resolve_ips_local("shadow.test"),
            Some(vec![cached_ip])
        );
        assert!(matches!(
            resolver.lookup_ipv4_local("shadow.test"),
            LocalLookup::Decided(AddressLookupResult::Answer(ip, _)) if ip == cached_ip
        ));
        assert!(!resolver.has_hosts_entry("faked.test"));
        assert_eq!(
            resolver.response_action("faked.test", 1),
            Some(ResponseAction::Refused)
        );
        assert!(matches!(
            resolver.lookup_ipv4_local("faked.test"),
            LocalLookup::Decided(AddressLookupResult::Answer(ip, _)) if ip == fake_ip
        ));
        assert_eq!(
            resolver.reverse_lookup(fake_ip).as_deref(),
            Some("faked.test")
        );
    }

    #[test]
    fn system_hosts_yaml_precedence_wildcards_redirects_wrong_family_and_use_hosts_off() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let file = TempSystemHostsFile::new(
            "10.0.0.1 exact-v6.test\n\
             10.0.0.2 api.wild.test\n\
             10.0.0.3 redir.test\n\
             10.0.0.4 target.test\n\
             10.0.0.5 sys-only.test\n",
        );
        let store =
            Arc::new(SystemHosts::from_path(&file.path).with_refresh_interval(Duration::ZERO));

        let mut hosts = DomainTrie::new();
        hosts.insert("exact-v6.test", vec![ip("::1")].into());
        hosts.insert("*.wild.test", vec![ip("192.0.2.1")].into());
        hosts.insert("redir.test", HostEntry::Alias(SmolStr::from("target.test")));

        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true)
            .with_system_hosts(Some(Arc::clone(&store)));

        // YAML wins as a whole entry even when wrong family (never combines with system hosts).
        assert_eq!(
            resolver.lookup_hosts_all("exact-v6.test").as_deref(),
            Some(&[ip("::1")][..])
        );
        assert!(matches!(
            resolver.lookup_ipv4_local("exact-v6.test"),
            LocalLookup::Decided(AddressLookupResult::NoData)
        ));
        assert!(matches!(
            resolver.lookup_ipv6_local("exact-v6.test"),
            LocalLookup::Decided(AddressLookupResult::Answer(addr, ttl))
                if addr == ip("::1") && ttl == HOSTS_ANSWER_TTL
        ));
        assert!(matches!(
            resolver.lookup_ipv6_local("sys-only.test"),
            LocalLookup::Decided(AddressLookupResult::NoData)
        ));

        // YAML wildcard beats exact system entry.
        assert_eq!(
            resolver.lookup_hosts_all("api.wild.test").as_deref(),
            Some(&[ip("192.0.2.1")][..])
        );

        // YAML redirect beats system entry on original name and resolves target via system hosts.
        assert_eq!(
            resolver.lookup_hosts_all("redir.test").as_deref(),
            Some(&[ip("10.0.0.4")][..])
        );
        assert_eq!(resolver.lookup_hosts_ip("redir.test"), Some(ip("10.0.0.4")));

        // Removing the redirect target from system hosts falls through to upstream under target.
        file.write("10.0.0.3 redir.test\n10.0.0.5 sys-only.test\n");
        assert_eq!(resolver.lookup_hosts_all("redir.test"), None);
        assert!(matches!(
            resolver.lookup_ipv4_local("redir.test"),
            LocalLookup::Upstream("target.test")
        ));

        // use_hosts: false skips both YAML and system hosts without statting the file.
        let fresh_store =
            Arc::new(SystemHosts::from_path(&file.path).with_refresh_interval(Duration::ZERO));
        let r_off = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        )
        .with_system_hosts(Some(Arc::clone(&fresh_store)));
        assert!(!r_off.has_hosts_entry("sys-only.test"));
        assert_eq!(r_off.lookup_hosts_all("sys-only.test"), None);
        assert_eq!(r_off.lookup_hosts_ip("sys-only.test"), None);
        assert!(matches!(
            r_off.lookup_ipv4_local("sys-only.test"),
            LocalLookup::Upstream("sys-only.test")
        ));
        assert!(
            fresh_store.last_checked().is_none(),
            "use_hosts: false must not stat or read the system hosts file"
        );
    }

    #[tokio::test]
    async fn resolve_ips_bootstrap_only_single_hosts_decision_follows_redirect() {
        use hickory_proto::op::{MessageType, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::RData;

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (qname_tx, mut qname_rx) = tokio::sync::mpsc::channel::<String>(4);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let name = q.name.to_utf8().trim_end_matches('.').to_string();
                let _ = qname_tx.send(name.clone()).await;
                let mut resp =
                    Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.add_query(q.clone());
                if name == "target.test" && q.query_type == RecordType::A {
                    resp.add_answer(hickory_proto::rr::Record::from_rdata(
                        q.name,
                        60,
                        RData::A(A(Ipv4Addr::new(203, 0, 113, 7))),
                    ));
                } else {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
                let _ = upstream.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let file = TempSystemHostsFile::new("");
        let store =
            Arc::new(SystemHosts::from_path(&file.path).with_refresh_interval(Duration::ZERO));
        let mut hosts = DomainTrie::new();
        hosts.insert("redir.test", HostEntry::Alias(SmolStr::from("target.test")));
        let resolver = Resolver::new(
            vec![upstream_addr],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            false,
        )
        .with_system_hosts(Some(Arc::clone(&store)));

        // Miss in system hosts: bootstrap must evaluate hosts ONCE and query
        // the redirect target upstream.
        let ips = resolver
            .resolve_ips_bootstrap_only("redir.test", meow_common::IpVersion::Ipv4)
            .await;
        assert_eq!(ips, Some(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]));
        assert_eq!(qname_rx.try_recv().ok().as_deref(), Some("target.test"));
        assert_eq!(
            store.lookup_count(),
            1,
            "bootstrap lookup must perform a single hosts decision"
        );

        // Once the redirect target is added to system hosts, bootstrap answers
        // directly from system hosts without querying upstream.
        file.write("10.9.0.1 target.test\n");
        let ips = resolver
            .resolve_ips_bootstrap_only("redir.test", meow_common::IpVersion::Ipv4)
            .await;
        assert_eq!(ips, Some(vec![IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1))]));
        assert!(qname_rx.try_recv().is_err());
        assert_eq!(store.lookup_count(), 2);

        server.abort();
    }

    #[tokio::test]
    async fn resolve_hosts_override_single_decision_covers_all_outcomes() {
        use hickory_proto::op::{MessageType, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::RData;

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&upstream_hits);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let name = q.name.to_utf8().trim_end_matches('.').to_string();
                let mut resp =
                    Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.add_query(q.clone());
                if name == "upstream-target.test" && q.query_type == RecordType::A {
                    resp.add_answer(hickory_proto::rr::Record::from_rdata(
                        q.name,
                        60,
                        RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
                    ));
                } else if name == "v6only-with-a.test" && q.query_type == RecordType::A {
                    resp.add_answer(hickory_proto::rr::Record::from_rdata(
                        q.name,
                        60,
                        RData::A(A(Ipv4Addr::new(203, 0, 113, 10))),
                    ));
                } else {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
                let _ = upstream.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let file = TempSystemHostsFile::new(
            "10.0.1.5 sys.test\n2001:db8::9 v6only-no-a.test\n2001:db8::10 v6only-with-a.test\n",
        );
        let store =
            Arc::new(SystemHosts::from_path(&file.path).with_refresh_interval(Duration::ZERO));
        let mut hosts = DomainTrie::new();
        hosts.insert(
            "alias-ok.test",
            HostEntry::Alias(SmolStr::from("upstream-target.test")),
        );
        hosts.insert(
            "alias-dead.test",
            HostEntry::Alias(SmolStr::from("missing.test")),
        );
        let resolver = Resolver::new(
            vec![upstream_addr],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            /* ipv6 = */ false,
        )
        .with_system_hosts(Some(Arc::clone(&store)));

        // 1. No entry -> None (no upstream query).
        assert_eq!(
            resolver.resolve_hosts_override("absent.test").await,
            HostsOverride::None
        );
        assert_eq!(store.lookup_count(), 1);
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2. Enabled system hosts entry -> Resolved (single lookup, no upstream query).
        assert_eq!(
            resolver.resolve_hosts_override("sys.test").await,
            HostsOverride::Resolved(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)))
        );
        assert_eq!(store.lookup_count(), 2);
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 3a. Disabled-family system hosts entry + upstream A record -> falls
        // through to upstream A record with a single hosts lookup.
        assert_eq!(
            resolver.resolve_hosts_override("v6only-with-a.test").await,
            HostsOverride::Resolved(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
        );
        assert_eq!(store.lookup_count(), 3);
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3b. Disabled-family system hosts entry + no upstream A record ->
        // NoEnabledAddress (single hosts lookup).
        assert_eq!(
            resolver.resolve_hosts_override("v6only-no-a.test").await,
            HostsOverride::NoEnabledAddress
        );
        assert_eq!(store.lookup_count(), 4);
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 4. YAML alias -> upstream target -> Resolved (single hosts lookup).
        assert_eq!(
            resolver.resolve_hosts_override("alias-ok.test").await,
            HostsOverride::Resolved(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );
        assert_eq!(store.lookup_count(), 5);
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 3);

        // 5. YAML alias -> NXDOMAIN target -> NoEnabledAddress (single hosts lookup).
        assert_eq!(
            resolver.resolve_hosts_override("alias-dead.test").await,
            HostsOverride::NoEnabledAddress
        );
        assert_eq!(store.lookup_count(), 6);

        // 6. Runtime removal -> None (no upstream query).
        file.write("");
        let hits_before = upstream_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            resolver.resolve_hosts_override("sys.test").await,
            HostsOverride::None
        );
        assert_eq!(
            upstream_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits_before
        );

        server.abort();
    }

    // fallback-filter domain gate skips primary and returns None when no fallback.
    // Upstream: dns/resolver.go::ipWithFallback. NOT primary-then-discard — skip entirely.
    #[tokio::test]
    async fn fallback_filter_domain_gate_skips_primary() {
        let mut domain_trie: DomainTrie<()> = DomainTrie::new();
        domain_trie.insert("+.google.cn", ());
        let ff = FallbackFilter {
            geoip_enabled: false,
            geoip_code: "CN".to_string(),
            ipcidr: vec![],
            domain: domain_trie,
            geoip_reader: None,
        };
        let hosts = DomainTrie::new();
        let mut resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);
        resolver.fallback_filter = Some(ff);
        // No fallback configured → None returned (primary never tried).
        let result = resolver.resolve_ip("www.google.cn").await;
        assert_eq!(
            result.unwrap(),
            None,
            "domain-gated query must skip primary"
        );
    }

    // fallback-filter CIDR gate triggers when primary returns a bogon IP.
    // Only testable via cache injection since we can't mock real resolver here.
    #[test]
    fn fallback_filter_ip_gated_cidr() {
        let cidr: IpNet = "240.0.0.0/4".parse().unwrap();
        let ff = FallbackFilter {
            geoip_enabled: false,
            geoip_code: "CN".to_string(),
            ipcidr: vec![cidr],
            domain: DomainTrie::new(),
            geoip_reader: None,
        };
        let bogon: IpAddr = "240.1.2.3".parse().unwrap();
        let clean: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(ff.ip_gated(&[bogon]), "bogon IP must be gated");
        assert!(!ff.ip_gated(&[clean]), "clean IP must not be gated");
    }

    #[test]
    fn fallback_filter_ip_gated_geoip_decode_path() {
        fn push_utf8(buf: &mut Vec<u8>, s: &str) {
            assert!(s.len() < 29);
            buf.push((2 << 5) | (s.len() as u8));
            buf.extend_from_slice(s.as_bytes());
        }
        fn push_map(buf: &mut Vec<u8>, len: u8) {
            assert!(len < 29);
            buf.push((7 << 5) | len);
        }
        fn push_u16(buf: &mut Vec<u8>, v: u16) {
            let bytes = v.to_be_bytes();
            let start = usize::from(bytes[0] == 0) + usize::from(bytes[0] == 0 && bytes[1] == 0);
            let slice = &bytes[start..];
            buf.push((5 << 5) | (slice.len() as u8));
            buf.extend_from_slice(slice);
        }
        fn push_u32(buf: &mut Vec<u8>, v: u32) {
            let bytes = v.to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
            let slice = &bytes[start..];
            buf.push((6 << 5) | (slice.len() as u8));
            buf.extend_from_slice(slice);
        }
        fn push_u64(buf: &mut Vec<u8>, v: u64) {
            let bytes = v.to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
            let slice = &bytes[start..];
            // Extended type 9 (u64): ctrl byte type=0, size=len, next byte = 9-7 = 2.
            buf.push(slice.len() as u8);
            buf.push(2);
            buf.extend_from_slice(slice);
        }
        fn push_node24(buf: &mut Vec<u8>, left: u32, right: u32) {
            buf.extend_from_slice(&left.to_be_bytes()[1..]);
            buf.extend_from_slice(&right.to_be_bytes()[1..]);
        }

        // Data section: three records at known offsets.
        let mut data = Vec::new();
        let off_cn = data.len() as u32;
        push_map(&mut data, 1);
        push_utf8(&mut data, "country");
        push_map(&mut data, 1);
        push_utf8(&mut data, "iso_code");
        push_utf8(&mut data, "CN");

        let off_us = data.len() as u32;
        push_map(&mut data, 1);
        push_utf8(&mut data, "country");
        push_map(&mut data, 1);
        push_utf8(&mut data, "iso_code");
        push_utf8(&mut data, "US");

        let off_no_country = data.len() as u32;
        push_map(&mut data, 1);
        push_utf8(&mut data, "continent");
        push_map(&mut data, 1);
        push_utf8(&mut data, "code");
        push_utf8(&mut data, "EU");

        // 3-node IPv4 search tree:
        //   0.0.0.0/3   (1.2.3.4)   -> CN
        //   32.0.0.0/3  (32.1.2.3)  -> record without country.iso_code
        //   64.0.0.0/2  (64.1.2.3)  -> unmapped (not in DB)
        //   128.0.0.0/1 (129.1.2.3) -> US
        let node_count = 3u32;
        let mut mmdb = Vec::new();
        push_node24(&mut mmdb, 1, node_count + 16 + off_us);
        push_node24(&mut mmdb, 2, node_count);
        push_node24(
            &mut mmdb,
            node_count + 16 + off_cn,
            node_count + 16 + off_no_country,
        );
        mmdb.extend_from_slice(&[0u8; 16]);
        mmdb.extend_from_slice(&data);
        mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com");

        push_map(&mut mmdb, 9);
        push_utf8(&mut mmdb, "node_count");
        push_u32(&mut mmdb, node_count);
        push_utf8(&mut mmdb, "record_size");
        push_u16(&mut mmdb, 24);
        push_utf8(&mut mmdb, "ip_version");
        push_u16(&mut mmdb, 4);
        push_utf8(&mut mmdb, "binary_format_major_version");
        push_u16(&mut mmdb, 2);
        push_utf8(&mut mmdb, "binary_format_minor_version");
        push_u16(&mut mmdb, 0);
        push_utf8(&mut mmdb, "database_type");
        push_utf8(&mut mmdb, "GeoLite2-Country");
        push_utf8(&mut mmdb, "build_epoch");
        push_u64(&mut mmdb, 0);
        push_utf8(&mut mmdb, "description");
        push_map(&mut mmdb, 0);
        push_utf8(&mut mmdb, "languages");
        mmdb.extend_from_slice(&[0, 4]); // extended type 11 (array), len 0

        let reader = Arc::new(maxminddb::Reader::from_source(mmdb).expect("valid synthetic mmdb"));
        let ff = FallbackFilter {
            geoip_enabled: true,
            geoip_code: "CN".to_string(),
            ipcidr: vec![],
            domain: DomainTrie::new(),
            geoip_reader: Some(reader),
        };

        assert!(
            !ff.ip_gated(&["1.2.3.4".parse().unwrap()]),
            "matching country.iso_code must not be gated"
        );
        assert!(
            ff.ip_gated(&["129.1.2.3".parse().unwrap()]),
            "non-matching country.iso_code must be gated"
        );
        assert!(
            ff.ip_gated(&["32.1.2.3".parse().unwrap()]),
            "data record missing country.iso_code must be gated"
        );
        assert!(
            !ff.ip_gated(&["64.1.2.3".parse().unwrap()]),
            "IP absent from DB must not be gated"
        );
    }

    /// A `PolicyEntry` with `n` dummy upstream clients — `nameservers.len()`
    /// is the probe that identifies which entry won a lookup.
    fn policy_entry(n: usize) -> PolicyEntry {
        PolicyEntry {
            nameservers: (0..n)
                .map(|i| {
                    Arc::new(DnsClient::udp(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        1000 + i as u16,
                    )))
                })
                .collect(),
        }
    }

    // nameserver-policy exact match.
    // Upstream: dns/resolver.go::PolicyResolver. NOT global nameservers when exact match exists.
    #[tokio::test]
    async fn nameserver_policy_exact_match_returns_policy_result() {
        // Without a working nameserver we can only test that exact lookup hits the
        // policy entry (resolvers will return None via empty pool).
        let entry = PolicyEntry {
            nameservers: vec![],
        };
        let mut pol = NameserverPolicy::new();
        pol.insert_exact("corp.example".to_string(), entry);
        assert!(pol.lookup("corp.example").is_some(), "exact match must hit");
        assert!(pol.lookup("other.example").is_none(), "non-match must miss");
    }

    // nameserver-policy wildcard match (subdomain + root).
    // Upstream: dns/resolver.go::PolicyResolver. NOT global. `+.` includes root.
    #[test]
    fn nameserver_policy_wildcard_matches_subdomain_and_root() {
        let entry = PolicyEntry {
            nameservers: vec![],
        };
        let mut pol = NameserverPolicy::new();
        pol.insert_wildcard("+.corp.internal", entry);
        assert!(
            pol.lookup("foo.corp.internal").is_some(),
            "subdomain must match"
        );
        assert!(
            pol.lookup("a.b.corp.internal").is_some(),
            "deep subdomain must match (+. covers any depth)"
        );
        assert!(
            pol.lookup("corp.internal").is_some(),
            "root domain must match (+. includes root)"
        );
        assert!(pol.lookup("other.example").is_none(), "non-match must miss");
    }

    // nameserver-policy same-slot collision: `x` and `+.x` both write the
    // trie's Exact slot for `x`, so the document-LAST key wins the apex —
    // mihomo `node.setData` overwrite parity. Subdomains still resolve via
    // the `+.x` Dot slot regardless of which key came last.
    #[test]
    fn nameserver_policy_same_slot_conflict_last_writer_wins() {
        for exact_first in [true, false] {
            let mut pol = NameserverPolicy::new();
            if exact_first {
                pol.insert_exact("corp.internal".to_string(), policy_entry(1));
                pol.insert_wildcard("+.corp.internal", policy_entry(2));
            } else {
                pol.insert_wildcard("+.corp.internal", policy_entry(2));
                pol.insert_exact("corp.internal".to_string(), policy_entry(1));
            }
            // `nameservers.len()` pins the provenance: the apex hit must be
            // the entry the document-last key carried into the Exact slot.
            let hit = pol.lookup("corp.internal").expect("apex must match");
            let want = if exact_first { 2 } else { 1 };
            assert_eq!(
                hit.nameservers.len(),
                want,
                "the document-last key must win the shared Exact slot (exact_first={exact_first})"
            );
            assert!(
                pol.lookup("x.corp.internal").is_some(),
                "subdomain must still resolve via the +. Dot slot (exact_first={exact_first})"
            );
        }
    }

    // `*.`/`.` keys reach the arm's trie verbatim via insert_wildcard.
    #[test]
    fn nameserver_policy_star_and_dot_wildcards() {
        let mut pol = NameserverPolicy::new();
        pol.insert_wildcard(
            "*.corp.internal",
            PolicyEntry {
                nameservers: vec![],
            },
        );
        pol.insert_wildcard(
            ".eng.internal",
            PolicyEntry {
                nameservers: vec![],
            },
        );
        assert!(pol.lookup("a.corp.internal").is_some());
        assert!(pol.lookup("corp.internal").is_none());
        assert!(pol.lookup("a.b.corp.internal").is_none());
        assert!(pol.lookup("a.eng.internal").is_some());
        assert!(pol.lookup("a.b.eng.internal").is_some());
        assert!(pol.lookup("eng.internal").is_none());

        // `a.corp.internal` (bare) and `*.corp.internal` live on DIFFERENT
        // trie slots, so arm-internal specificity still applies regardless
        // of write order: the leaf exact beats the one-label star.
        for exact_first in [true, false] {
            let mut p = NameserverPolicy::new();
            if exact_first {
                p.insert_exact("a.corp.internal".to_string(), policy_entry(1));
                p.insert_wildcard("*.corp.internal", policy_entry(2));
            } else {
                p.insert_wildcard("*.corp.internal", policy_entry(2));
                p.insert_exact("a.corp.internal".to_string(), policy_entry(1));
            }
            let hit = p.lookup("a.corp.internal").expect("depth-1 hit");
            assert_eq!(
                hit.nameservers.len(),
                1,
                "the exact slot must still beat the *. slot (exact_first={exact_first})"
            );
        }
    }

    #[test]
    fn nameserver_policy_matcher_matches_domain() {
        let entry = PolicyEntry {
            nameservers: vec![],
        };
        let mut pol = NameserverPolicy::new();
        pol.insert_matcher(Arc::new(|domain| domain.ends_with(".cn")), entry);
        assert!(pol.lookup("example.cn").is_some());
        assert!(pol.lookup("example.com").is_none());
    }

    // The policy is an arm list in document order: consecutive domain keys
    // merge into one Domains arm; a matcher key flushes it and starts its
    // own arm (mihomo `makePolicy` parity).
    #[test]
    fn nameserver_policy_arms_follow_document_order() {
        let mut pol = NameserverPolicy::new();
        pol.insert_exact("a.example".to_string(), policy_entry(1));
        pol.insert_wildcard("+.b.example", policy_entry(1));
        pol.insert_matcher(Arc::new(|d: &str| d.ends_with(".cn")), policy_entry(1));
        pol.insert_exact("c.example".to_string(), policy_entry(1));
        assert_eq!(pol.arms.len(), 3);
        assert!(matches!(&pol.arms[0], PolicyArm::Domains(_)));
        assert!(matches!(&pol.arms[1], PolicyArm::Matcher(_)));
        assert!(matches!(&pol.arms[2], PolicyArm::Domains(_)));
        // Arm 0's trie holds BOTH leading domain keys.
        let PolicyArm::Domains(trie) = &pol.arms[0] else {
            panic!("arm 0 must be the domain block");
        };
        assert!(trie.search("a.example").is_some());
        assert!(trie.search("x.b.example").is_some());
        let PolicyArm::Domains(trie) = &pol.arms[2] else {
            panic!("arm 2 must be a fresh domain block");
        };
        assert!(trie.search("c.example").is_some());
        assert!(trie.search("a.example").is_none());
    }

    // A matcher arm written before a domain key shadows it — the arm scan
    // is document order, first match wins. This is the behavior change the
    // arm refactor exists for: the old exact→wildcard→matchers chain could
    // never let a matcher outrank a domain key.
    #[test]
    fn nameserver_policy_matcher_arm_shadows_later_domain_keys() {
        let mut pol = NameserverPolicy::new();
        pol.insert_matcher(
            Arc::new(|d: &str| d.ends_with(".shadow.example")),
            policy_entry(1),
        );
        pol.insert_wildcard("+.shadow.example", policy_entry(2));
        let hit = pol.lookup("x.shadow.example").expect("matcher must hit");
        assert_eq!(
            hit.nameservers.len(),
            1,
            "the earlier matcher arm must shadow the later domain key"
        );

        let mut pol = NameserverPolicy::new();
        pol.insert_wildcard("+.shadow.example", policy_entry(2));
        pol.insert_matcher(
            Arc::new(|d: &str| d.ends_with(".shadow.example")),
            policy_entry(1),
        );
        let hit = pol.lookup("x.shadow.example").expect("wildcard must hit");
        assert_eq!(
            hit.nameservers.len(),
            2,
            "the earlier domain arm must win once order flips"
        );
    }

    // Two matcher arms overlapping one domain: the document-first arm wins.
    #[test]
    fn nameserver_policy_matcher_arms_first_match_wins() {
        let mut pol = NameserverPolicy::new();
        pol.insert_matcher(Arc::new(|d: &str| d == "x.example"), policy_entry(1));
        pol.insert_matcher(Arc::new(|d: &str| d.ends_with(".example")), policy_entry(2));
        let hit = pol.lookup("x.example").expect("both matchers cover it");
        assert_eq!(hit.nameservers.len(), 1, "the first matcher arm must win");
    }

    // Bare keys live in the domain arm's trie now, so a case-variant query
    // case-folds onto the lowercased key — the retired exact `HashMap` did
    // a case-sensitive `get` and missed `CORP.EXAMPLE` (latent bug, fixed
    // by routing bare keys through the trie's CI search).
    #[test]
    fn nameserver_policy_bare_key_lookup_case_folds() {
        let mut pol = NameserverPolicy::new();
        pol.insert_exact("Corp.Example".to_string(), policy_entry(1));
        assert!(pol.lookup("corp.example").is_some());
        assert!(pol.lookup("CORP.EXAMPLE").is_some());
        assert!(pol.lookup("Corp.Example").is_some());
        assert!(pol.lookup("a.corp.example").is_none());
    }

    #[tokio::test]
    async fn nxdomain_is_cached_and_preserves_rcode_on_second_lookup() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_task = Arc::clone(&requests);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok(Ok((len, peer))) =
                    tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                requests_task.fetch_add(1, Ordering::SeqCst);
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.metadata.response_code = ResponseCode::NXDomain;
                response.add_query(query);
                response.add_authority(Record::from_rdata(
                    "example.".parse().unwrap(),
                    60,
                    RData::SOA(SOA::new(
                        "ns.example.".parse().unwrap(),
                        "hostmaster.example.".parse().unwrap(),
                        1,
                        3600,
                        900,
                        1209600,
                        300,
                    )),
                ));
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let resolver = Resolver::new(
            vec![addr],
            Vec::new(),
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            true,
        );

        // The aggregate resolve path runs first. Its NXDOMAIN must populate the
        // shared cache with the real negative kind, not fresh NODATA.
        assert_eq!(resolver.resolve_ips("missing.example").await.unwrap(), None);
        assert!(matches!(
            resolver.lookup_ipv4_result("missing.example").await,
            AddressLookupResult::NxDomain
        ));
        // v6 NXDOMAIN is cached from the parallel A+AAAA query — both
        // families return NXDOMAIN and are cached per-family.
        assert!(matches!(
            resolver.lookup_ipv6_result("missing.example").await,
            AddressLookupResult::NxDomain
        ));
        assert!(matches!(
            resolver.lookup_ipv4_result("missing.example").await,
            AddressLookupResult::NxDomain
        ));
        // Both A and AAAA were queried once (parallel dual-stack path);
        // subsequent lookups are served from cache.
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    /// `EMFILE` on unix, `WSAEMFILE` on Windows — both are in
    /// `is_local_resource_error`'s set. Literal constants keep a libc
    /// dependency out of the test tree.
    #[cfg(unix)]
    const EMFILE: i32 = 24;
    #[cfg(windows)]
    const EMFILE: i32 = 10024;

    /// `Proxy` whose `dial_tcp` fails with a fixed errno-bearing io error —
    /// drives the dns-via-proxy exchange to a local-resource failure without
    /// touching real sockets (#682).
    struct ErrnoProxy {
        health: meow_common::ProxyHealth,
        /// When set, `dial_tcp` parks on this barrier before failing —
        /// lets a test suspend the publisher mid-flight so a second
        /// caller reliably lands on the single-flight subscriber arm.
        gate: Option<Arc<tokio::sync::Barrier>>,
        /// Number of `dial_tcp` calls — a single-flight test asserts it
        /// stays 1 to prove the second caller rode the broadcast.
        dials: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for ErrnoProxy {
        fn name(&self) -> &str {
            "errno"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(gate) = &self.gate {
                gate.wait().await;
            }
            Err(meow_common::MeowError::Io(io::Error::from_raw_os_error(
                EMFILE,
            )))
        }
        async fn dial_udp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            unimplemented!("errno mock has no UDP")
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for ErrnoProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// A resolver whose single upstream is an EMFILE-failing `dns-via-proxy`
    /// client — no real sockets involved, so the test is hermetic.
    /// `gate`/`dials` flow into the mock (see `ErrnoProxy`); the dial
    /// counter is returned so callers can assert flight coalescing.
    fn emfile_resolver_gated(
        gate: Option<Arc<tokio::sync::Barrier>>,
    ) -> (Resolver, Arc<std::sync::atomic::AtomicUsize>) {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        );
        resolver.main = vec![Arc::new(
            DnsClient::udp("203.0.113.53:53".parse().unwrap()).with_proxy(Arc::new(ErrnoProxy {
                health: meow_common::ProxyHealth::new(),
                gate,
                dials: Arc::clone(&dials),
            })),
        )];
        (resolver, dials)
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_tier_budget_ignores_a_fully_proxied_fallback_tier() {
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            false,
        );
        // The valid share is 1.66 s. Counting the proxied fallback would allow only 833 ms.
        resolver.main = vec![Arc::new(DnsClient::timed_a(
            [192, 0, 2, 13].into(),
            Duration::from_millis(950),
        ))];
        resolver.fallback = Some(vec![Arc::new(
            DnsClient::udp("203.0.113.53:53".parse().unwrap()).with_proxy(Arc::new(ErrnoProxy {
                health: meow_common::ProxyHealth::new(),
                gate: None,
                dials: Arc::new(AtomicUsize::new(0)),
            })),
        )]);

        let answer = crate::client::query_deadline_scope(Duration::from_secs(5), async {
            resolver
                .resolve_ips_bootstrap_only("slow-main.test", meow_common::IpVersion::Dual)
                .await
        })
        .await;
        assert_eq!(
            answer,
            Some(vec![IpAddr::from([192, 0, 2, 13])]),
            "a fallback tier with no unproxied upstream must not halve the main tier's budget"
        );
    }

    /// An `exclusive` policy confines a matched query to the entry's pool
    /// on both pipelines — the fallback-filter domain gate, the global
    /// main pool and the fallback pool are all skipped (the empty entry
    /// can never answer, so confinement shows up purely as an absence of
    /// dials). Shared mode still reaches every tier, and a non-matching
    /// host always reaches the main pool.
    #[tokio::test]
    async fn exclusive_policy_confines_address_and_generic_queries() {
        let host = "internal.example";
        let name = Name::from_ascii(host).unwrap();
        for exclusive in [true, false] {
            let (mut resolver, main_dials) = emfile_resolver_gated(None);
            let mut policy = NameserverPolicy::new().with_exclusive(exclusive);
            policy.insert_exact(
                host.into(),
                PolicyEntry {
                    nameservers: vec![],
                },
            );
            resolver.policy = Some(policy);
            resolver
                .pipeline_inner(host, QueryFamilies::IPV4, UpstreamRouting::All)
                .await;
            assert_eq!(main_dials.swap(0, Ordering::SeqCst) == 0, exclusive);
            resolver.forward_generic(host, &name, RecordType::TXT).await;
            assert_eq!(main_dials.swap(0, Ordering::SeqCst) == 0, exclusive);

            let (fallback, fallback_dials) = emfile_resolver_gated(None);
            resolver.fallback = Some(fallback.main);
            let mut domain = DomainTrie::new();
            domain.insert(host, ());
            resolver.fallback_filter = Some(FallbackFilter {
                geoip_enabled: false,
                geoip_code: String::new(),
                ipcidr: vec![],
                domain,
                geoip_reader: None,
            });
            resolver
                .pipeline_inner(host, QueryFamilies::IPV4, UpstreamRouting::All)
                .await;
            assert_eq!(fallback_dials.swap(0, Ordering::SeqCst) == 0, exclusive);
            // The domain gate skips the main pool entirely — either
            // because the query went straight to the fallback (shared)
            // or straight to the policy (exclusive); a regression that
            // lets the main pool run shows up here for either flag.
            assert_eq!(main_dials.swap(0, Ordering::SeqCst), 0);
            resolver.forward_generic(host, &name, RecordType::TXT).await;
            assert_eq!(fallback_dials.swap(0, Ordering::SeqCst) == 0, exclusive);
            assert_eq!(main_dials.swap(0, Ordering::SeqCst), 0);

            resolver
                .pipeline_inner(
                    "unmatched.example",
                    QueryFamilies::IPV4,
                    UpstreamRouting::All,
                )
                .await;
            assert!(main_dials.load(Ordering::SeqCst) > 0);
        }
    }

    /// `exclusive` owns a matched query end-to-end — mihomo `ipExchange`
    /// parity — so the fallback-filter IP gate never sees its answer: a
    /// positive reply is the verdict even when `ipcidr` would reject it.
    /// The shared (non-exclusive) path escalates the same answer to the
    /// fallback pool instead.
    #[tokio::test]
    async fn exclusive_policy_answer_ignores_fallback_ip_gate() {
        let host = "internal.example";
        let policy_ip = Ipv4Addr::new(10, 9, 9, 9);
        let fallback_ip = Ipv4Addr::new(192, 0, 2, 9);
        for exclusive in [true, false] {
            let policy_upstream = one_shot_a_upstream(ResponseCode::NoError, Some(policy_ip)).await;
            let fallback_upstream =
                one_shot_a_upstream(ResponseCode::NoError, Some(fallback_ip)).await;
            let (mut resolver, main_dials) = emfile_resolver_gated(None);
            let mut policy = NameserverPolicy::new().with_exclusive(exclusive);
            policy.insert_exact(
                host.into(),
                PolicyEntry {
                    nameservers: vec![Arc::new(DnsClient::udp(policy_upstream))],
                },
            );
            resolver.policy = Some(policy);
            resolver.fallback = Some(vec![Arc::new(DnsClient::udp(fallback_upstream))]);
            resolver.fallback_filter = Some(FallbackFilter {
                geoip_enabled: false,
                geoip_code: String::new(),
                // The policy answer sits inside the gate — shared mode
                // must discard it, exclusive must not.
                ipcidr: vec!["10.0.0.0/8".parse().unwrap()],
                domain: DomainTrie::new(),
                geoip_reader: None,
            });
            let (set, err) = resolver
                .pipeline_inner(host, QueryFamilies::IPV4, UpstreamRouting::All)
                .await;
            let ips = set
                .unwrap_or_else(|| panic!("a tier must answer the query: {err:?}"))
                .positive_ips();
            let expected = if exclusive { policy_ip } else { fallback_ip };
            assert_eq!(ips, vec![IpAddr::V4(expected)], "exclusive={exclusive}");
            assert_eq!(
                main_dials.swap(0, Ordering::SeqCst),
                0,
                "the global tier must not run for a matched policy host"
            );
        }
    }

    fn emfile_resolver() -> Resolver {
        emfile_resolver_gated(None).0
    }

    /// #682: an upstream failure carrying an OS errno must surface through
    /// `resolve_ips` as `Err` with `raw_os_error` intact — the old `Option`
    /// contract decayed it into "unresolvable", so a local fd exhaustion
    /// was counted against proxy-member health.
    #[tokio::test]
    async fn resolve_ips_surfaces_errno_backed_upstream_failure() {
        let resolver = emfile_resolver();
        let err = resolver
            .resolve_ips("any.example")
            .await
            .expect_err("all-errno-failed upstream must surface Err");
        assert_eq!(err.raw_os_error(), Some(EMFILE));
        assert!(
            meow_common::MeowError::Io(err).is_local_resource_error(),
            "the errno must reach the classifier as local resource pressure"
        );
    }

    /// A second caller riding the same single-flight sees the same
    /// errno-bearing failure — the broadcast must not flatten the
    /// publisher's error into a cache miss. The gate makes the overlap
    /// deterministic: without it `join!` can finish the whole flight
    /// during f1's first poll, and f2 silently becomes a second
    /// publisher — never exercising the subscriber arm (R1 finding).
    #[tokio::test]
    async fn resolve_ips_singleflight_subscriber_sees_errno() {
        let gate = Arc::new(tokio::sync::Barrier::new(3));
        let (resolver, dials) = emfile_resolver_gated(Some(Arc::clone(&gate)));
        let release = async {
            // Both family dials increment before parking on the barrier;
            // once both are in flight the subscriber has joined — open
            // the gate (3rd arrival) so the publisher completes.
            while dials.load(std::sync::atomic::Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
            gate.wait().await;
        };
        let (a, b, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                resolver.resolve_ips("shared.example"),
                resolver.resolve_ips("shared.example"),
                release,
            )
        })
        .await
        .expect("flight must complete — a hang means the gate or subscriber arm regressed");
        for r in [a, b] {
            let err = r.expect_err("both flight participants must see Err");
            assert_eq!(err.raw_os_error(), Some(EMFILE));
        }
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "exactly one flight (two family dials) must have run — \
             a second publisher would double the count"
        );
    }

    /// `resolve_ip` follows the same contract — errno-bearing `Err`, not
    /// a context-less `None`.
    #[tokio::test]
    async fn resolve_ip_surfaces_errno_backed_upstream_failure() {
        let resolver = emfile_resolver();
        let err = resolver
            .resolve_ip("any.example")
            .await
            .expect_err("lookup failure must surface Err");
        assert_eq!(err.raw_os_error(), Some(EMFILE));
    }

    /// A *real* verdict is not swallowed by an observed error: a definitive
    /// negative from a healthy upstream must still return `Ok(None)` even
    /// when a sibling upstream fails with an errno — the name is
    /// unresolvable, not unresolvable-*due-to-local-fd-pressure*.
    #[tokio::test]
    async fn resolve_ips_definitive_negative_beats_sibling_failure() {
        let nxdomain = one_shot_a_upstream(ResponseCode::NXDomain, None).await;
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false, // ipv4-only: the NXDOMAIN covers the whole `want` set
        );
        resolver.main = vec![
            Arc::new(DnsClient::udp(nxdomain)),
            Arc::new(
                DnsClient::udp("203.0.113.53:53".parse().unwrap()).with_proxy(Arc::new(
                    ErrnoProxy {
                        health: meow_common::ProxyHealth::new(),
                        gate: None,
                        dials: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    },
                )),
            ),
        ];
        assert_eq!(resolver.resolve_ips("gone.example").await.unwrap(), None);
    }

    // ─── `?proxy=` DNS-via-proxy — issue #67 phase 2, ADR-0012 ────────

    fn stub_proxy_registry() -> HashMap<SmolStr, Arc<dyn meow_common::Proxy>> {
        let mut registry: HashMap<SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            SmolStr::from("P"),
            Arc::new(ErrnoProxy {
                health: meow_common::ProxyHealth::new(),
                gate: None,
                dials: Arc::new(AtomicUsize::new(0)),
            }),
        );
        registry
    }

    /// A `?proxy=` encrypted *hostname* upstream skips bootstrap
    /// entirely: `.invalid` is unresolvable by definition (RFC 2606), so
    /// a successful build proves the name was left for remote resolution
    /// by the proxy. The client itself must carry the adapter.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn bootstrap_skips_proxied_encrypted_hostname() {
        let registry = stub_proxy_registry();
        let main = vec![
            NameServerEntry::parse("tls://unresolvable.invalid?proxy=P").unwrap(),
            NameServerEntry::parse("8.8.8.8").unwrap(),
        ];
        let resolver = Resolver::new_with_bootstrap_with_proxies(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
            None,
            None,
            &registry,
            false,
        )
        .await
        .expect("proxied hostname upstream must not require bootstrap");
        assert_eq!(resolver.main.len(), 2);
        assert!(resolver.main[0].is_proxied());
        assert!(!resolver.main[1].is_proxied());
    }

    /// `?proxy=` on an IP-literal encrypted upstream wires the adapter
    /// the same way — only the bootstrap path differs (nothing to skip).
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn encrypted_ip_literal_with_query_proxy_is_proxied() {
        let registry = stub_proxy_registry();
        let main = vec![NameServerEntry::parse("tls://8.8.8.8?proxy=P").unwrap()];
        let resolver = Resolver::new_with_bootstrap_with_proxies(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
            None,
            None,
            &registry,
            false,
        )
        .await
        .expect("build must succeed");
        assert!(resolver.main[0].is_proxied());
    }

    /// `default-nameserver` continues to reject *every* proxy spelling —
    /// it is the bootstrap path for the proxy server's own hostname, so
    /// routing it through a proxy would be chicken-and-egg (ADR-0012).
    #[tokio::test]
    async fn default_nameserver_rejects_proxy_tags() {
        let registry = stub_proxy_registry();
        // The `tls://` arm needs `encrypted` to parse at all; the plain
        // `#P` arm exercises the same rejection under every feature set.
        let cases: &[&str] = if cfg!(feature = "encrypted") {
            &["1.1.1.1#P", "tls://1.1.1.1?proxy=P"]
        } else {
            &["1.1.1.1#P"]
        };
        for &entry_str in cases {
            let default_ns = vec![NameServerEntry::parse(entry_str).unwrap()];
            let err = Resolver::new_with_bootstrap_with_proxies(
                vec![],
                vec![],
                default_ns,
                DnsMode::Normal,
                DomainTrie::new(),
                true,
                true,
                None,
                None,
                &registry,
                false,
            )
            .await
            .err()
            .expect("default-nameserver must reject a proxy tag");
            assert!(
                matches!(err, BootstrapError::UnknownProxy { .. }),
                "{entry_str}: expected UnknownProxy, got {err:?}"
            );
            assert!(
                err.to_string().contains("#PROXY or ?proxy="),
                "{entry_str}: error must name both spellings: {err}"
            );
        }
    }

    /// An unknown `?proxy=` name is `UnknownProxy` exactly like an
    /// unknown `#PROXY` name — all four DNS layers share that contract.
    /// (Encrypted arm; the plain `#NoSuch` arm is exercised by the
    /// default_nameserver and config-layer tests as well.)
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn unknown_query_proxy_is_hard_error() {
        let registry = stub_proxy_registry();
        let main = vec![NameServerEntry::parse("tls://8.8.8.8?proxy=NoSuchProxy").unwrap()];
        let err = Resolver::new_with_bootstrap_with_proxies(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
            None,
            None,
            &registry,
            false,
        )
        .await
        .err()
        .expect("unknown ?proxy= name must fail");
        assert!(matches!(err, BootstrapError::UnknownProxy { .. }));
        assert!(err.to_string().contains("NoSuchProxy"));
    }

    /// Offline validation (`-t`) builds fine on a proxied hostname
    /// upstream — nothing to bootstrap *or* defer.
    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn offline_validation_accepts_proxied_hostname() {
        let registry = stub_proxy_registry();
        let main =
            vec![NameServerEntry::parse("https://unresolvable.invalid/dns-query?proxy=P").unwrap()];
        Resolver::new_with_bootstrap_with_proxies(
            main,
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
            None,
            None,
            &registry,
            true,
        )
        .await
        .expect("skip_bootstrap build must succeed for proxied hostname");
    }

    /// The DNS-via-proxy fence keeps hosts answers authoritative and skips
    /// the proxied client when a miss falls through to the system resolver.
    #[tokio::test]
    async fn resolve_ips_inside_dns_via_proxy_dial_answers_locally() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        let pinned = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        hosts.insert("node.test", vec![pinned].into());
        let mut resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, false);
        let dials = Arc::new(AtomicUsize::new(0));
        resolver.main = vec![Arc::new(
            DnsClient::udp("203.0.113.53:53".parse().unwrap()).with_proxy(Arc::new(ErrnoProxy {
                health: meow_common::ProxyHealth::new(),
                gate: None,
                dials: Arc::clone(&dials),
            })),
        )];

        let scoped = meow_common::socket_protect::dns_via_proxy_dial_scope(async {
            // A hosts hit answers without touching upstreams…
            assert_eq!(
                resolver.resolve_ips("node.test").await.unwrap(),
                Some(vec![pinned])
            );
            // …and a miss goes to the system resolver, completing in
            // bounded time — `.invalid` NXDOMAINs (an `Err`) or answers
            // empty, but never fabricates an address list.
            let miss = tokio::time::timeout(
                Duration::from_secs(15),
                resolver.resolve_ips("unresolvable.invalid"),
            )
            .await
            .expect("fenced miss must complete, not deadlock");
            assert!(
                matches!(miss, Ok(None) | Err(_)),
                "fenced miss must surface the system resolver's verdict \
                 (empty answer or lookup failure), got {miss:?}"
            );
        });
        tokio::time::timeout(Duration::from_secs(20), scoped)
            .await
            .expect("fenced resolve_ips must not stall");
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "fenced lookups must never reach proxy.dial_tcp"
        );
    }

    #[tokio::test]
    async fn cold_proxy_bootstrap_uses_unproxied_nameserver() {
        use meow_common::HostResolver;
        use tokio::sync::mpsc;

        struct HostnameProxy {
            resolver: std::sync::Weak<Resolver>,
            bootstrap: mpsc::Sender<io::Result<Vec<IpAddr>>>,
            health: meow_common::ProxyHealth,
            dials: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl meow_common::ProxyAdapter for HostnameProxy {
            fn name(&self) -> &str {
                "test-proxy"
            }
            fn adapter_type(&self) -> meow_common::AdapterType {
                meow_common::AdapterType::Socks5
            }
            fn addr(&self) -> &str {
                "localhost"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(
                &self,
                _metadata: &meow_common::Metadata,
            ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
                assert_eq!(
                    self.dials.fetch_add(1, Ordering::SeqCst),
                    0,
                    "recursive proxy dial"
                );
                let hook = crate::ResolverHostHook::new(self.resolver.upgrade().unwrap());
                self.bootstrap
                    .send(hook.resolve_all(self.addr()).await)
                    .await
                    .unwrap();
                // Keep the outer query in flight while the test checks the
                // bootstrap result and the shared cache.
                std::future::pending().await
            }
            async fn dial_udp(
                &self,
                _metadata: &meow_common::Metadata,
            ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
                unreachable!("the fixture uses a TCP nameserver")
            }
            fn health(&self) -> &meow_common::ProxyHealth {
                &self.health
            }
        }

        impl meow_common::Proxy for HostnameProxy {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
                Vec::new()
            }
        }

        // Unlike the system's loopback answer for localhost, the mock DNS
        // answer is a documentation address. No dial uses that address.
        let expected = Ipv4Addr::new(192, 0, 2, 17);
        let direct = one_shot_a_upstream(ResponseCode::NoError, Some(expected)).await;
        let (bootstrap, mut result) = mpsc::channel(1);
        let resolver = Arc::new_cyclic(|resolver| {
            let proxy = Arc::new(HostnameProxy {
                resolver: std::sync::Weak::clone(resolver),
                bootstrap,
                health: meow_common::ProxyHealth::new(),
                dials: AtomicUsize::new(0),
            });
            let mut dns = Resolver::new(
                vec![],
                vec![direct],
                DnsMode::Normal,
                DomainTrie::new(),
                true,
                false,
            );
            dns.main
                .push(Arc::new(DnsClient::tcp(direct).with_proxy(proxy)));
            dns
        });

        // The outer A lookup and the proxy-server lookup have the same
        // name, so joining the outer query's flight would deadlock the dial.
        let ips = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                ips = result.recv() => ips.unwrap().unwrap(),
                outer = resolver.resolve_ips("localhost") => panic!("outer lookup finished: {outer:?}"),
            }
        })
        .await
        .expect("bootstrap lookup must complete while the outer query is in flight");
        assert_eq!(ips, vec![IpAddr::V4(expected)]);
        assert!(resolver.cache.get_lookup("localhost").is_none());
    }

    #[tokio::test]
    async fn bootstrap_socket_uses_global_only_scope_before_pool_reuse() {
        let factory = Arc::new(DialerOptsCaptureFactory::default());
        if crate::set_socket_factory(Arc::clone(&factory) as Arc<dyn crate::SocketFactory>).is_err()
        {
            panic!("test socket factory already installed");
        }

        let answer = Ipv4Addr::new(192, 0, 2, 99);
        let accepted = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let upstream =
            answering_tcp_a_upstream(answer, Arc::clone(&accepted), Arc::clone(&queries)).await;
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        resolver.main = vec![Arc::new(DnsClient::tcp(upstream))];

        let node = meow_common::DialerOpts {
            routing_mark: Some(77),
            interface_name: Some(Arc::from("node0")),
            tfo: true,
            ..Default::default()
        };
        let host = "bootstrap-scope.test";
        let bootstrap =
            meow_common::socket_protect::dns_via_proxy_dial_scope(resolver.resolve_ips(host));
        let got = CAPTURE_DIALER_OPTS
            .scope((), meow_common::dialer_opts_scope(node, bootstrap))
            .await
            .unwrap();
        assert_eq!(got, Some(vec![IpAddr::V4(answer)]));
        assert_eq!(queries.load(Ordering::SeqCst), 1);

        // The bootstrap answer is intentionally uncached, so the ordinary
        // lookup queries again — over the pooled connection created above.
        let got = resolver.resolve_ips(host).await.unwrap();
        assert_eq!(got, Some(vec![IpAddr::V4(answer)]));
        assert_eq!(queries.load(Ordering::SeqCst), 2);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "the second lookup must reuse the pooled bootstrap connection"
        );

        let seen = factory.seen.lock();
        let opts = seen.first().expect("the upstream socket was created");
        assert_eq!(opts.routing_mark, None);
        assert!(opts.interface_name.is_none());
        assert!(!opts.tfo);
    }

    #[tokio::test(start_paused = true)]
    async fn public_query_wrapper_bounds_automatic_proxy_bootstrap() {
        use meow_common::HostResolver;
        use tokio::sync::mpsc;

        struct HostnameProxy {
            resolver: std::sync::Weak<Resolver>,
            elapsed: mpsc::Sender<Duration>,
            health: meow_common::ProxyHealth,
        }
        #[async_trait::async_trait]
        impl meow_common::ProxyAdapter for HostnameProxy {
            fn name(&self) -> &str {
                "test-proxy"
            }
            fn adapter_type(&self) -> meow_common::AdapterType {
                meow_common::AdapterType::Socks5
            }
            fn addr(&self) -> &str {
                "localhost"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(
                &self,
                _: &meow_common::Metadata,
            ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
                let started = tokio::time::Instant::now();
                let hook = crate::ResolverHostHook::new(self.resolver.upgrade().unwrap());
                let _ = hook.resolve_all(self.addr()).await;
                self.elapsed.send(started.elapsed()).await.unwrap();
                std::future::pending().await
            }
            async fn dial_udp(
                &self,
                _: &meow_common::Metadata,
            ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
                unreachable!()
            }
            fn health(&self) -> &meow_common::ProxyHealth {
                &self.health
            }
        }
        impl meow_common::Proxy for HostnameProxy {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
                Vec::new()
            }
        }

        async fn measure(ipv6: bool) -> Duration {
            let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let blackhole_addr = blackhole.local_addr().unwrap();
            let (elapsed, mut rx) = mpsc::channel(1);
            let resolver = Arc::new_cyclic(|resolver| {
                let proxy = Arc::new(HostnameProxy {
                    resolver: std::sync::Weak::clone(resolver),
                    elapsed,
                    health: meow_common::ProxyHealth::new(),
                });
                let mut dns = Resolver::new(
                    vec![],
                    vec![],
                    DnsMode::Normal,
                    DomainTrie::new(),
                    true,
                    ipv6,
                );
                dns.main = vec![
                    Arc::new(
                        DnsClient::tcp(blackhole_addr)
                            .with_timeout(Duration::from_millis(900))
                            .with_proxy(proxy),
                    ),
                    Arc::new(
                        DnsClient::udp(blackhole_addr).with_timeout(Duration::from_millis(900)),
                    ),
                ];
                dns
            });

            tokio::select! {
                elapsed = rx.recv() => elapsed.unwrap(),
                outer = resolver.resolve_ips("localhost") => panic!("outer lookup finished before bootstrap reported: {outer:?}"),
            }
        }

        // The A-only path installs the deadline through `query_name`; the
        // dual-family path installs it through `lookup_ip_with_ipv6`.
        assert_eq!(measure(false).await, Duration::from_millis(300));
        assert_eq!(measure(true).await, Duration::from_millis(300));
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_budget_uses_the_earlier_dial_deadline() {
        meow_common::dial::with_dial_timeout("dial", async {
            tokio::time::advance(Duration::from_secs(4)).await;
            crate::client::query_deadline_scope(Duration::from_secs(5), async {
                assert_eq!(bootstrap_tier_budget(), Duration::from_secs(1) / 3);
            })
            .await;
            Ok::<(), meow_common::MeowError>(())
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn expired_query_deadline_leaves_no_bootstrap_budget() {
        crate::client::query_deadline_scope(Duration::from_secs(1), async {
            tokio::time::advance(Duration::from_secs(2)).await;
            assert_eq!(bootstrap_tier_budget(), Duration::ZERO);
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_budget_leaves_room_for_system_fallback() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        );
        resolver.main = vec![Arc::new(
            DnsClient::udp(blackhole_addr).with_timeout(DEFAULT_QUERY_TIMEOUT),
        )];

        let outer = Duration::from_millis(900);
        let started = tokio::time::Instant::now();
        let got = crate::client::query_deadline_scope(
            outer,
            meow_common::socket_protect::dns_via_proxy_dial_scope(
                resolver.resolve_ips("localhost"),
            ),
        )
        .await
        .expect("system fallback must resolve localhost")
        .expect("localhost must have an enabled address");
        let elapsed = started.elapsed();

        assert!(
            elapsed >= outer / 3,
            "the silent upstream must consume its bootstrap budget: {elapsed:?}"
        );
        assert!(
            elapsed < outer,
            "bootstrap must stop before the enclosing query deadline: {elapsed:?}"
        );
        assert!(got.iter().all(IpAddr::is_loopback), "{got:?}");
        let mut buf = [0u8; 512];
        assert!(
            blackhole.try_recv_from(&mut buf).is_ok(),
            "the bootstrap tier must actually have queried the silent upstream"
        );
    }

    /// A proxy-server lookup (`dns.proxy-server-nameserver`, the
    /// `HostResolver` hook path) must reach the configured upstream even
    /// inside a DNS-via-proxy dial: falling back to system DNS there bypasses
    /// the key and, on a VPN-captured device, re-opens the bootstrap loop.
    /// The exempt entry point runs the real pipeline (and therefore dials the
    /// upstream); the plain one skips the proxied upstream.
    #[tokio::test]
    async fn proxy_server_lookup_bypasses_the_dns_via_proxy_fence() {
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        let dials = Arc::new(AtomicUsize::new(0));
        resolver.main = vec![Arc::new(
            DnsClient::udp("203.0.113.53:53".parse().unwrap()).with_proxy(Arc::new(ErrnoProxy {
                health: meow_common::ProxyHealth::new(),
                gate: None,
                dials: Arc::clone(&dials),
            })),
        )];

        let scoped = meow_common::socket_protect::dns_via_proxy_dial_scope(async {
            // The fenced path skips the proxy client.
            let _ = tokio::time::timeout(
                Duration::from_secs(15),
                resolver.resolve_ips("proxy-node.invalid"),
            )
            .await
            .expect("fenced lookup must complete");
            assert_eq!(
                dials.load(Ordering::SeqCst),
                0,
                "the plain path must stay fenced"
            );

            // Proxy-server resolve: exempt once, so the pipeline runs and
            // dials the upstream (the stub proxy fails the dial).
            let result = tokio::time::timeout(
                Duration::from_secs(15),
                resolver.resolve_ips_for_proxy_server("proxy-node.invalid"),
            )
            .await
            .expect("exempt lookup must complete");
            assert!(result.is_err(), "the stub proxy fails the dial: {result:?}");
        });
        tokio::time::timeout(Duration::from_secs(20), scoped)
            .await
            .expect("fenced proxy-server lookup must not stall");
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "the proxy-server path must reach the upstream exactly once"
        );
    }

    /// The fence's system-resolver fallback applies the same `ipv6`
    /// family gate as every other `resolve_ips` exit: under
    /// `ipv6: false` a system-supplied AAAA must not reach the adapter's
    /// dial set. The expected set is calibrated against the host's own
    /// `lookup_host` answer for `localhost`, so the assertion holds
    /// whether the system maps it v4-only or dual-stack — any v6 the
    /// system returns must be filtered out, byte for byte.
    #[tokio::test]
    async fn resolve_ips_inside_dns_via_proxy_dial_system_fallback_filters_ipv6() {
        let resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false, // ipv6 disabled — AAAA must be filtered out of the answer
        );
        let mut raw: Vec<IpAddr> = tokio::net::lookup_host(("localhost", 0u16))
            .await
            .expect("localhost must resolve via the system resolver")
            .map(|addr| addr.ip())
            .collect();
        raw.sort();
        raw.dedup();
        let expected: Vec<IpAddr> = raw.into_iter().filter(IpAddr::is_ipv4).collect();

        let scoped = meow_common::socket_protect::dns_via_proxy_dial_scope(
            resolver.resolve_ips("localhost"),
        );
        let got = tokio::time::timeout(Duration::from_secs(15), scoped)
            .await
            .expect("fenced localhost lookup must not stall")
            .expect("localhost lookup must not error");
        assert_eq!(
            got,
            (!expected.is_empty()).then_some(expected),
            "fenced fallback must return exactly the enabled-family subset \
             of the system answer (v6 leaked if this differs)"
        );
    }

    /// The primary hook strips node socket options before invoking the
    /// resolver. Its exact family still travels as resolution metadata, so a
    /// bootstrap upstream's wrong-family-only positive is a miss and the
    /// fenced lookup falls through to the system resolver instead of dialing
    /// the node on an unusable address.
    #[tokio::test]
    async fn fenced_bootstrap_uses_hook_family_metadata_when_dial_opts_are_global() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = upstream.recv_from(&mut buf).await {
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                if query.query_type == RecordType::AAAA {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                    ));
                }
                upstream
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let resolver = Resolver::new(
            vec![upstream_addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        );

        let scoped = meow_common::socket_protect::resolution_family_scope(
            meow_common::IpVersion::Ipv4,
            meow_common::socket_protect::dns_via_proxy_dial_scope(
                resolver.resolve_ips("localhost"),
            ),
        );
        let got = tokio::time::timeout(Duration::from_secs(15), scoped)
            .await
            .expect("fenced localhost lookup must not stall")
            .expect("localhost lookup must not error")
            .expect("system fallback must answer localhost");
        assert!(
            got.iter().any(IpAddr::is_ipv4),
            "the ipv4 metadata must make the AAAA-only bootstrap positive a miss; got {got:?}"
        );
    }
}

#[cfg(all(test, feature = "encrypted"))]
mod bootstrap_transport_tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use std::net::Ipv6Addr;
    use tokio::io::AsyncReadExt;

    async fn assert_tls_bootstrap(scheme: &str, suffix: &str) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let resolve = Resolver::new_with_bootstrap(
            vec![NameServerUrl::parse("tls://bootstrap-target.invalid").unwrap()],
            vec![],
            vec![NameServerUrl::parse(&format!("{scheme}://127.0.0.1:{port}{suffix}")).unwrap()],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
            None,
            None,
        );
        let observe = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut prefix = [0; 3];
            socket.read_exact(&mut prefix).await.unwrap();
            assert_eq!(
                &prefix[..2],
                &[0x16, 0x03],
                "expected a TLS handshake record"
            );
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => panic!("configured encrypted bootstrap port was never contacted"),
            _ = observe => {},
            result = resolve => panic!(
                "bootstrap completed before TLS transport was observed: {:?}",
                result.map(|_| ())
            ),
        }
    }

    #[tokio::test]
    async fn dot_bootstrap_preserves_transport_and_port() {
        assert_tls_bootstrap("tls", "#bootstrap.test").await;
    }

    #[tokio::test]
    async fn doh_bootstrap_preserves_transport_and_port() {
        assert_tls_bootstrap("https", "/dns-query#bootstrap.test").await;
    }
    #[tokio::test]
    async fn bootstrap_exact_ipv4_treats_an_aaaa_only_answer_as_a_miss() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                if query.query_type == RecordType::AAAA {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                    ));
                }
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let resolver = Resolver::new(
            vec![addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );

        assert_eq!(
            resolver
                .resolve_ips_bootstrap_only("v6only.test", meow_common::IpVersion::Ipv4)
                .await,
            None,
            "a wrong-family-only positive must be a bootstrap miss for a hard ipv4 node"
        );
        assert_eq!(
            resolver
                .resolve_ips_bootstrap_only("v6only.test", meow_common::IpVersion::Dual)
                .await,
            Some(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_silent_main_tier_still_reaches_the_fallback_tier() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let fallback = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = fallback.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let query = request.queries[0].clone();
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.add_query(query.clone());
                if query.query_type == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        query.name,
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, 9))),
                    ));
                }
                fallback
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let resolver = Resolver::new(
            vec![silent_addr],
            vec![fallback_addr],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );

        let answer = crate::client::query_deadline_scope(Duration::from_millis(900), async {
            resolver
                .resolve_ips_bootstrap_only("fallback.test", meow_common::IpVersion::Dual)
                .await
        })
        .await;
        assert_eq!(answer, Some(vec![IpAddr::from([192, 0, 2, 9])]));
        drop(silent);
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_tier_deadline_returns_a_completed_family_answer() {
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        );
        resolver.main = vec![Arc::new(DnsClient::timed_a(
            [192, 0, 2, 11].into(),
            Duration::ZERO,
        ))];

        let answer = crate::client::query_deadline_scope(Duration::from_millis(900), async {
            resolver
                .resolve_ips_bootstrap_only("partial.test", meow_common::IpVersion::Dual)
                .await
        })
        .await;
        assert_eq!(
            answer,
            Some(vec![IpAddr::from([192, 0, 2, 11])]),
            "the tier boundary must harvest the completed A answer instead of \
             dropping the whole dual-family lookup when AAAA is silent"
        );
    }

    /// Issue #1077: a wrong-family-only cache hit (v4 cached, v6 uncached)
    /// must fall through to the unproxied bootstrap tiers for an exact-family
    /// `ip-version: ipv6` dial instead of short-circuiting to `None`, while a
    /// definitively negative cached v6 family must not re-query upstream.
    #[tokio::test]
    async fn resolve_ips_bootstrap_only_handles_wrong_family_and_negative_cache() {
        use hickory_proto::op::{MessageType, ResponseCode};
        use hickory_proto::rr::rdata::AAAA;
        use hickory_proto::rr::RData;

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let queries_bg = Arc::clone(&queries);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                queries_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let mut resp =
                    Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.add_query(q.clone());
                if q.query_type == RecordType::AAAA {
                    resp.add_answer(Record::from_rdata(
                        q.name,
                        60,
                        RData::AAAA(AAAA("2001:db8::42".parse().unwrap())),
                    ));
                } else {
                    resp.metadata.response_code = ResponseCode::NoError;
                }
                let _ = upstream.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let resolver = Resolver::new(
            vec![upstream_addr],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        );

        // Case 1: v4 cached, v6 uncached -> must query unproxied tier for AAAA.
        resolver.cache.merge_family(
            "dual.test",
            QueryFamilies::IPV4,
            &[IpAddr::from([192, 0, 2, 1])],
            Duration::from_secs(60),
            None,
            FamilyNeg::None,
        );
        let ips = resolver
            .resolve_ips_bootstrap_only("dual.test", meow_common::IpVersion::Ipv6)
            .await;
        assert_eq!(
            ips,
            Some(vec!["2001:db8::42".parse::<IpAddr>().unwrap()]),
            "wrong-family-only cache hit must fall through to unproxied bootstrap tiers"
        );
        assert_eq!(queries.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Case 2: v4 cached + v6 definitively negative (NODATA) -> must NOT re-query.
        resolver.cache.merge_family(
            "v4only.test",
            QueryFamilies::IPV4,
            &[IpAddr::from([192, 0, 2, 2])],
            Duration::from_secs(60),
            None,
            FamilyNeg::None,
        );
        resolver.cache.merge_family(
            "v4only.test",
            QueryFamilies::IPV6,
            &[],
            Duration::from_secs(60),
            None,
            FamilyNeg::NoData,
        );
        let neg = resolver
            .resolve_ips_bootstrap_only("v4only.test", meow_common::IpVersion::Ipv6)
            .await;
        assert_eq!(neg, None);
        assert_eq!(
            queries.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a definitively negative cached family must not re-query bootstrap tiers"
        );

        server.abort();
    }

    #[tokio::test]
    async fn query_pool_generic_two_ns_returns_immediately_when_first_succeeds() {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use std::str::FromStr;

        // Fast UDP server answers immediately; silent UDP server never replies.
        let fast = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast.local_addr().unwrap();
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let fast_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = fast.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                for q in &req.queries {
                    resp.add_query(q.clone());
                }
                let _ = fast.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let clients = vec![
            Arc::new(DnsClient::udp(fast_addr).with_timeout(Duration::from_secs(5))),
            Arc::new(DnsClient::udp(silent_addr).with_timeout(Duration::from_secs(5))),
        ];
        let name = Name::from_str("example.com.").unwrap();
        // With the old eager `r.ok().or((&mut f2).await.ok())`, this stalled
        // for the full 5s timeout of `silent_addr`.
        let ans = tokio::time::timeout(
            Duration::from_millis(500),
            query_pool_generic(&clients, &name, RecordType::HTTPS),
        )
        .await
        .expect("query_pool_generic must not await slow 2nd NS after 1st succeeds");
        assert!(ans.is_some());
        fast_task.abort();
        drop(silent);
    }

    #[test]
    fn os_name_not_found_preserves_errno_and_local_resource_errors() {
        assert!(is_os_name_not_found(&io::Error::other(
            "failed to lookup address information"
        )));
        assert!(!is_os_name_not_found(&io::Error::new(
            io::ErrorKind::OutOfMemory,
            "oom"
        )));
        assert!(!is_os_name_not_found(&io::Error::new(
            io::ErrorKind::NotConnected,
            "ohos bootstrap missing"
        )));
        assert!(!is_os_name_not_found(&io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported"
        )));
        assert!(!is_os_name_not_found(&meow_common::local_resource_limit(
            "pool full"
        )));
        #[cfg(unix)]
        assert!(!is_os_name_not_found(&io::Error::from_raw_os_error(
            libc::EMFILE
        )));
        #[cfg(windows)]
        {
            assert!(is_os_name_not_found(&io::Error::from_raw_os_error(11001)));
            assert!(!is_os_name_not_found(&io::Error::from_raw_os_error(10024)));
        }
    }

    #[tokio::test]
    async fn new_system_resolves_localhost_and_honors_hosts_alias_and_family_policy() {
        let _lock = crate::system::HOST_TEST.lock().await;
        let _restore = crate::system::RestoreHostServers;
        crate::update_system_nameservers(None);

        let pinned_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let corp_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let mut hosts = DomainTrie::new();
        hosts.insert("pinned.test", HostEntry::Addresses(vec![pinned_v4]));
        hosts.insert("+.corp.test", HostEntry::Addresses(vec![corp_v4]));
        hosts.insert("alias.test", HostEntry::Alias("localhost".into()));
        hosts.insert(
            "localhost",
            HostEntry::Addresses(vec!["2001:db8::1".parse().unwrap()]),
        );
        let hosts = Arc::new(hosts);

        let v4_only = Resolver::new_system(Arc::clone(&hosts), true, false);
        assert_eq!(
            v4_only.resolve_ips("pinned.test").await.unwrap(),
            Some(vec![pinned_v4])
        );
        assert_eq!(
            v4_only.resolve_ips("api.corp.test").await.unwrap(),
            Some(vec![corp_v4])
        );
        let alias_ips = v4_only
            .resolve_ips("alias.test")
            .await
            .unwrap()
            .expect("alias to localhost must resolve via OS");
        assert!(alias_ips.iter().all(|ip| ip.is_ipv4() && ip.is_loopback()));

        // Disabled-family hosts entry (`localhost -> 2001:db8::1` with `ipv6: false`)
        // must fall through to OS resolution rather than returning `None`.
        let fallthrough = v4_only
            .resolve_ips("localhost")
            .await
            .unwrap()
            .expect("disabled-family hosts entry must fall through to OS");
        assert!(fallthrough
            .iter()
            .all(|ip| ip.is_ipv4() && ip.is_loopback()));

        // Filtered-out IPv6 result under `ipv6: false` yields `Ok(None)`.
        assert_eq!(v4_only.resolve_ips("[::1]").await.unwrap(), None);

        let dual = Resolver::new_system(Arc::clone(&hosts), true, true);
        assert_eq!(
            dual.resolve_ips("localhost").await.unwrap(),
            Some(vec!["2001:db8::1".parse().unwrap()])
        );

        let no_hosts = Resolver::new_system(hosts, false, false);
        let os_localhost = no_hosts
            .resolve_ips("localhost")
            .await
            .unwrap()
            .expect("use_hosts: false must bypass hosts trie and query OS");
        assert!(os_localhost
            .iter()
            .all(|ip| ip.is_ipv4() && ip.is_loopback()));
    }

    #[tokio::test]
    async fn protected_system_dns_uses_platform_servers_and_skips_custom_main() {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::{A, TXT};
        use hickory_proto::rr::{RData, Record};
        use std::str::FromStr;

        let _lock = crate::system::HOST_TEST.lock().await;
        let _restore = crate::system::RestoreHostServers;

        let system_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let system_addr = system_sock.local_addr().unwrap();
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        let expected_v4 = Ipv4Addr::new(198, 51, 100, 42);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = system_sock.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.add_query(q.clone());
                if q.name.to_ascii() == "nx.internal.test." {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                } else {
                    resp.metadata.response_code = ResponseCode::NoError;
                    match q.query_type {
                        RecordType::A => {
                            resp.add_answer(Record::from_rdata(
                                q.name,
                                60,
                                RData::A(A(expected_v4)),
                            ));
                        }
                        RecordType::TXT => {
                            resp.add_answer(Record::from_rdata(
                                q.name,
                                60,
                                RData::TXT(TXT::new(vec!["ok".to_string()])),
                            ));
                        }
                        _ => {}
                    }
                }
                let _ = system_sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        crate::update_system_nameservers(Some(vec![system_addr]));

        let empty_hosts = Arc::new(DomainTrie::new());
        let sys_resolver = Resolver::new_system(Arc::clone(&empty_hosts), true, false);
        assert_eq!(
            sys_resolver.resolve_ips("app.internal.test").await.unwrap(),
            Some(vec![IpAddr::V4(expected_v4)])
        );
        assert_eq!(
            sys_resolver.lookup_ipv4("wire.internal.test").await,
            Some(IpAddr::V4(expected_v4))
        );
        let txt = sys_resolver
            .forward_generic(
                "txt.internal.test",
                &Name::from_str("txt.internal.test.").unwrap(),
                RecordType::TXT,
            )
            .await
            .expect("generic query must forward to platform nameserver");
        assert_eq!(txt.answers.len(), 1);
        assert_eq!(
            sys_resolver.resolve_ips("nx.internal.test").await.unwrap(),
            None
        );

        let custom = Resolver::new(
            vec![blackhole_addr],
            vec![],
            DnsMode::Normal,
            empty_hosts,
            true,
            false,
        );
        assert_eq!(
            custom
                .resolve_ips_system("slot.internal.test")
                .await
                .unwrap(),
            Some(vec![IpAddr::V4(expected_v4)])
        );
        assert_eq!(
            custom.resolve_ips_system("nx.internal.test").await.unwrap(),
            None
        );
        let mut probe = [0u8; 64];
        assert!(
            blackhole.try_recv_from(&mut probe).is_err(),
            "resolve_ips_system must never contact custom self.main"
        );

        server_task.abort();
    }

    #[cfg(feature = "tailscale")]
    #[tokio::test]
    async fn tailscale_client_and_fakeip_bypass_work_in_memory() {
        use hickory_proto::op::{Message, MessageType, OpCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};
        use hickory_proto::serialize::binary::{BinDecodable as _, BinEncodable as _};
        use meow_common::{
            TailnetRouteHandle, TailnetRouteSnapshot, TailscaleControlHandle,
            TailscaleInboundBridge, TailscaleLoginResponse, TailscaleNodeDetail,
            TailscaleNodeSummary, TailscalePingResult, TailscaleRegistry,
        };
        use smol_str::SmolStr;

        struct MockTsHandle {
            route: TailnetRouteHandle,
        }

        #[async_trait::async_trait]
        impl TailscaleControlHandle for MockTsHandle {
            fn name(&self) -> &str {
                "ts-unit"
            }
            fn identity_fingerprint(&self) -> [u8; 32] {
                [0x42; 32]
            }
            fn route_handle(&self) -> TailnetRouteHandle {
                self.route.clone()
            }
            fn summary(&self) -> TailscaleNodeSummary {
                TailscaleNodeSummary {
                    name: "ts-unit".into(),
                    backend_state: "Running".into(),
                    tailnet_ips: vec!["100.64.0.1".parse().unwrap()],
                    magic_dns_suffix: Some("tailnet.example".into()),
                    home_derp: Some(1),
                    auth_url: None,
                    exit_node: None,
                    online_peers: 1,
                    total_peers: 1,
                }
            }
            fn detail(&self) -> TailscaleNodeDetail {
                TailscaleNodeDetail {
                    name: "ts-unit".into(),
                    backend_state: "Running".into(),
                    control_url: String::new(),
                    hostname: "meow-unit".into(),
                    tailnet_ips: vec!["100.64.0.1".parse().unwrap()],
                    magic_dns_suffix: Some("tailnet.example".into()),
                    key_expiry: None,
                    auth_url: None,
                    home_derp: Some(1),
                    derp_rtt_ms: std::collections::BTreeMap::new(),
                    exit_node: None,
                    accept_routes: true,
                    inbound_enabled: false,
                    last_error: None,
                    peers: Vec::new(),
                }
            }
            fn attach_inbound(&self) -> Option<TailscaleInboundBridge> {
                None
            }
            async fn query_dns(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
                let req = Message::from_bytes(wire_query).map_err(|e| e.to_string())?;
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                for q in &req.queries {
                    resp.add_query(q.clone());
                    if q.query_type == hickory_proto::rr::RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(100, 64, 0, 42))),
                        ));
                    }
                }
                resp.to_bytes().map_err(|e| e.to_string())
            }
            async fn resolve_host(&self, _host: &str, _ipv6: bool) -> Result<Vec<IpAddr>, String> {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))])
            }
            async fn login(&self) -> Result<TailscaleLoginResponse, String> {
                Err("unused".into())
            }
            async fn logout(&self) -> Result<TailscaleLoginResponse, String> {
                Err("unused".into())
            }
            async fn set_exit_node(
                &self,
                _exit_node: &str,
            ) -> Result<TailscaleNodeSummary, String> {
                Err("unused".into())
            }
            async fn ping(&self, _target: &str) -> Result<TailscalePingResult, String> {
                Err("unused".into())
            }
            async fn shutdown(&self) {}
        }

        let reg = TailscaleRegistry::new();
        let route = reg.route_handle_for("ts-unit");
        let mut exact = std::collections::HashSet::new();
        exact.insert(SmolStr::new("nas"));
        route.store(TailnetRouteSnapshot {
            ready: true,
            magic_dns: true,
            self_ips: vec!["100.64.0.1".parse().unwrap()],
            routed_nets: vec!["100.64.0.42/32".parse().unwrap()],
            exact_domains: exact,
            domain_suffixes: vec![
                SmolStr::new("tailnet.example"),
                SmolStr::new("corp.example"),
            ],
        });
        reg.upsert(Arc::new(MockTsHandle { route }));

        let ts_client = Arc::new(DnsClient::tailscale("ts-unit", Arc::clone(&reg)));
        let pool_v4 = Arc::new(
            crate::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(crate::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let mut resolver = Resolver::from_clients(vec![ts_client], false);
        resolver.mode = DnsMode::FakeIp;
        resolver.set_fakeip_v4(pool_v4);
        resolver.set_fakeip_ttl(Duration::from_secs(1));
        resolver.set_tailscale_registry(Arc::clone(&reg));

        // MagicDNS and Split-DNS suffixes bypass FakeIP and resolve real tailnet IPs!
        let magic_ips = resolver
            .resolve_ips("nas.tailnet.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(magic_ips, vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))]);

        let short_ips = resolver.resolve_ips("nas").await.unwrap().unwrap();
        assert_eq!(short_ips, vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))]);

        let split_ips = resolver
            .resolve_ips("db.corp.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(split_ips, vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))]);

        // MagicDNS and Split-DNS suffixes bypass FakeIP synthesis (`fake_ip_active_for` == false),
        // while non-tailnet domains synthesize a 198.18.x.y FakeIP via `lookup_ipv4`.
        assert!(!resolver.fake_ip_active_for("nas.tailnet.example"));
        assert!(!resolver.fake_ip_active_for("nas"));
        assert!(!resolver.fake_ip_active_for("db.corp.example"));
        assert!(resolver.fake_ip_active_for("public.example"));

        let magic_ip = resolver.lookup_ipv4("nas.tailnet.example").await.unwrap();
        assert_eq!(magic_ip, IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42)));

        let public_ip = resolver.lookup_ipv4("public.example").await.unwrap();
        assert!(matches!(
            public_ip,
            IpAddr::V4(v4) if v4.octets()[0] == 198 && v4.octets()[1] == 18
        ));
    }

    #[cfg(feature = "tailscale")]
    #[tokio::test]
    async fn tailscale_unknown_tailnet_domain_never_leaks_to_parallel_or_fallback_dns() {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};
        use hickory_proto::serialize::binary::{BinDecodable as _, BinEncodable as _};
        use meow_common::{
            TailnetRouteHandle, TailnetRouteSnapshot, TailscaleControlHandle,
            TailscaleInboundBridge, TailscaleLoginResponse, TailscaleNodeDetail,
            TailscaleNodeSummary, TailscalePingResult, TailscaleRegistry,
        };
        use smol_str::SmolStr;
        use std::str::FromStr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct AuthoritativeNxTsHandle {
            route: TailnetRouteHandle,
        }

        #[async_trait::async_trait]
        impl TailscaleControlHandle for AuthoritativeNxTsHandle {
            fn name(&self) -> &str {
                "ts-leak-guard"
            }
            fn identity_fingerprint(&self) -> [u8; 32] {
                [0x77; 32]
            }
            fn route_handle(&self) -> TailnetRouteHandle {
                self.route.clone()
            }
            fn summary(&self) -> TailscaleNodeSummary {
                TailscaleNodeSummary {
                    name: "ts-leak-guard".into(),
                    backend_state: "Running".into(),
                    tailnet_ips: vec!["100.64.0.1".parse().unwrap()],
                    magic_dns_suffix: Some("tailnet.example".into()),
                    home_derp: Some(1),
                    auth_url: None,
                    exit_node: None,
                    online_peers: 1,
                    total_peers: 1,
                }
            }
            fn detail(&self) -> TailscaleNodeDetail {
                TailscaleNodeDetail {
                    name: "ts-leak-guard".into(),
                    backend_state: "Running".into(),
                    control_url: String::new(),
                    hostname: "meow-guard".into(),
                    tailnet_ips: vec!["100.64.0.1".parse().unwrap()],
                    magic_dns_suffix: Some("tailnet.example".into()),
                    key_expiry: None,
                    auth_url: None,
                    home_derp: Some(1),
                    derp_rtt_ms: std::collections::BTreeMap::new(),
                    exit_node: None,
                    accept_routes: true,
                    inbound_enabled: false,
                    last_error: None,
                    peers: Vec::new(),
                }
            }
            fn attach_inbound(&self) -> Option<TailscaleInboundBridge> {
                None
            }
            async fn query_dns(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
                let req = Message::from_bytes(wire_query).map_err(|e| e.to_string())?;
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                for q in &req.queries {
                    resp.add_query(q.clone());
                    if q.name.to_ascii() == "nas.tailnet.example." && q.query_type == RecordType::A
                    {
                        resp.metadata.response_code = ResponseCode::NoError;
                        resp.add_answer(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(100, 64, 0, 42))),
                        ));
                    } else {
                        resp.metadata.response_code = ResponseCode::NXDomain;
                    }
                }
                resp.to_bytes().map_err(|e| e.to_string())
            }
            async fn resolve_host(&self, _host: &str, _ipv6: bool) -> Result<Vec<IpAddr>, String> {
                Err("unused".into())
            }
            async fn login(&self) -> Result<TailscaleLoginResponse, String> {
                Err("unused".into())
            }
            async fn logout(&self) -> Result<TailscaleLoginResponse, String> {
                Err("unused".into())
            }
            async fn set_exit_node(&self, _e: &str) -> Result<TailscaleNodeSummary, String> {
                Err("unused".into())
            }
            async fn ping(&self, _t: &str) -> Result<TailscalePingResult, String> {
                Err("unused".into())
            }
            async fn shutdown(&self) {}
        }

        let canary_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let canary_addr = canary_sock.local_addr().unwrap();
        let fallback_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_sock.local_addr().unwrap();
        let leaked_tailnet_queries = Arc::new(AtomicUsize::new(0));
        let public_queries = Arc::new(AtomicUsize::new(0));

        let spawn_canary = |sock: tokio::net::UdpSocket,
                            leaked: Arc<AtomicUsize>,
                            pub_cnt: Arc<AtomicUsize>| {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let q = req.queries[0].clone();
                    let qn = q.name.to_ascii();
                    if qn.ends_with("tailnet.example.") || qn.ends_with(".64.100.in-addr.arpa.") {
                        leaked.fetch_add(1, Ordering::SeqCst);
                    } else {
                        pub_cnt.fetch_add(1, Ordering::SeqCst);
                    }
                    let mut resp =
                        Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_query(q.clone());
                    if q.query_type == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name,
                            60,
                            RData::A(A(Ipv4Addr::new(203, 0, 113, 77))),
                        ));
                    }
                    let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            })
        };

        let t1 = spawn_canary(
            canary_sock,
            Arc::clone(&leaked_tailnet_queries),
            Arc::clone(&public_queries),
        );
        let t2 = spawn_canary(
            fallback_sock,
            Arc::clone(&leaked_tailnet_queries),
            Arc::clone(&public_queries),
        );

        let reg = TailscaleRegistry::new();
        let route = reg.route_handle_for("ts-leak-guard");
        route.store(TailnetRouteSnapshot {
            ready: true,
            magic_dns: true,
            self_ips: vec!["100.64.0.1".parse().unwrap()],
            routed_nets: vec!["100.64.0.42/32".parse().unwrap()],
            exact_domains: std::collections::HashSet::new(),
            domain_suffixes: vec![SmolStr::new("tailnet.example")],
        });
        reg.upsert(Arc::new(AuthoritativeNxTsHandle { route }));

        let ts_client = Arc::new(DnsClient::tailscale("ts-leak-guard", Arc::clone(&reg)));
        let main_public = Arc::new(DnsClient::udp(canary_addr));
        let fb_public = Arc::new(DnsClient::udp(fallback_addr));
        let mut resolver = Resolver::from_clients(vec![ts_client, main_public], false);
        resolver.fallback = Some(vec![fb_public]);
        resolver.set_tailscale_registry(Arc::clone(&reg));

        // 1. Unknown Tailnet host returns None (NXDOMAIN) and sends ZERO packets to
        //    either parallel public main or public fallback!
        assert_eq!(
            resolver.resolve_ips("ghost.tailnet.example").await.unwrap(),
            None
        );
        let generic_nx = resolver
            .forward_generic(
                "ghost.tailnet.example",
                &Name::from_str("ghost.tailnet.example.").unwrap(),
                RecordType::TXT,
            )
            .await
            .unwrap();
        assert_eq!(generic_nx.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(
            leaked_tailnet_queries.load(Ordering::SeqCst),
            0,
            "unknown internal Tailnet names must never leak to parallel or fallback public DNS"
        );

        // 2. Non-tailnet public domain still resolves normally via public main!
        assert_eq!(
            resolver.resolve_ips("public.example").await.unwrap(),
            Some(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))])
        );
        assert!(public_queries.load(Ordering::SeqCst) >= 1);
        assert_eq!(leaked_tailnet_queries.load(Ordering::SeqCst), 0);

        t1.abort();
        t2.abort();
    }
}
