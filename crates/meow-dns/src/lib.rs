//! DNS resolver, cache, snooping, and FakeIP for the meow-rs proxy kernel.
//!
//! Caching resolver with IP-to-domain reverse mapping, optional FakeIP
//! allocation, and a DNS server used by transparent proxy and TUN.

pub mod answer_hook;
pub mod cache;
pub mod client;
pub mod fakeip;
pub mod host_resolver_hook;
pub mod resolver;
pub mod respect_rules;
pub mod response_policy;
pub mod server;
mod system;
pub mod system_hosts;
mod system_macos;
mod system_windows;
pub mod upstream;

#[cfg(feature = "quic-dns")]
mod quic;

pub use cache::{DnsCache, DnsCacheSnapshotEntry, ReverseSnapshotEntry};
pub use client::{
    reset_pooled_connections, set_socket_factory, ClientError, DnsClient, SocketFactory,
};
pub use fakeip::{
    DomainMatcher, FileStore, MemoryStore, Pool, PoolError, Skipper, SkipperAction, SkipperMode,
    SkipperRule, Store,
};
pub use host_resolver_hook::ResolverHostHook;
pub use resolver::{
    BootstrapError, FallbackFilter, HostEntry, HostsIps, HostsOverride, NameserverPolicy,
    PolicyEntry, Resolver, ReverseLookupHit, ReverseLookupSource,
};
pub use respect_rules::{
    new_respect_rules_cell, RespectRulesCell, RespectRulesProxy, RESPECT_RULES_PROXY,
};
pub use server::{
    new_dns_outbound_cell, new_resolver_slot, new_resolver_slot_state, BoundDnsServer,
    DnsOutboundCell, DnsServer, DnsServerShutdown, LocalAnswer, ResolverGen, ResolverSlot,
};
#[doc(hidden)]
// Workspace-internal sharing with meow-config's ECH bootstrap parser; not
// public API.
pub use system::{
    parse_nameserver_token as parse_system_nameserver_token, resolv_conf_nameservers,
};
pub use system::{set_tun_dns_guard_exclusions, update_system_nameservers};
pub use system_hosts::SystemHosts;
pub use upstream::{H3Policy, HostOrIp, NameServerEntry, NameServerParseError, NameServerUrl};
