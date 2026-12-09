use super::*;

// ─── Per-node dialer options (issue #974) ──────────────────────────────────
//
// mihomo's per-`proxies:`-entry dialer fields — `routing-mark`,
// `interface-name`, `ip-version`, `tfo`, `mptcp` — plus the new top-level
// `interface-name` global. The config layer parses each leaf's fields into
// a [`crate::NodeDialerOpts`] carried by its `WrappedProxy`, which resolves
// node-over-global at dial time and installs the result here as a
// task-local scope around the adapter call. The socket helpers below —
// `connect_tcp`, `bind_udp`/`bind_udp_for_peer`, `resolve_addrs` — read the
// scope through [`dialer_opts`], so every socket a dial opens gets the
// node's own options, including the WireGuard endpoint socket bound inside
// `ensure_pump` (spec-delta: no WG carve-out).
//
// The scope REPLACES on nesting: a `dialer-proxy` front hop installs its
// own options for the physical socket it opens, while the rear hop's
// handshake rides the stream the front already built — matching mihomo,
// where each hop's dialer options apply to the socket that hop opens.

/// The address-family selection mihomo spells `ip-version` on a
/// `proxies:` node (issue #974). Resolution-time only: an IP-literal
/// `server:`/destination never reaches the filter because resolution
/// short-circuits before it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IpVersion {
    /// Keep the resolver's order unchanged (`ip-version: dual`, default).
    #[default]
    Dual,
    /// IPv4 candidates only; the dial fails when resolution yields none.
    Ipv4,
    /// IPv6 candidates only; the dial fails when resolution yields none.
    Ipv6,
    /// IPv4 candidates first, IPv6 kept as fallback — a stable reorder,
    /// relative order inside each family preserved.
    Ipv4Prefer,
    /// IPv6 candidates first, IPv4 kept as fallback — likewise stable.
    Ipv6Prefer,
}

impl std::fmt::Display for IpVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Dual => "dual",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Ipv4Prefer => "ipv4-prefer",
            Self::Ipv6Prefer => "ipv6-prefer",
        })
    }
}

impl IpVersion {
    /// The [`std::fmt::Display`] strings' inverse — `None` for anything outside the
    /// five mihomo spellings (the parser turns that into a hard config
    /// error, it does not silently default).
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "dual" => Self::Dual,
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "ipv4-prefer" => Self::Ipv4Prefer,
            "ipv6-prefer" => Self::Ipv6Prefer,
            _ => return None,
        })
    }
}

/// The top-level globals a node's options resolve over: `routing-mark`
/// (the same `SO_MARK` [`set_routing_mark`] installs) and `interface-name`.
#[derive(Debug, Clone, Default)]
pub struct GlobalDialerOpts {
    /// The global `SO_MARK`; `0` normalizes to unset, as everywhere else.
    pub routing_mark: Option<u32>,
    /// The global interface binding. A node's own `interface-name` wins.
    pub interface_name: Option<Arc<str>>,
}

/// The installed global dialer options — `routing-mark` reads `0` as
/// unset (the same normalization the parser and [`set_routing_mark`]
/// share), `interface-name` from [`set_global_interface_name`].
pub fn global_dialer_opts() -> GlobalDialerOpts {
    GlobalDialerOpts {
        routing_mark: Some(routing_mark()).filter(|mark| *mark != 0),
        interface_name: global_interface_name(),
    }
}

/// The dial-time effective options: a node's [`crate::NodeDialerOpts`]
/// resolved over [`GlobalDialerOpts`], every field concrete. A
/// `WrappedProxy` computes this per dial and installs it via
/// [`dialer_opts_scope`]; the socket helpers read [`dialer_opts`].
#[derive(Debug, Clone, Default)]
pub struct DialerOpts {
    /// Effective `SO_MARK` — node mark when set, else the global mark.
    /// Linux-only; skipped with a one-time warning elsewhere.
    pub routing_mark: Option<u32>,
    /// Effective interface binding — node > global > TUN owner binding.
    /// Resolved name→index at dial time; loopback peers stay exempt.
    pub interface_name: Option<Arc<str>>,
    /// Resolution-time family selection applied inside `resolve_addrs`
    /// (and to `DirectAdapter`'s own resolver output).
    pub ip_version: IpVersion,
    /// `TCP_FASTOPEN_CONNECT` on the node's TCP sockets. Linux-only.
    pub tfo: bool,
    /// Build the node's TCP sockets as MPTCP (`IPPROTO_MPTCP`). Linux-only.
    pub mptcp: bool,
}

impl DialerOpts {
    /// Node fields over the globals — the node value wins wherever it set
    /// one, mihomo's per-node-over-`interface-name`/`routing-mark`
    /// shadowing (issue #974).
    pub fn resolve(node: &crate::adapter::NodeDialerOpts, global: &GlobalDialerOpts) -> Self {
        Self {
            routing_mark: node.routing_mark.or(global.routing_mark),
            interface_name: node
                .interface_name
                .clone()
                .or_else(|| global.interface_name.clone()),
            ip_version: node.ip_version,
            tfo: node.tfo,
            mptcp: node.mptcp,
        }
    }

    /// Whether the plain Tokio dial/bind paths must step aside for the
    /// `socket2` path: any option the fast path cannot express on the
    /// socket (`ip-version` never qualifies — it is resolution-time).
    pub fn needs_socket2(&self) -> bool {
        self.routing_mark.is_some() || self.interface_name.is_some() || self.tfo || self.mptcp
    }

    /// The global dialer fields with no node overlay — the scope meow's
    /// own DNS plumbing resolves under (`resolve_via_hook`): a node's
    /// `interface-name`/`routing-mark`/`tfo`/`mptcp` must not steer the
    /// shared resolver's upstream sockets, and mihomo likewise resolves
    /// through the central resolver without node fields (issue #974).
    pub fn global_only() -> Self {
        Self::resolve(
            &crate::adapter::NodeDialerOpts::default(),
            &global_dialer_opts(),
        )
    }

    /// Fill still-unset fields from [`global_dialer_opts`], making an
    /// unscoped read see the globals a scoped value already resolved:
    /// provider fetches, DNS upstreams and the built-in DIRECT run no
    /// scope, but the global `interface-name`/`routing-mark` applies to
    /// them exactly as mihomo's does.
    fn with_global_fallbacks(mut self) -> Self {
        let global = global_dialer_opts();
        if self.routing_mark.is_none() {
            self.routing_mark = global.routing_mark;
        }
        if self.interface_name.is_none() {
            self.interface_name = global.interface_name;
        }
        self
    }
}

tokio::task_local! {
    /// The resolved [`DialerOpts`] a `WrappedProxy` installs around one
    /// adapter dial. Task-local so the front hop of a `dialer-proxy` chain
    /// scoping *its* physical dial never bleeds into the rear's handshake —
    /// and a nested scope replaces rather than merges (each hop resolves
    /// its own node-over-global).
    static DIALER_OPTS: DialerOpts;
}

/// The dial scope's resolved options, with the globals merged into any
/// unset slot. No scope = defaults plus globals — so the live
/// `routing-mark`/`interface-name` still reach every socket a scoped or
/// unscoped caller opens.
pub fn dialer_opts() -> DialerOpts {
    DIALER_OPTS
        .try_with(Clone::clone)
        .unwrap_or_default()
        .with_global_fallbacks()
}

/// Run `fut` under `opts`, replacing any enclosing scope.
pub async fn dialer_opts_scope<F: std::future::Future>(opts: DialerOpts, fut: F) -> F::Output {
    DIALER_OPTS.scope(opts, fut).await
}
