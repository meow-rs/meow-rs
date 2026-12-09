//! Shared UDP-over-stream association primitives used by `anytls_uot` and
//! `vless_xudp`: monotonic activity stamps, atomic byte-budget metering,
//! LRU/idle flow table helpers, metadata/dial establishment, and the
//! flush-watched upstream write pump.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use meow_common::atomic::{AtomicU, Uint};
use meow_common::{
    AdapterType, ConnType, InboundRouteOverride, Metadata, Network, ProxyPacketConn,
};
use meow_tunnel::{MatchedRule, PreHandleVerdict, ResolvedTarget, TunnelInner, UsingProxy};
use smol_str::SmolStr;
use tokio::sync::mpsc;
use tracing::{debug, info};

pub(crate) const MAX_ASSOC_FLOWS: usize = 128;
pub(crate) const FLOW_QUEUE: usize = 64;
pub(crate) const CONN_QUEUE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) fn now_ms() -> Uint {
    crate::monotonic_ms() as Uint
}

pub(crate) fn idle_ms() -> Uint {
    meow_tunnel::udp::DEFAULT_UDP_IDLE.as_millis() as Uint
}

pub(crate) fn touch_activity(stamp: &AtomicU) {
    stamp.store(now_ms(), Ordering::Release);
}

/// Sample `stamp` BEFORE reading the clock so a concurrent `touch_activity`
/// can never wrap the subtraction.
pub(crate) fn elapsed_since(stamp: &AtomicU) -> Uint {
    let last = stamp.load(Ordering::Acquire);
    now_ms().wrapping_sub(last)
}

/// Atomic byte reservation against an association-wide queue meter, released
/// on Drop whichever queueing path owns it.
pub(crate) struct MeterCharge {
    bytes: usize,
    meter: Arc<AtomicUsize>,
}

impl MeterCharge {
    pub(crate) fn acquire(meter: &Arc<AtomicUsize>, bytes: usize) -> Option<Self> {
        // Hand-written CAS loop instead of `fetch_update`, which Rust 1.99
        // deprecates in favour of `try_update` (newer than MSRV 1.91).
        let mut pending = meter.load(Ordering::Relaxed);
        loop {
            let charged = pending.checked_add(bytes)?;
            if charged > CONN_QUEUE_BYTES {
                return None;
            }
            match meter.compare_exchange_weak(
                pending,
                charged,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => pending = actual,
            }
        }
        Some(Self {
            bytes,
            meter: Arc::clone(meter),
        })
    }
}

impl Drop for MeterCharge {
    fn drop(&mut self) {
        self.meter.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// One queued ingress datagram bundled with its byte-meter charge.
pub(crate) struct QueuedPacket {
    pub(crate) bytes: Bytes,
    pub(crate) _charge: MeterCharge,
}

/// One live outbound UDP flow/session in a stream-multiplexed association.
pub(crate) struct FlowEntry {
    pub(crate) tx: mpsc::Sender<QueuedPacket>,
    pub(crate) last_activity: Arc<AtomicU>,
    pub(crate) dead: Arc<AtomicBool>,
    pub(crate) task: tokio::task::AbortHandle,
}

impl FlowEntry {
    pub(crate) fn kill(&self) {
        self.dead.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

pub(crate) fn sweep_idle_flows<K: Eq + Hash>(table: &mut HashMap<K, FlowEntry>) -> bool {
    let idle = idle_ms();
    table.retain(|_, flow| {
        if elapsed_since(&flow.last_activity) < idle {
            return true;
        }
        flow.kill();
        false
    });
    table.is_empty()
}

pub(crate) fn evict_lru_if_full<K: Eq + Hash + Clone>(
    table: &mut HashMap<K, FlowEntry>,
    cap: usize,
) -> Option<FlowEntry> {
    if table.len() < cap {
        return None;
    }
    let oldest = table
        .iter()
        .max_by_key(|(_, f)| elapsed_since(&f.last_activity))
        .map(|(k, _)| k.clone())?;
    table.remove(&oldest)
}

pub(crate) fn abort_all_flows<K>(table: &mut HashMap<K, FlowEntry>) {
    for (_, flow) in table.drain() {
        flow.kill();
    }
}

/// RAII owner for a flow's `ProxyPacketConn`: normal return or task abort
/// closes the conn exactly once.
pub(crate) struct ConnGuard(pub(crate) Arc<dyn ProxyPacketConn>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

/// Marks a flow's `dead` flag on any exit path (normal return or abort).
pub(crate) struct DeadOnExit(pub(crate) Arc<AtomicBool>);

impl Drop for DeadOnExit {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

pub(crate) struct FlowMetaCtx<'a> {
    pub(crate) conn_type: ConnType,
    pub(crate) peer: SocketAddr,
    pub(crate) in_name: &'a str,
    pub(crate) in_port: u16,
    pub(crate) user: &'a SmolStr,
    pub(crate) route_override: Option<&'a InboundRouteOverride>,
}

pub(crate) fn build_udp_metadata(
    dst_ip: Option<IpAddr>,
    host: SmolStr,
    dst_port: u16,
    ctx: &FlowMetaCtx<'_>,
) -> (Metadata, Option<SocketAddr>) {
    let claimed = dst_ip
        .or_else(|| meow_common::metadata_ip_literal(&host))
        .map(|ip| SocketAddr::new(ip.to_canonical(), dst_port));
    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ctx.conn_type,
        src_ip: Some(ctx.peer.ip()),
        src_port: ctx.peer.port(),
        dst_ip,
        dst_port,
        host,
        in_name: ctx.in_name.into(),
        in_port: ctx.in_port,
        in_user: Some(ctx.user.clone()),
        ..Default::default()
    };
    if let Some(ov) = ctx.route_override {
        ov.apply(&mut metadata);
    }
    (metadata, claimed)
}

pub(crate) struct EstablishedUdpFlow {
    pub(crate) conn: Arc<dyn ProxyPacketConn>,
    pub(crate) _conn_guard: ConnGuard,
    pub(crate) dst_addr: SocketAddr,
    #[cfg(feature = "listener-vless")]
    pub(crate) adapter_type: AdapterType,
}

/// Run the shared UDP metadata pipeline (pre-handle → pre-resolve → route →
/// `dial_udp`), returning the guarded `ProxyPacketConn` and effective target.
pub(crate) async fn establish_udp_flow(
    inner: &TunnelInner,
    metadata: &mut Metadata,
    claimed: Option<SocketAddr>,
) -> Result<EstablishedUdpFlow, String> {
    if matches!(inner.pre_handle_metadata(metadata), PreHandleVerdict::Drop) {
        return Err("unmapped fake-ip destination".into());
    }
    inner.pre_resolve(metadata).await;
    let probed = inner.resolve_udp_dst(metadata).await;
    let resolved = match probed {
        Some(target) => Some(target),
        None => inner.resolve_proxy_flow(metadata).await,
    };
    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = resolved
    else {
        return Err(format!(
            "no matching rule for {}",
            metadata.remote_address()
        ));
    };
    let adapter_type = proxy.adapter_type();
    let dst_addr = if adapter_type == AdapterType::Dns {
        metadata.dns_udp_dst(claimed)
    } else {
        let Some(dst_ip) = metadata.dst_ip else {
            return Err(format!(
                "dst_ip not resolved for {}",
                metadata.remote_address()
            ));
        };
        SocketAddr::new(dst_ip, metadata.dst_port)
    };
    info!(
        "UDP {} --> {} match {} using {}",
        metadata.source_address(),
        metadata.remote_address(),
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), metadata)
    );
    let conn: Arc<dyn ProxyPacketConn> = Arc::from(
        inner
            .dial_udp(proxy.as_ref(), metadata)
            .await
            .map_err(|e| format!("dial_udp via {}: {e}", proxy.name()))?,
    );
    let _conn_guard = ConnGuard(Arc::clone(&conn));
    Ok(EstablishedUdpFlow {
        conn,
        _conn_guard,
        dst_addr,
        #[cfg(feature = "listener-vless")]
        adapter_type,
    })
}

/// Pump queued ingress datagrams onto `conn` while racing the outbound-binding
/// flush watch. Idle eviction is owned by the association's periodic sweeper,
/// avoiding a per-datagram tokio timer registration on every packet.
pub(crate) async fn pump_upstream_writes(
    label: &str,
    conn: &dyn ProxyPacketConn,
    dst_addr: SocketAddr,
    rx: &mut mpsc::Receiver<QueuedPacket>,
    flush: &mut meow_tunnel::udp::UdpFlushWatch,
    last_activity: &AtomicU,
) {
    loop {
        tokio::select! {
            biased;
            _ = flush.flushed() => {
                debug!("{label} to {dst_addr}: outbound binding flushed; flow retires");
                break;
            }
            msg = rx.recv() => match msg {
                None => break,
                Some(packet) => {
                    let payload = &packet.bytes;
                    let res = tokio::select! {
                        biased;
                        _ = flush.flushed() => {
                            debug!("{label} to {dst_addr}: flushed mid-write; flow retires");
                            break;
                        }
                        res = conn.write_packet(payload, &dst_addr) => res,
                    };
                    match res {
                        Ok(n) if n == payload.len() => touch_activity(last_activity),
                        Ok(n) => {
                            debug!(
                                "{label} to {dst_addr}: short upstream write {n}/{}; flow retires",
                                payload.len()
                            );
                            break;
                        }
                        Err(e) => {
                            debug!("{label} to {dst_addr}: upstream write: {e}; flow retires");
                            break;
                        }
                    }
                }
            }
        }
    }
}
