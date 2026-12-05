//! The MASQUE driver: a single-actor loop that owns the QUIC connection
//! to the Cloudflare WARP server, the HTTP/3 extended-CONNECT session
//! riding it, and the smoltcp outbound stack whose inner IP packets
//! travel as QUIC DATAGRAM payloads.
//!
//! The actor shape deliberately mirrors the WireGuard pump (#899): same
//! mailbox/conn-channel discipline, same pass ordering, same RX-service
//! heartbeat — DATAGRAM frames are unreliable by design (RFC 9297: no
//! retransmission), so a wire datagram dropped to a stuffed kernel
//! buffer is exactly the unrecoverable inner-TCP hole the WG pump's
//! drain ordering was measured against. The wire half
//! ([`MasqueWire`]) and the shared socket table borrow disjointly, the
//! same split the WG pump carries.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use meow_common::{ProxyConn, ProxyPacketConn, Result};
use meow_transport::datagram::try_poll_recv_once;
use meow_wgstack::outbound::{OutboundConfig, OutboundStack};
use meow_wgstack::ChannelDevice;
use quiche::h3::{self, NameValue as _};
use smoltcp::iface::{Config as IfaceConfig, Interface};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::dialer::TrackedSocketIo;

use super::ipproc::{process_outbound, validate_inbound, IP_REJECTION_KINDS};
use super::tls::{build_quiche_config, LOCAL_IDLE_TIMEOUT_MS};
use super::wire::{
    decode_ip_datagram, encode_ip_datagram_into, route_advertisement_capsule, CapsuleParser,
};
use super::{ClientIdentity, ServerPin};

const CONNECT_AUTHORITY: &[u8] = b"cloudflareaccess.com";
const CONNECT_PATH: &[u8] = b"/";
const CONNECT_PROTOCOL: &[u8] = b"cf-connect-ip";
const CAPSULE_PROTOCOL: &[u8] = b"?1";
const H3_DATAGRAM_DRAFT_SETTING: u64 = 0x276;
const H3_DATAGRAM_FINAL_SETTING: u64 = 0x33;

/// Mailbox capacity — the WG pump's shape: a burst of parallel dials
/// stays non-blocking well beyond realistic fan-out.
const ACTOR_MAILBOX: usize = 64;

/// Wire ingress batch per drain call and the per-pass livelock cap —
/// the WG pump's values re-based for one-datagram-at-a-time reads (the
/// endpoint here is a connected UDP socket, not the WG batch machinery):
/// DATAGRAM frames are not retransmitted, so ingress must always
/// outpace everything lossless.
const RX_BATCH: usize = 256;
/// Spec §3 ingress bound: packets held across the device queues, the
/// single-task equivalent of the spec's 256-deep receive channel.
const RX_INGRESS_PACKETS: usize = 256;
/// Hard bound on QUIC ciphertext waiting for the endpoint socket —
/// past it `flush_quic` stops pulling, so backpressure reaches the
/// QUIC loss/flow-control machinery instead of staging unbounded
/// memory behind a blocked wire.
const OUTBOX_CAP_PACKETS: usize = 64;
/// Mailbox items serviced per pass — a continuously refilled mailbox
/// may never postpone the wire, timers or socket service.
const MAILBOX_ROUND_CAP: usize = 64;
/// CONNECT-body bytes the capsule drain consumes per pass; the H3 DATA
/// event re-fires for the remainder, so large peer capsules stream
/// across rounds without stalling timers.
const CAPSULE_DRAIN_ROUND_BYTES: usize = 256 * 1024;
const RX_PASS_CAP: usize = 8 * RX_BATCH;

/// Egress inner-packet drain bound per pass — the WG pump's ratio.
const TX_DRAIN_BUDGET: usize = 4 * RX_BATCH;

/// D3 — the same wire-service interval the WG pump enforces: a wire
/// datagram lost to a full kernel buffer is an inner-TCP hole, every
/// other backlog form waits losslessly.
const RX_SERVICE_INTERVAL: Duration = Duration::from_micros(500);

/// Worker-fairness bounds — the WG pump's values, same shared-worker
/// reasoning (perf-7 P7-2).
const SERVICE_YIELD_THRESHOLD: usize = 1024 * 1024;
const SERVICE_YIELD_PASS_LIMIT: usize = 32;

/// Once the session is Ready, a TCP connect may wait out the adapter's
/// outer dial deadline; the driver gives up one step earlier so the
/// reply error beats the caller's timeout — the WG pump's 25 s shape.
const TCP_CONNECT_LIMIT: Duration = Duration::from_secs(25);

/// Idle `select!` sleep when neither quiche nor smoltcp report a nearer
/// deadline; every event source breaks it early.
const IDLE_SLEEP: Duration = Duration::from_millis(10);

/// How the actor ended — the adapter's retry verdict depends on the
/// class: deterministic incompatibility (pin, ALPN, wire-contract
/// rejection) must not burn redials; network loss must.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum ExitClass {
    /// Still running (the shared atomic's initial value).
    Running = 0,
    /// Clean shutdown or mailbox close.
    Shutdown = 1,
    /// Network/path failure — redial is worthwhile.
    Network = 2,
    /// Leaf pin mismatch — deterministic, never redial within a config
    /// generation.
    PinMismatch = 3,
    /// The peer broke the wire contract (non-2xx auth-class rejection,
    /// missing DATAGRAM settings, capsule/protocol violation) —
    /// deterministic for this server generation.
    Incompatible = 4,
    /// Authentication-class refusal: HTTP 401/403/407. Deterministic,
    /// and the adapter maps it to `ProxyAuthFailed` (spec §8).
    Auth = 5,
}

impl ExitClass {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Shutdown,
            2 => Self::Network,
            3 => Self::PinMismatch,
            4 => Self::Incompatible,
            5 => Self::Auth,
            _ => Self::Running,
        }
    }
}

struct TimedIoError {
    error: std::io::Error,
    at: StdInstant,
}

/// The typed terminal outcome as one consistent snapshot. HTTP status,
/// class and observation time are established at the same protocol point;
/// readers must never reassemble them from separately published cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TerminalEvidence {
    pub(crate) class: ExitClass,
    pub(crate) http_status: Option<u16>,
    pub(crate) at: StdInstant,
}

/// Shared cell the adapter reads the exit verdict from — separate from
/// the `JoinHandle` so a still-shutting-down actor already reports its
/// class.
static NEXT_EXIT_VERDICT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct EstablishmentState {
    ready: bool,
    ready_at: Option<StdInstant>,
    terminal: Option<TerminalEvidence>,
    /// The concrete I/O failure that caused this terminal exit, when I/O
    /// was the cause. Historical recoverable pressure lives outside this
    /// causal slot and can never be promoted into it.
    causal_io_error: Option<TimedIoError>,
    /// Timeout is a terminal fact once owner adjudication or an expiry-side
    /// publication seals it; later protocol detail may be logged but cannot
    /// replace that already-committed establishment result.
    expiry_sealed: bool,
}

/// The synchronous result of attempting the Ready/deadline transition.
/// Sampling the effective completion time and publishing either outcome
/// are one critical section in `ExitVerdict`, so deadline adjudication
/// cannot observe the interval between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadyCommitOutcome {
    Ready(StdInstant),
    Expired(StdInstant),
    TerminalAlreadyPublished,
}

/// Owner adjudication sampled and, when necessary, sealed inside the
/// establishment mutex. `Pending` is the only non-terminal answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeadlineAdjudication {
    Pending,
    Ready,
    Terminal(ExitClass),
    Expired,
}

/// One commit-boundary read of the facts owner adjudication combines.
/// Keeping these fields in one mutex makes Ready publication, Ready loss,
/// and terminal evidence mutually ordered; independent atomics would let a
/// waiter split a commit and seal a timeout from a stale pre-Ready view.
#[derive(Clone, Copy)]
pub(crate) struct EstablishmentSnapshot {
    pub(crate) ready_at: Option<StdInstant>,
    pub(crate) terminal: Option<TerminalEvidence>,
}

#[derive(Clone)]
pub(crate) struct ExitVerdict {
    id: u64,
    class: Arc<AtomicU8>,
    /// §6 shrink memory: the inner-payload ceiling observed when the
    /// path budget collapsed under the freeze — the next session for
    /// the same endpoint/transport clamps its configured MTU to this
    /// instead of re-blackholing. Zero means no hint.
    shrink_hint: Arc<std::sync::atomic::AtomicUsize>,
    /// Live readiness — set at the freeze, unlike `was_ready` which is
    /// only meaningful on the way out. The adapter publishes nothing
    /// before this flips (spec §4 session boundary).
    ready: Arc<AtomicBool>,
    /// Ready state, its first publication time, and first terminal evidence
    /// commit through one establishment boundary.
    establishment: Arc<std::sync::Mutex<EstablishmentState>>,
    /// Effective inner families frozen before Ready publication. Bit 0
    /// is IPv4, bit 1 IPv6; the mask is capability state and therefore
    /// is not cleared when reset revokes publishability.
    ready_families: Arc<AtomicU8>,
    /// Final non-2xx CONNECT status that ended establishment, if one
    /// did — the typed detail the adapter rebuilds HTTP/auth errors
    /// from. Zero means none recorded.
    http_status: Arc<std::sync::atomic::AtomicUsize>,
    /// The runtime I/O error that ended the session, when one did —
    /// errno/kind survive here so the adapter's typed failure rebuild
    /// can preserve local-resource and address-fallback classification
    /// instead of collapsing every network exit into a timeout.
    io_error: Arc<std::sync::Mutex<Option<TimedIoError>>>,
    /// The terminal write-side cause. A front write pump can die after
    /// transient congestion was observed; its fatal errno is the cause
    /// of session loss and must outrank that earlier recoverable noise.
    terminal_io_error: Arc<std::sync::Mutex<Option<TimedIoError>>>,
    /// Recoverable send pressure/budget evidence. It is fallback detail
    /// when the session never reaches a causal terminal error, but it may
    /// never mask a later fatal endpoint error.
    recoverable_io_error: Arc<std::sync::Mutex<Option<TimedIoError>>>,
    /// First recoverable error that specifically means local resource
    /// exhaustion. Size feedback, payload-budget refusals and WouldBlock
    /// noise may occupy the ordinary recoverable slot without masking this
    /// health classification.
    local_resource_io_error: Arc<std::sync::Mutex<Option<TimedIoError>>>,
    /// Pump-owned first send-error evidence. It is attached before the
    /// driver starts so deadline adjudication can read errno+time even if
    /// no later flush ever consumes bounded feedback.
    external_send_evidence:
        Arc<std::sync::Mutex<Option<meow_transport::datagram::SocketSendErrorEvidence>>>,
    /// When the terminal class was determined. This is intentionally
    /// separate from the write-stop barrier: an owner whose deadline
    /// expired during asynchronous teardown can still adjudicate the
    /// outcome that was known before that deadline.
    terminal_at: Arc<std::sync::Mutex<Option<StdInstant>>>,
    /// Completion of wire teardown, independently of the terminal class.
    stop: meow_transport::datagram::SocketIoStop,
    /// State-transition edge for establishment waiters. `notify_one`
    /// keeps a permit when the transition lands before the waiter
    /// registers; `notify_waiters` covers the already-registered case.
    notify: Arc<tokio::sync::Notify>,
}

impl Default for ExitVerdict {
    fn default() -> Self {
        Self {
            id: NEXT_EXIT_VERDICT_ID.fetch_add(1, Ordering::Relaxed),
            class: Arc::new(AtomicU8::new(ExitClass::Running as u8)),
            shrink_hint: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ready: Arc::new(AtomicBool::new(false)),
            establishment: Arc::new(std::sync::Mutex::new(EstablishmentState::default())),
            ready_families: Arc::new(AtomicU8::new(0)),
            http_status: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            io_error: Arc::new(std::sync::Mutex::new(None)),
            terminal_io_error: Arc::new(std::sync::Mutex::new(None)),
            recoverable_io_error: Arc::new(std::sync::Mutex::new(None)),
            local_resource_io_error: Arc::new(std::sync::Mutex::new(None)),
            external_send_evidence: Arc::new(std::sync::Mutex::new(None)),
            terminal_at: Arc::new(std::sync::Mutex::new(None)),
            stop: meow_transport::datagram::SocketIoStop::default(),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

impl ExitVerdict {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn class(&self) -> ExitClass {
        ExitClass::from_u8(self.class.load(Ordering::Acquire) & 0x7f)
    }

    #[cfg(test)]
    pub(crate) fn mark_ready(&self, has_v4: bool, has_v6: bool) {
        let _ = self.commit_ready(has_v4, has_v6, None);
    }

    /// Test-only fixture for owner-adjudication cases that need an exact
    /// historical timestamp. Production readiness goes through
    /// [`Self::commit_ready`], whose clock sample is inside the state
    /// critical section.
    #[cfg(test)]
    pub(crate) fn mark_ready_at(&self, has_v4: bool, has_v6: bool, completed_at: StdInstant) {
        let mask = u8::from(has_v4) | (u8::from(has_v6) << 1);
        self.ready_families.store(mask, Ordering::Relaxed);
        {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_some() {
                return;
            }
            if state.ready_at.is_none() {
                state.ready_at = Some(completed_at);
            }
            state.ready = true;
            self.ready.store(true, Ordering::Release);
            self.class.fetch_or(0x80, Ordering::AcqRel);
        }
        self.notify_state();
    }

    /// Commit first readiness or the deadline-expiry terminal outcome in
    /// the same establishment critical section that owner adjudication
    /// uses. There is intentionally no caller-supplied timestamp: any
    /// sample taken before this mutex is acquired can otherwise be made
    /// visible after the owner has already sealed expiry. The inclusive
    /// boundary is preserved (`completed_at <= deadline` is eligible).
    pub(crate) fn commit_ready(
        &self,
        has_v4: bool,
        has_v6: bool,
        deadline: Option<StdInstant>,
    ) -> ReadyCommitOutcome {
        let mask = u8::from(has_v4) | (u8::from(has_v6) << 1);
        let mut expiry_evidence = None;
        let outcome = {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_some() {
                return ReadyCommitOutcome::TerminalAlreadyPublished;
            }
            if let Some(ready_at) = state.ready_at {
                return ReadyCommitOutcome::Ready(ready_at);
            }

            let completed_at = StdInstant::now();
            #[cfg(test)]
            run_ready_commit_test_hook();

            if deadline.is_none_or(|deadline| completed_at <= deadline) {
                self.ready_families.store(mask, Ordering::Relaxed);
                state.ready_at = Some(completed_at);
                state.ready = true;
                self.ready.store(true, Ordering::Release);
                self.class.fetch_or(0x80, Ordering::AcqRel);
                ReadyCommitOutcome::Ready(completed_at)
            } else {
                let evidence = TerminalEvidence {
                    class: ExitClass::Network,
                    http_status: None,
                    at: completed_at,
                };
                state.terminal = Some(evidence);
                state.expiry_sealed = true;
                state.ready = false;
                self.ready.store(false, Ordering::Release);
                self.class
                    .store(ExitClass::Network as u8, Ordering::Release);
                expiry_evidence = Some(evidence);
                ReadyCommitOutcome::Expired(completed_at)
            }
        };
        if let Some(evidence) = expiry_evidence {
            self.stamp_terminal_evidence_at(evidence.at);
        }
        self.notify_state();
        outcome
    }

    pub(crate) fn ready_v4(&self) -> bool {
        self.ready_families.load(Ordering::Acquire) & 1 != 0
    }

    pub(crate) fn ready_v6(&self) -> bool {
        self.ready_families.load(Ordering::Acquire) & 2 != 0
    }

    /// Generation reset revokes readiness independently of the actor's
    /// teardown schedule; publishability is generation state, not a
    /// post-mortem observation.
    pub(crate) fn revoke_ready(&self) {
        {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.ready = false;
            self.ready.store(false, Ordering::Release);
        }
        self.notify_state();
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(crate) fn establishment_snapshot(&self) -> EstablishmentSnapshot {
        let state = self
            .establishment
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        EstablishmentSnapshot {
            ready_at: state.ready_at,
            terminal: state.terminal,
        }
    }

    /// Adjudicate Ready, typed terminal evidence and expiry under the same
    /// mutex that publishes them. When the clock has crossed the deadline
    /// this lock acquisition is the one and only expiry entrance: it seals
    /// timeout before the waiter can return, and later protocol detail is
    /// diagnostic-only.
    pub(crate) fn adjudicate_deadline(&self, deadline: StdInstant) -> DeadlineAdjudication {
        let (outcome, sealed_at) = {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = StdInstant::now();
            let timely_ready = state.ready_at.is_some_and(|at| at <= deadline);
            if timely_ready {
                if let Some(terminal) = state.terminal {
                    (DeadlineAdjudication::Terminal(terminal.class), None)
                } else if state.ready {
                    (DeadlineAdjudication::Ready, None)
                } else {
                    (DeadlineAdjudication::Pending, None)
                }
            } else if state.expiry_sealed {
                (DeadlineAdjudication::Expired, None)
            } else if let Some(terminal) = state.terminal.filter(|terminal| terminal.at <= deadline)
            {
                (DeadlineAdjudication::Terminal(terminal.class), None)
            } else if now > deadline {
                let evidence = TerminalEvidence {
                    class: ExitClass::Network,
                    http_status: None,
                    at: now,
                };
                state.terminal = Some(evidence);
                state.expiry_sealed = true;
                state.ready = false;
                self.ready.store(false, Ordering::Release);
                self.http_status.store(0, Ordering::Release);
                self.class
                    .store(ExitClass::Network as u8, Ordering::Release);
                (DeadlineAdjudication::Expired, Some(now))
            } else {
                (DeadlineAdjudication::Pending, None)
            }
        };
        if let Some(at) = sealed_at {
            self.stamp_terminal_evidence_at(at);
            self.notify_state();
        }
        outcome
    }

    pub(crate) fn record_io_error(&self, error: std::io::Error) {
        self.record_io_error_at(error, StdInstant::now());
    }

    pub(crate) fn record_io_error_at(&self, error: std::io::Error, at: StdInstant) {
        let mut guard = self
            .io_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The first causal socket truth wins: bridge teardown otherwise
        // replaces ENOBUFS/EMSGSIZE with a synthetic BrokenPipe before the
        // asynchronous receive side ever reports it.
        if guard.is_none() {
            *guard = Some(TimedIoError { error, at });
        }
    }

    /// Record the concrete I/O failure that is causing the session exit.
    /// This is deliberately separate from every historical evidence slot:
    /// teardown-only or recoverable feedback may describe the path, but only
    /// an error recorded at the terminal cause edge may be rebuilt as the
    /// result of a proven-then-lost session.
    pub(crate) fn record_causal_io_error(&self, error: &std::io::Error) {
        let at = StdInstant::now();
        let inserted = {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_none() && state.causal_io_error.is_none() {
                state.causal_io_error = Some(TimedIoError {
                    error: meow_common::rebuild_io_error_preserving_type(error),
                    at,
                });
                true
            } else {
                false
            }
        };
        if inserted {
            self.stamp_terminal_evidence_at(at);
        }
    }

    /// Rebuild I/O detail only when that detail is the committed cause of
    /// the same terminal Network exit. A bare Network fallback, protocol
    /// loss, expiry and historical terminal/recoverable slots all return
    /// `None` here by design.
    pub(crate) fn causal_io_error_for_terminal(&self) -> Option<std::io::Error> {
        let state = self
            .establishment
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let terminal = state.terminal?;
        if terminal.class != ExitClass::Network || terminal.http_status.is_some() {
            return None;
        }
        let cause = state.causal_io_error.as_ref()?;
        (cause.at <= terminal.at)
            .then(|| meow_common::rebuild_io_error_preserving_type(&cause.error))
    }

    /// Commit a fatal endpoint-I/O terminal outcome as one adjudication:
    /// the causal record with its original observation instant, the
    /// Network terminal evidence and the Ready revocation move inside the
    /// same establishment critical section — before any logging, so no
    /// install re-check can publish a session whose fatal cause is already
    /// known. When the read-side close is the write pump's own artifact
    /// the caller passes the pump's original errno and observation
    /// instant, never the synthetic teardown error. An error observed past
    /// the candidate budget of a never-Ready session seals timeout instead,
    /// exactly like protocol evidence arriving too late.
    pub(crate) fn commit_fatal_io_terminal(
        &self,
        error: &std::io::Error,
        observed_at: StdInstant,
        establishment_deadline: Option<StdInstant>,
    ) -> TerminalEvidence {
        let (evidence, ready_bit) = {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_none() {
                let timely_ready = establishment_deadline.is_some_and(|deadline| {
                    state.ready_at.is_some_and(|ready_at| ready_at <= deadline)
                });
                let expired = establishment_deadline
                    .is_some_and(|deadline| observed_at > deadline && !timely_ready);
                state.terminal = Some(TerminalEvidence {
                    class: ExitClass::Network,
                    http_status: None,
                    at: observed_at,
                });
                state.expiry_sealed = expired;
                if !expired && state.causal_io_error.is_none() {
                    state.causal_io_error = Some(TimedIoError {
                        error: meow_common::rebuild_io_error_preserving_type(error),
                        at: observed_at,
                    });
                }
            }
            state.ready = false;
            self.ready.store(false, Ordering::Release);
            let ready_bit = u8::from(state.ready_at.is_some()) << 7;
            (
                state.terminal.expect("terminal evidence installed"),
                ready_bit,
            )
        };
        self.stamp_terminal_evidence_at(evidence.at);
        self.class
            .store(evidence.class as u8 | ready_bit, Ordering::Release);
        self.notify_state();
        evidence
    }

    pub(crate) fn record_terminal_io_error(&self, error: &std::io::Error) {
        let at = StdInstant::now();
        let inserted = {
            let mut guard = self
                .terminal_io_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_none() {
                *guard = Some(TimedIoError {
                    error: meow_common::rebuild_io_error_preserving_type(error),
                    at,
                });
                true
            } else {
                false
            }
        };
        if inserted {
            self.stamp_terminal_evidence_at(at);
        }
    }

    /// The eligibility clock starts when outcome evidence is first
    /// determined, not when asynchronous teardown later publishes it.
    fn stamp_terminal_evidence(&self) {
        self.stamp_terminal_evidence_at(StdInstant::now());
    }

    fn stamp_terminal_evidence_at(&self, when: StdInstant) {
        let mut at = self
            .terminal_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if at.is_none() {
            *at = Some(when);
        }
    }

    /// Publish the first typed terminal outcome at the point the protocol
    /// evidence is determined. The observation time is sampled inside the
    /// establishment mutex and compared with the same deadline the owner
    /// adjudicates: once the budget has expired without a timely Ready,
    /// timeout is sealed instead and the protocol detail is diagnostic-only.
    pub(crate) fn publish_terminal_evidence(
        &self,
        class: ExitClass,
        http_status: Option<u16>,
        establishment_deadline: Option<StdInstant>,
    ) -> TerminalEvidence {
        debug_assert!(class != ExitClass::Running);
        let (evidence, ready_bit) = {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_none() {
                let observed_at = StdInstant::now();
                let timely_ready = establishment_deadline.is_some_and(|deadline| {
                    state.ready_at.is_some_and(|ready_at| ready_at <= deadline)
                });
                let expired = establishment_deadline
                    .is_some_and(|deadline| observed_at > deadline && !timely_ready);
                let terminal = if expired {
                    TerminalEvidence {
                        class: ExitClass::Network,
                        http_status: None,
                        at: observed_at,
                    }
                } else {
                    TerminalEvidence {
                        class,
                        http_status,
                        at: observed_at,
                    }
                };
                state.terminal = Some(terminal);
                state.expiry_sealed = expired;
            }
            state.ready = false;
            self.ready.store(false, Ordering::Release);
            // Historical readiness is part of the same establishment
            // state as the terminal result. Deriving it here prevents a
            // first publication after Ready from exposing a terminal
            // class without the proven-session bit.
            let ready_bit = u8::from(state.ready_at.is_some()) << 7;
            (
                state.terminal.expect("terminal evidence installed"),
                ready_bit,
            )
        };
        if let Some(status) = evidence.http_status {
            self.http_status
                .store(usize::from(status), Ordering::Release);
        }
        self.stamp_terminal_evidence_at(evidence.at);
        self.class
            .store(evidence.class as u8 | ready_bit, Ordering::Release);
        self.notify_state();
        evidence
    }

    pub(crate) fn terminal_evidence(&self) -> Option<TerminalEvidence> {
        self.establishment_snapshot().terminal
    }

    /// Whether the first Ready commit landed inside this candidate budget.
    /// The historical bit survives live-Ready revocation, which is what
    /// separates proven-then-lost session teardown from a never-Ready
    /// deterministic establishment refusal.
    pub(crate) fn ready_committed_before(&self, deadline: StdInstant) -> bool {
        self.establishment_snapshot()
            .ready_at
            .is_some_and(|at| at <= deadline)
    }

    /// Keep transient send pressure as fallback evidence without giving
    /// it first-error precedence over the endpoint error that later ends
    /// the session. Local exhaustion is additionally preserved in its own
    /// first-error slot: earlier EMSGSIZE/budget/WouldBlock feedback is
    /// useful path detail but must not erase the health classification.
    pub(crate) fn record_recoverable_io_error(&self, error: std::io::Error) {
        self.record_recoverable_io_error_at(error, StdInstant::now());
    }

    pub(crate) fn record_recoverable_io_error_at(&self, error: std::io::Error, at: StdInstant) {
        let local_resource =
            meow_common::MeowError::Io(meow_common::rebuild_io_error_preserving_type(&error))
                .is_local_resource_error();
        if local_resource {
            let mut guard = self
                .local_resource_io_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_none() {
                *guard = Some(TimedIoError {
                    error: meow_common::rebuild_io_error_preserving_type(&error),
                    at,
                });
            }
        }
        let mut guard = self
            .recoverable_io_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(TimedIoError { error, at });
        }
    }

    pub(crate) fn attach_send_error_evidence(
        &self,
        evidence: meow_transport::datagram::SocketSendErrorEvidence,
    ) {
        *self
            .external_send_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(evidence);
    }

    fn external_terminal_send_error_before(
        &self,
        deadline: StdInstant,
    ) -> Option<(std::io::Error, StdInstant)> {
        let guard = self
            .external_send_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()?
            .terminal_before(deadline)
            .map(|(error, at)| (meow_common::rebuild_io_error_preserving_type(&error), at))
    }

    fn external_local_resource_send_error_before(
        &self,
        deadline: StdInstant,
    ) -> Option<(std::io::Error, StdInstant)> {
        let guard = self
            .external_send_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()?
            .local_resource_before(deadline)
            .map(|(error, at)| (meow_common::rebuild_io_error_preserving_type(&error), at))
    }

    fn external_recoverable_send_error_before(
        &self,
        deadline: StdInstant,
    ) -> Option<(std::io::Error, StdInstant)> {
        let guard = self
            .external_send_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()?
            .recoverable_before(deadline)
            .map(|(error, at)| (meow_common::rebuild_io_error_preserving_type(&error), at))
    }

    fn slot_error_before(
        slot: &std::sync::Mutex<Option<TimedIoError>>,
        deadline: StdInstant,
    ) -> Option<(std::io::Error, StdInstant)> {
        let guard = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let evidence = guard.as_ref()?;
        (evidence.at <= deadline).then(|| {
            (
                meow_common::rebuild_io_error_preserving_type(&evidence.error),
                evidence.at,
            )
        })
    }

    /// errno/kind/message of the recorded runtime I/O error. Pump-terminal
    /// evidence carries the write error's original observation time and
    /// therefore outranks both driver-consumption copies and recoverable
    /// pressure; among driver-local slots, fatal write evidence keeps its
    /// precedence over close-induced read errors.
    pub(crate) fn io_error_detail_before_with_terminal(
        &self,
        deadline: StdInstant,
    ) -> Option<(std::io::Error, bool)> {
        if let Some((error, _)) = self.external_terminal_send_error_before(deadline) {
            return Some((error, true));
        }
        for slot in [&self.terminal_io_error, &self.io_error] {
            if let Some((error, _)) = Self::slot_error_before(slot, deadline) {
                return Some((error, true));
            }
        }
        let external_local = self.external_local_resource_send_error_before(deadline);
        let driver_local = Self::slot_error_before(&self.local_resource_io_error, deadline);
        let local = match (external_local, driver_local) {
            (Some(external), Some((driver_error, driver_at))) => {
                if external.1 <= driver_at {
                    Some(external)
                } else {
                    Some((driver_error, driver_at))
                }
            }
            (Some(external), None) => Some(external),
            (None, Some(driver)) => Some(driver),
            (None, None) => None,
        };
        if let Some((error, _)) = local {
            return Some((error, false));
        }
        if let Some((error, _)) = self.external_recoverable_send_error_before(deadline) {
            return Some((error, false));
        }
        Self::slot_error_before(&self.recoverable_io_error, deadline)
            .map(|(error, _)| (error, false))
    }

    pub(crate) fn io_error_detail(&self) -> Option<std::io::Error> {
        self.io_error_detail_before_with_terminal(StdInstant::now())
            .map(|(error, _)| error)
    }

    pub(crate) fn record_shrink_hint(&self, inner: usize) {
        self.shrink_hint.store(inner, Ordering::Release);
    }

    pub(crate) fn shrink_hint(&self) -> Option<usize> {
        match self.shrink_hint.load(Ordering::Acquire) {
            0 => None,
            v => Some(v),
        }
    }

    pub(crate) fn record_http_status(&self, status: u16) {
        self.http_status
            .store(usize::from(status), Ordering::Release);
        self.stamp_terminal_evidence();
    }

    pub(crate) fn http_status(&self) -> Option<u16> {
        match self.http_status.load(Ordering::Acquire) {
            0 => None,
            v => u16::try_from(v).ok(),
        }
    }

    /// Whether the session reached Ready before exiting — the adapter's
    /// backoff policy keys on it: a proven-then-lost session redials
    /// immediately, an establishment failure caches.
    pub(crate) fn was_ready(&self) -> bool {
        self.class.load(Ordering::Acquire) & 0x80 != 0
    }

    pub(crate) fn mark(&self, class: ExitClass) {
        // `ready` means publishable *now*; the historical bit is the
        // post-mortem record. Both facts come from the same establishment
        // mutex as the terminal result, so cleanup can never erase or
        // invent the proven-session history through a caller-side race.
        let (evidence, ready_bit) = {
            let mut state = self
                .establishment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_none() {
                let fallback_at = self.terminal_at().unwrap_or_else(StdInstant::now);
                state.terminal = Some(TerminalEvidence {
                    class,
                    http_status: None,
                    at: fallback_at,
                });
            }
            state.ready = false;
            self.ready.store(false, Ordering::Release);
            let ready_bit = u8::from(state.ready_at.is_some()) << 7;
            (
                state.terminal.expect("terminal evidence installed"),
                ready_bit,
            )
        };
        self.stamp_terminal_evidence_at(evidence.at);
        self.class
            .store(evidence.class as u8 | ready_bit, Ordering::Release);
        self.notify_state();
    }

    pub(crate) fn terminal_at(&self) -> Option<StdInstant> {
        *self
            .terminal_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn mark_stopped(&self) {
        self.stop.mark();
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.stop.is_stopped()
    }

    /// Wait until endpoint teardown — including an injected write pump —
    /// has completed. Unlike [`terminal`](Self::terminal), this is the
    /// no-old-wire-emission barrier for a successor candidate.
    pub(crate) async fn quiesced(&self) {
        self.stop.wait().await;
    }

    fn notify_state(&self) {
        self.notify.notify_waiters();
        self.notify.notify_one();
    }

    pub(crate) async fn state_changed(&self) {
        self.notify.notified().await;
    }
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct TestUdpSnapshot {
    pub(crate) sockets: usize,
    pub(crate) port_in_use: bool,
    pub(crate) write_queue_len: Option<usize>,
    pub(crate) close_bit: Option<bool>,
}

/// Messages into the driver actor — the WG pump's mailbox shape.
pub(crate) enum MasqueMsg {
    DialTcp {
        remote: SocketAddr,
        display: String,
        reply: oneshot::Sender<Result<Box<dyn ProxyConn>>>,
    },
    UdpBind {
        has_v4: bool,
        has_v6: bool,
        reply: oneshot::Sender<Result<Box<dyn ProxyPacketConn>>>,
    },
    Shutdown,
    #[cfg(test)]
    TestUdpSnapshot {
        port: u16,
        reply: oneshot::Sender<TestUdpSnapshot>,
    },
}

/// The UDP endpoint the driver talks QUIC over. `Raw` is a connected
/// kernel socket; `Io` is an injected `dialer-proxy` front UDP
/// association whose peer is implicit — the same split hysteria2's
/// driver carries, over the same `SocketIo` contract.
pub(crate) enum MasqueSocket {
    Raw(UdpSocket),
    Io { io: Box<dyn TrackedSocketIo> },
}

impl MasqueSocket {
    async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Raw(socket) => socket.recv(buf).await,
            Self::Io { io } => {
                let mut rb = tokio::io::ReadBuf::new(buf);
                std::future::poll_fn(|cx| io.poll_recv(cx, &mut rb)).await?;
                Ok(rb.filled().len())
            }
        }
    }

    /// Non-blocking companion for drain passes; `Ok(None)` ends the
    /// batch.
    fn try_recv(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        match self {
            Self::Raw(socket) => match socket.try_recv(buf) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            },
            Self::Io { io } => try_poll_recv_once(&mut **io, buf),
        }
    }

    /// Non-blocking write. QUIC wire bytes are generated once by
    /// `conn.send` — a `WouldBlock` here must requeue, never drop. The
    /// `Io` arm polls once under a noop waker: `Pending` maps to
    /// `WouldBlock`, and the pass loop's idle-sleep cap re-attempts the
    /// outbox within milliseconds (the WG pump's answer to the same
    /// wake-source question).
    fn try_send(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Raw(socket) => socket.try_send(buf),
            Self::Io { io } => {
                let waker = std::task::Waker::noop();
                let mut cx = std::task::Context::from_waker(waker);
                match io.poll_send(&mut cx, buf) {
                    std::task::Poll::Ready(r) => r,
                    std::task::Poll::Pending => Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "injected endpoint send would block",
                    )),
                }
            }
        }
    }

    /// Commit write for the terminal H3 close. A raw kernel socket is
    /// already the synchronous boundary; a chained endpoint may only
    /// answer when its conn moves the datagram inline — an asynchronous
    /// or backlogged front refuses, and the caller drops the close
    /// rather than letting a write pump flush it past the revocation
    /// edge the commit was verified against.
    fn try_send_close(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Raw(socket) => socket.try_send(buf),
            Self::Io { io } => io.try_send_sync(buf),
        }
    }

    fn take_send_error(&mut self) -> Option<meow_transport::datagram::SocketSendError> {
        match self {
            Self::Raw(_) => None,
            Self::Io { io } => io.take_send_error(),
        }
    }

    fn take_size_rejection(&mut self) -> Option<meow_transport::datagram::SocketSendError> {
        match self {
            Self::Raw(_) => None,
            Self::Io { io } => io.take_size_rejection(),
        }
    }

    fn write_stop(&self) -> Option<meow_transport::datagram::SocketIoStop> {
        match self {
            Self::Raw(_) => None,
            Self::Io { io } => io.write_stop(),
        }
    }

    fn terminal_send_error(&mut self) -> Option<std::io::Error> {
        match self {
            Self::Raw(_) => None,
            Self::Io { io } => io.terminal_send_error(),
        }
    }

    fn send_error_evidence(&self) -> Option<meow_transport::datagram::SocketSendErrorEvidence> {
        match self {
            Self::Raw(_) => None,
            Self::Io { io } => io.send_error_evidence(),
        }
    }

    /// The write pump's own terminal failure with its original errno and
    /// pump-side observation instant. While this exists, a read-side error
    /// is the pump teardown's synthetic artifact — the read pump is
    /// aborted and the conn closed by the same terminal write — never
    /// independent path truth.
    fn write_terminal_cause(
        &mut self,
        fallback_at: StdInstant,
    ) -> Option<(std::io::Error, StdInstant)> {
        if let Some(evidence) = self.send_error_evidence() {
            if let Some((error, at)) = evidence.terminal_before(StdInstant::now()) {
                return Some((meow_common::rebuild_io_error_preserving_type(&error), at));
            }
        }
        self.terminal_send_error().map(|error| (error, fallback_at))
    }

    fn close(&mut self) {
        if let Self::Io { io } = self {
            io.close();
        }
    }
}

fn record_rejected_datagram(current: Option<usize>, rejected: usize) -> bool {
    current.is_none_or(|current| rejected < current)
}

/// Everything the driver needs at construction — resolved, parsed and
/// validated upstream so the actor never re-validates.
pub(crate) struct DriverInput {
    pub(crate) name: String,
    pub(crate) sni: String,
    pub(crate) identity: ClientIdentity,
    pub(crate) pin: ServerPin,
    pub(crate) socket: MasqueSocket,
    pub(crate) peer: SocketAddr,
    /// Tunnel source addresses per family (client-configured `ip`/`ipv6`).
    pub(crate) src_v4: Option<Ipv4Addr>,
    pub(crate) src_v6: Option<Ipv6Addr>,
    /// Inner MTU — config `mtu` within the spec range.
    pub(crate) inner_mtu: usize,
    /// Absolute session-establishment deadline. The adapter computes the
    /// candidate budget before driver construction; construction, spawn and
    /// first-poll latency all consume that same budget.
    pub(crate) handshake_deadline: StdInstant,
    /// TCP socket buffer bytes per direction.
    pub(crate) tcp_socket_buf: usize,
    /// Validated quiche congestion-control name; `None` keeps the
    /// default.
    pub(crate) congestion_control: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    Handshake,
    AwaitSettings,
    AwaitResponse,
    Advertising,
    Ready,
}

/// Spec §4 keepalive cadence. quiche 0.30 exposes the peer's transport
/// parameter but not the negotiated idle timeout, so derive the
/// effective timeout conservatively as `min(local configured, peer
/// advertised)`; a zero peer value means the peer imposes no constraint,
/// not that the local 30 s timeout disappeared. The ping point itself is
/// not a tick phase: every pass compares it against the absolute
/// elapsed time since the last wire activity.
fn keepalive_interval(conn: &quiche::Connection) -> Duration {
    let peer_idle_ms = conn
        .peer_transport_params()
        .map_or(0, |p| p.max_idle_timeout);
    keepalive_interval_from(LOCAL_IDLE_TIMEOUT_MS, peer_idle_ms)
}

fn keepalive_interval_from(local_idle_ms: u64, peer_idle_ms: u64) -> Duration {
    const CAP: Duration = Duration::from_secs(30);
    let effective_ms = if peer_idle_ms == 0 {
        local_idle_ms
    } else {
        local_idle_ms.min(peer_idle_ms)
    };
    let half = Duration::from_millis(effective_ms) / 2;
    half.min(CAP).max(Duration::from_millis(250))
}

/// Whether quiche's deadline has already passed. Checking this before
/// event selection is the starvation guard: a continuously ready
/// mailbox or socket may win every biased `select!`, but it cannot push
/// this service past the next bounded pass.
fn timer_deadline_expired(deadline: Option<StdInstant>, now: StdInstant) -> bool {
    deadline.is_some_and(|deadline| deadline <= now)
}

/// Stream-credit exhaustion is recoverable inside the session's total
/// establishment deadline. quiche surfaces it either as h3's own
/// `StreamBlocked` or as the transport `StreamLimit` wrapped by h3.
fn is_stream_credit_blocked(err: &h3::Error) -> bool {
    matches!(
        err,
        h3::Error::StreamBlocked | h3::Error::TransportError(quiche::Error::StreamLimit)
    )
}

/// RFC 9000 varint length for a value — the freeze subtracts the exact
/// framing overhead of this connection's quarter-stream id.
pub(crate) fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// The §6 freeze: inner MTU and viable families fixed at Ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FreezeOutcome {
    pub(crate) effective_mtu: usize,
    pub(crate) v4: bool,
    pub(crate) v6: bool,
}

/// `effective_mtu = min(configured, budget - varint(qsid) - varint(0))`
/// with checked subtraction; v4 viable at 576, v6 at 1280. Error when
/// no configured family is viable — the dual-stack degradation is a
/// successful outcome with `v6` false, never an error.
pub(crate) fn compute_freeze(
    configured_mtu: usize,
    budget: Option<usize>,
    qsid: u64,
    want_v4: bool,
    want_v6: bool,
) -> std::result::Result<FreezeOutcome, ()> {
    let Some(budget) = budget else { return Err(()) };
    let Some(inner) = budget.checked_sub(varint_len(qsid) + varint_len(0)) else {
        return Err(());
    };
    let effective_mtu = configured_mtu.min(inner);
    let v4 = want_v4 && effective_mtu >= 576;
    let v6 = want_v6 && effective_mtu >= 1280;
    if !v4 && !v6 {
        return Err(());
    }
    Ok(FreezeOutcome {
        effective_mtu,
        v4,
        v6,
    })
}

/// Short-header, packet-number, AEAD and DATAGRAM-frame overhead in
/// quiche 0.30's `dgram_max_writable_len` arithmetic. quiche does not
/// expose the peer's DATAGRAM frame parameter directly, but the
/// optimistic answer already includes that clamp; because a confirmed
/// PMTU is never larger than the probe-inflated recovery size, taking
/// the minimum preserves the peer clamp exactly.
fn confirmed_budget_from(optimistic: Option<usize>, pmtu: usize, dcid_len: usize) -> Option<usize> {
    let optimistic = optimistic?;
    let overhead = 1 + dcid_len + 4 + 16 + 3;
    let confirmed = pmtu.checked_sub(overhead)?;
    Some(optimistic.min(confirmed))
}

/// DATAGRAM payload budget derived from the confirmed path MTU rather
/// than `recovery.max_datagram_size()`, which PMTUD inflates with
/// still-unacknowledged probes.
fn confirmed_dgram_budget(conn: &quiche::Connection) -> Option<usize> {
    let optimistic = conn.dgram_max_writable_len()?;
    let mut paths = conn.path_stats();
    let active = paths
        .find(|stats| stats.active)
        .or_else(|| conn.path_stats().next())?;
    confirmed_budget_from(Some(optimistic), active.pmtu, conn.destination_id().len())
}

#[cfg(unix)]
fn is_message_too_large(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::EMSGSIZE)
}

#[cfg(windows)]
fn is_message_too_large(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(10040)
}

#[cfg(not(any(unix, windows)))]
fn is_message_too_large(_: &std::io::Error) -> bool {
    false
}

/// Inner-payload ceiling strictly below a kernel-rejected wire size.
/// The subtraction order matters: EMSGSIZE proves the failing size is
/// not viable, so the hint starts at `udp_len - 1`, then removes QUIC,
/// DATAGRAM-frame and MASQUE varint overhead.
fn rejected_datagram_hint(udp_len: usize, dcid_len: usize, qsid: u64) -> usize {
    udp_len.saturating_sub(1 + (1 + dcid_len + 4 + 16 + 3) + varint_len(qsid) + varint_len(0))
}

/// The wire half: everything QUIC/H3/DATAGRAM — the transport-agnostic
/// socket table never sees it, and it never touches the table except
/// through the `device` ingress the pass lends in (the WG pump's
/// ownership split, so the heartbeat closure can interleave wire
/// service into the long synchronous socket scans).
struct MasqueWire {
    name: String,
    conn: quiche::Connection,
    pin_failure: super::tls::PinFailure,
    socket: MasqueSocket,
    peer: SocketAddr,
    local: SocketAddr,
    h3: Option<h3::Connection>,
    stage: Stage,
    connect_stream: Option<u64>,
    capsule_parser: CapsuleParser,
    /// A CONNECT DATA drain stopped at the pass byte quota before
    /// `recv_body` reached Done. quiche does not re-arm the DATA event
    /// in that state, so the next pass must actively resume the stream.
    capsule_read_pending: bool,
    route: Vec<u8>,
    route_offset: usize,
    /// QUIC wire packets `conn.send` produced but the endpoint could
    /// not take yet — generated exactly once, so a stuffed kernel
    /// buffer requeues, never drops.
    outbox: VecDeque<(Bytes, Option<StdInstant>)>,
    recv_buf: Vec<u8>,
    send_buf: Vec<u8>,
    dgram_scratch: Vec<u8>,
    rx_last_service: StdInstant,
    /// Wire-side payload bytes for the service-yield budget.
    service_bytes: usize,
    ready_since: Option<StdInstant>,
    /// Last moment wire bytes moved in either direction — the absolute
    /// keepalive point measures quiet time from here.
    last_wire_activity: StdInstant,
    /// The spec's per-reason DATAGRAM drop counters.
    dg_unknown_stream: u64,
    dg_malformed: u64,
    dg_oversize_tx: u64,
    dg_oversize_rx: u64,
    /// The §6 freeze, measured at Ready — `None` while the session is
    /// still establishing, so pre-freeze ingress skips the ceiling.
    frozen_mtu: Option<usize>,
    /// The config-side inner MTU the freeze mins against the path.
    configured_mtu: usize,
    /// When the stage entered Advertising — the one-second IPv6 window
    /// runs from here, bounded externally by the session deadline.
    advertising_since: Option<StdInstant>,
    /// The outcome the driver applies to the netstack once — set at the
    /// Ready transition, consumed by the same pass.
    pending_freeze: Option<FreezeOutcome>,
    /// Final non-2xx CONNECT status that is ending establishment —
    /// copied into the verdict on exit.
    exit_http_status: Option<u16>,
    exit_http_status_at: Option<StdInstant>,
    dg_tx_queue_full: u64,
    /// The session's inner addresses, for the inbound destination
    /// check before packets enter the shared Device.
    inner_addrs: [Option<IpAddr>; 2],
    /// `true` once the `tx_queue` head has been validated and
    /// TTL-processed — flow-control retries re-encode the finished
    /// packet rather than decrementing it twice (spec §5). Cleared on
    /// every pop.
    tx_front_processed: bool,
    /// Per-reason IP validation drops, indexed by `IpRejection::index`.
    ip_drops: [u64; IP_REJECTION_KINDS],
    /// Wire-packet length whose send the kernel rejected as too large.
    /// The run loop turns it into the session-ending shrink verdict.
    rejected_udp_len: Option<usize>,
    /// Original EMSGSIZE/transport refusal belonging to
    /// `rejected_udp_len` — retained separately because probe-inflated
    /// refusals are dropped as loss and must not poison the exit verdict.
    rejected_udp_error: Option<std::io::Error>,
    /// Set only when the ingress datagram that produced `peer_error`
    /// provably contained no Initial or 0-RTT packet. quiche does not
    /// expose a close frame's packet-number space, so mixed or unknown
    /// provenance must never be promoted into permanent auth evidence.
    authenticated_close_evidence: bool,
    /// Shared verdict cell used to preserve the first typed endpoint
    /// error before bridge teardown can replace it with BrokenPipe.
    verdict: ExitVerdict,
    /// The candidate budget terminal publications are judged against.
    /// Carrying it here keeps recognition-time evidence and owner
    /// adjudication on one clock instead of inventing a second expiry
    /// entrance at the driver boundary.
    establishment_deadline: StdInstant,
}

/// Why the peer's H3 settings block the CONNECT — the spec §5 gate
/// evaluated before any request bytes leave: each arm is the stable
/// protocol-stage incompatibility the failure cache pins until
/// regeneration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsRejection {
    /// Peer never signalled Extended CONNECT.
    NoExtendedConnect,
    /// Draft and final H3 DATAGRAM settings both present, disagreeing.
    DatagramConflict,
    /// Neither setting carries the protocol's on-value 1.
    NoDatagramToken,
    /// The QUIC transport itself has no DATAGRAM capability.
    NoTransportDatagram,
    /// The path DATAGRAM budget leaves no positive inner payload after
    /// the quarter-stream and context varints.
    BudgetTooSmall,
}

/// The spec §5 SETTINGS gate, pure for mutation testing: the peer must
/// signal Extended CONNECT, carry a non-contradictory H3 DATAGRAM token
/// with value 1 in either its draft or final spelling, back it with
/// transport-level DATAGRAM, and leave positive inner room in the
/// current path budget. Returns the budget on success — the §6 freeze
/// re-measures at Ready with the real stream id.
pub(crate) fn evaluate_peer_settings(
    settings: &[(u64, u64)],
    extended_connect: bool,
    transport_budget: Option<usize>,
) -> std::result::Result<usize, SettingsRejection> {
    if !extended_connect {
        return Err(SettingsRejection::NoExtendedConnect);
    }
    let token = |wanted: u64| {
        settings
            .iter()
            .find(|(id, _)| *id == wanted)
            .map(|(_, value)| *value)
    };
    let final_v = token(H3_DATAGRAM_FINAL_SETTING);
    let draft_v = token(H3_DATAGRAM_DRAFT_SETTING);
    if let (Some(f), Some(d)) = (final_v, draft_v) {
        if f != d {
            return Err(SettingsRejection::DatagramConflict);
        }
    }
    if final_v.or(draft_v) != Some(1) {
        return Err(SettingsRejection::NoDatagramToken);
    }
    let Some(budget) = transport_budget else {
        return Err(SettingsRejection::NoTransportDatagram);
    };
    // Minimal framing overhead: the shortest quarter-stream varint and
    // the context varint are one byte each — a path that cannot fit one
    // payload byte past them forwards nothing, whatever the stream id.
    if budget.checked_sub(2).is_none_or(|inner| inner == 0) {
        return Err(SettingsRejection::BudgetTooSmall);
    }
    Ok(budget)
}

#[derive(Clone, Copy)]
struct CapsuleDrainContext<'a> {
    name: &'a str,
    verdict: &'a ExitVerdict,
    peer: SocketAddr,
    establishment_deadline: StdInstant,
}

impl MasqueWire {
    /// Feed one wire datagram into quiche. The pin callback fires
    /// inside the TLS handshake *within* `recv` — the run loop checks
    /// it before any close classification, so a pin failure never
    /// surfaces as a generic network error.
    fn accept_wire(&mut self, n: usize) {
        let info = quiche::RecvInfo {
            from: self.peer,
            to: self.local,
        };
        let had_peer_error = self.conn.peer_error().is_some();
        let provenance_safe =
            !had_peer_error && close_provenance_excludes_initial(&self.recv_buf[..n]);
        if let Err(e) = self.conn.recv(&mut self.recv_buf[..n], info) {
            if !self.pin_failure.mismatched() {
                debug!("masque {}: quiche recv error: {e}", self.name);
            }
        }
        if !had_peer_error && self.conn.peer_error().is_some() {
            self.authenticated_close_evidence = provenance_safe;
            if peer_refused_client_certificate(
                &self.conn,
                self.conn.is_established()
                    && self.ready_since.is_none()
                    && self.authenticated_close_evidence,
            ) {
                self.verdict.publish_terminal_evidence(
                    ExitClass::Auth,
                    None,
                    Some(self.establishment_deadline),
                );
                #[cfg(test)]
                run_cert_refusal_ingress_test_hook(self.peer);
            }
        }
        self.service_bytes += n;
        self.last_wire_activity = StdInstant::now();
    }

    /// Move every complete received QUIC DATAGRAM into the inner
    /// stack. Unknown-stream, malformed, truncated or empty datagrams
    /// drop individually with reason counters — one bad frame never
    /// poisons the session (RFC 9297's unreliable-fragment contract).
    fn drain_datagrams(&mut self, device: &mut ChannelDevice) {
        loop {
            let n = match self.conn.dgram_recv(&mut self.dgram_scratch) {
                Ok(n) => n,
                // quiche has already popped the oversize datagram when
                // it reports BufferTooShort — ending the round here
                // strands every legal frame behind it until the next
                // outer packet arrives. Count and keep draining.
                Err(quiche::Error::BufferTooShort) => {
                    self.dg_oversize_rx += 1;
                    continue;
                }
                Err(_) => break,
            };
            match decode_ip_datagram(&self.dgram_scratch[..n]) {
                Ok((stream, packet)) if Some(stream) == self.connect_stream => {
                    if packet.is_empty() {
                        self.dg_malformed += 1;
                        continue;
                    }
                    // Spec §4: no inner receive before Ready — nothing
                    // may stage inbound traffic past authentication.
                    if self.stage != Stage::Ready {
                        continue;
                    }
                    // Structural validation and the session-address
                    // check complete before the packet enters the
                    // shared Device (spec §5) — smoltcp's own ingress
                    // would drop most of these silently, but the spec
                    // wants the reasons counted here.
                    if let Err(reason) =
                        validate_inbound(packet, &self.inner_addrs, self.frozen_mtu)
                    {
                        self.ip_drops[reason.index()] += 1;
                        continue;
                    }
                    // `Bytes::copy_from_slice` — the device queue owns
                    // refcounted storage and smoltcp offers no
                    // borrowed-packet ingress; the scratch must stay
                    // reusable for the next frame.
                    let len = packet.len();
                    device.push_rx(Bytes::copy_from_slice(packet));
                    self.service_bytes += len;
                }
                Ok(_) => self.dg_unknown_stream += 1,
                Err(_) => self.dg_malformed += 1,
            }
        }
    }

    /// One non-blocking ingress batch. A short batch is the endpoint
    /// reporting quiet — the everyday exit.
    fn drain_wire(&mut self, device: &mut ChannelDevice) -> usize {
        let mut spent = 0usize;
        for _ in 0..RX_BATCH {
            match self.socket.try_recv(&mut self.recv_buf) {
                Ok(Some(n)) => {
                    spent += 1;
                    self.accept_wire(n);
                }
                Ok(None) => break,
                Err(e) => {
                    debug!("masque {}: endpoint recv error: {e}", self.name);
                    self.verdict.record_io_error(e);
                    break;
                }
            }
        }
        if spent > 0 {
            self.drain_datagrams(device);
        }
        spent
    }

    /// The flood loop — drain until quiet, bounded against livelock.
    fn drain_wire_flood(&mut self, device: &mut ChannelDevice) -> usize {
        let mut spent = 0usize;
        loop {
            let got = self.drain_wire(device);
            spent += got;
            if got < RX_BATCH || spent >= RX_PASS_CAP {
                self.rx_last_service = StdInstant::now();
                return spent;
            }
        }
    }

    fn rx_heartbeat(&mut self, device: &mut ChannelDevice) {
        if self.rx_last_service.elapsed() >= RX_SERVICE_INTERVAL {
            self.drain_wire_flood(device);
        }
    }

    /// `device.tx_queue` → QUIC DATAGRAM frames. Encoding is
    /// `varint(stream/4) || varint(0) || packet` in shortest legal
    /// form, written into the reusable scratch — the hot path
    /// allocates nothing per packet. Flow control (`Done`) leaves the
    /// queue head in place (lossless backpressure); an oversize
    /// packet drops with its reason counter rather than wedging every
    /// successor behind it.
    fn drain_device_tx(&mut self, device: &mut ChannelDevice) {
        let Some(stream) = self.connect_stream else {
            // Pre-Ready inner packets park in tx_queue — the WG pump's
            // pre-handshake shape.
            return;
        };
        let Some(budget) = confirmed_dgram_budget(&self.conn) else {
            return;
        };
        for _ in 0..TX_DRAIN_BUDGET {
            // Validate and TTL-process the queue head exactly once —
            // the in-place mutation survives flow-control retries
            // because the same Vec stays at the head, so a `Done`
            // retry re-encodes the finished packet rather than
            // decrementing it twice (spec §5).
            if !self.tx_front_processed {
                let Some(pkt) = device.tx_queue.front_mut() else {
                    break;
                };
                match process_outbound(pkt) {
                    Ok(()) => self.tx_front_processed = true,
                    Err(reason) => {
                        self.ip_drops[reason.index()] += 1;
                        self.pop_tx_head(device);
                        continue;
                    }
                }
            }
            let Some(pkt) = device.tx_queue.front() else {
                break;
            };
            if pkt.len() + 16 > self.dgram_scratch.len() {
                self.dgram_scratch.resize(pkt.len() + 16, 0);
            }
            let Ok(frame) = encode_ip_datagram_into(stream, pkt, &mut self.dgram_scratch) else {
                self.dg_oversize_tx += 1;
                self.pop_tx_head(device);
                continue;
            };
            if frame > budget {
                // Permanently oversize for this path — drop with the
                // reason counted; inner TCP retransmits, UDP loss is
                // the contract.
                self.dg_oversize_tx += 1;
                self.pop_tx_head(device);
                continue;
            }
            match self.conn.dgram_send(&self.dgram_scratch[..frame]) {
                Ok(()) => {
                    let sent_len = device.tx_queue.front().expect("front checked").len();
                    self.service_bytes += sent_len;
                    self.pop_tx_head(device);
                }
                Err(quiche::Error::Done) => {
                    self.dg_tx_queue_full += 1;
                    break;
                }
                Err(quiche::Error::BufferTooShort) => {
                    self.dg_oversize_tx += 1;
                    self.pop_tx_head(device);
                }
                Err(e) => {
                    debug!("masque {}: dgram_send error: {e}", self.name);
                    break;
                }
            }
        }
    }

    /// Remove the `tx_queue` head, return its buffer to the pool and
    /// mark the next head unprocessed — the single pop path every
    /// drain outcome shares, so the process-once flag can never leak
    /// across packets.
    fn pop_tx_head(&mut self, device: &mut ChannelDevice) {
        let dropped = device.tx_queue.pop_front().expect("front checked");
        device.return_tx_buf(dropped);
        self.tx_front_processed = false;
    }

    fn note_async_send_feedback(
        &mut self,
        feedback: meow_transport::datagram::SocketSendError,
    ) -> bool {
        if is_message_too_large(&feedback.error) {
            debug!(
                "masque {}: endpoint rejected a {}-byte wire datagram as too large",
                self.name, feedback.packet_len
            );
            if record_rejected_datagram(self.rejected_udp_len, feedback.packet_len) {
                // One pump batch can contain several size refusals.
                // The smallest rejected datagram is the conservative
                // path truth; keeping only the first can re-inflate
                // the shrink hint above an already proven rejection.
                self.rejected_udp_len = Some(feedback.packet_len);
                self.rejected_udp_error = Some(feedback.error);
            }
        } else {
            debug!(
                "masque {}: asynchronous endpoint send error: {}",
                self.name, feedback.error
            );
            if feedback.terminal {
                self.verdict.record_io_error(feedback.error);
            } else {
                self.verdict.record_recoverable_io_error(feedback.error);
            }
        }
        feedback.terminal
    }

    /// Outbox flush, non-blocking — the WG pump's proven shape, plus
    /// the pacing gate: a head whose `SendInfo.at` is still in the
    /// future stops the drain (and the run loop arms a wake for it,
    /// never an actor-exclusive sleep).
    fn flush_outbox(&mut self, cancelled: &mut impl FnMut() -> bool) {
        // An asynchronous bridge reports a rejection after the datagram
        // was accepted: consume it here with the exact length the pump
        // rejected. Never charge it to the current outbox head.
        while let Some(feedback) = self.socket.take_send_error() {
            if self.note_async_send_feedback(feedback) {
                return;
            }
        }
        // Size refusals additionally live outside the bounded ordinary
        // feedback queue; a full queue must not erase the smallest PMTU
        // rejection before QUIC consumes it.
        while let Some(feedback) = self.socket.take_size_rejection() {
            let _ = self.note_async_send_feedback(feedback);
        }
        while let Some((front, at)) = self.outbox.front() {
            if cancelled() {
                return;
            }
            if at.is_some_and(|at| at > StdInstant::now()) {
                return;
            }
            match self.socket.try_send(front) {
                Ok(_) => {
                    self.service_bytes += front.len();
                    self.last_wire_activity = StdInstant::now();
                    self.outbox.pop_front();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(e) if is_message_too_large(&e) => {
                    let len = front.len();
                    debug!(
                        "masque {}: kernel rejected a {len}-byte wire datagram as too large",
                        self.name
                    );
                    if record_rejected_datagram(self.rejected_udp_len, len) {
                        self.rejected_udp_len = Some(len);
                        self.rejected_udp_error = Some(e);
                    }
                    self.outbox.pop_front();
                    return;
                }
                Err(e) => {
                    // The synchronous error instant belongs to the kernel
                    // return edge. Capture it before classification, log
                    // rendering, or any test hook can block; deadline
                    // adjudication must never lose the errno merely because
                    // a synchronous log sink crossed the candidate budget.
                    let observed_at = StdInstant::now();
                    let typed = meow_common::MeowError::Io(
                        meow_common::rebuild_io_error_preserving_type(&e),
                    );
                    if typed.is_per_packet_payload_budget() {
                        // The front refused this datagram's shape, not the
                        // association: UDP loss semantics, then the next
                        // packet gets its chance.
                        let detail = e.to_string();
                        self.verdict.record_recoverable_io_error_at(e, observed_at);
                        debug!(
                            "masque {}: endpoint payload-budget refusal: {detail}",
                            self.name
                        );
                        self.outbox.pop_front();
                        continue;
                    }
                    if typed.is_local_resource_error() {
                        // Kernel/front pressure is transient congestion:
                        // leave the datagram at the head so the association
                        // can recover rather than converting it to loss or
                        // a terminal remote failure.
                        let detail = e.to_string();
                        self.verdict.record_recoverable_io_error_at(e, observed_at);
                        #[cfg(test)]
                        run_sync_send_test_hook();
                        debug!(
                            "masque {}: endpoint local send pressure: {detail}",
                            self.name
                        );
                        return;
                    }
                    let detail = e.to_string();
                    self.verdict.record_io_error_at(e, observed_at);
                    debug!("masque {}: endpoint send error: {detail}", self.name);
                    self.outbox.pop_front();
                }
            }
        }
    }

    /// Produce what quiche wants on the wire into the outbox, then
    /// flush it. Two hard stops make the queue bounded: the packet cap
    /// — a blocked socket must throttle further growth at the quiche
    /// boundary, where loss recovery and flow control apply the
    /// backpressure — and the pacing instant, since pulling past a
    /// future `at` would only requeue the same bytes further out.
    fn flush_quic(&mut self, cancelled: &mut impl FnMut() -> bool) {
        loop {
            if cancelled() {
                return;
            }
            if self.outbox.len() >= OUTBOX_CAP_PACKETS {
                break;
            }
            if let Some((_, Some(at))) = self.outbox.back() {
                if *at > StdInstant::now() {
                    break;
                }
            }
            let (write, info) = match self.conn.send(&mut self.send_buf) {
                Ok(v) => v,
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    debug!("masque {}: quiche send error: {e}", self.name);
                    break;
                }
            };
            let at = (info.at > StdInstant::now()).then_some(info.at);
            self.outbox
                .push_back((Bytes::copy_from_slice(&self.send_buf[..write]), at));
        }
        self.flush_outbox(cancelled);
    }

    /// Poll H3 events and advance the session stage machine. Returns
    /// the exit verdict when the session is definitively over.
    fn pump_h3(&mut self) -> Option<(ExitClass, bool)> {
        if self.conn.is_established() && self.h3.is_none() {
            if self.conn.application_proto() != b"h3" {
                warn!("masque {}: ALPN is not h3", self.name);
                return Some((ExitClass::Incompatible, false));
            }
            let mut h3_config = match h3::Config::new() {
                Ok(c) => c,
                Err(e) => {
                    debug!("masque {}: h3 config: {e}", self.name);
                    return Some((ExitClass::Network, false));
                }
            };
            h3_config.enable_extended_connect(true);
            match h3::Connection::with_transport(&mut self.conn, &h3_config) {
                Ok(h) => {
                    self.h3 = Some(h);
                    self.stage = Stage::AwaitSettings;
                }
                Err(e) => {
                    debug!("masque {}: h3 setup: {e}", self.name);
                    return Some((ExitClass::Network, false));
                }
            }
        }
        let h3 = self.h3.as_mut()?;
        // One pump pass shares a single capsule-drain byte quota: the
        // resume entry and the DATA-event entry both consume from it,
        // so a round can never move more than CAPSULE_DRAIN_ROUND_BYTES
        // of CONNECT body no matter how the input fragments.
        let mut capsule_budget = CAPSULE_DRAIN_ROUND_BYTES;
        if self.capsule_read_pending {
            if let Some(stream_id) = self.connect_stream {
                let (class, pending) = Self::drain_capsules(
                    CapsuleDrainContext {
                        name: &self.name,
                        verdict: &self.verdict,
                        peer: self.peer,
                        establishment_deadline: self.establishment_deadline,
                    },
                    h3,
                    &mut self.conn,
                    &mut self.capsule_parser,
                    stream_id,
                    &mut capsule_budget,
                );
                self.capsule_read_pending = pending;
                if class.is_some() {
                    return class.map(|class| (class, false));
                }
            } else {
                self.capsule_read_pending = false;
            }
        }
        loop {
            match h3.poll(&mut self.conn) {
                Ok((stream_id, h3::Event::Headers { list, .. })) => {
                    if Some(stream_id) != self.connect_stream {
                        continue;
                    }
                    // Exactly one HEADERS block may be the final CONNECT
                    // response. RFC 9114 §4.4 permits only DATA once that
                    // response has succeeded, so a later HEADERS frame is a
                    // connection error rather than a second response gate.
                    if self.stage != Stage::AwaitResponse {
                        self.verdict.publish_terminal_evidence(
                            ExitClass::Incompatible,
                            None,
                            Some(self.establishment_deadline),
                        );
                        #[cfg(test)]
                        run_protocol_recognition_test_hook(self.peer);
                        warn!(
                            "masque {}: HEADERS on completed CONNECT stream (H3_FRAME_UNEXPECTED)",
                            self.name
                        );
                        return Some((ExitClass::Incompatible, true));
                    }
                    let Some(status) = connect_response_status(&list) else {
                        self.verdict.publish_terminal_evidence(
                            ExitClass::Incompatible,
                            None,
                            Some(self.establishment_deadline),
                        );
                        #[cfg(test)]
                        run_protocol_recognition_test_hook(self.peer);
                        warn!("masque {}: CONNECT response has no status", self.name);
                        return Some((ExitClass::Incompatible, false));
                    };
                    if (100..200).contains(&status) {
                        continue;
                    }
                    if !(200..300).contains(&status) {
                        // Spec §4/§8 typed classification: explicit
                        // authentication refusals are their own class;
                        // 429 and non-deterministic 5xx back off as
                        // network-class; every other final non-2xx —
                        // including the 501 mihomo uses for an
                        // unimplemented cf-connect-ip — is deterministic.
                        let class = match status {
                            401 | 403 | 407 => ExitClass::Auth,
                            429 => ExitClass::Network,
                            500..=599 if status != 501 => ExitClass::Network,
                            _ => ExitClass::Incompatible,
                        };
                        let evidence = self.verdict.publish_terminal_evidence(
                            class,
                            Some(status),
                            Some(self.establishment_deadline),
                        );
                        if evidence.http_status == Some(status) {
                            self.exit_http_status = Some(status);
                            self.exit_http_status_at = Some(evidence.at);
                        }
                        warn!("masque {}: CONNECT returned status {status}", self.name);
                        return Some((class, false));
                    }
                    // Spec §5: a final response carrying
                    // `capsule-protocol` must spell `?1` — an explicit
                    // `?0` (or any other value) is the peer refusing the
                    // capsule contract, not a session to advertise on.
                    if let Some(value) = list
                        .iter()
                        .find(|h| h.name() == b"capsule-protocol")
                        .map(quiche::h3::NameValue::value)
                    {
                        if value != b"?1" {
                            self.verdict.publish_terminal_evidence(
                                ExitClass::Incompatible,
                                None,
                                Some(self.establishment_deadline),
                            );
                            #[cfg(test)]
                            run_capsule_refusal_test_hook(self.peer);
                            warn!(
                                "masque {}: CONNECT response refuses the capsule contract",
                                self.name
                            );
                            return Some((ExitClass::Incompatible, false));
                        }
                    }
                    debug!(
                        "masque {}: CONNECT established (status {status})",
                        self.name
                    );
                    self.stage = Stage::Advertising;
                    self.advertising_since = Some(StdInstant::now());
                }
                Ok((stream_id, h3::Event::Data)) => {
                    if Some(stream_id) != self.connect_stream {
                        continue;
                    }
                    let (class, pending) = Self::drain_capsules(
                        CapsuleDrainContext {
                            name: &self.name,
                            verdict: &self.verdict,
                            peer: self.peer,
                            establishment_deadline: self.establishment_deadline,
                        },
                        h3,
                        &mut self.conn,
                        &mut self.capsule_parser,
                        stream_id,
                        &mut capsule_budget,
                    );
                    self.capsule_read_pending = pending;
                    if class.is_some() {
                        return class.map(|class| (class, false));
                    }
                }
                Ok((stream_id, h3::Event::Finished)) => {
                    if Some(stream_id) == self.connect_stream {
                        self.capsule_read_pending = false;
                        // Spec section 5: a FIN landing inside an
                        // incomplete capsule TLV is a protocol error,
                        // not a clean session end. `finish` adjudicates
                        // — the parser is spent either way once the
                        // CONNECT stream ends.
                        let parser =
                            std::mem::replace(&mut self.capsule_parser, CapsuleParser::new());
                        if parser.finish().is_err() {
                            self.verdict.publish_terminal_evidence(
                                ExitClass::Incompatible,
                                None,
                                Some(self.establishment_deadline),
                            );
                            #[cfg(test)]
                            run_protocol_recognition_test_hook(self.peer);
                            warn!(
                                "masque {}: CONNECT FIN inside an incomplete capsule TLV",
                                self.name
                            );
                            return Some((ExitClass::Incompatible, false));
                        }
                        debug!("masque {}: CONNECT stream finished", self.name);
                        return Some((ExitClass::Network, false));
                    }
                }
                Ok((stream_id, h3::Event::Reset(_))) => {
                    if Some(stream_id) == self.connect_stream {
                        self.capsule_read_pending = false;
                        debug!("masque {}: CONNECT stream reset", self.name);
                        return Some((ExitClass::Network, false));
                    }
                }
                Ok((_, h3::Event::GoAway)) => {
                    debug!("masque {}: H3 GOAWAY", self.name);
                    return Some((ExitClass::Network, false));
                }
                Ok((_, h3::Event::PriorityUpdate)) => {}
                Err(h3::Error::Done) => break,
                Err(e) => {
                    self.verdict.publish_terminal_evidence(
                        ExitClass::Incompatible,
                        None,
                        Some(self.establishment_deadline),
                    );
                    #[cfg(test)]
                    run_protocol_recognition_test_hook(self.peer);
                    warn!("masque {}: malformed H3 wire input: {e}", self.name);
                    return Some((ExitClass::Incompatible, false));
                }
            }
        }

        // Settings → send CONNECT. The spec §5 gate: Extended CONNECT,
        // a non-contradictory DATAGRAM token, transport capability and a
        // positive inner budget — every arm a deterministic
        // incompatibility the failure cache can pin.
        if self.stage == Stage::AwaitSettings && h3.peer_settings_raw().is_some() {
            let settings = h3.peer_settings_raw().unwrap_or_default().to_vec();
            let extended = h3.extended_connect_enabled_by_peer();
            let budget = confirmed_dgram_budget(&self.conn);
            if let Err(reason) = evaluate_peer_settings(&settings, extended, budget) {
                self.verdict.publish_terminal_evidence(
                    ExitClass::Incompatible,
                    None,
                    Some(self.establishment_deadline),
                );
                #[cfg(test)]
                run_settings_refusal_test_hook(self.peer);
                warn!(
                    "masque {}: peer settings fail the CONNECT gate: {reason:?}",
                    self.name
                );
                return Some((ExitClass::Incompatible, false));
            }
            let headers = connect_headers();
            match h3.send_request(&mut self.conn, &headers, false) {
                Ok(stream) => {
                    self.connect_stream = Some(stream);
                    self.stage = Stage::AwaitResponse;
                }
                Err(e) if is_stream_credit_blocked(&e) => {}
                Err(e) => {
                    debug!("masque {}: CONNECT send failed: {e}", self.name);
                    return Some((ExitClass::Network, false));
                }
            }
        }

        // ROUTE_ADVERTISEMENT — exactly one per connection, both
        // families always, as capsule bytes down the CONNECT body.
        if self.stage == Stage::Advertising {
            while self.route_offset < self.route.len() {
                match h3.send_body(
                    &mut self.conn,
                    self.connect_stream
                        .expect("advertising implies connect stream"),
                    &self.route[self.route_offset..],
                    false,
                ) {
                    Ok(written) => {
                        self.route_offset += written;
                        if written == 0 {
                            break;
                        }
                    }
                    Err(h3::Error::Done) => break,
                    Err(e) => {
                        debug!("masque {}: ROUTE_ADVERTISEMENT send failed: {e}", self.name);
                        return Some((ExitClass::Network, false));
                    }
                }
            }
            if self.route_offset == self.route.len() {
                let qsid = self.connect_stream.expect("advertising implies stream") / 4;
                let want_v4 = self.inner_addrs[0].is_some();
                let want_v6 = self.inner_addrs[1].is_some();
                let outcome = compute_freeze(
                    self.configured_mtu,
                    confirmed_dgram_budget(&self.conn),
                    qsid,
                    want_v4,
                    want_v6,
                );
                let v6_viable = outcome.as_ref().ok().is_some_and(|o| o.v6);
                // Spec §6: with IPv6 configured, keep driving probes,
                // ACKs and timers inside Advertising for up to one
                // second — PMTUD growth past the 1280 floor publishes
                // immediately; the window ending judges by the current
                // capability. The session deadline bounds the wait.
                let window_open = want_v6
                    && !v6_viable
                    && self
                        .advertising_since
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(1));
                if !window_open {
                    match outcome {
                        Ok(freeze) => {
                            self.pending_freeze = Some(freeze);
                            self.stage = Stage::Ready;
                        }
                        Err(()) => {
                            warn!(
                                "masque {}: path budget supports no configured family",
                                self.name
                            );
                            return Some((ExitClass::Incompatible, false));
                        }
                    }
                }
            }
        }
        None
    }

    /// Feed the CONNECT stream's body bytes into the incremental
    /// capsule parser: state survives DATA fragmentation, unknown
    /// capsules stream-skip, a FIN inside an incomplete TLV is a
    /// protocol error. An associated function over split borrows —
    /// `pump_h3` already holds `h3` when it calls in.
    fn drain_capsules(
        cx: CapsuleDrainContext<'_>,
        h3: &mut h3::Connection,
        conn: &mut quiche::Connection,
        parser: &mut CapsuleParser,
        stream_id: u64,
        round_remaining: &mut usize,
    ) -> (Option<ExitClass>, bool) {
        let CapsuleDrainContext {
            name,
            verdict,
            peer,
            establishment_deadline,
        } = cx;
        #[cfg(not(test))]
        let _ = peer;
        let mut buf = [0u8; 8192];
        let mut events = Vec::new();
        // The byte quota bounds one pass, but it is not a completion
        // signal: only `recv_body` returning Done re-arms quiche's DATA
        // event. The bool therefore means "resume this stream next
        // pass", whether or not another event ever arrives.
        loop {
            if *round_remaining == 0 {
                return (None, true);
            }
            events.clear();
            // The final read of a round is clipped to the remaining
            // quota — the cap is on bytes consumed, not read calls.
            let cap = buf.len().min(*round_remaining);
            match h3.recv_body(conn, stream_id, &mut buf[..cap]) {
                Ok(read) if read > 0 => {
                    *round_remaining -= read;
                    match parser.feed(&buf[..read], &mut events) {
                        Ok(()) => {
                            // Control capsules are advisory for this client
                            // in phase 2 — parsed for protocol correctness,
                            // not acted on; the initial ROUTE_ADVERTISEMENT
                            // is the only send-side contract.
                        }
                        Err(e) => {
                            verdict.publish_terminal_evidence(
                                ExitClass::Incompatible,
                                None,
                                Some(establishment_deadline),
                            );
                            #[cfg(test)]
                            run_protocol_recognition_test_hook(peer);
                            warn!("masque {name}: capsule protocol error: {e}");
                            return (Some(ExitClass::Incompatible), false);
                        }
                    }
                }
                Ok(_) => {}
                Err(h3::Error::Done) => return (None, false),
                Err(e) => {
                    verdict.publish_terminal_evidence(
                        ExitClass::Incompatible,
                        None,
                        Some(establishment_deadline),
                    );
                    #[cfg(test)]
                    run_protocol_recognition_test_hook(peer);
                    warn!("masque {name}: CONNECT body read error: {e}");
                    return (Some(ExitClass::Incompatible), false);
                }
            }
        }
    }
}

/// The actor. Constructed by [`spawn_driver`] before the `tokio::spawn`
/// so setup failures reach the caller — the WG pump's shape.
pub(crate) struct MasqueDriver {
    wire: MasqueWire,
    device: ChannelDevice,
    stack: OutboundStack,
    rx: mpsc::Receiver<MasqueMsg>,
    wake: Arc<tokio::sync::Notify>,
    verdict: ExitVerdict,
    handshake_deadline: StdInstant,
    handshake_timeout: Duration,
    /// Socket-service payload bytes since the last yield; the yield
    /// check sums it with the wire half's counter — exactly the
    /// single-counter total the WG pump accumulates.
    last_service_bytes: usize,
    last_service_passes: usize,
    /// Admissions held before Ready — the spec §4 session boundary.
    /// Bounded like the mailbox; overflow is a local resource error,
    /// never an unbounded wait. Replayed in order at the freeze.
    pending_admissions: VecDeque<MasqueMsg>,
    /// Generation cancellation shared with the adapter: any advance
    /// past the value current at spawn ends this actor as Shutdown,
    /// even if a dialer still holds the mailbox sender.
    cancel: Option<tokio::sync::watch::Receiver<u64>>,
    /// Per-round owner cancellation. Unlike mailbox close this edge is
    /// explicit even while another clone of the sender remains alive.
    round_cancel: Option<tokio::sync::watch::Receiver<u64>>,
    /// Generation value the driver was spawned under, retained because a
    /// probe cloned mid-pass must compare values rather than depend on
    /// the clone's own observed-version state.
    cancel_generation: Option<u64>,
    /// Latched cancellation observation — `watch::Receiver::has_changed`
    /// consumes the edge, so the first observation must stick for every
    /// later admission, reply and loop-pass check.
    cancel_observed: bool,
    /// Injected front write-pump completion. It is a wake edge while the
    /// driver runs and the teardown barrier before the terminal verdict
    /// is published.
    write_stop: Option<meow_transport::datagram::SocketIoStop>,
    /// Configured inner addresses and TCP buffer sizing, retained for
    /// the freeze-time netstack construction.
    input_src_v4: Option<Ipv4Addr>,
    input_src_v6: Option<Ipv6Addr>,
    tcp_socket_buf: usize,
}

#[cfg(test)]
type TestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
thread_local! {
    static READY_INSTALL_TEST_PAUSE: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
    static READY_COMMIT_TEST_HOOK: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
    static SYNC_SEND_TEST_HOOK: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn install_ready_commit_test_hook(hook: TestHook) {
    READY_COMMIT_TEST_HOOK.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
fn run_ready_commit_test_hook() {
    let hook = READY_COMMIT_TEST_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(all(test, any(unix, windows)))]
fn install_sync_send_test_hook(hook: TestHook) {
    SYNC_SEND_TEST_HOOK.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
fn run_sync_send_test_hook() {
    let hook = SYNC_SEND_TEST_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn pause_after_ready_installation_for_test() {
    READY_INSTALL_TEST_PAUSE.with(|pause| {
        if let Some(delay) = pause.get() {
            std::thread::sleep(delay);
        }
    });
}

#[cfg(test)]
type PeerTestHook = Option<(SocketAddr, TestHook)>;

#[cfg(test)]
static CAPSULE_REFUSAL_TEST_HOOK: std::sync::Mutex<PeerTestHook> = std::sync::Mutex::new(None);

#[cfg(test)]
static SETTINGS_REFUSAL_TEST_HOOK: std::sync::Mutex<PeerTestHook> = std::sync::Mutex::new(None);

#[cfg(test)]
static CERT_REFUSAL_INGRESS_TEST_HOOK: std::sync::Mutex<PeerTestHook> = std::sync::Mutex::new(None);

#[cfg(test)]
static PROTOCOL_RECOGNITION_TEST_HOOK: std::sync::Mutex<Vec<(SocketAddr, TestHook)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CLOSE_EGRESS_TEST_HOOK: std::sync::Mutex<Vec<(SocketAddr, TestHook)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CLOSE_COMMIT_TEST_HOOK: std::sync::Mutex<Vec<(SocketAddr, TestHook)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CLOSE_EGRESS_PACED_OUTBOX_PEERS: std::sync::Mutex<Vec<SocketAddr>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CLOSE_EGRESS_EXPIRED_DEADLINE_PEERS: std::sync::Mutex<Vec<SocketAddr>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn set_capsule_refusal_test_hook(peer: SocketAddr, hook: TestHook) {
    *CAPSULE_REFUSAL_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((peer, hook));
}

#[cfg(test)]
pub(crate) fn set_settings_refusal_test_hook(peer: SocketAddr, hook: TestHook) {
    *SETTINGS_REFUSAL_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((peer, hook));
}

#[cfg(test)]
pub(crate) fn set_cert_refusal_ingress_test_hook(peer: SocketAddr, hook: TestHook) {
    *CERT_REFUSAL_INGRESS_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((peer, hook));
}

#[cfg(test)]
pub(crate) fn set_protocol_recognition_test_hook(peer: SocketAddr, hook: TestHook) {
    PROTOCOL_RECOGNITION_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((peer, hook));
}

#[cfg(test)]
pub(crate) fn set_close_egress_test_hook(peer: SocketAddr, hook: TestHook) {
    CLOSE_EGRESS_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((peer, hook));
}

#[cfg(test)]
pub(crate) fn set_close_commit_test_hook(peer: SocketAddr, hook: TestHook) {
    CLOSE_COMMIT_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((peer, hook));
}

/// Interposition exactly before the close commit's serialized
/// verification — outside every revocation read guard, so the hook may
/// itself advance the generation or consume time without deadlocking
/// the commit it precedes.
#[cfg(test)]
fn run_close_commit_test_hook(peer: SocketAddr) {
    let hook = {
        let mut guard = CLOSE_COMMIT_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(expected, _)| *expected == peer)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
pub(crate) fn pace_close_outbox_for_test(peer: SocketAddr) {
    CLOSE_EGRESS_PACED_OUTBOX_PEERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(peer);
}

#[cfg(test)]
pub(crate) fn expire_close_deadline_for_test(peer: SocketAddr) {
    CLOSE_EGRESS_EXPIRED_DEADLINE_PEERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(peer);
}

#[cfg(test)]
fn run_capsule_refusal_test_hook(peer: SocketAddr) {
    let hook = {
        let mut guard = CAPSULE_REFUSAL_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some((expected, _)) if *expected == peer => guard.take().map(|(_, hook)| hook),
            _ => None,
        }
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn run_settings_refusal_test_hook(peer: SocketAddr) {
    let hook = {
        let mut guard = SETTINGS_REFUSAL_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some((expected, _)) if *expected == peer => guard.take().map(|(_, hook)| hook),
            _ => None,
        }
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn run_protocol_recognition_test_hook(peer: SocketAddr) {
    let hook = {
        let mut guard = PROTOCOL_RECOGNITION_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(expected, _)| *expected == peer)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn run_close_egress_test_interposition(peer: SocketAddr, wire: &mut MasqueWire) {
    let paced = {
        let mut guard = CLOSE_EGRESS_PACED_OUTBOX_PEERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|expected| *expected == peer)
            .map(|index| guard.remove(index))
            .is_some()
    };
    if paced {
        wire.outbox.push_front((
            Bytes::from_static(b"close-path paced sentinel"),
            Some(StdInstant::now() + Duration::from_secs(60)),
        ));
    }
    let expired = {
        let mut guard = CLOSE_EGRESS_EXPIRED_DEADLINE_PEERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|expected| *expected == peer)
            .map(|index| guard.remove(index))
            .is_some()
    };
    if expired {
        wire.establishment_deadline = StdInstant::now() - Duration::from_millis(1);
    }
    let hook = {
        let mut guard = CLOSE_EGRESS_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(expected, _)| *expected == peer)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn run_cert_refusal_ingress_test_hook(peer: SocketAddr) {
    let hook = {
        let mut guard = CERT_REFUSAL_INGRESS_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some((expected, _)) if *expected == peer => guard.take().map(|(_, hook)| hook),
            _ => None,
        }
    };
    if let Some(hook) = hook {
        hook();
    }
}

/// One close-commit attempt's outcome. `Congested` is the transient
/// kernel answer worth a single in-budget retry; `Revoked` and
/// `Failed` both end the close — the datagram may not leave.
enum CloseCommit {
    Sent,
    Congested,
    Revoked,
    Failed,
}

impl MasqueDriver {
    fn new(
        input: DriverInput,
        rx: mpsc::Receiver<MasqueMsg>,
        verdict: ExitVerdict,
        cancel: Option<tokio::sync::watch::Receiver<u64>>,
        round_cancel: Option<tokio::sync::watch::Receiver<u64>>,
    ) -> std::io::Result<Self> {
        let cancel_generation = cancel.as_ref().map(|rx| *rx.borrow());
        let local = match &input.socket {
            MasqueSocket::Raw(socket) => socket.local_addr()?,
            // The injected association owns no local tuple the peer
            // could dial back to; quiche only uses the pair for path
            // identity, so the hint-or-unspecified placeholder of the
            // peer's family suffices — the trait's own documented
            // fallback.
            MasqueSocket::Io { io } => io.local_addr_hint().unwrap_or_else(|| {
                if input.peer.is_ipv4() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                }
            }),
        };
        let (mut config, pin_failure) = build_quiche_config(&input.identity, &input.pin)?;
        pin_failure.set_evidence_hook({
            let verdict = verdict.clone();
            let establishment_deadline = input.handshake_deadline;
            move || {
                verdict.publish_terminal_evidence(
                    ExitClass::PinMismatch,
                    None,
                    Some(establishment_deadline),
                );
            }
        });
        // §6: a chained transport's `mtu_hint` caps the outer QUIC
        // datagram — the front's per-packet encapsulation sits on top,
        // and a fragmenting wire datagram drops as a whole. The freeze
        // arithmetic then sees the clamped `dgram_max_writable_len`,
        // so the hint enters the inner-MTU decision through the same
        // path budget rather than as a separate rule.
        if let MasqueSocket::Io { io } = &input.socket {
            if !io.tracked_write_capability() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "MASQUE front cannot prove asynchronous write settlement",
                ));
            }
            if let Some(mtu) = io.mtu_hint() {
                // quiche clamps anything below 1200 back up, which
                // would silently re-inflate the outer datagram the hint
                // promised to cap — the spec makes a smaller hint a
                // precondition violation instead.
                if mtu < 1200 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("MASQUE mtu_hint {mtu} below the QUIC 1200 floor"),
                    ));
                }
                config.set_max_send_udp_payload_size(mtu);
            }
        }
        if let Some(cc) = input.congestion_control {
            config
                .set_cc_algorithm_name(cc)
                .map_err(|e| std::io::Error::other(format!("MASQUE CC setup failed: {e}")))?;
        }
        let scid = rand::random::<[u8; quiche::MAX_CONN_ID_LEN]>();
        let dcid = rand::random::<[u8; quiche::MAX_CONN_ID_LEN]>();
        let scid = quiche::ConnectionId::from_ref(&scid);
        let dcid = quiche::ConnectionId::from_ref(&dcid);
        let conn = quiche::connect_with_dcid(
            Some(&input.sni),
            &scid,
            &dcid,
            local,
            input.peer,
            &mut config,
        )
        .map_err(|e| std::io::Error::other(format!("MASQUE QUIC setup failed: {e}")))?;

        let inner_mtu = input.inner_mtu.max(576);
        let mut device = ChannelDevice::new(inner_mtu);
        let mut iface_config = IfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let mut iface = Interface::new(iface_config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            if let Some(ip) = input.src_v4 {
                let _ = addrs.push(IpCidr::new(ip.into(), 32));
            }
            if let Some(ip) = input.src_v6 {
                let _ = addrs.push(IpCidr::new(ip.into(), 128));
            }
        });
        let stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "masque",
                name: input.name.clone(),
                tcp_socket_buf: input.tcp_socket_buf,
                inner_mtu,
                src_v4: input.src_v4.map(Into::into),
                src_v6: input.src_v6.map(Into::into),
                // Spec §3 session resource bounds — saturation is a
                // local resource error, never an unbounded wait queue.
                max_tcp: Some(128),
                max_udp: Some(256),
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );
        let wake = stack.wake();
        let write_stop = input.socket.write_stop();

        Ok(Self {
            wire: MasqueWire {
                name: input.name.clone(),
                conn,
                pin_failure,
                socket: input.socket,
                peer: input.peer,
                local,
                h3: None,
                stage: Stage::Handshake,
                connect_stream: None,
                capsule_parser: CapsuleParser::new(),
                capsule_read_pending: false,
                route: route_advertisement_capsule(),
                route_offset: 0,
                outbox: VecDeque::new(),
                recv_buf: vec![0u8; 65535],
                send_buf: vec![0u8; 2048],
                dgram_scratch: vec![0u8; inner_mtu + 16],
                rx_last_service: StdInstant::now(),
                service_bytes: 0,
                ready_since: None,
                dg_unknown_stream: 0,
                dg_malformed: 0,
                dg_oversize_tx: 0,
                dg_oversize_rx: 0,
                frozen_mtu: None,
                configured_mtu: inner_mtu,
                advertising_since: None,
                pending_freeze: None,
                exit_http_status: None,
                exit_http_status_at: None,
                dg_tx_queue_full: 0,
                inner_addrs: [input.src_v4.map(IpAddr::V4), input.src_v6.map(IpAddr::V6)],
                tx_front_processed: false,
                ip_drops: [0; IP_REJECTION_KINDS],
                rejected_udp_len: None,
                rejected_udp_error: None,
                authenticated_close_evidence: false,
                verdict: verdict.clone(),
                establishment_deadline: input.handshake_deadline,
                last_wire_activity: StdInstant::now(),
            },
            device,
            stack,
            rx,
            wake,
            verdict,
            cancel,
            round_cancel,
            cancel_generation,
            cancel_observed: false,
            write_stop,
            handshake_deadline: input.handshake_deadline,
            handshake_timeout: input
                .handshake_deadline
                .saturating_duration_since(StdInstant::now()),
            last_service_bytes: 0,
            last_service_passes: 0,
            pending_admissions: VecDeque::new(),
            input_src_v4: input.src_v4,
            input_src_v6: input.src_v6,
            tcp_socket_buf: input.tcp_socket_buf,
        })
    }

    /// Apply the §6 freeze once: rebuild the netstack with the frozen
    /// MTU, the viable families and the per-family UDP payload ceilings,
    /// drop the non-viable family from inbound validation, then replay
    /// the held admissions in order. Nothing inner exists before this
    /// point — admissions were held, pre-Ready datagrams dropped — so
    /// the rebuild loses no state.
    fn apply_freeze(&mut self) {
        let Some(freeze) = self.wire.pending_freeze.take() else {
            return;
        };
        if !freeze.v6 {
            if self.wire.inner_addrs[1].is_some() {
                debug!(
                    "masque {}: path budget below the IPv6 floor — publishing v4-only Ready",
                    self.wire.name
                );
            }
            self.wire.inner_addrs[1] = None;
        }
        if !freeze.v4 {
            self.wire.inner_addrs[0] = None;
        }
        self.wire.frozen_mtu = Some(freeze.effective_mtu);
        self.wire.dgram_scratch = vec![0u8; freeze.effective_mtu + 16];

        let src_v4 = if freeze.v4 {
            // inner_addrs still carries the configured addresses — the
            // freeze only ever clears them.
            self.input_src_v4
        } else {
            None
        };
        let src_v6 = if freeze.v6 { self.input_src_v6 } else { None };
        let mut device = ChannelDevice::new_capped(
            freeze.effective_mtu,
            RX_INGRESS_PACKETS,
            RX_INGRESS_PACKETS * freeze.effective_mtu,
        );
        let mut iface_config = IfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let mut iface = Interface::new(iface_config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            if let Some(ip) = src_v4 {
                let _ = addrs.push(IpCidr::new(ip.into(), 32));
            }
            if let Some(ip) = src_v6 {
                let _ = addrs.push(IpCidr::new(ip.into(), 128));
            }
        });
        self.stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "masque",
                name: self.wire.name.clone(),
                tcp_socket_buf: self.tcp_socket_buf,
                inner_mtu: freeze.effective_mtu,
                src_v4: src_v4.map(Into::into),
                src_v6: src_v6.map(Into::into),
                max_tcp: Some(128),
                max_udp: Some(256),
                udp_max_payload_v4: Some(freeze.effective_mtu - 28),
                udp_max_payload_v6: freeze.v6.then_some(freeze.effective_mtu - 48),
                udp_close_reaps: true,
            },
        );
        self.device = device;
        self.wake = self.stack.wake();
        #[cfg(test)]
        pause_after_ready_installation_for_test();

        // Ready is committed only after the device and wake edge are
        // installed. The verdict itself samples the completion clock while
        // holding the establishment mutex and publishes either Ready or the
        // deadline-expiry terminal outcome in that same critical section.
        if self.cancelled() {
            self.wire.stage = Stage::Advertising;
        } else {
            match self
                .verdict
                .commit_ready(freeze.v4, freeze.v6, Some(self.handshake_deadline))
            {
                ReadyCommitOutcome::Ready(completed_at) => {
                    if self.wire.ready_since.is_none() {
                        self.wire.ready_since = Some(completed_at);
                    }
                    debug!(
                        "masque {}: session Ready (inner mtu {}, v4 {}, v6 {})",
                        self.wire.name, freeze.effective_mtu, freeze.v4, freeze.v6
                    );
                    while let Some(msg) = self.pending_admissions.pop_front() {
                        self.handle_msg(msg);
                    }
                }
                ReadyCommitOutcome::Expired(_) | ReadyCommitOutcome::TerminalAlreadyPublished => {
                    self.wire.stage = Stage::Advertising;
                }
            }
        }
    }

    fn service_sockets(&mut self) {
        let limit = if self.wire.stage == Stage::Ready {
            TCP_CONNECT_LIMIT
        } else {
            // Pre-Ready dials share the session budget: whatever is
            // left of the handshake timeout is all a pending connect
            // may wait.
            self.handshake_deadline
                .saturating_duration_since(StdInstant::now())
                .max(Duration::from_millis(1))
        };
        let MasqueDriver {
            wire,
            device,
            stack,
            last_service_bytes,
            ..
        } = &mut *self;
        stack.service_sockets(device, limit, last_service_bytes, &mut |dev| {
            wire.rx_heartbeat(dev);
        });
    }

    fn service_yield_due(&self) -> bool {
        self.last_service_bytes + self.wire.service_bytes >= SERVICE_YIELD_THRESHOLD
            || self.last_service_passes >= SERVICE_YIELD_PASS_LIMIT
    }

    /// The pass ordering the WG pump measured: socket service, the
    /// fairness yield, cancellation revalidation, the mid-pass wire drain,
    /// the interface poll, a second service, the drop tally, the egress
    /// seal. Returns true when cancellation was observed before egress.
    async fn service_pass(&mut self) -> bool {
        self.service_sockets();
        self.last_service_passes += 1;
        if self.service_yield_due() {
            tokio::task::yield_now().await;
            self.last_service_bytes = 0;
            self.wire.service_bytes = 0;
            self.last_service_passes = 0;
            if self.cancelled() {
                return true;
            }
        }
        self.stack.scan_udp_offered(&self.device);
        self.wire.drain_wire_flood(&mut self.device);
        {
            let MasqueDriver {
                wire,
                device,
                stack,
                ..
            } = &mut *self;
            let now = SmolInstant::now();
            stack.poll_stack(device, now, &mut |dev| {
                wire.rx_heartbeat(dev);
            });
        }
        self.service_sockets();
        self.stack.account_udp_drops(&self.device);
        self.wire.drain_device_tx(&mut self.device);
        self.stack.log_socket_stats();
        false
    }

    fn pass_delay(&mut self, pass_bytes: usize) -> Duration {
        if self.last_service_bytes + self.wire.service_bytes == pass_bytes
            && self.device.rx_hold.is_empty()
        {
            let smol = self
                .stack
                .poll_delay(SmolInstant::now())
                .unwrap_or(IDLE_SLEEP);
            smol.min(IDLE_SLEEP)
        } else {
            Duration::ZERO
        }
    }

    #[cfg(test)]
    fn answer_test_udp_snapshot(&self, port: u16, reply: oneshot::Sender<TestUdpSnapshot>) {
        let state = self
            .stack
            .udp
            .values()
            .find(|state| state.local.port() == port);
        let _ = reply.send(TestUdpSnapshot {
            sockets: self.stack.udp.len(),
            port_in_use: self.stack.used_ports.contains(&port),
            write_queue_len: state.map(|state| state.write_rx.len()),
            close_bit: state
                .and_then(|state| state.closed.as_ref().map(|bit| bit.load(Ordering::Relaxed))),
        });
    }

    fn handle_msg(&mut self, msg: MasqueMsg) {
        // Generation validation at admission and reply delivery alike:
        // once the generation has advanced, no new socket is admitted
        // and no success reply may leave the actor — the adapter's
        // waiter observes the dropped reply channel as the dead-session
        // edge instead of inheriting a conn the reset already ended.
        if self.cancelled() {
            return;
        }
        // Spec §4: no socket admission before Ready. Commands are held
        // in order and replayed at the freeze; the cap is the local
        // resource contract — overflow fails fast, never queues without
        // bound.
        if self.wire.stage != Stage::Ready {
            match msg {
                MasqueMsg::DialTcp { reply, .. } if self.pending_admissions.len() >= 64 => {
                    let _ = reply.send(Err(meow_common::MeowError::Io(
                        meow_common::local_resource_limit("pending admission capacity exhausted"),
                    )));
                    return;
                }
                MasqueMsg::UdpBind { reply, .. } if self.pending_admissions.len() >= 64 => {
                    let _ = reply.send(Err(meow_common::MeowError::Io(
                        meow_common::local_resource_limit("pending admission capacity exhausted"),
                    )));
                    return;
                }
                MasqueMsg::DialTcp { .. } | MasqueMsg::UdpBind { .. } => {
                    self.pending_admissions.push_back(msg);
                    return;
                }
                MasqueMsg::Shutdown => return,
                #[cfg(test)]
                MasqueMsg::TestUdpSnapshot { port, reply } => {
                    self.answer_test_udp_snapshot(port, reply);
                    return;
                }
            }
        }
        match msg {
            MasqueMsg::DialTcp {
                remote,
                display,
                reply,
            } => self.stack.dial_tcp(remote, display, reply),
            MasqueMsg::UdpBind {
                has_v4,
                has_v6,
                reply,
            } => {
                // cf-connect-ip is a full tunnel — the advertised
                // routes cover everything, so the allowed table is the
                // catch-all pair and per-datagram policy is the family
                // check alone.
                let allowed: Arc<Vec<ipnet::IpNet>> = Arc::new(vec![
                    "0.0.0.0/0".parse().expect("static"),
                    "::/0".parse().expect("static"),
                ]);
                self.stack.udp_bind(allowed, has_v4, has_v6, reply);
            }
            MasqueMsg::Shutdown => {}
            #[cfg(test)]
            MasqueMsg::TestUdpSnapshot { port, reply } => {
                self.answer_test_udp_snapshot(port, reply);
            }
        }
    }

    fn cancellation_probe(&self) -> impl FnMut() -> bool {
        let observed = self.cancel_observed;
        let generation = self.cancel_generation;
        let mut cancel = self.cancel.clone();
        let mut round_cancel = self.round_cancel.clone();
        move || {
            observed
                || cancel.as_mut().is_some_and(|rx| {
                    rx.has_changed().unwrap_or(true) || Some(*rx.borrow()) != generation
                })
                || round_cancel.as_mut().is_some_and(|rx| *rx.borrow() != 0)
        }
    }

    /// Egress revocation is broader than cancellation during establishment:
    /// the one absolute deadline closes every wire-send boundary until Ready
    /// has actually been published. `verdict.is_ready` is shared state, so the
    /// closure observes the freeze edge even while the wire object is mutably
    /// borrowed by the flush.
    fn egress_probe(&self) -> impl FnMut() -> bool {
        let mut cancelled = self.cancellation_probe();
        let verdict = self.verdict.clone();
        let deadline = self.handshake_deadline;
        move || cancelled() || (!verdict.is_ready() && StdInstant::now() >= deadline)
    }

    fn establishment_expired(&self) -> bool {
        self.wire.stage != Stage::Ready && StdInstant::now() >= self.handshake_deadline
    }

    fn cancelled(&mut self) -> bool {
        if self.cancel_observed {
            return true;
        }
        // Mailbox close is the per-candidate revocation edge: a timed-out
        // candidate drops its sender before the adapter aborts/reaps it,
        // while generation reset advances the watch. Either must prevent
        // both a first Initial and post-yield egress.
        let changed = self.rx.is_closed()
            || self
                .cancel
                .as_mut()
                .is_some_and(|rx| rx.has_changed().unwrap_or(true))
            || self
                .round_cancel
                .as_mut()
                .is_some_and(|rx| *rx.borrow() != 0);
        self.cancel_observed |= changed;
        changed
    }

    /// The non-blocking close commit, serialized against generation and
    /// round revocation: the watch read guards are held across the socket
    /// commit itself, so a reset's write-side update either lands entirely
    /// before this verification — and suppresses the send — or entirely
    /// after the datagram moved. The mailbox-close edge and both deadlines
    /// are re-sampled inside the same span, and the chained endpoint may
    /// only commit through a proven synchronous path.
    fn try_close_commit(
        &mut self,
        bytes: &Bytes,
        cutoff: Option<StdInstant>,
        bounded_end: StdInstant,
    ) -> CloseCommit {
        let generation = self.cancel_generation;
        let cancel_ref = self.cancel.as_ref().map(|rx| rx.borrow());
        let round_ref = self.round_cancel.as_ref().map(|rx| rx.borrow());
        let revoked = self.cancel_observed
            || self.rx.is_closed()
            || cancel_ref
                .as_ref()
                .is_some_and(|guard| Some(**guard) != generation)
            || round_ref.as_ref().is_some_and(|guard| **guard != 0);
        let now = StdInstant::now();
        let expired = cutoff.is_some_and(|deadline| now >= deadline) || now >= bounded_end;
        if revoked || expired {
            return CloseCommit::Revoked;
        }
        let result = self.wire.socket.try_send_close(bytes);
        drop(round_ref);
        drop(cancel_ref);
        match result {
            Ok(_) => CloseCommit::Sent,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => CloseCommit::Congested,
            Err(_) => CloseCommit::Failed,
        }
    }

    /// Best-effort emission of the H3 connection close, separated from
    /// the invalidated data-plane queue. The close never inherits pacing
    /// or send blockage from earlier ciphertext; whether it may leave at
    /// all is decided at each submission boundary from generation,
    /// cancellation and the establishment cutoff that still applies to a
    /// never-Ready candidate. The emission budget is anchored at the
    /// protocol recognition instant and re-verified inside the same
    /// serialized span as every actual commit, so a late wake or a reset
    /// completing mid-decision cannot push the close past either edge.
    async fn send_h3_unexpected_close(&mut self) {
        #[cfg(test)]
        run_close_egress_test_interposition(self.wire.peer, &mut self.wire);

        let Some(evidence) = self.verdict.terminal_evidence() else {
            return;
        };
        if evidence.class != ExitClass::Incompatible || evidence.http_status.is_some() {
            return;
        }
        let timely_ready = self.verdict.ready_committed_before(self.handshake_deadline);
        let cutoff = (!timely_ready).then_some(self.wire.establishment_deadline);
        // Anchored at recognition, not at the first attempt: scheduling
        // delay before and inside this function consumes the same budget.
        let bounded_end = evidence.at + IDLE_SLEEP;
        if self.cancelled() || cutoff.is_some_and(|deadline| StdInstant::now() >= deadline) {
            return;
        }

        self.wire.outbox.clear();
        if self
            .wire
            .conn
            .close(true, h3::WireErrorCode::FrameUnexpected as u64, b"")
            .is_err()
        {
            return;
        }
        let Ok((write, info)) = self.wire.conn.send(&mut self.wire.send_buf) else {
            return;
        };
        let bytes = Bytes::copy_from_slice(&self.wire.send_buf[..write]);
        let mut retried = false;
        loop {
            if self.cancelled() || cutoff.is_some_and(|deadline| StdInstant::now() >= deadline) {
                return;
            }
            let now = StdInstant::now();
            let wake = if info.at > now {
                if now >= bounded_end {
                    return;
                }
                Some(info.at.min(bounded_end))
            } else {
                #[cfg(test)]
                run_close_commit_test_hook(self.wire.peer);
                match self.try_close_commit(&bytes, cutoff, bounded_end) {
                    CloseCommit::Sent => {
                        self.wire.service_bytes += bytes.len();
                        self.wire.last_wire_activity = StdInstant::now();
                        return;
                    }
                    CloseCommit::Congested if !retried => {
                        retried = true;
                        if StdInstant::now() >= bounded_end {
                            return;
                        }
                        Some((StdInstant::now() + Duration::from_millis(1)).min(bounded_end))
                    }
                    CloseCommit::Congested | CloseCommit::Revoked | CloseCommit::Failed => return,
                }
            };
            let Some(wake) = wake else { continue };
            let cancel = self.cancel.clone();
            let generation = self.cancel_generation;
            let round_cancel = self.round_cancel.clone();
            let revocation = async move {
                loop {
                    let generation_revoked = cancel.as_ref().is_some_and(|rx| {
                        rx.has_changed().unwrap_or(true) || Some(*rx.borrow()) != generation
                    });
                    let round_revoked = round_cancel.as_ref().is_some_and(|rx| *rx.borrow() != 0);
                    if generation_revoked || round_revoked {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::pin!(revocation);
            let wake_duration = wake.saturating_duration_since(StdInstant::now());
            tokio::select! {
                biased;
                _ = &mut revocation => return,
                _ = tokio::time::sleep(wake_duration) => {},
            }
        }
    }

    pub(crate) async fn run(mut self) {
        // Cancellation observed before the first poll still uses the same
        // teardown path as every later exit: terminal publication, socket
        // close, write-pump settlement, then the stopped barrier. Skipping
        // that path here would strand every retired-candidate waiter.
        let initially_cancelled = self.cancelled();
        let initially_expired = self.establishment_expired();
        let mut exit = if initially_expired {
            ExitClass::Network
        } else {
            ExitClass::Shutdown
        };
        if !initially_cancelled && !initially_expired {
            // The first flight leaves immediately — handshake overlap is
            // the whole point of actor-first construction — but only while
            // the absolute establishment budget is still open.
            let mut probe = self.egress_probe();
            self.wire.flush_quic(&mut probe);
            // quiche's timer, re-armed only when its deadline moves — the
            // hysteria2 driver's pattern: `on_timeout` must fire on the
            // connection's own cadence, not the pass cadence.
            let timer = tokio::time::sleep(Duration::ZERO);
            tokio::pin!(timer);
            let mut armed = None;
            let mut keepalive_period = keepalive_interval(&self.wire.conn);
            'outer: loop {
                let pass_bytes = self.last_service_bytes + self.wire.service_bytes;

                if self.cancelled() {
                    debug!("masque {}: generation cancelled", self.wire.name);
                    exit = ExitClass::Shutdown;
                    break 'outer;
                }
                if timer_deadline_expired(self.wire.conn.timeout_instant(), StdInstant::now()) {
                    self.wire.conn.on_timeout();
                    if let Some(after) = self.wire.conn.timeout() {
                        timer.as_mut().reset(tokio::time::Instant::now() + after);
                    }
                    armed = self.wire.conn.timeout_instant();
                }
                // A peer CRYPTO_ERROR is meaningful as soon as the close
                // frame is processed; it must outrank the candidate deadline,
                // which otherwise rewrites an explicit certificate refusal
                // into a network timeout before `is_closed` becomes true.
                if peer_refused_client_certificate(
                    &self.wire.conn,
                    self.wire.conn.is_established()
                        && self.wire.ready_since.is_none()
                        && self.wire.authenticated_close_evidence,
                ) {
                    debug!(
                        "masque {}: peer refused the client certificate",
                        self.wire.name
                    );
                    exit = ExitClass::Auth;
                    break 'outer;
                }
                if self.wire.stage != Stage::Ready && StdInstant::now() >= self.handshake_deadline {
                    warn!(
                        "masque {}: session did not establish within {:?}",
                        self.wire.name, self.handshake_timeout
                    );
                    exit = if self.wire.pin_failure.mismatched() {
                        ExitClass::PinMismatch
                    } else {
                        ExitClass::Network
                    };
                    break 'outer;
                }
                // The pin callback fires inside conn.recv during the TLS
                // handshake — check before any close classification, or a
                // deterministic mismatch redials forever.
                if self.wire.pin_failure.mismatched() {
                    warn!("masque {}: leaf pin mismatch", self.wire.name);
                    exit = ExitClass::PinMismatch;
                    break 'outer;
                }
                if self.wire.conn.is_closed() || self.wire.conn.is_timed_out() {
                    debug!("masque {}: QUIC connection closed", self.wire.name);
                    exit = if self.wire.pin_failure.mismatched() {
                        ExitClass::PinMismatch
                    } else if peer_refused_client_certificate(
                        &self.wire.conn,
                        self.wire.conn.is_established()
                            && self.wire.ready_since.is_none()
                            && self.wire.authenticated_close_evidence,
                    ) {
                        // A CRYPTO_ERROR certificate alert is the peer's
                        // explicit refusal of the presented client
                        // certificate — deterministic auth class, never the
                        // network backoff a blackholed path earns.
                        ExitClass::Auth
                    } else {
                        ExitClass::Network
                    };
                    break 'outer;
                }

                self.wire.drain_wire_flood(&mut self.device);

                // Mailbox drain — the heartbeat between items keeps the
                // wire serviced through a dial burst, and the round cap
                // keeps a continuously refilled command channel from
                // postponing timers and socket service.
                for _ in 0..MAILBOX_ROUND_CAP {
                    self.wire.rx_heartbeat(&mut self.device);
                    match self.rx.try_recv() {
                        Ok(MasqueMsg::Shutdown) | Err(mpsc::error::TryRecvError::Disconnected) => {
                            break 'outer
                        }
                        Ok(_) if self.rx.is_closed() => break 'outer,
                        Ok(msg) => self.handle_msg(msg),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }

                if let Some((class, close_unexpected)) = self.wire.pump_h3() {
                    if close_unexpected {
                        self.send_h3_unexpected_close().await;
                    }
                    exit = class;
                    break 'outer;
                }
                if self.wire.pending_freeze.is_some()
                    && StdInstant::now() >= self.handshake_deadline
                {
                    exit = if self.wire.pin_failure.mismatched() {
                        ExitClass::PinMismatch
                    } else {
                        ExitClass::Network
                    };
                    break 'outer;
                }
                self.apply_freeze();

                // §6 runtime shrink: a path budget collapsing below the
                // frozen value ends the session — the hint travels with the
                // verdict so the next dial clamps instead of rediscovering
                // the ceiling one blackholed packet at a time.
                if let Some(frozen) = self.wire.frozen_mtu {
                    if self.wire.stage == Stage::Ready {
                        let qsid = self.wire.connect_stream.unwrap_or(0) / 4;
                        if let Some(budget) = confirmed_dgram_budget(&self.wire.conn) {
                            let shrink = budget
                                .checked_sub(varint_len(qsid) + varint_len(0))
                                .is_none_or(|inner| inner < frozen);
                            if shrink {
                                let inner = budget.saturating_sub(varint_len(qsid) + varint_len(0));
                                self.verdict.record_shrink_hint(inner);
                                debug!(
                                    "masque {}: path budget shrank below the frozen MTU",
                                    self.wire.name
                                );
                                exit = ExitClass::Network;
                                break 'outer;
                            }
                        }
                    }
                }

                if self.service_pass().await {
                    debug!(
                        "masque {}: cancellation observed before egress",
                        self.wire.name
                    );
                    exit = ExitClass::Shutdown;
                    break 'outer;
                }
                // Absolute keepalive point: quiet for one effective idle
                // half-interval since the last successful wire activity.
                // Unlike a timer tick phase, continuous event readiness or a
                // missed tick cannot push this check another period out; the
                // pass delay itself is capped at IDLE_SLEEP.
                if self.wire.last_wire_activity.elapsed() >= keepalive_period {
                    let _ = self.wire.conn.send_ack_eliciting();
                }
                if self.cancelled() {
                    debug!(
                        "masque {}: cancellation observed before wire egress",
                        self.wire.name
                    );
                    exit = ExitClass::Shutdown;
                    break 'outer;
                }
                let mut probe = self.egress_probe();
                self.wire.flush_quic(&mut probe);

                if let Some(rejected) = self.wire.rejected_udp_len.take() {
                    // Distinguish what the kernel refused. A size above the
                    // path's confirmed PMTU was probe-inflated: the probe
                    // answered the question it was asking, so clamp probing
                    // just below the rejected size and keep the session —
                    // tearing it down would blackhole paths that carry the
                    // confirmed size perfectly well. A rejection at or
                    // below the confirmed ceiling invalidates capability
                    // the session already relied on: the path genuinely
                    // shrank, and the session ends so the next dial rebuilds
                    // against the hint.
                    let confirmed_pmtu = self
                        .wire
                        .conn
                        .path_stats()
                        .find(|stats| stats.active)
                        .or_else(|| self.wire.conn.path_stats().next())
                        .map(|stats| stats.pmtu);
                    let probe_inflated = confirmed_pmtu.is_some_and(|pmtu| rejected > pmtu);
                    if probe_inflated {
                        self.wire.rejected_udp_error.take();
                        // quiche cannot be re-clamped at runtime, and needs
                        // none: the dropped probe is indistinguishable from
                        // loss, so PMTUD never confirms the inflated size
                        // and the session keeps flowing at the confirmed
                        // ceiling instead of being torn down with it.
                        debug!(
                            "masque {}: probe-inflated {rejected}-byte datagram rejected; \
                         session continues at the confirmed ceiling",
                            self.wire.name
                        );
                    } else {
                        let qsid = self.wire.connect_stream.unwrap_or(0) / 4;
                        let hint = rejected_datagram_hint(
                            rejected,
                            self.wire.conn.destination_id().len(),
                            qsid,
                        );
                        if hint > 0 {
                            self.verdict.record_shrink_hint(hint);
                        }
                        let error = self.wire.rejected_udp_error.take().unwrap_or_else(|| {
                            std::io::Error::from_raw_os_error({
                                #[cfg(unix)]
                                {
                                    libc::EMSGSIZE
                                }
                                #[cfg(not(unix))]
                                {
                                    10040
                                }
                            })
                        });
                        self.verdict.record_causal_io_error(&error);
                        self.verdict.record_io_error(error);
                        exit = ExitClass::Network;
                        break 'outer;
                    }
                }

                // Re-arm quiche's timer when its deadline moved.
                let deadline = self.wire.conn.timeout_instant();
                if deadline != armed {
                    if let Some(after) = self.wire.conn.timeout() {
                        timer.as_mut().reset(tokio::time::Instant::now() + after);
                    }
                    armed = deadline;
                }

                // The peer's idle-timeout transport parameter arrives with
                // the handshake — retune the keepalive once it does, so a
                // shorter negotiated timeout halves the ping cadence rather
                // than discovering the timeout passively.
                let want_keepalive = keepalive_interval(&self.wire.conn);
                if want_keepalive != keepalive_period {
                    keepalive_period = want_keepalive;
                }

                // Pacing wake: the outbox head held for a future
                // `SendInfo.at` arms an interruptible deadline — never an
                // actor-exclusive sleep.
                let pace_at = self
                    .wire
                    .outbox
                    .front()
                    .and_then(|(_, at)| *at)
                    .filter(|at| *at > StdInstant::now())
                    .map(tokio::time::Instant::from_std);

                let delay = self.pass_delay(pass_bytes);
                tokio::select! {
                    biased;
                    msg = self.rx.recv() => match msg {
                        None | Some(MasqueMsg::Shutdown) => break 'outer,
                        Some(_) if self.rx.is_closed() => break 'outer,
                        Some(m) => self.handle_msg(m),
                    },
                    r = self.wire.socket.recv(&mut self.wire.recv_buf) => match r {
                        Ok(n) => {
                            self.wire.accept_wire(n);
                            self.wire.drain_datagrams(&mut self.device);
                        }
                        Err(e) => {
                            let observed_at = StdInstant::now();
                            // A terminal write-pump failure kills the read
                            // side by construction, so a read error observed
                            // while that evidence exists is the teardown's
                            // synthetic artifact: the terminal verdict must
                            // carry the pump's original errno and its own
                            // observation instant, not the provoked close.
                            let (cause, cause_at) = self
                                .wire
                                .socket
                                .write_terminal_cause(observed_at)
                                .unwrap_or((e, observed_at));
                            self.verdict.commit_fatal_io_terminal(
                                &cause,
                                cause_at,
                                Some(self.wire.establishment_deadline),
                            );
                            self.verdict
                                .record_io_error_at(meow_common::rebuild_io_error_preserving_type(&cause), cause_at);
                            warn!("masque {}: endpoint dead ({cause}), stopping driver", self.wire.name);
                            exit = ExitClass::Network;
                            break 'outer;
                        }
                    },
                    _ = async {
                        match self.write_stop.clone() {
                            Some(stop) => stop.wait().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let observed_at = StdInstant::now();
                        let (cause, cause_at) = self
                            .wire
                            .socket
                            .write_terminal_cause(observed_at)
                            .unwrap_or_else(|| {
                                (
                                    std::io::Error::new(
                                        std::io::ErrorKind::BrokenPipe,
                                        "front UDP write pump stopped",
                                    ),
                                    observed_at,
                                )
                            });
                        self.verdict.commit_fatal_io_terminal(
                            &cause,
                            cause_at,
                            Some(self.wire.establishment_deadline),
                        );
                        self.verdict.record_terminal_io_error(&cause);
                        warn!(
                            "masque {}: front UDP write pump stopped ({cause})",
                            self.wire.name
                        );
                        exit = ExitClass::Network;
                        break 'outer;
                    },
                    _ = self.wake.notified() => {},
                    () = &mut timer, if armed.is_some() => {
                        armed = None;
                        self.wire.conn.on_timeout();
                    },
                    _ = tokio::time::sleep(delay) => {},
                    _ = async {
                        match pace_at {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending().await,
                        }
                    } => {},
                }
            }
        }
        if let Some(status) = self.wire.exit_http_status {
            if let Some(at) = self.wire.exit_http_status_at {
                self.verdict.stamp_terminal_evidence_at(at);
            }
            self.verdict.record_http_status(status);
        }
        // The write side can die at the same instant its close makes the
        // read side report a synthetic BrokenPipe. Preserve the original
        // write errno no matter which select arm won the race.
        if let Some(error) = self.wire.socket.terminal_send_error() {
            self.verdict.record_terminal_io_error(&error);
        }
        // Publication and dial eligibility end as soon as the outcome is
        // known. The wire-silence barrier below is separate evidence.
        self.verdict.mark(exit);
        self.wire.socket.close();
        if let Some(stop) = self.write_stop.clone() {
            stop.wait().await;
        }
        self.verdict.mark_stopped();
        debug!("masque {}: driver stopped ({exit:?})", self.wire.name);
    }
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if buf.len().checked_sub(*pos)? < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for b in &buf[*pos + 1..*pos + len] {
        value = (value << 8) | u64::from(*b);
    }
    *pos += len;
    Some(value)
}

/// Conservative QUIC-v1 datagram provenance check. Header protection
/// hides packet-number details, but the long-header type, CID fields and
/// length varints are outside that mask. A close whose producing ingress
/// contains an Initial/0-RTT packet (or a layout this parser cannot
/// bound) cannot be attributed to an authenticated packet number space.
fn close_provenance_excludes_initial(buf: &[u8]) -> bool {
    fn parse(buf: &[u8]) -> Option<bool> {
        let mut pos = 0usize;
        let mut saw_packet = false;
        while pos < buf.len() {
            let first = buf[pos];
            pos += 1;
            if first & 0x80 == 0 {
                // A 1-RTT packet consumes the remainder of a coalesced
                // datagram; any close it yields is already authenticated.
                return Some(true);
            }
            if buf.len().checked_sub(pos)? < 4 {
                return Some(false);
            }
            let version = u32::from_be_bytes(buf[pos..pos + 4].try_into().ok()?);
            pos += 4;
            if version != 0x0000_0001 {
                return Some(false);
            }
            let dcid_len = usize::from(*buf.get(pos)?);
            pos += 1;
            if buf.len().checked_sub(pos)? < dcid_len + 1 {
                return Some(false);
            }
            pos += dcid_len;
            let scid_len = usize::from(*buf.get(pos)?);
            pos += 1;
            if buf.len().checked_sub(pos)? < scid_len {
                return Some(false);
            }
            pos += scid_len;
            match (first & 0x30) >> 4 {
                2 => {
                    let packet_len = usize::try_from(read_quic_varint(buf, &mut pos)?).ok()?;
                    if packet_len == 0 || buf.len().checked_sub(pos)? < packet_len {
                        return Some(false);
                    }
                    pos += packet_len;
                    saw_packet = true;
                }
                // Initial/0-RTT provenance is not authentication evidence,
                // Retry has no coalesced length boundary, and every other
                // long-header type is ambiguous here.
                _ => return Some(false),
            }
        }
        Some(saw_packet)
    }

    parse(buf).unwrap_or(false)
}

/// QUIC CRYPTO_ERROR codes are `0x0100 + TLS alert`; the certificate
/// alert family (plus `access_denied`, the handshake-failure shape a
/// refused client certificate produces on cf-connect-ip) is the
/// explicit-auth-refusal set. quiche 0.30 does not expose the close
/// frame's packet-number space, so the driver only trusts that family in
/// a completed mutually authenticated handshake but before MASQUE Ready;
/// before handshake completion the frame's protection evidence is
/// insufficient, and after Ready the same code is ordinary transport
/// failure, not certificate proof.
fn peer_refused_client_certificate(conn: &quiche::Connection, authentication_window: bool) -> bool {
    if !authentication_window {
        return false;
    }
    let Some(err) = conn.peer_error() else {
        return false;
    };
    if err.is_app {
        return false;
    }
    let Some(alert) = err.error_code.checked_sub(0x100) else {
        return false;
    };
    matches!(
        alert,
        42 // bad_certificate
        | 43 // unsupported_certificate
        | 44 // certificate_revoked
        | 45 // certificate_expired
        | 46 // certificate_unknown
        | 48 // unknown_ca
        | 49 // access_denied
        | 116 // certificate_required
    ) && err.error_code < 0x200
}

/// CONNECT response status grammar at the protocol gate: exactly one
/// field, exactly three ASCII digits, and the HTTP status range. The
/// parser intentionally validates bytes rather than using a numeric
/// `u16` parse — leading zeroes and duplicate fields are wire-format
/// violations, not successful numeric coercion.
fn connect_response_status(list: &[h3::Header]) -> Option<u16> {
    let mut statuses = list.iter().filter(|h| h.name() == b":status");
    let status = statuses.next()?;
    if statuses.next().is_some() {
        return None;
    }
    let value = status.value();
    if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = u16::from(value[0] - b'0') * 100
        + u16::from(value[1] - b'0') * 10
        + u16::from(value[2] - b'0');
    (100..=599).contains(&value).then_some(value)
}

fn connect_headers() -> Vec<h3::Header> {
    vec![
        h3::Header::new(b":method", b"CONNECT"),
        h3::Header::new(b":scheme", b"https"),
        h3::Header::new(b":authority", CONNECT_AUTHORITY),
        h3::Header::new(b":path", CONNECT_PATH),
        h3::Header::new(b":protocol", CONNECT_PROTOCOL),
        h3::Header::new(b"capsule-protocol", CAPSULE_PROTOCOL),
    ]
}

/// Spawn the driver actor as a tokio task — the WG pump's shape: built
/// synchronously so setup failures reach the caller, then the task
/// owns everything.
#[cfg(test)]
pub(crate) fn spawn_driver(
    input: DriverInput,
) -> std::io::Result<(
    mpsc::Sender<MasqueMsg>,
    tokio::task::JoinHandle<()>,
    ExitVerdict,
)> {
    spawn_driver_with_cancel(input, None, None)
}

/// [`spawn_driver`] with the adapter's generation cancellation wired in.
pub(crate) fn build_driver_with_cancel(
    input: DriverInput,
    cancel: Option<tokio::sync::watch::Receiver<u64>>,
    round_cancel: Option<tokio::sync::watch::Receiver<u64>>,
) -> std::io::Result<(mpsc::Sender<MasqueMsg>, MasqueDriver, ExitVerdict)> {
    let (tx, rx) = mpsc::channel::<MasqueMsg>(ACTOR_MAILBOX);
    let send_evidence = input.socket.send_error_evidence();
    let verdict = ExitVerdict::default();
    if let Some(evidence) = send_evidence {
        verdict.attach_send_error_evidence(evidence);
    }
    let driver = MasqueDriver::new(input, rx, verdict.clone(), cancel, round_cancel)?;
    Ok((tx, driver, verdict))
}

#[cfg(test)]
pub(crate) fn spawn_driver_with_cancel(
    input: DriverInput,
    cancel: Option<tokio::sync::watch::Receiver<u64>>,
    round_cancel: Option<tokio::sync::watch::Receiver<u64>>,
) -> std::io::Result<(
    mpsc::Sender<MasqueMsg>,
    tokio::task::JoinHandle<()>,
    ExitVerdict,
)> {
    let (tx, driver, verdict) = build_driver_with_cancel(input, cancel, round_cancel)?;
    let handle = tokio::spawn(driver.run());
    Ok((tx, handle, verdict))
}

/// Bind and connect the raw kernel endpoint for a peer — the test
/// harness's direct construction; the adapter's `bind_endpoint` goes
/// through the outbound chokepoint instead.
#[cfg(test)]
pub(crate) async fn raw_socket_for(peer: SocketAddr) -> std::io::Result<MasqueSocket> {
    let bind = if peer.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(peer).await?;
    Ok(MasqueSocket::Raw(socket))
}

#[cfg(test)]
mod verdict_tests {
    use super::*;
    use base64::Engine as _;

    fn test_identity() -> (super::ClientIdentity, super::ServerPin) {
        let group =
            boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let sec1 = boring::ec::EcKey::generate(&group)
            .unwrap()
            .private_key_to_der()
            .unwrap();
        let identity = super::ClientIdentity::parse_base64(
            &base64::engine::general_purpose::STANDARD.encode(sec1),
        )
        .expect("identity");
        let spki = identity
            .certificate()
            .public_key()
            .unwrap()
            .public_key_to_der()
            .unwrap();
        let pin =
            super::ServerPin::parse_base64(&base64::engine::general_purpose::STANDARD.encode(spki))
                .expect("pin");
        (identity, pin)
    }

    /// Current readiness and historical readiness are different facts:
    /// a candidate that exited after Ready is terminal evidence, never
    /// a publishable session.
    #[test]
    fn terminal_mark_revokes_current_ready_but_keeps_history() {
        let verdict = ExitVerdict::default();
        verdict.mark_ready(true, false);
        assert!(verdict.is_ready());
        verdict.mark(ExitClass::Network);
        assert!(!verdict.is_ready());
        assert!(verdict.was_ready());
        assert_eq!(verdict.class(), ExitClass::Network);
    }

    /// Early terminal publication after Ready carries the proven-session
    /// bit from the same establishment state. The adapter reads that bit
    /// before driver cleanup gets its later chance to publish teardown.
    #[test]
    fn early_terminal_after_ready_keeps_history_from_first_publication() {
        let verdict = ExitVerdict::default();
        verdict.mark_ready(true, false);
        verdict.publish_terminal_evidence(ExitClass::Incompatible, None, None);
        assert!(!verdict.is_ready());
        assert!(verdict.was_ready());
        assert_eq!(verdict.class(), ExitClass::Incompatible);
    }

    /// A transient pressure error observed before the write pump's
    /// fatal refusal must not mask the errno that actually killed the
    /// association.
    #[cfg(unix)]
    #[test]
    fn terminal_write_error_outranks_transient_feedback() {
        let verdict = ExitVerdict::default();
        verdict.record_io_error(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        verdict.record_terminal_io_error(&std::io::Error::from_raw_os_error(libc::EMSGSIZE));
        let detail = verdict.io_error_detail().expect("terminal detail retained");
        assert_eq!(detail.raw_os_error(), Some(libc::EMSGSIZE));
    }

    /// Recoverable pressure is useful fallback detail but not a first-error
    /// prison: a later fatal endpoint error outranks it, while it remains
    /// visible when no fatal error ever arrives.
    #[cfg(unix)]
    #[test]
    fn fatal_endpoint_error_outranks_recoverable_pressure_without_erasing_it() {
        let fallback = ExitVerdict::default();
        fallback.record_recoverable_io_error(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        assert_eq!(
            fallback.io_error_detail().and_then(|e| e.raw_os_error()),
            Some(libc::ENOBUFS)
        );

        let verdict = ExitVerdict::default();
        verdict.record_recoverable_io_error(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        verdict.record_io_error(std::io::Error::from_raw_os_error(libc::ECONNRESET));
        assert_eq!(
            verdict.io_error_detail().and_then(|e| e.raw_os_error()),
            Some(libc::ECONNRESET)
        );
    }

    /// Driver-local recoverable noise has the same independence rule as
    /// pump-owned evidence: EMSGSIZE may remain the first ordinary
    /// recoverable outcome while ENOBUFS is still preserved as the first
    /// local-resource outcome.
    #[cfg(any(unix, windows))]
    #[test]
    fn local_pressure_survives_earlier_driver_recoverable_noise() {
        use crate::test_socket_errno as test_errno;

        let verdict = ExitVerdict::default();
        verdict.record_recoverable_io_error(std::io::Error::from_raw_os_error(
            test_errno::SOCKET_EMSGSIZE,
        ));
        verdict.record_recoverable_io_error(std::io::Error::from_raw_os_error(
            test_errno::SOCKET_ENOBUFS,
        ));

        let detail = verdict
            .io_error_detail()
            .expect("local pressure remains visible");
        assert_eq!(detail.raw_os_error(), Some(test_errno::SOCKET_ENOBUFS));
    }

    /// HTTP refusal and pin-mismatch evidence is established inside the
    /// protocol callback, long before asynchronous teardown. Type, status
    /// and observation time must therefore become visible as one snapshot;
    /// the cleanup path may add wire-stop evidence but never rewrite the
    /// already-published outcome.
    #[test]
    fn typed_terminal_publication_is_one_snapshot() {
        let verdict = ExitVerdict::default();
        let before = StdInstant::now();
        let published = verdict.publish_terminal_evidence(ExitClass::Auth, Some(403), None);

        let evidence = verdict
            .terminal_evidence()
            .expect("typed terminal evidence is visible immediately");
        assert_eq!(evidence, published);
        assert_eq!(evidence.class, ExitClass::Auth);
        assert_eq!(evidence.http_status, Some(403));
        assert!(evidence.at >= before);
        assert_eq!(verdict.class(), ExitClass::Auth);
        assert_eq!(verdict.http_status(), Some(403));
        assert_eq!(verdict.terminal_at(), Some(evidence.at));

        verdict.mark(ExitClass::Shutdown);
        let after_cleanup = verdict
            .terminal_evidence()
            .expect("cleanup must not erase the typed snapshot");
        assert_eq!(after_cleanup, evidence);
        assert_eq!(verdict.class(), ExitClass::Auth);
    }

    /// The driver-side publication path is an expiry entrance too: once
    /// recognition crosses a budget that has no timely Ready, it must seal
    /// the same timeout outcome an owner would seal, rather than installing
    /// a late deterministic refusal for fallback suppression.
    #[test]
    fn terminal_publication_after_deadline_seals_timeout() {
        let verdict = ExitVerdict::default();
        let deadline = StdInstant::now() - Duration::from_millis(1);
        let evidence =
            verdict.publish_terminal_evidence(ExitClass::Incompatible, Some(501), Some(deadline));

        assert_eq!(evidence.class, ExitClass::Network);
        assert_eq!(evidence.http_status, None);
        assert_eq!(verdict.terminal_evidence(), Some(evidence));
        assert_eq!(verdict.http_status(), None);
        assert_eq!(
            verdict.adjudicate_deadline(deadline),
            DeadlineAdjudication::Expired
        );
    }

    /// A terminal verdict recognized inside budget remains the truthful
    /// outcome even when the owner is scheduled only after that budget.
    #[test]
    fn terminal_publication_before_deadline_survives_late_adjudication() {
        let verdict = ExitVerdict::default();
        let deadline = StdInstant::now() + Duration::from_secs(1);
        let evidence =
            verdict.publish_terminal_evidence(ExitClass::Incompatible, Some(501), Some(deadline));
        let after_deadline = deadline + Duration::from_millis(1);

        assert_eq!(evidence.class, ExitClass::Incompatible);
        assert_eq!(
            verdict.adjudicate_deadline(deadline),
            DeadlineAdjudication::Terminal(ExitClass::Incompatible)
        );
        assert!(evidence.at < after_deadline);
    }

    /// Ready is committed when protocol-stack construction completes. The
    /// completion timestamp is the evidence used by deadline adjudication,
    /// not a later publication or waiter-resume instant.
    #[test]
    fn ready_publication_uses_stack_completion_time() {
        let verdict = ExitVerdict::default();
        let completed = StdInstant::now();
        verdict.mark_ready_at(true, false, completed);
        assert_eq!(verdict.establishment_snapshot().ready_at, Some(completed));
        assert!(verdict.is_ready());
    }

    /// A scheduling pause inside device/wake installation is part of the
    /// Ready completion cost. If completion crosses the absolute candidate
    /// deadline, the driver seals timeout instead of publishing a Ready edge
    /// timestamped before the pause.
    #[tokio::test(flavor = "current_thread")]
    async fn ready_installation_crossing_deadline_seals_timeout() {
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let socket = raw_socket_for(peer).await.unwrap();
        let deadline = StdInstant::now() + Duration::from_millis(30);
        let (identity, pin) = test_identity();
        let (_tx, mut driver, verdict) = build_driver_with_cancel(
            DriverInput {
                name: "ready-deadline-test".into(),
                sni: "consumer-masque.cloudflareclient.com".into(),
                identity,
                pin,
                socket,
                peer,
                src_v4: Some(Ipv4Addr::new(192, 0, 2, 2)),
                src_v6: None,
                inner_mtu: 1280,
                handshake_deadline: deadline,
                tcp_socket_buf: 64 * 1024,
                congestion_control: None,
            },
            None,
            None,
        )
        .expect("driver construction");
        driver.wire.pending_freeze = Some(FreezeOutcome {
            effective_mtu: 1280,
            v4: true,
            v6: false,
        });

        READY_INSTALL_TEST_PAUSE.with(|pause| pause.set(Some(Duration::from_millis(80))));
        driver.apply_freeze();
        READY_INSTALL_TEST_PAUSE.with(|pause| pause.set(None));

        assert!(
            !verdict.is_ready(),
            "a completion after the candidate deadline must not publish Ready"
        );
        let evidence = verdict
            .terminal_evidence()
            .expect("late installation seals the timeout outcome");
        assert_eq!(evidence.class, ExitClass::Network);
        assert!(evidence.at >= deadline);
    }

    /// The terminal class becomes visible before endpoint teardown while
    /// the stop barrier stays unfinished until the write side is done.
    #[test]
    fn terminal_publication_and_wire_stop_are_separate() {
        let verdict = ExitVerdict::default();
        verdict.mark(ExitClass::Auth);
        assert_eq!(verdict.class(), ExitClass::Auth);
        assert!(verdict.terminal_at().is_some());
        assert!(!verdict.is_stopped());
        verdict.mark_stopped();
        assert!(verdict.is_stopped());
    }

    /// Evidence carries its own observation time. A timeout adjudication at
    /// a later deadline must still be able to see pressure that was already
    /// local and timely when no peer response ever arrived.
    #[cfg(unix)]
    #[test]
    fn io_evidence_keeps_observation_time_for_deadline_adjudication() {
        let verdict = ExitVerdict::default();
        verdict.record_recoverable_io_error(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        let deadline = StdInstant::now() + Duration::from_millis(50);
        assert_eq!(
            verdict
                .io_error_detail_before_with_terminal(deadline)
                .and_then(|(e, _)| e.raw_os_error()),
            Some(libc::ENOBUFS)
        );
        assert!(verdict
            .io_error_detail_before_with_terminal(StdInstant::now() - Duration::from_millis(1))
            .is_none());
    }

    /// Several EMSGSIZE outcomes can arrive in one asynchronous batch;
    /// the smallest rejected datagram is the only conservative shrink
    /// input.
    #[test]
    fn rejection_batch_keeps_the_smallest_size() {
        assert!(record_rejected_datagram(None, 1400));
        assert!(record_rejected_datagram(Some(1400), 1200));
        assert!(!record_rejected_datagram(Some(1200), 1400));
    }
    /// The synchronous local-pressure branch must make its errno visible
    /// before the potentially blocking debug-log call. The hook runs at
    /// the log boundary; on the old ordering the verdict is still empty.
    #[cfg(any(unix, windows))]
    #[test]
    fn synchronous_enobufs_is_recorded_before_log() {
        use crate::test_socket_errno as test_errno;

        struct EnobufsSocket;

        impl meow_transport::datagram::SocketIo for EnobufsSocket {
            fn poll_send(
                &mut self,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(
                    test_errno::SOCKET_ENOBUFS,
                )))
            }

            fn poll_recv(
                &mut self,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        impl TrackedSocketIo for EnobufsSocket {
            fn tracked_write_capability(&self) -> bool {
                true
            }
        }

        let (identity, pin) = test_identity();
        let input = DriverInput {
            name: "sync-enobufs-test".into(),
            sni: "consumer-masque.cloudflareclient.com".into(),
            identity,
            pin,
            socket: MasqueSocket::Io {
                io: Box::new(EnobufsSocket),
            },
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            src_v4: Some(Ipv4Addr::new(192, 0, 2, 2)),
            src_v6: None,
            inner_mtu: 1280,
            handshake_deadline: StdInstant::now() + Duration::from_secs(1),
            tcp_socket_buf: 64 * 1024,
            congestion_control: None,
        };
        let (_tx, mut driver, verdict) =
            build_driver_with_cancel(input, None, None).expect("driver construction");
        driver
            .wire
            .outbox
            .push_back((Bytes::from_static(b"x"), None));
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        install_sync_send_test_hook(Box::new(move || {
            let errno = verdict
                .io_error_detail()
                .and_then(|error| error.raw_os_error());
            let _ = seen_tx.send(errno);
        }));
        driver.wire.flush_outbox(&mut || false);
        assert_eq!(
            seen_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("sync-send hook fired"),
            Some(test_errno::SOCKET_ENOBUFS),
            "ENOBUFS must already be timestamped verdict evidence at the log boundary"
        );
        assert_eq!(
            driver.wire.outbox.len(),
            1,
            "local pressure keeps the datagram queued"
        );
    }
}

#[cfg(test)]
mod settings_gate_tests {
    use super::*;

    const FINAL: u64 = H3_DATAGRAM_FINAL_SETTING;
    const DRAFT: u64 = H3_DATAGRAM_DRAFT_SETTING;

    /// The Happy path: either token value 1, Extended CONNECT signalled,
    /// transport DATAGRAM budget present.
    #[test]
    fn accepts_either_datagram_token_with_extended_connect() {
        for settings in [
            vec![(FINAL, 1)],
            vec![(DRAFT, 1)],
            vec![(FINAL, 1), (DRAFT, 1)],
            vec![(999, 7), (FINAL, 1)], // unrelated settings ignored
        ] {
            assert!(
                evaluate_peer_settings(&settings, true, Some(1400)).is_ok(),
                "{settings:?} must pass the gate"
            );
        }
    }

    /// Peer never signalled Extended CONNECT — no CONNECT may be sent.
    #[test]
    fn rejects_missing_extended_connect() {
        let err = evaluate_peer_settings(&[(FINAL, 1)], false, Some(1400)).unwrap_err();
        assert_eq!(err, SettingsRejection::NoExtendedConnect);
    }

    /// Both tokens present with contradictory values — the spec's
    /// explicit rejection, even when one of them is a usable `1`.
    #[test]
    fn rejects_conflicting_draft_final_settings() {
        for settings in [vec![(FINAL, 1), (DRAFT, 0)], vec![(FINAL, 0), (DRAFT, 1)]] {
            let err = evaluate_peer_settings(&settings, true, Some(1400)).unwrap_err();
            assert_eq!(err, SettingsRejection::DatagramConflict, "{settings:?}");
        }
    }

    /// Neither token carries value 1 — the session can never forward.
    #[test]
    fn rejects_missing_datagram_token() {
        for settings in [
            vec![],
            vec![(FINAL, 0)],
            vec![(FINAL, 0), (DRAFT, 0)],
            vec![(FINAL, 3)], // only 1 is the protocol's on-value
        ] {
            let err = evaluate_peer_settings(&settings, true, Some(1400)).unwrap_err();
            assert_eq!(err, SettingsRejection::NoDatagramToken, "{settings:?}");
        }
    }

    /// The QUIC transport itself carries no DATAGRAM capability — the
    /// settings token is meaningless without it.
    #[test]
    fn rejects_missing_transport_datagram() {
        let err = evaluate_peer_settings(&[(FINAL, 1)], true, None).unwrap_err();
        assert_eq!(err, SettingsRejection::NoTransportDatagram);
    }

    /// §4 keepalive: half the effective idle timeout. quiche 0.30 does
    /// not expose the negotiated value, so the driver conservatively
    /// derives it as `min(local configured, peer advertised)` with a
    /// zero peer value meaning "no peer constraint" — never "no local
    /// timeout either". Local MASQUE idle timeout is 30 s, so peer=0
    /// must still produce a 15 s ping cadence.
    #[test]
    fn keepalive_uses_both_sides_effective_idle_timeout() {
        assert_eq!(keepalive_interval_from(30_000, 0), Duration::from_secs(15));
        assert_eq!(
            keepalive_interval_from(30_000, 120_000),
            Duration::from_secs(15)
        );
        assert_eq!(
            keepalive_interval_from(30_000, 10_000),
            Duration::from_secs(5)
        );
        assert_eq!(
            keepalive_interval_from(30_000, 20_000),
            Duration::from_secs(10)
        );
        assert_eq!(
            keepalive_interval_from(30_000, 100),
            Duration::from_millis(250)
        );
    }

    /// A MASQUE chained-transport bridge must report a full write queue
    /// as retryable congestion. `MasqueSocket::try_send` turns that into
    /// `WouldBlock`, which is the exact signal `flush_outbox` uses to
    /// retain the QUIC outbox head instead of dropping ciphertext.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn masque_source_filtered_bridge_full_queue_is_retryable_congestion() {
        struct StalledConn;
        #[async_trait::async_trait]
        impl meow_common::ProxyPacketConn for StalledConn {
            async fn read_packet(
                &self,
                _buf: &mut [u8],
            ) -> meow_common::Result<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(
                &self,
                _buf: &[u8],
                _addr: &SocketAddr,
            ) -> meow_common::Result<usize> {
                std::future::pending().await
            }
            fn local_addr(&self) -> meow_common::Result<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> meow_common::Result<()> {
                Ok(())
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn: Arc<dyn meow_common::ProxyPacketConn> = Arc::new(StalledConn);
        let socket = crate::dialer::PacketConnSocket::new_source_filtered(
            conn,
            remote,
            crate::dialer::UdpTarget::Addr(remote),
        );
        let mut socket = MasqueSocket::Io {
            io: Box::new(socket),
        };
        let mut saw_congestion = false;
        // 512 queue slots plus the write pump's in-flight headroom is
        // far below this probe count even if the pump task is never
        // scheduled once.
        for _ in 0..600 {
            match socket.try_send(b"ping") {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    saw_congestion = true;
                    break;
                }
                Err(e) => panic!("unexpected bridge send error: {e:?}"),
            }
            tokio::task::yield_now().await;
        }
        assert!(
            saw_congestion,
            "a full MASQUE bridge queue must surface retryable WouldBlock, not false success"
        );
    }

    /// The confirmed budget substitutes the confirmed PMTU into
    /// quiche's own overhead arithmetic while keeping the peer-frame
    /// clamp represented by the optimistic answer.
    #[test]
    fn confirmed_budget_uses_pmtu_not_probe_inflation() {
        // dcid 8: 1+8 short header, 4 packet number, 16 AEAD, 3
        // DATAGRAM frame overhead = 32 bytes below the UDP payload.
        assert_eq!(confirmed_budget_from(Some(1170), 1200, 8), Some(1168));
        // A lower optimistic answer is the peer DATAGRAM-frame clamp
        // and remains authoritative.
        assert_eq!(confirmed_budget_from(Some(1100), 1200, 8), Some(1100));
        assert_eq!(confirmed_budget_from(Some(100), 20, 8), None);
        assert_eq!(confirmed_budget_from(None, 1200, 8), None);
    }

    /// EMSGSIZE proves only that the failing size is too large, so the
    /// stored inner ceiling is derived from one byte below that wire
    /// size, never from the failing size itself.
    #[test]
    fn emsgsize_hint_is_strictly_below_rejected_wire_size() {
        assert_eq!(rejected_datagram_hint(1000, 8, 0), 965);
        assert_eq!(rejected_datagram_hint(20, 8, 0), 0);
    }

    #[cfg(unix)]
    #[test]
    fn emsgsize_errno_is_detected() {
        assert!(is_message_too_large(&std::io::Error::from_raw_os_error(
            libc::EMSGSIZE
        )));
        assert!(!is_message_too_large(&std::io::Error::from_raw_os_error(
            libc::EHOSTUNREACH
        )));
    }

    /// Both h3 stream-credit errors are recoverable establishment
    /// waits: quiche may report the dedicated h3 variant or wrap its
    /// transport `StreamLimit`, depending on where credit ran out.
    #[test]
    fn stream_credit_errors_are_recoverable() {
        assert!(is_stream_credit_blocked(&h3::Error::StreamBlocked));
        assert!(is_stream_credit_blocked(&h3::Error::TransportError(
            quiche::Error::StreamLimit
        )));
        assert!(!is_stream_credit_blocked(&h3::Error::TransportError(
            quiche::Error::FlowControl
        )));
    }

    /// The pass loop's timer starvation guard is a pure deadline check:
    /// an already-expired quiche deadline is serviced before event
    /// selection, while a future/none deadline is not.
    #[test]
    fn expired_timer_detection_is_absolute() {
        let now = StdInstant::now();
        assert!(timer_deadline_expired(Some(now), now));
        assert!(timer_deadline_expired(
            Some(now.checked_sub(Duration::from_millis(1)).unwrap()),
            now
        ));
        assert!(!timer_deadline_expired(
            Some(now + Duration::from_millis(1)),
            now
        ));
        assert!(!timer_deadline_expired(None, now));
    }

    /// §6 freeze arithmetic: `min(configured, budget - varint(qsid) -
    /// varint(0))` with underflow rejection.
    #[test]
    fn freeze_arithmetic_min_and_underflow() {
        // Ample budget — configured mtu wins.
        let out = compute_freeze(1280, Some(1452), 0, true, false).unwrap();
        assert_eq!(out.effective_mtu, 1280);
        // Narrow budget — path wins: 1000 - 1 (qsid 0) - 1 (context) = 998.
        let out = compute_freeze(1280, Some(1000), 0, true, false).unwrap();
        assert_eq!(out.effective_mtu, 998);
        // qsid large enough for a two-byte varint (>= 64): 1000 - 2 - 1.
        let out = compute_freeze(1280, Some(1000), 256, true, false).unwrap();
        assert_eq!(out.effective_mtu, 997);
        // Underflow — the budget cannot even frame.
        assert!(compute_freeze(1280, Some(1), 0, true, false).is_err());
        // No transport budget at all.
        assert!(compute_freeze(1280, None, 0, true, false).is_err());
    }

    /// §6 family viability: v4 needs 576, v6 needs 1280 — a dual node
    /// degrades to v4-only, a single-family node below its floor fails.
    #[test]
    fn freeze_family_matrix() {
        // Dual stack, ample: both.
        let out = compute_freeze(1280, Some(1452), 0, true, true).unwrap();
        assert!(out.v4 && out.v6);
        // Dual stack, narrow (effective 998): v4-only.
        let out = compute_freeze(1280, Some(1000), 0, true, true).unwrap();
        assert!(out.v4 && !out.v6);
        // v6-only, narrow: failure.
        assert!(compute_freeze(1280, Some(1000), 0, false, true).is_err());
        // v6-only, exactly 1280 effective: viable.
        let out = compute_freeze(1280, Some(1282), 0, false, true).unwrap();
        assert!(!out.v4 && out.v6);
        // v6-only, one byte under: failure.
        assert!(compute_freeze(1280, Some(1281), 0, false, true).is_err());
        // v4-only, exactly 576 effective: viable.
        let out = compute_freeze(576, Some(578), 0, true, false).unwrap();
        assert!(out.v4);
        // v4-only below 576: failure.
        assert!(compute_freeze(1280, Some(577), 0, true, false).is_err());
    }

    fn v1_long_header(ty: u8, payload_len: usize) -> Vec<u8> {
        let mut out = vec![0xc0 | (ty << 4), 0, 0, 0, 1, 1, 8, 1, 8];
        assert!(payload_len < 64);
        if ty == 0 {
            out.push(0);
        }
        out.push(payload_len as u8);
        out.resize(out.len() + payload_len, 0);
        out
    }

    #[test]
    fn close_provenance_accepts_only_authenticated_layouts() {
        assert!(close_provenance_excludes_initial(&v1_long_header(2, 20)));
        let mut handshake_then_short = v1_long_header(2, 20);
        handshake_then_short.extend_from_slice(&[0x40, 1, 2]);
        assert!(close_provenance_excludes_initial(&handshake_then_short));
        assert!(close_provenance_excludes_initial(&[0x40, 1, 2]));
    }

    #[test]
    fn close_provenance_rejects_initial_zero_rtt_and_ambiguity() {
        assert!(!close_provenance_excludes_initial(&v1_long_header(0, 20)));
        assert!(!close_provenance_excludes_initial(&v1_long_header(1, 20)));
        let mut mixed = v1_long_header(0, 20);
        mixed.extend_from_slice(&v1_long_header(2, 20));
        assert!(!close_provenance_excludes_initial(&mixed));
        let mut truncated = v1_long_header(2, 20);
        truncated.pop();
        assert!(!close_provenance_excludes_initial(&truncated));
        assert!(!close_provenance_excludes_initial(&[]));
        let mut bad_version = v1_long_header(2, 20);
        bad_version[4] = 9;
        assert!(!close_provenance_excludes_initial(&bad_version));
    }

    /// The path budget must leave positive inner payload after the
    /// quarter-stream and context varints — a gate against paths whose
    /// DATAGRAM frame can never carry even one IP byte.
    #[test]
    fn rejects_budget_without_positive_inner_room() {
        assert_eq!(
            evaluate_peer_settings(&[(FINAL, 1)], true, Some(2)).unwrap_err(),
            SettingsRejection::BudgetTooSmall
        );
        assert!(evaluate_peer_settings(&[(FINAL, 1)], true, Some(3)).is_ok());
    }
}

#[cfg(test)]
mod r14_regression_tests {
    use super::*;

    fn status_headers(values: &[&[u8]]) -> Vec<h3::Header> {
        values
            .iter()
            .map(|value| h3::Header::new(b":status", value))
            .collect()
    }

    #[test]
    fn connect_status_requires_exactly_one_three_digit_http_value() {
        assert_eq!(
            connect_response_status(&status_headers(&[b"200"])),
            Some(200)
        );
        assert_eq!(
            connect_response_status(&status_headers(&[b"599"])),
            Some(599)
        );
        for value in [
            b"099".as_slice(),
            b"600",
            b"0200",
            b"20",
            b"2000",
            b"2x0",
            b"not-a-status",
        ] {
            assert_eq!(connect_response_status(&status_headers(&[value])), None);
        }
        assert_eq!(
            connect_response_status(&status_headers(&[b"200", b"200"])),
            None
        );
        assert_eq!(
            connect_response_status(&status_headers(&[b"200", b"403"])),
            None
        );
        assert_eq!(connect_response_status(&[]), None);
    }

    #[cfg(unix)]
    #[test]
    fn causal_terminal_io_preserves_errno_and_rejects_historical_detail() {
        let verdict = ExitVerdict::default();
        verdict.mark_ready(true, false);
        let cause = std::io::Error::from_raw_os_error(libc::ECONNRESET);
        verdict.record_causal_io_error(&cause);
        verdict.mark(ExitClass::Network);
        assert_eq!(
            verdict
                .causal_io_error_for_terminal()
                .and_then(|error| error.raw_os_error()),
            Some(libc::ECONNRESET)
        );

        let historical = ExitVerdict::default();
        historical.mark_ready(true, false);
        historical.record_terminal_io_error(&cause);
        historical.mark(ExitClass::Network);
        assert!(historical.causal_io_error_for_terminal().is_none());

        let protocol = ExitVerdict::default();
        protocol.mark_ready(true, false);
        protocol.record_causal_io_error(&cause);
        protocol.publish_terminal_evidence(ExitClass::Incompatible, None, None);
        assert!(protocol.causal_io_error_for_terminal().is_none());
    }
}
