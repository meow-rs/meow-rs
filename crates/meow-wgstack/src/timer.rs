//! High-resolution sub-millisecond async timer for single-threaded data-plane
//! actors (`TcpTxPacer` microburst pacing and `1 ms` delayed-ACK timers).
//!
//! Tokio's hashed timer wheel quantizes `tokio::time::sleep` to `1 ms` ticks
//! (`~1.29 ms` median wakeup for a `65.5 µs` request), which throttles pure
//! timer-paced window fills when no intervening RX ACK arrives. [`HighResTimer`]
//! delegates `>= 2 ms` waits to `tokio::time::sleep` (zero FD overhead when
//! idle) and lazily opens one OS kernel high-resolution timer FD for `< 2 ms`
//! waits:
//! - **Linux / Android**: `timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)`
//!   registered on the actor runtime's `epoll` reactor via [`AsyncFd`].
//! - **macOS / iOS / tvOS**: nested `kqueue()` armed with one-shot
//!   `EVFILT_TIMER` (`NOTE_NSECONDS | NOTE_CRITICAL | NOTE_LEEWAY`, `0 ns`
//!   leeway via `kevent64`) registered on the actor runtime's outer `kqueue`
//!   reactor via [`AsyncFd`].
//! - **Other targets**: seamless fallback to `tokio::time::sleep`.

use std::time::Duration;

/// Durations at or above `2 ms` use Tokio's standard timer wheel; sub-`2 ms`
/// deadlines (`~20–150 µs` `TcpTxPacer` intervals and `<= 1 ms` `smoltcp`
/// delayed-ACK timers) use the OS high-resolution kernel timer.
const HIGH_RES_THRESHOLD: Duration = Duration::from_millis(2);

/// Reusable per-actor sub-millisecond async timer safe for cancellation inside
/// `tokio::select!`.
#[derive(Default)]
pub struct HighResTimer {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos"
    ))]
    inner: Option<imp::OsTimer>,
}

impl HighResTimer {
    /// Construct a new lazily initialized high-resolution timer (`0` file
    /// descriptors opened until the first sub-`2 ms` wait).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos"
            ))]
            inner: None,
        }
    }

    /// Sleep for `dur`, waking with microsecond precision when
    /// `dur < 2 ms` on supported Unix kernels. Cancel-safe inside
    /// `tokio::select!`.
    pub async fn sleep(&mut self, dur: Duration) {
        if dur.is_zero() {
            return;
        }
        if dur >= HIGH_RES_THRESHOLD {
            tokio::time::sleep(dur).await;
            return;
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos"
        ))]
        {
            if self.inner.is_none() {
                self.inner = imp::OsTimer::new().ok();
            }
            if let Some(os_timer) = self.inner.as_mut() {
                if os_timer.sleep(dur).await.is_ok() {
                    return;
                }
            }
        }
        tokio::time::sleep(dur).await;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    pub(super) struct OsTimer {
        fd: AsyncFd<OwnedFd>,
    }

    struct DisarmGuard {
        raw_fd: RawFd,
        armed: bool,
    }

    impl Drop for DisarmGuard {
        fn drop(&mut self) {
            if self.armed {
                let zero = libc::itimerspec {
                    it_interval: libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    it_value: libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                };
                // SAFETY: `self.raw_fd` is borrowed from `&mut OsTimer`, which
                // outlives `DisarmGuard` across the `sleep` future's lifetime.
                unsafe {
                    let _ = libc::timerfd_settime(
                        self.raw_fd,
                        0,
                        &raw const zero,
                        std::ptr::null_mut(),
                    );
                }
            }
        }
    }

    impl OsTimer {
        pub(super) fn new() -> io::Result<Self> {
            // SAFETY: `timerfd_create` takes plain integer flags and returns a
            // newly owned file descriptor or -1 with `errno`.
            let raw = unsafe {
                libc::timerfd_create(
                    libc::CLOCK_MONOTONIC,
                    libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw >= 0` is a fresh owned `timerfd` wrapped in
            // `OwnedFd`, which keeps the descriptor valid for the entire
            // lifetime of `AsyncFd` and closes it only after `AsyncFd` drops.
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            let fd = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE)? };
            Ok(Self { fd })
        }

        pub(super) async fn sleep(&mut self, dur: Duration) -> io::Result<()> {
            let raw_fd = self.fd.get_ref().as_raw_fd();
            // Avoid deprecated `libc::time_t` on 32-bit musl (`time64`); let
            // `try_into()` target `timespec.tv_sec` directly (`i32` or `i64`).
            let secs = dur.as_secs().try_into().unwrap_or(0);
            // `Duration::subsec_nanos()` is strictly `< 1_000_000_000 < i32::MAX`,
            // so narrowing through `i32` then widening via `.into()` compiles on
            // both 32-bit (`tv_nsec: i32`) and 64-bit (`tv_nsec: i64`) targets.
            let sub = i32::try_from(dur.subsec_nanos()).unwrap_or(999_999_999);
            let nsecs = if secs == 0 && sub == 0 { 1 } else { sub };
            #[allow(
                clippy::useless_conversion,
                reason = "tv_nsec is i32 on 32-bit targets and i64 on 64-bit targets"
            )]
            let spec = libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: libc::timespec {
                    tv_sec: secs,
                    tv_nsec: nsecs.into(),
                },
            };
            // `timerfd_settime` atomically resets any unread expiration count in
            // the kernel before arming the new one-shot deadline.
            // SAFETY: `raw_fd` is a valid `timerfd` and `spec` is initialized.
            let ret =
                unsafe { libc::timerfd_settime(raw_fd, 0, &raw const spec, std::ptr::null_mut()) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut disarm = DisarmGuard {
                raw_fd,
                armed: true,
            };

            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| drain_timerfd(inner.get_ref().as_raw_fd())) {
                    Ok(Ok(())) => {
                        disarm.armed = false;
                        guard.clear_ready();
                        return Ok(());
                    }
                    Err(_would_block) => {}
                    Ok(Err(e)) => {
                        disarm.armed = false;
                        return Err(e);
                    }
                }
            }
        }
    }

    fn drain_timerfd(raw_fd: RawFd) -> io::Result<()> {
        let mut ticks = 0u64;
        loop {
            // SAFETY: `ticks` is an 8-byte `u64` stack buffer matching the
            // `timerfd` read contract on a `TFD_NONBLOCK` descriptor.
            let n = unsafe {
                libc::read(
                    raw_fd,
                    (&raw mut ticks).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if n == std::mem::size_of::<u64>() as isize {
                return Ok(());
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    const TIMER_IDENT: u64 = 1;
    static ZERO_TS: libc::timespec = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    pub(super) struct OsTimer {
        fd: AsyncFd<OwnedFd>,
    }

    struct DisarmGuard {
        raw_fd: RawFd,
        armed: bool,
    }

    impl Drop for DisarmGuard {
        fn drop(&mut self) {
            if self.armed {
                let del = libc::kevent64_s {
                    ident: TIMER_IDENT,
                    filter: libc::EVFILT_TIMER,
                    flags: libc::EV_DELETE,
                    fflags: 0,
                    data: 0,
                    udata: 0,
                    ext: [0, 0],
                };
                let mut sink = unsafe { std::mem::zeroed::<libc::kevent64_s>() };
                // SAFETY: `self.raw_fd` is a live `kqueue` fd outliving `DisarmGuard`.
                unsafe {
                    let _ = libc::kevent64(
                        self.raw_fd,
                        &raw const del,
                        1,
                        std::ptr::null_mut(),
                        0,
                        0,
                        &raw const ZERO_TS,
                    );
                    let _ = libc::kevent64(
                        self.raw_fd,
                        std::ptr::null(),
                        0,
                        &raw mut sink,
                        1,
                        0,
                        &raw const ZERO_TS,
                    );
                }
            }
        }
    }

    impl OsTimer {
        pub(super) fn new() -> io::Result<Self> {
            // SAFETY: `kqueue()` takes no arguments and returns a fresh fd or -1.
            let raw = unsafe { libc::kqueue() };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw >= 0` is a valid owned fd; mark `FD_CLOEXEC`.
            unsafe {
                let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            // SAFETY: `raw` is a fresh owned `kqueue` file descriptor wrapped in
            // `OwnedFd`, which keeps the descriptor valid for the entire
            // lifetime of `AsyncFd` and closes it only after `AsyncFd` drops.
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            let fd = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE)? };
            Ok(Self { fd })
        }

        pub(super) async fn sleep(&mut self, dur: Duration) -> io::Result<()> {
            let raw_fd = self.fd.get_ref().as_raw_fd();
            // Drain any stale event before arming a fresh one-shot deadline.
            let _ = drain_kqueue_timer(raw_fd);

            let nanos = dur.as_nanos().clamp(1, i64::MAX as u128) as i64;
            // `NOTE_CRITICAL | NOTE_LEEWAY` with `ext[1] = 0` disables XNU's
            // default power-saving timer coalescing window (which otherwise
            // stretches sub-millisecond timers toward ~0.6–1 ms under load or
            // inside virtualized macOS runners).
            let arm = libc::kevent64_s {
                ident: TIMER_IDENT,
                filter: libc::EVFILT_TIMER,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                fflags: libc::NOTE_NSECONDS | libc::NOTE_CRITICAL | libc::NOTE_LEEWAY,
                data: nanos,
                udata: 0,
                ext: [0, 0],
            };
            // SAFETY: `raw_fd` is a valid `kqueue` fd and `arm` is initialized.
            let ret = unsafe {
                libc::kevent64(
                    raw_fd,
                    &raw const arm,
                    1,
                    std::ptr::null_mut(),
                    0,
                    0,
                    &raw const ZERO_TS,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut disarm = DisarmGuard {
                raw_fd,
                armed: true,
            };

            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| drain_kqueue_timer(inner.get_ref().as_raw_fd())) {
                    Ok(Ok(())) => {
                        disarm.armed = false;
                        guard.clear_ready();
                        return Ok(());
                    }
                    Err(_would_block) => {}
                    Ok(Err(e)) => {
                        disarm.armed = false;
                        return Err(e);
                    }
                }
            }
        }
    }

    fn drain_kqueue_timer(raw_fd: RawFd) -> io::Result<()> {
        let mut out = unsafe { std::mem::zeroed::<libc::kevent64_s>() };
        loop {
            // SAFETY: `ZERO_TS` makes `kevent64` strictly non-blocking; `out` is
            // valid for 1 `kevent64_s` entry.
            let got = unsafe {
                libc::kevent64(
                    raw_fd,
                    std::ptr::null(),
                    0,
                    &raw mut out,
                    1,
                    0,
                    &raw const ZERO_TS,
                )
            };
            if got > 0 {
                return Ok(());
            }
            if got == 0 {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos"
    ))]
    #[tokio::test(flavor = "current_thread")]
    async fn high_res_timer_sub_millisecond_wakeup_beats_tokio_timer_wheel() {
        let mut timer = HighResTimer::new();
        let target = Duration::from_nanos(65_536);
        // Warm lazy FD registration.
        timer.sleep(target).await;
        assert!(
            timer.inner.is_some(),
            "OS high-resolution timer FD must initialize on Unix targets"
        );

        let mut samples = Vec::with_capacity(21);
        for _ in 0..21 {
            let t0 = Instant::now();
            timer.sleep(target).await;
            samples.push(t0.elapsed());
        }
        samples.sort();
        let median = samples[samples.len() / 2];

        let mut tokio_samples = Vec::with_capacity(11);
        for _ in 0..11 {
            let t0 = Instant::now();
            tokio::time::sleep(target).await;
            tokio_samples.push(t0.elapsed());
        }
        tokio_samples.sort();
        let tokio_median = tokio_samples[tokio_samples.len() / 2];

        assert!(
            median < Duration::from_millis(1) && median < tokio_median,
            "expected sub-millisecond HighResTimer median wakeup beating Tokio timer wheel (<1 ms and < {tokio_median:?}), got {median:?} (samples={samples:?})"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn high_res_timer_cancel_in_select_does_not_leak_stale_readiness() {
        let mut timer = HighResTimer::new();
        // Arm a 1.2 ms timer and cancel it after 50 µs via an earlier branch.
        tokio::select! {
            biased;
            () = async {
                let mut fast = HighResTimer::new();
                fast.sleep(Duration::from_micros(50)).await;
            } => {}
            () = timer.sleep(Duration::from_micros(1200)) => {
                panic!("1.2 ms timer must not beat 50 µs branch");
            }
        }
        // Let the cancelled 1.2 ms deadline pass on the wall clock, then arm a
        // fresh 300 µs wait: must NOT return immediately from stale readiness!
        tokio::time::sleep(Duration::from_millis(3)).await;
        let t0 = Instant::now();
        timer.sleep(Duration::from_micros(300)).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_micros(220),
            "re-armed timer returned too early ({elapsed:?}); stale readiness leaked"
        );
    }
}
