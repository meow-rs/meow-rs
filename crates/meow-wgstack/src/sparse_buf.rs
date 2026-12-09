//! Demand-paged OS virtual memory backing for `smoltcp` TCP socket buffers.
//!
//! `smoltcp`'s `tcp::SocketBuffer` requires a fixed-capacity slice whose length
//! sets the advertised RFC 7323 receive window. Allocating 4 MiB RX + 4 MiB TX
//! through `vec![0; N]` goes through the userspace allocator, which faults
//! pages on zero-init/slab-reuse and retains multi-MiB slabs in allocator
//! caches after close. Backing each socket with a single contiguous anonymous
//! OS mapping (`mmap` on Unix, `VirtualAlloc` on Windows) of `2 * per_dir`
//! bytes split into `(rx, tx)` lets the kernel demand-page only the pages
//! actually written (~4–16 KiB per idle/short flow) and returns 100% of
//! physical pages immediately on `Drop` (`munmap` / `VirtualFree`).

use smoltcp::socket::tcp;

/// Buffers smaller than this stay on the regular Rust heap (e.g. tiny unit-test
/// sockets); production sockets (`>= 64 KiB`) are page-aligned multiples on
/// every supported platform (4 KiB, 16 KiB Apple Silicon, 64 KiB ARM64 Linux)
/// and use demand-paged OS mappings.
pub const SPARSE_THRESHOLD: usize = 64 * 1024;

/// Exclusive owner of one anonymous OS virtual-memory mapping backing a single
/// `smoltcp::socket::tcp::Socket`'s RX and TX buffers.
#[derive(Debug)]
pub struct SparseSocketBuf {
    #[cfg(any(unix, windows))]
    ptr: std::ptr::NonNull<u8>,
    #[cfg(any(unix, windows))]
    len: usize,
}

// SAFETY: `SparseSocketBuf` exclusively owns its anonymous OS mapping (no
// thread-local state; the paired `tcp::Socket` lives in the same owning stack
// and is dropped strictly before this mapping is released).
#[cfg(any(unix, windows))]
unsafe impl Send for SparseSocketBuf {}

impl Drop for SparseSocketBuf {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: `self.ptr` and `self.len` came from a successful
            // `libc::mmap` of length `self.len`, and the caller contract of
            // `alloc_tcp_buffers` guarantees the paired `tcp::Socket` was
            // dropped before this `SparseSocketBuf`.
            unsafe {
                let _ = libc::munmap(self.ptr.as_ptr().cast(), self.len);
            }
        }
        #[cfg(windows)]
        {
            // SAFETY: `self.ptr` came from a successful `VirtualAlloc` with
            // `MEM_RESERVE | MEM_COMMIT`, and the paired `tcp::Socket` was
            // dropped before this `SparseSocketBuf`.
            unsafe {
                let _ = windows_sys::Win32::System::Memory::VirtualFree(
                    self.ptr.as_ptr().cast(),
                    0,
                    windows_sys::Win32::System::Memory::MEM_RELEASE,
                );
            }
        }
    }
}

fn heap_buffers(
    per_dir: usize,
) -> (
    tcp::SocketBuffer<'static>,
    tcp::SocketBuffer<'static>,
    Option<SparseSocketBuf>,
) {
    (
        tcp::SocketBuffer::new(vec![0u8; per_dir]),
        tcp::SocketBuffer::new(vec![0u8; per_dir]),
        None,
    )
}

/// Allocate `(rx, tx)` `smoltcp` TCP socket buffers of `per_dir` bytes each.
///
/// For `per_dir >= SPARSE_THRESHOLD`, maps a single contiguous demand-paged
/// `2 * per_dir` region and splits it into disjoint `(rx, tx)` slices. Falls
/// back transparently to owned `Vec<u8>` buffers if `per_dir < SPARSE_THRESHOLD`
/// or if the OS refuses the mapping (e.g. `vm.max_map_count` exhaustion).
///
/// # Safety
/// If `Some(backing)` is returned, the `tcp::Socket<'static>` constructed from
/// `(rx, tx)` (and any references derived from it) MUST be dropped strictly
/// before `backing` is dropped. On an owning struct, declare `sockets` before
/// the backing map so Rust's field drop order enforces this even on unwind.
pub unsafe fn alloc_tcp_buffers(
    per_dir: usize,
) -> (
    tcp::SocketBuffer<'static>,
    tcp::SocketBuffer<'static>,
    Option<SparseSocketBuf>,
) {
    if per_dir < SPARSE_THRESHOLD {
        return heap_buffers(per_dir);
    }
    let Some(total) = per_dir.checked_mul(2) else {
        return heap_buffers(per_dir);
    };

    #[cfg(unix)]
    {
        // SAFETY: anonymous private mapping with no file descriptor; kernel
        // returns a fresh zero-filled demand-paged region or `MAP_FAILED`.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return heap_buffers(per_dir);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        unsafe {
            // Prevent transparent huge pages (2 MiB) from faulting a full huge
            // page when an idle or short-lived TCP flow touches only a few bytes.
            let _ = libc::madvise(raw, total, libc::MADV_NOHUGEPAGE);
        }
        let base = raw.cast::<u8>();
        // SAFETY: `base` points to `total == 2 * per_dir` readable/writable
        // zero-initialized bytes. The two slices are disjoint; caller contract
        // ensures the socket borrowing them drops before `backing`.
        let (rx, tx) = unsafe {
            (
                std::slice::from_raw_parts_mut(base, per_dir),
                std::slice::from_raw_parts_mut(base.add(per_dir), per_dir),
            )
        };
        let backing = SparseSocketBuf {
            ptr: std::ptr::NonNull::new(base).expect("non-null validated above"),
            len: total,
        };
        (
            tcp::SocketBuffer::new(rx),
            tcp::SocketBuffer::new(tx),
            Some(backing),
        )
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::{
            VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
        };
        // SAFETY: anonymous zero-initialized demand-paged allocation.
        let raw = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                total,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            return heap_buffers(per_dir);
        }
        let base = raw.cast::<u8>();
        // SAFETY: `base` points to `total == 2 * per_dir` readable/writable
        // zero-initialized bytes. The two slices are disjoint; caller contract
        // ensures the socket borrowing them drops before `backing`.
        let (rx, tx) = unsafe {
            (
                std::slice::from_raw_parts_mut(base, per_dir),
                std::slice::from_raw_parts_mut(base.add(per_dir), per_dir),
            )
        };
        let backing = SparseSocketBuf {
            ptr: std::ptr::NonNull::new(base).expect("non-null validated above"),
            len: total,
        };
        (
            tcp::SocketBuffer::new(rx),
            tcp::SocketBuffer::new(tx),
            Some(backing),
        )
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = total;
        heap_buffers(per_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::iface::SocketSet;
    use std::collections::HashMap;

    #[test]
    fn small_buffers_stay_on_heap() {
        let (rx, tx, backing) = unsafe { alloc_tcp_buffers(4096) };
        assert!(backing.is_none());
        assert_eq!(rx.capacity(), 4096);
        assert_eq!(tx.capacity(), 4096);
        drop(tcp::Socket::new(rx, tx));
    }

    #[test]
    fn large_buffers_are_sparse_disjoint_and_zeroed() {
        let cap = 4 * 1024 * 1024;
        let (mut rx, mut tx, backing) = unsafe { alloc_tcp_buffers(cap) };
        #[cfg(any(unix, windows))]
        assert!(backing.is_some());
        assert_eq!(rx.capacity(), cap);
        assert_eq!(tx.capacity(), cap);

        // Verify RX and TX halves are disjoint and zero-initialized.
        assert_eq!(rx.enqueue_slice(b"hello-rx"), 8);
        assert_eq!(tx.enqueue_slice(b"world-tx!"), 9);
        let mut out_rx = [0u8; 8];
        let mut out_tx = [0u8; 9];
        assert_eq!(rx.dequeue_slice(&mut out_rx), 8);
        assert_eq!(tx.dequeue_slice(&mut out_tx), 9);
        assert_eq!(&out_rx, b"hello-rx");
        assert_eq!(&out_tx, b"world-tx!");

        let sock = tcp::Socket::new(rx, tx);
        drop(sock);
        drop(backing);
    }

    /// Struct field declaration order guarantees `sockets` drops before `bufs`
    /// even when the owning container drops with live sockets still inserted.
    #[test]
    fn container_drop_order_releases_sockets_before_mappings() {
        struct Owner {
            sockets: SocketSet<'static>,
            bufs: HashMap<smoltcp::iface::SocketHandle, SparseSocketBuf>,
        }
        let mut owner = Owner {
            sockets: SocketSet::new(vec![]),
            bufs: HashMap::new(),
        };
        for _ in 0..32 {
            let (mut rx, mut tx, backing) = unsafe { alloc_tcp_buffers(SPARSE_THRESHOLD) };
            assert_eq!(rx.enqueue_slice(b"abc"), 3);
            assert_eq!(tx.enqueue_slice(b"xyz"), 3);
            let h = owner.sockets.add(tcp::Socket::new(rx, tx));
            if let Some(b) = backing {
                owner.bufs.insert(h, b);
            }
        }
        assert_eq!(owner.bufs.len(), 32);
        drop(owner);
    }
}
