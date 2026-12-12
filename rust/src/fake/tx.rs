use std::io;
use std::time::Duration;

/// Max retry budget when NIC/qdisc TX queue reports ENOBUFS/EAGAIN.
pub const FAKE_SEND_BUDGET: Duration = Duration::from_millis(100);

/// Linux TPACKET_V2 TX ring ABI constants (from `<linux/if_packet.h>`).
/// Defined OS-independently so layout math is unit-tested on every OS.
pub const TPACKET_ALIGNMENT: usize = 16;
/// `TPACKET_ALIGN(sizeof(struct tpacket2_hdr))` = 32 bytes.
pub const TPACKET2_HDR_SIZE: usize = 32;
/// `TPACKET2_HDRLEN = TPACKET_ALIGN(32) + sizeof(sockaddr_ll)(20)` = 52 bytes.
pub const TPACKET2_HDR_LEN: usize = 52;

/// Caps fake-TX workers (and AF_PACKET rings) to available CPU parallelism,
/// matching Go's `fakeWorkerCount` (`min(concurrency, max(1, GOMAXPROCS))`).
pub fn fake_worker_count(concurrency: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    concurrency.min(cpus).max(1)
}

/// Splits `total` queries evenly across `n_workers`, giving the first
/// `total % n_workers` workers one extra query so the sum equals `total`.
pub fn worker_quota(total: u64, n_workers: usize, worker_id: usize) -> u64 {
    let n = n_workers as u64;
    let base = total / n;
    if (worker_id as u64) < (total % n) {
        base + 1
    } else {
        base
    }
}

/// Per-worker L2 Ethernet frame transmitter for fake-source modes.
pub trait FakeTx: Send {
    /// Returns a writable buffer slice for the next frame (on Linux TX_RING
    /// this points directly into the mmap'd kernel ring — zero copy).
    fn next_slot(&mut self) -> io::Result<&mut [u8]>;
    /// Commits `len` bytes written into the buffer returned by `next_slot`.
    fn commit(&mut self, len: usize) -> io::Result<()>;
    /// Flushes queued frames to the kernel/NIC.
    fn flush(&mut self) -> io::Result<()>;
    /// Explicitly drains and releases resources (also called on Drop).
    fn close(&mut self) -> io::Result<()>;
}

/// Validated `TPACKET_V2` `PACKET_TX_RING` geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRingLayout {
    pub block_size: usize,
    pub block_nr: usize,
    pub frame_size: usize,
    pub frame_nr: usize,
    pub total_bytes: usize,
}

/// Calculates valid `TPACKET_V2` `PACKET_TX_RING` dimensions satisfying all
/// Linux `packet_set_ring()` invariants (matches Go's `computeTxRingLayout`).
pub fn compute_tx_ring_layout(
    max_frame_len: usize,
    batch_size: usize,
    page_size: usize,
) -> TxRingLayout {
    let page_size = if page_size == 0 { 4096 } else { page_size };
    let max_frame_len = max_frame_len.max(60);
    let batch_size = batch_size.max(1);

    let frame_size = next_pow2(256usize.max(TPACKET2_HDR_LEN + max_frame_len));
    let block_size = next_pow2(65536usize.max(page_size.max(frame_size)));
    let frames_per_block = block_size / frame_size;

    let want_frames = 2048usize.max(batch_size * 8);
    let block_nr = 4usize.max(want_frames.div_ceil(frames_per_block));
    let frame_nr = block_nr * frames_per_block;

    TxRingLayout {
        block_size,
        block_nr,
        frame_size,
        frame_nr,
        total_bytes: block_size * block_nr,
    }
}

pub fn next_pow2(n: usize) -> usize {
    n.max(1).next_power_of_two()
}

pub fn open_fake_tx(
    if_name: &str,
    eth_proto: u16,
    max_frame_len: usize,
    batch_size: usize,
) -> io::Result<Box<dyn FakeTx>> {
    #[cfg(target_os = "linux")]
    {
        crate::fake::tx_linux::open_fake_tx(if_name, eth_proto, max_frame_len, batch_size)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (eth_proto, batch_size);
        crate::fake::tx_pcap::open_fake_tx(if_name, max_frame_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_tx_ring_layout() {
        let cases = [
            ("small DNS 4K page", 90, 100, 4096),
            ("DNS batch 256 4K page", 128, 256, 4096),
            ("tcpfake 3x256 batch 4K page", 140, 768, 4096),
            ("MTU 1514 4K page", 1514, 256, 4096),
            ("arm64 64K page", 128, 256, 65536),
            ("jumbo 4096 frame", 4096, 64, 4096),
            ("tiny inputs", 0, 0, 0),
        ];

        for (name, max_frame_len, batch_size, page_size) in cases {
            let ps = if page_size == 0 { 4096 } else { page_size };
            let l = compute_tx_ring_layout(max_frame_len, batch_size, page_size);
            assert_eq!(l.frame_size % TPACKET_ALIGNMENT, 0, "{name}");
            let want_min = max_frame_len.max(60);
            assert!(l.frame_size - TPACKET2_HDR_LEN >= want_min, "{name}");
            assert!(l.frame_size - TPACKET2_HDR_SIZE >= want_min, "{name}");
            assert_eq!(l.block_size % ps, 0, "{name}");
            assert!(
                l.block_size >= l.frame_size && l.block_size.is_multiple_of(l.frame_size),
                "{name}"
            );
            let fpb = l.block_size / l.frame_size;
            assert_eq!(l.frame_nr, l.block_nr * fpb, "{name}");
            assert_eq!(l.total_bytes, l.block_size * l.block_nr, "{name}");
            assert!(l.frame_nr >= 2048 && l.frame_nr >= batch_size * 8, "{name}");
        }
    }

    #[test]
    fn test_worker_quota_preserves_total() {
        for (total, n_workers) in [
            (1024 * 1_000_000u64, 10usize),
            (100, 10),
            (103, 10),
            (7, 10),
            (1, 1),
        ] {
            let sum: u64 = (0..n_workers)
                .map(|w| worker_quota(total, n_workers, w))
                .sum();
            assert_eq!(sum, total);
        }
    }
}
