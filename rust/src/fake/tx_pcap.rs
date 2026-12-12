#![cfg(not(target_os = "linux"))]

use std::io;
use std::thread;
use std::time::{Duration, Instant};

use pcap::{Active, Capture};

use crate::fake::netif::pcap_device_name;
use crate::fake::tx::{FAKE_SEND_BUDGET, FakeTx};

/// Cross-platform (macOS / Windows / BSD) TX-only L2 sender backed by libpcap / Npcap.
///
/// Opens the interface non-promiscuously with a tiny snaplen (64) and installs a
/// drop-all BPF filter (`less 0`) so outbound packets aren't cloned into unused
/// capture buffers. Absorbs macOS/BSD `ENOBUFS` ("No buffer space available") via
/// yield + short backoff up to `FAKE_SEND_BUDGET` (matching Go's `sendFakeFrame`).
struct PcapFakeTx {
    cap: Option<Capture<Active>>,
    scratch: Vec<u8>,
}

pub fn open_fake_tx(if_name: &str, max_frame_len: usize) -> io::Result<Box<dyn FakeTx>> {
    let dev_name = pcap_device_name(if_name);
    let inactive = Capture::from_device(dev_name.as_str())
        .map_err(|e| io::Error::other(format!("pcap device {dev_name}: {e}")))?
        .promisc(false)
        .snaplen(64)
        .timeout(100);

    let mut cap = inactive
        .open()
        .map_err(|e| io::Error::other(format!("pcap open {dev_name}: {e}")))?;

    // Best-effort drop-all RX filter: Ethernet frames are always >= 14 bytes, so
    // `less 0` rejects every inbound/looped packet in kernel BPF before copy.
    let _ = cap.filter("less 0", false);

    Ok(Box::new(PcapFakeTx {
        cap: Some(cap),
        scratch: vec![0u8; max_frame_len.max(64)],
    }))
}

fn is_no_buffer_space(err: &pcap::Error) -> bool {
    err.to_string().contains("No buffer space available")
}

impl FakeTx for PcapFakeTx {
    fn next_slot(&mut self) -> io::Result<&mut [u8]> {
        Ok(&mut self.scratch)
    }

    fn commit(&mut self, len: usize) -> io::Result<()> {
        let Some(cap) = self.cap.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pcap handle closed",
            ));
        };

        let frame = &self.scratch[..len];
        let mut deadline: Option<Instant> = None;
        for spins in 0u32.. {
            match cap.sendpacket(frame) {
                Ok(()) => return Ok(()),
                Err(e) if is_no_buffer_space(&e) => {
                    if spins < 256 {
                        thread::yield_now();
                        continue;
                    }
                    let dl = *deadline.get_or_insert_with(|| Instant::now() + FAKE_SEND_BUDGET);
                    if Instant::now() >= dl {
                        return Err(io::Error::other(e.to_string()));
                    }
                    thread::sleep(Duration::from_micros(100));
                }
                Err(e) => return Err(io::Error::other(e.to_string())),
            }
        }
        unreachable!()
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        self.cap = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcap_drop_all_filter_compiles() {
        let dead = Capture::dead(pcap::Linktype::ETHERNET).expect("dead capture");
        let prog = dead
            .compile("less 0", false)
            .expect("drop-all BPF filter must compile");
        assert!(
            !prog.filter(&[0u8; 60]),
            "drop-all filter must reject frames"
        );
    }
}
