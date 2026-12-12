#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::ptr;
use std::sync::Once;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::fake::tx::{
    FAKE_SEND_BUDGET, FakeTx, TPACKET2_HDR_SIZE, compute_tx_ring_layout, next_pow2,
};

// Linux `<linux/if_packet.h>` constants
const PACKET_VERSION: libc::c_int = 10;
const PACKET_TX_RING: libc::c_int = 13;
const PACKET_LOSS: libc::c_int = 14;
const TPACKET_V2: libc::c_int = 1;

const TP_STATUS_AVAILABLE: u32 = 0;
const TP_STATUS_SEND_REQUEST: u32 = 1;
const TP_STATUS_WRONG_FORMAT: u32 = 4;

#[repr(C)]
struct TpacketReq {
    tp_block_size: u32,
    tp_block_nr: u32,
    tp_frame_size: u32,
    tp_frame_nr: u32,
}

#[repr(C)]
struct Tpacket2Hdr {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_sec: u32,
    tp_nsec: u32,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
    tp_padding: [u8; 4],
}

// Compile-time ABI check against Linux kernel `sizeof(struct tpacket2_hdr)`.
const _: () = assert!(size_of::<Tpacket2Hdr>() == TPACKET2_HDR_SIZE);

static FALLBACK_LOG_ONCE: Once = Once::new();

pub fn open_fake_tx(
    if_name: &str,
    eth_proto: u16,
    max_frame_len: usize,
    batch_size: usize,
) -> io::Result<Box<dyn FakeTx>> {
    match TxRingSender::open(if_name, eth_proto, max_frame_len, batch_size) {
        Ok(tx) => Ok(Box::new(tx)),
        Err(ring_err) => match SendmmsgTx::open(if_name, eth_proto, max_frame_len, batch_size) {
            Ok(sm) => {
                FALLBACK_LOG_ONCE.call_once(|| {
                    eprintln!(
                        "fake: PACKET_TX_RING unavailable on {if_name} ({ring_err}), falling back to AF_PACKET sendmmsg"
                    );
                });
                Ok(Box::new(sm))
            }
            Err(sm_err) => Err(io::Error::new(
                sm_err.kind(),
                format!(
                    "AF_PACKET unavailable on {if_name} (tx_ring: {ring_err}; sendmmsg: {sm_err})"
                ),
            )),
        },
    }
}

fn if_index(if_name: &str) -> io::Result<i32> {
    let cname = CString::new(if_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface {if_name}: {}", io::Error::last_os_error()),
        ));
    }
    Ok(idx as i32)
}

/// Linux `TPACKET_V2` `PACKET_TX_RING` zero-copy L2 batch transmitter.
///
/// Uses `protocol = 0` in both `socket()` and `bind()` so the socket never
/// registers in the kernel's `ptype_all` RX tap list (eliminating O(C^2)
/// `skb_clone` contention), and intentionally omits `PACKET_QDISC_BYPASS` so
/// outbound frames stay visible to local `tcpdump` and work on bond/VLAN NICs.
struct TxRingSender {
    fd: libc::c_int,
    ring_ptr: *mut u8,
    ring_len: usize,
    frame_size: usize,
    frame_nr: usize,
    head: usize,
    queued: usize,
    kick_threshold: usize,
    sll: libc::sockaddr_ll,
}

// Safety: each TxRingSender is owned by a single worker thread and never aliased.
unsafe impl Send for TxRingSender {}

impl TxRingSender {
    fn open(
        if_name: &str,
        eth_proto: u16,
        max_frame_len: usize,
        batch_size: usize,
    ) -> io::Result<Self> {
        let ifindex = if_index(if_name)?;

        // protocol=0: TX-only, NEVER registers a ptype_all RX tap.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let res = (|| -> io::Result<Self> {
            let ver = TPACKET_V2;
            if unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_PACKET,
                    PACKET_VERSION,
                    &ver as *const _ as *const libc::c_void,
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }

            // Discard malformed frames instead of stalling the ring.
            let loss: libc::c_int = 1;
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_PACKET,
                    PACKET_LOSS,
                    &loss as *const _ as *const libc::c_void,
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };

            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
            let layout = compute_tx_ring_layout(max_frame_len, batch_size, page_size);
            let req = TpacketReq {
                tp_block_size: layout.block_size as u32,
                tp_block_nr: layout.block_nr as u32,
                tp_frame_size: layout.frame_size as u32,
                tp_frame_nr: layout.frame_nr as u32,
            };
            if unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_PACKET,
                    PACKET_TX_RING,
                    &req as *const _ as *const libc::c_void,
                    size_of::<TpacketReq>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }

            // Bind with sll_protocol = 0 so __register_prot_hook is not invoked.
            let mut bind_sll: libc::sockaddr_ll = unsafe { zeroed() };
            bind_sll.sll_family = libc::AF_PACKET as u16;
            bind_sll.sll_protocol = 0;
            bind_sll.sll_ifindex = ifindex;
            if unsafe {
                libc::bind(
                    fd,
                    &bind_sll as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }

            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    layout.total_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }

            let mut send_sll: libc::sockaddr_ll = unsafe { zeroed() };
            send_sll.sll_family = libc::AF_PACKET as u16;
            send_sll.sll_protocol = eth_proto.to_be();
            send_sll.sll_ifindex = ifindex;

            Ok(Self {
                fd,
                ring_ptr: ptr as *mut u8,
                ring_len: layout.total_bytes,
                frame_size: layout.frame_size,
                frame_nr: layout.frame_nr,
                head: 0,
                queued: 0,
                kick_threshold: layout.frame_nr / 2,
                sll: send_sll,
            })
        })();

        if res.is_err() {
            unsafe {
                libc::close(fd);
            }
        }
        res
    }

    #[inline]
    fn hdr_status(&self, idx: usize) -> &AtomicU32 {
        let off = idx * self.frame_size;
        unsafe {
            let hdr = self.ring_ptr.add(off) as *mut Tpacket2Hdr;
            AtomicU32::from_ptr(ptr::addr_of_mut!((*hdr).tp_status))
        }
    }

    fn wait_slot(&mut self, idx: usize) -> io::Result<()> {
        if self.queued > 0 {
            let _ = self.kick(false);
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLOUT,
            revents: 0,
        };

        for spins in 0u32.. {
            let st = self.hdr_status(idx).load(Ordering::Acquire);
            match st {
                TP_STATUS_AVAILABLE => return Ok(()),
                TP_STATUS_WRONG_FORMAT => {
                    self.hdr_status(idx)
                        .store(TP_STATUS_AVAILABLE, Ordering::Release);
                    return Ok(());
                }
                TP_STATUS_SEND_REQUEST => {
                    let _ = self.kick(false);
                }
                _ => {}
            }

            if spins < 64 {
                thread::yield_now();
                continue;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("tx ring slot stalled (status={st:#x})"),
                ));
            }
            unsafe {
                libc::poll(&mut pfd, 1, 10);
            }
        }
        unreachable!()
    }

    fn kick(&mut self, blocking: bool) -> io::Result<()> {
        let flags = if blocking { 0 } else { libc::MSG_DONTWAIT };
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let mut deadline: Option<Instant> = None;

        let last_idx = if self.head == 0 {
            self.frame_nr - 1
        } else {
            self.head - 1
        };

        for spins in 0u32.. {
            let ret = unsafe {
                libc::sendto(
                    self.fd,
                    ptr::null(),
                    0,
                    flags,
                    &self.sll as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };

            let mut errno = if ret >= 0 {
                // Verify tail slot was consumed (tpacket_snd returns >0 even on partial drain).
                if self.queued == 0
                    || self.hdr_status(last_idx).load(Ordering::Acquire) != TP_STATUS_SEND_REQUEST
                {
                    self.queued = 0;
                    return Ok(());
                }
                libc::EAGAIN
            } else {
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO)
            };

            if errno == libc::EINTR {
                continue;
            }
            if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::ENOBUFS {
                let dl = *deadline.get_or_insert_with(|| Instant::now() + FAKE_SEND_BUDGET);
                if spins < 64 {
                    thread::yield_now();
                    continue;
                }
                if Instant::now() >= dl {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                unsafe {
                    libc::poll(&mut pfd, 1, 1);
                }
                continue;
            }
            let _ = &mut errno;
            return Err(io::Error::from_raw_os_error(errno));
        }
        unreachable!()
    }
}

impl FakeTx for TxRingSender {
    fn next_slot(&mut self) -> io::Result<&mut [u8]> {
        let idx = self.head;
        if self.hdr_status(idx).load(Ordering::Acquire) != TP_STATUS_AVAILABLE {
            self.wait_slot(idx)?;
        }
        let off = idx * self.frame_size + TPACKET2_HDR_SIZE;
        let cap = self.frame_size - TPACKET2_HDR_SIZE;
        Ok(unsafe { std::slice::from_raw_parts_mut(self.ring_ptr.add(off), cap) })
    }

    fn commit(&mut self, len: usize) -> io::Result<()> {
        let off = self.head * self.frame_size;
        unsafe {
            let hdr = self.ring_ptr.add(off) as *mut Tpacket2Hdr;
            (*hdr).tp_len = len as u32;
            AtomicU32::from_ptr(ptr::addr_of_mut!((*hdr).tp_status))
                .store(TP_STATUS_SEND_REQUEST, Ordering::Release);
        }

        self.head += 1;
        if self.head == self.frame_nr {
            self.head = 0;
        }
        self.queued += 1;
        if self.queued >= self.kick_threshold {
            return self.kick(false);
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.queued == 0 {
            return Ok(());
        }
        self.kick(false)
    }

    fn close(&mut self) -> io::Result<()> {
        if self.fd < 0 {
            return Ok(());
        }
        if self.queued > 0 {
            let _ = self.kick(true);
        }
        if !self.ring_ptr.is_null() {
            unsafe {
                libc::munmap(self.ring_ptr as *mut libc::c_void, self.ring_len);
            }
            self.ring_ptr = ptr::null_mut();
        }
        let fd = self.fd;
        self.fd = -1;
        if unsafe { libc::close(fd) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for TxRingSender {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Linux fallback when `PACKET_TX_RING` cannot be allocated: TX-only
/// `AF_PACKET` (`protocol=0`) with `sendmmsg` batching and 32MB `SO_SNDBUF`.
struct SendmmsgTx {
    fd: libc::c_int,
    stride: usize,
    batch_cap: usize,
    buf: Box<[u8]>,
    iovs: Box<[libc::iovec]>,
    msgs: Box<[libc::mmsghdr]>,
    sll: Box<libc::sockaddr_ll>,
    count: usize,
}

unsafe impl Send for SendmmsgTx {}

impl SendmmsgTx {
    fn open(
        if_name: &str,
        eth_proto: u16,
        max_frame_len: usize,
        batch_size: usize,
    ) -> io::Result<Self> {
        let ifindex = if_index(if_name)?;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let sndbuf: libc::c_int = 32 * 1024 * 1024;
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &sndbuf as *const _ as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };

        let mut bind_sll: libc::sockaddr_ll = unsafe { zeroed() };
        bind_sll.sll_family = libc::AF_PACKET as u16;
        bind_sll.sll_protocol = 0;
        bind_sll.sll_ifindex = ifindex;
        if unsafe {
            libc::bind(
                fd,
                &bind_sll as *const _ as *const libc::sockaddr,
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }

        let batch_cap = batch_size.clamp(64, 1024);
        let stride = next_pow2(max_frame_len.max(64));
        let mut buf = vec![0u8; batch_cap * stride].into_boxed_slice();
        let mut iovs = vec![
            libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            };
            batch_cap
        ]
        .into_boxed_slice();
        let mut msgs: Box<[libc::mmsghdr]> = (0..batch_cap)
            .map(|_| unsafe { zeroed() })
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut send_sll: Box<libc::sockaddr_ll> = Box::new(unsafe { zeroed() });
        send_sll.sll_family = libc::AF_PACKET as u16;
        send_sll.sll_protocol = eth_proto.to_be();
        send_sll.sll_ifindex = ifindex;

        for i in 0..batch_cap {
            iovs[i].iov_base = unsafe { buf.as_mut_ptr().add(i * stride) } as *mut libc::c_void;
            msgs[i].msg_hdr.msg_name = send_sll.as_mut() as *mut _ as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
            msgs[i].msg_hdr.msg_iovlen = 1 as _;
        }

        Ok(Self {
            fd,
            stride,
            batch_cap,
            buf,
            iovs,
            msgs,
            sll: send_sll,
            count: 0,
        })
    }
}

impl FakeTx for SendmmsgTx {
    fn next_slot(&mut self) -> io::Result<&mut [u8]> {
        if self.count >= self.batch_cap {
            self.flush()?;
        }
        let off = self.count * self.stride;
        Ok(&mut self.buf[off..off + self.stride])
    }

    fn commit(&mut self, len: usize) -> io::Result<()> {
        self.iovs[self.count].iov_len = len;
        self.count += 1;
        if self.count >= self.batch_cap {
            return self.flush();
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.count == 0 {
            return Ok(());
        }
        let _keep_sll_alive = &*self.sll;
        let mut off = 0usize;
        let mut deadline: Option<Instant> = None;
        let mut spins = 0u32;

        while off < self.count {
            let n = unsafe {
                libc::sendmmsg(
                    self.fd,
                    self.msgs.as_mut_ptr().add(off),
                    (self.count - off) as libc::c_uint,
                    0,
                )
            };
            if n > 0 {
                off += n as usize;
                spins = 0;
                continue;
            }
            if n == 0 {
                break;
            }
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::ENOBUFS {
                let dl = *deadline.get_or_insert_with(|| Instant::now() + FAKE_SEND_BUDGET);
                spins += 1;
                if spins < 64 {
                    thread::yield_now();
                    continue;
                }
                if Instant::now() >= dl {
                    self.count = 0;
                    return Err(io::Error::from_raw_os_error(errno));
                }
                thread::sleep(Duration::from_micros(100));
                continue;
            }
            self.count = 0;
            return Err(io::Error::from_raw_os_error(errno));
        }

        self.count = 0;
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        if self.fd < 0 {
            return Ok(());
        }
        let _ = self.flush();
        let fd = self.fd;
        self.fd = -1;
        if unsafe { libc::close(fd) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for SendmmsgTx {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
