use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

use crate::dns_wire::{has_answer, pack_query};
use crate::limiter::RateLimiter;
use crate::report::{RunStatus, StressReport};
use crate::transport::BombConfig;

const FLUSH_SIZE: u64 = 500;
const FLUSH_INTERVAL: Duration = Duration::from_millis(20);
const SEND_BUF_BYTES: usize = 32 * 1024 * 1024;
const RECV_BUF_BYTES: usize = 256 * 1024 * 1024;
const WORKER_STACK_SIZE: usize = 256 * 1024;

/// Runs real-socket UDP stress testing for `-m dns` (without `-finet`) and `-m dnssec`.
pub fn run_udp(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    request_ip: &str,
    request_port: u16,
    dnssec: bool,
) -> RunStatus {
    let target_ip: IpAddr = match request_ip.parse() {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("udp: invalid target IP {request_ip:?}: {e}");
            report.signal_done();
            return RunStatus::Finish;
        }
    };
    let target_addr = SocketAddr::new(target_ip, request_port);
    let send_driven = cfg.ignore_response && !dnssec;

    let mut pre_packed = Vec::with_capacity(cfg.domains.len());
    for (i, d) in cfg.domains.iter().enumerate() {
        let txid = (i as u16).wrapping_add(1);
        match pack_query(&d.fqdn, d.qtype, txid, dnssec) {
            Ok(pkt) => pre_packed.push(pkt),
            Err(e) => {
                eprintln!("udp: pack query {} failed: {e}", d.fqdn);
                report.signal_done();
                return RunStatus::Finish;
            }
        }
    }
    let pre_packed = Arc::new(pre_packed);

    let start = Instant::now();
    let mut sender_handles = Vec::with_capacity(cfg.concurrency);
    let mut recv_handles = Vec::new();

    for _ in 0..cfg.concurrency {
        let sock = match open_connected_udp(target_addr) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                eprintln!("cannot create udp socket: {e}");
                continue;
            }
        };

        if !send_driven {
            let rx_sock = Arc::clone(&sock);
            let rep = Arc::clone(&report);
            let lim = Arc::clone(&limiter);
            let expected = cfg.expected;
            match thread::Builder::new()
                .stack_size(WORKER_STACK_SIZE)
                .spawn(move || {
                    drain_udp_replies(rx_sock, start, expected, &rep, &lim);
                }) {
                Ok(h) => recv_handles.push(h),
                Err(e) => eprintln!("cannot spawn udp recv thread: {e}"),
            }
        }

        let rep = Arc::clone(&report);
        let lim = Arc::clone(&limiter);
        let packets = Arc::clone(&pre_packed);
        let total_request = cfg.total_request;
        let expected = cfg.expected;
        match thread::Builder::new()
            .stack_size(WORKER_STACK_SIZE)
            .spawn(move || {
                send_udp_batched(
                    sock,
                    &lim,
                    &packets,
                    total_request,
                    start,
                    expected,
                    send_driven,
                    &rep,
                );
            }) {
            Ok(h) => sender_handles.push(h),
            Err(e) => eprintln!("cannot spawn udp send thread: {e}"),
        }
    }

    if send_driven {
        // Ensure Done fires even if all sockets failed to open.
        let rep = Arc::clone(&report);
        thread::spawn(move || {
            for h in sender_handles {
                let _ = h.join();
            }
            rep.signal_done();
        });
        report.wait_done_sync();
        return RunStatus::Finish;
    }

    // If zero sockets opened, finish immediately instead of stalling until idle timeout.
    if sender_handles.is_empty() {
        report.signal_done();
    }

    let timed_out = report.watch_idle_sync(cfg.last_timeout);
    if timed_out {
        report.signal_done();
        return RunStatus::Timeout;
    }

    // Normal completion: wait for worker threads to finish cleanly.
    if !limiter.is_cancelled() {
        for h in sender_handles {
            let _ = h.join();
        }
        for h in recv_handles {
            let _ = h.join();
        }
    }

    RunStatus::Finish
}

fn open_connected_udp(target: SocketAddr) -> io::Result<UdpSocket> {
    let (domain, bind_addr) = match target {
        SocketAddr::V4(_) => (
            Domain::IPV4,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        ),
        SocketAddr::V6(_) => (
            Domain::IPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        ),
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = socket.set_send_buffer_size(SEND_BUF_BYTES);
    let _ = socket.set_recv_buffer_size(RECV_BUF_BYTES);
    socket.bind(&bind_addr.into())?;
    socket.connect(&target.into())?;
    Ok(socket.into())
}

#[allow(clippy::too_many_arguments)]
fn send_udp_batched(
    sock: Arc<UdpSocket>,
    limiter: &RateLimiter,
    pre_packed: &[Vec<u8>],
    total_request: usize,
    start: Instant,
    expected: u64,
    send_driven: bool,
    report: &StressReport,
) {
    let batch_size = limiter.burst();
    let domain_count = pre_packed.len();
    let mut batch: Vec<&[u8]> = Vec::with_capacity(batch_size);

    let mut i = 0;
    while i < total_request {
        let count = batch_size.min(total_request - i);
        if !limiter.wait_n_sync(count) {
            return;
        }
        if report.is_done() {
            return;
        }

        batch.clear();
        for j in 0..count {
            batch.push(&pre_packed[(i + j) % domain_count]);
        }
        send_batch(&sock, &batch);

        report.record_send_time(start);
        let total_sent =
            report.send_count.fetch_add(count as u64, Ordering::Relaxed) + count as u64;
        if send_driven && total_sent >= expected {
            report.signal_done();
        }
        i += count;
    }
}

#[cfg(target_os = "linux")]
fn send_batch(sock: &UdpSocket, packets: &[&[u8]]) {
    use std::os::fd::AsRawFd;

    let fd = sock.as_raw_fd();
    let mut iovs: Vec<libc::iovec> = packets
        .iter()
        .map(|p| libc::iovec {
            iov_base: p.as_ptr() as *mut libc::c_void,
            iov_len: p.len(),
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(packets.len());
    for iov in &mut iovs {
        let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
        hdr.msg_hdr.msg_iov = iov as *mut libc::iovec;
        hdr.msg_hdr.msg_iovlen = 1;
        msgs.push(hdr);
    }

    let mut off = 0;
    while off < msgs.len() {
        let n = unsafe {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr().add(off),
                (msgs.len() - off) as libc::c_uint,
                0,
            )
        };
        if n > 0 {
            off += n as usize;
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Fallback to plain send for remaining packets.
            for pkt in &packets[off..] {
                let _ = sock.send(pkt);
            }
            return;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn send_batch(sock: &UdpSocket, packets: &[&[u8]]) {
    for pkt in packets {
        let _ = sock.send(pkt);
    }
}

fn drain_udp_replies(
    sock: Arc<UdpSocket>,
    start: Instant,
    expected: u64,
    report: &StressReport,
    limiter: &RateLimiter,
) {
    let _ = sock.set_read_timeout(Some(FLUSH_INTERVAL));

    let mut local_ans: u64 = 0;
    let mut local_no_ans: u64 = 0;
    let mut local_processed: u64 = 0;
    let mut last_flush = Instant::now();

    let flush = |ans: &mut u64, no_ans: &mut u64, proc_cnt: &mut u64, last: &mut Instant| {
        if *proc_cnt > 0 {
            report.recv_ans_count.fetch_add(*ans, Ordering::Relaxed);
            report
                .recv_no_ans_count
                .fetch_add(*no_ans, Ordering::Relaxed);
            report.maybe_signal_done(expected);
            *ans = 0;
            *no_ans = 0;
            *proc_cnt = 0;
        }
        *last = Instant::now();
    };

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        const RECV_BATCH: usize = 32;
        let fd = sock.as_raw_fd();
        let mut bufs: Vec<[u8; 4096]> = vec![[0u8; 4096]; RECV_BATCH];
        let mut iovs: Vec<libc::iovec> = bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut libc::c_void,
                iov_len: b.len(),
            })
            .collect();
        let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(RECV_BATCH);
        for iov in &mut iovs {
            let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
            hdr.msg_hdr.msg_iov = iov as *mut libc::iovec;
            hdr.msg_hdr.msg_iovlen = 1;
            msgs.push(hdr);
        }

        while !report.is_done() && !limiter.is_cancelled() {
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    msgs.as_mut_ptr(),
                    RECV_BATCH as libc::c_uint,
                    libc::MSG_WAITFORONE as _,
                    std::ptr::null_mut(),
                )
            };
            if n > 0 {
                report.record_recv_time(start);
                for (i, msg) in msgs.iter().take(n as usize).enumerate() {
                    let sz = msg.msg_len as usize;
                    if has_answer(&bufs[i][..sz]) {
                        local_ans += 1;
                    } else {
                        local_no_ans += 1;
                    }
                    local_processed += 1;
                }
                if local_processed >= FLUSH_SIZE || last_flush.elapsed() >= FLUSH_INTERVAL {
                    flush(
                        &mut local_ans,
                        &mut local_no_ans,
                        &mut local_processed,
                        &mut last_flush,
                    );
                }
                continue;
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                    flush(
                        &mut local_ans,
                        &mut local_no_ans,
                        &mut local_processed,
                        &mut last_flush,
                    );
                }
                io::ErrorKind::Interrupted => continue,
                _ => {
                    if !report.is_done() && !limiter.is_cancelled() {
                        eprintln!("recv dns err: {err}");
                        report.stop_sock_count.fetch_add(1, Ordering::Relaxed);
                    }
                    break;
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut buf = [0u8; 4096];
        while !report.is_done() && !limiter.is_cancelled() {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    report.record_recv_time(start);
                    if has_answer(&buf[..n]) {
                        local_ans += 1;
                    } else {
                        local_no_ans += 1;
                    }
                    local_processed += 1;
                    if local_processed >= FLUSH_SIZE || last_flush.elapsed() >= FLUSH_INTERVAL {
                        flush(
                            &mut local_ans,
                            &mut local_no_ans,
                            &mut local_processed,
                            &mut last_flush,
                        );
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    flush(
                        &mut local_ans,
                        &mut local_no_ans,
                        &mut local_processed,
                        &mut last_flush,
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if !report.is_done() && !limiter.is_cancelled() {
                        eprintln!("recv dns err: {e}");
                        report.stop_sock_count.fetch_add(1, Ordering::Relaxed);
                    }
                    break;
                }
            }
        }
    }

    flush(
        &mut local_ans,
        &mut local_no_ans,
        &mut local_processed,
        &mut last_flush,
    );
}
