pub mod arp;
pub mod frame;
pub mod ndp;
pub mod netif;
pub mod raw_io;
pub mod sweep;
pub mod tx;
pub mod tx_linux;
pub mod tx_pcap;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Instant;

use crate::dns_wire::{frame_tcp, pack_query};
use crate::fake::frame::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_SYN, build_fake_frames4,
    build_fake_frames6, build_fake_tcp_frames4, build_fake_tcp_frames6, fake_frame6_base_sums,
    patch_fake_frame4, patch_fake_frame6_fast, patch_fake_tcp_frame4, patch_fake_tcp_frame6,
};
use crate::fake::sweep::{
    SWEEP_RESET_COUNT, fill_next_fake_ipv6, next_ipv4, next_ipv6, parse_fake_ipv6,
    starting_fake_ip, sweep_start_ipv4, sweep_start_ipv6,
};
use crate::fake::tx::{FakeTx, fake_worker_count, open_fake_tx, worker_quota};
use crate::limiter::RateLimiter;
use crate::report::{RunStatus, StressReport};
use crate::transport::BombConfig;

#[derive(Clone)]
enum FakeUdpTemplates {
    V4 {
        frames: Vec<Vec<u8>>,
        dst_ip: [u8; 4],
    },
    V6 {
        frames: Vec<Vec<u8>>,
        base_sums: Vec<u32>,
        dst_ip: [u8; 16],
        base_prefix: [u8; 16],
    },
}

/// Runs fake-source UDP (`-m dns -finet`) over zero-libpcap L2 TX rings.
pub fn run_fake_udp(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    request_ip: &str,
    request_port: u16,
) -> RunStatus {
    let mut pre_packed = Vec::with_capacity(cfg.domains.len());
    for (i, d) in cfg.domains.iter().enumerate() {
        let txid = (i as u16).wrapping_add(1);
        match pack_query(&d.fqdn, d.qtype, txid, false) {
            Ok(pkt) => pre_packed.push(pkt),
            Err(e) => {
                eprintln!("fake: pack query {} failed: {e}", d.fqdn);
                report.signal_done();
                return RunStatus::Finish;
            }
        }
    }

    let parsed_base6 = parse_fake_ipv6(&cfg.fake_ip);
    let mut fake_v6 = parsed_base6.is_some();
    if cfg.rfipv6 {
        fake_v6 = true;
    }
    if cfg.rfipv4 {
        fake_v6 = false;
    }

    let parsed_dst: IpAddr = match request_ip.parse() {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("fake: invalid -r target {request_ip:?}: {e}");
            report.signal_done();
            return RunStatus::Finish;
        }
    };

    let (templates, max_len, eth_proto) = if fake_v6 {
        let IpAddr::V6(dst_v6) = parsed_dst else {
            eprintln!("fake: IPv6 mode requires an IPv6 -r target, got {request_ip:?}");
            report.signal_done();
            return RunStatus::Finish;
        };
        if cfg.rfipv6 && sweep_start_ipv6(&cfg.fake_ip, 0).is_none() {
            eprintln!("fake: invalid IPv6 -fip {:?} for -rfipv6", cfg.fake_ip);
            report.signal_done();
            return RunStatus::Finish;
        }
        let (frames, max_len) = build_fake_frames6(
            &pre_packed,
            cfg.fake_src_mac,
            cfg.fake_dst_mac,
            dst_v6,
            request_port,
        );
        let base_sums = fake_frame6_base_sums(&frames, dst_v6);
        (
            FakeUdpTemplates::V6 {
                frames,
                base_sums,
                dst_ip: dst_v6.octets(),
                base_prefix: parsed_base6.unwrap_or([0u8; 16]),
            },
            max_len,
            ETH_TYPE_IPV6,
        )
    } else {
        let IpAddr::V4(dst_v4) = parsed_dst else {
            eprintln!("fake: IPv4 mode requires an IPv4 -r target, got {request_ip:?}");
            report.signal_done();
            return RunStatus::Finish;
        };
        if cfg.rfipv4 {
            if sweep_start_ipv4(&cfg.fake_ip, 0).is_none() {
                eprintln!("fake: invalid IPv4 -fip {:?} for -rfipv4", cfg.fake_ip);
                report.signal_done();
                return RunStatus::Finish;
            }
        } else if starting_fake_ip(&cfg.fake_ip, 0).is_none() {
            eprintln!(
                "fake: invalid -fip {:?} (need an IPv4 or IPv6 address)",
                cfg.fake_ip
            );
            report.signal_done();
            return RunStatus::Finish;
        }
        let (frames, max_len) = build_fake_frames4(
            &pre_packed,
            cfg.fake_src_mac,
            cfg.fake_dst_mac,
            dst_v4,
            request_port,
        );
        (
            FakeUdpTemplates::V4 {
                frames,
                dst_ip: dst_v4.octets(),
            },
            max_len,
            ETH_TYPE_IPV4,
        )
    };

    let templates = Arc::new(templates);
    let n_workers = fake_worker_count(cfg.concurrency);
    let total_queries = (cfg.concurrency as u64) * (cfg.total_request as u64);
    if n_workers < cfg.concurrency {
        eprintln!(
            "fake: capping TX rings from -c {} to {} (CPUs); total queries unchanged ({})",
            cfg.concurrency, n_workers, total_queries
        );
    }

    let first_send: Arc<OnceLock<Instant>> = Arc::new(OnceLock::new());
    let mut handles = Vec::with_capacity(n_workers);

    for worker_id in 0..n_workers {
        let quota = worker_quota(total_queries, n_workers, worker_id);
        let lim = Arc::clone(&limiter);
        let rep = Arc::clone(&report);
        let tmpls = Arc::clone(&templates);
        let fake_if = cfg.fake_if.clone();
        let fake_ip = cfg.fake_ip.clone();
        let rfipv4 = cfg.rfipv4;
        let rfipv6 = cfg.rfipv6;
        let expected = cfg.expected;
        let first_send = Arc::clone(&first_send);

        handles.push(thread::spawn(move || {
            let batch_size = lim.burst();
            let mut tx = match open_fake_tx(&fake_if, eth_proto, max_len, batch_size) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("worker {worker_id}: open fake tx {fake_if}: {e}");
                    return;
                }
            };
            // Measure Send LastTime / Send TPS from when TX rings are ready,
            // excluding AF_PACKET ring mmap setup latency.
            let start = *first_send.get_or_init(Instant::now);

            match &*tmpls {
                FakeUdpTemplates::V4 { frames, dst_ip } => {
                    let start_ip = if rfipv4 {
                        sweep_start_ipv4(&fake_ip, worker_id).unwrap()
                    } else {
                        starting_fake_ip(&fake_ip, worker_id).unwrap()
                    };
                    let reset_period = if rfipv4 { SWEEP_RESET_COUNT } else { 65535 };
                    let mut src_ip = start_ip;
                    let domain_count = frames.len() as u64;

                    let mut i = 0u64;
                    while i < quota {
                        let count = (batch_size as u64).min(quota - i) as usize;
                        if !lim.wait_n_sync(count) {
                            break;
                        }
                        for j in 0..count {
                            let curr = i + j as u64;
                            if curr.is_multiple_of(reset_period) {
                                src_ip = start_ip;
                            }
                            next_ipv4(&mut src_ip);
                            if src_ip == *dst_ip {
                                next_ipv4(&mut src_ip);
                            }
                            let src_port = ((curr % 50_000) + 3000) as u16;
                            let idx = (curr % domain_count) as usize;
                            match tx.next_slot() {
                                Ok(slot) => {
                                    let n = patch_fake_frame4(slot, &frames[idx], src_ip, src_port);
                                    if let Err(e) = tx.commit(n) {
                                        eprintln!("fake send: {e}");
                                    }
                                }
                                Err(e) => eprintln!("fake send: {e}"),
                            }
                        }
                        if let Err(e) = tx.flush() {
                            eprintln!("fake flush: {e}");
                        }
                        rep.record_send_time(start);
                        let sent = rep.send_count.fetch_add(count as u64, Ordering::Relaxed)
                            + count as u64;
                        if sent >= expected {
                            rep.signal_done();
                        }
                        i += count as u64;
                    }
                }
                FakeUdpTemplates::V6 {
                    frames,
                    base_sums,
                    dst_ip,
                    base_prefix,
                } => {
                    let start_ip = if rfipv6 {
                        sweep_start_ipv6(&fake_ip, worker_id).unwrap()
                    } else {
                        [0u8; 16]
                    };
                    let mut src_ip = start_ip;
                    let domain_count = frames.len() as u64;

                    let mut i = 0u64;
                    while i < quota {
                        let count = (batch_size as u64).min(quota - i) as usize;
                        if !lim.wait_n_sync(count) {
                            break;
                        }
                        for j in 0..count {
                            let curr = i + j as u64;
                            if rfipv6 {
                                if curr.is_multiple_of(SWEEP_RESET_COUNT) {
                                    src_ip = start_ip;
                                }
                                next_ipv6(&mut src_ip);
                                if src_ip == *dst_ip {
                                    next_ipv6(&mut src_ip);
                                }
                            } else {
                                fill_next_fake_ipv6(&mut src_ip, *base_prefix, worker_id, curr);
                                if src_ip == *dst_ip {
                                    src_ip[15] = src_ip[15].wrapping_add(1);
                                }
                            }
                            let src_port = ((curr % 50_000) + 3000) as u16;
                            let idx = (curr % domain_count) as usize;
                            match tx.next_slot() {
                                Ok(slot) => {
                                    let n = patch_fake_frame6_fast(
                                        slot,
                                        &frames[idx],
                                        base_sums[idx],
                                        src_ip,
                                        src_port,
                                    );
                                    if let Err(e) = tx.commit(n) {
                                        eprintln!("fake send: {e}");
                                    }
                                }
                                Err(e) => eprintln!("fake send: {e}"),
                            }
                        }
                        if let Err(e) = tx.flush() {
                            eprintln!("fake flush: {e}");
                        }
                        rep.record_send_time(start);
                        let sent = rep.send_count.fetch_add(count as u64, Ordering::Relaxed)
                            + count as u64;
                        if sent >= expected {
                            rep.signal_done();
                        }
                        i += count as u64;
                    }
                }
            }

            let _ = tx.close();
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    report.signal_done();
    RunStatus::Finish
}

#[derive(Clone)]
enum FakeTcpTemplates {
    V4 {
        control: Vec<u8>,
        data_frames: Vec<Vec<u8>>,
        dst_ip: [u8; 4],
    },
    V6 {
        control: Vec<u8>,
        data_frames: Vec<Vec<u8>>,
        dst_ip: [u8; 16],
        base_prefix: [u8; 16],
    },
}

/// Runs no-handshake raw TCP injection (`-m tcpfake`) for both IPv4 and IPv6.
/// Each query emits 3 frames: SYN, ACK, then PSH+ACK carrying RFC 7766 DNS payload.
pub fn run_tcp_fake(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    request_ip: &str,
    request_port: u16,
) -> RunStatus {
    let parsed_base6 = parse_fake_ipv6(&cfg.fake_ip);
    let fake_v6 = parsed_base6.is_some();

    let parsed_dst: IpAddr = match request_ip.parse() {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("tcpfake: invalid -r {request_ip:?}: {e}");
            report.signal_done();
            return RunStatus::Finish;
        }
    };

    let mut payloads = Vec::with_capacity(cfg.domains.len());
    for (i, d) in cfg.domains.iter().enumerate() {
        let txid = (i as u16).wrapping_add(1);
        match pack_query(&d.fqdn, d.qtype, txid, false) {
            Ok(pkt) => payloads.push(frame_tcp(&pkt)),
            Err(e) => {
                eprintln!("tcpfake: pack query {} failed: {e}", d.fqdn);
                report.signal_done();
                return RunStatus::Finish;
            }
        }
    }

    let (templates, max_len, eth_proto) = if fake_v6 {
        let IpAddr::V6(dst_v6) = parsed_dst else {
            eprintln!("tcpfake: -fip is IPv6 so -r {request_ip:?} must also be IPv6");
            report.signal_done();
            return RunStatus::Finish;
        };
        let (control, data_frames, max_len) = build_fake_tcp_frames6(
            &payloads,
            cfg.fake_src_mac,
            cfg.fake_dst_mac,
            dst_v6,
            request_port,
        );
        (
            FakeTcpTemplates::V6 {
                control,
                data_frames,
                dst_ip: dst_v6.octets(),
                base_prefix: parsed_base6.unwrap(),
            },
            max_len,
            ETH_TYPE_IPV6,
        )
    } else {
        let IpAddr::V4(dst_v4) = parsed_dst else {
            eprintln!("tcpfake: -r {request_ip:?} must be IPv4 (or use IPv6 -fip and -r)");
            report.signal_done();
            return RunStatus::Finish;
        };
        if starting_fake_ip(&cfg.fake_ip, 0).is_none() {
            eprintln!(
                "tcpfake: invalid -fip {:?} (need an IPv4 or IPv6 address)",
                cfg.fake_ip
            );
            report.signal_done();
            return RunStatus::Finish;
        }
        let (control, data_frames, max_len) = build_fake_tcp_frames4(
            &payloads,
            cfg.fake_src_mac,
            cfg.fake_dst_mac,
            dst_v4,
            request_port,
        );
        (
            FakeTcpTemplates::V4 {
                control,
                data_frames,
                dst_ip: dst_v4.octets(),
            },
            max_len,
            ETH_TYPE_IPV4,
        )
    };

    let templates = Arc::new(templates);
    let n_workers = fake_worker_count(cfg.concurrency);
    let total_queries = (cfg.concurrency as u64) * (cfg.total_request as u64);
    if n_workers < cfg.concurrency {
        eprintln!(
            "tcpfake: capping TX rings from -c {} to {} (CPUs); total queries unchanged ({})",
            cfg.concurrency, n_workers, total_queries
        );
    }

    let first_send: Arc<OnceLock<Instant>> = Arc::new(OnceLock::new());
    let mut handles = Vec::with_capacity(n_workers);

    for worker_id in 0..n_workers {
        let quota = worker_quota(total_queries, n_workers, worker_id);
        let lim = Arc::clone(&limiter);
        let rep = Arc::clone(&report);
        let tmpls = Arc::clone(&templates);
        let fake_if = cfg.fake_if.clone();
        let fake_ip = cfg.fake_ip.clone();
        let expected = cfg.expected;
        let first_send = Arc::clone(&first_send);

        handles.push(thread::spawn(move || {
            let batch_size = lim.burst();
            // Each query emits 3 TCP frames (SYN, ACK, PSH+ACK).
            let mut tx = match open_fake_tx(&fake_if, eth_proto, max_len, batch_size * 3) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("worker {worker_id}: open fake tx {fake_if}: {e}");
                    return;
                }
            };
            let start = *first_send.get_or_init(Instant::now);

            match &*tmpls {
                FakeTcpTemplates::V4 {
                    control,
                    data_frames,
                    dst_ip,
                } => {
                    let start_ip = starting_fake_ip(&fake_ip, worker_id).unwrap();
                    let mut src_ip = start_ip;
                    let domain_count = data_frames.len() as u64;

                    let mut i = 0u64;
                    while i < quota {
                        let count = (batch_size as u64).min(quota - i) as usize;
                        if !lim.wait_n_sync(count) {
                            break;
                        }
                        for j in 0..count {
                            let curr = i + j as u64;
                            if curr.is_multiple_of(65535) {
                                src_ip = start_ip;
                            }
                            next_ipv4(&mut src_ip);
                            if src_ip == *dst_ip {
                                next_ipv4(&mut src_ip);
                            }

                            let src_port = ((curr % 50_000) + 3000) as u16;
                            let isn = ((worker_id as u32) << 24)
                                ^ (curr as u32).wrapping_mul(2_654_435_761);
                            let ack = isn ^ 0x5a5a_5a5a;
                            let data_tmpl = &data_frames[(curr % domain_count) as usize];

                            emit_tcp4(
                                &mut *tx,
                                "SYN",
                                control,
                                src_ip,
                                *dst_ip,
                                src_port,
                                isn,
                                0,
                                TCP_FLAG_SYN,
                            );
                            emit_tcp4(
                                &mut *tx,
                                "ACK",
                                control,
                                src_ip,
                                *dst_ip,
                                src_port,
                                isn.wrapping_add(1),
                                ack,
                                TCP_FLAG_ACK,
                            );
                            emit_tcp4(
                                &mut *tx,
                                "data",
                                data_tmpl,
                                src_ip,
                                *dst_ip,
                                src_port,
                                isn.wrapping_add(1),
                                ack,
                                TCP_FLAG_PSH | TCP_FLAG_ACK,
                            );
                        }
                        if let Err(e) = tx.flush() {
                            eprintln!("tcpfake flush: {e}");
                        }
                        rep.record_send_time(start);
                        let sent = rep.send_count.fetch_add(count as u64, Ordering::Relaxed)
                            + count as u64;
                        if sent >= expected {
                            rep.signal_done();
                        }
                        i += count as u64;
                    }
                }
                FakeTcpTemplates::V6 {
                    control,
                    data_frames,
                    dst_ip,
                    base_prefix,
                } => {
                    let mut src_ip = [0u8; 16];
                    let domain_count = data_frames.len() as u64;

                    let mut i = 0u64;
                    while i < quota {
                        let count = (batch_size as u64).min(quota - i) as usize;
                        if !lim.wait_n_sync(count) {
                            break;
                        }
                        for j in 0..count {
                            let curr = i + j as u64;
                            fill_next_fake_ipv6(&mut src_ip, *base_prefix, worker_id, curr);
                            if src_ip == *dst_ip {
                                src_ip[15] = src_ip[15].wrapping_add(1);
                            }

                            let src_port = ((curr % 50_000) + 3000) as u16;
                            let isn = ((worker_id as u32) << 24)
                                ^ (curr as u32).wrapping_mul(2_654_435_761);
                            let ack = isn ^ 0x5a5a_5a5a;
                            let data_tmpl = &data_frames[(curr % domain_count) as usize];

                            emit_tcp6(
                                &mut *tx,
                                "SYN",
                                control,
                                src_ip,
                                *dst_ip,
                                src_port,
                                isn,
                                0,
                                TCP_FLAG_SYN,
                            );
                            emit_tcp6(
                                &mut *tx,
                                "ACK",
                                control,
                                src_ip,
                                *dst_ip,
                                src_port,
                                isn.wrapping_add(1),
                                ack,
                                TCP_FLAG_ACK,
                            );
                            emit_tcp6(
                                &mut *tx,
                                "data",
                                data_tmpl,
                                src_ip,
                                *dst_ip,
                                src_port,
                                isn.wrapping_add(1),
                                ack,
                                TCP_FLAG_PSH | TCP_FLAG_ACK,
                            );
                        }
                        if let Err(e) = tx.flush() {
                            eprintln!("tcpfake flush: {e}");
                        }
                        rep.record_send_time(start);
                        let sent = rep.send_count.fetch_add(count as u64, Ordering::Relaxed)
                            + count as u64;
                        if sent >= expected {
                            rep.signal_done();
                        }
                        i += count as u64;
                    }
                }
            }

            let _ = tx.close();
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    report.signal_done();
    RunStatus::Finish
}

#[allow(clippy::too_many_arguments)]
fn emit_tcp4(
    tx: &mut dyn FakeTx,
    label: &str,
    tmpl: &[u8],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) {
    match tx.next_slot() {
        Ok(slot) => {
            let n = patch_fake_tcp_frame4(slot, tmpl, src_ip, dst_ip, src_port, seq, ack, flags);
            if let Err(e) = tx.commit(n) {
                eprintln!("tcpfake send {label}: {e}");
            }
        }
        Err(e) => eprintln!("tcpfake send {label}: {e}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_tcp6(
    tx: &mut dyn FakeTx,
    label: &str,
    tmpl: &[u8],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) {
    match tx.next_slot() {
        Ok(slot) => {
            let n = patch_fake_tcp_frame6(slot, tmpl, src_ip, dst_ip, src_port, seq, ack, flags);
            if let Err(e) = tx.commit(n) {
                eprintln!("tcpfake send {label}: {e}");
            }
        }
        Err(e) => eprintln!("tcpfake send {label}: {e}"),
    }
}

/// Ensures IPv4/IPv6 literal types remain imported cleanly in all builds.
#[allow(dead_code)]
fn _addr_types_marker(_: Ipv4Addr, _: Ipv6Addr) {}
