use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcpStream};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::dns_wire::{frame_tcp, has_answer, pack_query, patch_txid, read_txid};
use crate::limiter::RateLimiter;
use crate::report::{RunStatus, StressReport};
use crate::transport::{BombConfig, host_port};

const FLUSH_THRESHOLD: u64 = 100;
const TCP_SEND_BUF: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub(crate) enum ResolveError {
    Timeout,
    Other,
}

/// Pipelined DNS-over-stream (TCP or DoT) client: multiplexes multiple concurrent
/// RFC 7766 length-prefixed queries on one underlying stream by DNS transaction ID.
pub(crate) struct PipelinedDnsClient {
    tx: mpsc::Sender<Vec<u8>>,
    pending: Arc<Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>>,
    next_id: AtomicU16,
}

impl PipelinedDnsClient {
    pub fn from_stream<S>(stream: S, channel_cap: usize) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(channel_cap.max(64));
        let pending: Arc<Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Writer task: writes queued length-prefixed frames to the stream.
        let pending_w = Arc::clone(&pending);
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(4096);
            while let Some(first) = rx.recv().await {
                batch.clear();
                batch.extend_from_slice(&first);
                // Drain any immediately ready frames into one syscall write.
                while batch.len() < 32 * 1024 {
                    match rx.try_recv() {
                        Ok(more) => batch.extend_from_slice(&more),
                        Err(_) => break,
                    }
                }
                if writer.write_all(&batch).await.is_err() {
                    break;
                }
            }
            pending_w.lock().unwrap().clear();
        });

        // Reader task: reads length-prefixed responses and dispatches by TXID.
        let pending_r = Arc::clone(&pending);
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            loop {
                if reader.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let msg_len = u16::from_be_bytes(len_buf) as usize;
                let mut msg = vec![0u8; msg_len];
                if reader.read_exact(&mut msg).await.is_err() {
                    break;
                }
                if let Some(txid) = read_txid(&msg)
                    && let Some(waiter) = pending_r.lock().unwrap().remove(&txid)
                {
                    let _ = waiter.send(msg);
                }
            }
            pending_r.lock().unwrap().clear();
        });

        Self {
            tx,
            pending,
            next_id: AtomicU16::new(1),
        }
    }

    pub async fn resolve(
        &self,
        raw_query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, ResolveError> {
        let (txid, resp_rx) = {
            let mut guard = self.pending.lock().unwrap();
            let mut chosen = None;
            for _ in 0..64 {
                let candidate = self.next_id.fetch_add(1, Ordering::Relaxed);
                if candidate != 0 && !guard.contains_key(&candidate) {
                    chosen = Some(candidate);
                    break;
                }
            }
            let txid = chosen.ok_or(ResolveError::Other)?;
            let (resp_tx, resp_rx) = oneshot::channel();
            guard.insert(txid, resp_tx);
            (txid, resp_rx)
        };

        let mut framed = Vec::with_capacity(2 + raw_query.len());
        framed.extend_from_slice(&(raw_query.len() as u16).to_be_bytes());
        framed.extend_from_slice(raw_query);
        patch_txid(&mut framed[2..], txid);

        if self.tx.send(framed).await.is_err() {
            self.pending.lock().unwrap().remove(&txid);
            return Err(ResolveError::Other);
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(ResolveError::Other),
            Err(_) => {
                self.pending.lock().unwrap().remove(&txid);
                Err(ResolveError::Timeout)
            }
        }
    }
}

/// Runs `-m tcp`: either pipelined request→response over TCP or `-ignore` send-only.
pub async fn run_tcp(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    request_ip: &str,
    request_port: u16,
) -> RunStatus {
    if cfg.ignore_response {
        let cfg = cfg.clone();
        let ip = request_ip.to_string();
        return tokio::task::spawn_blocking(move || {
            run_tcp_send_only(&cfg, limiter, report, &ip, request_port)
        })
        .await
        .unwrap_or(RunStatus::Finish);
    }

    let endpoint = host_port(request_ip, request_port);
    let pre_packed = Arc::new(pack_all_queries(cfg));
    if pre_packed.is_empty() {
        report.signal_done();
        return RunStatus::Finish;
    }

    let inflight = cfg.inflight.max(1);
    let start = Instant::now();

    for _worker_id in 0..cfg.concurrency {
        let ep = endpoint.clone();
        let lim = Arc::clone(&limiter);
        let rep = Arc::clone(&report);
        let queries = Arc::clone(&pre_packed);
        let total_request = cfg.total_request;
        let query_timeout = cfg.last_timeout;
        let expected = cfg.expected;

        tokio::spawn(async move {
            let client: Arc<tokio::sync::Mutex<Option<Arc<PipelinedDnsClient>>>> =
                Arc::new(tokio::sync::Mutex::new(None));

            let mut handles = Vec::with_capacity(inflight);
            for slot in 0..inflight {
                let ep = ep.clone();
                let lim = Arc::clone(&lim);
                let rep = Arc::clone(&rep);
                let queries = Arc::clone(&queries);
                let client = Arc::clone(&client);

                handles.push(tokio::spawn(async move {
                    let batch_size = lim.burst();
                    let domain_count = queries.len();
                    let mut local_ans = 0u64;
                    let mut local_no_ans = 0u64;
                    let mut local_timeout = 0u64;
                    let mut local_other = 0u64;
                    let mut local_processed = 0u64;

                    let mut i = slot;
                    while i < total_request {
                        if rep.is_done() || lim.is_cancelled() {
                            break;
                        }
                        if i % (inflight * batch_size) == slot {
                            let mut wait_count = batch_size;
                            if i + wait_count * inflight > total_request {
                                wait_count = (total_request - i).div_ceil(inflight);
                            }
                            if !lim.wait_n_async(wait_count).await {
                                break;
                            }
                        }

                        let q = &queries[i % domain_count];
                        rep.record_send_time(start);
                        rep.send_count.fetch_add(1, Ordering::Relaxed);

                        let conn_res =
                            get_or_connect_tcp(&client, &ep, query_timeout, inflight).await;
                        match conn_res {
                            Ok(c) => match c.resolve(q, query_timeout).await {
                                Ok(resp) => {
                                    rep.record_recv_time(start);
                                    if has_answer(&resp) {
                                        local_ans += 1;
                                    } else {
                                        local_no_ans += 1;
                                    }
                                }
                                Err(ResolveError::Timeout) => {
                                    local_timeout += 1;
                                }
                                Err(ResolveError::Other) => {
                                    // Drop cached client so next query reconnects.
                                    let mut g = client.lock().await;
                                    if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &c)) {
                                        *g = None;
                                    }
                                    local_other += 1;
                                }
                            },
                            Err(ResolveError::Timeout) => local_timeout += 1,
                            Err(ResolveError::Other) => local_other += 1,
                        }
                        local_processed += 1;

                        if local_processed >= FLUSH_THRESHOLD {
                            flush_counts(
                                &rep,
                                expected,
                                &mut local_ans,
                                &mut local_no_ans,
                                &mut local_timeout,
                                &mut local_other,
                                &mut local_processed,
                            );
                        }
                        i += inflight;
                    }

                    flush_counts(
                        &rep,
                        expected,
                        &mut local_ans,
                        &mut local_no_ans,
                        &mut local_timeout,
                        &mut local_other,
                        &mut local_processed,
                    );
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    if report.watch_idle_async(cfg.last_timeout).await {
        RunStatus::Timeout
    } else {
        RunStatus::Finish
    }
}

async fn get_or_connect_tcp(
    slot: &tokio::sync::Mutex<Option<Arc<PipelinedDnsClient>>>,
    endpoint: &str,
    timeout: Duration,
    inflight: usize,
) -> Result<Arc<PipelinedDnsClient>, ResolveError> {
    {
        let g = slot.lock().await;
        if let Some(c) = g.as_ref() {
            return Ok(Arc::clone(c));
        }
    }
    let mut g = slot.lock().await;
    if let Some(c) = g.as_ref() {
        return Ok(Arc::clone(c));
    }
    let stream = match tokio::time::timeout(timeout, TcpStream::connect(endpoint)).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return Err(ResolveError::Other),
        Err(_) => return Err(ResolveError::Timeout),
    };
    let _ = stream.set_nodelay(true);
    let client = Arc::new(PipelinedDnsClient::from_stream(stream, inflight * 4));
    *g = Some(Arc::clone(&client));
    Ok(client)
}

pub(crate) fn pack_all_queries(cfg: &BombConfig) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(cfg.domains.len());
    for (i, d) in cfg.domains.iter().enumerate() {
        let txid = (i as u16).wrapping_add(1);
        match pack_query(&d.fqdn, d.qtype, txid, false) {
            Ok(pkt) => out.push(pkt),
            Err(e) => {
                eprintln!("pack query {} failed: {e}", d.fqdn);
                return Vec::new();
            }
        }
    }
    out
}

pub(crate) fn flush_counts(
    rep: &StressReport,
    expected: u64,
    ans: &mut u64,
    no_ans: &mut u64,
    timeout: &mut u64,
    other: &mut u64,
    processed: &mut u64,
) {
    if *processed == 0 {
        return;
    }
    rep.recv_ans_count.fetch_add(*ans, Ordering::Relaxed);
    rep.recv_no_ans_count.fetch_add(*no_ans, Ordering::Relaxed);
    rep.timeout_count.fetch_add(*timeout, Ordering::Relaxed);
    rep.other_count.fetch_add(*other, Ordering::Relaxed);
    rep.maybe_signal_done(expected);
    *ans = 0;
    *no_ans = 0;
    *timeout = 0;
    *other = 0;
    *processed = 0;
}

/// `-m tcp -ignore` send-only path: one TCP connection per worker writing
/// batched 2-byte length-prefixed DNS frames without reading replies.
fn run_tcp_send_only(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    request_ip: &str,
    request_port: u16,
) -> RunStatus {
    let target_ip: IpAddr = match request_ip.parse() {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("tcp: invalid target IP {request_ip:?}: {e}");
            report.signal_done();
            return RunStatus::Finish;
        }
    };
    let target_addr = SocketAddr::new(target_ip, request_port);

    let mut frames = Vec::with_capacity(cfg.domains.len());
    let mut max_frame_len = 0usize;
    for (i, d) in cfg.domains.iter().enumerate() {
        let txid = (i as u16).wrapping_add(1);
        match pack_query(&d.fqdn, d.qtype, txid, false) {
            Ok(pkt) => {
                let f = frame_tcp(&pkt);
                max_frame_len = max_frame_len.max(f.len());
                frames.push(f);
            }
            Err(e) => {
                eprintln!("tcp: pack query {} failed: {e}", d.fqdn);
                report.signal_done();
                return RunStatus::Finish;
            }
        }
    }
    let frames = Arc::new(frames);
    let domain_count = frames.len();
    let start = Instant::now();
    let mut handles = Vec::with_capacity(cfg.concurrency);

    for _ in 0..cfg.concurrency {
        let domain = match target_addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cannot create tcp socket: {e}");
                continue;
            }
        };
        let _ = sock.set_send_buffer_size(TCP_SEND_BUF);
        if let Err(e) = sock.connect(&target_addr.into()) {
            eprintln!("cannot create tcp socket: {e}");
            continue;
        }
        let mut stream: StdTcpStream = sock.into();
        let _ = stream.set_nodelay(true);

        let lim = Arc::clone(&limiter);
        let rep = Arc::clone(&report);
        let frames = Arc::clone(&frames);
        let total_request = cfg.total_request;
        let expected = cfg.expected;

        handles.push(thread::spawn(move || {
            let batch_size = lim.burst();
            let mut buf = Vec::with_capacity(batch_size * max_frame_len);
            let mut i = 0;
            while i < total_request {
                let count = batch_size.min(total_request - i);
                if !lim.wait_n_sync(count) {
                    return;
                }
                buf.clear();
                for j in 0..count {
                    buf.extend_from_slice(&frames[(i + j) % domain_count]);
                }
                if let Err(e) = stream.write_all(&buf) {
                    eprintln!("tcp send: {e}");
                    return;
                }
                rep.record_send_time(start);
                let sent = rep.send_count.fetch_add(count as u64, Ordering::Relaxed) + count as u64;
                if sent >= expected {
                    rep.signal_done();
                }
                i += count;
            }
        }));
    }

    let rep = Arc::clone(&report);
    thread::spawn(move || {
        for h in handles {
            let _ = h.join();
        }
        rep.signal_done();
    });

    report.wait_done_sync();
    RunStatus::Finish
}
