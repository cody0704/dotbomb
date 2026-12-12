use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dotbomb::domain::DomainEntry;
use dotbomb::limiter::{MAX_BATCH, RateLimiter};
use dotbomb::report::{RunStatus, StressReport};
use dotbomb::transport::BombConfig;
use dotbomb::transport::doh::{DohMethod, run_doh};
use dotbomb::transport::dot::run_dot;
use dotbomb::transport::tcp::run_tcp;
use dotbomb::transport::udp::run_udp;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn sample_domains() -> Vec<DomainEntry> {
    vec![DomainEntry {
        fqdn: "example.com.".to_string(),
        qtype: 1,
        qtype_name: "A".to_string(),
    }]
}

fn base_config(c: usize, n: usize, inflight: usize, ignore: bool) -> BombConfig {
    BombConfig {
        concurrency: c,
        total_request: n,
        domains: sample_domains(),
        last_timeout: Duration::from_secs(2),
        expected: (c * n) as u64,
        inflight,
        ignore_response: ignore,
        fake_if: String::new(),
        fake_ip: String::new(),
        fake_src_mac: [0; 6],
        fake_dst_mac: [0; 6],
        rfipv4: false,
        rfipv6: false,
    }
}

/// Builds a minimal valid DNS reply carrying 1 A answer for any single-question query.
fn build_dns_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Walk QNAME to find end of question section.
    let mut pos = 12usize;
    while pos < query.len() {
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        pos = pos.checked_add(len)?;
    }
    let q_end = pos.checked_add(4)?;
    if q_end > query.len() {
        return None;
    }

    let mut reply = Vec::with_capacity(q_end + 16);
    reply.extend_from_slice(&query[0..2]); // TXID
    reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    reply.extend_from_slice(&query[12..q_end]); // Question

    // Answer: compression pointer to offset 12, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 127.0.0.1
    reply.extend_from_slice(&[0xC0, 0x0C]);
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&60u32.to_be_bytes());
    reply.extend_from_slice(&4u16.to_be_bytes());
    reply.extend_from_slice(&[127, 0, 0, 1]);
    Some(reply)
}

#[allow(deprecated)]
fn self_signed_tls_acceptor(alpn: Vec<Vec<u8>>) -> TlsAcceptor {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certified =
        generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    cfg.alpn_protocols = alpn;
    TlsAcceptor::from(Arc::new(cfg))
}

#[test]
fn test_dns_udp_completes_on_small_run() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = sock.recv_from(&mut buf)
                && let Some(reply) = build_dns_reply(&buf[..n])
            {
                let _ = sock.send_to(&reply, peer);
            }
        }
    });

    let cfg = base_config(4, 25, 1, false);
    let limiter = Arc::new(RateLimiter::new(1_000_000, MAX_BATCH));
    let report = Arc::new(StressReport::new());

    let t0 = Instant::now();
    let status = run_udp(&cfg, limiter, Arc::clone(&report), "127.0.0.1", port, false);
    let elapsed = t0.elapsed();

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert_eq!(status, RunStatus::Finish);
    assert!(elapsed < cfg.last_timeout, "took {elapsed:?}");
    assert_eq!(report.send_count.load(Ordering::Relaxed), 100);
    assert_eq!(report.recv_ans_count.load(Ordering::Relaxed), 100);
    assert_eq!(report.processed(), 100);
}

#[test]
fn test_dnssec_udp_sets_do_bit_and_completes() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let saw_opt = Arc::new(AtomicUsize::new(0));
    let stop_srv = Arc::clone(&stop);
    let saw_srv = Arc::clone(&saw_opt);
    let srv = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                if n >= 12 && u16::from_be_bytes([buf[10], buf[11]]) == 1 {
                    saw_srv.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(reply) = build_dns_reply(&buf[..n]) {
                    let _ = sock.send_to(&reply, peer);
                }
            }
        }
    });

    let cfg = base_config(2, 10, 1, false);
    let limiter = Arc::new(RateLimiter::new(100_000, MAX_BATCH));
    let report = Arc::new(StressReport::new());

    let status = run_udp(&cfg, limiter, Arc::clone(&report), "127.0.0.1", port, true);
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert_eq!(status, RunStatus::Finish);
    assert_eq!(report.recv_ans_count.load(Ordering::Relaxed), 20);
    assert_eq!(saw_opt.load(Ordering::Relaxed), 20);
}

#[tokio::test]
async fn test_tcp_pipelined_and_ignore() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let n = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; n];
                    if stream.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    if let Some(reply) = build_dns_reply(&req) {
                        let mut framed = Vec::with_capacity(2 + reply.len());
                        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&reply);
                        if stream.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    // 1. Pipelined TCP
    let cfg = base_config(2, 20, 4, false);
    let limiter = Arc::new(RateLimiter::new(100_000, MAX_BATCH));
    let report = Arc::new(StressReport::new());
    let status = run_tcp(&cfg, limiter, Arc::clone(&report), "127.0.0.1", port).await;
    assert_eq!(status, RunStatus::Finish);
    assert_eq!(report.recv_ans_count.load(Ordering::Relaxed), 40);

    // 2. TCP -ignore send-only
    let cfg_ign = base_config(2, 15, 1, true);
    let limiter_ign = Arc::new(RateLimiter::new(100_000, MAX_BATCH));
    let report_ign = Arc::new(StressReport::new());
    let status_ign = run_tcp(
        &cfg_ign,
        limiter_ign,
        Arc::clone(&report_ign),
        "127.0.0.1",
        port,
    )
    .await;
    assert_eq!(status_ign, RunStatus::Finish);
    assert_eq!(report_ign.send_count.load(Ordering::Relaxed), 30);

    srv.abort();
}

#[tokio::test]
async fn test_dot_self_signed_tls_pipelined() {
    let acceptor = self_signed_tls_acceptor(vec![]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut len_buf = [0u8; 2];
                while tls.read_exact(&mut len_buf).await.is_ok() {
                    let n = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; n];
                    if tls.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    if let Some(reply) = build_dns_reply(&req) {
                        let mut framed = Vec::with_capacity(2 + reply.len());
                        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&reply);
                        if tls.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    let cfg = base_config(2, 20, 4, false);
    let limiter = Arc::new(RateLimiter::new(100_000, MAX_BATCH));
    let report = Arc::new(StressReport::new());
    let status = run_dot(&cfg, limiter, Arc::clone(&report), "127.0.0.1", port).await;

    srv.abort();
    assert_eq!(status, RunStatus::Finish);
    assert_eq!(report.recv_ans_count.load(Ordering::Relaxed), 40);
}

#[tokio::test]
async fn test_doh_post_and_get_self_signed() {
    let acceptor = self_signed_tls_acceptor(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let query_bytes = match *req.method() {
                        Method::POST => req
                            .into_body()
                            .collect()
                            .await
                            .ok()
                            .map(|b| b.to_bytes().to_vec()),
                        Method::GET => req
                            .uri()
                            .query()
                            .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("dns=")))
                            .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok()),
                        _ => None,
                    };

                    let resp = match query_bytes.as_deref().and_then(build_dns_reply) {
                        Some(reply) => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/dns-message")
                            .body(Full::new(Bytes::from(reply)))
                            .unwrap(),
                        None => Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = AutoBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let url = format!("https://127.0.0.1:{port}/dns-query");

    // DoH POST
    let cfg_post = base_config(2, 10, 2, false);
    let rep_post = Arc::new(StressReport::new());
    let lim_post = Arc::new(RateLimiter::new(100_000, MAX_BATCH));
    let st_post = run_doh(
        &cfg_post,
        lim_post,
        Arc::clone(&rep_post),
        &url,
        DohMethod::Post,
    )
    .await;
    assert_eq!(st_post, RunStatus::Finish);
    assert_eq!(rep_post.recv_ans_count.load(Ordering::Relaxed), 20);

    // DoH GET
    let cfg_get = base_config(2, 10, 2, false);
    let rep_get = Arc::new(StressReport::new());
    let lim_get = Arc::new(RateLimiter::new(100_000, MAX_BATCH));
    let st_get = run_doh(
        &cfg_get,
        lim_get,
        Arc::clone(&rep_get),
        &url,
        DohMethod::Get,
    )
    .await;
    assert_eq!(st_get, RunStatus::Finish);
    assert_eq!(rep_get.recv_ans_count.load(Ordering::Relaxed), 20);

    srv.abort();
}
