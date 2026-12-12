use std::env;
use std::io::Write as _;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dotbomb::cli::{CliConfig, Mode, ParseOutcome, parse_args};
use dotbomb::domain::load_domains;
use dotbomb::fake::arp::resolve_target_mac;
use dotbomb::fake::netif::{format_mac, lookup_interface};
use dotbomb::fake::{run_fake_udp, run_tcp_fake};
use dotbomb::limiter::{RateLimiter, rate_burst};
use dotbomb::report::{RunStatus, StressReport};
use dotbomb::transport::doh::{DohMethod, run_doh};
use dotbomb::transport::dot::run_dot;
use dotbomb::transport::tcp::run_tcp;
use dotbomb::transport::udp::run_udp;
use dotbomb::transport::{BombConfig, host_port};

#[tokio::main]
async fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let raw_args: Vec<String> = env::args().skip(1).collect();
    let cfg = match parse_args(&raw_args) {
        Ok(ParseOutcome::PrintAndExit(msg)) => {
            println!("{msg}");
            return;
        }
        Ok(ParseOutcome::Run(c)) => c,
        Err(err) => {
            eprintln!("{err}");
            process::exit(2);
        }
    };

    let (src_mac, dst_mac) = resolve_fake_macs(&cfg);

    let domains = match load_domains(&cfg.domain_file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            process::exit(1);
        }
    };

    let status_n = if cfg.mode == Mode::All { 4 } else { 1 };
    let total_expected = (status_n * cfg.concurrency * cfg.total_request) as u64;

    // Best-effort bump of RLIMIT_NOFILE soft limit so high -c (e.g. -c 1024)
    // doesn't trip EMFILE (os error 24) against Linux's default soft limit of 1024.
    raise_nofile_limit((status_n * cfg.concurrency + 256) as u64);

    eprintln!("DoTBomb start stress...");
    eprintln!("Reply timeout: {}s", cfg.reply_wait_secs);
    if let Some(d) = cfg.duration {
        eprintln!("Duration: {d:?} at {} tps", cfg.tps);
    }
    eprintln!("total request: {total_expected}");

    let bomb = BombConfig {
        concurrency: cfg.concurrency,
        total_request: cfg.total_request,
        domains,
        last_timeout: Duration::from_secs(cfg.reply_wait_secs),
        expected: total_expected,
        inflight: cfg.inflight,
        ignore_response: cfg.ignore_response,
        fake_if: cfg.fake_if.clone(),
        fake_ip: cfg.fake_ip.clone(),
        fake_src_mac: src_mac,
        fake_dst_mac: dst_mac,
        rfipv4: cfg.rfipv4,
        rfipv6: cfg.rfipv6,
    };

    let start = Instant::now();
    let limiter = Arc::new(RateLimiter::new(cfg.tps, rate_burst(cfg.tps)));
    let report = Arc::new(StressReport::new());

    let (status_tx, mut status_rx) = tokio::sync::mpsc::channel::<RunStatus>(4);

    match cfg.mode {
        Mode::All => {
            let doh_server = format!("https://{}/dns-query", host_port(&cfg.request_ip, 443));
            eprintln!("Mode: all (DNS + DNSSEC + DoT + DoH)");
            eprintln!(
                "DNS: {}, DNSSEC: {}, DoT: {}",
                host_port(&cfg.request_ip, 53),
                host_port(&cfg.request_ip, 53),
                host_port(&cfg.request_ip, 853),
            );
            eprintln!("DoH: {doh_server} (POST)");

            // DNS
            {
                let b = bomb.clone();
                let lim = Arc::clone(&limiter);
                let rep = Arc::clone(&report);
                let ip = cfg.request_ip.clone();
                let tx = status_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let s = if b.fake_if.is_empty() {
                        run_udp(&b, lim, rep, &ip, 53, false)
                    } else {
                        run_fake_udp(&b, lim, rep, &ip, 53)
                    };
                    let _ = tx.blocking_send(s);
                });
            }
            // DNSSEC
            {
                let b = bomb.clone();
                let lim = Arc::clone(&limiter);
                let rep = Arc::clone(&report);
                let ip = cfg.request_ip.clone();
                let tx = status_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let s = run_udp(&b, lim, rep, &ip, 53, true);
                    let _ = tx.blocking_send(s);
                });
            }
            // DoT
            {
                let b = bomb.clone();
                let lim = Arc::clone(&limiter);
                let rep = Arc::clone(&report);
                let ip = cfg.request_ip.clone();
                let tx = status_tx.clone();
                tokio::spawn(async move {
                    let s = run_dot(&b, lim, rep, &ip, 853).await;
                    let _ = tx.send(s).await;
                });
            }
            // DoH POST
            {
                let b = bomb.clone();
                let lim = Arc::clone(&limiter);
                let rep = Arc::clone(&report);
                let tx = status_tx.clone();
                tokio::spawn(async move {
                    let s = run_doh(&b, lim, rep, &doh_server, DohMethod::Post).await;
                    let _ = tx.send(s).await;
                });
            }
        }
        Mode::Dnssec => {
            eprintln!("Mode: dnssec");
            eprintln!(
                "DNS Server: {}",
                host_port(&cfg.request_ip, cfg.request_port)
            );
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let ip = cfg.request_ip.clone();
            let port = cfg.request_port;
            let tx = status_tx.clone();
            tokio::task::spawn_blocking(move || {
                let s = run_udp(&b, lim, rep, &ip, port, true);
                let _ = tx.blocking_send(s);
            });
        }
        Mode::Dns => {
            eprintln!("Mode: dns");
            eprintln!(
                "DNS Server: {}",
                host_port(&cfg.request_ip, cfg.request_port)
            );
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let ip = cfg.request_ip.clone();
            let port = cfg.request_port;
            let tx = status_tx.clone();
            tokio::task::spawn_blocking(move || {
                let s = if b.fake_if.is_empty() {
                    run_udp(&b, lim, rep, &ip, port, false)
                } else {
                    run_fake_udp(&b, lim, rep, &ip, port)
                };
                let _ = tx.blocking_send(s);
            });
        }
        Mode::Tcp => {
            eprintln!("Mode: tcp");
            eprintln!(
                "DNS Server: {}",
                host_port(&cfg.request_ip, cfg.request_port)
            );
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let ip = cfg.request_ip.clone();
            let port = cfg.request_port;
            let tx = status_tx.clone();
            tokio::spawn(async move {
                let s = run_tcp(&b, lim, rep, &ip, port).await;
                let _ = tx.send(s).await;
            });
        }
        Mode::TcpFake => {
            eprintln!(
                "Mode: tcpfake (raw TCP inject via {}, no handshake)",
                cfg.fake_if
            );
            eprintln!("Target: {}", host_port(&cfg.request_ip, cfg.request_port));
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let ip = cfg.request_ip.clone();
            let port = cfg.request_port;
            let tx = status_tx.clone();
            tokio::task::spawn_blocking(move || {
                let s = run_tcp_fake(&b, lim, rep, &ip, port);
                let _ = tx.blocking_send(s);
            });
        }
        Mode::Dot => {
            eprintln!("Mode: dot");
            eprintln!(
                "DNS Server: {}",
                host_port(&cfg.request_ip, cfg.request_port)
            );
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let ip = cfg.request_ip.clone();
            let port = cfg.request_port;
            let tx = status_tx.clone();
            tokio::spawn(async move {
                let s = run_dot(&b, lim, rep, &ip, port).await;
                let _ = tx.send(s).await;
            });
        }
        Mode::Doh => {
            let server = format!(
                "https://{}/dns-query",
                host_port(&cfg.request_ip, cfg.request_port)
            );
            eprintln!("Mode: doh Method: POST");
            eprintln!("DoH Server:  {server}");
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let tx = status_tx.clone();
            tokio::spawn(async move {
                let s = run_doh(&b, lim, rep, &server, DohMethod::Post).await;
                let _ = tx.send(s).await;
            });
        }
        Mode::DohGet => {
            let server = format!(
                "https://{}/dns-query",
                host_port(&cfg.request_ip, cfg.request_port)
            );
            eprintln!("Mode: dohg Method: GET");
            eprintln!("DoH Server:  {server}{{?dns}}");
            let b = bomb.clone();
            let lim = Arc::clone(&limiter);
            let rep = Arc::clone(&report);
            let tx = status_tx.clone();
            tokio::spawn(async move {
                let s = run_doh(&b, lim, rep, &server, DohMethod::Get).await;
                let _ = tx.send(s).await;
            });
        }
    }
    drop(status_tx);

    let send_only = !cfg.fake_if.is_empty() || cfg.ignore_response;
    let mut combined = RunStatus::Finish;
    let mut received = 0usize;

    let shutdown = wait_shutdown_signal();
    tokio::pin!(shutdown);

    while received < status_n {
        tokio::select! {
            _ = &mut shutdown => {
                limiter.cancel();
                print!(
                    "{}",
                    report.format_summary(start.elapsed(), cfg.concurrency, RunStatus::Cancel, send_only)
                );
                let _ = std::io::stdout().flush();
                // In fake mode, let workers close their AF_PACKET rings in parallel
                // so Linux RCU coalesces synchronize_net() into a single grace period.
                // In normal modes, signal done immediately and exit without waiting for
                // tokio's runtime drop to join blocking worker threads.
                if !cfg.fake_if.is_empty() {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        report.wait_done_async(),
                    )
                    .await;
                } else {
                    report.signal_done();
                }
                process::exit(0);
            }
            res = status_rx.recv() => {
                match res {
                    Some(s) => {
                        if s > combined {
                            combined = s;
                        }
                        received += 1;
                    }
                    None => break,
                }
            }
        }
    }

    print!(
        "{}",
        report.format_summary(start.elapsed(), cfg.concurrency, combined, send_only)
    );
    let _ = std::io::stdout().flush();
    process::exit(0);
}

#[cfg(unix)]
fn raise_nofile_limit(needed: u64) {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    #[cfg(target_os = "macos")]
    let cap: libc::rlim_t = 10_240;
    #[cfg(not(target_os = "macos"))]
    let cap: libc::rlim_t = 1_048_576;

    let desired = (needed.max(65_536) as libc::rlim_t).min(cap);
    let target = if rl.rlim_max == libc::RLIM_INFINITY {
        desired
    } else {
        desired.min(rl.rlim_max)
    };
    if rl.rlim_cur < target {
        rl.rlim_cur = target;
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    }
}

#[cfg(not(unix))]
fn raise_nofile_limit(_needed: u64) {}

fn resolve_fake_macs(cfg: &CliConfig) -> ([u8; 6], [u8; 6]) {
    if cfg.fake_if.is_empty() {
        return ([0u8; 6], [0u8; 6]);
    }
    let iface = match lookup_interface(&cfg.fake_if) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("fake: -finet {:?}: {e}", cfg.fake_if);
            process::exit(1);
        }
    };
    let Some(src_mac) = iface.mac else {
        eprintln!("fake: -finet {:?} has no MAC", cfg.fake_if);
        process::exit(1);
    };
    let dst_mac = match resolve_target_mac(&cfg.fake_if, &cfg.request_ip) {
        Ok(m) => m,
        Err(e) => {
            eprintln!(
                "fake: cannot resolve dst MAC for {} on {}: {e}",
                cfg.request_ip, cfg.fake_if
            );
            process::exit(1);
        }
    };
    eprintln!(
        "fake: dst MAC for {} -> {} (auto)",
        cfg.request_ip,
        format_mac(dst_mac)
    );
    (src_mac, dst_mac)
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        let mut sigquit = signal(SignalKind::quit()).expect("SIGQUIT handler");
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
            _ = sighup.recv() => {}
            _ = sigquit.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
