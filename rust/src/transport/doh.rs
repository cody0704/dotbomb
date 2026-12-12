use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Client;

use crate::dns_wire::has_answer;
use crate::limiter::RateLimiter;
use crate::report::{RunStatus, StressReport};
use crate::transport::BombConfig;
use crate::transport::tcp::{flush_counts, pack_all_queries};

const FLUSH_THRESHOLD: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DohMethod {
    Post,
    Get,
}

/// Runs `-m doh` (HTTP POST) or `-m dohg` (HTTP GET `?dns=<base64url>`) over HTTPS/HTTP2.
pub async fn run_doh(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    base_url: &str,
    method: DohMethod,
) -> RunStatus {
    let pre_packed = Arc::new(pack_all_queries(cfg));
    if pre_packed.is_empty() {
        report.signal_done();
        return RunStatus::Finish;
    }

    // Pre-build GET URLs (`?dns=<base64url_nopad>`) once outside the hot loop.
    let get_urls: Arc<Vec<String>> = if method == DohMethod::Get {
        let sep = if base_url.contains('?') { '&' } else { '?' };
        Arc::new(
            pre_packed
                .iter()
                .map(|q| {
                    let b64 = URL_SAFE_NO_PAD.encode(q);
                    format!("{base_url}{sep}dns={b64}")
                })
                .collect(),
        )
    } else {
        Arc::new(Vec::new())
    };

    let base_url = Arc::new(base_url.to_string());
    let inflight = cfg.inflight.max(1);
    let start = Instant::now();

    for _worker_id in 0..cfg.concurrency {
        let client = match Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(cfg.last_timeout)
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("doh client build: {e}");
                continue;
            }
        };

        let lim = Arc::clone(&limiter);
        let rep = Arc::clone(&report);
        let queries = Arc::clone(&pre_packed);
        let urls = Arc::clone(&get_urls);
        let post_url = Arc::clone(&base_url);
        let total_request = cfg.total_request;
        let expected = cfg.expected;

        tokio::spawn(async move {
            let mut handles = Vec::with_capacity(inflight);
            for slot in 0..inflight {
                let client = client.clone();
                let lim = Arc::clone(&lim);
                let rep = Arc::clone(&rep);
                let queries = Arc::clone(&queries);
                let urls = Arc::clone(&urls);
                let post_url = Arc::clone(&post_url);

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

                        let idx = i % domain_count;
                        rep.record_send_time(start);
                        rep.send_count.fetch_add(1, Ordering::Relaxed);

                        let req = match method {
                            DohMethod::Post => client
                                .post(post_url.as_str())
                                .header("content-type", "application/dns-message")
                                .header("accept", "application/dns-message")
                                .body(queries[idx].clone()),
                            DohMethod::Get => client
                                .get(&urls[idx])
                                .header("accept", "application/dns-message"),
                        };

                        match req.send().await {
                            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                                Ok(body) => {
                                    rep.record_recv_time(start);
                                    if has_answer(&body) {
                                        local_ans += 1;
                                    } else {
                                        local_no_ans += 1;
                                    }
                                }
                                Err(e) => {
                                    if e.is_timeout() {
                                        local_timeout += 1;
                                    } else {
                                        local_other += 1;
                                    }
                                }
                            },
                            Ok(_) => {
                                local_other += 1;
                            }
                            Err(e) => {
                                if e.is_timeout() {
                                    local_timeout += 1;
                                } else {
                                    local_other += 1;
                                }
                            }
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
