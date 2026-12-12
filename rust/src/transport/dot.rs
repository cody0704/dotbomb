use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::dns_wire::has_answer;
use crate::limiter::RateLimiter;
use crate::report::{RunStatus, StressReport};
use crate::transport::tcp::{PipelinedDnsClient, ResolveError, flush_counts, pack_all_queries};
use crate::transport::{BombConfig, host_port};

const FLUSH_THRESHOLD: u64 = 100;

/// Cert verifier matching Go's `tls.Config{InsecureSkipVerify: true}`.
/// `dotbomb` targets arbitrary DNS resolver IPs (often with self-signed certs).
#[derive(Debug)]
struct NoCertVerification;

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
pub fn build_insecure_tls_connector() -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerification))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn server_name_for_target(target: &str) -> ServerName<'static> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else if let Ok(dns) = ServerName::try_from(target.to_string()) {
        dns
    } else {
        ServerName::try_from("localhost".to_string()).expect("valid fallback server name")
    }
}

/// Runs `-m dot` (DNS-over-TLS, RFC 7858): one pipelined TLS connection per worker
/// shared by `inflight` concurrent tasks.
pub async fn run_dot(
    cfg: &BombConfig,
    limiter: Arc<RateLimiter>,
    report: Arc<StressReport>,
    request_ip: &str,
    request_port: u16,
) -> RunStatus {
    let endpoint = host_port(request_ip, request_port);
    let server_name = server_name_for_target(request_ip);
    let connector = build_insecure_tls_connector();
    let pre_packed = Arc::new(pack_all_queries(cfg));
    if pre_packed.is_empty() {
        report.signal_done();
        return RunStatus::Finish;
    }

    let inflight = cfg.inflight.max(1);
    let start = Instant::now();

    for _worker_id in 0..cfg.concurrency {
        let ep = endpoint.clone();
        let sni = server_name.clone();
        let conn_factory = connector.clone();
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
                let sni = sni.clone();
                let conn_factory = conn_factory.clone();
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

                        match get_or_connect_dot(
                            &client,
                            &conn_factory,
                            &ep,
                            &sni,
                            query_timeout,
                            inflight,
                        )
                        .await
                        {
                            Ok(c) => match c.resolve(q, query_timeout).await {
                                Ok(resp) => {
                                    rep.record_recv_time(start);
                                    if has_answer(&resp) {
                                        local_ans += 1;
                                    } else {
                                        local_no_ans += 1;
                                    }
                                }
                                Err(ResolveError::Timeout) => local_timeout += 1,
                                Err(ResolveError::Other) => {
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

async fn get_or_connect_dot(
    slot: &tokio::sync::Mutex<Option<Arc<PipelinedDnsClient>>>,
    connector: &TlsConnector,
    endpoint: &str,
    sni: &ServerName<'static>,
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

    let fut = async {
        let tcp = TcpStream::connect(endpoint)
            .await
            .map_err(|_| ResolveError::Other)?;
        let _ = tcp.set_nodelay(true);
        let tls = connector
            .connect(sni.clone(), tcp)
            .await
            .map_err(|_| ResolveError::Other)?;
        Ok::<_, ResolveError>(tls)
    };
    let tls_stream = match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(ResolveError::Timeout),
    };
    let client = Arc::new(PipelinedDnsClient::from_stream(tls_stream, inflight * 4));
    *g = Some(Arc::clone(&client));
    Ok(client)
}
