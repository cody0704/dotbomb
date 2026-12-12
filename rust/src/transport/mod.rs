pub mod doh;
pub mod dot;
pub mod tcp;
pub mod udp;

use std::time::Duration;

use crate::domain::DomainEntry;

/// Runtime configuration shared across all transport engines.
#[derive(Debug, Clone)]
pub struct BombConfig {
    pub concurrency: usize,
    pub total_request: usize,
    pub domains: Vec<DomainEntry>,
    pub last_timeout: Duration,
    pub expected: u64,
    pub inflight: usize,
    pub ignore_response: bool,

    // Fake-source parameters
    pub fake_if: String,
    pub fake_ip: String,
    pub fake_src_mac: [u8; 6],
    pub fake_dst_mac: [u8; 6],
    pub rfipv4: bool,
    pub rfipv6: bool,
}

/// Formats `ip` and `port` as `host:port`, wrapping IPv6 literals in brackets.
pub fn host_port(ip: &str, port: u16) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}
