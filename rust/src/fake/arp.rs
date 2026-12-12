use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::fake::frame::ETH_TYPE_ARP;
use crate::fake::ndp::{default_gateway_v6, ndp_resolve};
use crate::fake::netif::{InterfaceInfo, lookup_interface};
use crate::fake::raw_io::RawL2Socket;

/// Finds the destination MAC for `target_ip` out of `if_name`.
/// - On-link target: resolves target directly via ARP (IPv4) or NDP (IPv6).
/// - Off-link target: looks up the interface's default gateway (`/proc/net/route`
///   or `/proc/net/ipv6_route`) and resolves the gateway's MAC.
pub fn resolve_target_mac(if_name: &str, target_ip: &str) -> Result<[u8; 6], String> {
    let tip: IpAddr = target_ip
        .parse()
        .map_err(|_| format!("invalid target IP {target_ip:?}"))?;
    let iface = lookup_interface(if_name)?;
    let _src_mac = iface
        .mac
        .ok_or_else(|| format!("interface {if_name} has no MAC"))?;

    match tip {
        IpAddr::V4(v4) => {
            let next_hop = if iface.on_link_v4(v4) {
                v4
            } else if let Some(gw) = iface.default_gateway_v4 {
                gw
            } else {
                default_gateway(if_name).map_err(|e| {
                    format!("{target_ip} is off-link and IPv4 gateway lookup failed: {e}")
                })?
            };
            arp_resolve(&iface, iface.first_ipv4(), next_hop)
        }
        IpAddr::V6(v6) => {
            let next_hop = if iface.on_link_v6(v6) {
                v6
            } else if let Some(gw) = iface.default_gateway_v6 {
                gw
            } else {
                default_gateway_v6(if_name).map_err(|e| {
                    format!("{target_ip} is off-link and IPv6 gateway lookup failed: {e}")
                })?
            };
            ndp_resolve(&iface, next_hop)
        }
    }
}

pub fn default_gateway(if_name: &str) -> Result<Ipv4Addr, String> {
    let f = File::open("/proc/net/route").map_err(|e| format!("read routes: {e}"))?;
    parse_default_gateway(BufReader::new(f), if_name)
}

/// Scans `/proc/net/route` content for the default route (`Destination == 00000000`
/// with `RTF_GATEWAY` flag `0x2`) on `if_name`.
pub fn parse_default_gateway<R: BufRead>(reader: R, if_name: &str) -> Result<Ipv4Addr, String> {
    let mut lines = reader.lines();
    let _ = lines.next(); // header line
    for line_res in lines {
        let line = line_res.map_err(|e| format!("scan routes: {e}"))?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let (iface, dest, gw, flags) = (fields[0], fields[1], fields[2], fields[3]);
        if dest != "00000000" {
            continue;
        }
        let Ok(fl) = u64::from_str_radix(flags, 16) else {
            continue;
        };
        if (fl & 0x2) == 0 {
            continue;
        }
        if iface != if_name {
            continue;
        }
        return hex_le_to_ip(gw);
    }
    Err(format!("no default gateway for {if_name}"))
}

/// Parses an 8-hex-char little-endian IPv4 address from `/proc/net/route`.
pub fn hex_le_to_ip(h: &str) -> Result<Ipv4Addr, String> {
    if h.len() != 8 {
        return Err(format!("bad route address {h:?}"));
    }
    let mut b = [0u8; 4];
    for i in 0..4 {
        b[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16)
            .map_err(|_| format!("bad route address {h:?}"))?;
    }
    Ok(Ipv4Addr::new(b[3], b[2], b[1], b[0]))
}

/// Serializes a broadcast Ethernet + ARP "who-has target" request (42 bytes,
/// padded to 60-byte minimum Ethernet frame).
pub fn build_arp_request(src_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    // Ethernet header (14 bytes)
    f[0..6].copy_from_slice(&[0xff; 6]); // broadcast
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
    // ARP payload (28 bytes, offset 14..42)
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // HTYPE = Ethernet (1)
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // PTYPE = IPv4
    f[18] = 6; // HLEN
    f[19] = 4; // PLEN
    f[20..22].copy_from_slice(&1u16.to_be_bytes()); // OPER = Request (1)
    f[22..28].copy_from_slice(&src_mac); // SHA
    f[28..32].copy_from_slice(&sender_ip.octets()); // SPA
    // THA [32..38] stays zero
    f[38..42].copy_from_slice(&target_ip.octets()); // TPA
    f
}

/// Parses an Ethernet frame and returns the sender MAC if it is an ARP Reply
/// answering `target_ip`.
pub fn parse_arp_reply(frame: &[u8], target_ip: Ipv4Addr) -> Option<[u8; 6]> {
    if frame.len() < 42 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_TYPE_ARP {
        return None;
    }
    let oper = u16::from_be_bytes([frame[20], frame[21]]);
    if oper != 2 {
        return None; // ARP Reply = 2
    }
    if frame[28..32] != target_ip.octets() {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[22..28]);
    Some(mac)
}

fn arp_resolve(
    iface: &InterfaceInfo,
    sender_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) -> Result<[u8; 6], String> {
    let src_mac = iface
        .mac
        .ok_or_else(|| format!("interface {} has no MAC", iface.name))?;
    let req = build_arp_request(src_mac, sender_ip, target_ip);

    let mut sock = RawL2Socket::open(&iface.pcap_name, ETH_TYPE_ARP, Duration::from_millis(200))
        .map_err(|e| format!("raw L2 open {}: {e}", iface.name))?;

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut next_send = Instant::now();
    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            sock.send_frame(&req)
                .map_err(|e| format!("send ARP: {e}"))?;
            next_send = Instant::now() + Duration::from_millis(500);
        }
        match sock.recv_frame() {
            Ok(Some(frame)) => {
                if let Some(mac) = parse_arp_reply(&frame, target_ip) {
                    return Ok(mac);
                }
            }
            Ok(None) | Err(_) => continue,
        }
    }
    Err("no ARP reply within 3s".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_hex_le_to_ip() {
        assert_eq!(
            hex_le_to_ip("0100A8C0").unwrap(),
            Ipv4Addr::new(192, 168, 0, 1)
        );
        assert!(hex_le_to_ip("zzzz").is_err());
    }

    #[test]
    fn test_parse_default_gateway() {
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                     eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(
            parse_default_gateway(Cursor::new(route), "eth0").unwrap(),
            Ipv4Addr::new(192, 168, 0, 1)
        );
        assert!(parse_default_gateway(Cursor::new(route), "eth1").is_err());
    }

    #[test]
    fn test_build_arp_request_and_parse_reply() {
        let src = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let sender = Ipv4Addr::new(10, 0, 0, 2);
        let target = Ipv4Addr::new(10, 0, 0, 1);

        let frame = build_arp_request(src, sender, target);
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &src);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETH_TYPE_ARP);
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 1);
        assert_eq!(&frame[28..32], &sender.octets());
        assert_eq!(&frame[38..42], &target.octets());

        // Craft matching ARP reply and verify parser extracts responder MAC.
        let mut reply = frame.clone();
        let peer_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        reply[20..22].copy_from_slice(&2u16.to_be_bytes());
        reply[22..28].copy_from_slice(&peer_mac);
        reply[28..32].copy_from_slice(&target.octets());
        assert_eq!(parse_arp_reply(&reply, target), Some(peer_mac));
        assert_eq!(parse_arp_reply(&reply, Ipv4Addr::new(10, 0, 0, 99)), None);
    }
}
