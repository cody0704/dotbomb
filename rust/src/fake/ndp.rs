use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use crate::fake::frame::{ETH_TYPE_IPV6, IP_PROTO_ICMPV6, checksum6};
use crate::fake::netif::InterfaceInfo;
use crate::fake::raw_io::RawL2Socket;

const ICMPV6_TYPE_NEIGHBOR_SOLICITATION: u8 = 135;
const ICMPV6_TYPE_NEIGHBOR_ADVERTISEMENT: u8 = 136;
const ICMPV6_OPT_SOURCE_LINK_LAYER_ADDR: u8 = 1;
const ICMPV6_OPT_TARGET_LINK_LAYER_ADDR: u8 = 2;

/// Returns `ff02::1:ffXX:XXXX` for `target`'s low 24 bits.
pub fn solicited_node_multicast(target: Ipv6Addr) -> Ipv6Addr {
    let t = target.octets();
    Ipv6Addr::from([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, t[13], t[14], t[15],
    ])
}

/// Returns the solicited-node Ethernet multicast MAC `33:33:ff:XX:XX:XX`.
pub fn solicited_node_mac(target: Ipv6Addr) -> [u8; 6] {
    let t = target.octets();
    [0x33, 0x33, 0xff, t[13], t[14], t[15]]
}

/// Serializes an Ethernet + IPv6 (HopLimit=255) + ICMPv6 Neighbor Solicitation
/// with Source Link-Layer Address option (86 bytes total).
pub fn build_neighbor_solicitation(
    src_mac: [u8; 6],
    src_ll: Ipv6Addr,
    target: Ipv6Addr,
) -> Vec<u8> {
    let dst_ip = solicited_node_multicast(target);
    let dst_mac = solicited_node_mac(target);

    // ICMPv6 NS (24 bytes) + SLLA option (8 bytes) = 32 bytes
    const ICMP_LEN: usize = 32;
    let mut f = vec![0u8; 14 + 40 + ICMP_LEN];

    // Ethernet (14 bytes)
    f[0..6].copy_from_slice(&dst_mac);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&ETH_TYPE_IPV6.to_be_bytes());

    // IPv6 (40 bytes, offset 14..54)
    f[14] = 0x60; // Version=6
    f[18..20].copy_from_slice(&(ICMP_LEN as u16).to_be_bytes());
    f[20] = IP_PROTO_ICMPV6;
    f[21] = 255; // NDP strictly requires Hop Limit = 255
    f[22..38].copy_from_slice(&src_ll.octets());
    f[38..54].copy_from_slice(&dst_ip.octets());

    // ICMPv6 Neighbor Solicitation (offset 54..86)
    f[54] = ICMPV6_TYPE_NEIGHBOR_SOLICITATION;
    f[55] = 0; // Code
    // Checksum [56..58] computed below
    // Reserved [58..62] = 0
    f[62..78].copy_from_slice(&target.octets());
    // Option: Source Link-Layer Address (type=1, len=1 unit of 8 bytes, MAC)
    f[78] = ICMPV6_OPT_SOURCE_LINK_LAYER_ADDR;
    f[79] = 1;
    f[80..86].copy_from_slice(&src_mac);

    let csum = checksum6(
        src_ll.octets(),
        dst_ip.octets(),
        IP_PROTO_ICMPV6,
        &f[54..86],
    );
    f[56..58].copy_from_slice(&csum.to_be_bytes());
    f
}

/// Parses an Ethernet frame and returns the advertiser's MAC if it is an ICMPv6
/// Neighbor Advertisement for `target`.
pub fn parse_neighbor_advertisement(frame: &[u8], target: Ipv6Addr) -> Option<[u8; 6]> {
    // Ethernet(14) + IPv6(40) + ICMPv6 NA minimum(24) = 78 bytes
    if frame.len() < 78 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_TYPE_IPV6 {
        return None;
    }
    if frame[20] != IP_PROTO_ICMPV6 {
        return None;
    }
    if frame[54] != ICMPV6_TYPE_NEIGHBOR_ADVERTISEMENT || frame[55] != 0 {
        return None;
    }
    if frame[62..78] != target.octets() {
        return None;
    }

    // Prefer Target Link-Layer Address option if present, else fall back to Ethernet src MAC.
    let payload_len = u16::from_be_bytes([frame[18], frame[19]]) as usize;
    let end = (54 + payload_len).min(frame.len());
    let mut off = 78usize;
    while off + 2 <= end {
        let opt_type = frame[off];
        let opt_units = frame[off + 1] as usize;
        if opt_units == 0 {
            break;
        }
        let opt_len = opt_units * 8;
        if off + opt_len > end {
            break;
        }
        if opt_type == ICMPV6_OPT_TARGET_LINK_LAYER_ADDR && opt_len >= 8 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&frame[off + 2..off + 8]);
            return Some(mac);
        }
        off += opt_len;
    }

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    Some(mac)
}

pub fn ndp_resolve(iface: &InterfaceInfo, target: Ipv6Addr) -> Result<[u8; 6], String> {
    let src_mac = iface
        .mac
        .ok_or_else(|| format!("interface {} has no MAC", iface.name))?;
    let src_ll = iface
        .link_local_ipv6()
        .ok_or_else(|| format!("interface {} has no IPv6 address for NDP", iface.name))?;

    let req = build_neighbor_solicitation(src_mac, src_ll, target);
    let mut sock = RawL2Socket::open(&iface.pcap_name, ETH_TYPE_IPV6, Duration::from_millis(200))
        .map_err(|e| format!("raw L2 open {}: {e}", iface.name))?;

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut next_send = Instant::now();
    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            sock.send_frame(&req).map_err(|e| format!("send NS: {e}"))?;
            next_send = Instant::now() + Duration::from_millis(500);
        }
        match sock.recv_frame() {
            Ok(Some(frame)) => {
                if let Some(mac) = parse_neighbor_advertisement(&frame, target) {
                    return Ok(mac);
                }
            }
            Ok(None) | Err(_) => continue,
        }
    }
    Err("no NDP advertisement within 3s".to_string())
}

pub fn default_gateway_v6(if_name: &str) -> Result<Ipv6Addr, String> {
    let f = File::open("/proc/net/ipv6_route").map_err(|e| format!("read IPv6 routes: {e}"))?;
    parse_default_gateway_v6(BufReader::new(f), if_name)
}

/// Scans `/proc/net/ipv6_route` for the default route (`::/0` with `RTF_GATEWAY` `0x2`) on `if_name`.
pub fn parse_default_gateway_v6<R: BufRead>(reader: R, if_name: &str) -> Result<Ipv6Addr, String> {
    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("scan IPv6 routes: {e}"))?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let (dest, dest_prefix, next_hop, flags, iface) =
            (fields[0], fields[1], fields[4], fields[8], fields[9]);
        if dest_prefix != "00" || dest != "00000000000000000000000000000000" {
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
        return hex_to_ip6(next_hop);
    }
    Err(format!("no IPv6 default gateway for {if_name}"))
}

/// Parses a 32-hex-char network-order IPv6 address from `/proc/net/ipv6_route`.
pub fn hex_to_ip6(h: &str) -> Result<Ipv6Addr, String> {
    if h.len() != 32 {
        return Err(format!("bad IPv6 route address {h:?}"));
    }
    let mut b = [0u8; 16];
    for i in 0..16 {
        b[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16)
            .map_err(|_| format!("bad IPv6 route address {h:?}"))?;
    }
    Ok(Ipv6Addr::from(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_solicited_node_multicast_and_mac() {
        let target: Ipv6Addr = "2001:db8::1:2:3:4".parse().unwrap();
        assert_eq!(
            solicited_node_multicast(target),
            "ff02::1:ff03:4".parse::<Ipv6Addr>().unwrap()
        );
        let t = target.octets();
        assert_eq!(
            solicited_node_mac(target),
            [0x33, 0x33, 0xff, t[13], t[14], t[15]]
        );
    }

    #[test]
    fn test_hex_to_ip6() {
        assert_eq!(
            hex_to_ip6("20010db8000000000000000000000001").unwrap(),
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        );
        assert!(hex_to_ip6("deadbeef").is_err());
    }

    #[test]
    fn test_parse_default_gateway_v6() {
        let gw_hex = "fe800000000000000000000000000001";
        let onlink = "20010db8000000000000000000000000";
        let route = format!(
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 {gw_hex} 00000400 00000000 00000000 00000003 eth0\n\
             {onlink} 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 eth0\n"
        );
        assert_eq!(
            parse_default_gateway_v6(Cursor::new(&route), "eth0").unwrap(),
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
        assert!(parse_default_gateway_v6(Cursor::new(&route), "eth1").is_err());
    }

    #[test]
    fn test_build_ns_and_parse_na() {
        let src = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let src_ll: Ipv6Addr = "fe80::aabb:ccff:fedd:eeff".parse().unwrap();
        let target: Ipv6Addr = "2001:db8::53".parse().unwrap();

        let ns = build_neighbor_solicitation(src, src_ll, target);
        assert_eq!(u16::from_be_bytes([ns[12], ns[13]]), ETH_TYPE_IPV6);
        assert_eq!(&ns[0..6], &solicited_node_mac(target));
        assert_eq!(ns[21], 255); // Hop Limit 255
        assert_eq!(ns[54], ICMPV6_TYPE_NEIGHBOR_SOLICITATION);
        assert_eq!(&ns[62..78], &target.octets());
        // Checksum valid: summing pseudo-header + ICMPv6 (including csum) == 0
        assert_eq!(
            checksum6(
                src_ll.octets(),
                solicited_node_multicast(target).octets(),
                IP_PROTO_ICMPV6,
                &ns[54..86]
            ),
            0
        );

        // Craft matching NA and verify parse_neighbor_advertisement extracts peer MAC.
        let mut na = ns.clone();
        let peer = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        na[6..12].copy_from_slice(&peer);
        na[54] = ICMPV6_TYPE_NEIGHBOR_ADVERTISEMENT;
        na[78] = ICMPV6_OPT_TARGET_LINK_LAYER_ADDR;
        na[80..86].copy_from_slice(&peer);
        assert_eq!(parse_neighbor_advertisement(&na, target), Some(peer));
    }
}
