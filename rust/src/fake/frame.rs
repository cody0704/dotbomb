use std::net::{Ipv4Addr, Ipv6Addr};

pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_ARP: u16 = 0x0806;
pub const ETH_TYPE_IPV6: u16 = 0x86DD;

pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;
pub const IP_PROTO_ICMPV6: u8 = 58;

pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Minimum Ethernet frame length (excluding 4-byte FCS).
const MIN_ETH_FRAME_LEN: usize = 60;

// Fixed offsets within Ethernet(14) + IPv4(20) + L4 frames.
pub const IP4_HDR_START: usize = 14;
pub const IP4_HDR_LEN: usize = 20;
pub const IP4_TOTAL_LEN_OFF: usize = 16;
pub const IP4_CHECKSUM_OFF: usize = 24;
pub const IP4_SRC_OFF: usize = 26;
pub const UDP4_SRC_PORT_OFF: usize = 34;

pub const TCP4_HDR_START: usize = 34;
pub const TCP4_SRC_PORT_OFF: usize = 34;
pub const TCP4_SEQ_OFF: usize = 38;
pub const TCP4_ACK_OFF: usize = 42;
pub const TCP4_FLAGS_OFF: usize = 47;
pub const TCP4_CHECKSUM_OFF: usize = 50;

// Fixed offsets within Ethernet(14) + IPv6(40) + L4 frames.
pub const IP6_HDR_START: usize = 14;
pub const IP6_PAYLOAD_LEN_OFF: usize = 18;
pub const IP6_SRC_OFF: usize = 22;
pub const L6_START: usize = 54;

pub const UDP6_SRC_PORT_OFF: usize = 54;
pub const UDP6_CHECKSUM_OFF: usize = 60;

pub const TCP6_SRC_PORT_OFF: usize = 54;
pub const TCP6_SEQ_OFF: usize = 58;
pub const TCP6_ACK_OFF: usize = 62;
pub const TCP6_FLAGS_OFF: usize = 67;
pub const TCP6_CHECKSUM_OFF: usize = 70;

fn write_eth(buf: &mut [u8], src_mac: [u8; 6], dst_mac: [u8; 6], eth_type: u16) {
    buf[0..6].copy_from_slice(&dst_mac);
    buf[6..12].copy_from_slice(&src_mac);
    buf[12..14].copy_from_slice(&eth_type.to_be_bytes());
}

fn pad_to_eth_min(frame: &mut Vec<u8>) {
    if frame.len() < MIN_ETH_FRAME_LEN {
        frame.resize(MIN_ETH_FRAME_LEN, 0);
    }
}

/// Pre-builds one complete Ethernet+IPv4+UDP frame template per DNS query.
/// Source IP, source port, IPv4 checksum, and UDP checksum (left 0 on IPv4)
/// are zeroed in the template and patched per packet by `patch_fake_frame4`.
pub fn build_fake_frames4(
    pre_packed: &[Vec<u8>],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> (Vec<Vec<u8>>, usize) {
    let mut frames = Vec::with_capacity(pre_packed.len());
    let mut max_len = 0usize;

    for payload in pre_packed {
        let udp_len = (8 + payload.len()) as u16;
        let ip_total_len = (IP4_HDR_LEN as u16) + udp_len;
        let raw_len = 14 + ip_total_len as usize;
        let mut frame = vec![0u8; raw_len];

        write_eth(&mut frame, src_mac, dst_mac, ETH_TYPE_IPV4);

        // IPv4 header
        frame[14] = 0x45; // Version=4, IHL=5
        frame[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
        frame[22] = 64; // TTL
        frame[23] = IP_PROTO_UDP;
        frame[30..34].copy_from_slice(&dst_ip.octets());

        // UDP header
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame[38..40].copy_from_slice(&udp_len.to_be_bytes());

        // Payload
        frame[42..42 + payload.len()].copy_from_slice(payload);
        pad_to_eth_min(&mut frame);

        max_len = max_len.max(frame.len());
        frames.push(frame);
    }

    (frames, max_len)
}

/// Copies `template` into `dst`, patches IPv4 source IP, UDP source port,
/// and recomputes the IPv4 header checksum. Returns the frame length.
#[inline]
pub fn patch_fake_frame4(dst: &mut [u8], template: &[u8], src_ip: [u8; 4], src_port: u16) -> usize {
    let n = template.len();
    let out = &mut dst[..n];
    out.copy_from_slice(template);

    out[IP4_SRC_OFF..IP4_SRC_OFF + 4].copy_from_slice(&src_ip);
    out[UDP4_SRC_PORT_OFF..UDP4_SRC_PORT_OFF + 2].copy_from_slice(&src_port.to_be_bytes());
    out[IP4_CHECKSUM_OFF] = 0;
    out[IP4_CHECKSUM_OFF + 1] = 0;
    let csum = ip_checksum(&out[IP4_HDR_START..IP4_HDR_START + IP4_HDR_LEN]);
    out[IP4_CHECKSUM_OFF..IP4_CHECKSUM_OFF + 2].copy_from_slice(&csum.to_be_bytes());
    n
}

/// Pre-builds Ethernet+IPv6+UDP frame templates (srcIP/srcPort/checksum zeroed).
pub fn build_fake_frames6(
    pre_packed: &[Vec<u8>],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> (Vec<Vec<u8>>, usize) {
    let mut frames = Vec::with_capacity(pre_packed.len());
    let mut max_len = 0usize;

    for payload in pre_packed {
        let udp_len = (8 + payload.len()) as u16;
        let raw_len = L6_START + udp_len as usize;
        let mut frame = vec![0u8; raw_len];

        write_eth(&mut frame, src_mac, dst_mac, ETH_TYPE_IPV6);

        // IPv6 header
        frame[14] = 0x60; // Version=6
        frame[18..20].copy_from_slice(&udp_len.to_be_bytes());
        frame[20] = IP_PROTO_UDP;
        frame[21] = 64; // Hop Limit
        frame[38..54].copy_from_slice(&dst_ip.octets());

        // UDP header
        frame[56..58].copy_from_slice(&dst_port.to_be_bytes());
        frame[58..60].copy_from_slice(&udp_len.to_be_bytes());

        // Payload
        frame[62..62 + payload.len()].copy_from_slice(payload);
        pad_to_eth_min(&mut frame);

        max_len = max_len.max(frame.len());
        frames.push(frame);
    }

    (frames, max_len)
}

/// Precomputes the constant portion of the IPv6 UDP checksum for each template
/// (dstIP + segment length + next header + UDP header/payload with srcIP/srcPort/csum zeroed).
pub fn fake_frame6_base_sums(frames: &[Vec<u8>], dst_ip: Ipv6Addr) -> Vec<u32> {
    let d = dst_ip.octets();
    let mut dst_sum = 0u32;
    for chunk in d.chunks_exact(2) {
        dst_sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }

    frames
        .iter()
        .map(|frame| {
            let seg_len =
                u16::from_be_bytes([frame[IP6_PAYLOAD_LEN_OFF], frame[IP6_PAYLOAD_LEN_OFF + 1]])
                    as usize;
            let seg = &frame[L6_START..L6_START + seg_len];
            let mut sum = dst_sum + (seg_len as u32) + u32::from(IP_PROTO_UDP);
            sum += sum_bytes_16(seg);
            fold_sum(sum)
        })
        .collect()
}

/// O(1) incremental IPv6 UDP frame patch using precomputed `base_sum`.
/// Produces bytes identical to `patch_fake_frame6`.
#[inline]
pub fn patch_fake_frame6_fast(
    dst: &mut [u8],
    template: &[u8],
    base_sum: u32,
    src_ip: [u8; 16],
    src_port: u16,
) -> usize {
    let n = template.len();
    let out = &mut dst[..n];
    out.copy_from_slice(template);

    out[IP6_SRC_OFF..IP6_SRC_OFF + 16].copy_from_slice(&src_ip);
    out[UDP6_SRC_PORT_OFF..UDP6_SRC_PORT_OFF + 2].copy_from_slice(&src_port.to_be_bytes());

    let mut sum = base_sum;
    sum += u32::from(u16::from_be_bytes([src_ip[0], src_ip[1]]));
    sum += u32::from(u16::from_be_bytes([src_ip[2], src_ip[3]]));
    sum += u32::from(u16::from_be_bytes([src_ip[4], src_ip[5]]));
    sum += u32::from(u16::from_be_bytes([src_ip[6], src_ip[7]]));
    sum += u32::from(u16::from_be_bytes([src_ip[8], src_ip[9]]));
    sum += u32::from(u16::from_be_bytes([src_ip[10], src_ip[11]]));
    sum += u32::from(u16::from_be_bytes([src_ip[12], src_ip[13]]));
    sum += u32::from(u16::from_be_bytes([src_ip[14], src_ip[15]]));
    sum += u32::from(src_port);
    let mut csum = !(fold_sum(sum) as u16);
    if csum == 0 {
        csum = 0xFFFF;
    }
    out[UDP6_CHECKSUM_OFF..UDP6_CHECKSUM_OFF + 2].copy_from_slice(&csum.to_be_bytes());
    n
}

/// Full IPv6 UDP frame patch (used as reference and verified against `patch_fake_frame6_fast`).
pub fn patch_fake_frame6(
    dst: &mut [u8],
    template: &[u8],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
) -> usize {
    let n = template.len();
    let out = &mut dst[..n];
    out.copy_from_slice(template);

    out[IP6_SRC_OFF..IP6_SRC_OFF + 16].copy_from_slice(&src_ip);
    out[UDP6_SRC_PORT_OFF..UDP6_SRC_PORT_OFF + 2].copy_from_slice(&src_port.to_be_bytes());

    let seg_len =
        u16::from_be_bytes([out[IP6_PAYLOAD_LEN_OFF], out[IP6_PAYLOAD_LEN_OFF + 1]]) as usize;
    out[UDP6_CHECKSUM_OFF] = 0;
    out[UDP6_CHECKSUM_OFF + 1] = 0;
    let mut csum = checksum6(
        src_ip,
        dst_ip,
        IP_PROTO_UDP,
        &out[L6_START..L6_START + seg_len],
    );
    if csum == 0 {
        csum = 0xFFFF;
    }
    out[UDP6_CHECKSUM_OFF..UDP6_CHECKSUM_OFF + 2].copy_from_slice(&csum.to_be_bytes());
    n
}

/// Pre-builds IPv4 TCP control (SYN/ACK, padded to 60 bytes) and per-query data templates.
pub fn build_fake_tcp_frames4(
    payloads: &[Vec<u8>],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> (Vec<u8>, Vec<Vec<u8>>, usize) {
    let build = |flags: u8, payload: &[u8]| -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let ip_total_len = (IP4_HDR_LEN + tcp_len) as u16;
        let mut frame = vec![0u8; 14 + ip_total_len as usize];

        write_eth(&mut frame, src_mac, dst_mac, ETH_TYPE_IPV4);

        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
        frame[22] = 64;
        frame[23] = IP_PROTO_TCP;
        frame[30..34].copy_from_slice(&dst_ip.octets());

        // TCP header (20 bytes, no options)
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame[46] = 0x50; // Data offset = 5 (20 bytes)
        frame[47] = flags;
        frame[48..50].copy_from_slice(&65535u16.to_be_bytes());
        if !payload.is_empty() {
            frame[54..54 + payload.len()].copy_from_slice(payload);
        }
        pad_to_eth_min(&mut frame);
        frame
    };

    let control = build(TCP_FLAG_SYN, &[]);
    let mut max_len = control.len();
    let mut data_frames = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let f = build(TCP_FLAG_PSH | TCP_FLAG_ACK, payload);
        max_len = max_len.max(f.len());
        data_frames.push(f);
    }
    (control, data_frames, max_len)
}

/// Patches per-flow IPv4 TCP fields + IPv4 header checksum + pad-safe TCP checksum.
#[allow(clippy::too_many_arguments)]
pub fn patch_fake_tcp_frame4(
    dst: &mut [u8],
    template: &[u8],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> usize {
    let n = template.len();
    let out = &mut dst[..n];
    out.copy_from_slice(template);

    out[IP4_SRC_OFF..IP4_SRC_OFF + 4].copy_from_slice(&src_ip);
    out[TCP4_SRC_PORT_OFF..TCP4_SRC_PORT_OFF + 2].copy_from_slice(&src_port.to_be_bytes());
    out[TCP4_SEQ_OFF..TCP4_SEQ_OFF + 4].copy_from_slice(&seq.to_be_bytes());
    out[TCP4_ACK_OFF..TCP4_ACK_OFF + 4].copy_from_slice(&ack.to_be_bytes());
    out[TCP4_FLAGS_OFF] = flags;

    // IPv4 header checksum
    out[IP4_CHECKSUM_OFF] = 0;
    out[IP4_CHECKSUM_OFF + 1] = 0;
    let ip_csum = ip_checksum(&out[IP4_HDR_START..IP4_HDR_START + IP4_HDR_LEN]);
    out[IP4_CHECKSUM_OFF..IP4_CHECKSUM_OFF + 2].copy_from_slice(&ip_csum.to_be_bytes());

    // TCP checksum: segment length comes from IPv4 total-length (excludes Ethernet pad bytes!)
    let ip_total_len =
        u16::from_be_bytes([out[IP4_TOTAL_LEN_OFF], out[IP4_TOTAL_LEN_OFF + 1]]) as usize;
    let tcp_len = ip_total_len - IP4_HDR_LEN;
    out[TCP4_CHECKSUM_OFF] = 0;
    out[TCP4_CHECKSUM_OFF + 1] = 0;
    let tcp_csum = tcp_checksum4(
        src_ip,
        dst_ip,
        &out[TCP4_HDR_START..TCP4_HDR_START + tcp_len],
    );
    out[TCP4_CHECKSUM_OFF..TCP4_CHECKSUM_OFF + 2].copy_from_slice(&tcp_csum.to_be_bytes());
    n
}

/// Pre-builds IPv6 TCP control (SYN/ACK) and per-query data templates.
pub fn build_fake_tcp_frames6(
    payloads: &[Vec<u8>],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> (Vec<u8>, Vec<Vec<u8>>, usize) {
    let build = |flags: u8, payload: &[u8]| -> Vec<u8> {
        let tcp_len = (20 + payload.len()) as u16;
        let mut frame = vec![0u8; L6_START + tcp_len as usize];

        write_eth(&mut frame, src_mac, dst_mac, ETH_TYPE_IPV6);

        frame[14] = 0x60;
        frame[18..20].copy_from_slice(&tcp_len.to_be_bytes());
        frame[20] = IP_PROTO_TCP;
        frame[21] = 64;
        frame[38..54].copy_from_slice(&dst_ip.octets());

        // TCP header (starts at offset 54)
        frame[56..58].copy_from_slice(&dst_port.to_be_bytes());
        frame[66] = 0x50; // Data offset = 5 (20 bytes)
        frame[67] = flags;
        frame[68..70].copy_from_slice(&65535u16.to_be_bytes());
        if !payload.is_empty() {
            frame[74..74 + payload.len()].copy_from_slice(payload);
        }
        pad_to_eth_min(&mut frame);
        frame
    };

    let control = build(TCP_FLAG_SYN, &[]);
    let mut max_len = control.len();
    let mut data_frames = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let f = build(TCP_FLAG_PSH | TCP_FLAG_ACK, payload);
        max_len = max_len.max(f.len());
        data_frames.push(f);
    }
    (control, data_frames, max_len)
}

/// Patches per-flow IPv6 TCP fields and recomputes the mandatory IPv6 TCP checksum.
#[allow(clippy::too_many_arguments)]
pub fn patch_fake_tcp_frame6(
    dst: &mut [u8],
    template: &[u8],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> usize {
    let n = template.len();
    let out = &mut dst[..n];
    out.copy_from_slice(template);

    out[IP6_SRC_OFF..IP6_SRC_OFF + 16].copy_from_slice(&src_ip);
    out[TCP6_SRC_PORT_OFF..TCP6_SRC_PORT_OFF + 2].copy_from_slice(&src_port.to_be_bytes());
    out[TCP6_SEQ_OFF..TCP6_SEQ_OFF + 4].copy_from_slice(&seq.to_be_bytes());
    out[TCP6_ACK_OFF..TCP6_ACK_OFF + 4].copy_from_slice(&ack.to_be_bytes());
    out[TCP6_FLAGS_OFF] = flags;

    let seg_len =
        u16::from_be_bytes([out[IP6_PAYLOAD_LEN_OFF], out[IP6_PAYLOAD_LEN_OFF + 1]]) as usize;
    out[TCP6_CHECKSUM_OFF] = 0;
    out[TCP6_CHECKSUM_OFF + 1] = 0;
    let csum = checksum6(
        src_ip,
        dst_ip,
        IP_PROTO_TCP,
        &out[L6_START..L6_START + seg_len],
    );
    out[TCP6_CHECKSUM_OFF..TCP6_CHECKSUM_OFF + 2].copy_from_slice(&csum.to_be_bytes());
    n
}

#[inline]
fn sum_bytes_16(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    sum
}

#[inline]
fn fold_sum(mut sum: u32) -> u32 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// 16-bit one's-complement checksum (RFC 1071). Summing a header with a valid
/// checksum field included yields `0`.
#[inline]
pub fn ip_checksum(hdr: &[u8]) -> u16 {
    !(fold_sum(sum_bytes_16(hdr)) as u16)
}

/// IPv4 TCP checksum over pseudo-header + `seg` (with checksum field zeroed).
pub fn tcp_checksum4(src_ip: [u8; 4], dst_ip: [u8; 4], seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u32::from(u16::from_be_bytes([src_ip[0], src_ip[1]]));
    sum += u32::from(u16::from_be_bytes([src_ip[2], src_ip[3]]));
    sum += u32::from(u16::from_be_bytes([dst_ip[0], dst_ip[1]]));
    sum += u32::from(u16::from_be_bytes([dst_ip[2], dst_ip[3]]));
    sum += u32::from(IP_PROTO_TCP);
    sum += seg.len() as u32;
    sum += sum_bytes_16(seg);
    !(fold_sum(sum) as u16)
}

/// IPv6 upper-layer checksum (UDP, TCP, or ICMPv6) over pseudo-header + `seg`.
pub fn checksum6(src_ip: [u8; 16], dst_ip: [u8; 16], next_hdr: u8, seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in src_ip.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    for c in dst_ip.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    sum += seg.len() as u32;
    sum += u32::from(next_hdr);
    sum += sum_bytes_16(seg);
    !(fold_sum(sum) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_wire::{frame_tcp, pack_query};
    use crate::fake::sweep::{next_fake_ipv6, next_ipv6, sweep_start_ipv6};

    #[test]
    fn test_fake_udp4_frame_round_trip() {
        let payload = pack_query("example.com.", 1, 0x1234, false).unwrap();
        let src_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let dst_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let dst_ip = Ipv4Addr::new(192, 0, 2, 1);

        let (frames, max_len) =
            build_fake_frames4(std::slice::from_ref(&payload), src_mac, dst_mac, dst_ip, 53);
        assert_eq!(max_len, frames[0].len());

        let mut buf = vec![0u8; max_len];
        let n = patch_fake_frame4(&mut buf, &frames[0], [10, 1, 2, 3], 4321);
        let f = &buf[..n];

        assert_eq!(&f[0..6], &dst_mac);
        assert_eq!(&f[6..12], &src_mac);
        assert_eq!(u16::from_be_bytes([f[12], f[13]]), ETH_TYPE_IPV4);
        assert_eq!(&f[IP4_SRC_OFF..IP4_SRC_OFF + 4], &[10, 1, 2, 3]);
        assert_eq!(&f[30..34], &[192, 0, 2, 1]);
        assert_eq!(f[23], IP_PROTO_UDP);
        assert_eq!(
            ip_checksum(&f[IP4_HDR_START..IP4_HDR_START + IP4_HDR_LEN]),
            0
        );
        assert_eq!(u16::from_be_bytes([f[34], f[35]]), 4321);
        assert_eq!(u16::from_be_bytes([f[36], f[37]]), 53);
        assert_eq!(u16::from_be_bytes([f[40], f[41]]), 0); // UDP csum disabled on IPv4
        assert_eq!(&f[42..42 + payload.len()], payload.as_slice());
    }

    #[test]
    fn test_fake_tcp4_frame_round_trip_and_padding() {
        let q = pack_query("example.com.", 1, 0x2222, false).unwrap();
        let payload = frame_tcp(&q);
        let src_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let dst_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let dst_ip = Ipv4Addr::new(192, 0, 2, 1);

        let (control, data_frames, max_len) =
            build_fake_tcp_frames4(std::slice::from_ref(&payload), src_mac, dst_mac, dst_ip, 53);
        assert_eq!(control.len(), MIN_ETH_FRAME_LEN); // padded to 60 bytes!

        let src_ip = [10, 1, 2, 3];
        let isn = 0x1122_3344u32;
        let ack = isn ^ 0x5a5a_5a5a;

        let cases = [
            (&control, isn, 0u32, TCP_FLAG_SYN, None),
            (&control, isn + 1, ack, TCP_FLAG_ACK, None),
            (
                &data_frames[0],
                isn + 1,
                ack,
                TCP_FLAG_PSH | TCP_FLAG_ACK,
                Some(payload.as_slice()),
            ),
        ];

        let mut buf = vec![0u8; max_len];
        for (tmpl, seq, ack_n, flags, expected_payload) in cases {
            let n = patch_fake_tcp_frame4(
                &mut buf,
                tmpl,
                src_ip,
                dst_ip.octets(),
                4321,
                seq,
                ack_n,
                flags,
            );
            let f = &buf[..n];
            assert_eq!(
                ip_checksum(&f[IP4_HDR_START..IP4_HDR_START + IP4_HDR_LEN]),
                0
            );
            let ip_total = u16::from_be_bytes([f[16], f[17]]) as usize;
            let tcp_len = ip_total - IP4_HDR_LEN;
            assert_eq!(
                tcp_checksum4(
                    src_ip,
                    dst_ip.octets(),
                    &f[TCP4_HDR_START..TCP4_HDR_START + tcp_len]
                ),
                0
            );
            assert_eq!(f[TCP4_FLAGS_OFF], flags);
            if let Some(p) = expected_payload {
                assert_eq!(&f[54..54 + p.len()], p);
            }
        }
    }

    #[test]
    fn test_fake_udp6_and_fast_patch_matches_full() {
        let domains = ["a.example.", "ab.example.", "sub.domain.example.com."];
        let payloads: Vec<Vec<u8>> = domains
            .iter()
            .enumerate()
            .map(|(i, d)| pack_query(d, 28, i as u16 + 1, false).unwrap())
            .collect();
        let src_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let dst_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let dst_ip: Ipv6Addr = "2001:db8::53".parse().unwrap();

        let (frames, max_len) = build_fake_frames6(&payloads, src_mac, dst_mac, dst_ip, 53);
        let base_sums = fake_frame6_base_sums(&frames, dst_ip);

        let mut buf_fast = vec![0u8; max_len];
        let mut buf_full = vec![0u8; max_len];
        let mut sip = sweep_start_ipv6("", 0).unwrap();

        for i in 0..200usize {
            next_ipv6(&mut sip);
            let idx = i % frames.len();
            let sport = (3000 + i) as u16;
            let n1 =
                patch_fake_frame6_fast(&mut buf_fast, &frames[idx], base_sums[idx], sip, sport);
            let n2 = patch_fake_frame6(&mut buf_full, &frames[idx], sip, dst_ip.octets(), sport);
            assert_eq!(n1, n2);
            assert_eq!(&buf_fast[..n1], &buf_full[..n2]);

            // Mandatory non-zero valid checksum on IPv6 UDP
            let csum =
                u16::from_be_bytes([buf_fast[UDP6_CHECKSUM_OFF], buf_fast[UDP6_CHECKSUM_OFF + 1]]);
            assert_ne!(csum, 0);
            let seg_len = u16::from_be_bytes([buf_fast[18], buf_fast[19]]) as usize;
            assert_eq!(
                checksum6(
                    sip,
                    dst_ip.octets(),
                    IP_PROTO_UDP,
                    &buf_fast[L6_START..L6_START + seg_len]
                ),
                0
            );
        }
    }

    #[test]
    fn test_fake_tcp6_frame_round_trip() {
        let q = pack_query("example.com.", 28, 0x3333, false).unwrap();
        let payload = frame_tcp(&q);
        let src_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let dst_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let dst_ip: Ipv6Addr = "2001:db8::53".parse().unwrap();

        let (control, data_frames, max_len) =
            build_fake_tcp_frames6(std::slice::from_ref(&payload), src_mac, dst_mac, dst_ip, 53);
        let base: Ipv6Addr = "2001:db8::".parse().unwrap();
        let src_ip = next_fake_ipv6(base.octets(), 0, 1);

        let mut buf = vec![0u8; max_len];
        for (tmpl, flags) in [
            (&control, TCP_FLAG_SYN),
            (&control, TCP_FLAG_ACK),
            (&data_frames[0], TCP_FLAG_PSH | TCP_FLAG_ACK),
        ] {
            let n = patch_fake_tcp_frame6(
                &mut buf,
                tmpl,
                src_ip,
                dst_ip.octets(),
                4321,
                0x1122_3344,
                0x4b78_691e,
                flags,
            );
            let f = &buf[..n];
            let seg_len = u16::from_be_bytes([f[18], f[19]]) as usize;
            assert_eq!(
                checksum6(
                    src_ip,
                    dst_ip.octets(),
                    IP_PROTO_TCP,
                    &f[L6_START..L6_START + seg_len]
                ),
                0
            );
        }
    }
}
