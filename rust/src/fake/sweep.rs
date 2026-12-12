use std::net::{IpAddr, Ipv4Addr};

/// Matches `radius-bomb` / Go `sweepResetCount` (15,000,000-packet cycle).
/// For IPv4, `15_000_000 < 254 * 255 * 254` (16.45M), so each worker stays
/// inside its own `/8` block without overflowing into the next worker.
pub const SWEEP_RESET_COUNT: u64 = 15_000_000;

/// Tail widths cycled by `fill_next_fake_ipv6` so `::` zero-run lengths vary.
const FAKE_V6_TAIL_GROUPS: [usize; 3] = [1, 2, 3];

/// Parses `s` strictly as an IPv6 literal (rejecting IPv4 literals).
pub fn parse_fake_ipv6(s: &str) -> Option<[u8; 16]> {
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => Some(v6.octets()),
        IpAddr::V4(_) => None,
    }
}

/// Returns `fake_ip` with byte 2 offset by `worker_id` mod 255 (never 255),
/// matching Go's `startingFakeIP`.
pub fn starting_fake_ip(fake_ip: &str, worker_id: usize) -> Option<[u8; 4]> {
    let v4: Ipv4Addr = fake_ip.parse().ok()?;
    let mut ip = v4.octets();
    ip[2] = ((usize::from(ip[2]) + worker_id) % 255) as u8;
    Some(ip)
}

/// Per-worker starting IPv4 for `-rfipv4`.
/// Empty `fake_ip` maps worker 0..125 -> 1.0.0.0..126.0.0.0, skipping 127.0.0.0/8.
pub fn sweep_start_ipv4(fake_ip: &str, worker_id: usize) -> Option<[u8; 4]> {
    if fake_ip.is_empty() {
        let mut slot = worker_id % 222;
        if slot >= 126 {
            slot += 1; // skip 127.0.0.0/8 loopback
        }
        return Some([(slot + 1) as u8, 0, 0, 0]);
    }
    let v4: Ipv4Addr = fake_ip.parse().ok()?;
    let mut ip = v4.octets();
    if ip[1] == 0 && ip[2] == 0 && ip[3] == 0 {
        ip[1] = ((usize::from(ip[1]) + worker_id) % 255) as u8;
    } else {
        ip[2] = ((usize::from(ip[2]) + worker_id) % 255) as u8;
    }
    Some(ip)
}

/// Per-worker starting IPv6 for `-rfipv6`.
/// Empty `fake_ip` yields `2001:454e:c010:<worker_id+1>::0`; custom prefix
/// offsets group 3 (bytes 6..8) by `worker_id`.
pub fn sweep_start_ipv6(fake_ip: &str, worker_id: usize) -> Option<[u8; 16]> {
    if fake_ip.is_empty() {
        let instance_no = (worker_id + 1) as u16;
        let [hi, lo] = instance_no.to_be_bytes();
        return Some([
            0x20, 0x01, 0x45, 0x4e, 0xc0, 0x10, hi, lo, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
    }
    let mut ip = parse_fake_ipv6(fake_ip)?;
    let g3 = u16::from_be_bytes([ip[6], ip[7]]).wrapping_add(worker_id as u16);
    ip[6..8].copy_from_slice(&g3.to_be_bytes());
    Some(ip)
}

/// Advances a 4-byte IPv4 address in place, skipping `.0` host and `.255` octets.
/// Matches `radius-bomb` and Go `nextIPv4` identically.
#[inline]
pub fn next_ipv4(ip: &mut [u8; 4]) {
    loop {
        for b in ip.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        if ip[0] == 0 || ip[0] == 255 || ip[1] == 255 || ip[2] == 255 || ip[3] == 255 || ip[3] == 0
        {
            continue;
        }
        break;
    }
}

/// Increments the lower 64-bit host portion (bytes 8..16) of a 16-byte IPv6 address
/// in place without touching the upper 64-bit prefix. Matches Go `nextIPv6`.
#[inline]
pub fn next_ipv6(ip: &mut [u8; 16]) {
    for b in ip[8..16].iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// Writes a deterministic `::`-compressible IPv6 source into `dst` without heap
/// allocation, matching Go's `fillNextFakeIPv6` bit-for-bit.
#[inline]
pub fn fill_next_fake_ipv6(dst: &mut [u8; 16], base: [u8; 16], worker_id: usize, curr: u64) {
    *dst = base;

    let mut last_nz: isize = -1;
    for g in 0..8usize {
        if dst[2 * g] != 0 || dst[2 * g + 1] != 0 {
            last_nz = g as isize;
        }
    }
    let zero_start = ((last_nz + 1) as usize) * 2;
    dst[zero_start..16].fill(0);

    let mut tail = FAKE_V6_TAIL_GROUPS[(curr as usize) % FAKE_V6_TAIL_GROUPS.len()];
    let max_tail_signed = 8 - (last_nz + 1) - 1;
    let max_tail = max_tail_signed.max(1) as usize;
    if tail > max_tail {
        tail = max_tail;
    }

    let mut v: u64 =
        ((worker_id as u64) << 40) ^ u64::from(curr as u32).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let start = 8 - tail;
    for g in start..8 {
        dst[2 * g..2 * g + 2].copy_from_slice(&(v as u16).to_be_bytes());
        v >>= 11;
    }
    if dst[2 * start] == 0 && dst[2 * start + 1] == 0 {
        dst[2 * start + 1] = 1;
    }
}

/// Convenience allocating wrapper for tests (mirrors Go's `nextFakeIPv6`).
#[cfg(test)]
pub fn next_fake_ipv6(base: [u8; 16], worker_id: usize, curr: u64) -> [u8; 16] {
    let mut dst = [0u8; 16];
    fill_next_fake_ipv6(&mut dst, base, worker_id, curr);
    dst
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::Ipv6Addr;

    fn max_zero_group_run(ip: [u8; 16]) -> usize {
        let mut best = 0;
        let mut cur = 0;
        for g in 0..8 {
            if ip[2 * g] == 0 && ip[2 * g + 1] == 0 {
                cur += 1;
                best = best.max(cur);
            } else {
                cur = 0;
            }
        }
        best
    }

    #[test]
    fn test_next_ipv4_skips_reserved_octets() {
        let mut ip = sweep_start_ipv4("", 0).unwrap();
        assert_eq!(ip, [1, 0, 0, 0]);
        next_ipv4(&mut ip);
        assert_eq!(ip, [1, 0, 0, 1]);

        ip = [1, 0, 0, 254];
        next_ipv4(&mut ip);
        assert_eq!(ip, [1, 0, 1, 1]);

        ip = [1, 0, 254, 254];
        next_ipv4(&mut ip);
        assert_eq!(ip, [1, 1, 0, 1]);

        ip = [1, 254, 254, 254];
        next_ipv4(&mut ip);
        assert_eq!(ip, [2, 0, 0, 1]);

        ip = sweep_start_ipv4("", 2).unwrap();
        for _ in 0..100_000 {
            next_ipv4(&mut ip);
            assert!(
                ip[0] != 0
                    && ip[0] != 255
                    && ip[1] != 255
                    && ip[2] != 255
                    && ip[3] != 0
                    && ip[3] != 255
            );
        }
    }

    #[test]
    fn test_sweep_start_ipv4_and_starting_fake_ip() {
        assert_eq!(sweep_start_ipv4("", 0), Some([1, 0, 0, 0]));
        assert_eq!(sweep_start_ipv4("", 1), Some([2, 0, 0, 0]));
        assert_eq!(sweep_start_ipv4("", 126), Some([128, 0, 0, 0]));
        assert_eq!(sweep_start_ipv4("10.0.0.0", 3), Some([10, 3, 0, 0]));
        assert_eq!(sweep_start_ipv4("192.168.0.0", 2), Some([192, 168, 2, 0]));

        assert_eq!(starting_fake_ip("10.1.0.1", 0), Some([10, 1, 0, 1]));
        assert_eq!(starting_fake_ip("10.1.0.1", 1), Some([10, 1, 1, 1]));
        assert_eq!(starting_fake_ip("10.1.254.1", 1), Some([10, 1, 0, 1]));
    }

    #[test]
    fn test_next_ipv6_and_sweep_start() {
        let mut ip = sweep_start_ipv6("", 0).unwrap();
        assert_eq!(
            Ipv6Addr::from(ip),
            "2001:454e:c010:1::0".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            Ipv6Addr::from(sweep_start_ipv6("", 9).unwrap()),
            "2001:454e:c010:a::0".parse::<Ipv6Addr>().unwrap()
        );

        next_ipv6(&mut ip);
        assert_eq!(
            Ipv6Addr::from(ip),
            "2001:454e:c010:1::1".parse::<Ipv6Addr>().unwrap()
        );

        ip = "2001:454e:c010:1::ff".parse::<Ipv6Addr>().unwrap().octets();
        next_ipv6(&mut ip);
        assert_eq!(
            Ipv6Addr::from(ip),
            "2001:454e:c010:1::100".parse::<Ipv6Addr>().unwrap()
        );

        ip = "2001:454e:c010:1:ffff:ffff:ffff:ffff"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets();
        next_ipv6(&mut ip);
        assert_eq!(
            Ipv6Addr::from(ip),
            "2001:454e:c010:1::".parse::<Ipv6Addr>().unwrap()
        );

        let mut c2 = sweep_start_ipv6("2001:db8::", 2).unwrap();
        assert_eq!(
            Ipv6Addr::from(c2),
            "2001:db8:0:2::".parse::<Ipv6Addr>().unwrap()
        );
        for _ in 0..500 {
            next_ipv6(&mut c2);
        }
        assert_eq!(u16::from_be_bytes([c2[6], c2[7]]), 2);
        assert_eq!(u16::from_be_bytes([c2[14], c2[15]]), 500);
    }

    #[test]
    fn test_next_fake_ipv6_compressible() {
        let base = parse_fake_ipv6("2001:db8::").unwrap();
        let mut runs = HashSet::new();
        for curr in 0..300u64 {
            let ip = next_fake_ipv6(base, 0, curr);
            assert_eq!(u16::from_be_bytes([ip[0], ip[1]]), 0x2001);
            assert_eq!(u16::from_be_bytes([ip[2], ip[3]]), 0x0db8);
            let run = max_zero_group_run(ip);
            assert!(
                run >= 2,
                "curr {curr}: {} has no :: run",
                Ipv6Addr::from(ip)
            );
            runs.insert(run);
            assert_ne!(ip, [0u8; 16]);
            assert_eq!(next_fake_ipv6(base, 0, curr), ip);
        }
        assert!(runs.len() >= 2);
    }
}
