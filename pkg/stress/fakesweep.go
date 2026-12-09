package stress

import (
	"encoding/binary"
	"net"
)

// This file holds the sequential spoofed-source sweep generators used by the
// fake UDP path (-m dns -finet) when -rfipv4 / -rfipv6 are set (or -fip IPv4
// rotation), modeled directly on radius-bomb's nextIPv4 / nextIPv6:
//   - -rfipv4: each worker starts at <worker+1>.0.0.0 (or -fip when provided)
//     and advances in place via nextIPv4 (skipping .0 host and .255 octets),
//     wrapping every sweepResetCount (15,000,000) packets — well under a /8's
//     16.45M valid addresses so workers stay in disjoint /8s with zero allocs.
//   - -rfipv6: each worker starts at 2001:454e:c010:<worker+1>::0 (or -fip
//     prefix with group 3 offset by workerID when provided) and increments the
//     lower 64-bit host portion in place via nextIPv6, wrapping every
//     sweepResetCount packets with zero allocs.
//
// Standalone -fip <IPv6> (without -rfipv6) still uses nextFakeIPv6 in fakev6.go
// to produce ::-compressible addresses for mirror-feed reassembler testing.

// sweepResetCount matches radius-bomb's 15,000,000-packet sweep cycle. For IPv4,
// 15,000,000 < 254*255*254 (16,451,580), so a worker starting at <w>.0.0.0 never
// overflows into <w+1>.0.0.0 before wrapping back.
const sweepResetCount = 15_000_000

// startingFakeIP returns FakeIP with byte 2 advanced by workerID so each fake
// worker rotates through a different /24 slice of the source-IP space. Wraps
// within 0..254 to avoid 255 (which nextIPv4 skips).
func startingFakeIP(fakeIP string, workerID int) net.IP {
	v4 := net.ParseIP(fakeIP).To4()
	if v4 == nil {
		return nil
	}
	ip := make(net.IP, 4)
	copy(ip, v4)
	ip[2] = byte((int(ip[2]) + workerID) % 255)
	return ip
}

// sweepStartIPv4 returns the per-worker starting IPv4 address for -rfipv4.
// When fakeIP is empty, workerID 0..125 start at 1.0.0.0..126.0.0.0 (matching
// radius-bomb's "<instanceNo>.0.0.0"), and higher workerIDs skip loopback (127)
// and multicast/reserved (224..255). When fakeIP is set, it uses that IPv4 as
// the starting base and offsets byte 1 (for /8 bases like 10.0.0.0) or byte 2
// by workerID so workers don't collide.
func sweepStartIPv4(fakeIP string, workerID int) net.IP {
	if fakeIP == "" {
		// 222 unicast /8 blocks: 1..126 (126 blocks) and 128..223 (96 blocks).
		slot := workerID % 222
		if slot < 0 {
			slot += 222
		}
		if slot >= 126 {
			slot++ // skip 127.0.0.0/8 loopback
		}
		return net.IP{byte(slot + 1), 0, 0, 0}
	}

	v4 := net.ParseIP(fakeIP).To4()
	if v4 == nil {
		return nil
	}
	ip := make(net.IP, 4)
	copy(ip, v4)
	if ip[1] == 0 && ip[2] == 0 && ip[3] == 0 {
		ip[1] = byte((int(ip[1]) + workerID) % 255)
	} else {
		ip[2] = byte((int(ip[2]) + workerID) % 255)
	}
	return ip
}

// sweepStartIPv6 returns the per-worker starting IPv6 address for -rfipv6.
// When fakeIP is empty, workerID maps to 2001:454e:c010:<workerID+1>::0,
// matching radius-bomb. When fakeIP is set, it preserves the user's IPv6 prefix
// and offsets group 3 (bytes 6..7, the /64 subnet ID) by workerID so each
// worker sweeps its own /64.
func sweepStartIPv6(fakeIP string, workerID int) net.IP {
	if fakeIP == "" {
		instanceNo := uint16(workerID + 1)
		return net.IP{
			0x20, 0x01, 0x45, 0x4e, 0xc0, 0x10,
			byte(instanceNo >> 8), byte(instanceNo),
			0, 0, 0, 0, 0, 0, 0, 0,
		}
	}

	base, ok := parseFakeIPv6(fakeIP)
	if !ok {
		return nil
	}
	ip := make(net.IP, 16)
	copy(ip, base)
	g3 := binary.BigEndian.Uint16(ip[6:8]) + uint16(workerID)
	binary.BigEndian.PutUint16(ip[6:8], g3)
	return ip
}

// nextIPv4 advances a 4-byte IPv4 address in place to the next address,
// skipping network (.0), broadcast (.255), and .255 middle octets so generated
// traffic stays routable. Matches radius-bomb's nextIPv4.
func nextIPv4(ip net.IP) {
	for {
		for i := len(ip) - 1; i >= 0; i-- {
			ip[i]++
			if ip[i] != 0 {
				break
			}
		}
		if ip[0] == 0 || ip[0] == 255 || ip[1] == 255 || ip[2] == 255 || ip[3] == 255 || ip[3] == 0 {
			continue
		}
		break
	}
}

// nextIPv6 increments the host portion (lower 64 bits, bytes 8..15) of a
// 16-byte IPv6 address in place. Matches radius-bomb's nextIPv6.
func nextIPv6(ip net.IP) {
	for i := len(ip) - 1; i >= 8; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}
