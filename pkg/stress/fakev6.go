package stress

import (
	"encoding/binary"
	"net"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// This file holds the IPv6 counterparts of the IPv4 fake-source paths: the
// spoofed-source generator, the UDP frame build/patch (fake UDP, -finet in
// -m dns) and the TCP frame build/patch (-m tcpfake). Selection is by address
// family — the callers switch to these when -fip parses as an IPv6 literal.
//
// Two things differ from IPv4 and are the reason this can't just reuse the v4
// helpers:
//   - IPv6 has no header checksum, but the L4 (UDP/TCP) checksum is MANDATORY —
//     a 0 UDP checksum is legal on IPv4 ("not computed") but illegal on IPv6, so
//     both are recomputed per packet over the IPv6 pseudo-header (checksum6).
//   - The generator biases the source toward ::-compressible addresses so a
//     downstream reassembler's zero-group expansion actually runs (see
//     nextFakeIPv6); a fully random 128-bit source almost never compresses.

// Fixed byte offsets within a fake IPv6 frame: Ethernet(14) + IPv6 header(40,
// fixed, no options). L4 (UDP or TCP) starts at l6Start. IPv6 has no header
// checksum, so there is no v6 analogue of ipChecksumOff.
const (
	ip6HdrStart      = 14 // start of the IPv6 header
	ip6PayloadLenOff = 18 // IPv6 payload length (2 bytes) = L4 segment length (no ext headers)
	ip6SrcOff        = 22 // IPv6 source address (16 bytes)
	ip6HdrLen        = 40
	l6Start          = 54 // start of the L4 header (Ethernet + IPv6)

	// UDP over IPv6
	udp6SrcPortOff  = 54 // l6Start + 0
	udp6ChecksumOff = 60 // l6Start + 6

	// TCP over IPv6
	tcp6SrcPortOff  = 54 // l6Start + 0
	tcp6SeqOff      = 58 // l6Start + 4
	tcp6AckOff      = 62 // l6Start + 8
	tcp6FlagsOff    = 67 // l6Start + 13 (low byte of the data-offset/flags word)
	tcp6ChecksumOff = 70 // l6Start + 16
)

// parseFakeIPv6 reports whether s is a real IPv6 literal (not an IPv4 or
// IPv4-mapped address), returning its 16-byte form when so. The fake paths use
// this on -fip to pick the IPv6 code path.
func parseFakeIPv6(s string) (net.IP, bool) {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() != nil {
		return nil, false
	}
	return ip.To16(), true
}

// fakeV6TailGroups cycles how many trailing 16-bit groups carry the rotating
// per-query value. The groups between the -fip prefix and this tail stay zero,
// so every generated source collapses to a "::" run whose length varies with the
// tail width — feeding a downstream reassembler several different zero-run counts
// to expand, which is the point of the compressible generator.
var fakeV6TailGroups = [...]int{1, 2, 3}

// nextFakeIPv6 builds a fresh spoofed IPv6 source from base (the -fip prefix) and
// a per-query counter. It keeps base's leading non-zero groups as the network
// prefix, zeroes the region after them (the compressible zone), then writes a
// rotating value into the last few groups. The zero groups between the prefix and
// the tail render as "::", and the tail width cycles so the run length varies.
// Deterministic (no RNG) like the IPv4 rotation, so runs are reproducible; the
// per-worker term keeps two workers at the same counter from colliding.
//
// Best variety comes from a /64-ish prefix such as -fip 2001:db8:: — a prefix
// that already fills the low groups leaves little room for a zero run.
func nextFakeIPv6(base net.IP, workerID, curr int) net.IP {
	return fillNextFakeIPv6(make(net.IP, 16), base, workerID, curr)
}

// fillNextFakeIPv6 writes a ::-compressible IPv6 source into dst (len >= 16)
// without heap allocation.
func fillNextFakeIPv6(dst, base net.IP, workerID, curr int) net.IP {
	ip := dst[:16]
	copy(ip, base.To16())

	// Last non-zero 16-bit group of the prefix (-1 if base is all zero, e.g. "::").
	lastNZ := -1
	for g := range 8 {
		if ip[2*g] != 0 || ip[2*g+1] != 0 {
			lastNZ = g
		}
	}
	// Clear the compressible zone (everything after the prefix).
	for b := (lastNZ + 1) * 2; b < 16; b++ {
		ip[b] = 0
	}

	// Tail width, clamped so at least one zero group remains between the prefix
	// and the tail (so the address always has a "::" run to expand).
	tail := fakeV6TailGroups[curr%len(fakeV6TailGroups)]
	if maxTail := 8 - (lastNZ + 1) - 1; tail > maxTail {
		if maxTail < 1 {
			maxTail = 1 // no room (a very long prefix): still vary the last group
		}
		tail = maxTail
	}

	// Rotating value spread across the tail groups.
	v := uint64(workerID)<<40 ^ uint64(uint32(curr))*0x9E3779B97F4A7C15
	start := 8 - tail
	for g := start; g < 8; g++ {
		binary.BigEndian.PutUint16(ip[2*g:], uint16(v))
		v >>= 11 // odd shift so adjacent groups differ
	}
	// Guarantee the boundary group is non-zero so it doesn't merge into the zero
	// run and change the "::" length unpredictably.
	if ip[2*start] == 0 && ip[2*start+1] == 0 {
		ip[2*start+1] = 1
	}
	return ip
}

// buildFakeFrames6 is the IPv6 analogue of buildFakeFrames: one complete
// Ethernet/IPv6/UDP frame per query, with the source address, source port and UDP
// checksum left to be patched per packet (patchFakeFrame6). Unlike the IPv4 path,
// the UDP checksum can't stay 0 (illegal on IPv6), so it's recomputed per packet
// rather than left blank. Returns the frames and the longest frame length.
func buildFakeFrames6(prePacked [][]byte, srcMAC, dstMAC net.HardwareAddr, dstIP net.IP, dstPort int) (frames [][]byte, maxLen int, err error) {
	opts := gopacket.SerializeOptions{FixLengths: true} // ComputeChecksums off: patched per packet
	dst16 := dstIP.To16()
	frames = make([][]byte, len(prePacked))
	for i, payload := range prePacked {
		eth := layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6}
		// SrcIP is a 16-byte zero placeholder (patched per packet); gopacket rejects
		// a nil address during serialization.
		ip := layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: make(net.IP, 16), DstIP: dst16}
		udp := layers.UDP{DstPort: layers.UDPPort(dstPort)}

		buf := gopacket.NewSerializeBuffer()
		if err = gopacket.SerializeLayers(buf, opts, &eth, &ip, &udp, gopacket.Payload(payload)); err != nil {
			return nil, 0, err
		}
		frames[i] = append([]byte(nil), buf.Bytes()...)
		if len(frames[i]) > maxLen {
			maxLen = len(frames[i])
		}
	}
	return frames, maxLen, nil
}

// fakeFrame6BaseSums precomputes the constant portion of the IPv6 UDP checksum
// for each prebuilt template (dstIP + segment length + next header + UDP header
// and DNS payload, where srcIP, srcPort, and checksum are all zero in template).
// Per-packet patching then only adds the 8 words of srcIP and 1 word of srcPort.
func fakeFrame6BaseSums(frames [][]byte, dstIP net.IP) []uint32 {
	d := dstIP.To16()
	var dstSum uint32
	for i := 0; i < 16; i += 2 {
		dstSum += uint32(d[i])<<8 | uint32(d[i+1])
	}

	sums := make([]uint32, len(frames))
	for i, frame := range frames {
		segLen := int(binary.BigEndian.Uint16(frame[ip6PayloadLenOff:]))
		seg := frame[l6Start : l6Start+segLen]
		sum := dstSum + uint32(segLen) + uint32(layers.IPProtocolUDP)
		for j := 0; j+1 < len(seg); j += 2 {
			sum += uint32(seg[j])<<8 | uint32(seg[j+1])
		}
		if len(seg)%2 == 1 {
			sum += uint32(seg[len(seg)-1]) << 8
		}
		for sum>>16 != 0 {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		sums[i] = sum
	}
	return sums
}

// patchFakeFrame6Fast copies template into dst, patches srcIP and srcPort, and
// computes the IPv6 UDP checksum in O(1) time from baseSum (produced by
// fakeFrame6BaseSums), yielding bytes identical to patchFakeFrame6.
func patchFakeFrame6Fast(dst, template []byte, baseSum uint32, srcIP net.IP, srcPort uint16) []byte {
	dst = dst[:len(template)]
	copy(dst, template)

	s := srcIP
	if len(s) != 16 {
		s = s.To16()
	}
	copy(dst[ip6SrcOff:ip6SrcOff+16], s)
	binary.BigEndian.PutUint16(dst[udp6SrcPortOff:], srcPort)

	sum := baseSum
	sum += uint32(s[0])<<8 | uint32(s[1])
	sum += uint32(s[2])<<8 | uint32(s[3])
	sum += uint32(s[4])<<8 | uint32(s[5])
	sum += uint32(s[6])<<8 | uint32(s[7])
	sum += uint32(s[8])<<8 | uint32(s[9])
	sum += uint32(s[10])<<8 | uint32(s[11])
	sum += uint32(s[12])<<8 | uint32(s[13])
	sum += uint32(s[14])<<8 | uint32(s[15])
	sum += uint32(srcPort)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xFFFF
	}
	binary.BigEndian.PutUint16(dst[udp6ChecksumOff:], csum)
	return dst
}

// patchFakeFrame6 copies template into dst and fills in the per-packet source IP,
// source port and UDP checksum, returning the ready-to-send frame. The UDP
// checksum is mandatory on IPv6: it's computed over the pseudo-header + UDP header
// + payload, and a computed 0 is transmitted as 0xFFFF (0 means "no checksum",
// which IPv6 forbids).
func patchFakeFrame6(dst, template []byte, srcIP, dstIP net.IP, srcPort uint16) []byte {
	dst = dst[:len(template)]
	copy(dst, template)

	copy(dst[ip6SrcOff:ip6SrcOff+16], srcIP.To16())
	binary.BigEndian.PutUint16(dst[udp6SrcPortOff:], srcPort)

	// Segment length is the IPv6 payload-length field (no extension headers), which
	// excludes any Ethernet pad bytes on short frames — same gotcha as the TCP path.
	segLen := binary.BigEndian.Uint16(dst[ip6PayloadLenOff:])
	dst[udp6ChecksumOff], dst[udp6ChecksumOff+1] = 0, 0
	sum := checksum6(srcIP, dstIP, byte(layers.IPProtocolUDP), dst[l6Start:l6Start+int(segLen)])
	if sum == 0 {
		sum = 0xFFFF
	}
	binary.BigEndian.PutUint16(dst[udp6ChecksumOff:], sum)
	return dst
}

// buildFakeTCPFrames6 is the IPv6 analogue of buildFakeTCPFrames: a single
// no-payload control template (reused for SYN and ACK) plus one data template per
// query carrying the length-prefixed DNS message. All per-flow fields and the TCP
// checksum are left for patchFakeTCPFrame6. Returns the templates and the longest
// frame length.
func buildFakeTCPFrames6(payloads [][]byte, srcMAC, dstMAC net.HardwareAddr, dstIP net.IP, dstPort int) (control []byte, dataFrames [][]byte, maxLen int, err error) {
	opts := gopacket.SerializeOptions{FixLengths: true} // checksums patched per packet
	dst16 := dstIP.To16()

	build := func(tcp *layers.TCP, payload []byte) ([]byte, error) {
		eth := layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6}
		ip := layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: make(net.IP, 16), DstIP: dst16}
		buf := gopacket.NewSerializeBuffer()
		if payload == nil {
			if e := gopacket.SerializeLayers(buf, opts, &eth, &ip, tcp); e != nil {
				return nil, e
			}
		} else {
			if e := gopacket.SerializeLayers(buf, opts, &eth, &ip, tcp, gopacket.Payload(payload)); e != nil {
				return nil, e
			}
		}
		return append([]byte(nil), buf.Bytes()...), nil
	}

	ctlTCP := layers.TCP{SrcPort: 0, DstPort: layers.TCPPort(dstPort), Window: 65535, SYN: true}
	control, err = build(&ctlTCP, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	maxLen = len(control)

	dataFrames = make([][]byte, len(payloads))
	for i, payload := range payloads {
		dataTCP := layers.TCP{SrcPort: 0, DstPort: layers.TCPPort(dstPort), Window: 65535, PSH: true, ACK: true}
		frame, e := build(&dataTCP, payload)
		if e != nil {
			return nil, nil, 0, e
		}
		dataFrames[i] = frame
		if len(frame) > maxLen {
			maxLen = len(frame)
		}
	}
	return control, dataFrames, maxLen, nil
}

// patchFakeTCPFrame6 copies template into dst and fills in the per-flow source IP,
// source port, seq/ack and flags, then recomputes the TCP checksum over the IPv6
// pseudo-header. There is no IPv4-style header checksum on IPv6. A 0 TCP checksum
// is valid on the wire, so (unlike UDP) it is not forced to 0xFFFF.
func patchFakeTCPFrame6(dst, template []byte, srcIP, dstIP net.IP, srcPort uint16, seq, ack uint32, flags byte) []byte {
	dst = dst[:len(template)]
	copy(dst, template)

	copy(dst[ip6SrcOff:ip6SrcOff+16], srcIP.To16())
	binary.BigEndian.PutUint16(dst[tcp6SrcPortOff:], srcPort)
	binary.BigEndian.PutUint32(dst[tcp6SeqOff:], seq)
	binary.BigEndian.PutUint32(dst[tcp6AckOff:], ack)
	dst[tcp6FlagsOff] = flags

	// Segment length from the IPv6 payload-length field (no extension headers),
	// which excludes Ethernet pad bytes on the payload-less SYN/ACK frames.
	segLen := binary.BigEndian.Uint16(dst[ip6PayloadLenOff:])
	dst[tcp6ChecksumOff], dst[tcp6ChecksumOff+1] = 0, 0
	sum := checksum6(srcIP, dstIP, byte(layers.IPProtocolTCP), dst[l6Start:l6Start+int(segLen)])
	binary.BigEndian.PutUint16(dst[tcp6ChecksumOff:], sum)
	return dst
}

// checksum6 computes the 16-bit one's-complement L4 checksum over the IPv6
// pseudo-header (src 16B, dst 16B, 32-bit upper-layer length, 24-bit zero, 8-bit
// next header) followed by seg (the L4 header + payload, its checksum field
// zeroed). Shared by UDP and TCP over IPv6. seg's length is the upper-layer length
// (fits 16 bits for our frame sizes).
func checksum6(srcIP, dstIP net.IP, nextHdr byte, seg []byte) uint16 {
	s, d := srcIP.To16(), dstIP.To16()
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(s[i])<<8 | uint32(s[i+1])
	}
	for i := 0; i < 16; i += 2 {
		sum += uint32(d[i])<<8 | uint32(d[i+1])
	}
	sum += uint32(len(seg)) // upper-layer packet length
	sum += uint32(nextHdr)
	for i := 0; i+1 < len(seg); i += 2 {
		sum += uint32(seg[i])<<8 | uint32(seg[i+1])
	}
	if len(seg)%2 == 1 {
		sum += uint32(seg[len(seg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
