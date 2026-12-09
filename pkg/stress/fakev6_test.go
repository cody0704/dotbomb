package stress

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/miekg/dns"
)

// maxZeroGroupRun returns the longest run of consecutive all-zero 16-bit groups in
// a 16-byte IPv6 address. A run >= 2 is what renders as "::" (RFC 5952), i.e. what
// makes a downstream reassembler's zero-group expansion run.
func maxZeroGroupRun(ip net.IP) int {
	ip = ip.To16()
	best, cur := 0, 0
	for g := range 8 {
		if ip[2*g] == 0 && ip[2*g+1] == 0 {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

// TestNextFakeIPv6Compressible checks the spoofed-source generator: every address
// keeps the -fip prefix, always carries a "::"-compressible zero run, is never the
// all-zero address, varies its run length across the tail-width cycle, and is
// deterministic for a given (workerID, curr).
func TestNextFakeIPv6Compressible(t *testing.T) {
	base, ok := parseFakeIPv6("2001:db8::")
	if !ok {
		t.Fatal("parseFakeIPv6(2001:db8::) not recognized as IPv6")
	}

	runLengths := map[int]bool{}
	for curr := range 300 {
		ip := nextFakeIPv6(base, 0, curr)

		// Prefix (first two groups = 2001:db8) preserved.
		if binary.BigEndian.Uint16(ip[0:]) != 0x2001 || binary.BigEndian.Uint16(ip[2:]) != 0x0db8 {
			t.Fatalf("curr %d: prefix not preserved: %s", curr, ip)
		}
		// Always compressible: at least one run of >= 2 zero groups.
		run := maxZeroGroupRun(ip)
		if run < 2 {
			t.Fatalf("curr %d: %s has no :: run (max zero-group run = %d)", curr, ip, run)
		}
		runLengths[run] = true
		// Never the unspecified address.
		if ip.Equal(net.IPv6unspecified) {
			t.Fatalf("curr %d: generated the all-zero address", curr)
		}
		// Deterministic.
		if again := nextFakeIPv6(base, 0, curr); !again.Equal(ip) {
			t.Fatalf("curr %d: not deterministic: %s vs %s", curr, ip, again)
		}
	}

	// The tail-width cycle must produce more than one zero-run length, so the
	// downstream padding is exercised across several different counts.
	if len(runLengths) < 2 {
		t.Fatalf("expected varied :: run lengths, got %v", runLengths)
	}
}

// TestFakeUDP6FrameRoundTrip builds an IPv6 fake-UDP frame, patches in a spoofed
// (compressible) source, then parses it back and validates the IPv6/UDP fields and
// — critically for IPv6 — the mandatory, non-zero UDP checksum, without a live
// interface.
func TestFakeUDP6FrameRoundTrip(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	payload, _ := q.Pack()

	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstIP := net.ParseIP("2001:db8::53")
	const dstPort = 53

	frames, maxLen, err := buildFakeFrames6([][]byte{payload}, srcMAC, dstMAC, dstIP, dstPort)
	if err != nil {
		t.Fatalf("buildFakeFrames6: %v", err)
	}

	base, _ := parseFakeIPv6("2001:db8::")
	srcIP := nextFakeIPv6(base, 0, 0)
	const srcPort = 4321

	frame := patchFakeFrame6(make([]byte, maxLen), frames[0], srcIP, dstIP, srcPort)

	// IPv6 version nibble and header length sanity (uses ip6HdrStart/ip6HdrLen).
	if frame[ip6HdrStart]>>4 != 6 {
		t.Fatalf("not an IPv6 frame: first nibble = %d", frame[ip6HdrStart]>>4)
	}

	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	if perr := pkt.ErrorLayer(); perr != nil {
		t.Fatalf("parse error: %v", perr.Error())
	}

	ip, _ := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	if ip == nil {
		t.Fatal("no IPv6 layer")
	}
	if !ip.SrcIP.Equal(srcIP) || !ip.DstIP.Equal(dstIP) {
		t.Errorf("IPs = %s -> %s, want %s -> %s", ip.SrcIP, ip.DstIP, srcIP, dstIP)
	}
	if ip.NextHeader != layers.IPProtocolUDP {
		t.Errorf("NextHeader = %v, want UDP", ip.NextHeader)
	}

	udp, _ := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if udp == nil {
		t.Fatal("no UDP layer")
	}
	if udp.SrcPort != srcPort || udp.DstPort != dstPort {
		t.Errorf("ports = %d -> %d, want %d -> %d", udp.SrcPort, udp.DstPort, srcPort, dstPort)
	}
	// UDP checksum is mandatory on IPv6: it must be present (non-zero) and valid
	// (summing pseudo-header + segment including the checksum field yields 0).
	if udp.Checksum == 0 {
		t.Error("UDP checksum is 0, illegal on IPv6")
	}
	segLen := binary.BigEndian.Uint16(frame[ip6PayloadLenOff:])
	if got := checksum6(srcIP, dstIP, byte(layers.IPProtocolUDP), frame[l6Start:l6Start+int(segLen)]); got != 0 {
		t.Errorf("UDP checksum invalid: residual = %#04x, want 0", got)
	}

	// gopacket auto-decodes UDP port 53 as a DNS layer (not a raw ApplicationLayer),
	// so compare the on-wire UDP payload region directly: Ethernet+IPv6+UDP = 62.
	const udp6PayloadOff = l6Start + 8
	if got := frame[udp6PayloadOff : udp6PayloadOff+len(payload)]; string(got) != string(payload) {
		t.Errorf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

// TestFakeTCP6FrameRoundTrip builds the IPv6 SYN/ACK/data templates, patches per
// flow like the tcpfake hot loop, then parses each back and validates the IPv6/TCP
// fields plus the TCP checksum (over the IPv6 pseudo-header), without a live
// interface.
func TestFakeTCP6FrameRoundTrip(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	packed, _ := q.Pack()
	payload := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(payload[:2], uint16(len(packed)))
	copy(payload[2:], packed)

	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstIP := net.ParseIP("2001:db8::53")
	const dstPort = 53

	control, dataFrames, maxLen, err := buildFakeTCPFrames6([][]byte{payload}, srcMAC, dstMAC, dstIP, dstPort)
	if err != nil {
		t.Fatalf("buildFakeTCPFrames6: %v", err)
	}

	base, _ := parseFakeIPv6("2001:db8::")
	srcIP := nextFakeIPv6(base, 0, 1)
	const srcPort = 4321
	const isn = 0x11223344
	const ack = isn ^ 0x5a5a5a5a

	cases := []struct {
		name     string
		template []byte
		seq, ack uint32
		flags    byte
		wantSYN  bool
		wantPSH  bool
		wantACK  bool
		payload  []byte
	}{
		{"SYN", control, isn, 0, tcpFlagSYN, true, false, false, nil},
		{"ACK", control, isn + 1, ack, tcpFlagACK, false, false, true, nil},
		{"DATA", dataFrames[0], isn + 1, ack, tcpFlagPSH | tcpFlagACK, false, true, true, payload},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := patchFakeTCPFrame6(make([]byte, maxLen), tc.template, srcIP, dstIP, srcPort, tc.seq, tc.ack, tc.flags)

			pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
			if perr := pkt.ErrorLayer(); perr != nil {
				t.Fatalf("parse error: %v", perr.Error())
			}

			ip, _ := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
			if ip == nil {
				t.Fatal("no IPv6 layer")
			}
			if !ip.SrcIP.Equal(srcIP) || !ip.DstIP.Equal(dstIP) {
				t.Errorf("IPs = %s -> %s, want %s -> %s", ip.SrcIP, ip.DstIP, srcIP, dstIP)
			}
			if ip.NextHeader != layers.IPProtocolTCP {
				t.Errorf("NextHeader = %v, want TCP", ip.NextHeader)
			}

			tcp, _ := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
			if tcp == nil {
				t.Fatal("no TCP layer")
			}
			if tcp.SrcPort != srcPort || tcp.DstPort != dstPort {
				t.Errorf("ports = %d -> %d, want %d -> %d", tcp.SrcPort, tcp.DstPort, srcPort, dstPort)
			}
			if tcp.Seq != tc.seq || tcp.Ack != tc.ack {
				t.Errorf("seq/ack = %d/%d, want %d/%d", tcp.Seq, tcp.Ack, tc.seq, tc.ack)
			}
			if tcp.SYN != tc.wantSYN || tcp.PSH != tc.wantPSH || tcp.ACK != tc.wantACK {
				t.Errorf("flags SYN/PSH/ACK = %v/%v/%v, want %v/%v/%v",
					tcp.SYN, tcp.PSH, tcp.ACK, tc.wantSYN, tc.wantPSH, tc.wantACK)
			}

			// TCP checksum over the IPv6 pseudo-header + segment (length from the
			// payload-length field, excluding any Ethernet pad on the SYN/ACK).
			segLen := binary.BigEndian.Uint16(frame[ip6PayloadLenOff:])
			if got := checksum6(srcIP, dstIP, byte(layers.IPProtocolTCP), frame[l6Start:l6Start+int(segLen)]); got != 0 {
				t.Errorf("TCP checksum invalid: residual = %#04x, want 0", got)
			}

			if tc.payload != nil {
				app := pkt.ApplicationLayer()
				if app == nil || string(app.Payload()) != string(tc.payload) {
					t.Fatal("payload mismatch on data segment")
				}
			}
		})
	}
}

// TestPatchFakeFrame6FastMatchesFull verifies that incremental IPv6 UDP checksum
// patching produces bit-for-bit identical frames to full checksum recomputation
// across both even- and odd-length DNS payloads and sequential nextIPv6 sweeps.
func TestPatchFakeFrame6FastMatchesFull(t *testing.T) {
	domains := []string{"a.example.", "ab.example.", "sub.domain.example.com."}
	payloads := make([][]byte, len(domains))
	for i, d := range domains {
		q := new(dns.Msg)
		q.SetQuestion(d, dns.TypeAAAA)
		payloads[i], _ = q.Pack()
	}

	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstIP := net.ParseIP("2001:db8::53").To16()

	frames, maxLen, err := buildFakeFrames6(payloads, srcMAC, dstMAC, dstIP, 53)
	if err != nil {
		t.Fatalf("buildFakeFrames6: %v", err)
	}
	baseSums := fakeFrame6BaseSums(frames, dstIP)

	bufFast := make([]byte, maxLen)
	bufFull := make([]byte, maxLen)
	sip := sweepStartIPv6("", 0)

	for i := range 200 {
		nextIPv6(sip)
		idx := i % len(frames)
		srcPort := uint16(3000 + i)

		got := patchFakeFrame6Fast(bufFast, frames[idx], baseSums[idx], sip, srcPort)
		want := patchFakeFrame6(bufFull, frames[idx], sip, dstIP, srcPort)
		if !bytes.Equal(got, want) {
			t.Fatalf("iter %d (len=%d): fast frame != full frame", i, len(payloads[idx]))
		}
	}
}

func BenchmarkFakePatchV6Full(b *testing.B) {
	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeAAAA)
	payload, _ := q.Pack()
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstIP := net.ParseIP("2001:db8::53").To16()
	frames, maxLen, _ := buildFakeFrames6([][]byte{payload}, srcMAC, dstMAC, dstIP, 53)
	scratch := make([]byte, maxLen)
	sip := sweepStartIPv6("", 0)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nextIPv6(sip)
		_ = patchFakeFrame6(scratch, frames[0], sip, dstIP, uint16(3000+i%50000))
	}
}

func BenchmarkFakePatchV6Fast(b *testing.B) {
	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeAAAA)
	payload, _ := q.Pack()
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstIP := net.ParseIP("2001:db8::53").To16()
	frames, maxLen, _ := buildFakeFrames6([][]byte{payload}, srcMAC, dstMAC, dstIP, 53)
	baseSums := fakeFrame6BaseSums(frames, dstIP)
	scratch := make([]byte, maxLen)
	sip := sweepStartIPv6("", 0)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nextIPv6(sip)
		_ = patchFakeFrame6Fast(scratch, frames[0], baseSums[0], sip, uint16(3000+i%50000))
	}
}
