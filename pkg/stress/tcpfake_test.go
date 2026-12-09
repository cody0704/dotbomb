package stress

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/miekg/dns"
)

// TestFakeTCPFrameRoundTrip builds the SYN/ACK/data templates the tcpfake injector
// uses, patches in per-flow fields the same way the hot loop does, then parses the
// raw bytes back and verifies every field — including that gopacket recomputes and
// accepts both the IPv4 and TCP checksums (VerifyChecksum flags a mismatch), without
// needing a live interface.
func TestFakeTCPFrameRoundTrip(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	packed, _ := q.Pack()
	// The data segment carries the RFC 7766 2-byte length prefix + DNS message.
	payload := make([]byte, 2+len(packed))
	payload[0] = byte(len(packed) >> 8)
	payload[1] = byte(len(packed))
	copy(payload[2:], packed)

	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("00:11:22:33:44:55")
	dstIP := net.ParseIP("192.0.2.1").To4()
	const dstPort = 53

	control, dataFrames, maxLen, err := buildFakeTCPFrames([][]byte{payload}, srcMAC, dstMAC, dstIP, dstPort)
	if err != nil {
		t.Fatalf("buildFakeTCPFrames: %v", err)
	}

	srcIP := net.IPv4(10, 1, 2, 3).To4()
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
			frame := patchFakeTCPFrame(make([]byte, maxLen), tc.template, srcIP, dstIP, srcPort, tc.seq, tc.ack, tc.flags)

			// gopacket recomputes the L3/L4 checksums and, with Lazy off, exposes any
			// mismatch through the layers' error state; parse strictly.
			pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
			if perr := pkt.ErrorLayer(); perr != nil {
				t.Fatalf("parse error: %v", perr.Error())
			}

			ip, _ := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
			if ip == nil {
				t.Fatal("no IPv4 layer")
			}
			if !ip.SrcIP.Equal(srcIP) || !ip.DstIP.Equal(dstIP) {
				t.Errorf("IPs = %s -> %s, want %s -> %s", ip.SrcIP, ip.DstIP, srcIP, dstIP)
			}
			if ip.Protocol != layers.IPProtocolTCP {
				t.Errorf("Protocol = %v, want TCP", ip.Protocol)
			}
			// A valid IPv4 checksum: summing the header (checksum field included) = 0.
			if got := ipChecksum(frame[ipHdrStart : ipHdrStart+ipHdrLen]); got != 0 {
				t.Errorf("IPv4 checksum invalid: residual = %#04x, want 0", got)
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

			// Verify the TCP checksum independently over exactly the TCP segment
			// (IPv4 total length - header), excluding any Ethernet pad bytes on the
			// short SYN/ACK frames: summing pseudo-header + segment yields 0 when the
			// on-wire checksum is valid.
			tcpLen := int(frame[ipTotalLenOff])<<8 | int(frame[ipTotalLenOff+1])
			tcpLen -= ipHdrLen
			if got := tcpChecksum(srcIP, dstIP, frame[tcpHdrStart:tcpHdrStart+tcpLen]); got != 0 {
				t.Errorf("TCP checksum invalid: residual = %#04x, want 0", got)
			}

			if tc.payload != nil {
				app := pkt.ApplicationLayer()
				if app == nil {
					t.Fatal("no payload layer on data segment")
				}
				if string(app.Payload()) != string(tc.payload) {
					t.Errorf("payload mismatch: got %d bytes, want %d", len(app.Payload()), len(tc.payload))
				}
			}
		})
	}
}
