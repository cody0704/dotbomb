package stress

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

// TCP flag bits at tcpFlagsOff (the second flags byte of the TCP header).
const (
	tcpFlagSYN = 0x02
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10
)

// Fixed byte offsets within a fake TCP frame: Ethernet(14) + IPv4 header(20, no
// options) + TCP header(20, no options). Reuses ipHdrStart/ipChecksumOff/ipSrcOff/
// ipHdrLen from fakesend.go (identical IPv4 layout); the TCP-specific fields follow.
const (
	ipTotalLenOff  = 16 // IPv4 total length (2 bytes) — TCP seg length = this - ipHdrLen
	tcpHdrStart    = 34 // start of the TCP header (after Ethernet + IPv4)
	tcpSrcPortOff  = 34 // TCP source port (2 bytes)
	tcpSeqOff      = 38 // TCP sequence number (4 bytes)
	tcpAckOff      = 42 // TCP acknowledgement number (4 bytes)
	tcpFlagsOff    = 47 // TCP flags (low byte of the data-offset/flags word)
	tcpChecksumOff = 50 // TCP checksum (2 bytes)
)

// TCPFake is the no-handshake TCP injector (mode "tcpfake"): it crafts raw
// Ethernet+IPv4+TCP frames with gopacket and injects them via pcap, bypassing the
// OS TCP stack entirely — nothing is dialed and no real 3-way handshake occurs, so
// no reply is ever read (the run is send-driven, like the fake UDP path in dns.go).
//
// Use case: a service that consumes tapped/mirrored ("mirror feed") traffic and
// reassembles TCP flows. To make each spoofed query look like a real flow, every
// query emits the full client half of a handshake — SYN, ACK, then a PSH+ACK segment
// carrying the length-prefixed DNS message (RFC 7766) — with fabricated seq/ack
// numbers. The three packets share one spoofed (src IP, src port) 4-tuple so the
// reassembler groups them into a single flow. Source IP/port rotate per query
// exactly like the fake UDP path.
//
// A fakeWG watcher fires SignalDone once every worker exits, so a bad interface/MAC
// can't leave main hanging on DoneChan (same safety net as dns.go's fake path).
func (b *Bomb) TCPFake(ctx context.Context, limiter *rate.Limiter, requestIP string, requestPort int) {
	domainCount := len(b.Domains)
	expected := b.Expected

	// -fip picks the address family: an IPv6 -fip selects the IPv6 frame path
	// (fakev6.go) and requires an IPv6 -r; otherwise it's IPv4.
	fakeBase6, fakeV6 := parseFakeIPv6(b.FakeIP)
	var dstIP net.IP
	if fakeV6 {
		dstIP = net.ParseIP(requestIP)
		if dstIP == nil || dstIP.To4() != nil {
			log.Printf("tcpfake: -fip is IPv6 so -r %q must also be IPv6", requestIP)
			StatusChan <- 0
			return
		}
		dstIP = dstIP.To16()
	} else {
		dstIP = net.ParseIP(requestIP).To4()
		if dstIP == nil {
			log.Printf("tcpfake: -r %q must be an IPv4 address (or use an IPv6 -fip and -r for IPv6)", requestIP)
			StatusChan <- 0
			return
		}
	}

	// Pre-pack queries and frame each with the 2-byte DNS-over-TCP length prefix
	// once; the hot loop only patches per-flow fields (see patchFakeTCPFrame).
	payloads := make([][]byte, domainCount)
	for i := range domainCount {
		q := new(dns.Msg)
		qtype := QType[b.DomainQType[i%len(b.DomainQType)]]
		q.SetQuestion(b.Domains[i], qtype)
		packed, _ := q.Pack()
		f := make([]byte, 2+len(packed))
		binary.BigEndian.PutUint16(f[:2], uint16(len(packed)))
		copy(f[2:], packed)
		payloads[i] = f
	}

	srcMAC, errS := net.ParseMAC(b.FakeSourceMac)
	dstMAC, errD := net.ParseMAC(b.FakeTargetMac)
	switch {
	case errS != nil:
		log.Printf("tcpfake: parse src MAC %q: %v", b.FakeSourceMac, errS)
		StatusChan <- 0
		return
	case errD != nil:
		log.Printf("tcpfake: parse dst MAC %q: %v", b.FakeTargetMac, errD)
		StatusChan <- 0
		return
	case !fakeV6 && startingFakeIP(b.FakeIP, 0) == nil:
		log.Printf("tcpfake: invalid -fip %q (need an IPv4 or IPv6 address)", b.FakeIP)
		StatusChan <- 0
		return
	}

	// control = SYN/ACK template (no payload); data = one PSH+ACK template per query.
	var (
		control    []byte
		dataFrames [][]byte
		maxLen     int
		err        error
	)
	if fakeV6 {
		control, dataFrames, maxLen, err = buildFakeTCPFrames6(payloads, srcMAC, dstMAC, dstIP, requestPort)
	} else {
		control, dataFrames, maxLen, err = buildFakeTCPFrames(payloads, srcMAC, dstMAC, dstIP, requestPort)
	}
	if err != nil {
		log.Printf("tcpfake: build frames: %v", err)
		StatusChan <- 0
		return
	}

	ethProto := uint16(layers.EthernetTypeIPv4)
	if fakeV6 {
		ethProto = uint16(layers.EthernetTypeIPv6)
	}

	var fakeWG sync.WaitGroup
	nWorkers := fakeWorkerCount(b.Concurrency)
	totalQueries := int64(b.Concurrency) * int64(b.TotalRequest)
	if nWorkers < b.Concurrency {
		log.Printf("tcpfake: capping TX rings from -c %d to %d (GOMAXPROCS); total queries unchanged (%d)", b.Concurrency, nWorkers, totalQueries)
	}
	t1 := time.Now()
	for workerID := range nWorkers {
		quota := workerQuota(totalQueries, nWorkers, workerID)
		fakeWG.Add(1)
		go func(workerID int, quota int64) {
			defer fakeWG.Done()
			batchSize := limiter.Burst()
			// Each query emits 3 TCP frames (SYN, ACK, PSH+ACK).
			tx, err := openFakeTx(b.FakeIF, ethProto, maxLen, batchSize*3)
			if err != nil {
				log.Printf("worker %d: open fake tx %s: %v", workerID, b.FakeIF, err)
				return
			}
			defer tx.Close()

			var startIP, srcIP net.IP
			if fakeV6 {
				srcIP = make(net.IP, 16)
			} else {
				startIP = startingFakeIP(b.FakeIP, workerID)
				srcIP = append(net.IP(nil), startIP...)
			}

			emit := func(label string, tmpl []byte, sip net.IP, srcPort uint16, seq, ack uint32, flags byte) {
				slot, err := tx.NextSlot()
				if err != nil {
					log.Printf("tcpfake send %s: %v", label, err)
					return
				}
				frame := patchTCPFlow(fakeV6, slot, tmpl, sip, dstIP, srcPort, seq, ack, flags)
				if err := tx.Commit(len(frame)); err != nil {
					log.Printf("tcpfake send %s: %v", label, err)
				}
			}

			for i := int64(0); i < quota; i += int64(batchSize) {
				count := batchSize
				if i+int64(count) > quota {
					count = int(quota - i)
				}
				if err := limiter.WaitN(ctx, count); err != nil {
					return // context canceled (e.g. Ctrl+C): close TX ring in parallel
				}

				for j := 0; j < count; j++ {
					curr := i + int64(j)

					if fakeV6 {
						// Generate a ::-compressible source in place; skip target address.
						srcIP = fillNextFakeIPv6(srcIP, fakeBase6, workerID, int(curr))
						if srcIP.Equal(dstIP) {
							srcIP[15]++
						}
					} else {
						// Rotate the source IP; reset every /16 wrap and skip
						// the target's own address (same policy as the fake UDP path).
						if curr%65535 == 0 {
							copy(srcIP, startIP)
						}
						nextIPv4(srcIP)
						if srcIP.Equal(dstIP) {
							nextIPv4(srcIP)
						}
					}

					srcPort := uint16(curr%50000 + 3000)
					// Deterministic per-flow ISN (no RNG needed); the fabricated
					// server-side seq only has to be self-consistent across the
					// flow's ACK + data since the peer's real SYN-ACK is never seen.
					isn := uint32(workerID)<<24 ^ uint32(curr)*2654435761
					ack := isn ^ 0x5a5a5a5a

					// Client half of the handshake: SYN (consumes 1 seq), the
					// completing ACK, then the data segment — all seq/ack consistent.
					emit("SYN", control, srcIP, srcPort, isn, 0, tcpFlagSYN)
					emit("ACK", control, srcIP, srcPort, isn+1, ack, tcpFlagACK)
					emit("data", dataFrames[int(curr%int64(domainCount))], srcIP, srcPort, isn+1, ack, tcpFlagPSH|tcpFlagACK)
				}
				if err := tx.Flush(); err != nil {
					log.Println("tcpfake flush:", err)
				}

				Result.SendLastTime.Store(time.Since(t1).Nanoseconds())
				// SendCount is in units of queries (one query = 3 packets on the
				// wire), so completion accounting matches Expected = C * TotalRequest.
				if Result.SendCount.Add(uint64(count)) >= expected {
					SignalDone()
				}
			}
		}(workerID, quota)
	}

	// Fire DoneChan once all workers exit, so a failed pcap open can't leave main
	// blocked on <-DoneChan.
	go func() {
		fakeWG.Wait()
		SignalDone()
	}()

	<-DoneChan
	StatusChan <- 0
}

// patchTCPFlow dispatches one SYN/ACK/data frame patch to the IPv4 or IPv6
// implementation by address family, so the send loop stays family-agnostic.
func patchTCPFlow(v6 bool, dst, template []byte, srcIP, dstIP net.IP, srcPort uint16, seq, ack uint32, flags byte) []byte {
	if v6 {
		return patchFakeTCPFrame6(dst, template, srcIP, dstIP, srcPort, seq, ack, flags)
	}
	return patchFakeTCPFrame(dst, template, srcIP, dstIP, srcPort, seq, ack, flags)
}

// buildFakeTCPFrames pre-builds the frame templates the TCP injector patches per
// flow. control is a single Ethernet+IPv4+TCP frame with no payload, reused for
// both the SYN and the ACK (they differ only in flags/seq/ack, which are patched);
// dataFrames holds one Ethernet+IPv4+TCP frame per query carrying its length-
// prefixed DNS payload. Every template leaves the source IP, source port, seq, ack,
// flags and both checksums to be filled in by patchFakeTCPFrame. Returns the
// templates and the longest frame length (for sizing a scratch buffer).
func buildFakeTCPFrames(payloads [][]byte, srcMAC, dstMAC net.HardwareAddr, dstIP net.IP, dstPort int) (control []byte, dataFrames [][]byte, maxLen int, err error) {
	// FixLengths computes the IPv4 total length and the TCP data offset; checksums
	// stay 0 (we recompute them per packet in patchFakeTCPFrame), so ComputeChecksums
	// is off and no SetNetworkLayerForChecksum is needed.
	opts := gopacket.SerializeOptions{FixLengths: true}

	build := func(tcp *layers.TCP, payload []byte) ([]byte, error) {
		eth := layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
		// SrcIP is a 4-byte zero placeholder (patched per flow); gopacket rejects a
		// nil address during serialization.
		ip := layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{0, 0, 0, 0}, DstIP: dstIP}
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
		return append([]byte(nil), buf.Bytes()...), nil // own a private copy
	}

	// Control template: flags/seq/ack are placeholders (patched per flow).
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

// patchFakeTCPFrame copies template into dst (cap >= len(template)) and fills in the
// per-flow source IP, source port, sequence/ack numbers and flags, then recomputes
// the IPv4 header checksum and the TCP checksum (mandatory for IPv4 — unlike UDP,
// a 0 TCP checksum is invalid and a validating capture would drop it). Returns the
// ready-to-send frame.
func patchFakeTCPFrame(dst, template []byte, srcIP, dstIP net.IP, srcPort uint16, seq, ack uint32, flags byte) []byte {
	dst = dst[:len(template)]
	copy(dst, template)

	if v4 := srcIP.To4(); v4 != nil {
		copy(dst[ipSrcOff:ipSrcOff+4], v4)
	}
	binary.BigEndian.PutUint16(dst[tcpSrcPortOff:], srcPort)
	binary.BigEndian.PutUint32(dst[tcpSeqOff:], seq)
	binary.BigEndian.PutUint32(dst[tcpAckOff:], ack)
	dst[tcpFlagsOff] = flags

	// IPv4 header checksum (over the 20-byte header with its checksum field zeroed).
	dst[ipChecksumOff], dst[ipChecksumOff+1] = 0, 0
	binary.BigEndian.PutUint16(dst[ipChecksumOff:], ipChecksum(dst[ipHdrStart:ipHdrStart+ipHdrLen]))

	// TCP checksum (over the IPv4 pseudo-header + TCP header + payload). The
	// segment length comes from the IPv4 total-length field, NOT len(dst[34:]):
	// gopacket pads short frames (SYN/ACK carry no payload) up to the 60-byte
	// Ethernet minimum, and those trailing pad bytes must not be counted as TCP
	// data or the pseudo-header length is overstated and the checksum is wrong.
	tcpLen := binary.BigEndian.Uint16(dst[ipTotalLenOff:]) - ipHdrLen
	dst[tcpChecksumOff], dst[tcpChecksumOff+1] = 0, 0
	binary.BigEndian.PutUint16(dst[tcpChecksumOff:], tcpChecksum(srcIP, dstIP, dst[tcpHdrStart:tcpHdrStart+int(tcpLen)]))
	return dst
}

// tcpChecksum computes the 16-bit one's-complement TCP checksum over the IPv4
// pseudo-header (src IP, dst IP, zero, protocol=6, TCP length) followed by seg (the
// TCP header + payload, with its checksum field already zeroed).
func tcpChecksum(srcIP, dstIP net.IP, seg []byte) uint16 {
	s, d := srcIP.To4(), dstIP.To4()
	var sum uint32
	sum += uint32(s[0])<<8 | uint32(s[1])
	sum += uint32(s[2])<<8 | uint32(s[3])
	sum += uint32(d[0])<<8 | uint32(d[1])
	sum += uint32(d[2])<<8 | uint32(d[3])
	sum += uint32(layers.IPProtocolTCP)
	sum += uint32(len(seg))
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
