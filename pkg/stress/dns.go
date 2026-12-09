package stress

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

func (b *Bomb) DNS(ctx context.Context, limiter *rate.Limiter, requestIP string, requestPort int) {
	var domainCount = len(b.Domains)
	expected := b.Expected
	sendDriven := b.IgnoreResponse || b.FakeIF != ""

	// Pre-pack queries to avoid Pack() overhead in the hot loop
	prePacked := make([][]byte, domainCount)
	for i := range domainCount {
		q := new(dns.Msg)
		qtype := QType[b.DomainQType[i%len(b.DomainQType)]]
		q.SetQuestion(b.Domains[i], qtype)
		packed, _ := q.Pack()
		prePacked[i] = packed
	}

	// fakeWG fires SignalDone when all fake workers have exited, so a setup
	// failure (bad interface, bad MAC) doesn't leave main hanging on DoneChan.
	var fakeWG sync.WaitGroup

	// Fake-source setup is the same for every worker (MACs, target, payloads), so
	// build the per-query frame templates once here; workers only patch the source
	// IP/port + IP checksum per packet (see fakesend.go). On a setup error we skip
	// launching any fake worker — the fakeWG watcher below then fires SignalDone.
	var fakeFrames [][]byte
	var fakeBaseSums6 []uint32
	var fakeMaxLen int
	fakeReady := false
	// fakeBase6 is the -fip prefix when it's an IPv6 literal; fakeV6 then selects
	// the IPv6 frame build/patch path instead of IPv4. -rfipv6 forces IPv6
	// (sequential nextIPv6 sweep, -fip optional); -rfipv4 forces IPv4 (sequential
	// nextIPv4 sweep, -fip optional).
	fakeBase6, fakeV6 := parseFakeIPv6(b.FakeIP)
	if b.RandomFromIPv6 {
		fakeV6 = true
	}
	if b.RandomFromIPv4 {
		fakeV6 = false
	}
	dstIP := net.ParseIP(requestIP)
	if dstIP != nil {
		if fakeV6 {
			dstIP = dstIP.To16()
		} else if v4 := dstIP.To4(); v4 != nil {
			dstIP = v4
		}
	}
	ethProto := uint16(layers.EthernetTypeIPv4)
	if fakeV6 {
		ethProto = uint16(layers.EthernetTypeIPv6)
	}
	if b.FakeIF != "" {
		srcMAC, errS := net.ParseMAC(b.FakeSourceMac)
		dstMAC, errD := net.ParseMAC(b.FakeTargetMac)
		switch {
		case errS != nil:
			log.Printf("fake: parse src MAC %q: %v", b.FakeSourceMac, errS)
		case errD != nil:
			log.Printf("fake: parse dst MAC %q: %v", b.FakeTargetMac, errD)
		case b.RandomFromIPv4 && sweepStartIPv4(b.FakeIP, 0) == nil:
			log.Printf("fake: invalid IPv4 -fip %q for -rfipv4", b.FakeIP)
		case b.RandomFromIPv6 && sweepStartIPv6(b.FakeIP, 0) == nil:
			log.Printf("fake: invalid IPv6 -fip %q for -rfipv6", b.FakeIP)
		case !fakeV6 && !b.RandomFromIPv4 && startingFakeIP(b.FakeIP, 0) == nil:
			log.Printf("fake: invalid -fip %q (need an IPv4 or IPv6 address)", b.FakeIP)
		case fakeV6 && (dstIP == nil || dstIP.To4() != nil):
			log.Printf("fake: IPv6 mode requires an IPv6 -r target, got %q", requestIP)
		case !fakeV6 && (dstIP == nil || dstIP.To4() == nil):
			log.Printf("fake: IPv4 mode requires an IPv4 -r target, got %q", requestIP)
		default:
			var err error
			if fakeV6 {
				fakeFrames, fakeMaxLen, err = buildFakeFrames6(prePacked, srcMAC, dstMAC, dstIP, requestPort)
				if err == nil {
					fakeBaseSums6 = fakeFrame6BaseSums(fakeFrames, dstIP)
				}
			} else {
				fakeFrames, fakeMaxLen, err = buildFakeFrames(prePacked, srcMAC, dstMAC, dstIP, requestPort)
			}
			if err != nil {
				log.Printf("fake: build frames: %v", err)
			} else {
				fakeReady = true
			}
		}
	}

	t1 := time.Now() // get current time
	if b.FakeIF == "" {
		for range b.Concurrency {
			// 創建一個本地地址，使用端口 0，會自動分配一個可用端口
			laddr, err := net.ResolveUDPAddr("udp", ":0")
			if err != nil {
				fmt.Println("Error resolving local address:", err)
				continue
			}

			conn, err := net.DialUDP("udp", laddr, &net.UDPAddr{IP: net.ParseIP(requestIP), Port: requestPort})
			if err != nil {
				log.Println("cannot create udp socket:", err)
				continue
			}

			conn.SetWriteBuffer(32 * 1024 * 1024)
			conn.SetReadBuffer(256 * 1024 * 1024)

			go sendUDPBatched(ctx, conn, limiter, prePacked, b.TotalRequest, t1, expected, sendDriven)

			if b.IgnoreResponse {
				continue
			}

			go drainUDPReplies(conn, t1, expected)
		}
	} else if fakeReady {
		nWorkers := fakeWorkerCount(b.Concurrency)
		totalQueries := int64(b.Concurrency) * int64(b.TotalRequest)
		if nWorkers < b.Concurrency {
			log.Printf("fake: capping TX rings from -c %d to %d (GOMAXPROCS); total queries unchanged (%d)", b.Concurrency, nWorkers, totalQueries)
		}
		for workerID := range nWorkers {
			quota := workerQuota(totalQueries, nWorkers, workerID)
			fakeWG.Add(1)
			go func(workerID int, quota int64) {
				defer fakeWG.Done()
				batchSize := limiter.Burst()
				tx, err := openFakeTx(b.FakeIF, ethProto, fakeMaxLen, batchSize)
				if err != nil {
					log.Printf("worker %d: open fake tx %s: %v", workerID, b.FakeIF, err)
					return
				}
				defer tx.Close()

				// Per-worker source IP state allocated once (zero allocations in hot loop).
				var startIP, srcIP net.IP
				switch {
				case b.RandomFromIPv6:
					startIP = sweepStartIPv6(b.FakeIP, workerID)
					srcIP = append(net.IP(nil), startIP...)
				case fakeV6:
					srcIP = make(net.IP, 16)
				case b.RandomFromIPv4:
					startIP = sweepStartIPv4(b.FakeIP, workerID)
					srcIP = append(net.IP(nil), startIP...)
				default:
					startIP = startingFakeIP(b.FakeIP, workerID)
					srcIP = append(net.IP(nil), startIP...)
				}

				for i := int64(0); i < quota; i += int64(batchSize) {
					count := batchSize
					if i+int64(count) > quota {
						count = int(quota - i)
					}
					if err := limiter.WaitN(ctx, count); err != nil {
						return // context canceled (e.g. Ctrl+C): exit promptly so defer tx.Close() runs in parallel
					}

					for j := 0; j < count; j++ {
						curr := i + int64(j)
						srcPort := uint16(curr%50000 + 3000)

						slot, err := tx.NextSlot()
						if err != nil {
							log.Println("fake send:", err)
							continue
						}

						idx := int(curr % int64(domainCount))
						var frame []byte
						switch {
						case b.RandomFromIPv6:
							// Sequential lower-64-bit sweep (radius-bomb nextIPv6),
							// resetting every 15M packets; skip target address.
							if curr%sweepResetCount == 0 {
								copy(srcIP, startIP)
							}
							nextIPv6(srcIP)
							if srcIP.Equal(dstIP) {
								nextIPv6(srcIP)
							}
							frame = patchFakeFrame6Fast(slot, fakeFrames[idx], fakeBaseSums6[idx], srcIP, srcPort)
						case fakeV6:
							// Generate a ::-compressible source in place; skip target address.
							sip := fillNextFakeIPv6(srcIP, fakeBase6, workerID, int(curr))
							if sip.Equal(dstIP) {
								sip[15]++
							}
							frame = patchFakeFrame6Fast(slot, fakeFrames[idx], fakeBaseSums6[idx], sip, srcPort)
						case b.RandomFromIPv4:
							// Sequential IPv4 sweep (radius-bomb nextIPv4),
							// resetting every 15M packets; skip target address.
							if curr%sweepResetCount == 0 {
								copy(srcIP, startIP)
							}
							nextIPv4(srcIP)
							if srcIP.Equal(dstIP) {
								nextIPv4(srcIP)
							}
							frame = patchFakeFrame(slot, fakeFrames[idx], srcIP, srcPort)
						default:
							// Rotate source IP from -fip; reset every /16 wrap and
							// skip the target's own address.
							if curr%65535 == 0 {
								copy(srcIP, startIP)
							}
							nextIPv4(srcIP)
							if srcIP.Equal(dstIP) {
								nextIPv4(srcIP)
							}
							frame = patchFakeFrame(slot, fakeFrames[idx], srcIP, srcPort)
						}
						if err := tx.Commit(len(frame)); err != nil {
							log.Println("fake send:", err)
						}
					}
					if err := tx.Flush(); err != nil {
						log.Println("fake flush:", err)
					}

					Result.SendLastTime.Store(time.Since(t1).Nanoseconds())
					if Result.SendCount.Add(uint64(count)) >= expected {
						SignalDone()
					}
				}
			}(workerID, quota)
		}
	}

	// 若所有 fake worker 都提早返回（pcap/MAC 設定錯誤），這個 goroutine
	// 會送出 DoneChan，避免 main 卡在 <-DoneChan. 只在 fake 模式啟動 — 非 fake
	// 模式 fakeWG 計數為 0，Wait 會立刻返回造成過早 SignalDone.
	if b.FakeIF != "" {
		go func() {
			fakeWG.Wait()
			SignalDone()
		}()
	}

	if sendDriven {
		<-DoneChan
		StatusChan <- 0
		return
	}

	if watchIdle(DoneChan, b.LastTimeout) {
		StatusChan <- 1
	} else {
		StatusChan <- 0
	}
}
