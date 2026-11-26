package stress

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

// TCP stresses a resolver over plain DNS-over-TCP (RFC 7766): each query is
// framed with the 2-byte length prefix and answered synchronously per request.
// Structurally identical to DoT (same routedns pipeline, same per-worker inflight
// fan-out) but without the TLS layer — routedns's NewDNSClient with network "tcp"
// pipelines multiple Resolve calls over one TCP connection.
//
// With -ignore the pipeline (which blocks per query waiting for a reply) can't be
// used; the run switches to a send-only path that writes length-prefixed frames
// and finishes on send completion — see tcpSendOnly.
func (b *Bomb) TCP(ctx context.Context, limiter *rate.Limiter, requestIP string, requestPort int) {
	if b.IgnoreResponse {
		b.tcpSendOnly(ctx, limiter, requestIP, requestPort)
		return
	}

	var domainCount = len(b.Domains)
	expected := b.Expected
	inflight := max(1, b.Inflight)
	endpoint := requestIP + ":" + strconv.Itoa(requestPort)

	t1 := time.Now() // get current time
	for workerID := range b.Concurrency {
		go func(workerID int) {
			// Plain DNS-over-TCP client; pipelines queries on one TCP connection.
			tcpClient, err := rdns.NewDNSClient("stress-tcp-"+strconv.Itoa(workerID), endpoint, "tcp", rdns.DNSClientOptions{
				QueryTimeout: b.LastTimeout,
			})
			if err != nil {
				log.Println(err)
				return
			}

			// 每個 worker 內開 inflight 條 inner goroutine 共用 tcpClient.
			// routedns 的 pipeline 會把多筆 Resolve 在同一條 TCP 連線上 multiplex.
			var wg sync.WaitGroup
			for slot := range inflight {
				wg.Add(1)
				go func(slot int) {
					defer wg.Done()
					batchSize := limiter.Burst()
					const flushThreshold = 100
					var localAns, localNoAns, localTimeout, localOther, localProcessed uint64

					q := new(dns.Msg)
					for i := slot; i < b.TotalRequest; i += inflight {
						// Send batching logic (simple here since we have many goroutines)
						if i%(inflight*batchSize) == slot {
							waitCount := batchSize
							if i+waitCount*inflight > b.TotalRequest {
								waitCount = (b.TotalRequest - i + inflight - 1) / inflight
							}
							limiter.WaitN(ctx, waitCount)
						}

						domain := b.Domains[i%domainCount]
						qtype := QType[b.DomainQType[i%len(b.DomainQType)]]

						q.SetQuestion(domain, qtype)
						Result.SendLastTime.Store(time.Since(t1).Nanoseconds())
						Result.SendCount.Add(1)

						resp, err := tcpClient.Resolve(q, rdns.ClientInfo{})
						if err != nil {
							if strings.Contains(err.Error(), "timed out") || strings.Contains(err.Error(), "timeout") {
								localTimeout++
							} else {
								localOther++
							}
							localProcessed++
						} else {
							Result.RecvLastTime.Store(time.Since(t1).Nanoseconds())
							if len(resp.Answer) > 0 {
								localAns++
							} else {
								localNoAns++
							}
							localProcessed++
						}

						if localProcessed >= flushThreshold {
							Result.RecvAnsCount.Add(localAns)
							Result.RecvNoAnsCount.Add(localNoAns)
							Result.TimeoutCount.Add(localTimeout)
							Result.OtherCount.Add(localOther)
							Result.MaybeSignalDone(expected)
							localAns, localNoAns, localTimeout, localOther, localProcessed = 0, 0, 0, 0, 0
						}
					}
					// Final flush
					Result.RecvAnsCount.Add(localAns)
					Result.RecvNoAnsCount.Add(localNoAns)
					Result.TimeoutCount.Add(localTimeout)
					Result.OtherCount.Add(localOther)
					Result.MaybeSignalDone(expected)
				}(slot)
			}
			wg.Wait()
		}(workerID)
	}

	if watchIdle(DoneChan, b.LastTimeout) {
		StatusChan <- 1
	} else {
		StatusChan <- 0
	}
}

// tcpSendOnly is the -ignore path for TCP: it opens one TCP connection per worker
// and writes length-prefixed queries without ever reading a reply, finishing on
// send completion (mirrors the UDP -ignore/fake send-driven path). Use case: the
// target receives tapped/mirrored traffic and won't answer on this socket.
//
// Because DialTCP fails outright when the target refuses the connection, a WaitGroup
// watcher fires SignalDone once every worker has exited — so main never hangs on
// DoneChan if some or all connections fail (same safety net as dns.go's fakeWG).
func (b *Bomb) tcpSendOnly(ctx context.Context, limiter *rate.Limiter, requestIP string, requestPort int) {
	domainCount := len(b.Domains)
	expected := b.Expected

	// Pre-frame each query with the 2-byte length prefix DNS-over-TCP requires
	// (RFC 7766) once, so the hot loop only writes. maxFrameLen sizes the per-batch
	// write buffer so the append below never reallocates.
	frames := make([][]byte, domainCount)
	maxFrameLen := 0
	for i := range domainCount {
		q := new(dns.Msg)
		qtype := QType[b.DomainQType[i%len(b.DomainQType)]]
		q.SetQuestion(b.Domains[i], qtype)
		packed, _ := q.Pack()
		f := make([]byte, 2+len(packed))
		binary.BigEndian.PutUint16(f[:2], uint16(len(packed)))
		copy(f[2:], packed)
		frames[i] = f
		if len(f) > maxFrameLen {
			maxFrameLen = len(f)
		}
	}

	var wg sync.WaitGroup
	t1 := time.Now() // get current time
	for range b.Concurrency {
		conn, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: net.ParseIP(requestIP), Port: requestPort})
		if err != nil {
			log.Println("cannot create tcp socket:", err)
			continue
		}
		conn.SetWriteBuffer(32 * 1024 * 1024)

		wg.Add(1)
		go func(conn *net.TCPConn) {
			defer wg.Done()
			defer conn.Close()

			batchSize := limiter.Burst()
			buf := make([]byte, 0, batchSize*maxFrameLen)
			for i := 0; i < b.TotalRequest; i += batchSize {
				count := batchSize
				if i+count > b.TotalRequest {
					count = b.TotalRequest - i
				}
				limiter.WaitN(ctx, count) // pace before sending

				buf = buf[:0]
				for j := 0; j < count; j++ {
					buf = append(buf, frames[(i+j)%domainCount]...)
				}
				if _, err := conn.Write(buf); err != nil {
					log.Println("tcp send:", err)
					return
				}

				Result.SendLastTime.Store(time.Since(t1).Nanoseconds())
				if Result.SendCount.Add(uint64(count)) >= expected {
					SignalDone()
				}
			}
		}(conn)
	}

	// Fire DoneChan once all send workers have exited, so a failed/refused
	// connection can't leave main blocked on <-DoneChan.
	go func() {
		wg.Wait()
		SignalDone()
	}()

	<-DoneChan
	StatusChan <- 0
}
