package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/acom-networks/dnsbomb/pkg/stress"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

func main() {
	parseFlags()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)

	// Fake-source MACs. The source MAC is always the -finet interface's own MAC.
	// The dst MAC is: an explicit -fdmac, the interface MAC for "self" (split-horizon
	// self-capture), or auto-resolved from -r via ARP when -fdmac is omitted.
	srcMAC, dstMAC := resolveFakeMACs()

	var bomb = stress.Bomb{
		Concurrency:    concurrency,
		TotalRequest:   totalRequest,
		LastTimeout:    time.Second * time.Duration(replyWait),
		IgnoreResponse: ignoreResponse,
		Inflight:       inflight,
		// Fake
		FakeIF:         fakeIF,
		FakeIP:         fakeIP,
		FakeSourceMac:  srcMAC,
		FakeTargetMac:  dstMAC,
		RandomFromIPv4: rfipv4,
		RandomFromIPv6: rfipv6,
	}

	file, err := os.Open(domainFile)
	if err != nil {
		log.Fatal(err)
	}

	scanner := bufio.NewScanner(file)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		// Fields tolerates extra/tab whitespace between the domain and qtype.
		parts := strings.Fields(scanner.Text())
		if len(parts) == 0 {
			continue
		}
		if len(parts) < 2 {
			log.Fatalf("%s:%d invalid format (need %q): %q", domainFile, lineNo, "<domain.> <QTYPE>", scanner.Text())
		}

		qtype := strings.ToUpper(parts[1])
		if _, ok := stress.QType[qtype]; !ok {
			log.Fatalf("%s:%d unsupported qtype %q (see README for the supported list)", domainFile, lineNo, parts[1])
		}

		bomb.Domains = append(bomb.Domains, dns.Fqdn(parts[0]))
		bomb.DomainQType = append(bomb.DomainQType, qtype)
	}

	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}
	file.Close()

	if len(bomb.Domains) == 0 {
		log.Fatal(domainFile, " does not have any domains")
	}

	// statusN is how many protocol goroutines tally into the singleton Result:
	// 4 for -m all (DNS+DNSSEC+DoT+DoH), 1 otherwise.
	statusN := 1
	if mode == "all" {
		statusN = 4
	}

	log.Println("DoTBomb start stress...")
	log.Printf("Reply timeout: %ds", replyWait)
	if duration > 0 {
		log.Printf("Duration: %s at %d tps", duration, interval)
	}
	log.Println("total request:", statusN*concurrency*totalRequest)

	t1 := time.Now() // get current time

	// TPS 限制. burst 跟著 tps 走 (上限 stress.MaxBatch, 下限 1): burst 太大會讓
	// 低 tps 的 run 把整批額度一次用光、瞬間打完 (例如 -timeout 10s -tps 3 只跑 0.2s);
	// 各 transport 以 limiter.Burst() 當送出批量, 確保 WaitN(batch) 不會超過 burst
	// 而被 rate limiter 直接放行. 平均速率仍由 rate.Limit 決定.
	var ctx = context.Background()
	limiter := rate.NewLimiter(rate.Limit(interval), min(stress.MaxBatch, max(1, interval)))

	// Expected 是 recv 端要累積的「成果數」(Ans/NoAns/Timeout/Other 加總),
	// 同時也是 SignalDone 的觸發門檻. 單 mode = C*T; -m all 因為四個 protocol
	// 都把計數寫進同一個 singleton Result, 所以 Expected = 4*C*T.
	bomb.Expected = uint64(statusN * concurrency * totalRequest)

	switch mode {
	case "all":
		log.Println("Mode:", mode, "(DNS + DNSSEC + DoT + DoH)")
		log.Printf("DNS: %s:53, DNSSEC: %s:53, DoT: %s:853", requestIP, requestIP, requestIP)
		dohServer := fmt.Sprintf("https://%s:443/dns-query", requestIP)
		log.Println("DoH:", dohServer, "(POST)")
		bomb.Method = "POST"

		go bomb.DNS(ctx, limiter, requestIP, 53)
		go bomb.DNSSEC(ctx, limiter, requestIP, 53)
		go bomb.DoT(ctx, limiter, requestIP, 853)
		go bomb.DoH(ctx, limiter, dohServer)
	case "dnssec":
		log.Println("Mode:", mode)
		log.Printf("DNS Server: %s:%d", requestIP, requestPort)

		go bomb.DNSSEC(ctx, limiter, requestIP, requestPort)
	case "dns":
		log.Println("Mode:", mode)
		log.Printf("DNS Server: %s", hostPort(requestIP, requestPort))

		go bomb.DNS(ctx, limiter, requestIP, requestPort)
	case "tcp":
		log.Println("Mode:", mode)
		log.Printf("DNS Server: %s:%d", requestIP, requestPort)

		go bomb.TCP(ctx, limiter, requestIP, requestPort)
	case "tcpfake":
		log.Println("Mode:", mode, "(raw TCP inject via", fakeIF+", no handshake)")
		log.Printf("Target: %s", hostPort(requestIP, requestPort))

		go bomb.TCPFake(ctx, limiter, requestIP, requestPort)
	case "dot":
		log.Println("Mode:", mode)
		log.Printf("DNS Server: %s:%d", requestIP, requestPort)

		go bomb.DoT(ctx, limiter, requestIP, requestPort)
	case "doh":
		log.Println("Mode:", mode, "Method: POST")
		server := fmt.Sprintf("https://%s:%d/dns-query", requestIP, requestPort)
		log.Println("DoH Server: ", server)
		bomb.Method = "POST"

		go bomb.DoH(ctx, limiter, server)
	case "dohg":
		log.Println("Mode:", mode, "Method: GET")
		// routedns DoH GET 要求 URI template — {?dns} 會被展開成 ?dns=<base64>.
		server := fmt.Sprintf("https://%s:%d/dns-query{?dns}", requestIP, requestPort)
		log.Println("DoH Server: ", server)
		bomb.Method = "GET"

		go bomb.DoH(ctx, limiter, server)
	}

	// 收 N 個 status; 取最差 (timeout > finish) 當整體狀態.
	combined := 0
	for range statusN {
		select {
		case <-sigChan:
			report(t1, &stress.Result, 2)
			return
		case s := <-stress.StatusChan:
			if s > combined {
				combined = s
			}
		}
	}
	report(t1, &stress.Result, combined)
}

func report(t1 time.Time, report *stress.StressReport, status int) {
	elapsed := time.Since(t1)
	fmt.Printf("\nRun Time:\t %.6fs\n", elapsed.Seconds())
	fmt.Println("Concurrency:\t", concurrency)
	switch status {
	case 0:
		fmt.Println("Status:\t\t", "Finish")
	case 1:
		fmt.Println("Status:\t\t", "Timeout")
	case 2:
		fmt.Println("Status:\t\t", "Cancel")
	}

	fmt.Println("======================================================")
	sendCount := report.SendCount.Load()
	sendLast := time.Duration(report.SendLastTime.Load())
	fmt.Println("Send:\t\t", sendCount)
	fmt.Printf("  LastTime:\t %.6fs\n", sendLast.Seconds())
	fmt.Printf("  AvgTime:\t %.6fs\n", safeDiv(sendLast.Seconds(), float64(sendCount)))
	fmt.Printf("  Send TPS:\t %.0f\n", safeDiv(float64(sendCount), sendLast.Seconds()))

	if fakeIF != "" || ignoreResponse {
		return
	}

	recvCount := report.RecvAnsCount.Load() + report.RecvNoAnsCount.Load()
	recvLast := time.Duration(report.RecvLastTime.Load())
	fmt.Println("Recv:\t\t", recvCount)
	fmt.Printf("  LastTime:\t %.6fs\n", recvLast.Seconds())
	fmt.Printf("  AvgTime:\t %.6fs\n", safeDiv(recvLast.Seconds(), float64(recvCount)))
	fmt.Printf("  Recv TPS:\t %.0f\n", safeDiv(float64(recvCount), recvLast.Seconds()))
	fmt.Println("  QType:")
	fmt.Println("    Answer:\t", report.RecvAnsCount.Load())
	fmt.Println("    NoAnswer:\t", report.RecvNoAnsCount.Load())
	fmt.Println("    Timeout:\t", report.TimeoutCount.Load())
	fmt.Println("    Other:\t", report.OtherCount.Load())
}

// resolveFakeMACs returns the source and destination MACs for fake-source mode,
// or ("", "") when -finet isn't set. The source MAC is always the interface's own
// MAC. The destination MAC comes from -fdmac when given ("self" means the interface
// MAC, for split-horizon self-capture), otherwise it is auto-resolved from -r via
// ARP (the gateway's MAC when -r is off-link). A failure here is fatal — sending
// frames with the wrong dst MAC would silently go nowhere.
func resolveFakeMACs() (srcMAC, dstMAC string) {
	if fakeIF == "" {
		return "", ""
	}

	iface, err := net.InterfaceByName(fakeIF)
	if err != nil {
		log.Fatalf("fake: -finet %q: %v", fakeIF, err)
	}
	if len(iface.HardwareAddr) == 0 {
		log.Fatalf("fake: -finet %q has no MAC", fakeIF)
	}
	srcMAC = iface.HardwareAddr.String()

	switch fakeTargetMac {
	case "":
		mac, err := stress.ResolveTargetMAC(fakeIF, requestIP)
		if err != nil {
			log.Fatalf("fake: cannot auto-resolve dst MAC for %s on %s: %v", requestIP, fakeIF, err)
		}
		dstMAC = mac.String()
		log.Printf("fake: dst MAC for %s -> %s (auto)", requestIP, dstMAC)
	case "self":
		dstMAC = srcMAC
	default:
		dstMAC = fakeTargetMac // validated as a MAC literal in parseFlags
	}
	return srcMAC, dstMAC
}

// hostPort joins an IP and port for display, wrapping IPv6 literals in brackets so
// the port is unambiguous (e.g. [2001:db8::53]:53 rather than 2001:db8::53:53).
func hostPort(ip string, port int) string {
	if strings.Contains(ip, ":") {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

// safeDiv returns a/b, or 0 when the result would be NaN or ±Inf (b == 0, as
// happens on an empty or instantaneous run). Keeps the report free of "+Inf".
func safeDiv(a, b float64) float64 {
	if v := a / b; !math.IsNaN(v) && !math.IsInf(v, 0) {
		return v
	}
	return 0
}
