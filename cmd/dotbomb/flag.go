package main

import (
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"time"
)

var (
	versionID    string = "%VERSION%"
	version      bool
	mode         string
	replyWait    int
	concurrency  int
	totalRequest int
	requestIP    string
	requestPort  int
	domainFile   string

	// Stress
	interval       int
	inflight       int
	ignoreResponse bool
	duration       time.Duration

	// Fake
	fakeIF        string
	fakeIP        string
	fakeSourceMac string
	fakeTargetMac string
	rfipv4        bool
	rfipv6        bool
)

// parseFlags parses and validates CLI flags into the package-level vars. It is
// called at the start of main rather than from init() so that test binaries
// (which inject their own -test.* flags) don't trip flag.Parse during init.
func parseFlags() {
	flag.BoolVar(&version, "v", false, "number of concurrency")
	flag.StringVar(&mode, "m", "dot", "dot / doh / dns / dnssec / tcp / tcpfake / all")
	flag.IntVar(&replyWait, "wait", 1, "per-query reply timeout in seconds (how long to wait for each answer)")
	flag.IntVar(&concurrency, "c", 1, "number of concurrency")
	flag.IntVar(&totalRequest, "n", 1, "number of request")
	flag.StringVar(&requestIP, "r", "", "dns ip address")
	flag.IntVar(&requestPort, "p", 0, "dns port")
	flag.StringVar(&domainFile, "f", "", "domain list file")
	flag.IntVar(&interval, "tps", 30, "Packet send tps")
	flag.DurationVar(&duration, "timeout", 0, "total run length like 30s / 5m / 1h (requires -tps; overrides -n; not the per-query -wait)")
	flag.IntVar(&inflight, "inflight", 1, "in-flight queries per DoT/DoH worker (1 = current sequential behavior)")
	flag.BoolVar(&ignoreResponse, "ignore", false, "ignore DNS query response (dns only); for tapped/mirrored traffic where no reply will arrive")

	// Make
	flag.StringVar(&fakeIF, "finet", "", "fake interface")
	flag.StringVar(&fakeIP, "fip", "", "fake source ip/prefix; IPv4 rotates, an IPv6 literal (e.g. 2001:db8::) selects the IPv6 path and generates ::-compressible sources (-r must match family)")
	flag.StringVar(&fakeSourceMac, "fsmac", "", "fake source mac address (default: -finet interface MAC)")
	flag.StringVar(&fakeTargetMac, "fdmac", "", "fake target mac address (default: -finet interface MAC; same-MAC frame is dropped at switch via split-horizon — good for self-target capture without upstream pollution)")
	flag.BoolVar(&rfipv4, "rfipv4", false, "random spoofed source over 1.0.0.0-10.254.254.254 per packet (fake UDP, -m dns); -fip not needed")
	flag.BoolVar(&rfipv6, "rfipv6", false, "random spoofed source under the -fip IPv6 prefix per packet (fake UDP, -m dns)")

	flag.Parse()

	if version {
		fmt.Println(versionID)
		os.Exit(0)
	}

	// check fake
	if fakeIF != "" {
		// -rfipv4 draws a random source from a fixed range, so it doesn't need -fip;
		// every other fake mode (including -rfipv6, which uses -fip as its prefix) does.
		if fakeIP == "" && !rfipv4 {
			fmt.Println("Fake need -finet -fip (or -rfipv4 for a random IPv4 source); -fsmac/-fdmac default to interface MAC")
			os.Exit(0)
		}
		// Auto-fill MACs from the interface when not explicitly set. Defaulting
		// both to the interface's own MAC means the switch sees DstMAC on the
		// same port it learned from and drops via split-horizon — frames don't
		// pollute upstream, but tcpdump on the interface still captures TX.
		// For upstream targets, set -fdmac to the gateway MAC explicitly.
		if fakeSourceMac == "" || fakeTargetMac == "" {
			iface, err := net.InterfaceByName(fakeIF)
			if err != nil {
				fmt.Printf("Fake -finet %q lookup failed: %v\n", fakeIF, err)
				os.Exit(1)
			}
			if len(iface.HardwareAddr) == 0 {
				fmt.Printf("Fake -finet %q has no MAC; -fsmac/-fdmac required\n", fakeIF)
				os.Exit(1)
			}
			if fakeSourceMac == "" {
				fakeSourceMac = iface.HardwareAddr.String()
			}
			if fakeTargetMac == "" {
				fakeTargetMac = iface.HardwareAddr.String()
			}
		}
	} else if concurrency == 0 || totalRequest == 0 || requestIP == "" || mode == "" {
		fmt.Println("Example: dotbomb -m dot -c 10 -n 100 -r 8.8.8.8 -p 853 -f domains.txt")
		fmt.Println("-v [Version]")
		fmt.Println("-tps [TPS] <Number> Default: 30")
		fmt.Println("-m [Mode] Default: dot, Option: dot / doh (POST) / dohg (GET) / dns / dnssec / tcp / tcpfake (raw TCP inject, no handshake; needs -finet) / all (fan out across DNS+DNSSEC+DoT+DoH)")
		fmt.Println("-c [Concurrency] <Number>")
		fmt.Println("-wait [Reply timeout] <Second>")
		fmt.Println("-n [request] <Number>")
		fmt.Println("-timeout [Run length] like 30s / 5m / 1h (requires -tps; overrides -n)")
		fmt.Println("-r <Server IP>")
		fmt.Println("-p <Port: DoT 853 / DoH 443 / DNS 53>")
		fmt.Println("-f <DomainList File Path>")

		os.Exit(0)
	}

	switch mode {
	case "dns", "dot", "doh", "dohg", "dnssec", "tcp", "tcpfake", "all":
	default:
		fmt.Println("-m [Mode] Default: dot, Option: dot / doh / dohg / dns / dnssec / tcp / tcpfake / all")
		os.Exit(0)
	}

	// tcpfake is a raw pcap injector (no OS TCP stack), so it can only run on an
	// interface: -finet (which requires -fip) plus -r as the spoofed frames' target.
	if mode == "tcpfake" {
		if fakeIF == "" {
			fmt.Println("-m tcpfake requires -finet (raw TCP injection needs an interface); also -fip and -r")
			os.Exit(0)
		}
		if requestIP == "" {
			fmt.Println("-m tcpfake requires -r (the target IP written into the spoofed frames)")
			os.Exit(0)
		}
		// -fip picks the address family (IPv6 literal -> IPv6 frames + ::-compressible
		// sources); -r must be the same family since it's the frames' destination.
		if fip, rip := net.ParseIP(fakeIP), net.ParseIP(requestIP); fip != nil && rip != nil &&
			(fip.To4() == nil) != (rip.To4() == nil) {
			fmt.Println("-fip and -r must be the same address family (both IPv4 or both IPv6)")
			os.Exit(0)
		}
	}

	// -rfipv4/-rfipv6 draw a random spoofed source per packet on the fake UDP path.
	// They are mutually exclusive, require -finet + -r, and only apply to -m dns;
	// -rfipv4 needs an IPv4 target, -rfipv6 needs an IPv6 target plus -fip as the prefix.
	if rfipv4 || rfipv6 {
		switch {
		case rfipv4 && rfipv6:
			fmt.Println("-rfipv4 and -rfipv6 are mutually exclusive (pick one address family)")
			os.Exit(0)
		case fakeIF == "":
			fmt.Println("-rfipv4/-rfipv6 need -finet (a random spoofed source is only for the fake path)")
			os.Exit(0)
		case mode != "dns":
			fmt.Println("-rfipv4/-rfipv6 are only supported with -m dns")
			os.Exit(0)
		}
		rip := net.ParseIP(requestIP)
		if rip == nil {
			fmt.Println("-rfipv4/-rfipv6 need -r (the target IP written into the spoofed frames)")
			os.Exit(0)
		}
		if rfipv4 && rip.To4() == nil {
			fmt.Println("-rfipv4 needs an IPv4 -r target")
			os.Exit(0)
		}
		if rfipv6 {
			if rip.To4() != nil {
				fmt.Println("-rfipv6 needs an IPv6 -r target")
				os.Exit(0)
			}
			if ip := net.ParseIP(fakeIP); ip == nil || ip.To4() != nil {
				fmt.Println("-rfipv6 needs -fip as the IPv6 source prefix (e.g. 2001:db8::)")
				os.Exit(0)
			}
		}
	}

	if ignoreResponse && mode != "dns" && mode != "tcp" {
		fmt.Println("-ignore is only supported with -m dns or -m tcp")
		os.Exit(0)
	}

	if requestPort == 0 {
		switch mode {
		case "dns", "dnssec", "tcp", "tcpfake":
			requestPort = 53
		case "dot":
			requestPort = 853
		case "doh", "dohg":
			requestPort = 443
		}
	}
	// -m all 跨四協定, 每個用各自的標準 port (53/53/853/443); 忽略 -p.

	// -timeout mode: run for a wall-clock time instead of a fixed query count.
	// Total queries = tps × seconds, so -tps must be set explicitly; we then
	// derive per-worker -n from it and let the existing count-based completion
	// path stop the run once they're all sent (which, rate-limited, takes ~-timeout).
	if duration > 0 {
		if !flagSet("tps") {
			fmt.Println("-timeout requires -tps so the total query count can be derived")
			os.Exit(0)
		}
		if interval <= 0 || concurrency <= 0 {
			fmt.Println("-timeout needs a positive -tps and -c >= 1")
			os.Exit(0)
		}

		// -m all fans out across 4 protocols that share the one global tps limit,
		// so each protocol gets a quarter of the total queries.
		protocols := 1
		if mode == "all" {
			protocols = 4
		}
		totalRequest = queriesPerWorker(interval, duration, protocols, concurrency)
	}
}

// queriesPerWorker derives the per-worker -n for duration mode: the total query
// count (tps × seconds) split across protocols × concurrency workers, rounded up,
// and never below 1. Rate-limited at tps, sending that many queries takes ~d.
func queriesPerWorker(tps int, d time.Duration, protocols, concurrency int) int {
	total := float64(tps) * d.Seconds()
	return max(1, int(math.Ceil(total/float64(protocols*concurrency))))
}

// flagSet reports whether the named flag was explicitly provided on the command
// line (as opposed to sitting at its default).
func flagSet(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
