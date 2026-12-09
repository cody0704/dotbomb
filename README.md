# DOTBOMB

DNS stress-test CLI. Supports plain DNS (UDP), DNS-over-TCP, DNSSEC, DoT, DoH (POST/GET), a `-m all` fan-out that hits all four core transports concurrently, and an optional libpcap-based fake-source mode for spoofed-IP flood simulation.

## Build

```bash
make linux      # linux/amd64 → bin/dotbomb_<ver>_linux-amd64.zip
make windows    # windows/amd64
make drawin     # darwin/amd64  (the Makefile target name is "drawin", not a typo to fix)
```

The Makefile sets `CGO_ENABLED=1` because `gopacket/pcap` (used by the fake-source path) requires cgo. Build host needs:

- **Debian/Ubuntu** — `sudo apt install libpcap-dev build-essential`
- **RHEL/Fedora** — `sudo yum install libpcap-devel gcc`
- **Alpine** — `apk add libpcap-dev musl-dev gcc`
- **macOS** — `brew install libpcap` (system version usually works)

For a plain `go build`:

```bash
go build -o bin/dotbomb ./cmd/dotbomb
```

## Test

```bash
go test ./pkg/stress/                                          # unit tests + benchmarks
go test -race -run TestDNSCompletesOnSmallRun ./pkg/stress/    # a single test, race-checked
go test -bench . ./pkg/stress/                                 # benchmarks only
```

## Performance notes

For maximum UDP throughput, **run on Linux**: plain DNS/DNSSEC sends are batched into
one `sendmmsg` syscall per group of packets, and replies are read with `recvmmsg`
(batched receives). macOS, Windows and BSD transparently fall back to per-packet
send/receive (correct, just without the syscall batching). The receive path reads each
reply's ANCOUNT field directly instead of fully parsing each packet, avoiding
per-packet allocations under load. The fake-source path pre-builds each frame once and only patches the source IP/port + checksum per packet (IPv4 UDP checksum left 0; IPv6 UDP checksum updated incrementally in O(1) time from a precomputed base sum), with zero hot-loop allocations. On Linux, `-finet` injects frames through a pure-Go TX-only `AF_PACKET` (`protocol=0`) `TPACKET_V2` `PACKET_TX_RING` mmap buffer — eliminating CGo overhead, per-packet syscalls, and the `O(C²)` promiscuous `ptype_all` tap contention of per-worker `pcap.OpenLive` handles while keeping normal qdisc routing (so local `tcpdump` and bond/VLAN interfaces continue to work). On macOS/BSD/Windows it falls back to non-promiscuous `pcap` with a drop-all RX BPF filter and ENOBUFS self-pacing retry. Throughput is still ultimately bounded by `-tps`, your NIC, and the target — raise `-c`, `-tps`, and (for DoT/DoH) `-inflight` to push harder.

## Flags

```
-m         mode: dns / tcp / tcpfake / dnssec / dot / doh / dohg / all
-r         target server IP (required)
-p         target port (defaults: 53 for dns/tcp/tcpfake/dnssec, 853 for dot, 443 for doh/dohg; ignored for -m all)
-f         domain list file (required)
-c         number of concurrent workers per mode
-n         queries per worker
-timeout   total run length (e.g. 30s, 5m, 1h); requires -tps, overrides -n
-wait      per-query reply timeout (seconds) — how long to wait for each answer
-tps       global send rate limit (queries per second across all workers)
-inflight  in-flight queries per DoT/DoH/TCP worker (default 1; lifts per-worker throughput cap)
-ignore    skip recv goroutine, finish on send completion (dns / tcp modes only;
           use when traffic is tapped/mirrored to the target so no reply will arrive)
-v         print version

# fake-source mode (spoofed Ethernet+IPv4/IPv6+UDP frames — or +TCP with -m tcpfake — via libpcap; needs root / cap_net_raw)
-finet     network interface to send on (e.g. eth0)
-fip       source IP / prefix. IPv4 rotates (each worker offsets byte 2 by workerID
           to avoid collisions). An IPv6 literal (e.g. 2001:db8::) switches the whole
           path to IPv6 and generates ::-compressible sources under that prefix; -r
           must then also be IPv6.
           MACs are automatic (no flags): the source MAC is the -finet interface's
           own MAC, and the destination MAC is auto-resolved from -r (ARP for IPv4,
           NDP for IPv6; the default gateway's MAC when -r is off-link).
-rfipv4    sequential spoofed IPv4 sweep per worker (<w>.0.0.1.. via nextIPv4,
           skipping .0/.255 octets, 15M reset cycle — modeled on radius-bomb).
           Fake UDP (-m dns) only; -fip optional (custom starting base); -r must be IPv4.
-rfipv6    sequential spoofed IPv6 sweep per worker (2001:454e:c010:<w>::1.. via
           nextIPv6, incrementing lower 64 bits in place, 15M reset cycle — modeled
           on radius-bomb). Fake UDP (-m dns) only; -fip optional (custom prefix);
           -r must be IPv6.
```

`-m all` ignores `-p` and uses standard ports (53, 53, 853, 443). `-c` is per-protocol — total queries = `4 × c × n`.

### Run for a duration instead of a fixed count

`-timeout` sets how long to stress instead of how many queries to send (it is the
total run length, not the per-query `-t`). The total query count is derived as
`tps × duration` (so `-tps` is required) and split across the workers, which means a
rate-limited run lasts about `-timeout`. `-timeout` overrides `-n`.

```bash
# Hammer 8.8.8.8 at 5000 q/s for 10 minutes
$ dotbomb -m dns -c 8 -timeout 10m -tps 5000 -wait 2 -r 8.8.8.8 -f domains.txt
Duration: 10m0s at 5000 tps
total request: 3000000
```

## Domain list format

One `domain QTYPE` per line:

```
google.com. A
facebook.com. A
example.com. AAAA
example.org. MX
```

The domain and qtype may be separated by any whitespace (spaces or tabs); blank
lines are skipped. A trailing dot is added automatically, so `google.com A` and
`google.com. A` are equivalent. The qtype is case-insensitive and **validated at
startup** — an unknown qtype aborts the run with the offending line number.

Supported qtypes: `A AAAA CNAME MX NS TXT SRV PTR SOA DNSKEY DS CAA NAPTR TLSA SPF ANY` (see `pkg/stress/stress.go` `QType` map).

## Examples

### DNS (UDP)

```bash
$ dotbomb -m dns -c 4 -n 25 -wait 2 -tps 3000 -r 8.8.8.8 -f domains.txt
2026/04/28 13:55:16 DoTBomb start stress...
2026/04/28 13:55:16 Mode: dns
2026/04/28 13:55:16 DNS Server: 8.8.8.8:53

Run Time:	 0.039607s
Concurrency:	 4
Status:		 Finish
======================================================
Send:		 100
  LastTime:	 0.031771s
  AvgTime:	 0.000318s
  Send TPS:	 3148
Recv:		 100
  LastTime:	 0.039525s
  AvgTime:	 0.000395s
  Recv TPS:	 2530
  QType:
    Answer:	 100
    NoAnswer:	 0
    Timeout:	 0
    Other:	 0
```

### DNS (TCP)

DNS-over-TCP (RFC 7766): each query is length-prefixed and answered synchronously.
Queries pipeline over a single TCP connection per worker, like DoT but without TLS,
so `-inflight` lifts per-worker throughput the same way.

```bash
$ dotbomb -m tcp -c 4 -n 25 -wait 2 -tps 3000 -r 8.8.8.8 -f domains.txt
Mode: tcp
DNS Server: 8.8.8.8:53

Run Time:	 0.041273s
Concurrency:	 4
Status:		 Finish
======================================================
Send:		 100
  Send TPS:	 2980
Recv:		 100
  Recv TPS:	 2410
  QType:
    Answer:	 100
    NoAnswer:	 0
    Timeout:	 0
    Other:	 0
```

### DoT

```bash
$ dotbomb -m dot -c 6 -n 20 -wait 3 -tps 6000 -r 8.8.8.8 -f domains.txt
Mode: dot
DNS Server: 8.8.8.8:853

Run Time:	 0.333893s
Concurrency:	 6
Status:		 Finish
======================================================
Send:		 120
  Send TPS:	 367
Recv:		 120
  Recv TPS:	 359
  QType:
    Answer:	 120
```

### DoT with inflight pipelining

The same DoT client is reused across `inflight` inner goroutines per worker — DoT pipelines through routedns's request channel on a single TLS connection, so high inflight values lift throughput without opening more connections.

```bash
# inflight=1 (default, sequential)
$ dotbomb -m dot -c 2 -n 40 -wait 5 -tps 6000 -r 8.8.8.8 -f domains.txt
Send TPS: 190    Recv TPS: 183

# inflight=8 (multiplexed)
$ dotbomb -m dot -c 2 -n 40 -wait 5 -tps 6000 -r 8.8.8.8 -f domains.txt -inflight 8
Send TPS: 1111   Recv TPS: 937
```

### DoH (POST)

```bash
$ dotbomb -m doh -c 6 -n 10 -wait 5 -tps 1000 -r 8.8.8.8 -f domains.txt
Mode: doh Method: POST
DoH Server: https://8.8.8.8:443/dns-query

Run Time:	 0.148052s
Concurrency:	 6
Status:		 Finish
======================================================
Send:		 60
  Send TPS:	 436
Recv:		 60
  Recv TPS:	 405
  QType:
    Answer:	 60
```

### DoH (GET)

```bash
$ dotbomb -m dohg -c 10 -n 5 -wait 10 -tps 1000 -r 1.1.1.1 -f domains.txt
Mode: dohg Method: GET
DoH Server: https://1.1.1.1:443/dns-query{?dns}

Run Time:	 0.073316s
Concurrency:	 10
Status:		 Finish
======================================================
Send:		 50
  Send TPS:	 808
Recv:		 50
  Recv TPS:	 683
  QType:
    Answer:	 50
```

### `-m all` (fan out across DNS + DNSSEC + DoT + DoH)

All four transports run concurrently against the same target. `Send` and `Recv` are combined totals across all four (= `4 × c × n`).

```bash
$ dotbomb -m all -c 4 -n 25 -wait 5 -tps 3000 -r 8.8.8.8 -f domains.txt
Mode: all (DNS + DNSSEC + DoT + DoH)
DNS: 8.8.8.8:53, DNSSEC: 8.8.8.8:53, DoT: 8.8.8.8:853
DoH: https://8.8.8.8:443/dns-query (POST)

Run Time:	 0.357721s
Concurrency:	 4
Status:		 Finish
======================================================
Send:		 400
  Send TPS:	 1143
Recv:		 400
  Recv TPS:	 1119
  QType:
    Answer:	 400
```

### `-ignore` (tapped/mirrored traffic)

When the test target receives traffic via a tap/mirror and won't reply on the source socket, skip the recv path entirely. Run finishes as soon as all sends are done — no idle-watchdog timeout, no `Recv` block in the report. Supported for `-m dns` and `-m tcp`.

```bash
$ dotbomb -m dns -c 4 -n 25 -wait 2 -tps 3000 -r 10.0.0.5 -f domains.txt -ignore
Run Time:	 0.031375s
Status:		 Finish
======================================================
Send:		 100
  Send TPS:	 3193
```

For `-m tcp -ignore`, one TCP connection per worker is opened and length-prefixed queries are written without ever reading a reply. If the target refuses the connection the run still finishes promptly (it never blocks waiting on replies that won't come).

```bash
$ dotbomb -m tcp -c 4 -n 25 -tps 3000 -r 10.0.0.5 -f domains.txt -ignore
Run Time:	 0.001067s
Status:		 Finish
======================================================
Send:		 100
  Send TPS:	 110274
```

### Fake-source mode

Sends spoofed Ethernet+IPv4+UDP frames directly via libpcap (IPv6 too — see [IPv6 fake source](#ipv6-fake-source--fip-as-an-ipv6-prefix) below). Each worker uses its own pcap handle; source IP byte 2 is offset by workerID so workers don't collide. Requires root / `cap_net_raw,cap_net_admin`.

**MACs are automatic — there are no MAC flags.** The source MAC is always the `-finet` interface's own MAC. The destination MAC is auto-resolved from `-r` at startup: **ARP** for an IPv4 `-r`, **NDP** for an IPv6 `-r`, resolving the default gateway's MAC instead when `-r` is off-link. A failure to resolve is fatal (sending with the wrong dst MAC would silently go nowhere), and the resolved MAC is logged as `fake: dst MAC for <ip> -> <mac> (auto)`.

```bash
$ sudo dotbomb -m dns -c 4 -n 1000 -tps 5000 -r 192.0.2.1 -f domains.txt \
    -finet eth0 -fip 10.1.0.1
```

No replies are read in fake mode — the run completes when send count reaches `c × n`.

#### Sequential source sweep (`-rfipv4` / `-rfipv6`)

Modeled on `radius-bomb`'s `nextIPv4` / `nextIPv6`, these flags sweep spoofed
source addresses sequentially per worker (15,000,000-packet reset cycle, zero
per-packet allocations) for fake UDP (`-m dns -finet`) runs:

- `-rfipv4` — worker `w` starts at `<w+1>.0.0.0` (e.g. `1.0.0.1`, `2.0.0.1`, …)
  and advances via `nextIPv4` (skipping `.0` host and `.255` octets). `-fip` is
  optional (if supplied, overrides the starting IPv4 base); `-r` must be IPv4.
- `-rfipv6` — worker `w` starts at `2001:454e:c010:<w+1>::0` and increments the
  lower 64-bit host portion in place via `nextIPv6`. `-fip` is optional (if
  supplied, preserves the custom IPv6 prefix with per-worker `/64` subnet
  offsets); `-r` must be IPv6. (Omit `-rfipv6` and pass `-fip <ipv6>` alone when
  you want the `::-compressible` generator instead.)

The two are mutually exclusive and only affect the fake UDP path (`-m dns -finet`).

```bash
# sequential IPv4 source sweep per worker (1.0.0.1.., 2.0.0.1.., ...)
$ sudo dotbomb -m dns -c 8 -n 1000000 -tps 600000 -r 192.0.2.1 -f domains.txt \
    -finet eth0 -rfipv4

# sequential IPv6 source sweep per worker (2001:454e:c010:1::1.., :2::1.., ...)
$ sudo dotbomb -m dns -c 8 -n 1000000 -tps 600000 -r 2001:db8::53 -f domains.txt \
    -finet eth0 -rfipv6

# sequential IPv6 sweep under a custom prefix
$ sudo dotbomb -m dns -c 8 -n 1000000 -tps 600000 -r 2001:db8::53 -f domains.txt \
    -finet eth0 -fip 2001:db8:: -rfipv6
```

### `-m tcpfake` (raw TCP inject, no handshake — for a mirror feed)

The fake-source path above sends UDP. `-m tcpfake` is its DNS-over-TCP counterpart: it
crafts raw Ethernet+IPv4+TCP frames and injects them via libpcap, bypassing the OS TCP
stack entirely. Nothing is dialed and **no real 3-way handshake happens** — so unlike
`-m tcp -ignore` (which still calls `DialTCP` and completes a real handshake before
skipping replies), this never touches the kernel's TCP state.

Use it when a downstream service consumes tapped/mirrored ("mirror feed") traffic and
reassembles TCP flows. To make each spoofed query reassemble as a real flow, every query
emits the full **client half of a handshake** with fabricated seq/ack numbers, sharing one
spoofed `(src IP, src port)` 4-tuple:

1. `SYN`   (seq = ISN)
2. `ACK`   (seq = ISN+1) — completes the handshake
3. `PSH+ACK` carrying the RFC 7766 length-prefixed DNS query (seq = ISN+1)

Source IP/port rotate per query exactly like the UDP fake path. The IPv4 **and** TCP
checksums are computed per packet (a 0 TCP checksum is invalid on IPv4 and a validating
capture would drop it). No replies are read; the run finishes when send count reaches
`c × n` (each query is 3 packets on the wire but counts as one). Requires `-finet` + `-fip`
+ `-r`, and root / `cap_net_raw,cap_net_admin`.

```bash
$ sudo dotbomb -m tcpfake -c 4 -n 1000 -tps 5000 -r 192.0.2.1 -f domains.txt \
    -finet eth0 -fip 10.1.0.1
```

### IPv6 fake source (`-fip` as an IPv6 prefix)

Both fake paths (fake UDP and `-m tcpfake`) go IPv6 when `-fip` is an IPv6 literal;
`-r` must then also be IPv6. The frames become Ethernet+IPv6+UDP / +TCP, and the L4
checksum is computed per packet over the IPv6 pseudo-header — mandatory on IPv6, where
a 0 UDP checksum is illegal (a computed 0 is sent as `0xFFFF`). IPv6 has no header
checksum.

The spoofed source is **generated to be `::`-compressible**, not fully random: a random
128-bit address almost never has a zero run, so a downstream reassembler's zero-group
(`::`) expansion would never fire. Each source keeps the `-fip` prefix, then a rotating
value is written into the last 1–3 groups with the middle groups left zero — so the run
length (and thus the padding count) varies per query. Use a `/64`-ish prefix like
`2001:db8::` for the cleanest, most-varied `::` output.

```bash
# fake UDP over IPv6 — e.g. to exercise :: zero-padding in a mirror-feed reassembler
$ sudo dotbomb -m dns -c 4 -n 100000 -tps 5000 -r 2001:db8::53 -f domains.txt \
    -finet eth0 -fip 2001:db8::

# tcpfake over IPv6
$ sudo dotbomb -m tcpfake -c 4 -n 100000 -tps 5000 -r 2001:db8::53 -f domains.txt \
    -finet eth0 -fip 2001:db8::
```

Sample generated sources for `-fip 2001:db8::`: `2001:db8::1`, `2001:db8::7c15:e94f`,
`2001:db8::f82a:d29f:cbfa`, `2001:db8::743f`, … — different `::` positions and run
lengths on the wire.
