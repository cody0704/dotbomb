# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`dotbomb` is a DNS stress-test CLI. It drives load against a target resolver over
several transports — plain DNS (UDP), DNS-over-TCP, DNSSEC, DoT, DoH (POST/GET) —
plus a `-m all` fan-out and an optional libpcap-based fake-source mode that emits
spoofed Ethernet+IPv4/IPv6+UDP frames. See `README.md` for the full flag reference and
example invocations.

Naming gotcha: the Go module is `github.com/acom-networks/dnsbomb`, the binary and
tool are `dotbomb`, and the Makefile macOS target is spelled `drawin` (intentional —
do not "fix" it; the README calls this out).

## Commands

```bash
# Plain build (needs libpcap + cgo for the fake-source path)
go build -o bin/dotbomb ./cmd/dotbomb

# Cross-compile + zip into bin/ (sets CGO_ENABLED=1, injects version via -ldflags)
make linux        # linux/amd64
make windows      # windows/amd64
make drawin       # darwin/amd64

# Tests / benchmarks (all live in pkg/stress)
go test ./pkg/stress/
go test -race -run TestDNSCompletesOnSmallRun ./pkg/stress/   # single test, race-checked
go test -bench . ./pkg/stress/

go vet ./...
gofmt -l cmd/ pkg/ test/

# Run (see README for all flags)
./bin/dotbomb -m dns -c 4 -n 25 -t 2 -tps 3000 -r 8.8.8.8 -f domains.txt
```

cgo/libpcap is required only because `gopacket/pcap` (fake-source mode) needs it.
Install: `libpcap-dev` (Debian), `libpcap-devel` (RHEL), or `brew install libpcap`
(macOS). A plain `go build` of the whole module still pulls in pcap, so the dev host
needs libpcap headers present.

## Architecture

### Layout

- `cmd/dotbomb/flag.go` — CLI flag parsing, validation, and default-port selection,
  exposed as `parseFlags()` (called from `main`, not `init()`, so test binaries don't
  trip `flag.Parse` on their own `-test.*` flags). All input validation lives here
  (mode whitelist, fake mode requiring `-r`, `-ignore` only with
  `-m dns` or `-m tcp`, `-m tcpfake` requiring `-finet` + `-fip` + `-r`, and — for
  tcpfake — `-fip`/`-r` being the same address family since an IPv6 `-fip` selects the
  IPv6 fake path; plus `-rfipv4`/`-rfipv6` (random spoofed source, fake UDP / `-m dns`
  only) being mutually exclusive and matching `-r`'s family, with `-rfipv4` not needing
  `-fip` and `-rfipv6` needing it as the IPv6 prefix). Duration mode (`-timeout 5m`, distinct from the per-query `-wait`) is sugar:
  `queriesPerWorker` derives `-n` from `tps × duration ÷ (protocols × c)`, so the
  normal count-based run lasts ~`-timeout`; it requires `-tps` (the count can't be
  derived otherwise) and overrides `-n`.
- `cmd/dotbomb/main.go` — orchestration: loads/validates the domain list, builds the
  rate limiter, computes `Expected`, launches one goroutine per transport, collects
  statuses, and prints the report. In fake mode it also resolves the frame MACs
  (`resolveFakeMACs`) — there are no MAC flags: the source MAC is always the `-finet`
  interface's own MAC, and the dst MAC is auto-resolved from `-r` via
  `stress.ResolveTargetMAC`. A resolution failure is fatal (wrong dst MAC = frames go
  nowhere); the resolved MAC is logged.
- `pkg/stress/arp.go` + `pkg/stress/ndp.go` — `ResolveTargetMAC`: finds the dst MAC for
  `-r` out of `-finet` (the target's own MAC when on-link, else the default gateway's).
  IPv4 uses ARP (`arp.go`, gateway from `/proc/net/route`); IPv6 uses NDP — an ICMPv6
  Neighbor Solicitation to the solicited-node multicast, reading the advertiser's MAC off
  the Neighbor Advertisement (`ndp.go`, gateway from `/proc/net/ipv6_route`). Both use a
  short-timeout pcap handle with a resend loop. Pure helpers (`onLink`,
  `parseDefaultGateway`/`parseDefaultGatewayV6`, `hexLEtoIP`/`hexToIP6`, `buildARPRequest`,
  `solicitedNodeMulticast`/`solicitedNodeMAC`, `buildNeighborSolicitation`) are
  unit-tested; the live ARP/NDP send/recv needs root + an interface.
- `pkg/stress/` — the engine. One file per transport (`dns.go`, `tcp.go`,
  `dnssec.go`, `dot.go`, `doh.go`) plus `stress.go` for shared state and helpers.
  `tcp.go` (DNS-over-TCP) mirrors `dot.go`'s structure — same routedns pipeline and
  per-worker `inflight` fan-out — but uses `rdns.NewDNSClient(..., "tcp", ...)`
  instead of a TLS client, so it's a synchronous request→response transport. Under
  `-ignore` it can't use that pipeline (which blocks per query waiting for a reply),
  so it switches to a send-only path (`tcpSendOnly`) that writes length-prefixed
  frames and finishes send-driven — with a `WaitGroup` watcher firing `SignalDone`
  when all workers exit, so a refused connection can't hang `main` on `DoneChan`
  (same safety net as `dns.go`'s `fakeWG`).
- `pkg/stress/tcpfake.go` — the no-handshake TCP injector (`-m tcpfake`), the
  DNS-over-TCP analogue of `dns.go`'s fake-source UDP path. It crafts raw
  Ethernet+IPv4+TCP frames with gopacket and injects via pcap, bypassing the OS TCP
  stack — nothing is dialed, so unlike `-m tcp -ignore` (which still does a real
  `DialTCP` handshake) no kernel TCP state is touched. Per query it emits the full
  client half of a handshake — `SYN`, `ACK`, then a `PSH+ACK` carrying the
  length-prefixed DNS message — with fabricated per-flow seq/ack (`isn = workerID<<24 ^
  curr*2654435761`, `ack = isn ^ 0x5a5a5a5a`) sharing one spoofed `(src IP, src port)`
  4-tuple so a mirror-feed reassembler groups them into one flow. Use case: feeding a
  service that consumes tapped/mirrored traffic. Reuses the fake-UDP helpers
  (`startingFakeIP`/`nextIPv4` for source rotation, `sendFakeFrame` for ENOBUFS retry,
  `fakeWG` for the early-exit `SignalDone`). Two checksum gotchas, both handled in
  `patchFakeTCPFrame`: (1) the TCP checksum is **mandatory** on IPv4 (a 0 checksum is
  invalid — unlike the UDP fake path, which legally leaves it 0), so it's recomputed
  per packet over the pseudo-header; (2) gopacket pads short frames (the payload-less
  SYN/ACK) up to the 60-byte Ethernet minimum, so the TCP segment length for the
  checksum must come from the IPv4 total-length field (offset 16), **not** `len(dst[34:])`,
  or the pad bytes overstate the pseudo-header length and corrupt the checksum.
  `SendCount` counts queries, not packets (one query = 3 frames), so `Expected = C*n`
  is unchanged. `TestFakeTCPFrameRoundTrip` parses each crafted frame back and validates
  both checksums without a live interface.
- `pkg/stress/fakev6.go` — the IPv6 counterparts of **both** fake paths, selected by
  address family: when `-fip` is an IPv6 literal (`parseFakeIPv6`), `dns.go` and
  `tcpfake.go` switch to `buildFakeFrames6`/`patchFakeFrame6` (UDP) and
  `buildFakeTCPFrames6`/`patchFakeTCPFrame6` (TCP), and `-r` must match family. Two IPv6
  facts drive this file: (1) IPv6 has **no header checksum**, but the L4 checksum is
  **mandatory** — `checksum6` computes it over the IPv6 pseudo-header for both UDP and
  TCP; a computed-0 UDP checksum is sent as `0xFFFF` (0 means "none", illegal on IPv6),
  while a 0 TCP checksum is left as-is (valid). Same pad-safe trick as the IPv4 TCP path:
  the L4 segment length comes from the IPv6 payload-length field (offset 18), not
  `len(dst[54:])`. (2) The spoofed source is generated **`::`-compressible** by
  `nextFakeIPv6`, not random: it keeps the `-fip` prefix and writes a rotating value into
  the last 1–3 groups (`fakeV6TailGroups`) with the middle groups zero, so the `::` run
  length varies per query — the point is to exercise a downstream reassembler's
  zero-group expansion, which a random 128-bit source (no zero run) never would. The IPv4
  paths are untouched; the worker loops in `dns.go`/`tcpfake.go` branch on `fakeV6` per
  packet (`tcpfake.go`'s `patchTCPFlow` dispatches the SYN/ACK/data patch by family).
  `TestFakeUDP6FrameRoundTrip`/`TestFakeTCP6FrameRoundTrip` validate the IPv6 checksums
  and `TestNextFakeIPv6Compressible` the generator, all without a live interface.
- `test/` — standalone manual helper servers (a TLS listener, an HTTPS `/dns-query`
  handler, a raw pcap sender) used for hand-testing against localhost. These are
  `package main` programs, **not** Go unit tests.

### Run lifecycle and the singleton-state contract

The whole engine coordinates through **package-level globals** in `stress.go`
(`Result`, `StatusChan`, `DoneChan`, `doneOnce`). The package is therefore **not
reentrant — exactly one stress run per process.** Tests that drive a real run (e.g.
`dns_integration_test.go`) mutate these globals and rely on running alone.

The completion protocol, which spans `main.go` + every transport file:

1. `main` sets `bomb.Expected = statusN * C * T`, where `statusN` is 4 for `-m all`
   (all four transports tally into the *same* singleton `Result`) and 1 otherwise.
2. Each transport's receive path tallies outcomes into `Result`'s atomic counters.
   `Result.Processed()` = Ans + NoAns + Timeout + Other.
3. `MaybeSignalDone(Expected)` calls `SignalDone()` once `Processed() >= Expected`;
   `SignalDone` closes `DoneChan` exactly once (via `doneOnce`) so all transports in
   `-m all` unblock together.
4. Each transport goroutine reports one status into the buffered `StatusChan`
   (0 = finished, 1 = idle-timeout). `main` reads `statusN` statuses and reports the
   worst (timeout > finish); a signal (`SIGINT`/etc.) reports `Cancel`.

### Counter flushing — the load-bearing detail

Receive paths accumulate counts in **goroutine-local** variables and flush to the
shared atomics in batches, to keep atomic contention off the hot path. There is a
critical asymmetry:

- **UDP (`drainUDPReplies` in `stress.go`, shared by DNS + DNSSEC)** loops on
  `ipv4.ReadBatch` (one recvmmsg per up-to-`recvBatch` packets on Linux; one packet
  per call elsewhere — same no-build-tags pattern as the send side) forever, with no
  natural termination. It flushes on size (`flushSize`) **or** on a read-deadline
  timeout (`flushInterval`). The time-based flush is essential: a run receiving fewer
  than `flushSize` replies (the common case) must still publish its tallies and signal
  completion, otherwise the run stalls until the idle watchdog fires and falsely
  reports a timeout with zero recv counts. (This was a real regression — see
  `TestDNSCompletesOnSmallRun`.) When touching this, preserve the size-or-time flush.
  To decide answered-vs-not it reads each reply's ANCOUNT (bytes 6-7) directly rather
  than `dns.Msg.Unpack` — full parse cost ~167ns and 7 allocs per packet, the header
  read is ~0 allocs (`BenchmarkRecvAncount`).
- **DoT/DoH** issue synchronous request→response per query inside a worker loop that
  *does* terminate after `TotalRequest` iterations, so a guaranteed final flush after
  the loop publishes the last partial batch. They only need a size threshold.

### Idle watchdog

`watchIdle(done, idle)` (in `stress.go`) is the per-transport timeout. It polls
`Result.Processed()` and returns `true` only if no progress is made for `idle`
(= `-wait` seconds). This replaced earlier per-goroutine `timer.Reset` calls, which were
a data race when many receivers reset one shared timer. Send-driven modes
(`-ignore`, fake) bypass the watchdog entirely and finish on `DoneChan`.

### Rate limiting

A single `golang.org/x/time/rate.Limiter` is shared across all workers. `main` sets
its **burst** to `min(stress.MaxBatch, max(1, tps))` — it tracks `tps` (capped at
`MaxBatch`, floored at 1) rather than being a flat 100. This matters: the burst is the
size of the initial token bucket, so a burst larger than the whole run lets every
query drain instantly and the rate limit never engages (a flat-100 burst made
`-timeout 10s -tps 3` finish in 0.2s instead of 10s). Every transport uses
`limiter.Burst()` as its send batch size and calls `WaitN(batch)` **before** sending,
so the request never exceeds the burst (which would make `WaitN` error and silently
bypass the limit) and send-driven completion reflects the paced timeline. `MaxBatch`
is now just the cap on burst/batch size; keep any per-transport wait sized by
`limiter.Burst()`, not a hardcoded constant.

### Send paths

Queries are packed once into `prePacked [][]byte` before the hot loop (`Pack()` is
expensive). DNS has two send paths selected by `b.FakeIF`:

- **Real socket**: `net.DialUDP` per worker with large read/write buffers; sends go
  through `sendUDPBatched` (in `stress.go`), which groups up to `MaxBatch` packets per
  `batchSender.send` (`udpsend.go`). `batchSender` uses `x/net/ipv4.WriteBatch` — no
  build tags: on Linux that is one `sendmmsg` syscall per batch, and on other platforms
  WriteBatch documents that it "writes only a single message", so the loop advances by
  the returned count and ends up sending one packet per iteration. A WriteBatch error
  falls back to plain `conn.Write` for the remainder. A separate receive goroutine runs
  `drainUDPReplies`.
- **Fake source** (`-finet`): one complete Ethernet+IPv4+UDP frame per query is built
  once via gopacket (`buildFakeFrames` in `fakesend.go`); each worker owns a pcap
  handle and, per packet, only patches the source IP, source port and IPv4 checksum
  into a scratch buffer (`patchFakeFrame`) — no re-serialize, and the UDP checksum is
  left 0 (legal for IPv4), so the payload isn't re-checksummed. ~9× cheaper per packet
  (`BenchmarkFakeSerializeOld` vs `BenchmarkFakePatchNew`). By default the source IP
  rotates via `startingFakeIP`/`nextIPv4` (byte 2 offset by workerID to avoid worker
  collisions); with `-rfipv4`/`-rfipv6` (`fakerandom.go`) each packet instead draws a
  random source from a per-worker PRNG — v4 uniform over `1.0.0.0–10.254.254.254` (no
  0/255 octet), v6 keeping the `-fip` prefix with random host bits (not `::`-compressible,
  the deliberate opposite of `nextFakeIPv6`). No replies are read; the run is send-driven. A `fakeWG` watcher calls `SignalDone` if
  all fake workers exit early (bad interface/MAC) so `main` never hangs. MAC/IP parsing
  and frame building happen once before the worker loop; a setup error skips launching
  any fake worker. Each write goes through `sendFakeFrame` (`fakesend.go`), which
  retries on ENOBUFS ("No buffer space available") instead of dropping the packet:
  macOS/BSD expose a small interface output queue behind the BPF write path, so a fast
  injector fills it and `pcap_sendpacket` returns ENOBUFS. It yields/backs off until the
  queue drains (self-pacing to the NIC), giving up only after `fakeSendBudget`. Linux's
  larger NIC queues rarely trip this. gopacket surfaces the error as a plain pcap string,
  not a typed `syscall.Errno`, so the match is a substring check. Both fake paths inject
  one frame per `pcap.WritePacketData` (via `sendFakeFrame`). An L2 batched-TX fast path
  (Linux `AF_PACKET` + one `sendmmsg` per batch, the analogue of the real-socket UDP
  `WriteBatch`) was built and benchmarked, but measured **slower** than per-frame pcap,
  so it was removed — don't re-add it without numbers showing a win on the target host.

DoT/DoH reuse a single routedns client per worker and fan out `inflight` inner
goroutines over it — DoT pipelines on one TLS connection, DoH multiplexes via HTTP/2.
Both use `InsecureSkipVerify` by design (the tool targets arbitrary IPs).

## Conventions

- Domain list format is `domain. QTYPE` per line (e.g. `google.com. A`). `main.go`
  validates each QTYPE against `stress.QType` at load and normalizes names with
  `dns.Fqdn`; an unknown qtype is a fatal error with a line number.
- Comments in the codebase are a mix of English and Chinese; commit messages are
  often Chinese. Match the surrounding file.
- Work happens on feature branches merged into `master` (not direct commits to
  `master`).
