package stress

import (
	"math/rand/v2"
	"net"
)

// This file holds the random spoofed-source generators used by the fake UDP path
// (-m dns -finet) when -rfipv4 / -rfipv6 are set. Unlike the deterministic
// rotation (nextIPv4) and the ::-compressible v6 generator (nextFakeIPv6), these
// draw an independent random source per packet:
//   - -rfipv4: uniform over 1.0.0.0 – 10.254.254.254, with every octet kept in
//     1..254 so none is 0 or 255 (no network/broadcast octets).
//   - -rfipv6: keeps the -fip prefix and randomises the whole host portion (NOT
//     biased toward a :: run — that's what nextFakeIPv6 is for).

// -rfipv4 range: the first octet spans [1,10] (so 1.0.0.0 – 10.x.x.x); the other
// three octets span [1,254], giving 1.1.1.1 – 10.254.254.254 with no 0/255 octet.
const (
	rfipv4FirstMin = 1
	rfipv4FirstMax = 10
)

// newFakeRand returns a per-worker PRNG seeded from workerID. Each fake worker
// owns one so draws are independent and never share (hence never lock) a global
// source; math/rand/v2's PCG is cheap and mutex-free. The stream only needs to be
// well-spread, not cryptographic — these are spoofed source addresses.
func newFakeRand(workerID int) *rand.Rand {
	return rand.New(rand.NewPCG(uint64(workerID)*0x9E3779B97F4A7C15+1, 0xDA3E39CB94B95BDB))
}

// randomFakeIPv4 overwrites dst4 (len 4, reused across calls to avoid a per-packet
// allocation) with a random source in 1.0.0.0–10.254.254.254, every octet in
// 1..254. Returns dst4 for convenience.
func randomFakeIPv4(r *rand.Rand, dst4 net.IP) net.IP {
	dst4[0] = byte(rfipv4FirstMin + r.IntN(rfipv4FirstMax-rfipv4FirstMin+1)) // 1..10
	dst4[1] = byte(1 + r.IntN(254))                                          // 1..254
	dst4[2] = byte(1 + r.IntN(254))
	dst4[3] = byte(1 + r.IntN(254))
	return dst4
}

// randomFakeIPv6 returns a fresh 16-byte source that keeps base's leading non-zero
// 16-bit groups as the network prefix (same prefix rule as nextFakeIPv6) and fills
// every byte after them with random bits. The host portion is fully random, so the
// result generally has no :: run — use nextFakeIPv6 instead when you want a
// compressible source. A fresh slice is returned each call because the caller may
// mutate it (collision fixup) and patchFakeFrame6 only reads it.
func randomFakeIPv6(r *rand.Rand, base net.IP) net.IP {
	ip := make(net.IP, 16)
	copy(ip, base.To16())

	lastNZ := -1
	for g := range 8 {
		if ip[2*g] != 0 || ip[2*g+1] != 0 {
			lastNZ = g
		}
	}
	for b := (lastNZ + 1) * 2; b < 16; b++ {
		ip[b] = byte(r.UintN(256))
	}
	return ip
}
