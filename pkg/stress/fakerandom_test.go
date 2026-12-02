package stress

import (
	"net"
	"testing"
)

// TestRandomFakeIPv4Range checks every draw lands in 1.0.0.0–10.254.254.254 with
// no octet being 0 or 255, across many samples and a few worker seeds.
func TestRandomFakeIPv4Range(t *testing.T) {
	for _, workerID := range []int{0, 1, 7, 63} {
		r := newFakeRand(workerID)
		buf := make(net.IP, 4)
		for range 200000 {
			ip := randomFakeIPv4(r, buf)
			if len(ip) != 4 {
				t.Fatalf("worker %d: expected 4-byte IP, got %d bytes", workerID, len(ip))
			}
			if ip[0] < 1 || ip[0] > 10 {
				t.Fatalf("worker %d: first octet %d out of [1,10] (%v)", workerID, ip[0], ip)
			}
			for o := 1; o < 4; o++ {
				if ip[o] < 1 || ip[o] > 254 {
					t.Fatalf("worker %d: octet %d = %d out of [1,254] (%v)", workerID, o, ip[o], ip)
				}
			}
		}
	}
}

// TestRandomFakeIPv4Varies guards against a stuck generator: consecutive draws
// from one worker must not all be identical.
func TestRandomFakeIPv4Varies(t *testing.T) {
	r := newFakeRand(3)
	buf := make(net.IP, 4)
	first := append(net.IP(nil), randomFakeIPv4(r, buf)...)
	distinct := false
	for range 50 {
		if !randomFakeIPv4(r, buf).Equal(first) {
			distinct = true
			break
		}
	}
	if !distinct {
		t.Fatalf("random IPv4 source did not vary over 50 draws (stuck at %v)", first)
	}
}

// TestRandomFakeIPv6PrefixKept checks the -fip prefix (leading non-zero groups) is
// preserved and the host portion actually varies.
func TestRandomFakeIPv6PrefixKept(t *testing.T) {
	base := net.ParseIP("2001:db8::").To16() // /32-ish prefix, low 96 bits free
	r := newFakeRand(5)

	first := randomFakeIPv6(r, base)
	if first[0] != 0x20 || first[1] != 0x01 || first[2] != 0x0d || first[3] != 0xb8 {
		t.Fatalf("prefix 2001:db8 not preserved: %v", first)
	}

	varied := false
	for i := range 50 {
		ip := randomFakeIPv6(r, base)
		if ip[0] != 0x20 || ip[1] != 0x01 || ip[2] != 0x0d || ip[3] != 0xb8 {
			t.Fatalf("prefix drifted on draw %d: %v", i, ip)
		}
		if !ip.Equal(first) {
			varied = true
		}
	}
	if !varied {
		t.Fatalf("random IPv6 host portion did not vary over 50 draws")
	}
}
