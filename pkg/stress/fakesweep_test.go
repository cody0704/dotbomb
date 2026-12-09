package stress

import (
	"encoding/binary"
	"net"
	"testing"
)

// TestNextIPv4SkipsReservedOctets verifies radius-bomb's nextIPv4 semantics:
// advances sequentially in place while skipping .0 host and .255 octets.
func TestNextIPv4SkipsReservedOctets(t *testing.T) {
	ip := sweepStartIPv4("", 0) // 1.0.0.0
	if !ip.Equal(net.IPv4(1, 0, 0, 0)) {
		t.Fatalf("worker 0 start = %v, want 1.0.0.0", ip)
	}

	nextIPv4(ip)
	if !ip.Equal(net.IPv4(1, 0, 0, 1)) {
		t.Fatalf("first step = %v, want 1.0.0.1", ip)
	}

	// Jump to 1.0.0.254 -> next must skip .255 and .0 and land on 1.0.1.1.
	ip = net.IP{1, 0, 0, 254}
	nextIPv4(ip)
	if !ip.Equal(net.IPv4(1, 0, 1, 1)) {
		t.Fatalf("after 1.0.0.254 = %v, want 1.0.1.1", ip)
	}

	// Jump to 1.0.254.254 -> next must skip ip[2]==255 and land on 1.1.0.1.
	ip = net.IP{1, 0, 254, 254}
	nextIPv4(ip)
	if !ip.Equal(net.IPv4(1, 1, 0, 1)) {
		t.Fatalf("after 1.0.254.254 = %v, want 1.1.0.1", ip)
	}

	// Jump to 1.254.254.254 -> next must skip ip[1]==255 and land on 2.0.0.1.
	ip = net.IP{1, 254, 254, 254}
	nextIPv4(ip)
	if !ip.Equal(net.IPv4(2, 0, 0, 1)) {
		t.Fatalf("after 1.254.254.254 = %v, want 2.0.0.1", ip)
	}

	// Sweep a chunk and verify no octet hits forbidden values.
	ip = sweepStartIPv4("", 2) // 3.0.0.0
	for range 100000 {
		nextIPv4(ip)
		if ip[0] == 0 || ip[0] == 255 || ip[1] == 255 || ip[2] == 255 || ip[3] == 0 || ip[3] == 255 {
			t.Fatalf("nextIPv4 produced invalid octet: %v", ip)
		}
	}
}

// TestSweepStartIPv4 verifies default (radius-bomb style) and custom -fip starts,
// including skipping loopback 127.0.0.0/8 when worker count is large.
func TestSweepStartIPv4(t *testing.T) {
	// Default (no -fip): worker 0 -> 1.0.0.0, worker 1 -> 2.0.0.0, worker 126 -> 128.0.0.0 (skips 127).
	if got := sweepStartIPv4("", 0); !got.Equal(net.IPv4(1, 0, 0, 0)) {
		t.Errorf("worker 0 = %v, want 1.0.0.0", got)
	}
	if got := sweepStartIPv4("", 1); !got.Equal(net.IPv4(2, 0, 0, 0)) {
		t.Errorf("worker 1 = %v, want 2.0.0.0", got)
	}
	if got := sweepStartIPv4("", 126); !got.Equal(net.IPv4(128, 0, 0, 0)) {
		t.Errorf("worker 126 = %v, want 128.0.0.0 (skipping loopback 127)", got)
	}

	// Custom /8 base: offsets byte 1 per worker, staying inside 10.0.0.0/8.
	if got := sweepStartIPv4("10.0.0.0", 0); !got.Equal(net.IPv4(10, 0, 0, 0)) {
		t.Errorf("10.0.0.0 worker 0 = %v, want 10.0.0.0", got)
	}
	if got := sweepStartIPv4("10.0.0.0", 3); !got.Equal(net.IPv4(10, 3, 0, 0)) {
		t.Errorf("10.0.0.0 worker 3 = %v, want 10.3.0.0", got)
	}

	// Custom /16 base: offsets byte 2 per worker.
	if got := sweepStartIPv4("192.168.0.0", 2); !got.Equal(net.IPv4(192, 168, 2, 0)) {
		t.Errorf("192.168.0.0 worker 2 = %v, want 192.168.2.0", got)
	}
}

// TestStartingFakeIPHandlesZeroOctet guards against Go's negative remainder
// when fakeIP has ip[2] == 0 (e.g. 10.1.0.1).
func TestStartingFakeIPHandlesZeroOctet(t *testing.T) {
	if got := startingFakeIP("10.1.0.1", 0); !got.Equal(net.IPv4(10, 1, 0, 1)) {
		t.Errorf("startingFakeIP(10.1.0.1, 0) = %v, want 10.1.0.1", got)
	}
	if got := startingFakeIP("10.1.0.1", 1); !got.Equal(net.IPv4(10, 1, 1, 1)) {
		t.Errorf("startingFakeIP(10.1.0.1, 1) = %v, want 10.1.1.1", got)
	}
	if got := startingFakeIP("10.1.254.1", 1); !got.Equal(net.IPv4(10, 1, 0, 1)) {
		t.Errorf("startingFakeIP(10.1.254.1, 1) = %v, want 10.1.0.1 (never 255)", got)
	}
}

// TestNextIPv6AndSweepStart verifies radius-bomb's nextIPv6 semantics:
// default prefix 2001:454e:c010:<worker+1>::0, custom -fip prefix with per-worker
// /64 subnet offset, and in-place increment strictly within the lower 64 bits.
func TestNextIPv6AndSweepStart(t *testing.T) {
	// Default (no -fip): matches radius-bomb's 2001:454e:c010:<instanceNo>::0.
	ip := sweepStartIPv6("", 0)
	if !ip.Equal(net.ParseIP("2001:454e:c010:1::0")) {
		t.Fatalf("worker 0 start = %v, want 2001:454e:c010:1::", ip)
	}
	if got := sweepStartIPv6("", 9); !got.Equal(net.ParseIP("2001:454e:c010:a::0")) {
		t.Fatalf("worker 9 start = %v, want 2001:454e:c010:a::", got)
	}

	nextIPv6(ip)
	if !ip.Equal(net.ParseIP("2001:454e:c010:1::1")) {
		t.Fatalf("first nextIPv6 = %v, want 2001:454e:c010:1::1", ip)
	}

	// Carry across byte boundaries inside the lower 64 bits.
	ip = net.ParseIP("2001:454e:c010:1::ff").To16()
	nextIPv6(ip)
	if !ip.Equal(net.ParseIP("2001:454e:c010:1::100")) {
		t.Fatalf("after ::ff = %v, want ::100", ip)
	}

	// Overflow of lower 64 bits must NOT spill into the upper 64-bit network prefix.
	ip = net.ParseIP("2001:454e:c010:1:ffff:ffff:ffff:ffff").To16()
	nextIPv6(ip)
	if !ip.Equal(net.ParseIP("2001:454e:c010:1::")) {
		t.Fatalf("after lower-64 overflow = %v, want prefix preserved (2001:454e:c010:1::)", ip)
	}

	// Custom -fip prefix: preserves /48 and offsets group 3 by workerID.
	c0 := sweepStartIPv6("2001:db8::", 0)
	c2 := sweepStartIPv6("2001:db8::", 2)
	if !c0.Equal(net.ParseIP("2001:db8::")) {
		t.Errorf("custom worker 0 = %v, want 2001:db8::", c0)
	}
	if !c2.Equal(net.ParseIP("2001:db8:0:2::")) {
		t.Errorf("custom worker 2 = %v, want 2001:db8:0:2::", c2)
	}
	for range 500 {
		nextIPv6(c2)
	}
	if binary.BigEndian.Uint16(c2[0:2]) != 0x2001 || binary.BigEndian.Uint16(c2[2:4]) != 0x0db8 || binary.BigEndian.Uint16(c2[6:8]) != 2 {
		t.Errorf("prefix drifted after 500 steps: %v", c2)
	}
	if binary.BigEndian.Uint16(c2[14:16]) != 500 {
		t.Errorf("low 16 bits after 500 steps = %d, want 500", binary.BigEndian.Uint16(c2[14:16]))
	}
}
