package stress

import (
	"net"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestSolicitedNodeMulticastAndMAC(t *testing.T) {
	target := net.ParseIP("2001:db8::1:2:3:4")
	sn := solicitedNodeMulticast(target)
	want := net.ParseIP("ff02::1:ff03:4")
	if !sn.Equal(want) {
		t.Fatalf("solicited-node = %v, want %v", sn, want)
	}

	mac := solicitedNodeMAC(target)
	t16 := target.To16()
	wantMAC := net.HardwareAddr{0x33, 0x33, 0xff, t16[13], t16[14], t16[15]}
	if mac.String() != wantMAC.String() {
		t.Fatalf("multicast MAC = %v, want %v", mac, wantMAC)
	}
}

func TestHexToIP6(t *testing.T) {
	ip, err := hexToIP6("20010db8000000000000000000000001")
	if err != nil {
		t.Fatalf("hexToIP6: %v", err)
	}
	if !ip.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("got %v, want 2001:db8::1", ip)
	}
	if _, err := hexToIP6("deadbeef"); err == nil {
		t.Fatalf("expected error on short hex")
	}
}

func TestParseDefaultGatewayV6(t *testing.T) {
	// default route (::/0, prefix 00) via fe80::1 on eth0, RTF_UP|RTF_GATEWAY (0003),
	// plus an on-link route that must be skipped.
	gwHex := "fe800000000000000000000000000001"
	onlink := "20010db8000000000000000000000000"
	route := strings.Join([]string{
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 " + gwHex + " 00000400 00000000 00000000 00000003 eth0",
		onlink + " 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 eth0",
	}, "\n") + "\n"

	gw, err := parseDefaultGatewayV6(strings.NewReader(route), "eth0")
	if err != nil {
		t.Fatalf("parseDefaultGatewayV6: %v", err)
	}
	if !gw.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("gateway = %v, want fe80::1", gw)
	}

	if _, err := parseDefaultGatewayV6(strings.NewReader(route), "eth1"); err == nil {
		t.Fatalf("expected no gateway for eth1")
	}
}

func TestBuildNeighborSolicitationRoundTrip(t *testing.T) {
	src, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	srcLL := net.ParseIP("fe80::aabb:ccff:fedd:eeff")
	target := net.ParseIP("2001:db8::53")

	frame, err := buildNeighborSolicitation(src, srcLL, target)
	if err != nil {
		t.Fatalf("buildNeighborSolicitation: %v", err)
	}

	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	eth, _ := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if eth == nil || eth.EthernetType != layers.EthernetTypeIPv6 {
		t.Fatalf("not an IPv6 ethernet frame: %v", eth)
	}
	if eth.DstMAC.String() != solicitedNodeMAC(target).String() {
		t.Fatalf("dst MAC = %v, want solicited-node multicast", eth.DstMAC)
	}

	ip6, _ := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	if ip6 == nil || ip6.HopLimit != 255 {
		t.Fatalf("hop limit = %v, want 255 (NDP requirement)", ip6)
	}

	ns, _ := pkt.Layer(layers.LayerTypeICMPv6NeighborSolicitation).(*layers.ICMPv6NeighborSolicitation)
	if ns == nil {
		t.Fatalf("no Neighbor Solicitation layer")
	}
	if !ns.TargetAddress.Equal(target) {
		t.Fatalf("NS target = %v, want %v", ns.TargetAddress, target)
	}
}
