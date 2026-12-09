package stress

import (
	"net"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestHexLEtoIP(t *testing.T) {
	// /proc/net/route stores addresses little-endian: 192.168.0.1 -> 0100A8C0.
	ip, err := hexLEtoIP("0100A8C0")
	if err != nil {
		t.Fatalf("hexLEtoIP: %v", err)
	}
	if !ip.Equal(net.IPv4(192, 168, 0, 1)) {
		t.Fatalf("got %v, want 192.168.0.1", ip)
	}
	if _, err := hexLEtoIP("zzzz"); err == nil {
		t.Fatalf("expected error on bad hex")
	}
}

func TestParseDefaultGateway(t *testing.T) {
	// Real /proc/net/route shape: default route (Destination 00000000) with
	// RTF_UP|RTF_GATEWAY (0003) via 192.168.0.1 on eth0, plus an on-link route.
	const route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"

	gw, err := parseDefaultGateway(strings.NewReader(route), "eth0")
	if err != nil {
		t.Fatalf("parseDefaultGateway: %v", err)
	}
	if !gw.Equal(net.IPv4(192, 168, 0, 1)) {
		t.Fatalf("got gateway %v, want 192.168.0.1", gw)
	}

	if _, err := parseDefaultGateway(strings.NewReader(route), "eth1"); err == nil {
		t.Fatalf("expected no gateway for eth1")
	}
}

func TestBuildARPRequestRoundTrip(t *testing.T) {
	src, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	sender := net.IPv4(10, 0, 0, 2)
	target := net.IPv4(10, 0, 0, 1)

	frame, err := buildARPRequest(src, sender, target)
	if err != nil {
		t.Fatalf("buildARPRequest: %v", err)
	}

	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	eth, _ := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if eth == nil || eth.EthernetType != layers.EthernetTypeARP {
		t.Fatalf("not an ARP ethernet frame: %v", eth)
	}
	if eth.DstMAC.String() != "ff:ff:ff:ff:ff:ff" {
		t.Fatalf("dst MAC = %v, want broadcast", eth.DstMAC)
	}

	arp, _ := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)
	if arp == nil {
		t.Fatalf("no ARP layer")
	}
	if arp.Operation != layers.ARPRequest {
		t.Fatalf("operation = %d, want request", arp.Operation)
	}
	if !net.IP(arp.DstProtAddress).Equal(target) {
		t.Fatalf("target proto = %v, want %v", net.IP(arp.DstProtAddress), target)
	}
	if !net.IP(arp.SourceProtAddress).Equal(sender) {
		t.Fatalf("sender proto = %v, want %v", net.IP(arp.SourceProtAddress), sender)
	}
}
