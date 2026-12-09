package stress

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

// This file is the IPv6 counterpart of arp.go: it resolves a next-hop's MAC via
// NDP (ICMPv6 Neighbor Solicitation → Neighbor Advertisement) instead of ARP.
// ARP has no IPv6 equivalent, so a spoofed-IPv6 run needs this to fill the dst
// MAC when -r is IPv6.

// ndpResolve sends ICMPv6 Neighbor Solicitations for target out of iface and
// returns the responder's MAC from the Neighbor Advertisement. Same short-timeout
// resend loop as arpResolve.
func ndpResolve(iface *net.Interface, target net.IP) (net.HardwareAddr, error) {
	target = target.To16()
	if target == nil {
		return nil, errors.New("ndp: target is not IPv6")
	}
	srcLL := ifaceLinkLocalV6(iface)
	if srcLL == nil {
		return nil, fmt.Errorf("interface %s has no IPv6 address for NDP", iface.Name)
	}

	req, err := buildNeighborSolicitation(iface.HardwareAddr, srcLL, target)
	if err != nil {
		return nil, err
	}

	handle, err := pcap.OpenLive(iface.Name, 65536, true, 200*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("pcap open %s: %w", iface.Name, err)
	}
	defer handle.Close()
	_ = handle.SetBPFFilter("icmp6") // best-effort; we also match in code

	deadline := time.Now().Add(3 * time.Second)
	var nextSend time.Time
	for time.Now().Before(deadline) {
		if time.Now().After(nextSend) {
			if err := handle.WritePacketData(req); err != nil {
				return nil, fmt.Errorf("send NS: %w", err)
			}
			nextSend = time.Now().Add(500 * time.Millisecond)
		}

		data, _, err := handle.ReadPacketData()
		if err != nil {
			continue
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		al := pkt.Layer(layers.LayerTypeICMPv6NeighborAdvertisement)
		if al == nil {
			continue
		}
		na := al.(*layers.ICMPv6NeighborAdvertisement)
		if !na.TargetAddress.Equal(target) {
			continue
		}
		// The advertiser's MAC is the Ethernet source of the NA (and usually also in
		// a target-link-layer-address option); the frame source is always present.
		if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok && len(eth.SrcMAC) == 6 {
			mac := make(net.HardwareAddr, 6)
			copy(mac, eth.SrcMAC)
			return mac, nil
		}
	}
	return nil, errors.New("no NDP advertisement within 3s")
}

// ifaceLinkLocalV6 returns the interface's IPv6 link-local address (fe80::/10),
// falling back to any global IPv6 address it has, or nil when it has none.
func ifaceLinkLocalV6(iface *net.Interface) net.IP {
	addrs, _ := iface.Addrs()
	var fallback net.IP
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP
		if ip.To4() != nil || ip.To16() == nil {
			continue
		}
		if ip.IsLinkLocalUnicast() {
			return ip.To16()
		}
		if fallback == nil {
			fallback = ip.To16()
		}
	}
	return fallback
}

// buildNeighborSolicitation serializes an ICMPv6 Neighbor Solicitation for target:
// Ethernet to the solicited-node multicast MAC, IPv6 from srcLL to the
// solicited-node multicast address (hop limit 255, as NDP requires), carrying the
// source-link-layer-address option. gopacket computes the ICMPv6 checksum.
func buildNeighborSolicitation(srcMAC net.HardwareAddr, srcLL, target net.IP) ([]byte, error) {
	target = target.To16()
	sn := solicitedNodeMulticast(target)

	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       solicitedNodeMAC(target),
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip6 := layers.IPv6{
		Version:    6,
		HopLimit:   255, // NDP packets MUST use 255 or receivers drop them
		NextHeader: layers.IPProtocolICMPv6,
		SrcIP:      srcLL,
		DstIP:      sn,
	}
	icmp := layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeNeighborSolicitation, 0)}
	if err := icmp.SetNetworkLayerForChecksum(&ip6); err != nil {
		return nil, err
	}
	ns := layers.ICMPv6NeighborSolicitation{
		TargetAddress: target,
		Options: layers.ICMPv6Options{{
			Type: layers.ICMPv6OptSourceAddress,
			Data: []byte(srcMAC),
		}},
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip6, &icmp, &ns); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// solicitedNodeMulticast returns ff02::1:ffXX:XXXX for target (its low 24 bits).
func solicitedNodeMulticast(target net.IP) net.IP {
	t := target.To16()
	return net.IP{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0xff, t[13], t[14], t[15]}
}

// solicitedNodeMAC returns the multicast Ethernet address 33:33:ff:XX:XX:XX for
// target's solicited-node group (33:33 + the low 32 bits of the multicast IPv6).
func solicitedNodeMAC(target net.IP) net.HardwareAddr {
	t := target.To16()
	return net.HardwareAddr{0x33, 0x33, 0xff, t[13], t[14], t[15]}
}

// defaultGatewayV6 returns the IPv6 default-route gateway for ifName from
// /proc/net/ipv6_route (Linux); errors on systems without it.
func defaultGatewayV6(ifName string) (net.IP, error) {
	f, err := openProcRouteV6()
	if err != nil {
		return nil, fmt.Errorf("read IPv6 routes: %w", err)
	}
	defer f.Close()
	return parseDefaultGatewayV6(f, ifName)
}

func openProcRouteV6() (io.ReadCloser, error) {
	return os.Open("/proc/net/ipv6_route")
}

// parseDefaultGatewayV6 scans /proc/net/ipv6_route for the default route
// (destination ::/0 with RTF_GATEWAY) on ifName and returns its next hop. Each
// line is: dest destprefix src srcprefix nexthop metric refcnt use flags iface.
func parseDefaultGatewayV6(r io.Reader, ifName string) (net.IP, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		dest, destPrefix, nextHop, flags, iface := fields[0], fields[1], fields[4], fields[8], fields[9]
		if destPrefix != "00" || dest != "00000000000000000000000000000000" {
			continue // default route only
		}
		fl, err := strconv.ParseInt(flags, 16, 64)
		if err != nil || fl&0x2 == 0 { // RTF_GATEWAY
			continue
		}
		if iface != ifName {
			continue
		}
		return hexToIP6(nextHop)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan IPv6 routes: %w", err)
	}
	return nil, fmt.Errorf("no IPv6 default gateway for %s", ifName)
}

// hexToIP6 parses a /proc/net/ipv6_route address: 32 hex chars, network order.
func hexToIP6(h string) (net.IP, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("bad IPv6 route address %q", h)
	}
	ip := make(net.IP, 16)
	copy(ip, b)
	return ip, nil
}
