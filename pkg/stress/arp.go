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

// openProcRoute opens the Linux routing table. Split out so tests can exercise
// parseDefaultGateway with fixture data instead of the live file.
func openProcRoute() (io.ReadCloser, error) {
	return os.Open("/proc/net/route")
}

// ResolveTargetMAC finds the destination MAC to write into spoofed frames aimed
// at targetIP and sent out ifName. If targetIP is on the interface's link it
// resolves the target directly; otherwise it resolves the default gateway (the
// next hop). IPv4 uses ARP, IPv6 uses NDP (see ndp.go). Needs the same
// root/cap_net_raw as the injector, since it opens a pcap handle.
func ResolveTargetMAC(ifName, targetIP string) (net.HardwareAddr, error) {
	tip := net.ParseIP(targetIP)
	if tip == nil {
		return nil, fmt.Errorf("invalid target IP %q", targetIP)
	}

	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifName, err)
	}
	if len(iface.HardwareAddr) == 0 {
		return nil, fmt.Errorf("interface %s has no MAC", ifName)
	}

	if v4 := tip.To4(); v4 != nil {
		nextHop := v4
		if !onLink(iface, v4) {
			gw, err := defaultGateway(ifName)
			if err != nil {
				return nil, fmt.Errorf("%s is off-link and IPv4 gateway lookup failed: %w", targetIP, err)
			}
			nextHop = gw
		}
		return arpResolve(iface, ifaceIPv4(iface), nextHop)
	}

	// IPv6 → NDP
	t16 := tip.To16()
	nextHop := t16
	if !onLink(iface, t16) {
		gw, err := defaultGatewayV6(ifName)
		if err != nil {
			return nil, fmt.Errorf("%s is off-link and IPv6 gateway lookup failed: %w", targetIP, err)
		}
		nextHop = gw
	}
	return ndpResolve(iface, nextHop)
}

// ifaceIPv4 returns the interface's first IPv4 address (for the ARP request's
// sender field), or 0.0.0.0 when it has none (a valid ARP-probe sender).
func ifaceIPv4(iface *net.Interface) net.IP {
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if v4 := ipnet.IP.To4(); v4 != nil {
				return v4
			}
		}
	}
	return net.IPv4zero.To4()
}

// onLink reports whether ip falls inside one of the interface's own subnets.
func onLink(iface *net.Interface, ip net.IP) bool {
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

// defaultGateway returns the IPv4 default-route gateway for ifName by reading the
// Linux routing table (/proc/net/route). Returns an error on systems without it
// (e.g. macOS), where the caller reports that it couldn't resolve the dst MAC.
func defaultGateway(ifName string) (net.IP, error) {
	f, err := openProcRoute()
	if err != nil {
		return nil, fmt.Errorf("read routes: %w", err)
	}
	defer f.Close()
	return parseDefaultGateway(f, ifName)
}

// parseDefaultGateway scans /proc/net/route content for the default route
// (destination 0.0.0.0 with the RTF_GATEWAY flag) on ifName and returns its
// gateway address. Split out from defaultGateway so it can be unit-tested.
func parseDefaultGateway(r io.Reader, ifName string) (net.IP, error) {
	sc := bufio.NewScanner(r)
	sc.Scan() // header: Iface Destination Gateway Flags ...
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		iface, dest, gw, flags := fields[0], fields[1], fields[2], fields[3]
		if dest != "00000000" { // default route only
			continue
		}
		fl, err := strconv.ParseInt(flags, 16, 64)
		if err != nil || fl&0x2 == 0 { // RTF_GATEWAY
			continue
		}
		if iface != ifName {
			continue
		}
		return hexLEtoIP(gw)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan routes: %w", err)
	}
	return nil, fmt.Errorf("no default gateway for %s", ifName)
}

// hexLEtoIP parses a /proc/net/route address: 8 hex chars, little-endian bytes.
func hexLEtoIP(h string) (net.IP, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return nil, fmt.Errorf("bad route address %q", h)
	}
	return net.IPv4(b[3], b[2], b[1], b[0]).To4(), nil
}

// arpResolve sends ARP requests for target out of iface and waits for the reply,
// returning the sender's MAC. It uses a short pcap read timeout so the loop can
// re-send and honour the overall deadline without a background goroutine.
func arpResolve(iface *net.Interface, senderIP, target net.IP) (net.HardwareAddr, error) {
	handle, err := pcap.OpenLive(iface.Name, 65536, true, 200*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("pcap open %s: %w", iface.Name, err)
	}
	defer handle.Close()
	_ = handle.SetBPFFilter("arp") // best-effort; we also match in code

	req, err := buildARPRequest(iface.HardwareAddr, senderIP, target)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(3 * time.Second)
	var nextSend time.Time // zero => send immediately
	for time.Now().Before(deadline) {
		if time.Now().After(nextSend) {
			if err := handle.WritePacketData(req); err != nil {
				return nil, fmt.Errorf("send ARP: %w", err)
			}
			nextSend = time.Now().Add(500 * time.Millisecond)
		}

		data, _, err := handle.ReadPacketData()
		if err != nil {
			continue // read timeout or transient error; loop re-checks the deadline
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		al := pkt.Layer(layers.LayerTypeARP)
		if al == nil {
			continue
		}
		arp := al.(*layers.ARP)
		if arp.Operation == layers.ARPReply && net.IP(arp.SourceProtAddress).To4().Equal(target) {
			mac := make(net.HardwareAddr, len(arp.SourceHwAddress))
			copy(mac, arp.SourceHwAddress)
			return mac, nil
		}
	}
	return nil, errors.New("no ARP reply within 3s")
}

// buildARPRequest serializes a broadcast ARP "who-has target" request.
func buildARPRequest(srcMAC net.HardwareAddr, senderIP, target net.IP) ([]byte, error) {
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: senderIP.To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    target.To4(),
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, &eth, &arp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
