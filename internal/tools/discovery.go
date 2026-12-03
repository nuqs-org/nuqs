// Host discovery for a scan: picking ICMP, ARP or TCP pings, and checking
// they can work, since raw packets need root and ARP needs the same network.

package tools

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/nmap"
)

// DiscoveryNames are the host discovery choices, as people read them.
var DiscoveryNames = map[string]string{
	nmap.DiscoveryAuto: "Auto",
	nmap.DiscoveryICMP: "ICMP ping",
	nmap.DiscoveryARP:  "ARP",
	nmap.DiscoveryTCP:  "TCP ping",
	nmap.DiscoveryOff:  "Scan every address",
}

// needsRoot is what can't run without raw packets, for the error.
const needsRoot = "needs Nmap to run as root, so start Nuqs with sudo"

// CheckDiscovery picks the discovery mode for a scan and checks it can
// work here: ICMP, ARP and UDP need root, ARP needs targets on this network.
func (s *Service) CheckDiscovery(req ScanRequest, targets []string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Discovery))
	switch {
	case mode == "" && req.SkipPing:
		mode = nmap.DiscoveryOff
	case mode == "":
		mode = nmap.DiscoveryAuto
	case DiscoveryNames[mode] == "":
		return "", &ValidationError{Message: "Pick host discovery: auto, icmp, arp, tcp or off."}
	}
	if req.PingOnly && mode == nmap.DiscoveryOff {
		return "", &ValidationError{Message: "Finding hosts needs a way to ping them, pick Auto, ICMP, ARP or TCP."}
	}
	priv := s.privileged()
	if (mode == nmap.DiscoveryICMP || mode == nmap.DiscoveryARP) && !priv {
		return "", &ValidationError{Message: DiscoveryNames[mode] + " " + needsRoot + ", or pick Auto."}
	}
	if req.UDP && !req.PingOnly && !priv {
		return "", &ValidationError{Message: "Scanning UDP " + needsRoot + ", or turn off UDP."}
	}
	if mode == nmap.DiscoveryARP {
		nets := s.localNets()
		for _, t := range targets {
			if !onNetwork(t, nets) {
				return "", &ValidationError{Message: fmt.Sprintf("ARP only reaches devices on your own network, and %s isn't on it. Pick Auto or ICMP.", t)}
			}
		}
	}
	return mode, nil
}

// CanSendRaw reports whether Nmap can use ICMP, ARP and UDP here.
func (s *Service) CanSendRaw() bool { return s.privileged() }

func (s *Service) privileged() bool {
	if s.Privileged != nil {
		return s.Privileged()
	}
	return nmap.Privileged()
}

func (s *Service) localNets() []netip.Prefix {
	if s.LocalNets != nil {
		return s.LocalNets()
	}
	return LocalNetworks()
}

// udpPorts is the UDP port list for a scan, empty for none.
func udpPorts(on bool) string {
	if on {
		return nmap.CommonUDPPorts
	}
	return ""
}

// LocalNetworks lists the IPv4 networks this computer is directly on,
// leaving out loopback. Those are the ones ARP can reach.
func LocalNetworks() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() {
			continue
		}
		bits, _ := ipnet.Mask.Size()
		out = append(out, netip.PrefixFrom(ip, bits).Masked())
	}
	return out
}

// onNetwork reports whether every address in a target spec is inside one
// of nets. Hostnames are never, we'd have to look them up first.
func onNetwork(spec string, nets []netip.Prefix) bool {
	first, last, ok := specRange(spec)
	if !ok {
		return false
	}
	for _, n := range nets {
		if n.Contains(first) && n.Contains(last) {
			return true
		}
	}
	return false
}

// specRange is the first and last address of an IP, CIDR or range spec.
func specRange(spec string) (first, last netip.Addr, ok bool) {
	if p, err := netip.ParsePrefix(spec); err == nil {
		p = p.Masked()
		first = p.Addr()
		if !first.Is4() {
			return first, first, true
		}
		b := first.As4()
		n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		n |= ^uint32(0) >> p.Bits()
		if p.Bits() == 0 {
			n = ^uint32(0)
		}
		return first, netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
	}
	start, end, hasRange := strings.Cut(spec, "-")
	ip, err := netip.ParseAddr(start)
	if err != nil {
		return first, last, false
	}
	if !hasRange || !ip.Is4() {
		return ip, ip, true
	}
	octet, err := strconv.Atoi(end)
	if err != nil || octet < 0 || octet > 255 {
		return first, last, false
	}
	b := ip.As4()
	b[3] = byte(octet)
	return ip, netip.AddrFrom4(b), true
}
