// Tests picking host discovery and UDP, and refusing what can't work.

package tools

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/nmap"
)

func TestCheckDiscovery(t *testing.T) {
	svc := newTestService(&fakeRunner{})
	svc.EnforceScope = false
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	svc.LocalNets = func() []netip.Prefix { return lan }
	root := false
	svc.Privileged = func() bool { return root }

	cases := []struct {
		root bool
		req  ScanRequest
		want string // the mode, or part of the error
	}{
		{false, ScanRequest{}, "auto"},
		{false, ScanRequest{SkipPing: true}, "off"},
		{false, ScanRequest{Discovery: "TCP"}, "tcp"},
		{false, ScanRequest{Discovery: "nope"}, "Pick host discovery"},
		{false, ScanRequest{Discovery: "icmp"}, "ICMP ping needs Nmap to run as root"},
		{false, ScanRequest{Discovery: "arp"}, "ARP needs Nmap to run as root"},
		{false, ScanRequest{UDP: true}, "Scanning UDP needs"},
		{false, ScanRequest{UDP: true, PingOnly: true}, "auto"}, // UDP is ignored without ports
		{false, ScanRequest{Discovery: "off", PingOnly: true}, "needs a way to ping"},
		{true, ScanRequest{Discovery: "icmp", UDP: true}, "icmp"},
		{true, ScanRequest{Discovery: "arp", Target: "192.168.1.0/24"}, "arp"},
		{true, ScanRequest{Discovery: "arp", Target: "192.168.1.10-20"}, "arp"},
		{true, ScanRequest{Discovery: "arp", Target: "192.168.0.0/23"}, "isn't on it"},
		{true, ScanRequest{Discovery: "arp", Target: "8.8.8.8"}, "8.8.8.8 isn't on it"},
		{true, ScanRequest{Discovery: "arp", Target: "printer.lan"}, "isn't on it"},
	}
	for _, c := range cases {
		root = c.root
		if c.req.Target == "" {
			c.req.Target = "192.168.1.5"
		}
		scan, err := svc.ValidateScan(c.req)
		got := scan.Discovery
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("root %v %+v: got %q, want %q", c.root, c.req, got, c.want)
		}
	}
}

func TestScanPassesDiscoveryToNmap(t *testing.T) {
	r := &fakeRunner{xml: []byte(`<nmaprun></nmaprun>`)}
	svc := newTestService(r)
	svc.Privileged = func() bool { return true }
	if _, err := svc.RunScan(t.Context(), ScanRequest{Target: "127.0.0.1", Discovery: "icmp", UDP: true}, nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-PE", "-sU", "T:1-65535,U:" + nmap.CommonUDPPorts} {
		if !slices.Contains(r.args, want) {
			t.Errorf("nmap args %q miss %q", r.args, want)
		}
	}
	if _, err := svc.RunScan(t.Context(), ScanRequest{Target: "127.0.0.1", PingOnly: true, UDP: true}, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.args, "-sn") || slices.Contains(r.args, "-sU") {
		t.Errorf("ping only args %q", r.args)
	}
}

func TestOnNetwork(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for spec, want := range map[string]bool{
		"10.1.2.3": true, "10.0.0.0/8": true, "10.0.0.0/7": false, "10.255.255.1-255": true,
		"11.0.0.1": false, "0.0.0.0/0": false, "host.lan": false, "10.0.0.1-300": false,
	} {
		if got := onNetwork(spec, nets); got != want {
			t.Errorf("onNetwork(%q) = %v", spec, got)
		}
	}
	for _, p := range LocalNetworks() {
		if p.Addr().IsLoopback() || !p.Addr().Is4() {
			t.Errorf("LocalNetworks has %v", p)
		}
	}
}

func TestFriendlyRootError(t *testing.T) {
	msg := FriendlyError(errString("nmap failed: exit status 1: You requested a scan type which requires root privileges.\nQUITTING!"))
	if !strings.Contains(msg, "start Nuqs with sudo") {
		t.Errorf("got %q", msg)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
