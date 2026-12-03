// Tests the host discovery, UDP and ping only flags.

package nmap

import (
	"slices"
	"strings"
	"testing"
)

func TestDiscoveryArgs(t *testing.T) {
	cases := []struct {
		opt  Options
		want string
	}{
		{Options{}, "-PS22,80,443,445,3389"},
		{Options{Privileged: true}, "-PE -PP -PS22,80,443,445,3389 -PA80,443"},
		{Options{Discovery: DiscoveryICMP, Privileged: true}, "-PE -PP --disable-arp-ping"},
		{Options{Discovery: DiscoveryARP, Privileged: true}, "-PR"},
		{Options{Discovery: DiscoveryTCP}, "-PS22,80,443,445,3389"},
		{Options{Discovery: DiscoveryTCP, Privileged: true}, "-PS22,80,443,445,3389 -PA80,443 --disable-arp-ping"},
		{Options{Discovery: DiscoveryOff}, "-Pn"},
		{Options{Discovery: DiscoveryICMP, SkipPing: true}, "-Pn"},
	}
	for _, c := range cases {
		if got := strings.Join(discoveryArgs(c.opt), " "); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.opt, got, c.want)
		}
	}
}

func TestUDPArgs(t *testing.T) {
	flag := func(args []string, name string) string {
		i := slices.Index(args, name)
		if i < 0 || i+1 >= len(args) {
			return ""
		}
		return args[i+1]
	}
	// Top ports: -p lists every TCP port and our UDP ports, --top-ports picks from it.
	got := Args([]string{"10.0.0.1"}, Options{UDPPorts: "53,161", Privileged: true})
	if !slices.Contains(got, "-sU") || !slices.Contains(got, "-sT") {
		t.Errorf("want -sT and -sU: %q", got)
	}
	if p, top := flag(got, "-p"), flag(got, "--top-ports"); p != "T:1-65535,U:53,161" || top != "1000" {
		t.Errorf("-p %q --top-ports %q", p, top)
	}
	got = Args([]string{"10.0.0.1"}, Options{UDPPorts: "53", TopPorts: 100})
	if top := flag(got, "--top-ports"); top != "100" {
		t.Errorf("--top-ports %q", top)
	}
	// Typed ports are used as they are.
	got = Args([]string{"10.0.0.1"}, Options{Ports: "22,80", UDPPorts: "53"})
	if p := flag(got, "-p"); p != "T:22,80,U:53" || slices.Contains(got, "--top-ports") {
		t.Errorf("args %q", got)
	}
	// Every common UDP port is in Nmap's top 20, so --top-ports never drops one.
	if n := len(strings.Split(CommonUDPPorts, ",")); n != 20 {
		t.Errorf("CommonUDPPorts has %d ports", n)
	}
}

func TestPingOnlyArgs(t *testing.T) {
	got := Args([]string{"10.0.0.0/24"}, Options{PingOnly: true, Ports: "22", UDPPorts: "53", Privileged: true, Discovery: DiscoveryARP})
	want := []string{"-sn", "--script", "nbstat", "--script-timeout", "10s", "-T4", "--stats-every", "2s", "-oX", "-", "-PR", "--", "10.0.0.0/24"}
	if !slices.Equal(got, want) {
		t.Errorf("Args = %q\nwant  %q", got, want)
	}
}

func TestNetBIOSName(t *testing.T) {
	xml := `<nmaprun>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostscript><script id="nbstat" output="NetBIOS name: DESKTOP-7Q, NetBIOS user: &lt;unknown&gt;, NetBIOS MAC: aa:bb:cc:dd:ee:ff"/></hostscript></host>
<host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/><hostnames><hostname name="nas.lan"/></hostnames>
<hostscript><script id="nbstat" output="NetBIOS name: NAS, NetBIOS user: &lt;unknown&gt;"/></hostscript></host>
<host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/>
<hostscript><script id="nbstat" output="NetBIOS name: &lt;unknown&gt;, NetBIOS user: x"/><script id="other" output="NetBIOS name: NOPE,"/></hostscript></host>
</nmaprun>`
	hosts, err := Parse(strings.NewReader(xml))
	if err != nil {
		t.Fatal(err)
	}
	got := [][]string{hosts[0].Hostnames, hosts[1].Hostnames, hosts[2].Hostnames}
	want := [][]string{{"DESKTOP-7Q"}, {"nas.lan"}, nil}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("host %d names %q, want %q", i, got[i], want[i])
		}
	}
}
