// Tests the Host discovery scan: no ports, and the MAC vendor of each host.

package web

import (
	"context"
	"io"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/tools"
)

func TestDiscoverHosts(t *testing.T) {
	r := &argsRunner{xml: `<nmaprun><host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/><address addr="B8:27:EB:12:34:56" addrtype="mac" vendor="Raspberry Pi Foundation"/>
</host></nmaprun>`}
	h := newTestWeb(t, r)
	if _, err := h.Scans.Start(tools.NewScan{Kind: "discover", Settings: tools.ScanRequest{Target: "127.0.0.1"}}); err == nil {
		t.Error("discover without ping_only should be refused")
	}
	s, err := h.Scans.Start(tools.NewScan{Kind: "discover", Settings: tools.ScanRequest{Target: "127.0.0.1", PingOnly: true, Discovery: "tcp"}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500 && s.Status == tools.ScanRunning; i++ {
		time.Sleep(10 * time.Millisecond)
		s, _ = h.Scans.Get(s.ID)
	}
	if !slices.Contains(r.args, "-sn") {
		t.Errorf("nmap args %q", r.args)
	}
	_, body := get(t, h, "/scans/"+s.ID)
	mustContain(t, "discover scan", body, "Host discovery", "Raspberry Pi Foundation", "TCP ping", "None, only finds hosts")
	_, body = get(t, h, "/scans/"+s.ID+"/hosts/127.0.0.1")
	mustContain(t, "host page", body, "B8:27:EB:12:34:56")
}

// argsRunner writes xml and keeps the arguments Nmap got.
type argsRunner struct {
	xml  string
	mu   sync.Mutex
	args []string
}

func (a *argsRunner) Run(_ context.Context, args []string, out io.Writer) error {
	a.mu.Lock()
	a.args = slices.Clone(args)
	a.mu.Unlock()
	_, err := io.WriteString(out, a.xml)
	return err
}

// Two elements with one id break the form script, like the Discovery
// section and the host discovery select once did.
func TestSettingsIDsAreUnique(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	for _, kind := range []string{"discover", "quick", "full", "custom"} {
		_, body := get(t, h, "/scans/new/"+kind)
		seen := map[string]bool{}
		for _, m := range regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(body, -1) {
			if seen[m[1]] {
				t.Errorf("%s: id %q is used twice", kind, m[1])
			}
			seen[m[1]] = true
		}
	}
}
