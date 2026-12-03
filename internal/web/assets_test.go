// Tests the Assets pages.

package web

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

func TestAssetsPages(t *testing.T) {
	r := &argsRunner{xml: scanXML}
	h := newTestWeb(t, r)
	_, body := get(t, h, "/assets")
	mustContain(t, "no store", body, "Assets come from saved scans")

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h.Scans.Store = st
	_, body = get(t, h, "/assets")
	mustContain(t, "empty", body, "No assets yet", `href="/scans/new/discover"`)

	wait := func(in tools.NewScan) tools.Scan {
		t.Helper()
		s, err := h.Scans.Start(in)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 500 && s.Status == tools.ScanRunning; i++ {
			time.Sleep(10 * time.Millisecond)
			s, _ = h.Scans.Get(s.ID)
		}
		return s
	}
	full := wait(tools.NewScan{Name: "Lab full", Kind: "full", Settings: tools.ScanRequest{Target: "127.0.0.1"}})
	r.mu.Lock()
	r.xml = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><address addr="B8:27:EB:12:34:56" addrtype="mac" vendor="Raspberry Pi Foundation"/></host>
<host><status state="up"/><address addr="127.0.0.2" addrtype="ipv4"/><address addr="3C:22:FB:AA:BB:CC" addrtype="mac" vendor="Apple"/></host></nmaprun>`
	r.mu.Unlock()
	wait(tools.NewScan{Name: "Lab hosts", Kind: "discover", Settings: tools.ScanRequest{Target: "127.0.0.0/30", PingOnly: true}})

	_, body = get(t, h, "/assets")
	mustContain(t, "assets", body, `href="/assets/127.0.0.1"`, "lab.local", "Raspberry Pi Foundation", "B8:27:EB:12:34:56", "23, 21",
		"1 medium", `href="/assets/127.0.0.2"`, "Apple", "Not scanned yet", `All <span class="count">2</span>`, `Not scanned yet <span class="count">1</span>`, "just now")
	_, body = get(t, h, "/assets?show=unscanned")
	if strings.Contains(body, `href="/assets/127.0.0.1"`) || !strings.Contains(body, `href="/assets/127.0.0.2"`) {
		t.Error("Not scanned yet shows the wrong assets")
	}
	_, body = get(t, h, "/assets?q=raspberry")
	if !strings.Contains(body, `href="/assets/127.0.0.1"`) || strings.Contains(body, `href="/assets/127.0.0.2"`) {
		t.Error("search by maker")
	}
	_, body = get(t, h, "/assets?q=nothing-like-this")
	mustContain(t, "no match", body, "No assets match")

	_, body = get(t, h, "/assets/127.0.0.1")
	mustContain(t, "one asset", body, "lab.local", "Raspberry Pi Foundation", "23/tcp", "1 medium", `href="/scans/`+full.ID+`/hosts/127.0.0.1"`,
		"Lab full", "Lab hosts", "Only found it", "2 scans", `href="/scans/new/full?target=127.0.0.1"`)
	_, body = get(t, h, "/assets/127.0.0.2")
	mustContain(t, "discovery only", body, "Only host discovery has seen this device", "1 scan<")
	if code, _ := get(t, h, "/assets/10.9.9.9"); code != http.StatusNotFound {
		t.Errorf("unknown asset: %d", code)
	}
}

func TestPortListAndAgo(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{
		10 * time.Second: "just now", 5 * time.Minute: "5 min ago", 3 * time.Hour: "3 h ago",
		30 * time.Hour: "yesterday", 72 * time.Hour: "3 days ago",
	} {
		if got := ago(now.Add(-d), now); got != want {
			t.Errorf("ago(%v) = %q", d, got)
		}
	}
	if got := ago(now.Add(-30*24*time.Hour), now); !strings.Contains(got, "2026") {
		t.Errorf("a month ago = %q", got)
	}
	if ago(time.Time{}, now) != "" {
		t.Error("zero time")
	}
}
