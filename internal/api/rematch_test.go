// Tests POST /api/cves/rematch.

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

// sshHostXML is a host running an OpenSSH that the test CVE data affects.
const sshHostXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1" method="probed"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service></port>
</ports></host></nmaprun>`

func TestRematchCVEs(t *testing.T) {
	if w := do(newScansHandler(t, &fakeRunner{}), http.MethodPost, "/api/cves/rematch", ""); w.Code != http.StatusConflict {
		t.Errorf("no store: %d", w.Code)
	}

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := newTestHandler(&fakeRunner{xml: []byte(sshHostXML)})
	h.Service.DataDir = dir
	h.Scans = &tools.Scans{Service: h.Service, Store: st}
	t.Cleanup(h.Scans.StopAll)

	if w := do(h, http.MethodPost, "/api/cves/rematch", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "nuqs update") {
		t.Errorf("no CVE data: %d %s", w.Code, w.Body)
	}
	if w := do(h, http.MethodPost, "/api/scans", `{"kind":"full","settings":{"target":"127.0.0.1"}}`); w.Code != http.StatusCreated {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	if s := waitDone(t, h, "1"); len(s.Report.Findings) != 0 {
		t.Fatalf("no CVE data during the scan, no CVE findings: %+v", s.Report.Findings)
	}

	if _, _, err := (&advisory.Updater{Dir: dir}).Import("../advisory/testdata/feeds"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9002/api/cves/rematch", nil)
	r.Header.Set("Origin", "https://example.org")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("another site: %d", w.Code)
	}

	w = do(h, http.MethodPost, "/api/cves/rematch", "")
	var res tools.RematchResult
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &res) != nil || res != (tools.RematchResult{Scans: 1, New: 1, Hosts: 1, Exploited: 1}) {
		t.Fatalf("rematch: %d %s", w.Code, w.Body)
	}
	// The server shows the new CVE right away, without a restart.
	s, _ := h.Scans.Get("1")
	if len(s.Report.Findings) != 1 || s.Report.Findings[0].CheckID != "CVE-2024-6387" || !s.Report.Findings[0].KEV {
		t.Errorf("scan after retro-scan: %+v", s.Report.Findings)
	}
	if w := do(h, http.MethodGet, "/api/status", ""); !strings.Contains(w.Body.String(), `"cves":5`) {
		t.Errorf("status should count the CVEs: %s", w.Body)
	}

	st.Close()
	if w := do(h, http.MethodPost, "/api/cves/rematch", ""); w.Code != http.StatusConflict {
		t.Errorf("closed store: %d", w.Code)
	}
}
