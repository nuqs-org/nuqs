// Tests the Vulnerability data page: picking feeds, updating one, removing it.

package web

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
)

func TestDataPage(t *testing.T) {
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	w, _ := zw.Create("DEBIAN-CVE-2023-5678.json")
	fmt.Fprint(w, `{"id": "DEBIAN-CVE-2023-5678", "summary": "Slow DH checks", "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u1"}]}]}]}`)
	zw.Close()
	mux := http.NewServeMux()
	release := make(chan struct{})
	mux.HandleFunc("/osv/Debian/all.zip", func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write(zipped.Bytes())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	h := newTestWeb(t, &fakeRunner{xml: cveXML})
	h.Service.DataDir = t.TempDir()
	h.Updates.Configure = func(u *advisory.Updater) { u.Client, u.OSVURL = srv.Client(), srv.URL+"/osv" }

	code, body := get(t, h, "/data")
	if code != http.StatusOK {
		t.Fatalf("GET /data: %d", code)
	}
	mustContain(t, "data page", body, "Vulnerability data", "Every CVE in NVD", "Debian packages", `value="nvd" checked`, "Never", "Save and update now", `aria-current="page"`)

	if rec := postForm(h, "/data/pick", url.Values{"feed": {"kev", "osv-debian", "bogus"}}, nil); rec.Code != http.StatusOK {
		t.Fatalf("pick: %d %s", rec.Code, rec.Body)
	}
	if c, _ := advisory.LoadChoice(h.Service.DataDir); strings.Join(c.Picked(), ",") != "kev,osv-debian" {
		t.Errorf("picked = %v", c.Picked())
	}

	rec := postForm(h, "/data/update", url.Values{"only": {"osv-debian"}}, nil)
	mustContain(t, "running", rec.Body.String(), `hx-trigger="every 1s"`, "Stop")
	if b := rec.Body.String(); !strings.Contains(b, "Waiting…") && !strings.Contains(b, "Downloading…") {
		t.Errorf("the Debian row should say it's coming:\n%s", b)
	}
	if rec := postForm(h, "/data/update", url.Values{}, nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already running") {
		t.Errorf("second update: %d", rec.Code)
	}
	if rec := postForm(h, "/data/remove", url.Values{"remove": {"osv-debian"}}, nil); rec.Code != http.StatusConflict {
		t.Errorf("remove while running: %d", rec.Code)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for h.Updates.Job().Running && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	_, body = get(t, h, "/partials/data")
	mustContain(t, "done", body, "Updated just now", "Update done", "Remove")
	if strings.Contains(body, "<html") || strings.Contains(body, "every 1s") {
		t.Errorf("the partial should stop polling and only be the table:\n%s", body)
	}

	if rec := postForm(h, "/data/remove", url.Values{"remove": {"osv-debian"}}, nil); rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	if c, _ := advisory.LoadChoice(h.Service.DataDir); c["osv-debian"] {
		t.Error("remove should unpick")
	}
	if rec := postForm(h, "/data/remove", url.Values{"remove": {"kev"}}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("remove kev: %d", rec.Code)
	}
	if rec := postForm(h, "/data/update", url.Values{"only": {"nope"}}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown feed: %d", rec.Code)
	}
	postForm(h, "/data/pick", url.Values{}, nil)
	if rec := postForm(h, "/data/pick", url.Values{"then": {"update"}}, nil); !strings.Contains(rec.Body.String(), "pick at least one") {
		t.Errorf("nothing picked: %s", rec.Body)
	}
	if rec := postForm(h, "/data/stop", url.Values{}, nil); rec.Code != http.StatusOK {
		t.Errorf("stop: %d", rec.Code)
	}

	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9002/data/pick", strings.NewReader("feed=nvd"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Errorf("cross-origin pick: %d", rr.Code)
	}
}

func TestDataPageNeedsAdmin(t *testing.T) {
	h, _, _ := newAuthedWeb(t)
	h.Service.DataDir = t.TempDir()
	r := httptest.NewRequest(http.MethodGet, "/data", nil)
	if h.canEditData(r) {
		t.Error("nobody logged in can't edit")
	}
}
