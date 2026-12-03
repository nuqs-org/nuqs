// Tests downloading CVE data from a fake NVD, CISA and EPSS server.

package advisory

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeGzip(t *testing.T, path, body string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// fakeFeeds serves NVD pages, the KEV list and EPSS scores like the real sites.
type fakeFeeds struct {
	mu       sync.Mutex
	requests []string // NVD query strings
	busy     int      // answer this many NVD requests with 429 first
	down     map[string]bool
	osv      map[string][]byte // all.zip by OSV ecosystem
}

func (f *fakeFeeds) handler(t *testing.T) http.Handler {
	nvdPage := func(start, total int, items ...string) string {
		return fmt.Sprintf(`{"resultsPerPage": 2000, "startIndex": %d, "totalResults": %d, "vulnerabilities": [%s]}`, start, total, strings.Join(items, ","))
	}
	cve := func(id, product, end string) string {
		return fmt.Sprintf(`{"cve": {"id": %q, "published": "2024-01-01T00:00:00.000", "vulnStatus": "Analyzed",
			"descriptions": [{"lang": "en", "value": "test"}],
			"metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
			"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:%s:*:*:*:*:*:*:*:*", "versionEndExcluding": %q}]}]}]}}`, id, product, end)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		f.requests = append(f.requests, r.URL.RawQuery)
		busy := f.busy > 0
		if busy {
			f.busy--
		}
		f.mu.Unlock()
		product := strings.TrimPrefix(q.Get("virtualMatchString"), "cpe:2.3:a:")
		switch {
		case busy:
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case product == "" && f.down["nvd-full"]:
			http.Error(w, "nope", http.StatusNotFound)
		case product == "" && q.Get("startIndex") == "0":
			fmt.Fprint(w, nvdPage(0, 2, cve("CVE-2024-6387", "openbsd:openssh", "9.8")))
		case product == "":
			fmt.Fprint(w, nvdPage(1, 2, cve("CVE-2020-0001", "acme:widget", "2.0")))
		case f.down[product]:
			http.Error(w, "nope", http.StatusNotFound)
		case product == "openbsd:openssh" && q.Get("startIndex") == "0":
			fmt.Fprint(w, nvdPage(0, 2, cve("CVE-2024-6387", "openbsd:openssh", "9.8")))
		case product == "openbsd:openssh":
			fmt.Fprint(w, nvdPage(1, 2, cve("CVE-2023-38408", "openbsd:openssh", "9.3")))
		case product == "f5:nginx" && q.Get("lastModStartDate") != "":
			fmt.Fprint(w, nvdPage(0, 1, `{"cve": {"id": "CVE-2021-23017", "vulnStatus": "Rejected"}}`))
		case product == "f5:nginx":
			fmt.Fprint(w, nvdPage(0, 1, cve("CVE-2021-23017", "f5:nginx", "1.21.0")))
		default:
			fmt.Fprint(w, nvdPage(0, 0))
		}
	})
	mux.HandleFunc("/osv/{eco}/all.zip", func(w http.ResponseWriter, r *http.Request) {
		if f.osv == nil || f.osv[r.PathValue("eco")] == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(f.osv[r.PathValue("eco")])
	})
	mux.HandleFunc("/epss-bulk", func(w http.ResponseWriter, r *http.Request) {
		zw := gzip.NewWriter(w)
		fmt.Fprint(zw, "#model_version:v2025\ncve,epss,percentile\nCVE-2024-6387,0.9,0.99\nCVE-2020-0001,0.1,0.5\n")
		zw.Close()
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		if f.down["kev"] {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `{"vulnerabilities": [{"cveID": "CVE-2024-6387", "dateAdded": "2024-07-02"}]}`)
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		if f.down["epss"] {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		var data []string
		for _, id := range strings.Split(r.URL.Query().Get("cve"), ",") {
			data = append(data, fmt.Sprintf(`{"cve": %q, "epss": "0.5"}`, id))
		}
		fmt.Fprintf(w, `{"data": [%s]}`, strings.Join(data, ","))
	})
	return mux
}

func newUpdater(t *testing.T, f *fakeFeeds, dir string, now time.Time) *Updater {
	t.Helper()
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	return &Updater{
		Dir: dir, APIKey: "k", Delay: time.Millisecond, Client: srv.Client(),
		Now:    func() time.Time { return now },
		NVDURL: srv.URL + "/nvd", KEVURL: srv.URL + "/kev", EPSSURL: srv.URL + "/epss",
		EPSSBulkURL: srv.URL + "/epss-bulk", OSVURL: srv.URL + "/osv",
		Log: func(string, ...any) {},
	}
}

func TestUpdate(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	f := &fakeFeeds{busy: 1, down: map[string]bool{}}
	u := newUpdater(t, f, dir, now)
	db, res, err := u.Update(context.Background(), []string{"openbsd:openssh", "f5:nginx", "openbsd:openssh"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Products != 2 || res.CVEs != 3 || res.Added != 3 || res.KEV != 1 || res.EPSS != 3 || len(res.Warnings) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if a, _ := db.Get("CVE-2024-6387"); !a.KEV || a.EPSS != 0.5 {
		t.Errorf("risk = %+v", a)
	}
	if len(f.requests) != 4 { // nginx, 429 then openssh page 1, openssh page 2
		t.Errorf("NVD requests = %v", f.requests)
	}

	// A month later only what changed is downloaded, and NVD withdrew the nginx CVE.
	f.requests = nil
	f.down["kev"] = true
	u = newUpdater(t, f, dir, now.Add(30*24*time.Hour))
	u.Delay = time.Millisecond
	db, res, err = u.Update(context.Background(), []string{"f5:nginx"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 1 || res.CVEs != 2 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "known exploited") {
		t.Fatalf("second result = %+v", res)
	}
	if !strings.Contains(f.requests[0], "lastModStartDate=2026-12-01T10%3A00%3A00.000%2B00%3A00") {
		t.Errorf("second update should only ask for changes: %v", f.requests)
	}
	if a, _ := db.Get("CVE-2024-6387"); !a.KEV {
		t.Error("KEV being down should keep the old KEV data")
	}

	// A product that fails keeps its old data, the rest still updates.
	f.down["openbsd:openssh"] = true
	f.down["epss"] = true
	_, res, err = newUpdater(t, f, dir, now.Add(200*24*time.Hour)).Update(context.Background(), []string{"openbsd:openssh"})
	if err != nil || len(res.Warnings) != 3 || res.CVEs != 2 {
		t.Fatalf("failing product: %v %+v", err, res)
	}
}

func TestUpdateFailures(t *testing.T) {
	now := time.Now()
	f := &fakeFeeds{down: map[string]bool{"openbsd:openssh": true}}
	if _, _, err := newUpdater(t, f, t.TempDir(), now).Update(context.Background(), []string{"openbsd:openssh"}); err == nil {
		t.Error("nothing downloaded and no old data should be an error")
	}

	f = &fakeFeeds{busy: 10, down: map[string]bool{}}
	u := newUpdater(t, f, t.TempDir(), now)
	if _, res, err := u.Update(context.Background(), []string{"f5:nginx", "openbsd:openssh"}); err == nil || len(res.Warnings) != 2 {
		t.Errorf("NVD busy every time: %v %+v", err, res)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := newUpdater(t, &fakeFeeds{}, t.TempDir(), now).Update(ctx, []string{"f5:nginx"}); err != context.Canceled {
		t.Errorf("cancelled: %v", err)
	}

	// Nothing listens here, so every request fails.
	u = &Updater{Dir: t.TempDir(), Delay: time.Millisecond, NVDURL: "http://127.0.0.1:1/nvd", KEVURL: "http://127.0.0.1:1/kev", EPSSURL: "http://127.0.0.1:1/epss"}
	if _, res, err := u.Update(context.Background(), []string{"f5:nginx"}); err == nil || len(res.Warnings) != 2 {
		t.Errorf("no network: %v %+v", err, res)
	}
}

func TestDefaults(t *testing.T) {
	u := &Updater{}
	if u.delay() != 6*time.Second || u.client().Timeout != 2*time.Minute || time.Since(u.now()) > time.Minute {
		t.Error("defaults without a key")
	}
	u.APIKey = "k"
	if u.delay() != 700*time.Millisecond {
		t.Error("an API key should make it faster")
	}
	u.logf("nothing happens without a logger")
	if hostOf("://bad") != "://bad" || hostOf("https://nvd.nist.gov/x") != "nvd.nist.gov" {
		t.Error("hostOf")
	}
}
