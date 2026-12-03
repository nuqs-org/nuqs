// Tests "nuqs update", "nuqs rematch" and the CVE count in "nuqs checks".

package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
)

// sshHostXML is a host with an OpenSSH that the test CVE data affects.
const sshHostXML = `<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1" method="probed"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service></port>
</ports></host></nmaprun>`

const feeds = "../advisory/testdata/feeds"

func TestUpdateFromFilesAndRetroScan(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{out: []byte(sshHostXML)})
	ctx := context.Background()
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if code := app.Run(ctx, args); code != want {
			t.Fatalf("%v: exit %d, want %d\nout: %s\nerr: %s", args, code, want, out, errOut)
		}
		return out.String() + errOut.String()
	}

	if got := run(ExitOK, "checks"); !strings.Contains(got, "No CVE data yet. Run nuqs update") {
		t.Errorf("checks without data:\n%s", got)
	}
	if got := run(ExitOK, "update", "--status"); !strings.Contains(got, "No CVE data yet") {
		t.Errorf("status without data:\n%s", got)
	}
	if got := run(ExitError, "rematch"); !strings.Contains(got, "No CVE data yet") {
		t.Errorf("rematch without data:\n%s", got)
	}
	if got := run(ExitOK, "update", "--from", feeds, "--no-rematch"); !strings.Contains(got, "CVE data updated: 5 CVEs, 2 known exploited, 2 with an EPSS score. 5 new, 0 changed, 0 removed.") {
		t.Errorf("import:\n%s", got)
	}
	if got := run(ExitOK, "rematch"); !strings.Contains(got, "no saved scans to check yet") {
		t.Errorf("rematch with no scans:\n%s", got)
	}

	// A scan now finds the CVE right away.
	if got := run(ExitOK, "scan", "10.0.0.5", "-p", "22"); !strings.Contains(got, "CVE-2024-6387 in OpenSSH") || !strings.Contains(got, "KNOWN EXPLOITED, EPSS 60.5%") ||
		!regexp.MustCompile(`SEVERITY\s+EXPLOITED\s+CONFIDENCE`).MatchString(got) || !regexp.MustCompile(`HIGH\s+yes\s+inferred`).MatchString(got) {
		t.Errorf("scan with CVE data:\n%s", got)
	}
	if got := run(ExitOK, "rematch"); !strings.Contains(got, "no new CVEs in the newest 1 saved scan.") {
		t.Errorf("rematch after a scan that already has them:\n%s", got)
	}
	if got := run(ExitOK, "checks"); !strings.Contains(got, "Plus 5 known CVEs, each one works like a check.") {
		t.Errorf("checks with data:\n%s", got)
	}
	got := run(ExitOK, "update", "--status")
	for _, want := range []string{"CVEs for network products", "CISA known exploited", "EPSS exploit scores", "5 CVEs for 0 products.", "osv-debian"} {
		if !strings.Contains(got, want) {
			t.Errorf("status should say %q:\n%s", want, got)
		}
	}
}

func TestRetroScanFindsCVEsInOldScans(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{out: []byte(sshHostXML)})
	ctx := context.Background()
	if code := app.Run(ctx, []string{"scan", "10.0.0.5", "-p", "22"}); code != ExitOK {
		t.Fatalf("scan: %d\n%s", code, errOut)
	}
	out.Reset()
	if code := app.Run(ctx, []string{"update", "--from", feeds}); code != ExitOK {
		t.Fatalf("update: %d\n%s", code, errOut)
	}
	if !strings.Contains(out.String(), "Retro-scan: 1 new CVE on 1 host in your saved scans, without scanning again.") ||
		!strings.Contains(out.String(), "1 CVE in your saved scans is known exploited now, fix it first.") {
		t.Errorf("retro-scan:\n%s", out)
	}
	out.Reset()
	if code := app.Run(ctx, []string{"show", "1"}); code != ExitOK || !strings.Contains(out.String(), "Found by retro-scan on") {
		t.Errorf("show after retro-scan: %d\n%s", code, out)
	}
}

func TestUpdateErrors(t *testing.T) {
	app, _, errOut := newApp(t, &fakeRunner{})
	ctx := context.Background()
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"update", "--product", "openssh"}, ExitUsage, "vendor:product"},
		{[]string{"update", "--product", "a:b:c"}, ExitUsage, "vendor:product"},
		{[]string{"update", "extra"}, ExitUsage, "Usage: nuqs update"},
		{[]string{"update", "-h"}, ExitOK, "NVD_API_KEY"},
		{[]string{"update", "--from", t.TempDir()}, ExitError, "no CVE data"},
		{[]string{"rematch", "-h"}, ExitOK, "Usage: nuqs rematch"},
		{[]string{"rematch", "now"}, ExitUsage, "Usage: nuqs rematch"},
	} {
		errOut.Reset()
		if code := app.Run(ctx, c.args); code != c.code || !strings.Contains(errOut.String(), c.says) {
			t.Errorf("%v: exit %d, want %d\n%s", c.args, code, c.code, errOut)
		}
	}

	// Broken CVE data is an error everywhere that reads it.
	if err := os.MkdirAll(app.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app.DataDir, advisory.FileName), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"update", "--status"}, {"rematch"}, {"update", "--from", feeds}} {
		if code := app.Run(ctx, args); code != ExitError {
			t.Errorf("%v with broken data: exit %d", args, code)
		}
	}

	// A data folder that's a file can't be opened.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	app.DataDir = file
	if code := app.Run(ctx, []string{"update"}); code != ExitError {
		t.Errorf("update with a broken data folder: exit %d", code)
	}
}

func TestUpdateDownloads(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Query().Get("virtualMatchString"))
		mu.Unlock()
		fmt.Fprint(w, `{"startIndex": 0, "totalResults": 0, "vulnerabilities": []}`)
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	app, out, errOut := newApp(t, &fakeRunner{out: []byte(sshHostXML)})
	app.ConfigureUpdater = func(u *advisory.Updater) {
		u.Delay, u.Client = time.Millisecond, srv.Client()
		u.NVDURL, u.KEVURL, u.EPSSURL = srv.URL+"/nvd", srv.URL+"/kev", srv.URL+"/epss"
	}
	t.Setenv("NVD_API_KEY", "")
	ctx := context.Background()
	if code := app.Run(ctx, []string{"scan", "10.0.0.5", "-p", "22"}); code != ExitOK {
		t.Fatalf("scan: %d\n%s", code, errOut)
	}
	errOut.Reset()
	if code := app.Run(ctx, []string{"update", "--product", "Acme:Widget"}); code != ExitOK {
		t.Fatalf("update: %d\n%s", code, errOut)
	}
	if !strings.Contains(errOut.String(), "Without NVD_API_KEY this takes a few minutes") ||
		!strings.Contains(errOut.String(), "warning: couldn't update known exploited list") ||
		!strings.Contains(out.String(), "CVE data updated: 0 CVEs") {
		t.Errorf("update output:\nout: %s\nerr: %s", out, errOut)
	}
	joined := strings.Join(asked, " ")
	for _, want := range []string{"cpe:2.3:a:openbsd:openssh", "cpe:2.3:a:acme:widget", "cpe:2.3:a:f5:nginx"} {
		if !strings.Contains(joined, want) {
			t.Errorf("update should download %s, asked for %s", want, joined)
		}
	}
	if len(asked) != len(advisory.Common)+1 {
		t.Errorf("asked NVD %d times, want once per product", len(asked))
	}
}

func TestUpdatePickAndSkipFeeds(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{out: []byte(sshHostXML)})
	var used []string
	mux := http.NewServeMux()
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"vulnerabilities": []}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	app.ConfigureUpdater = func(u *advisory.Updater) {
		u.Delay, u.Client = time.Millisecond, srv.Client()
		u.NVDURL, u.KEVURL, u.EPSSURL, u.OSVURL = srv.URL+"/nvd", srv.URL+"/kev", srv.URL+"/epss", srv.URL+"/osv"
		u.OnFeed = func(feed, state string) {
			if state == "running" {
				used = append(used, feed)
			}
		}
	}
	ctx := context.Background()
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if code := app.Run(ctx, args); code != want {
			t.Fatalf("%v: exit %d, want %d\nout: %s\nerr: %s", args, code, want, out, errOut)
		}
		return out.String() + errOut.String()
	}
	run(ExitUsage, "update", "--use", "nvd,windows")
	run(ExitUsage, "update", "--skip", "nope")
	// The Debian feed fails, KEV works, EPSS is skipped this time.
	got := run(ExitError, "update", "--use", "kev,epss,osv-debian", "--skip", "epss", "--no-rematch")
	if !strings.Contains(got, "From now on nuqs update downloads: kev, epss, osv-debian") || strings.Join(used, ",") != "osv-debian,kev" {
		t.Errorf("pick and skip: used %v\n%s", used, got)
	}
	if got := run(ExitOK, "update", "--status"); !strings.Contains(got, "No CVE data yet") {
		t.Errorf("status:\n%s", got)
	}
	run(ExitOK, "update", "--from", feeds, "--no-rematch")
	got = run(ExitOK, "update", "--status")
	if !regexp.MustCompile(`yes\s+osv-debian`).MatchString(got) || !regexp.MustCompile(`-\s+nvd\s`).MatchString(got) {
		t.Errorf("status shows picks:\n%s", got)
	}
	if got := run(ExitOK, "update", "--remove", "osv-debian"); !strings.Contains(got, "Removed the osv-debian data.") {
		t.Errorf("remove:\n%s", got)
	}
	if c, _ := advisory.LoadChoice(app.DataDir); c["osv-debian"] {
		t.Error("removing a feed should unpick it")
	}
	run(ExitError, "update", "--remove", "kev")
	run(ExitUsage, "update", "--use", "kev", "--skip", "kev", "--no-rematch")
}

func TestScanSSHUserNeedsPassword(t *testing.T) {
	app, _, errOut := newApp(t, &fakeRunner{out: []byte(sshHostXML)})
	t.Setenv("NUQS_SSH_PASSWORD", "")
	asked := ""
	app.ReadPassword = func(prompt string) (string, error) { asked = prompt; return "", nil }
	if code := app.Run(context.Background(), []string{"scan", "--ssh-user", "alice", "10.0.0.5"}); code != ExitUsage {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	if asked != "SSH password for alice: " || !strings.Contains(errOut.String(), "NUQS_SSH_PASSWORD") {
		t.Errorf("asked %q\n%s", asked, errOut)
	}
}
