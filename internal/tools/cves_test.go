// Tests CVE findings in scans, looking up a CVE, and retro-scan.

package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// sshXML is a host with telnet and an OpenSSH that regreSSHion affects.
const sshXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.10" method="probed"><cpe>cpe:/o:linux:linux_kernel</cpe><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" method="probed"/></port>
</ports></host></nmaprun>`

// importCVEs puts the advisory test data into a data folder.
func importCVEs(t *testing.T, dir string) *advisory.DB {
	t.Helper()
	db, _, err := (&advisory.Updater{Dir: dir}).Import("../advisory/testdata/feeds")
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestScanFindsCVEs(t *testing.T) {
	dir := t.TempDir()
	svc := newTestService(&fakeRunner{xml: []byte(sshXML)})
	svc.DataDir = dir
	req := ScanRequest{Target: "127.0.0.1"}

	rep, err := svc.RunScan(context.Background(), req, nil)
	if err != nil || len(rep.Findings) != 1 {
		t.Fatalf("no CVE data yet, only telnet: %v %+v", err, rep)
	}
	if st := svc.Status(""); st.CVEs != 0 || st.CVEData != nil {
		t.Errorf("status without data = %+v", st)
	}
	if _, ok := svc.CheckByID("CVE-2024-6387"); ok {
		t.Error("no CVE data, no CVE info")
	}

	importCVEs(t, dir)
	rep, err = svc.RunScan(context.Background(), req, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Known exploited first, even before a higher severity.
	if len(rep.Findings) != 2 || rep.Findings[0].CheckID != "CVE-2024-6387" || !rep.Findings[0].KEV || rep.Findings[1].CheckID != "telnet-open" {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	if st := svc.Status(""); st.CVEs != 5 || st.CVEData["kev"].Count != 2 {
		t.Errorf("status = %+v", st)
	}

	info, ok := svc.CheckByID("CVE-2024-6387")
	if !ok || info.Severity != "high" || !strings.Contains(info.Description, "CVSS score 8.1") || !strings.Contains(info.Description, "known exploited since 2024-07-02") ||
		!strings.Contains(info.Description, "Ransomware") || !strings.Contains(info.Description, "60.5% chance") || len(info.References) != 3 ||
		info.Services[0] != "openbsd:openssh" {
		t.Errorf("CVE info = %+v", info)
	}
	if info, ok := svc.CheckByID("CVE-2022-9999"); !ok || strings.Contains(info.Description, "CVSS") || len(info.References) != 1 {
		t.Errorf("CVE without score or KEV = %+v", info)
	}
	for _, id := range []string{"CVE-1999-0001", "not-a-check"} {
		if _, ok := svc.CheckByID(id); ok {
			t.Errorf("%s shouldn't be found", id)
		}
	}

	// Broken data is reported, the scan still works.
	if err := os.WriteFile(filepath.Join(dir, advisory.FileName), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = svc.RunScan(context.Background(), req, nil)
	if err != nil || len(rep.Findings) != 1 || len(rep.Errors) != 1 || rep.Errors[0].CheckID != cveDataCheck {
		t.Fatalf("broken data: %v %+v", err, rep)
	}
	if _, ok := svc.CheckByID("CVE-2024-6387"); ok {
		t.Error("broken data, no CVE info")
	}
}

func TestRematch(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if res, err := (&Service{}).Rematch(st, nil, now); err != nil || res != (RematchResult{}) {
		t.Fatalf("no data: %+v %v", res, err)
	}

	// A scan saved before there was any CVE data.
	svc := newTestService(&fakeRunner{xml: []byte(sshXML)})
	rep, err := svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := store.Run{Name: "old", Kind: "cli", Targets: rep.Targets, Status: store.Completed, Started: rep.Started, Finished: rep.Finished, Report: rep}
	if err := st.Save(&r); err != nil {
		t.Fatal(err)
	}

	db := importCVEs(t, dir)
	res, err := (&Service{}).Rematch(st, db, now)
	if err != nil || res != (RematchResult{Scans: 1, New: 1, Hosts: 1, Exploited: 1}) {
		t.Fatalf("first rematch = %+v %v", res, err)
	}
	got, _ := st.Run(r.ID)
	f := got.Report.Findings[len(got.Report.Findings)-1]
	if f.CheckID != "CVE-2024-6387" || !strings.HasPrefix(f.Evidence, "Found by retro-scan on 2026-12-01") {
		t.Errorf("retro-scan finding = %+v", f)
	}

	// Nothing new the second time, but a changed EPSS is saved.
	db.Advisories["CVE-2024-6387"].EPSS = 0.9
	res, err = (&Service{}).Rematch(st, db, now)
	if err != nil || res != (RematchResult{Scans: 1}) {
		t.Fatalf("second rematch = %+v %v", res, err)
	}
	got, _ = st.Run(r.ID)
	if f := got.Report.Findings[len(got.Report.Findings)-1]; f.EPSS != 0.9 {
		t.Errorf("EPSS should be updated: %+v", f)
	}

	// A CVE that just got on the known exploited list counts.
	db.Advisories["CVE-2024-6387"].KEV = false
	if _, err := (&Service{}).Rematch(st, db, now); err != nil {
		t.Fatal(err)
	}
	db.Advisories["CVE-2024-6387"].KEV = true
	if res, err := (&Service{}).Rematch(st, db, now); err != nil || res.Exploited != 1 || res.New != 0 {
		t.Errorf("newly exploited = %+v %v", res, err)
	}

	st.Close()
	if _, err := (&Service{}).Rematch(st, db, now); err == nil {
		t.Error("closed store should fail")
	}
}

func TestCVEInfoLinks(t *testing.T) {
	info := CVEInfo(&advisory.Advisory{ID: "CVE-2024-0001", Severity: model.Low, Links: []string{"https://example.org/a"}, KEV: true, KEVAdded: "2024-01-01"})
	if len(info.References) != 3 || info.References[2].URL != "https://example.org/a" || strings.Contains(info.Description, "Ransomware") {
		t.Errorf("info = %+v", info)
	}
}

func TestSearchCVEs(t *testing.T) {
	dir := t.TempDir()
	svc := &Service{DataDir: dir}
	if p, err := svc.SearchCVEs(CVEQuery{}); err != nil || p.All != 0 || p.Items != nil {
		t.Fatalf("no data: %+v %v", p, err)
	}
	db := importCVEs(t, dir)

	first, err := svc.Advisories()
	if err != nil || first == nil {
		t.Fatal(err)
	}
	if again, _ := svc.Advisories(); again != first {
		t.Error("an unchanged file should come from memory")
	}

	ids := func(p CVEPage) string {
		var out []string
		for _, it := range p.Items {
			out = append(out, it.ID)
		}
		return strings.Join(out, ",")
	}
	cases := []struct {
		q    CVEQuery
		want string
	}{
		{CVEQuery{}, "CVE-2024-6387,CVE-2021-23017,CVE-2023-0002,CVE-2016-6210,CVE-2022-9999"},
		{CVEQuery{Exploited: true}, "CVE-2024-6387,CVE-2021-23017"},
		{CVEQuery{Text: "NGINX"}, "CVE-2021-23017"},
		{CVEQuery{Text: "cve-2016"}, "CVE-2016-6210"},
		{CVEQuery{Text: "signal handler"}, "CVE-2024-6387"},
		{CVEQuery{Severity: "info"}, "CVE-2022-9999"},
		{CVEQuery{Sort: "epss"}, "CVE-2024-6387,CVE-2016-6210,CVE-2023-0002,CVE-2022-9999,CVE-2021-23017"},
		{CVEQuery{Sort: "newest"}, "CVE-2024-6387,CVE-2023-0002,CVE-2022-9999,CVE-2021-23017,CVE-2016-6210"},
		{CVEQuery{Text: "nothing like this"}, ""},
	}
	for _, c := range cases {
		p, err := svc.SearchCVEs(c.q)
		if err != nil || ids(p) != c.want || p.All != 5 {
			t.Errorf("%+v: got %q (all %d), want %q", c.q, ids(p), p.All, c.want)
		}
	}

	old := CVEPageSize
	CVEPageSize = 2
	t.Cleanup(func() { CVEPageSize = old })
	p, _ := svc.SearchCVEs(CVEQuery{Page: 3, Text: "e", Sort: "newest", Severity: "high", Exploited: false})
	if p.Pages != 1 || p.Page != 1 {
		t.Errorf("a page past the end goes to the last one: %+v", p)
	}
	p, _ = svc.SearchCVEs(CVEQuery{Page: 2})
	if p.Total != 5 || p.Pages != 3 || p.From != 3 || p.To != 4 || ids(p) != "CVE-2023-0002,CVE-2016-6210" {
		t.Errorf("page 2 = %+v", p)
	}
	if p.Link(3) != "page=3" {
		t.Errorf("link = %q", p.Link(3))
	}
	p.Query = CVEQuery{Text: "open ssh", Severity: "high", Exploited: true, Sort: "epss"}
	if p.Link(1) != "exploited=1&q=open+ssh&severity=high&sort=epss" {
		t.Errorf("link with a search = %q", p.Link(1))
	}
	if it := cveItem(db.Advisories["CVE-2024-6387"]); strings.Join(it.Products, ",") != "openssh" || !it.KEV || it.Score != 8.1 {
		t.Errorf("item = %+v", it)
	}

	// A changed file is read again, a broken one is an error.
	if err := os.WriteFile(filepath.Join(dir, advisory.FileName), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SearchCVEs(CVEQuery{}); err == nil {
		t.Error("broken data should be an error")
	}
	if err := os.Remove(filepath.Join(dir, advisory.FileName)); err != nil {
		t.Fatal(err)
	}
	if db, err := svc.Advisories(); db != nil || err != nil {
		t.Errorf("deleted data: %v %v", db, err)
	}
	if err := os.WriteFile(filepath.Join(dir, advisory.FileName), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err == nil {
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if _, err := svc.Advisories(); err == nil && os.Geteuid() != 0 {
			t.Error("an unreadable folder should be an error")
		}
	}
}
