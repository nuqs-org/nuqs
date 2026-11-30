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
	if res, err := Rematch(st, nil, now); err != nil || res != (RematchResult{}) {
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
	res, err := Rematch(st, db, now)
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
	res, err = Rematch(st, db, now)
	if err != nil || res != (RematchResult{Scans: 1}) {
		t.Fatalf("second rematch = %+v %v", res, err)
	}
	got, _ = st.Run(r.ID)
	if f := got.Report.Findings[len(got.Report.Findings)-1]; f.EPSS != 0.9 {
		t.Errorf("EPSS should be updated: %+v", f)
	}

	// A CVE that just got on the known exploited list counts.
	db.Advisories["CVE-2024-6387"].KEV = false
	if _, err := Rematch(st, db, now); err != nil {
		t.Fatal(err)
	}
	db.Advisories["CVE-2024-6387"].KEV = true
	if res, err := Rematch(st, db, now); err != nil || res.Exploited != 1 || res.New != 0 {
		t.Errorf("newly exploited = %+v %v", res, err)
	}

	st.Close()
	if _, err := Rematch(st, db, now); err == nil {
		t.Error("closed store should fail")
	}
}

func TestCVEInfoLinks(t *testing.T) {
	info := CVEInfo(&advisory.Advisory{ID: "CVE-2024-0001", Severity: model.Low, Links: []string{"https://example.org/a"}, KEV: true, KEVAdded: "2024-01-01"})
	if len(info.References) != 3 || info.References[2].URL != "https://example.org/a" || strings.Contains(info.Description, "Ransomware") {
		t.Errorf("info = %+v", info)
	}
}
