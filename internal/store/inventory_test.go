// Tests the product list, the newest scan per scope, and adding CVEs to saved scans.

package store

import (
	"errors"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

func TestInventoryAndRetroScan(t *testing.T) {
	s, _ := open(t)
	if got, err := s.Products(); err != nil || len(got) != 0 {
		t.Fatalf("no scans yet: %v %v", got, err)
	}
	if got, err := s.Latest(); err != nil || len(got) != 0 {
		t.Fatalf("no scans yet: %v %v", got, err)
	}

	cve := model.Finding{ID: model.FindingID("10.0.0.2", "CVE-2024-6387", 22, "tcp"), CheckID: "CVE-2024-6387", Title: "CVE-2024-6387 in OpenSSH",
		Severity: model.High, Confidence: model.Inferred, Host: "10.0.0.2", Port: 22, Protocol: "tcp", KEV: true, EPSS: 0.6, Remediation: "Upgrade OpenSSH"}
	save := func(settings string, at time.Time) Run {
		t.Helper()
		rep := sampleReport()
		rep.Hosts[0].Services[0].CPE = "cpe:/a:openbsd:openssh:7.4"
		rep.Findings = append(rep.Findings, cve)
		r := Run{Name: "x", Kind: "cli", Settings: settings, Targets: rep.Targets, Status: Completed, Started: at, Finished: at, Report: rep}
		if err := s.Save(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := save(`{"ports":"22"}`, at)
	other := save(`{"ports":"80"}`, at.Add(time.Hour))
	newest := save(`{"ports":"22"}`, at.Add(2*time.Hour))
	failed := Run{Name: "f", Kind: "cli", Targets: []string{"10.0.0.9"}, Status: Failed, Started: at}
	if err := s.Create(&failed); err != nil {
		t.Fatal(err)
	}

	got, err := s.Run(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	last := got.Report.Findings[len(got.Report.Findings)-1]
	if got.Report.Hosts[0].Services[0].CPE != "cpe:/a:openbsd:openssh:7.4" || last != cve {
		t.Fatalf("CPE and CVE fields should round trip: %+v %+v", got.Report.Hosts[0].Services[0], last)
	}

	products, err := s.Products()
	if err != nil || len(products) != 1 || products[0] != (Product{Name: "OpenSSH", CPE: "cpe:/a:openbsd:openssh:7.4"}) {
		t.Fatalf("products = %+v %v", products, err)
	}

	latest, err := s.Latest()
	if err != nil || len(latest) != 2 || latest[0].ID != newest.ID || latest[1].ID != other.ID || latest[0].Report == nil {
		t.Fatalf("latest = %+v %v", latest, err)
	}

	added := model.Finding{ID: "new", CheckID: "CVE-2023-38408", Title: "t", Severity: model.Critical, Confidence: model.Inferred, Host: "10.0.0.2", Port: 22, Protocol: "tcp"}
	if err := s.AddFindings(newest.ID, []model.Finding{added}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRisk(newest.ID, cve.ID, false, 0.1); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Run(newest.ID)
	n := len(got.Report.Findings)
	if got.Report.Findings[n-1].CheckID != "CVE-2023-38408" || got.Report.Findings[n-2].KEV || got.Report.Findings[n-2].EPSS != 0.1 {
		t.Errorf("after retro-scan: %+v", got.Report.Findings)
	}
	if err := s.AddFindings(failed.ID, []model.Finding{added}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a scan without a report: %v", err)
	}
	if err := s.AddFindings(newest.ID, []model.Finding{{ID: "dup", Confidence: model.Inferred}}); err != nil {
		t.Errorf("findings can repeat IDs across calls: %v", err)
	}

	s.Close()
	if _, err := s.Products(); err == nil {
		t.Error("closed store should fail")
	}
	if _, err := s.Latest(); err == nil {
		t.Error("closed store should fail")
	}
	if err := s.AddFindings(newest.ID, nil); err == nil {
		t.Error("closed store should fail")
	}
	if err := s.SetRisk(newest.ID, "x", true, 0); err == nil {
		t.Error("closed store should fail")
	}
}
