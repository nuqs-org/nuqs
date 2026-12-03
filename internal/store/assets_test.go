// Tests putting assets together across scans.

package store

import (
	"slices"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
)

func TestAssets(t *testing.T) {
	s, _ := open(t)
	save := func(when time.Time, status, settings string, hosts []model.Host, findings []model.Finding) int64 {
		t.Helper()
		rep := &engine.Report{Targets: []string{"10.0.0.0/24"}, Started: when, Finished: when, Hosts: hosts, Findings: findings, Errors: []engine.CheckError{}}
		r := Run{Name: "scan", Kind: "full", Settings: settings, Targets: rep.Targets, Status: status, Started: when, Finished: when, Report: rep}
		if err := s.Save(&r); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	finding := func(host string, sev model.Severity, kev bool) model.Finding {
		return model.Finding{ID: host + sev.String(), CheckID: "c", Title: "c", Severity: sev, Confidence: model.Confirmed, Host: host, KEV: kev}
	}
	// 1: a full scan of two hosts.
	full := save(at, Completed, `{"target":"10.0.0.0/24"}`, []model.Host{
		{Address: "10.0.0.10", Hostnames: []string{"nas.lan"}, Services: []model.Service{{Port: 22, Protocol: "tcp", Name: "ssh"}},
			OS: &model.OS{ID: "debian", Version: "12", Name: "Debian 12"}},
		{Address: "10.0.0.9", Services: []model.Service{{Port: 80, Protocol: "tcp", Name: "http"}}},
	}, []model.Finding{finding("10.0.0.10", model.Critical, true), finding("10.0.0.10", model.Medium, false), finding("10.0.0.9", model.Low, false)})
	// 2: host discovery a day later, with MACs and a new device. No ports, so the full scan's findings stay.
	disc := save(at.Add(24*time.Hour), Completed, `{"target":"10.0.0.0/24","ping_only":true}`, []model.Host{
		{Address: "10.0.0.10", MAC: "AA:BB:CC:00:00:01", Vendor: "Synology"},
		{Address: "10.0.0.50", MAC: "AA:BB:CC:00:00:02", Vendor: "Apple"},
	}, nil)
	// 3: a failed scan doesn't count.
	save(at.Add(48*time.Hour), Failed, `{}`, []model.Host{{Address: "10.0.0.99"}}, nil)

	assets, err := s.Assets()
	if err != nil {
		t.Fatal(err)
	}
	var addrs []string
	for _, a := range assets {
		addrs = append(addrs, a.Address)
	}
	if !slices.Equal(addrs, []string{"10.0.0.9", "10.0.0.10", "10.0.0.50"}) {
		t.Fatalf("assets %q", addrs)
	}
	nas := assets[1]
	if nas.Seen != 2 || !nas.FirstSeen.Equal(at) || !nas.LastSeen.Equal(at.Add(24*time.Hour)) || nas.LastRun != disc {
		t.Errorf("seen %d, %v to %v, last run %d", nas.Seen, nas.FirstSeen, nas.LastSeen, nas.LastRun)
	}
	if nas.MAC != "AA:BB:CC:00:00:01" || nas.Vendor != "Synology" || !slices.Equal(nas.Hostnames, []string{"nas.lan"}) || nas.OS == nil || nas.OS.Name != "Debian 12" {
		t.Errorf("details kept from both scans: %+v", nas)
	}
	if nas.PortRun != full || len(nas.Services) != 1 || nas.Services[0].Port != 22 || nas.Findings[model.Critical] != 1 || nas.Findings[model.Medium] != 1 || nas.KEV != 1 || nas.Total() != 2 {
		t.Errorf("port scan details: %+v", nas)
	}
	if apple := assets[2]; apple.PortRun != 0 || apple.Services != nil || apple.Total() != 0 || apple.Vendor != "Apple" {
		t.Errorf("discovery only: %+v", apple)
	}

	a, seen, ok, err := s.Asset("10.0.0.10")
	if err != nil || !ok || a.Address != "10.0.0.10" {
		t.Fatalf("Asset: %v %v %+v", ok, err, a)
	}
	if len(seen) != 2 || seen[0].RunID != disc || !seen[0].PingOnly || seen[1].RunID != full || seen[1].Services != 1 || seen[1].Findings[model.Critical] != 1 {
		t.Errorf("sightings %+v", seen)
	}
	if _, _, ok, err := s.Asset("10.0.0.99"); ok || err != nil {
		t.Errorf("a host only a failed scan saw: %v %v", ok, err)
	}
}

func TestCompareAddresses(t *testing.T) {
	got := []string{"router.lan", "10.0.0.10", "fd00::1", "10.0.0.9", "a.lan"}
	slices.SortFunc(got, CompareAddresses)
	if want := []string{"10.0.0.9", "10.0.0.10", "fd00::1", "a.lan", "router.lan"}; !slices.Equal(got, want) {
		t.Errorf("sorted %q", got)
	}
}
