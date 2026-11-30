// Known CVEs: adding them to scans, looking one up, and retro-scan.

package tools

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// cveDataCheck is the check ID used when the CVE data can't be read.
const cveDataCheck = "cve-data"

// Advisories loads the CVE data from DataDir. It returns nil and no error
// when there's none yet. It reads the file every time, so a running server
// picks up "nuqs update" right away.
func (s *Service) Advisories() (*advisory.DB, error) {
	if s.DataDir == "" {
		return nil, nil
	}
	return advisory.Load(s.DataDir)
}

// addCVEs adds a finding for every known CVE that affects a service in the
// report, then sorts it again so known exploited ones come first.
func (s *Service) addCVEs(rep *engine.Report) {
	db, err := s.Advisories()
	if err != nil {
		rep.Errors = append(rep.Errors, engine.CheckError{CheckID: cveDataCheck, Error: err.Error() + ", run nuqs update to download it again"})
		return
	}
	if db == nil {
		return
	}
	rep.Findings = append(rep.Findings, db.Findings(rep.Hosts)...)
	rep.Sort()
}

// cveInfo describes one CVE like a check, for the finding and check pages.
func (s *Service) cveInfo(id string) (CheckInfo, bool) {
	if !advisory.IsCVE(id) {
		return CheckInfo{}, false
	}
	db, err := s.Advisories()
	if err != nil || db == nil {
		return CheckInfo{}, false
	}
	a, ok := db.Get(id)
	if !ok {
		return CheckInfo{}, false
	}
	return CVEInfo(a), true
}

// CVEInfo describes one CVE the way a check is described.
func CVEInfo(a *advisory.Advisory) CheckInfo {
	info := CheckInfo{
		ID:          a.ID,
		Severity:    a.Severity.String(),
		Title:       a.ID,
		Description: a.Summary,
		Fix:         "Upgrade to a version the CVE lists as fixed, or apply your OS vendor's security update.",
		References:  []check.Reference{{Title: "NVD: " + a.ID, URL: "https://nvd.nist.gov/vuln/detail/" + a.ID}},
	}
	if a.Score > 0 {
		info.Description += fmt.Sprintf("\nCVSS score %.1f.", a.Score)
	}
	if a.KEV {
		info.Description += "\nCISA lists it as known exploited since " + a.KEVAdded + "."
		if a.Ransomware {
			info.Description += " Ransomware campaigns use it."
		}
		info.References = append(info.References, check.Reference{Title: "CISA known exploited vulnerabilities", URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + a.ID})
	}
	if a.EPSS > 0 {
		info.Description += fmt.Sprintf("\nEPSS gives it a %.1f%% chance of being exploited in the next 30 days.", a.EPSS*100)
	}
	for _, l := range a.Links {
		info.References = append(info.References, check.Reference{Title: l, URL: l})
	}
	for _, af := range a.Affects {
		info.Services = append(info.Services, af.Product)
	}
	return info
}

// RematchResult says what a retro-scan found.
type RematchResult struct {
	Scans     int // scans that were checked again
	New       int // CVE findings added to them
	Hosts     int // hosts those are on
	Exploited int // of the new findings and the old ones that just got on CISA's list, how many are known exploited
}

// Rematch is retro-scan: it matches the newest scan of every scope against
// the current CVE data again, with no network scan. New CVEs are added to
// that scan, so they show in it and as new in "nuqs diff". CVEs it already
// had get their KEV and EPSS updated.
func Rematch(st *store.Store, db *advisory.DB, now time.Time) (RematchResult, error) {
	res, _, err := rematch(st, db, now)
	return res, err
}

// rematch is Rematch, and also says which scans changed.
func rematch(st *store.Store, db *advisory.DB, now time.Time) (RematchResult, []int64, error) {
	var res RematchResult
	var changed []int64
	if db == nil {
		return res, nil, nil
	}
	runs, err := st.Latest()
	if err != nil {
		return res, nil, err
	}
	hosts := map[string]bool{}
	for _, r := range runs {
		res.Scans++
		have := map[string]model.Finding{}
		for _, f := range r.Report.Findings {
			have[f.ID] = f
		}
		var add []model.Finding
		touched := false
		for _, f := range db.Findings(r.Report.Hosts) {
			old, had := have[f.ID]
			if !had {
				f.Evidence = "Found by retro-scan on " + now.Local().Format("2006-01-02") + ", the scan wasn't run again. " + f.Evidence
				add = append(add, f)
				hosts[f.Host] = true
				if f.KEV {
					res.Exploited++
				}
				continue
			}
			if old.KEV != f.KEV || old.EPSS != f.EPSS {
				if err := st.SetRisk(r.ID, f.ID, f.KEV, f.EPSS); err != nil {
					return res, nil, err
				}
				touched = true
				if f.KEV && !old.KEV {
					res.Exploited++
				}
			}
		}
		if len(add) > 0 {
			if err := st.AddFindings(r.ID, add); err != nil {
				return res, nil, err
			}
			res.New += len(add)
			touched = true
		}
		if touched {
			changed = append(changed, r.ID)
		}
	}
	res.Hosts = len(hosts)
	return res, changed, nil
}

// Rematch runs retro-scan for the web server: it matches the newest saved
// scans against the CVE data again, then reloads the scans that changed, so
// the pages show the new CVEs right away.
func (m *Scans) Rematch(now time.Time) (RematchResult, error) {
	if m.Store == nil {
		return RematchResult{}, errors.New("retro-scan needs saved scans")
	}
	db, err := m.Service.Advisories()
	if err != nil {
		return RematchResult{}, err
	}
	if db == nil {
		return RematchResult{}, errors.New("there's no CVE data yet, run nuqs update")
	}
	res, changed, err := rematch(m.Store, db, now)
	if err != nil {
		return res, err
	}
	for _, id := range changed {
		r, err := m.Store.Run(id)
		if err != nil {
			return res, err
		}
		key := strconv.FormatInt(id, 10)
		m.mu.Lock()
		for _, e := range m.list {
			if e.scan.ID == key && e.scan.Status != ScanRunning {
				e.scan = fromRun(r)
			}
		}
		m.mu.Unlock()
	}
	return res, nil
}
