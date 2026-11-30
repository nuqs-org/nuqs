// Known CVEs: adding them to scans, looking one up, and retro-scan.

package tools

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// cveDataCheck is the check ID used when the CVE data can't be read.
const cveDataCheck = "cve-data"

// cveCache keeps the CVE data in memory and remembers which version of the
// file it came from.
type cveCache struct {
	mu   sync.Mutex
	db   *advisory.DB
	mod  time.Time
	size int64
}

// Advisories loads the CVE data from DataDir. It returns nil and no error
// when there's none yet. It's kept in memory and read again when the file
// changes, so a running server picks up "nuqs update" right away.
func (s *Service) Advisories() (*advisory.DB, error) {
	if s.DataDir == "" {
		return nil, nil
	}
	s.cves.mu.Lock()
	defer s.cves.mu.Unlock()
	fi, err := os.Stat(filepath.Join(s.DataDir, advisory.FileName))
	if err != nil {
		s.cves.db = nil
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read CVE data: %w", err)
	}
	if s.cves.db != nil && fi.ModTime().Equal(s.cves.mod) && fi.Size() == s.cves.size {
		return s.cves.db, nil
	}
	db, err := advisory.Load(s.DataDir)
	if err != nil {
		s.cves.db = nil
		return nil, err
	}
	s.cves.db, s.cves.mod, s.cves.size = db, fi.ModTime(), fi.Size()
	return db, nil
}

// CVEPageSize is how many CVEs one page of the CVE library shows.
var CVEPageSize = 60

// CVEQuery is a search in the CVE library. The zero value lists everything,
// most urgent first.
type CVEQuery struct {
	Text      string // matches the CVE ID, the description and product names
	Severity  string // "critical" to "info", empty for all
	Exploited bool   // only CVEs on CISA's known exploited list
	Sort      string // "risk" (default: known exploited, severity, EPSS), "newest" or "epss"
	Page      int    // 1 is the first page
}

// CVEItem is one CVE in the CVE library.
type CVEItem struct {
	ID        string
	Severity  string
	Score     float64
	Summary   string
	KEV       bool
	EPSS      float64
	Published time.Time
	Products  []string // like "openssh" or "http server"
}

// CVEPage is one page of CVE library results.
type CVEPage struct {
	Items    []CVEItem
	Total    int // CVEs matching the search
	All      int // CVEs in the data
	From, To int // which ones this page shows, counting from 1
	Page     int
	Pages    int
	Query    CVEQuery
}

// Link is the query string for another page of the same search.
func (p CVEPage) Link(page int) string {
	v := url.Values{}
	if p.Query.Text != "" {
		v.Set("q", p.Query.Text)
	}
	if p.Query.Severity != "" {
		v.Set("severity", p.Query.Severity)
	}
	if p.Query.Exploited {
		v.Set("exploited", "1")
	}
	if p.Query.Sort != "" && p.Query.Sort != "risk" {
		v.Set("sort", p.Query.Sort)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	return v.Encode()
}

// SearchCVEs searches the downloaded CVE data, a page at a time.
func (s *Service) SearchCVEs(q CVEQuery) (CVEPage, error) {
	db, err := s.Advisories()
	if err != nil || db == nil {
		return CVEPage{Query: q}, err
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	var hits []*advisory.Advisory
	for _, a := range db.Advisories {
		if q.Exploited && !a.KEV || q.Severity != "" && a.Severity.String() != q.Severity {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(a.ID), text) && !strings.Contains(strings.ToLower(a.Summary), text) &&
			!slices.ContainsFunc(a.Affects, func(af advisory.Affected) bool {
				return strings.Contains(af.Product, strings.ReplaceAll(text, " ", "_"))
			}) {
			continue
		}
		hits = append(hits, a)
	}
	slices.SortFunc(hits, func(a, b *advisory.Advisory) int {
		switch q.Sort {
		case "newest":
			return cmp.Or(b.Published.Compare(a.Published), cmp.Compare(b.ID, a.ID))
		case "epss":
			return cmp.Or(cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(b.ID, a.ID))
		default:
			return cmp.Or(compareBool(b.KEV, a.KEV), cmp.Compare(b.Severity, a.Severity), cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(b.ID, a.ID))
		}
	})
	p := CVEPage{Total: len(hits), All: db.Len(), Query: q, Pages: max(1, (len(hits)+CVEPageSize-1)/CVEPageSize)}
	p.Page = min(max(q.Page, 1), p.Pages)
	start := (p.Page - 1) * CVEPageSize
	end := min(start+CVEPageSize, len(hits))
	if start < end {
		p.From, p.To = start+1, end
	}
	for _, a := range hits[start:end] {
		p.Items = append(p.Items, cveItem(a))
	}
	return p, nil
}

func cveItem(a *advisory.Advisory) CVEItem {
	it := CVEItem{ID: a.ID, Severity: a.Severity.String(), Score: a.Score, Summary: a.Summary, KEV: a.KEV, EPSS: a.EPSS, Published: a.Published}
	for _, af := range a.Affects {
		_, product, _ := strings.Cut(af.Product, ":")
		product = strings.ReplaceAll(product, "_", " ")
		if !slices.Contains(it.Products, product) {
			it.Products = append(it.Products, product)
		}
	}
	return it
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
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
