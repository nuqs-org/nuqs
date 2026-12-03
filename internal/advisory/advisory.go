// Package advisory matches what Nmap found against known CVEs.
//
// Every CVE works like a check of its own. "nuqs update" downloads the CVEs
// for every product we know or have seen on the network (from NVD), CISA's
// known exploited list (KEV) and EPSS scores into one file in the data
// folder. After a scan, each service's product and version is compared with
// the version ranges of those CVEs, and every match becomes a finding with
// the CVE ID as its check ID. Saved scans can be matched again when new data
// arrives (retro-scan), with no network scan at all.
//
// A match only comes from a version number, so these findings are always
// "inferred". Linux distros often backport fixes without changing the
// version, and the evidence says so.
package advisory

import (
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/version"
)

// FileName is the CVE data file "nuqs update" writes into the data folder.
const FileName = "advisories.json.gz"

// Advisory is one CVE, with what it affects and how risky it is.
type Advisory struct {
	ID        string         `json:"id"`      // like "CVE-2024-6387"
	Summary   string         `json:"summary"` // the CVE description
	Severity  model.Severity `json:"severity"`
	Score     float64        `json:"score,omitempty"` // CVSS base score, 0 when NVD has none yet
	Published time.Time      `json:"published"`
	Affects   []Affected     `json:"affects"`
	Links     []string       `json:"links,omitempty"` // a few reference URLs

	KEV        bool    `json:"kev,omitempty"`        // on CISA's known exploited list
	KEVAdded   string  `json:"kev_added,omitempty"`  // when CISA added it, like "2024-07-01"
	Ransomware bool    `json:"ransomware,omitempty"` // CISA says ransomware campaigns use it
	EPSS       float64 `json:"epss,omitempty"`       // chance of exploitation in the next 30 days, 0 to 1
	// Distro is true for CVEs only a distro feed knows about, not NVD data.
	Distro bool `json:"distro,omitempty"`
}

// Affected is one product and the versions of it a CVE affects. Either
// Version names one exact version, or the four bounds give a range. An empty
// bound means no limit on that side.
type Affected struct {
	Product   string `json:"product"` // "vendor:product" as CVE data names it, like "openbsd:openssh"
	Version   string `json:"version,omitempty"`
	StartIncl string `json:"start_incl,omitempty"`
	StartExcl string `json:"start_excl,omitempty"`
	EndIncl   string `json:"end_incl,omitempty"`
	EndExcl   string `json:"end_excl,omitempty"`
}

// Source says when one data source was last updated and how many entries it had.
type Source struct {
	Updated time.Time `json:"updated"`
	Count   int       `json:"count"`
}

// DB is the downloaded CVE data. Load it with Load, it's read only after that.
type DB struct {
	Sources    map[string]Source    `json:"sources"`  // by feed ID, see Feeds
	Products   map[string]time.Time `json:"products"` // "vendor:product" to when its CVEs were last downloaded
	Advisories map[string]*Advisory `json:"advisories"`

	byProduct map[string][]*Advisory
}

// New returns an empty DB.
func New() *DB {
	return &DB{Sources: map[string]Source{}, Products: map[string]time.Time{}, Advisories: map[string]*Advisory{}}
}

// Load reads the CVE data from dir. It returns nil and no error when there's
// no data yet, scans then simply have no CVE findings.
func Load(dir string) (*DB, error) {
	f, err := os.Open(filepath.Join(dir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read CVE data: %w", err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("read CVE data: %w", err)
	}
	db := New()
	if err := json.NewDecoder(zr).Decode(db); err != nil {
		return nil, fmt.Errorf("read CVE data: %w", err)
	}
	if db.Sources == nil {
		db.Sources = map[string]Source{}
	}
	if db.Products == nil {
		db.Products = map[string]time.Time{}
	}
	if db.Advisories == nil {
		db.Advisories = map[string]*Advisory{}
	}
	db.index()
	return db, nil
}

// Save writes the CVE data to dir. It writes a temporary file and renames it,
// so the old data stays whole if anything fails on the way.
func (db *DB) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("save CVE data: %w", err)
	}
	tmp, err := os.CreateTemp(dir, FileName+".*.tmp")
	if err != nil {
		return fmt.Errorf("save CVE data: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // fails harmlessly after the rename
	zw := gzip.NewWriter(tmp)
	err = json.NewEncoder(zw).Encode(db)
	err = cmp.Or(err, zw.Close(), tmp.Sync(), tmp.Close())
	if err != nil {
		return fmt.Errorf("save CVE data: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, FileName)); err != nil {
		return fmt.Errorf("save CVE data: %w", err)
	}
	db.index()
	return nil
}

// index builds the product lookup used by Match.
func (db *DB) index() {
	db.byProduct = map[string][]*Advisory{}
	for _, a := range db.Advisories {
		seen := map[string]bool{}
		for _, af := range a.Affects {
			if !seen[af.Product] {
				seen[af.Product] = true
				db.byProduct[af.Product] = append(db.byProduct[af.Product], a)
			}
		}
	}
	for _, list := range db.byProduct {
		slices.SortFunc(list, func(a, b *Advisory) int { return cmp.Compare(a.ID, b.ID) })
	}
}

// Get returns one CVE by its ID, like "CVE-2024-6387".
func (db *DB) Get(id string) (*Advisory, bool) {
	if db == nil {
		return nil, false
	}
	a, ok := db.Advisories[strings.ToUpper(strings.TrimSpace(id))]
	return a, ok
}

// Len is how many CVEs the data has.
func (db *DB) Len() int {
	if db == nil {
		return 0
	}
	return len(db.Advisories)
}

// IsCVE reports whether id looks like a CVE ID, like "CVE-2024-6387".
func IsCVE(id string) bool {
	year, num, ok := strings.Cut(strings.TrimPrefix(id, "CVE-"), "-")
	return strings.HasPrefix(id, "CVE-") && ok && len(year) == 4 && len(num) >= 4 && allDigits(year) && allDigits(num)
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Findings returns a finding for every known CVE that affects a service on
// these hosts, sorted by host, port and CVE. A nil DB has none.
func (db *DB) Findings(hosts []model.Host) []model.Finding {
	if db == nil {
		return nil
	}
	var out []model.Finding
	for _, h := range hosts {
		for _, svc := range h.Services {
			out = append(out, db.Match(h.Address, svc)...)
		}
	}
	return out
}

// Match returns a finding for every known CVE that affects one service.
// Services Nmap only guessed from the port, or without a version, never
// match: a CVE on a guess would be noise.
func (db *DB) Match(host string, svc model.Service) []model.Finding {
	if db == nil || svc.Guessed {
		return nil
	}
	keys, ver := Identify(svc)
	if ver == "" || len(keys) == 0 {
		return nil
	}
	label := productLabel(svc)
	var out []model.Finding
	seen := map[string]bool{}
	var best Affected // the fix that's newest, so it fixes every CVE here
	for _, key := range keys {
		scheme := schemeFor(key)
		for _, a := range db.byProduct[key] {
			if seen[a.ID] {
				continue
			}
			for _, af := range a.Affects {
				if af.Product != key {
					continue
				}
				if ok, why := af.matches(scheme, ver); ok {
					seen[a.ID] = true
					out = append(out, a.finding(host, svc, label, ver, why, af))
					if laterFix(scheme, af, best) {
						best = af
					}
					break
				}
			}
		}
	}
	// One upgrade to the newest fixed version fixes every CVE on this
	// service, so each says that one. Then By fix shows it once. A CVE
	// whose data names no fixed version is fixed by it too.
	if best.EndExcl != "" || best.EndIncl != "" {
		fix := fixFor(label, best)
		for i := range out {
			out[i].Fix = fix
		}
	}
	slices.SortFunc(out, func(x, y model.Finding) int { return cmp.Compare(x.CheckID, y.CheckID) })
	return out
}

// laterFix reports whether af's fixed version is newer than best's. "Newer
// than 9.8" beats "9.8 or later". Ones without a fixed version never win.
func laterFix(scheme version.Scheme, af, best Affected) bool {
	v, incl := fixBound(af)
	if v == "" {
		return false
	}
	bv, bincl := fixBound(best)
	if bv == "" {
		return true
	}
	c, err := scheme.Compare(v, bv)
	if err != nil {
		return false
	}
	return c > 0 || c == 0 && incl && !bincl
}

// fixBound is the version a CVE is fixed after, and whether that version
// itself is still affected ("newer than 9.8") or already fixed ("9.8 or later").
func fixBound(af Affected) (string, bool) {
	if af.EndExcl != "" {
		return af.EndExcl, false
	}
	return af.EndIncl, af.EndIncl != ""
}

// finding turns one CVE match into a finding.
func (a *Advisory) finding(host string, svc model.Service, label, ver, why string, af Affected) model.Finding {
	evidence := fmt.Sprintf("Nmap saw %s %s here, and %s affects %s. This is from the version number only, the OS may have patched it without changing the version.", label, ver, a.ID, why)
	return model.Finding{
		ID:          model.FindingID(host, a.ID, svc.Port, svc.Protocol),
		CheckID:     a.ID,
		Title:       a.ID + " in " + label,
		Severity:    a.Severity,
		Confidence:  model.Inferred,
		Host:        host,
		Port:        svc.Port,
		Protocol:    svc.Protocol,
		Evidence:    evidence,
		Fix:         fixFor(label, af),
		KEV:         a.KEV,
		EPSS:        a.EPSS,
		Remediation: "Upgrade " + label,
	}
}

// fixFor says which version fixes a CVE, when the data tells us.
func fixFor(label string, af Affected) string {
	switch {
	case af.EndExcl != "":
		return fmt.Sprintf("Upgrade %s to %s or later.", label, af.EndExcl)
	case af.EndIncl != "":
		return fmt.Sprintf("Upgrade %s to a version newer than %s.", label, af.EndIncl)
	default:
		return fmt.Sprintf("Upgrade %s to a version the CVE lists as fixed, or apply your OS vendor's security update.", label)
	}
}

// matches reports whether ver is affected, and says which versions are, in words.
func (af Affected) matches(scheme version.Scheme, ver string) (bool, string) {
	is := func(a, b string, want ...int) bool {
		c, err := scheme.Compare(a, b)
		return err == nil && slices.Contains(want, c)
	}
	if af.Version != "" {
		return is(ver, af.Version, 0), "version " + af.Version
	}
	if af.StartIncl == "" && af.StartExcl == "" && af.EndIncl == "" && af.EndExcl == "" {
		return false, "" // "every version" is too broad to trust
	}
	var words []string
	if af.StartIncl != "" {
		if !is(ver, af.StartIncl, 0, 1) {
			return false, ""
		}
		words = append(words, "from "+af.StartIncl)
	}
	if af.StartExcl != "" {
		if !is(ver, af.StartExcl, 1) {
			return false, ""
		}
		words = append(words, "after "+af.StartExcl)
	}
	if af.EndExcl != "" {
		if !is(ver, af.EndExcl, -1) {
			return false, ""
		}
		words = append(words, "before "+af.EndExcl)
	}
	if af.EndIncl != "" {
		if !is(ver, af.EndIncl, -1, 0) {
			return false, ""
		}
		words = append(words, "up to "+af.EndIncl)
	}
	return true, "versions " + strings.Join(words, " ")
}

// schemeFor picks how to compare versions of a product. OpenSSH has its own
// style (9.6p1), everything else compares like Debian's upstream versions,
// which handles "1.18.0", "2.4.62" and "7.0.11" the way people expect.
func schemeFor(key string) version.Scheme {
	if key == "openbsd:openssh" {
		return version.OpenSSH
	}
	return version.Debian
}

// productLabel is the product name shown to people, like "OpenSSH".
func productLabel(svc model.Service) string {
	if p := strings.TrimSpace(svc.Product); p != "" {
		return p
	}
	if keys, _ := Identify(svc); len(keys) > 0 {
		_, product, _ := strings.Cut(keys[0], ":")
		return product
	}
	return svc.Name
}
