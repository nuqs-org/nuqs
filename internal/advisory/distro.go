// Distro package advisories from OSV, matched against the packages a logged
// in scan found.

package advisory

import (
	"archive/zip"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/version"
)

// Distro is one distro's advisories, cut down to what matching needs.
type Distro struct {
	Feed    string    `json:"feed"` // like "osv-debian"
	Updated time.Time `json:"updated"`
	// Fixes is ecosystem ("Debian:12"), then package, then its fixes.
	Fixes map[string]map[string][]Fix `json:"fixes"`
	Notes map[string]Note             `json:"notes"` // by advisory ID
}

// Fix says one advisory affects a package from Introduced (empty: from the
// start) until Fixed.
type Fix struct {
	ID         string `json:"id"`
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed"`
}

// Note is what we show about one advisory.
type Note struct {
	Summary  string         `json:"summary,omitempty"`
	Severity model.Severity `json:"severity"`
	Score    float64        `json:"score,omitempty"`
	Rated    bool           `json:"rated,omitempty"` // the distro gave a severity, Severity isn't a guess
	CVEs     []string       `json:"cves,omitempty"`
}

// DistroFile is the file a distro feed is saved in.
func DistroFile(feed string) string { return feed + ".json.gz" }

// LoadDistro reads one distro feed from dir, nil and no error when it isn't there.
func LoadDistro(dir, feed string) (*Distro, error) {
	var d Distro
	err := readFile(filepath.Join(dir, DistroFile(feed)), func(r io.Reader) error { return json.NewDecoder(r).Decode(&d) })
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s data: %w", feed, err)
	}
	return &d, nil
}

// Save writes the feed to dir, through a temporary file like DB.Save.
func (d *Distro) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := DistroFile(d.Feed)
	tmp, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	zw := gzip.NewWriter(tmp)
	err = json.NewEncoder(zw).Encode(d)
	if err = cmp.Or(err, zw.Close(), tmp.Close()); err != nil {
		return fmt.Errorf("save %s data: %w", d.Feed, err)
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

// Count is how many advisories the feed has.
func (d *Distro) Count() int {
	if d == nil {
		return 0
	}
	return len(d.Notes)
}

// osvEntry is the part of an OSV advisory we read (https://ossf.github.io/osv-schema/).
type osvEntry struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Urgency string `json:"urgency"` // Debian
		} `json:"ecosystem_specific"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// ReadOSVZip reads OSV's all.zip for one distro. Debian, Ubuntu and Alpine
// publish one advisory per CVE next to their grouped ones (DSA, USN), so we
// keep only the per-CVE ones and each CVE shows once. Advisories without a
// fixed version are skipped: there's nothing to upgrade to yet.
func ReadOSVZip(path string, feed Feed, now time.Time) (*Distro, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("read %s data: %w", feed.Name, err)
	}
	defer func() { _ = zr.Close() }()
	d := &Distro{Feed: feed.ID, Updated: now, Fixes: map[string]map[string][]Fix{}, Notes: map[string]Note{}}
	perCVE := feed.ID == "osv-debian" || feed.ID == "osv-ubuntu" || feed.ID == "osv-alpine"
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 16<<20 {
			continue
		}
		if perCVE && !strings.Contains(f.Name, "CVE-") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		var e osvEntry
		err = json.NewDecoder(rc).Decode(&e)
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f.Name, err)
		}
		d.add(&e)
	}
	if len(d.Notes) == 0 {
		return nil, fmt.Errorf("no %s advisories in the download", feed.Name)
	}
	return d, nil
}

// add keeps the parts of one OSV advisory that have a fix.
func (d *Distro) add(e *osvEntry) {
	if e.ID == "" || e.Withdrawn != "" {
		return
	}
	rated := ""
	kept := false
	for _, af := range e.Affected {
		eco, pkg := af.Package.Ecosystem, af.Package.Name
		if eco == "" || pkg == "" {
			continue
		}
		rated = cmp.Or(rated, af.DatabaseSpecific.Severity, af.EcosystemSpecific.Urgency)
		for _, r := range af.Ranges {
			if r.Type != "ECOSYSTEM" {
				continue
			}
			intro := ""
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					intro = ev.Introduced
				}
				if ev.Fixed == "" {
					continue
				}
				if d.Fixes[eco] == nil {
					d.Fixes[eco] = map[string][]Fix{}
				}
				fix := Fix{ID: e.ID, Fixed: ev.Fixed}
				if intro != "0" {
					fix.Introduced = intro
				}
				d.Fixes[eco][pkg] = append(d.Fixes[eco][pkg], fix)
				kept = true
			}
		}
	}
	if !kept {
		return
	}
	n := Note{Summary: cmp.Or(e.Summary, firstLine(e.Details))}
	for _, id := range slices.Concat([]string{e.ID}, e.Aliases, e.Upstream) {
		if cve := cveIn(id); cve != "" && !slices.Contains(n.CVEs, cve) {
			n.CVEs = append(n.CVEs, cve)
		}
	}
	for _, s := range e.Severity {
		if s.Type == "CVSS_V3" {
			if score, ok := cvss3Score(s.Score); ok {
				n.Score, n.Severity, n.Rated = score, severityOf(score), true
			}
		} else if rated == "" {
			rated = s.Score // like Ubuntu's {"type": "Ubuntu", "score": "medium"}
		}
	}
	if !n.Rated {
		if sev, ok := distroSeverity(cmp.Or(e.DatabaseSpecific.Severity, rated)); ok {
			n.Severity, n.Rated = sev, true
		} else {
			n.Severity = model.Medium
		}
	}
	d.Notes[e.ID] = n
}

// cveIn finds the CVE ID in an ID like "DEBIAN-CVE-2024-1234" or "CVE-2024-1234".
func cveIn(id string) string {
	i := strings.Index(id, "CVE-")
	if i < 0 || !IsCVE(id[i:]) {
		return ""
	}
	return id[i:]
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 300 {
		s = s[:297] + "..."
	}
	return s
}

// distroSeverity reads severity words distros use, like Ubuntu's "medium"
// or Red Hat's "Important".
func distroSeverity(s string) (model.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return model.Critical, true
	case "high", "important":
		return model.High, true
	case "medium", "moderate":
		return model.Medium, true
	case "low", "negligible", "unimportant":
		return model.Low, true
	}
	return 0, false
}

func severityOf(score float64) model.Severity {
	switch {
	case score >= 9:
		return model.Critical
	case score >= 7:
		return model.High
	case score >= 4:
		return model.Medium
	case score > 0:
		return model.Low
	}
	return model.Info
}

// Ecosystems returns the OSV ecosystem names an OS release uses, best first.
// Ubuntu names its LTS releases "Ubuntu:22.04:LTS".
func Ecosystems(os *model.OS) []string {
	if os == nil {
		return nil
	}
	v := os.Version
	major, _, _ := strings.Cut(v, ".")
	switch os.ID {
	case "debian":
		return []string{"Debian:" + major}
	case "ubuntu":
		return []string{"Ubuntu:" + v + ":LTS", "Ubuntu:" + v}
	case "alpine":
		parts := strings.SplitN(v, ".", 3)
		if len(parts) >= 2 {
			return []string{"Alpine:v" + parts[0] + "." + parts[1]}
		}
	case "rocky":
		return []string{"Rocky Linux:" + major}
	case "almalinux":
		return []string{"AlmaLinux:" + major}
	}
	return nil
}

// DistroScheme is how versions compare on a distro, RPM style or Debian style.
func DistroScheme(osID string) version.Scheme { return distroScheme(osID) }

// distroScheme picks how a distro compares versions.
func distroScheme(osID string) version.Scheme {
	if osID == "rocky" || osID == "almalinux" {
		return version.RPM
	}
	return version.Debian // also fine for Alpine's "1.2.3-r4"
}

// PackageHit is one advisory that affects an installed package.
type PackageHit struct {
	Advisory string // like "DEBIAN-CVE-2024-1234" or "RLSA-2024:1234"
	Package  string // the package as the advisory names it, often the source package
	Version  string // what's installed
	Fixed    string
	Note     Note
}

// MatchPackages returns every advisory in the feed that affects a package
// on a host, sorted by package and advisory. Debian and Ubuntu advisories
// name source packages, so a package is looked up by its source name too.
func (d *Distro) MatchPackages(os *model.OS, pkgs []model.Package) []PackageHit {
	if d == nil || os == nil {
		return nil
	}
	var fixes map[string][]Fix
	for _, eco := range Ecosystems(os) {
		if fixes = d.Fixes[eco]; fixes != nil {
			break
		}
	}
	if fixes == nil {
		return nil
	}
	scheme := distroScheme(os.ID)
	seen := map[string]bool{}
	var out []PackageHit
	for _, p := range pkgs {
		name, ver := p.Name, p.Version
		if p.Source != "" {
			name = p.Source
		}
		if p.SourceVersion != "" {
			ver = p.SourceVersion
		}
		for _, cand := range []struct{ name, ver string }{{name, ver}, {p.Name, p.Version}} {
			for _, fx := range fixes[cand.name] {
				key := fx.ID + "|" + name // once per source package, even if binaries are listed too
				if seen[key] || !fx.affects(scheme, cand.ver) {
					continue
				}
				seen[key] = true
				out = append(out, PackageHit{Advisory: fx.ID, Package: cand.name, Version: cand.ver, Fixed: fx.Fixed, Note: d.Notes[fx.ID]})
			}
		}
	}
	slices.SortFunc(out, func(a, b PackageHit) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Advisory, b.Advisory))
	})
	return out
}

// affects reports whether ver is at or after Introduced and before Fixed.
func (f Fix) affects(scheme version.Scheme, ver string) bool {
	if c, err := scheme.Compare(ver, f.Fixed); err != nil || c >= 0 {
		return false
	}
	if f.Introduced == "" {
		return true
	}
	c, err := scheme.Compare(ver, f.Introduced)
	return err == nil && c >= 0
}
