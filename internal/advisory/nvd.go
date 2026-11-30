// Reading CVEs from NVD's CVE API (version 2.0).

package advisory

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// nvdPage is one page of NVD's CVE API, only the parts we use.
type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics        map[string][]nvdMetric `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			Negate   bool `json:"negate"`
			CPEMatch []struct {
				Vulnerable            bool   `json:"vulnerable"`
				Criteria              string `json:"criteria"`
				VersionStartIncluding string `json:"versionStartIncluding"`
				VersionStartExcluding string `json:"versionStartExcluding"`
				VersionEndIncluding   string `json:"versionEndIncluding"`
				VersionEndExcluding   string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// nvdMetric is one CVSS score. CVSS 2 keeps baseSeverity outside cvssData,
// the newer versions keep it inside.
type nvdMetric struct {
	Type         string `json:"type"` // "Primary" (NVD's own) or "Secondary"
	BaseSeverity string `json:"baseSeverity"`
	CVSSData     struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

// maxLinks caps how many reference links we keep per CVE, the NVD page has the rest.
const maxLinks = 5

// readNVD reads one page of NVD's CVE API. rejected lists CVEs NVD has
// withdrawn, so an update can drop them.
func readNVD(r io.Reader) (page nvdPage, advisories []*Advisory, rejected []string, err error) {
	if err := json.NewDecoder(r).Decode(&page); err != nil {
		return page, nil, nil, fmt.Errorf("reading NVD data: %w", err)
	}
	for _, v := range page.Vulnerabilities {
		c := v.CVE
		if !IsCVE(c.ID) {
			continue
		}
		if strings.EqualFold(c.VulnStatus, "Rejected") {
			rejected = append(rejected, c.ID)
			continue
		}
		if a := c.advisory(); len(a.Affects) > 0 {
			advisories = append(advisories, a)
		}
	}
	return page, advisories, rejected, nil
}

// advisory keeps what we need from one NVD CVE.
func (c nvdCVE) advisory() *Advisory {
	a := &Advisory{ID: c.ID}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			a.Summary = strings.TrimSpace(d.Value)
			break
		}
	}
	a.Published, _ = time.Parse("2006-01-02T15:04:05.000", c.Published)
	a.Severity, a.Score = c.severity()
	seen := map[Affected]bool{}
	for _, conf := range c.Configurations {
		for _, n := range conf.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue // a platform it runs on, not the vulnerable product
				}
				vendor, product, ver, ok := parseCPE(m.Criteria)
				if !ok {
					continue
				}
				af := Affected{
					Product:   vendor + ":" + product,
					StartIncl: m.VersionStartIncluding,
					StartExcl: m.VersionStartExcluding,
					EndIncl:   m.VersionEndIncluding,
					EndExcl:   m.VersionEndExcluding,
				}
				if ver != "" {
					af.Version = ver + cpeUpdate(m.Criteria)
				}
				if !seen[af] {
					seen[af] = true
					a.Affects = append(a.Affects, af)
				}
			}
		}
	}
	for _, ref := range c.References {
		if len(a.Links) == maxLinks {
			break
		}
		if strings.HasPrefix(ref.URL, "https://") || strings.HasPrefix(ref.URL, "http://") {
			a.Links = append(a.Links, ref.URL)
		}
	}
	return a
}

// cpeUpdate returns the update part of a CPE 2.3 name, like "p1" for
// "cpe:2.3:a:openbsd:openssh:7.2:p1:*:...". OpenSSH keeps its portable
// release there, and the version only means something with it.
func cpeUpdate(cpe string) string {
	parts := strings.Split(cpe, ":")
	if len(parts) > 6 && parts[6] != "*" && parts[6] != "-" {
		return strings.ToLower(parts[6])
	}
	return ""
}

// severity picks the CVSS score to trust: 3.1 first, then 4.0, 3.0 and 2,
// and NVD's own score before anyone else's. No score at all counts as info.
func (c nvdCVE) severity() (model.Severity, float64) {
	for _, key := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"} {
		list := c.Metrics[key]
		if len(list) == 0 {
			continue
		}
		m := list[0]
		for _, x := range list {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		name := m.CVSSData.BaseSeverity
		if name == "" {
			name = m.BaseSeverity
		}
		if sev, err := model.ParseSeverity(name); err == nil {
			return sev, m.CVSSData.BaseScore
		}
		if strings.EqualFold(name, "NONE") {
			return model.Info, m.CVSSData.BaseScore
		}
	}
	return model.Info, 0
}
