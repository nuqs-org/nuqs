// The data sources "nuqs update" can download, and which ones the user picked.

package advisory

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Feed is one data source people can pick or skip.
type Feed struct {
	ID      string // like "nvd" or "osv-debian", used in "nuqs update --use"
	Name    string
	About   string
	Size    string // roughly how big the download is, like "Small download"
	Default bool   // picked when nobody chose yet
	// For distro package advisories from OSV: the ecosystem name in OSV's
	// bucket, like "Debian", and the /etc/os-release IDs it covers.
	OSV string
	IDs []string
}

// Feeds is every source, in the order they're downloaded and shown.
var Feeds = []Feed{
	{ID: "nvd", Name: "CVEs for network products", Default: true, Size: "Small download",
		About: "About 7,000 CVEs for the products Nmap finds most, like web servers, SSH and databases, plus any product seen in your scans."},
	{ID: "nvd-full", Name: "Every CVE in NVD", Size: "Big download",
		About: "Every CVE NVD has, so any product Nmap names can match. Takes 15 to 30 minutes the first time without an NVD API key, a few with one. Replaces the network products list."},
	{ID: "kev", Name: "CISA known exploited", Default: true, Size: "Small download",
		About: "Which CVEs attackers are using right now. Those findings go first."},
	{ID: "epss", Name: "EPSS exploit scores", Default: true, Size: "Small download",
		About: "How likely each CVE is to be exploited in the next 30 days."},
	{ID: "osv-debian", Name: "Debian packages", OSV: "Debian", IDs: []string{"debian"}, Size: "Big download",
		About: "Debian's own security tracker, for logged in scans of Debian hosts."},
	{ID: "osv-ubuntu", Name: "Ubuntu packages", OSV: "Ubuntu", IDs: []string{"ubuntu"}, Size: "Big download",
		About: "Ubuntu's own CVE tracker, for logged in scans of Ubuntu hosts."},
	{ID: "osv-alpine", Name: "Alpine packages", OSV: "Alpine", IDs: []string{"alpine"}, Size: "Small download",
		About: "Alpine's security database, for logged in scans of Alpine hosts and containers."},
	{ID: "osv-rocky", Name: "Rocky Linux packages", OSV: "Rocky Linux", IDs: []string{"rocky"}, Size: "Medium download",
		About: "Rocky Linux advisories, for logged in scans of Rocky hosts."},
	{ID: "osv-alma", Name: "AlmaLinux packages", OSV: "AlmaLinux", IDs: []string{"almalinux"}, Size: "Medium download",
		About: "AlmaLinux advisories, for logged in scans of AlmaLinux hosts."},
}

// FeedByID finds a feed.
func FeedByID(id string) (Feed, bool) {
	i := slices.IndexFunc(Feeds, func(f Feed) bool { return f.ID == id })
	if i < 0 {
		return Feed{}, false
	}
	return Feeds[i], true
}

// FeedForOS returns the distro feed for an /etc/os-release ID.
func FeedForOS(osID string) (Feed, bool) {
	for _, f := range Feeds {
		if slices.Contains(f.IDs, osID) {
			return f, true
		}
	}
	return Feed{}, false
}

// ChoiceFile keeps which feeds the user picked, in the data folder.
const ChoiceFile = "feeds.json"

// Choice is the set of picked feeds.
type Choice map[string]bool

// Picked lists the picked feed IDs in Feeds order.
func (c Choice) Picked() []string {
	var out []string
	for _, f := range Feeds {
		if c[f.ID] {
			out = append(out, f.ID)
		}
	}
	return out
}

// DefaultChoice is what's picked before anyone chooses.
func DefaultChoice() Choice {
	c := Choice{}
	for _, f := range Feeds {
		c[f.ID] = f.Default
	}
	return c
}

// ParseChoice reads a list like "nvd,kev,osv-debian".
func ParseChoice(list string) (Choice, error) {
	c := Choice{}
	for _, id := range strings.Split(list, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := FeedByID(id); !ok {
			return nil, fmt.Errorf("no data source called %q, see nuqs update --status", id)
		}
		c[id] = true
	}
	if len(c) == 0 {
		return nil, errors.New("pick at least one data source")
	}
	return c, nil
}

// LoadChoice reads the picked feeds from dir, or the defaults when nobody chose yet.
func LoadChoice(dir string) (Choice, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ChoiceFile))
	if errors.Is(err, os.ErrNotExist) {
		return DefaultChoice(), nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Use []string `json:"use"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("read %s: %w", ChoiceFile, err)
	}
	c := Choice{}
	for _, id := range doc.Use {
		if _, ok := FeedByID(id); ok {
			c[id] = true
		}
	}
	return c, nil
}

// Save writes the choice to dir.
func (c Choice) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(map[string][]string{"use": c.Picked()}, "", "  ") // strings only, can't fail
	return os.WriteFile(filepath.Join(dir, ChoiceFile), append(raw, '\n'), 0o600)
}
