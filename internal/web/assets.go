// The Assets pages: every device the saved scans have seen, and one device
// with its open ports, findings and the scans that saw it.

package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

type assetRow struct {
	store.Asset
	Ports  string // like "22, 80, 443/udp", empty when none
	Counts sevCounts
}

type assetsData struct {
	Rows                         []assetRow
	All, WithFindings, Exploited int
	NotScanned                   int // seen only by host discovery
	Query, Show                  string
	NoStore                      bool
}

func (h *Handler) assetsPage(w http.ResponseWriter, r *http.Request) {
	data := assetsData{Query: strings.TrimSpace(r.URL.Query().Get("q")), Show: r.URL.Query().Get("show")}
	assets, err := h.Scans.Assets()
	if errors.Is(err, tools.ErrNoStore) {
		data.NoStore = true
	} else if err != nil {
		http.Error(w, "couldn't read the saved scans", http.StatusInternalServerError)
		return
	}
	q := strings.ToLower(data.Query)
	for _, a := range assets {
		data.All++
		switch {
		case a.PortRun == 0:
			data.NotScanned++
		case a.Total() > 0:
			data.WithFindings++
		}
		if a.KEV > 0 {
			data.Exploited++
		}
		if !assetShown(a, q, data.Show) {
			continue
		}
		data.Rows = append(data.Rows, assetRow{Asset: a, Ports: portList(a.Services, 4), Counts: assetCounts(a)})
	}
	h.render(w, r, "assets.html", page{Title: "Assets", Nav: "assets", Crumbs: []crumb{{Label: "Assets"}}, Data: data})
}

// assetShown says if an asset passes the search and the Show filter.
func assetShown(a store.Asset, q, show string) bool {
	switch show {
	case "findings":
		if a.Total() == 0 {
			return false
		}
	case "exploited":
		if a.KEV == 0 {
			return false
		}
	case "unscanned":
		if a.PortRun != 0 {
			return false
		}
	}
	if q == "" {
		return true
	}
	text := []string{a.Address, a.MAC, a.Vendor, strings.Join(a.Hostnames, " ")}
	if a.OS != nil {
		text = append(text, a.OS.Name)
	}
	for _, s := range a.Services {
		text = append(text, strconv.Itoa(s.Port), s.Name, s.Product)
	}
	return strings.Contains(strings.ToLower(strings.Join(text, " ")), q)
}

type assetData struct {
	store.Asset
	Counts    sevCounts
	Seen      []sightingRow
	PortScan  string // name of the newest port scan
	PortScanD string // its ID, for links
}

type sightingRow struct {
	store.Sighting
	ID     string
	Counts sevCounts
}

func (h *Handler) assetPage(w http.ResponseWriter, r *http.Request) {
	addr := r.PathValue("address")
	a, seen, ok, err := h.Scans.Asset(addr)
	if err != nil && !errors.Is(err, tools.ErrNoStore) {
		http.Error(w, "couldn't read the saved scans", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	data := assetData{Asset: a, Counts: assetCounts(a)}
	for _, sg := range seen {
		row := sightingRow{Sighting: sg, ID: strconv.FormatInt(sg.RunID, 10)}
		for sev, n := range sg.Findings {
			for range n {
				row.Counts.add(model.Severity(sev))
			}
		}
		data.Seen = append(data.Seen, row)
		if sg.RunID == a.PortRun {
			data.PortScan, data.PortScanD = sg.Name, row.ID
		}
	}
	h.render(w, r, "asset.html", page{
		Title: addr, Nav: "assets",
		Crumbs: []crumb{{Label: "Assets", Href: "/assets"}, {Label: addr}},
		Data:   data,
	})
}

func assetCounts(a store.Asset) sevCounts {
	return sevCounts{Critical: a.Findings[model.Critical], High: a.Findings[model.High], Medium: a.Findings[model.Medium], Low: a.Findings[model.Low], Info: a.Findings[model.Info]}
}

// portList is the first n open ports, like "22, 80, 443/udp +3".
func portList(services []model.Service, n int) string {
	var ports []string
	for i, s := range services {
		if i == n {
			ports = append(ports, fmt.Sprintf("+%d", len(services)-n))
			break
		}
		p := strconv.Itoa(s.Port)
		if s.Protocol == "udp" {
			p += "/udp"
		}
		ports = append(ports, p)
	}
	return strings.Join(ports, ", ")
}

// ago says how long ago t was, the way people say it.
func ago(t time.Time, now time.Time) string {
	d := now.Sub(t)
	switch {
	case t.IsZero():
		return ""
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	case d < 7*24*time.Hour:
		days := int(d.Hours() / 24)
		if days == 1 {
			return "yesterday"
		}
		return fmt.Sprintf("%d days ago", days)
	}
	return t.Local().Format("Jan 2, 2006")
}
