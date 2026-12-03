// "nuqs assets": every device the saved scans have seen, or one of them.

package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// assetJSON is one asset in --json output.
type assetJSON struct {
	Address   string          `json:"address"`
	Hostnames []string        `json:"hostnames,omitempty"`
	MAC       string          `json:"mac,omitempty"`
	Vendor    string          `json:"vendor,omitempty"`
	OS        *model.OS       `json:"os,omitempty"`
	FirstSeen time.Time       `json:"first_seen"`
	LastSeen  time.Time       `json:"last_seen"`
	Seen      int             `json:"seen"`
	LastScan  int64           `json:"last_scan"`
	PortScan  int64           `json:"port_scan,omitempty"` // 0 when only host discovery saw it
	Services  []model.Service `json:"services,omitempty"`
	Findings  map[string]int  `json:"findings"`
	KEV       int             `json:"kev"`
}

func (a *App) assets(args []string) int {
	fs := flag.NewFlagSet("assets", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	asJSON := fs.Bool("json", false, "print as JSON")
	onlyFindings := fs.Bool("findings", false, "only list assets with findings")
	fs.Usage = func() {
		fmt.Fprintln(a.Stderr, "Usage: nuqs assets [--json] [--findings] [address]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return ExitUsage
	}
	st, err := store.Open(a.dataDir())
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()

	if fs.NArg() == 1 {
		return a.asset(st, fs.Arg(0), *asJSON)
	}
	all, err := st.Assets()
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	var list []store.Asset
	for _, as := range all {
		if !*onlyFindings || as.Total() > 0 {
			list = append(list, as)
		}
	}
	if *asJSON {
		out := make([]assetJSON, 0, len(list))
		for _, as := range list {
			out = append(out, toAssetJSON(as))
		}
		return a.writeJSON(out)
	}
	if len(list) == 0 {
		if len(all) == 0 {
			fmt.Fprintln(a.Stdout, "No assets yet. Find every device on your network with: nuqs scan --ping-only 192.168.1.0/24")
		} else {
			fmt.Fprintln(a.Stdout, "No assets with findings.")
		}
		return ExitOK
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ADDRESS\tNAME\tMAKER\tOS\tOPEN PORTS\tFINDINGS\tLAST SEEN")
	for _, as := range list {
		ports := "-"
		if as.PortRun != 0 {
			ports = portsText(as.Services, 5)
		}
		osName := "-"
		if as.OS != nil {
			osName = as.OS.Name
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", as.Address, dash(strings.Join(as.Hostnames, ", ")), dash(as.Vendor),
			osName, ports, findingsText(as), as.LastSeen.Local().Format("Jan 2 15:04"))
	}
	if err := tw.Flush(); err != nil {
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "\n%d %s. See one with: nuqs assets <address>\n", len(list), plural(len(list), "asset", "assets"))
	return ExitOK
}

func (a *App) asset(st *store.Store, address string, asJSON bool) int {
	as, seen, ok, err := st.Asset(address)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	if !ok {
		fmt.Fprintf(a.Stderr, "no saved scan has seen %s\n", address)
		return ExitError
	}
	if asJSON {
		return a.writeJSON(toAssetJSON(as))
	}
	w := a.Stdout
	fmt.Fprintln(w, as.Address)
	row := func(label, value string) {
		if value != "" {
			fmt.Fprintf(w, "  %-12s %s\n", label, value)
		}
	}
	row("Names", strings.Join(as.Hostnames, ", "))
	row("MAC", strings.TrimSpace(as.MAC+" "+as.Vendor))
	if as.OS != nil {
		row("OS", as.OS.Name)
	}
	row("First seen", as.FirstSeen.Local().Format("Jan 2 2006 15:04"))
	row("Last seen", as.LastSeen.Local().Format("Jan 2 2006 15:04"))
	row("Findings", findingsText(as))
	if as.PortRun != 0 {
		fmt.Fprintf(w, "\nOpen ports (scan %d, %s):\n", as.PortRun, as.PortRunAt.Local().Format("Jan 2 15:04"))
		if len(as.Services) == 0 {
			fmt.Fprintln(w, "  none")
		}
		for _, s := range as.Services {
			fmt.Fprintf(w, "  %d/%s\t%s %s %s\n", s.Port, s.Protocol, s.Name, s.Product, s.Version)
		}
		if as.Total() > 0 {
			fmt.Fprintf(w, "  See the findings with: nuqs show %d\n", as.PortRun)
		}
	} else {
		fmt.Fprintf(w, "\nOnly host discovery has seen it. Scan its ports with: nuqs scan %s\n", as.Address)
	}
	fmt.Fprintf(w, "\nSeen in %d %s:\n", len(seen), plural(len(seen), "scan", "scans"))
	for _, sg := range seen {
		what := findingsCountText(sg.Findings, 0)
		if sg.PingOnly {
			what = "host discovery"
		}
		fmt.Fprintf(w, "  %-5d %s  %s, %s\n", sg.RunID, sg.Started.Local().Format("Jan 2 15:04"), sg.Name, what)
	}
	return ExitOK
}

func (a *App) writeJSON(v any) int {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	return ExitOK
}

func toAssetJSON(as store.Asset) assetJSON {
	out := assetJSON{Address: as.Address, Hostnames: as.Hostnames, MAC: as.MAC, Vendor: as.Vendor, OS: as.OS,
		FirstSeen: as.FirstSeen, LastSeen: as.LastSeen, Seen: as.Seen, LastScan: as.LastRun, PortScan: as.PortRun,
		Services: as.Services, Findings: map[string]int{}, KEV: as.KEV}
	for sev, n := range as.Findings {
		if n > 0 {
			out.Findings[model.Severity(sev).String()] = n
		}
	}
	return out
}

// findingsText is like "2 high, 1 medium (1 known exploited)".
func findingsText(as store.Asset) string {
	if as.PortRun == 0 {
		return "not scanned yet"
	}
	return findingsCountText(as.Findings, as.KEV)
}

func findingsCountText(counts [5]int, kev int) string {
	var parts []string
	for sev := model.Critical; sev >= model.Info; sev-- {
		if n := counts[sev]; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+sev.String())
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	text := strings.Join(parts, ", ")
	if kev > 0 {
		text += fmt.Sprintf(" (%d known exploited)", kev)
	}
	return text
}

// portsText is the first n ports, like "22, 80, 53/udp +2".
func portsText(services []model.Service, n int) string {
	if len(services) == 0 {
		return "none"
	}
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

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
