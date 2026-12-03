// Package output writes scan reports for terminals, browsers and other tools.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
)

// JSON writes the full report as indented JSON.
func JSON(w io.Writer, r *engine.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Text writes a short, readable summary: hosts, findings with their fix,
// and any checks that failed to run.
func Text(w io.Writer, r *engine.Report) error {
	p := &printer{w: w}
	p.f("Scanned %s in %s\n", strings.Join(r.Targets, ", "), r.Finished.Sub(r.Started).Round(100*time.Millisecond))
	p.f("Hosts up: %d, open services: %d\n\n", len(r.Hosts), countServices(r))

	// A ping only scan has hosts and nothing else, so list them.
	if countServices(r) == 0 && len(r.Hosts) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  HOST\tNAME\tMAC\tVENDOR")
		for _, h := range r.Hosts {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", h.Address, or(strings.Join(h.Hostnames, ", ")), or(h.MAC), or(h.Vendor))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		p.f("\n")
	}

	if len(r.Findings) == 0 {
		p.f("No findings.\n")
	} else {
		p.f("Findings (%d):\n", len(r.Findings))
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		kev := slices.ContainsFunc(r.Findings, func(f model.Finding) bool { return f.KEV })
		if kev {
			fmt.Fprintln(tw, "  SEVERITY\tEXPLOITED\tCONFIDENCE\tHOST\tPORT\tCHECK\tTITLE")
		} else {
			fmt.Fprintln(tw, "  SEVERITY\tCONFIDENCE\tHOST\tPORT\tCHECK\tTITLE")
		}
		for _, f := range r.Findings {
			exploited := ""
			if kev {
				exploited = "-\t"
				if f.KEV {
					exploited = "yes\t"
				}
			}
			fmt.Fprintf(tw, "  %s\t%s%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(f.Severity.String()), exploited, confidence(f), f.Host, where(f.Port, f.Protocol), f.CheckID, f.Title)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		p.f("\nDetails:\n")
		for _, f := range r.Findings {
			p.f("  [%s] %s on %s (%s%s)\n", strings.ToUpper(f.Severity.String()), f.Title, at(f.Host, f.Port), confidence(f), risk(f))
			p.f("    Evidence: %s\n", strings.ReplaceAll(f.Evidence, "\n", "\n              "))
			p.f("    Fix: %s\n", f.Fix)
		}
	}

	if len(r.Errors) > 0 {
		p.f("\nChecks that could not finish (%d):\n", len(r.Errors))
		for _, e := range r.Errors {
			p.f("  %s on %s: %s\n", e.CheckID, at(e.Host, e.Port), firstLine(e.Error))
		}
	}
	return p.err
}

// or is s, or "-" when it's empty.
func or(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// printer remembers the first write error so we don't check every line.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, a ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, a...)
	}
}

// confidence treats an empty value as confirmed, the same rule the engine uses.
func confidence(f model.Finding) model.Confidence {
	if f.Confidence == "" {
		return model.Confirmed
	}
	return f.Confidence
}

// risk says how likely a CVE finding is to be exploited, for the details line.
func risk(f model.Finding) string {
	var parts []string
	if f.KEV {
		parts = append(parts, "KNOWN EXPLOITED")
	}
	if f.EPSS > 0 {
		parts = append(parts, fmt.Sprintf("EPSS %.1f%%", f.EPSS*100))
	}
	if len(parts) == 0 {
		return ""
	}
	return ", " + strings.Join(parts, ", ")
}

func countServices(r *engine.Report) int {
	n := 0
	for _, h := range r.Hosts {
		n += len(h.Services)
	}
	return n
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// where is a finding's port, or "package" for one found in an installed
// package by a logged in scan.
func where(port int, proto string) string {
	if port == 0 {
		return "package"
	}
	return fmt.Sprintf("%d/%s", port, proto)
}

// at is "host:port", or just the host when there's no port.
func at(host string, port int) string {
	if port == 0 {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}
