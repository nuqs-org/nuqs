// Package model holds the small set of types that every part of Nuqs shares.
//
// A scan finds hosts, each host has services (open ports), and checks turn
// services into findings. Nothing in here does any work, it only describes data.
package model

import (
	"fmt"
	"strings"
)

// Severity says how bad a finding is.
type Severity int

// Severity levels, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

// String returns the lowercase name, for example "high".
func (s Severity) String() string {
	if s < Info || s > Critical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity turns a name like "High" or "high" back into a Severity.
func ParseSeverity(name string) (Severity, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	for i, v := range severityNames {
		if v == n {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q", name)
}

// MarshalText writes the severity as its name, so JSON shows "high" and not 3.
func (s Severity) MarshalText() ([]byte, error) {
	if s < Info || s > Critical {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText reads a severity name back.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Confidence says how sure we are that a finding is real.
type Confidence string

// The two confidence levels.
const (
	// Confirmed means we saw the problem ourselves, like a login that worked.
	Confirmed Confidence = "confirmed"
	// Inferred means we only know it from a version number, or Nmap only
	// guessed the service from the port. Either way it may not be real.
	Inferred Confidence = "inferred"
)

// Valid reports whether c is Confirmed or Inferred.
func (c Confidence) Valid() bool { return c == Confirmed || c == Inferred }

// UnmarshalText reads a confidence back and refuses unknown values, so a
// broken saved report fails loudly.
func (c *Confidence) UnmarshalText(b []byte) error {
	v := Confidence(b)
	if !v.Valid() {
		return fmt.Errorf("unknown confidence %q", string(b))
	}
	*c = v
	return nil
}

// Service is one open port on a host, plus whatever Nmap could tell about it.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`          // "tcp" or "udp"
	Name     string `json:"name,omitempty"`    // what Nmap thinks it is, like "http" or "ftp"
	Product  string `json:"product,omitempty"` // like "OpenSSH"
	Version  string `json:"version,omitempty"` // like "9.6p1"
	Tunnel   string `json:"tunnel,omitempty"`  // "ssl" when the service runs over TLS
	// CPE is Nmap's product ID, like "cpe:/a:openbsd:openssh:9.6p1". CVE
	// data uses the same IDs, so this is how we look up known CVEs.
	CPE string `json:"cpe,omitempty"`
	// Guessed is true when Nmap couldn't recognise the service and only
	// named it from the port number, like "telnet" for anything on port 23.
	Guessed bool `json:"guessed,omitempty"`
}

// Host is one machine that answered during the scan.
type Host struct {
	Address   string    `json:"address"`
	Hostnames []string  `json:"hostnames,omitempty"`
	Services  []Service `json:"services,omitempty"`
	// MAC and Vendor are known for hosts on the same network as the
	// scanner, like "B8:27:EB:12:34:56" and "Raspberry Pi Foundation".
	MAC    string `json:"mac,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	// OS and Packages are filled in when Nuqs logged in to the host over SSH.
	OS       *OS       `json:"os,omitempty"`
	Packages []Package `json:"packages,omitempty"`
}

// OS is the operating system a logged in scan found, from /etc/os-release.
type OS struct {
	ID      string `json:"id"`             // like "debian", "ubuntu" or "alpine"
	Version string `json:"version"`        // like "12" or "22.04"
	Name    string `json:"name,omitempty"` // like "Debian GNU/Linux 12 (bookworm)"
}

// Package is one installed package. Source is the source package it was
// built from, when that's different from Name (Debian and Ubuntu advisories
// name source packages).
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// Finding is one problem that a check found on a service.
type Finding struct {
	ID         string     `json:"id"`
	CheckID    string     `json:"check_id"`
	Title      string     `json:"title"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Host       string     `json:"host"`
	Port       int        `json:"port"`
	Protocol   string     `json:"protocol"`
	Evidence   string     `json:"evidence"` // what we actually saw, so people can trust it
	Fix        string     `json:"fix"`

	// The fields below are only set on CVE findings.

	// KEV is true when the CVE is on CISA's list of known exploited vulnerabilities.
	KEV bool `json:"kev,omitempty"`
	// EPSS is how likely the CVE is to be exploited in the next 30 days, 0 to 1.
	EPSS float64 `json:"epss,omitempty"`
	// Remediation groups findings that one action fixes, like "Upgrade OpenSSH".
	Remediation string `json:"remediation,omitempty"`
}

// FindingID builds a stable ID for a finding. The same problem on the same
// host and port always gets the same ID, which lets us compare scans later.
func FindingID(host, checkID string, port int, protocol string) string {
	return fmt.Sprintf("%s|%s|%d/%s", checkID, host, port, protocol)
}
