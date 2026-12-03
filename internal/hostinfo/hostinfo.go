// Package hostinfo logs in to a host over SSH and reads what's installed on
// it: the OS from /etc/os-release and every package from dpkg, rpm or apk.
//
// That's what logged in scans need. Version numbers from the outside lie on
// Linux, because distros backport fixes without changing them. The package
// list from the inside is what distro advisories talk about, so matches from
// it are confirmed, not guessed.
//
// It runs one read-only command and never needs root. The password is only
// sent after the server proved it owns its host key, and only to a key we
// trust (see KnownHosts). It's never saved or logged.
package hostinfo

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/sshprobe"
)

// Creds is a username and password for logging in over SSH.
type Creds struct {
	User     string
	Password string
}

// Info is what a logged in scan read from a host.
type Info struct {
	OS       *model.OS
	Packages []model.Package
	HostKey  string // the host key fingerprint, like "SHA256:..."
}

// script prints the OS and the package list from whichever package manager
// the host has, with a marker line before each part. It only reads.
const script = `cat /etc/os-release 2>/dev/null
echo '@@nuqs dpkg'
command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f '${Status}\t${Package}\t${Version}\t${Source}\n' 2>/dev/null
echo '@@nuqs rpm'
command -v rpm >/dev/null 2>&1 && rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n' 2>/dev/null
echo '@@nuqs apk'
cat /lib/apk/db/installed 2>/dev/null
echo '@@nuqs end'
`

// Collect logs in to addr ("host:port") and reads the OS and packages.
// known decides which host keys to trust, nil trusts any (only for tests).
func Collect(ctx context.Context, addr string, c Creds, known *KnownHosts) (*Info, error) {
	trust := func(sshprobe.HostKey) error { return nil }
	if known != nil {
		trust = func(k sshprobe.HostKey) error { return known.Check(addr, k) }
	}
	s, err := sshprobe.Login(ctx, addr, c.User, c.Password, trust)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	out, err := s.Run(script)
	if err != nil {
		return nil, err
	}
	info, err := Parse(string(out))
	if err != nil {
		return nil, err
	}
	info.HostKey = s.HostKey.Fingerprint()
	return info, nil
}

// Addr joins a host and port for Collect, with brackets for IPv6.
func Addr(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// Parse reads what the script printed.
func Parse(out string) (*Info, error) {
	parts := map[string][]string{}
	part := "os"
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if name, ok := strings.CutPrefix(line, "@@nuqs "); ok {
			part = name
			continue
		}
		parts[part] = append(parts[part], line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !strings.Contains(out, "@@nuqs end") {
		return nil, errors.New("the host didn't run our command, is the login shell a normal one like bash?")
	}
	info := &Info{OS: parseOSRelease(parts["os"])}
	switch {
	case len(parts["dpkg"]) > 0:
		info.Packages = parseDpkg(parts["dpkg"])
	case len(parts["rpm"]) > 0:
		info.Packages = parseRPM(parts["rpm"])
	case len(parts["apk"]) > 0:
		info.Packages = parseApk(parts["apk"])
	}
	if info.OS == nil {
		return nil, errors.New("logged in, but there's no /etc/os-release, only Linux hosts are supported")
	}
	if len(info.Packages) == 0 {
		return nil, fmt.Errorf("logged in, but couldn't list packages on %s, only dpkg, rpm and apk are supported", info.OS.Name)
	}
	slices.SortFunc(info.Packages, func(a, b model.Package) int { return strings.Compare(a.Name, b.Name) })
	return info, nil
}

// parseOSRelease reads /etc/os-release lines like ID=debian and VERSION_ID="12".
func parseOSRelease(lines []string) *model.OS {
	vals := map[string]string{}
	for _, l := range lines {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		} else {
			v = strings.Trim(v, `"'`)
		}
		vals[k] = v
	}
	if vals["ID"] == "" {
		return nil
	}
	return &model.OS{
		ID:      strings.ToLower(vals["ID"]),
		Version: vals["VERSION_ID"],
		Name:    cmp.Or(vals["PRETTY_NAME"], vals["NAME"], vals["ID"]),
	}
}

// parseDpkg reads "status, package, version, source" lines. Source is empty
// when it's the same as the package, "name" when only the name differs and
// "name (version)" when the version does too.
func parseDpkg(lines []string) []model.Package {
	var out []model.Package
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) < 3 || !strings.HasSuffix(f[0], " installed") || f[1] == "" || f[2] == "" {
			continue
		}
		p := model.Package{Name: f[1], Version: f[2]}
		if len(f) > 3 && f[3] != "" {
			name, ver, _ := strings.Cut(f[3], " (")
			p.Source = strings.TrimSpace(name)
			p.SourceVersion = strings.TrimSuffix(ver, ")")
		}
		out = append(out, p)
	}
	return out
}

// parseRPM reads "name, epoch:version-release, source rpm" lines. An epoch
// of 0 is dropped, advisories leave it out too.
func parseRPM(lines []string) []model.Package {
	var out []model.Package
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) < 2 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		p := model.Package{Name: f[0], Version: strings.TrimPrefix(f[1], "0:")}
		if len(f) > 2 {
			if src := sourceRPMName(f[2]); src != "" && src != p.Name {
				p.Source = src
			}
		}
		out = append(out, p)
	}
	return out
}

// sourceRPMName turns "openssl-3.0.7-25.el9_3.src.rpm" into "openssl".
func sourceRPMName(srpm string) string {
	s := strings.TrimSuffix(srpm, ".src.rpm")
	for range 2 { // drop "-release", then "-version"
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}

// parseApk reads Alpine's package database: blocks of "P:name", "V:version"
// and "o:origin" lines, with an empty line between packages.
func parseApk(lines []string) []model.Package {
	var out []model.Package
	var p model.Package
	flush := func() {
		if p.Name != "" && p.Version != "" {
			if p.Source == p.Name {
				p.Source = ""
			}
			out = append(out, p)
		}
		p = model.Package{}
	}
	for _, l := range lines {
		switch {
		case l == "":
			flush()
		case strings.HasPrefix(l, "P:"):
			p.Name = l[2:]
		case strings.HasPrefix(l, "V:"):
			p.Version = l[2:]
		case strings.HasPrefix(l, "o:"):
			p.Source = l[2:]
		}
	}
	flush()
	return out
}
