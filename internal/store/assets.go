// Assets: every device any saved scan has seen, put together across scans,
// with what the newest scan of its ports found.

package store

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// Asset is one device across every saved scan, known by its address.
type Asset struct {
	Address   string
	Hostnames []string  // from the newest scan that had any
	MAC       string    // from the newest scan that had one
	Vendor    string    // the network card maker, with MAC
	OS        *model.OS // from the newest logged in scan
	FirstSeen time.Time
	LastSeen  time.Time
	Seen      int   // how many scans found it up
	LastRun   int64 // the newest scan that found it up
	// PortRun is the newest scan that scanned its ports, 0 when only host
	// discovery saw it. Services and Findings come from that scan.
	PortRun   int64
	PortRunAt time.Time
	Services  []model.Service
	Findings  [5]int // by model.Severity
	KEV       int    // findings that are known exploited
}

// Total is how many findings the newest port scan had on it.
func (a Asset) Total() int {
	n := 0
	for _, c := range a.Findings {
		n += c
	}
	return n
}

// Sighting is one scan that saw an asset.
type Sighting struct {
	RunID    int64
	Name     string
	Kind     string
	Started  time.Time
	PingOnly bool // host discovery, so no ports or findings
	Services int
	Findings [5]int
}

// seenRuns are the runs that count: finished, or stopped with what they had.
const seenRuns = `r.status IN ('completed', 'stopped') AND r.has_report = 1`

// Assets lists every device the saved scans found up, sorted by address.
func (s *Store) Assets() ([]Asset, error) {
	rows, err := s.db.Query(`SELECT h.address, h.hostnames, h.os, h.mac, h.vendor, r.id, r.started,
			coalesce(json_extract(r.settings, '$.ping_only'), 0)
		FROM hosts h JOIN runs r ON r.id = h.run_id
		WHERE ` + seenRuns + `
		ORDER BY r.started, r.id`)
	if err != nil {
		return nil, fmt.Errorf("list assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	byAddr := map[string]*Asset{}
	for rows.Next() {
		var addr, names, osJSON, mac, vendor string
		var run, started int64
		var pingOnly bool
		if err := rows.Scan(&addr, &names, &osJSON, &mac, &vendor, &run, &started, &pingOnly); err != nil {
			return nil, fmt.Errorf("list assets: %w", err)
		}
		a := byAddr[addr]
		if a == nil {
			a = &Asset{Address: addr, FirstSeen: fromUnix(started)}
			byAddr[addr] = a
		}
		// Rows come oldest first, so later ones win.
		a.Seen++
		a.LastSeen, a.LastRun = fromUnix(started), run
		var hostnames []string
		if err := json.Unmarshal([]byte(names), &hostnames); err == nil && len(hostnames) > 0 {
			a.Hostnames = hostnames
		}
		if mac != "" {
			a.MAC, a.Vendor = mac, vendor
		}
		if osJSON != "" {
			var os model.OS
			if err := json.Unmarshal([]byte(osJSON), &os); err == nil {
				a.OS = &os
			}
		}
		if !pingOnly {
			a.PortRun, a.PortRunAt = run, fromUnix(started)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list assets: %w", err)
	}
	if err := s.addPortRuns(byAddr); err != nil {
		return nil, fmt.Errorf("list assets: %w", err)
	}
	out := make([]Asset, 0, len(byAddr))
	for _, a := range byAddr {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b Asset) int { return CompareAddresses(a.Address, b.Address) })
	return out, nil
}

// Asset is one device and every scan that saw it, newest first. ok is
// false when no saved scan found it.
func (s *Store) Asset(address string) (a Asset, seen []Sighting, ok bool, err error) {
	all, err := s.Assets()
	if err != nil {
		return a, nil, false, err
	}
	i := slices.IndexFunc(all, func(a Asset) bool { return a.Address == address })
	if i < 0 {
		return a, nil, false, nil
	}
	rows, err := s.db.Query(`SELECT r.id, r.name, r.kind, r.started, coalesce(json_extract(r.settings, '$.ping_only'), 0),
			(SELECT count(*) FROM services v WHERE v.run_id = r.id AND v.address = h.address),
			(SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.host = h.address AND f.severity = 0),
			(SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.host = h.address AND f.severity = 1),
			(SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.host = h.address AND f.severity = 2),
			(SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.host = h.address AND f.severity = 3),
			(SELECT count(*) FROM findings f WHERE f.run_id = r.id AND f.host = h.address AND f.severity = 4)
		FROM hosts h JOIN runs r ON r.id = h.run_id
		WHERE h.address = ? AND `+seenRuns+`
		ORDER BY r.started DESC, r.id DESC`, address)
	if err != nil {
		return a, nil, false, fmt.Errorf("asset %s: %w", address, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sg Sighting
		var started int64
		c := &sg.Findings
		if err := rows.Scan(&sg.RunID, &sg.Name, &sg.Kind, &started, &sg.PingOnly, &sg.Services,
			&c[model.Info], &c[model.Low], &c[model.Medium], &c[model.High], &c[model.Critical]); err != nil {
			return a, nil, false, fmt.Errorf("asset %s: %w", address, err)
		}
		sg.Started = fromUnix(started)
		seen = append(seen, sg)
	}
	return all[i], seen, true, rows.Err()
}

// addPortRuns fills in the services and findings of each asset from its
// newest port scan, with two queries for all of them.
func (s *Store) addPortRuns(byAddr map[string]*Asset) error {
	runs := map[int64]bool{}
	for _, a := range byAddr {
		if a.PortRun != 0 {
			runs[a.PortRun] = true
		}
	}
	if len(runs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(runs))
	for id := range runs {
		ids = append(ids, fmt.Sprint(id)) // our own integers, safe to put in the query
	}
	in := "(" + strings.Join(ids, ",") + ")"

	rows, err := s.db.Query(`SELECT run_id, address, port, protocol, name, product, version, tunnel, guessed, cpe
		FROM services WHERE run_id IN ` + in + ` ORDER BY rowid`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var run int64
		var addr string
		var sv model.Service
		if err := rows.Scan(&run, &addr, &sv.Port, &sv.Protocol, &sv.Name, &sv.Product, &sv.Version, &sv.Tunnel, &sv.Guessed, &sv.CPE); err != nil {
			_ = rows.Close()
			return err
		}
		if a := byAddr[addr]; a != nil && a.PortRun == run {
			a.Services = append(a.Services, sv)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.db.Query(`SELECT run_id, host, severity, kev, count(*) FROM findings
		WHERE run_id IN ` + in + ` GROUP BY run_id, host, severity, kev`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var run int64
		var host string
		var sev, n int
		var kev bool
		if err := rows.Scan(&run, &host, &sev, &kev, &n); err != nil {
			return err
		}
		a := byAddr[host]
		if a == nil || a.PortRun != run || sev < 0 || sev >= len(a.Findings) {
			continue
		}
		a.Findings[sev] += n
		if kev {
			a.KEV += n
		}
	}
	return rows.Err()
}

// CompareAddresses sorts IP addresses by number, so 10.0.0.9 comes before
// 10.0.0.10, with hostnames after them in plain order.
func CompareAddresses(a, b string) int {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	switch {
	case errX == nil && errY == nil:
		return x.Compare(y)
	case errX == nil:
		return -1
	case errY == nil:
		return 1
	}
	return cmp.Compare(a, b)
}
