// What the saved scans found running, and adding CVE findings to old scans (retro-scan).

package store

import (
	"cmp"
	"encoding/json"
	"fmt"

	"github.com/nuqs-org/nuqs/internal/model"
)

// Product is one product Nmap named in a saved scan, like OpenSSH with its CPE.
type Product struct {
	Name string // Nmap's product name, like "OpenSSH"
	CPE  string // Nmap's CPE, like "cpe:/a:openbsd:openssh:9.6p1", may be empty
}

// Products lists every product seen in the saved scans, once each. "nuqs
// update" downloads the CVEs for these, so CVE data follows what's on the network.
func (s *Store) Products() ([]Product, error) {
	rows, err := s.db.Query(`SELECT DISTINCT product, cpe FROM services WHERE product != '' OR cpe != '' ORDER BY product, cpe`)
	if err != nil {
		return nil, fmt.Errorf("list products: %w", err)
	}
	var out []Product
	for rows.Next() {
		var p Product
		if err := rows.Scan(&p.Name, &p.CPE); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("list products: %w", err)
		}
		out = append(out, p)
	}
	if err := cmp.Or(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("list products: %w", err)
	}
	return out, nil
}

// Latest returns the newest finished, error-free scan of every scope (the same
// targets and ports), newest first. Retro-scan re-checks these, older scans of
// the same scope are history and stay as they were.
func (s *Store) Latest() ([]Run, error) {
	rows, err := s.db.Query(`SELECT id, targets, settings FROM runs
		WHERE status = ? AND error = '' AND has_report = 1 ORDER BY id DESC`, Completed)
	if err != nil {
		return nil, fmt.Errorf("list latest scans: %w", err)
	}
	var seen []Run
	var ids []int64
	for rows.Next() {
		var r Run
		var targets string
		if err := rows.Scan(&r.ID, &targets, &r.Settings); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("list latest scans: %w", err)
		}
		if json.Unmarshal([]byte(targets), &r.Targets) != nil {
			continue
		}
		newest := true
		for _, o := range seen {
			if SameScope(o, r) {
				newest = false
				break
			}
		}
		if newest {
			seen = append(seen, r)
			ids = append(ids, r.ID)
		}
	}
	if err := cmp.Or(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("list latest scans: %w", err)
	}
	out := make([]Run, 0, len(ids))
	for _, id := range ids {
		r, err := s.Run(id)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// AddFindings adds findings to a saved scan, all or none.
func (s *Store) AddFindings(id int64, findings []model.Finding) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("add findings to scan %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM runs WHERE id = ? AND has_report = 1`, id).Scan(&n); err != nil {
		return fmt.Errorf("add findings to scan %d: %w", id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if err := insertFindings(tx, id, findings); err != nil {
		return fmt.Errorf("add findings to scan %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("add findings to scan %d: %w", id, err)
	}
	return nil
}

// SetRisk updates the KEV and EPSS of one finding in a saved scan, for when a
// CVE it already had gets exploited or its EPSS changes.
func (s *Store) SetRisk(id int64, findingID string, kev bool, epss float64) error {
	if _, err := s.db.Exec(`UPDATE findings SET kev = ?, epss = ? WHERE run_id = ? AND finding_id = ?`, kev, epss, id, findingID); err != nil {
		return fmt.Errorf("update finding %s in scan %d: %w", findingID, id, err)
	}
	return nil
}
