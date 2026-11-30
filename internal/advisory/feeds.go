// Reading CISA's known exploited list (KEV) and EPSS scores.

package advisory

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// kevEntry is one CVE on CISA's known exploited list.
type kevEntry struct {
	Added      string
	Ransomware bool
}

// readKEV reads CISA's known_exploited_vulnerabilities.json.
func readKEV(r io.Reader) (map[string]kevEntry, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVEID      string `json:"cveID"`
			DateAdded  string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("reading KEV data: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, errors.New("reading KEV data: the list is empty")
	}
	out := make(map[string]kevEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if IsCVE(id) {
			out[id] = kevEntry{Added: v.DateAdded, Ransomware: strings.EqualFold(v.Ransomware, "Known")}
		}
	}
	return out, nil
}

// readEPSSJSON reads a response from FIRST's EPSS API
// (https://api.first.org/data/v1/epss?cve=...).
func readEPSSJSON(r io.Reader) (map[string]float64, error) {
	var doc struct {
		Data []struct {
			CVE  string `json:"cve"`
			EPSS string `json:"epss"`
		} `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("reading EPSS data: %w", err)
	}
	out := make(map[string]float64, len(doc.Data))
	for _, d := range doc.Data {
		if f, err := strconv.ParseFloat(d.EPSS, 64); err == nil && f >= 0 && f <= 1 && IsCVE(d.CVE) {
			out[d.CVE] = f
		}
	}
	return out, nil
}

// readEPSSCSV reads the daily EPSS file (epss_scores-current.csv). It starts
// with a "#model_version..." comment line, then "cve,epss,percentile".
func readEPSSCSV(r io.Reader) (map[string]float64, error) {
	br := bufio.NewReader(r)
	if b, err := br.Peek(1); err == nil && b[0] == '#' {
		if _, err := br.ReadString('\n'); err != nil {
			return nil, fmt.Errorf("reading EPSS data: %w", err)
		}
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	out := map[string]float64{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading EPSS data: %w", err)
		}
		if len(rec) < 2 || !IsCVE(rec[0]) {
			continue // the header, or a line we don't understand
		}
		if f, err := strconv.ParseFloat(rec[1], 64); err == nil && f >= 0 && f <= 1 {
			out[rec[0]] = f
		}
	}
}
