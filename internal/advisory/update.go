// Downloading CVE data ("nuqs update"), or importing saved copies of it.

package advisory

import (
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Where the data comes from.
const (
	NVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://api.first.org/data/v1/epss"
)

const (
	// nvdPageSize is the most CVEs NVD sends in one page.
	nvdPageSize = 2000
	// nvdWindow is the longest "changed since" window NVD accepts (120 days),
	// minus a day to be safe. Older data is downloaded in full again.
	nvdWindow = 119 * 24 * time.Hour
	// epssBatch is how many CVEs we ask EPSS about per request.
	epssBatch = 100
	// maxBody caps one download, a full NVD page is a few MB.
	maxBody = 256 << 20
)

// Updater downloads CVE data into a data folder. Only Dir is required.
type Updater struct {
	Dir     string                        // the data folder, the CVE data goes in FileName there
	APIKey  string                        // optional NVD API key, lets us download about 10 times faster
	Client  *http.Client                  // nil means a client with a 2 minute timeout
	Delay   time.Duration                 // wait between NVD requests, 0 means what NVD's rate limit needs
	Log     func(format string, a ...any) // progress lines, may be nil
	Now     func() time.Time              // nil means time.Now
	NVDURL  string                        // empty means the real ones, tests point these at a fake server
	KEVURL  string
	EPSSURL string
}

// Result says what an update or import changed.
type Result struct {
	Products int      // products whose CVEs were downloaded
	Added    int      // new CVEs
	Changed  int      // CVEs whose data changed
	Removed  int      // CVEs NVD withdrew
	CVEs     int      // CVEs in the data now
	KEV      int      // of those, how many are known exploited
	EPSS     int      // of those, how many have an EPSS score
	Warnings []string // sources that failed, their old data was kept
}

func (u *Updater) logf(format string, a ...any) {
	if u.Log != nil {
		u.Log(format, a...)
	}
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

func (u *Updater) delay() time.Duration {
	switch {
	case u.Delay > 0:
		return u.Delay
	case u.APIKey != "":
		return 700 * time.Millisecond // 50 requests per 30 seconds
	default:
		return 6 * time.Second // 5 requests per 30 seconds without a key
	}
}

// Update downloads the CVEs for these products ("vendor:product" names, see
// Common and KeysFor), the KEV list and EPSS scores, and saves them. A source
// that fails keeps its old data and is listed in Result.Warnings. It only
// returns an error when nothing could be downloaded or saving failed.
func (u *Updater) Update(ctx context.Context, products []string) (*DB, Result, error) {
	db, err := Load(u.Dir)
	if err != nil {
		return nil, Result{}, err
	}
	if db == nil {
		db = New()
	}
	before := snapshot(db)
	var res Result

	products = slices.Clone(products)
	slices.Sort(products)
	products = slices.Compact(products)
	start := u.now()
	ok := 0
	for i, key := range products {
		if err := ctx.Err(); err != nil {
			return nil, res, err
		}
		u.logf("Downloading CVEs for %s (%d of %d)...", key, i+1, len(products))
		since := time.Time{}
		if last, seen := db.Products[key]; seen && start.Sub(last) < nvdWindow {
			since = last
		}
		added, removed, err := u.fetchNVD(ctx, key, since, start)
		if err != nil {
			if ctx.Err() != nil {
				return nil, res, ctx.Err()
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("CVEs for %s: %v", key, err))
			continue
		}
		for _, a := range added {
			if old := db.Advisories[a.ID]; old != nil {
				a.KEV, a.KEVAdded, a.Ransomware, a.EPSS = old.KEV, old.KEVAdded, old.Ransomware, old.EPSS
			}
			db.Advisories[a.ID] = a
		}
		for _, id := range removed {
			delete(db.Advisories, id)
		}
		db.Products[key] = start
		ok++
	}
	if ok > 0 {
		db.Sources["nvd"] = Source{Updated: start, Count: len(db.Advisories)}
	}

	if err := u.fetchKEV(ctx, db); err != nil {
		res.Warnings = append(res.Warnings, "known exploited list: "+err.Error())
	}
	if err := u.fetchEPSS(ctx, db); err != nil {
		res.Warnings = append(res.Warnings, "EPSS scores: "+err.Error())
	}
	if ok == 0 && len(products) > 0 && len(before) == 0 {
		return nil, res, fmt.Errorf("couldn't download any CVE data: %s", strings.Join(res.Warnings, "; "))
	}
	res.Products = ok
	res, err = u.finish(db, before, res)
	if err != nil {
		return nil, res, err
	}
	return db, res, nil
}

// Import reads saved copies of the data from a folder and saves them, for
// machines without internet and for tests. The folder can have:
//
//   - nvd/*.json: pages from NVD's CVE API
//   - kev.json: CISA's known_exploited_vulnerabilities.json
//   - epss.json (FIRST's EPSS API), or epss.csv or epss.csv.gz (the daily EPSS file)
//
// Missing files are skipped, but there has to be at least one.
func (u *Updater) Import(from string) (*DB, Result, error) {
	db, err := Load(u.Dir)
	if err != nil {
		return nil, Result{}, err
	}
	if db == nil {
		db = New()
	}
	before := snapshot(db)
	var res Result
	now := u.now()
	found := false

	pages, _ := filepath.Glob(filepath.Join(from, "nvd", "*.json"))
	slices.Sort(pages)
	for _, p := range pages {
		found = true
		err := readFile(p, func(r io.Reader) error {
			_, added, removed, err := readNVD(r)
			for _, a := range added {
				if old := db.Advisories[a.ID]; old != nil {
					a.KEV, a.KEVAdded, a.Ransomware, a.EPSS = old.KEV, old.KEVAdded, old.Ransomware, old.EPSS
				}
				db.Advisories[a.ID] = a
			}
			for _, id := range removed {
				delete(db.Advisories, id)
			}
			return err
		})
		if err != nil {
			return nil, res, fmt.Errorf("%s: %w", p, err)
		}
	}
	if len(pages) > 0 {
		db.Sources["nvd"] = Source{Updated: now, Count: len(db.Advisories)}
	}

	if p := filepath.Join(from, "kev.json"); exists(p) {
		found = true
		if err := readFile(p, func(r io.Reader) error {
			kev, err := readKEV(r)
			if err == nil {
				applyKEV(db, kev, now)
			}
			return err
		}); err != nil {
			return nil, res, fmt.Errorf("%s: %w", p, err)
		}
	}
	for _, name := range []string{"epss.json", "epss.csv", "epss.csv.gz"} {
		p := filepath.Join(from, name)
		if !exists(p) {
			continue
		}
		found = true
		read := readEPSSCSV
		if strings.HasSuffix(name, ".json") {
			read = readEPSSJSON
		}
		if err := readFile(p, func(r io.Reader) error {
			scores, err := read(r)
			if err == nil {
				applyEPSS(db, scores, now)
			}
			return err
		}); err != nil {
			return nil, res, fmt.Errorf("%s: %w", p, err)
		}
		break
	}
	if !found {
		return nil, res, fmt.Errorf("no CVE data in %s, expected nvd/*.json, kev.json or epss.json", from)
	}
	res, err = u.finish(db, before, res)
	if err != nil {
		return nil, res, err
	}
	return db, res, nil
}

// snapshot copies every advisory, so finish can tell what changed. Updates
// change advisories in place.
func snapshot(db *DB) map[string]Advisory {
	out := make(map[string]Advisory, len(db.Advisories))
	for id, a := range db.Advisories {
		out[id] = *a
	}
	return out
}

// finish counts what changed and saves the data.
func (u *Updater) finish(db *DB, before map[string]Advisory, res Result) (Result, error) {
	for id, a := range db.Advisories {
		old, had := before[id]
		switch {
		case !had:
			res.Added++
		case !sameAdvisory(&old, a):
			res.Changed++
		}
		if a.KEV {
			res.KEV++
		}
		if a.EPSS > 0 {
			res.EPSS++
		}
	}
	for id := range before {
		if _, ok := db.Advisories[id]; !ok {
			res.Removed++
		}
	}
	res.CVEs = len(db.Advisories)
	return res, db.Save(u.Dir)
}

func sameAdvisory(a, b *Advisory) bool {
	return a.Summary == b.Summary && a.Severity == b.Severity && a.Score == b.Score && a.KEV == b.KEV &&
		a.EPSS == b.EPSS && slices.Equal(a.Affects, b.Affects)
}

// fetchNVD downloads every CVE for one product, or only the ones changed
// since a time when since isn't zero, page by page.
func (u *Updater) fetchNVD(ctx context.Context, key string, since, until time.Time) (added []*Advisory, removed []string, err error) {
	base := cmp.Or(u.NVDURL, NVDURL)
	for start := 0; ; {
		q := url.Values{}
		q.Set("virtualMatchString", "cpe:2.3:a:"+key)
		q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		q.Set("startIndex", strconv.Itoa(start))
		if !since.IsZero() {
			const layout = "2006-01-02T15:04:05.000-07:00"
			q.Set("lastModStartDate", since.UTC().Format(layout))
			q.Set("lastModEndDate", until.UTC().Format(layout))
		}
		var page nvdPage
		err := u.get(ctx, base+"?"+q.Encode(), true, func(r io.Reader) error {
			var a []*Advisory
			var rej []string
			var err error
			page, a, rej, err = readNVD(r)
			added = append(added, a...)
			removed = append(removed, rej...)
			return err
		})
		if err != nil {
			return nil, nil, err
		}
		got := len(page.Vulnerabilities)
		if got == 0 || page.StartIndex+got >= page.TotalResults {
			return added, removed, nil
		}
		start = page.StartIndex + got
	}
}

// fetchKEV downloads CISA's known exploited list and marks those CVEs.
func (u *Updater) fetchKEV(ctx context.Context, db *DB) error {
	u.logf("Downloading CISA's known exploited list...")
	return u.get(ctx, cmp.Or(u.KEVURL, KEVURL), false, func(r io.Reader) error {
		kev, err := readKEV(r)
		if err == nil {
			applyKEV(db, kev, u.now())
		}
		return err
	})
}

// fetchEPSS downloads EPSS scores for every CVE we have.
func (u *Updater) fetchEPSS(ctx context.Context, db *DB) error {
	ids := slices.Sorted(maps.Keys(db.Advisories))
	if len(ids) == 0 {
		return nil
	}
	u.logf("Downloading EPSS scores for %d CVEs...", len(ids))
	scores := map[string]float64{}
	for batch := range slices.Chunk(ids, epssBatch) {
		q := url.Values{}
		q.Set("cve", strings.Join(batch, ","))
		q.Set("limit", strconv.Itoa(epssBatch))
		err := u.get(ctx, cmp.Or(u.EPSSURL, EPSSURL)+"?"+q.Encode(), false, func(r io.Reader) error {
			got, err := readEPSSJSON(r)
			maps.Copy(scores, got)
			return err
		})
		if err != nil {
			return err
		}
	}
	applyEPSS(db, scores, u.now())
	return nil
}

func applyKEV(db *DB, kev map[string]kevEntry, now time.Time) {
	for id, a := range db.Advisories {
		e, ok := kev[id]
		a.KEV, a.KEVAdded, a.Ransomware = ok, e.Added, e.Ransomware
	}
	db.Sources["kev"] = Source{Updated: now, Count: len(kev)}
}

func applyEPSS(db *DB, scores map[string]float64, now time.Time) {
	for id, a := range db.Advisories {
		if s, ok := scores[id]; ok {
			a.EPSS = s
		}
	}
	db.Sources["epss"] = Source{Updated: now, Count: len(scores)}
}

// get downloads a URL and passes the body to read. NVD requests wait between
// each other and retry a few times when NVD says it's busy, it rate limits hard.
func (u *Updater) get(ctx context.Context, link string, nvd bool, read func(io.Reader) error) error {
	const tries = 4
	for try := 1; ; try++ {
		if nvd {
			if err := sleep(ctx, u.delay()); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "Nuqs")
		if nvd && u.APIKey != "" {
			req.Header.Set("apiKey", u.APIKey)
		}
		resp, err := u.client().Do(req)
		if err != nil {
			if try < tries && ctx.Err() == nil {
				continue
			}
			return err
		}
		if resp.StatusCode == http.StatusOK {
			err = read(io.LimitReader(resp.Body, maxBody))
			_ = resp.Body.Close()
			return err
		}
		_ = resp.Body.Close()
		busy := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden || resp.StatusCode >= 500
		if !busy || try == tries {
			return fmt.Errorf("%s answered %s", hostOf(link), resp.Status)
		}
		if err := sleep(ctx, time.Duration(try)*5*u.delay()); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func hostOf(link string) string {
	if u, err := url.Parse(link); err == nil && u.Host != "" {
		return u.Host
	}
	return link
}

// readFile opens a file, unzips it when it ends in .gz, and passes it to read.
func readFile(path string, read func(io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer func() { _ = zr.Close() }()
		r = zr
	}
	return read(r)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, os.ErrNotExist)
}
