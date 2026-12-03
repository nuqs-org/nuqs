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
	NVDURL      = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	KEVURL      = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL     = "https://api.first.org/data/v1/epss"
	EPSSBulkURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	OSVURL      = "https://osv-vulnerabilities.storage.googleapis.com" // then /<ecosystem>/all.zip
)

const (
	// nvdPageSize is the most CVEs NVD sends in one page.
	nvdPageSize = 2000
	// nvdWindow is the longest "changed since" window NVD accepts (120 days),
	// minus a day to be safe. Older data is downloaded in full again.
	nvdWindow = 119 * 24 * time.Hour
	// epssBatch is how many CVEs we ask EPSS about per request.
	epssBatch = 100
	// maxZip caps one OSV download.
	maxZip = 2 << 30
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
	// EPSSBulkURL and OSVURL are like the ones above.
	EPSSBulkURL string
	OSVURL      string
	// Use is which feeds to download. Nil means the ones picked in the data
	// folder (see LoadChoice). Feeds not in it are skipped and keep their data.
	Use Choice
	// OnFeed is told when each feed starts ("running"), ends ("done") or
	// fails (the error), for progress in the web UI. It may be nil.
	OnFeed func(feed, state string)
}

// Result says what an update or import changed.
type Result struct {
	Feeds    []string // feeds that were downloaded
	Products int      // products whose CVEs were downloaded
	Added    int      // new CVEs
	Changed  int      // CVEs whose data changed
	Removed  int      // CVEs NVD withdrew
	CVEs     int      // CVEs in the data now
	KEV      int      // of those, how many are known exploited
	EPSS     int      // of those, how many have an EPSS score
	Warnings []string // sources that failed, their old data was kept
}

func (u *Updater) feed(id, state string) {
	if u.OnFeed != nil {
		u.OnFeed(id, state)
	}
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

// Update downloads the picked feeds (see Use) and saves them. products are
// the "vendor:product" names for the "nvd" feed (see Common and KeysFor). A
// feed that fails keeps its old data and is listed in Result.Warnings. It
// only returns an error when nothing could be downloaded or saving failed.
func (u *Updater) Update(ctx context.Context, products []string) (*DB, Result, error) {
	use := u.Use
	if use == nil {
		var err error
		if use, err = LoadChoice(u.Dir); err != nil {
			return nil, Result{}, err
		}
	}
	db, err := Load(u.Dir)
	if err != nil {
		return nil, Result{}, err
	}
	if db == nil {
		db = New()
	}
	before := snapshot(db)
	var res Result
	start := u.now()
	tried, ok := 0, 0 // feeds with CVEs, KEV and EPSS alone aren't worth saving
	step := func(id string, run func() error) {
		if !use[id] {
			u.feed(id, "skipped")
			return
		}
		cves := id != "kev" && id != "epss"
		if cves {
			tried++
		}
		u.feed(id, "running")
		if err := run(); err != nil {
			if ctx.Err() == nil {
				if !errors.Is(err, errWarned) {
					res.Warnings = append(res.Warnings, err.Error())
				}
				u.feed(id, err.Error())
			}
			return
		}
		if cves {
			ok++
		}
		res.Feeds = append(res.Feeds, id)
		u.feed(id, "done")
	}

	if use["nvd-full"] {
		u.feed("nvd", "skipped") // every CVE includes the network ones
		step("nvd-full", func() error { return u.updateAllNVD(ctx, db, start) })
	} else {
		step("nvd", func() error {
			n, err := u.updateProducts(ctx, db, products, start, &res)
			res.Products = n
			if err == nil && db.Sources["nvd-full"] != (Source{}) {
				prune(db, products)
			}
			return err
		})
	}
	if err := ctx.Err(); err != nil {
		return nil, res, err
	}
	for _, f := range Feeds {
		if f.OSV != "" {
			step(f.ID, func() error { return u.updateDistro(ctx, db, f, start) })
			if err := ctx.Err(); err != nil {
				return nil, res, err
			}
		}
	}
	if err := addDistroCVEs(u.Dir, db); err != nil {
		res.Warnings = append(res.Warnings, err.Error())
	}
	step("kev", func() error {
		if err := u.fetchKEV(ctx, db); err != nil {
			return errors.New("known exploited list: " + err.Error())
		}
		return nil
	})
	step("epss", func() error {
		if err := u.fetchEPSS(ctx, db); err != nil {
			return errors.New("EPSS scores: " + err.Error())
		}
		return nil
	})
	if err := ctx.Err(); err != nil {
		return nil, res, err
	}
	if ok == 0 && tried > 0 && len(before) == 0 {
		return nil, res, fmt.Errorf("couldn't download any CVE data: %s", strings.Join(res.Warnings, "; "))
	}
	res, err = u.finish(db, before, res)
	if err != nil {
		return nil, res, err
	}
	return db, res, nil
}

// epssBulk is how many CVEs make it faster to get the daily file with every
// score instead of asking about each one. A variable so tests can lower it.
var epssBulk = 3000

// errWarned marks an error already listed in Result.Warnings in more detail.
var errWarned = errors.New("see the warnings")

// updateProducts downloads the CVEs for each product, or only the ones
// changed since last time. It fails only when every product failed.
func (u *Updater) updateProducts(ctx context.Context, db *DB, products []string, start time.Time, res *Result) (int, error) {
	products = slices.Clone(products)
	slices.Sort(products)
	products = slices.Compact(products)
	ok := 0
	for i, key := range products {
		if err := ctx.Err(); err != nil {
			return ok, err
		}
		u.logf("Downloading CVEs for %s (%d of %d)...", key, i+1, len(products))
		since := time.Time{}
		if last, seen := db.Products[key]; seen && start.Sub(last) < nvdWindow {
			since = last
		}
		q := url.Values{}
		q.Set("virtualMatchString", "cpe:2.3:a:"+key)
		added, removed, err := u.fetchNVD(ctx, q, since, start, nil)
		if err != nil {
			if ctx.Err() != nil {
				return ok, ctx.Err()
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("CVEs for %s: %v", key, err))
			continue
		}
		merge(db, added, removed)
		db.Products[key] = start
		ok++
	}
	if ok > 0 {
		db.Sources["nvd"] = Source{Updated: start, Count: len(db.Advisories)}
	}
	if ok == 0 && len(products) > 0 {
		return 0, fmt.Errorf("%w: no product's CVEs could be downloaded", errWarned)
	}
	return ok, nil
}

// updateAllNVD downloads every CVE NVD has, or only the ones changed since
// last time.
func (u *Updater) updateAllNVD(ctx context.Context, db *DB, start time.Time) error {
	since := time.Time{}
	if last := db.Sources["nvd-full"].Updated; !last.IsZero() && start.Sub(last) < nvdWindow {
		since = last
		u.logf("Downloading CVEs NVD changed since %s...", last.Local().Format("2006-01-02 15:04"))
	} else {
		u.logf("Downloading every CVE from NVD. That's about 300,000, it takes a while without an NVD API key...")
	}
	added, removed, err := u.fetchNVD(ctx, url.Values{}, since, start, func(done, total int) {
		u.logf("Got %d of %d CVEs from NVD...", done, total)
	})
	if err != nil {
		return fmt.Errorf("every CVE from NVD: %w", err)
	}
	merge(db, added, removed)
	db.Sources["nvd-full"] = Source{Updated: start, Count: len(db.Advisories)}
	delete(db.Sources, "nvd")
	return nil
}

// merge puts downloaded CVEs into db, keeping the KEV and EPSS data we had.
func merge(db *DB, added []*Advisory, removed []string) {
	for _, a := range added {
		if old := db.Advisories[a.ID]; old != nil {
			a.KEV, a.KEVAdded, a.Ransomware, a.EPSS = old.KEV, old.KEVAdded, old.Ransomware, old.EPSS
		}
		db.Advisories[a.ID] = a
	}
	for _, id := range removed {
		delete(db.Advisories, id)
	}
}

// prune goes back from every CVE to the network products only: it drops the
// CVEs that affect none of these products.
func prune(db *DB, products []string) {
	keep := map[string]bool{}
	for _, p := range products {
		keep[p] = true
	}
	for id, a := range db.Advisories {
		if a.Distro || slices.ContainsFunc(a.Affects, func(af Affected) bool { return keep[af.Product] }) {
			continue
		}
		delete(db.Advisories, id)
	}
	delete(db.Sources, "nvd-full")
	for _, p := range products {
		db.Products[p] = db.Sources["nvd"].Updated
	}
}

// updateDistro downloads one distro's advisories from OSV and saves them
// in their own file.
func (u *Updater) updateDistro(ctx context.Context, db *DB, f Feed, now time.Time) error {
	u.logf("Downloading %s advisories from OSV...", f.Name)
	tmp, err := os.CreateTemp(u.Dir, f.ID+".*.zip")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	link := cmp.Or(u.OSVURL, OSVURL) + "/" + url.PathEscape(f.OSV) + "/all.zip"
	err = u.get(ctx, link, false, func(r io.Reader) error {
		_, err := io.Copy(tmp, io.LimitReader(r, maxZip))
		return err
	})
	if err = cmp.Or(err, tmp.Close()); err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	u.logf("Reading %s advisories...", f.Name)
	d, err := ReadOSVZip(tmp.Name(), f, now)
	if err != nil {
		return err
	}
	if err := d.Save(u.Dir); err != nil {
		return err
	}
	db.Sources[f.ID] = Source{Updated: now, Count: d.Count()}
	return nil
}

// addDistroCVEs adds the CVEs that distro feeds know and NVD data doesn't,
// so they get KEV and EPSS data too and show in the CVE library. It starts
// over each time, so a removed feed takes its CVEs with it.
func addDistroCVEs(dir string, db *DB) error {
	for id, a := range db.Advisories {
		if a.Distro {
			delete(db.Advisories, id)
		}
	}
	for _, f := range Feeds {
		if f.OSV == "" {
			continue
		}
		d, err := LoadDistro(dir, f.ID)
		if err != nil {
			return err
		}
		if d == nil {
			delete(db.Sources, f.ID)
			continue
		}
		for _, n := range d.Notes {
			for _, cve := range n.CVEs {
				if db.Advisories[cve] == nil {
					db.Advisories[cve] = &Advisory{ID: cve, Summary: n.Summary, Severity: n.Severity, Score: n.Score, Distro: true}
				}
			}
		}
	}
	return nil
}

// Remove deletes a feed's data: a distro's advisories, or every CVE from
// NVD, going back to the network products only (given as products).
func (u *Updater) Remove(id string, products []string) (Result, error) {
	f, ok := FeedByID(id)
	if !ok || (f.OSV == "" && id != "nvd-full") {
		return Result{}, fmt.Errorf("only every CVE from NVD and distro feeds can be removed, not %q", id)
	}
	db, err := Load(u.Dir)
	if err != nil {
		return Result{}, err
	}
	if db == nil {
		db = New()
	}
	before := snapshot(db)
	if f.OSV != "" {
		if err := os.Remove(filepath.Join(u.Dir, DistroFile(id))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Result{}, err
		}
	} else if db.Sources["nvd-full"] != (Source{}) {
		if db.Sources["nvd"] == (Source{}) {
			db.Sources["nvd"] = db.Sources["nvd-full"]
		}
		prune(db, products)
	}
	if err := addDistroCVEs(u.Dir, db); err != nil {
		return Result{}, err
	}
	return u.finish(db, before, Result{})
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
			merge(db, added, removed)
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
	for _, f := range Feeds {
		p := filepath.Join(from, "osv", f.OSV+".zip")
		if f.OSV == "" || !exists(p) {
			continue
		}
		found = true
		d, err := ReadOSVZip(p, f, now)
		if err == nil {
			err = d.Save(u.Dir)
		}
		if err != nil {
			return nil, res, fmt.Errorf("%s: %w", p, err)
		}
		db.Sources[f.ID] = Source{Updated: now, Count: d.Count()}
	}
	if !found {
		return nil, res, fmt.Errorf("no CVE data in %s, expected nvd/*.json, kev.json, epss.json or osv/<distro>.zip", from)
	}
	if err := addDistroCVEs(u.Dir, db); err != nil {
		return nil, res, err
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

// fetchNVD downloads every CVE matching q, or only the ones changed since a
// time when since isn't zero, page by page. progress may be nil.
func (u *Updater) fetchNVD(ctx context.Context, q url.Values, since, until time.Time, progress func(done, total int)) (added []*Advisory, removed []string, err error) {
	base := cmp.Or(u.NVDURL, NVDURL)
	for start := 0; ; {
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
		if progress != nil {
			progress(page.StartIndex+got, page.TotalResults)
		}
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
	scores := map[string]float64{}
	if len(ids) >= epssBulk {
		u.logf("Downloading today's EPSS scores...")
		err := u.get(ctx, cmp.Or(u.EPSSBulkURL, EPSSBulkURL), false, func(r io.Reader) error {
			zr, err := gzip.NewReader(r)
			if err != nil {
				return err
			}
			got, err := readEPSSCSV(zr)
			maps.Copy(scores, got)
			return err
		})
		if err != nil {
			return err
		}
		applyEPSS(db, scores, u.now())
		return nil
	}
	u.logf("Downloading EPSS scores for %d CVEs...", len(ids))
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
