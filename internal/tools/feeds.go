// Vulnerability data for the web UI: which feeds are picked, how fresh they
// are, and one update at a time running in the background.

package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/store"
)

// UpdateProducts is what the "nvd" feed downloads CVEs for: the common
// products, every product in the saved scans and any asked for. st may be nil.
func UpdateProducts(st *store.Store, extra []string) ([]string, error) {
	keys := slices.Clone(advisory.Common)
	if st != nil {
		seen, err := st.Products()
		if err != nil {
			return nil, err
		}
		for _, p := range seen {
			keys = append(keys, advisory.KeysFor(p.Name, p.CPE)...)
		}
	}
	keys = append(keys, extra...)
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// FeedRow is one feed as the data page shows it.
type FeedRow struct {
	advisory.Feed
	Picked    bool
	Updated   time.Time // zero when never downloaded
	Count     int
	Removable bool   // has data that "Remove" can delete
	State     string // this update: "running", "done", "skipped", "" or an error
}

// FeedJob is the newest update started from the web UI.
type FeedJob struct {
	Running  bool
	Started  time.Time
	Finished time.Time
	Log      []string // the last lines of progress
	Error    string
	Result   advisory.Result
	Rematch  *RematchResult
	states   map[string]string
}

// ErrUpdating means an update is already running.
var ErrUpdating = errors.New("an update is already running, wait for it to finish")

// Updates runs data updates for the web UI, one at a time.
type Updates struct {
	Service *Service
	Scans   *Scans // for retro-scan after an update, may be nil
	// Configure changes the downloader before each update. Tests point it at a fake server.
	Configure func(*advisory.Updater)

	mu     sync.Mutex
	job    FeedJob
	cancel context.CancelFunc
}

func (u *Updates) dir() string { return u.Service.DataDir }

func (u *Updates) store() *store.Store {
	if u.Scans == nil {
		return nil
	}
	return u.Scans.Store
}

func (u *Updates) updater() *advisory.Updater {
	up := &advisory.Updater{Dir: u.dir(), APIKey: strings.TrimSpace(os.Getenv("NVD_API_KEY"))}
	if u.Configure != nil {
		u.Configure(up)
	}
	return up
}

// Feeds lists every feed with what's picked, how fresh it is and how this
// update is going.
func (u *Updates) Feeds() ([]FeedRow, error) {
	choice, err := advisory.LoadChoice(u.dir())
	if err != nil {
		return nil, err
	}
	db, err := u.Service.Advisories()
	if err != nil {
		return nil, err
	}
	job := u.Job()
	var rows []FeedRow
	for _, f := range advisory.Feeds {
		row := FeedRow{Feed: f, Picked: choice[f.ID], State: job.states[f.ID]}
		if db != nil {
			if s, ok := db.Sources[f.ID]; ok {
				row.Updated, row.Count = s.Updated, s.Count
				row.Removable = f.OSV != "" || f.ID == "nvd-full"
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// Pick saves which feeds to download.
func (u *Updates) Pick(c advisory.Choice) error {
	return c.Save(u.dir())
}

// Job returns a copy of the newest update.
func (u *Updates) Job() FeedJob {
	u.mu.Lock()
	defer u.mu.Unlock()
	j := u.job
	j.Log = slices.Clone(j.Log)
	j.states = make(map[string]string, len(u.job.states))
	for k, v := range u.job.states {
		j.states[k] = v
	}
	return j
}

// Start downloads the given feeds in the background, or the picked ones
// when only is empty. Then it runs retro-scan.
func (u *Updates) Start(only []string) error {
	choice, err := advisory.LoadChoice(u.dir())
	if err != nil {
		return err
	}
	if len(only) > 0 {
		choice = advisory.Choice{}
		for _, id := range only {
			if _, ok := advisory.FeedByID(id); !ok {
				return fmt.Errorf("no data source called %q", id)
			}
			choice[id] = true
		}
	}
	if len(choice.Picked()) == 0 {
		return errors.New("pick at least one data source first")
	}
	products, err := UpdateProducts(u.store(), nil)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.job.Running {
		return ErrUpdating
	}
	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel
	u.job = FeedJob{Running: true, Started: time.Now(), states: map[string]string{}}
	for _, id := range choice.Picked() {
		u.job.states[id] = "waiting"
	}
	up := u.updater()
	up.Use = choice
	up.Log = func(format string, a ...any) { u.log(fmt.Sprintf(format, a...)) }
	up.OnFeed = func(feed, state string) {
		u.mu.Lock()
		u.job.states[feed] = state
		u.mu.Unlock()
	}
	go u.run(ctx, up, products)
	return nil
}

func (u *Updates) run(ctx context.Context, up *advisory.Updater, products []string) {
	defer u.cancel()
	_, res, err := up.Update(ctx, products)
	var rm *RematchResult
	if err == nil && u.Scans != nil && u.Scans.Store != nil {
		u.log("Checking saved scans against the new data...")
		r, rerr := u.Scans.Rematch(time.Now())
		if rerr != nil {
			res.Warnings = append(res.Warnings, "retro-scan: "+rerr.Error())
		} else {
			rm = &r
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.job.Running, u.job.Finished, u.job.Result, u.job.Rematch = false, time.Now(), res, rm
	switch {
	case errors.Is(err, context.Canceled):
		u.job.Error = "Stopped. The data from before is still there."
	case err != nil:
		u.job.Error = err.Error()
	}
}

// log keeps the last lines of progress.
func (u *Updates) log(line string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.job.Log = append(u.job.Log, line)
	if n := len(u.job.Log); n > 8 {
		u.job.Log = u.job.Log[n-8:]
	}
}

// Stop stops the running update. What it downloaded so far isn't saved.
func (u *Updates) Stop() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.job.Running && u.cancel != nil {
		u.cancel()
	}
}

// Remove deletes a feed's data and unpicks it.
func (u *Updates) Remove(id string) error {
	if u.Job().Running {
		return ErrUpdating
	}
	products, err := UpdateProducts(u.store(), nil)
	if err != nil {
		return err
	}
	if _, err := u.updater().Remove(id, products); err != nil {
		return err
	}
	choice, err := advisory.LoadChoice(u.dir())
	if err != nil {
		return err
	}
	delete(choice, id)
	return choice.Save(u.dir())
}
