// "nuqs update" downloads the CVE data, "nuqs rematch" checks old scans against it.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

// update downloads the picked data feeds: by default every CVE for the
// common network products and every product in the saved scans, CISA's
// known exploited list and EPSS scores. --use picks others, like every CVE
// in NVD or distro package advisories for logged in scans. Then it runs
// retro-scan on the newest scans.
func (a *App) update(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	status := fs.Bool("status", false, "show how fresh the CVE data is, download nothing")
	from := fs.String("from", "", "import saved files from a folder instead of downloading (nvd/*.json, kev.json, epss.json)")
	noRematch := fs.Bool("no-rematch", false, "don't check the saved scans against the new data")
	use := fs.String("use", "", "pick which data to download from now on, like \"nvd,kev,epss,osv-debian\" (see --status for the list)")
	skip := fs.String("skip", "", "skip some of the picked data this time only, like \"epss\"")
	remove := fs.String("remove", "", "delete the data of a distro feed, or \"nvd-full\" to go back to network products only")
	var extra []string
	fs.Func("product", `also download CVEs for this product, as "vendor:product" like "openbsd:openssh" (can repeat)`, func(v string) error {
		v = strings.ToLower(strings.TrimSpace(v))
		if vendor, product, ok := strings.Cut(v, ":"); !ok || vendor == "" || product == "" || strings.Contains(product, ":") {
			return errors.New(`use "vendor:product", like "openbsd:openssh"`)
		}
		extra = append(extra, v)
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(a.Stderr, "Usage: nuqs update [--status] [--use feeds] [--skip feeds] [--remove feed] [--from <folder>] [--product vendor:product] [--no-rematch]")
		fmt.Fprintln(a.Stderr, "Set NVD_API_KEY to download about 10 times faster (free key from https://nvd.nist.gov/developers/request-an-api-key).")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return ExitUsage
	}
	dir := a.dataDir()
	if *status {
		return a.cveStatus(dir)
	}

	st, err := store.Open(dir)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()

	u := &advisory.Updater{
		Dir:    dir,
		APIKey: strings.TrimSpace(os.Getenv("NVD_API_KEY")),
		Log:    func(format string, v ...any) { fmt.Fprintf(a.Stderr, format+"\n", v...) },
	}
	if a.ConfigureUpdater != nil {
		a.ConfigureUpdater(u)
	}
	choice, err := advisory.LoadChoice(dir)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	if *use != "" {
		if choice, err = advisory.ParseChoice(*use); err != nil {
			fmt.Fprintln(a.Stderr, "error:", err)
			return ExitUsage
		}
		if err := choice.Save(dir); err != nil {
			fmt.Fprintln(a.Stderr, "error:", err)
			return ExitError
		}
		fmt.Fprintf(a.Stderr, "From now on nuqs update downloads: %s\n", strings.Join(choice.Picked(), ", "))
	}
	if *skip != "" {
		skipped, err := advisory.ParseChoice(*skip)
		if err != nil {
			fmt.Fprintln(a.Stderr, "error:", err)
			return ExitUsage
		}
		for id := range skipped {
			delete(choice, id)
		}
	}
	u.Use = choice
	if *remove != "" {
		products, err := tools.UpdateProducts(st, extra)
		if err == nil {
			_, err = u.Remove(*remove, products)
		}
		if err != nil {
			fmt.Fprintln(a.Stderr, "error:", err)
			return ExitError
		}
		delete(choice, *remove)
		if err := choice.Save(dir); err != nil {
			fmt.Fprintln(a.Stderr, "error:", err)
			return ExitError
		}
		fmt.Fprintf(a.Stdout, "Removed the %s data.\n", *remove)
		return ExitOK
	}
	var db *advisory.DB
	var res advisory.Result
	if *from != "" {
		db, res, err = u.Import(*from)
	} else {
		products, perr := tools.UpdateProducts(st, extra)
		if perr != nil {
			fmt.Fprintln(a.Stderr, "error:", perr)
			return ExitError
		}
		switch {
		case len(choice.Picked()) == 0:
			fmt.Fprintln(a.Stderr, "Nothing picked to download. Pick some with: nuqs update --use nvd,kev,epss")
			return ExitUsage
		case u.APIKey != "":
		case choice["nvd-full"]:
			fmt.Fprintln(a.Stderr, "Downloading every CVE in NVD. Without NVD_API_KEY the first time takes 15 to 30 minutes, NVD limits how fast we can ask.")
		case choice["nvd"]:
			fmt.Fprintf(a.Stderr, "Downloading CVEs for %d products. Without NVD_API_KEY this takes a few minutes, NVD limits how fast we can ask.\n", len(products))
		}
		db, res, err = u.Update(ctx, products)
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(a.Stderr, "warning: couldn't update", w+", kept the old data")
	}
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "CVE data updated: %d CVEs, %d known exploited, %d with an EPSS score. %d new, %d changed, %d removed.\n",
		res.CVEs, res.KEV, res.EPSS, res.Added, res.Changed, res.Removed)
	for _, id := range res.Feeds {
		if f, _ := advisory.FeedByID(id); f.OSV != "" {
			fmt.Fprintf(a.Stdout, "%s: %d advisories.\n", f.Name, db.Sources[id].Count)
		}
	}
	if *noRematch {
		return ExitOK
	}
	return a.retroScan(st, db)
}

// rematch runs retro-scan on its own.
func (a *App) rematch(args []string) int {
	if len(args) > 0 {
		if args[0] == "-h" || args[0] == "--help" {
			fmt.Fprintln(a.Stderr, "Usage: nuqs rematch")
			return ExitOK
		}
		fmt.Fprintln(a.Stderr, "Usage: nuqs rematch")
		return ExitUsage
	}
	dir := a.dataDir()
	db, err := advisory.Load(dir)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	if db == nil {
		fmt.Fprintln(a.Stderr, "No CVE data yet. Download it with: nuqs update")
		return ExitError
	}
	st, err := store.Open(dir)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()
	return a.retroScan(st, db)
}

// retroScan matches the newest saved scans against the CVE data again and
// says what it found.
func (a *App) retroScan(st *store.Store, db *advisory.DB) int {
	res, err := (&tools.Service{DataDir: a.dataDir()}).Rematch(st, db, time.Now())
	if err != nil {
		fmt.Fprintln(a.Stderr, "error: retro-scan:", err)
		return ExitError
	}
	switch {
	case res.Scans == 0:
		fmt.Fprintln(a.Stdout, "Retro-scan: no saved scans to check yet.")
	case res.New == 0:
		fmt.Fprintf(a.Stdout, "Retro-scan: no new CVEs in the newest %d saved %s.\n", res.Scans, plural(res.Scans, "scan", "scans"))
	default:
		fmt.Fprintf(a.Stdout, "Retro-scan: %d new %s on %d %s in your saved scans, without scanning again.\n",
			res.New, plural(res.New, "CVE", "CVEs"), res.Hosts, plural(res.Hosts, "host", "hosts"))
	}
	if res.Exploited > 0 {
		fmt.Fprintf(a.Stdout, "%d %s in your saved scans %s known exploited now, fix %s first. See them with: nuqs history, then nuqs show <id>\n",
			res.Exploited, plural(res.Exploited, "CVE", "CVEs"), plural(res.Exploited, "is", "are"), plural(res.Exploited, "it", "those"))
	}
	return ExitOK
}

// cveStatus prints how fresh each CVE data source is.
func (a *App) cveStatus(dir string) int {
	db, err := advisory.Load(dir)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	if db == nil {
		fmt.Fprintln(a.Stdout, "No CVE data yet. Download it with: nuqs update")
		return ExitOK
	}
	choice, err := advisory.LoadChoice(dir)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "Data in %s\n\n", dir)
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PICKED\tFEED\tWHAT\tUPDATED\tENTRIES")
	for _, f := range advisory.Feeds {
		picked := "-"
		if choice[f.ID] {
			picked = "yes"
		}
		updated, count := "never", "-"
		if s, ok := db.Sources[f.ID]; ok {
			updated, count = s.Updated.Local().Format("2006-01-02 15:04"), strconv.Itoa(s.Count)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", picked, f.ID, f.Name, updated, count)
	}
	if err := tw.Flush(); err != nil {
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "\n%d CVEs for %d products.\n", db.Len(), len(db.Products))
	fmt.Fprintln(a.Stdout, `Pick what to download with: nuqs update --use nvd,kev,epss,osv-debian`)
	return ExitOK
}
