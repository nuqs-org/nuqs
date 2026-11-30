// "nuqs update" downloads the CVE data, "nuqs rematch" checks old scans against it.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

// update downloads every CVE for the common network products and for every
// product in the saved scans, plus CISA's known exploited list and EPSS
// scores. Then it runs retro-scan on the newest scans.
func (a *App) update(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	status := fs.Bool("status", false, "show how fresh the CVE data is, download nothing")
	from := fs.String("from", "", "import saved files from a folder instead of downloading (nvd/*.json, kev.json, epss.json)")
	noRematch := fs.Bool("no-rematch", false, "don't check the saved scans against the new data")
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
		fmt.Fprintln(a.Stderr, "Usage: nuqs update [--status] [--from <folder>] [--product vendor:product] [--no-rematch]")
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
	var db *advisory.DB
	var res advisory.Result
	if *from != "" {
		db, res, err = u.Import(*from)
	} else {
		products, perr := updateProducts(st, extra)
		if perr != nil {
			fmt.Fprintln(a.Stderr, "error:", perr)
			return ExitError
		}
		if u.APIKey == "" {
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
	if *noRematch {
		return ExitOK
	}
	return a.retroScan(st, db)
}

// updateProducts is what "nuqs update" downloads CVEs for: the common
// products, every product in the saved scans, and any asked for.
func updateProducts(st *store.Store, extra []string) ([]string, error) {
	keys := slices.Clone(advisory.Common)
	seen, err := st.Products()
	if err != nil {
		return nil, err
	}
	for _, p := range seen {
		keys = append(keys, advisory.KeysFor(p.Name, p.CPE)...)
	}
	keys = append(keys, extra...)
	slices.Sort(keys)
	return slices.Compact(keys), nil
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
	res, err := tools.Rematch(st, db, time.Now())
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
	fmt.Fprintf(a.Stdout, "CVE data in %s\n\n", filepath.Join(dir, advisory.FileName))
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tUPDATED\tENTRIES")
	for _, src := range []struct{ key, name string }{{"nvd", "CVEs (NVD)"}, {"kev", "Known exploited (CISA KEV)"}, {"epss", "Exploit chance (EPSS)"}} {
		s, ok := db.Sources[src.key]
		if !ok {
			fmt.Fprintf(tw, "%s\tnever\t-\n", src.name)
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\n", src.name, s.Updated.Local().Format("2006-01-02 15:04"), s.Count)
	}
	if err := tw.Flush(); err != nil {
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "\n%d CVEs for %d products.\n", db.Len(), len(db.Products))
	return ExitOK
}
