// Tests distro feeds: reading OSV zips, matching packages, picking feeds,
// every CVE from NVD and removing feeds.

package advisory

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// osvZip builds an all.zip with these files.
func osvZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var debianZip = map[string]string{
	// One CVE in openssl, fixed in 3.0.11-1~deb12u1 on Debian 12, with a CVSS vector.
	"DEBIAN-CVE-2023-5678.json": `{"id": "DEBIAN-CVE-2023-5678", "upstream": ["CVE-2023-5678"],
		"details": "Issue summary: slow checks of DH keys.\nMore text.",
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
		"affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u1"}]}]},
			{"package": {"ecosystem": "Debian:11", "name": "openssl"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.1w-0+deb11u1"}]}]}]}`,
	// glibc, a range that starts later, Debian's urgency word.
	"DEBIAN-CVE-2023-4911.json": `{"id": "DEBIAN-CVE-2023-4911", "summary": "Looney Tunables",
		"affected": [{"package": {"ecosystem": "Debian:12", "name": "glibc"},
			"ecosystem_specific": {"urgency": "high"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.34-1"}, {"fixed": "2.36-9+deb12u3"}]}]}]}`,
	// No fix yet, so it's skipped.
	"DEBIAN-CVE-2024-0001.json": `{"id": "DEBIAN-CVE-2024-0001", "affected": [{"package": {"ecosystem": "Debian:12", "name": "bash"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}`,
	// Grouped advisories are skipped for Debian, the per-CVE ones cover them.
	"DSA-5000-1.json": `{"id": "DSA-5000-1", "affected": [{"package": {"ecosystem": "Debian:12", "name": "bash"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9"}]}]}]}`,
	"README.txt": "not json",
}

func TestReadOSVZipAndMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "all.zip")
	os.WriteFile(path, osvZip(t, debianZip), 0o600)
	feed, _ := FeedByID("osv-debian")
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	d, err := ReadOSVZip(path, feed, now)
	if err != nil {
		t.Fatal(err)
	}
	if d.Count() != 2 || len(d.Fixes["Debian:12"]) != 2 || len(d.Fixes["Debian:11"]) != 1 {
		t.Fatalf("distro = %+v", d)
	}
	n := d.Notes["DEBIAN-CVE-2023-5678"]
	if n.Score != 5.3 || n.Severity != model.Medium || !n.Rated || n.Summary != "Issue summary: slow checks of DH keys." || !slices.Equal(n.CVEs, []string{"CVE-2023-5678"}) {
		t.Errorf("openssl note = %+v", n)
	}
	if g := d.Notes["DEBIAN-CVE-2023-4911"]; g.Severity != model.High || !g.Rated || g.Summary != "Looney Tunables" {
		t.Errorf("glibc note = %+v", g)
	}
	if err := d.Save(dir); err != nil {
		t.Fatal(err)
	}
	d, err = LoadDistro(dir, "osv-debian")
	if err != nil || d.Count() != 2 {
		t.Fatalf("LoadDistro = %v, %v", d, err)
	}
	if missing, err := LoadDistro(dir, "osv-alpine"); missing != nil || err != nil {
		t.Errorf("missing feed = %v, %v", missing, err)
	}

	bookworm := &model.OS{ID: "debian", Version: "12"}
	pkgs := []model.Package{
		{Name: "libssl3", Version: "3.0.9-1", Source: "openssl"},
		{Name: "openssl", Version: "3.0.9-1"},
		{Name: "libc6", Version: "2.36-9+deb12u1", Source: "glibc"},
		{Name: "bash", Version: "5.2.15-2"},
	}
	hits := d.MatchPackages(bookworm, pkgs)
	if len(hits) != 2 || hits[0].Package != "glibc" || hits[0].Fixed != "2.36-9+deb12u3" || hits[1].Package != "openssl" || hits[1].Version != "3.0.9-1" {
		t.Fatalf("hits = %+v", hits)
	}
	pkgs[0].Version, pkgs[1].Version, pkgs[2].Version = "3.0.11-1~deb12u1", "3.0.11-1~deb12u1", "2.36-9+deb12u3"
	if hits := d.MatchPackages(bookworm, pkgs); len(hits) != 0 {
		t.Errorf("patched packages still match: %+v", hits)
	}
	if hits := d.MatchPackages(&model.OS{ID: "debian", Version: "13"}, pkgs); hits != nil {
		t.Errorf("a release the feed doesn't have matched: %+v", hits)
	}
	if hits := d.MatchPackages(bookworm, []model.Package{{Name: "libc6", Version: "2.33-1", Source: "glibc"}}); len(hits) != 0 {
		t.Errorf("a version before introduced matched: %+v", hits)
	}

	os.WriteFile(path, osvZip(t, map[string]string{"README.txt": "x"}), 0o600)
	if _, err := ReadOSVZip(path, feed, now); err == nil {
		t.Error("an empty zip should fail")
	}
	if _, err := ReadOSVZip(filepath.Join(dir, "nope.zip"), feed, now); err == nil {
		t.Error("a missing zip should fail")
	}
	os.WriteFile(path, osvZip(t, map[string]string{"DEBIAN-CVE-1.json": "{"}), 0o600)
	if _, err := ReadOSVZip(path, feed, now); err == nil {
		t.Error("broken JSON should fail")
	}
}

func TestEcosystems(t *testing.T) {
	for _, c := range []struct {
		os   model.OS
		want []string
	}{
		{model.OS{ID: "debian", Version: "12"}, []string{"Debian:12"}},
		{model.OS{ID: "debian", Version: "11.8"}, []string{"Debian:11"}},
		{model.OS{ID: "ubuntu", Version: "22.04"}, []string{"Ubuntu:22.04:LTS", "Ubuntu:22.04"}},
		{model.OS{ID: "alpine", Version: "3.19.1"}, []string{"Alpine:v3.19"}},
		{model.OS{ID: "rocky", Version: "9.3"}, []string{"Rocky Linux:9"}},
		{model.OS{ID: "almalinux", Version: "8.9"}, []string{"AlmaLinux:8"}},
		{model.OS{ID: "alpine", Version: "edge"}, nil},
		{model.OS{ID: "arch"}, nil},
	} {
		if got := Ecosystems(&c.os); !slices.Equal(got, c.want) {
			t.Errorf("Ecosystems(%+v) = %v, want %v", c.os, got, c.want)
		}
	}
	if Ecosystems(nil) != nil {
		t.Error("nil OS")
	}
	if f, ok := FeedForOS("ubuntu"); !ok || f.ID != "osv-ubuntu" {
		t.Errorf("FeedForOS = %+v", f)
	}
	if _, ok := FeedForOS("arch"); ok {
		t.Error("arch has no feed")
	}
}

func TestRPMDistro(t *testing.T) {
	d := &Distro{Fixes: map[string]map[string][]Fix{}, Notes: map[string]Note{}}
	d.add(&osvEntry{}) // no ID, ignored
	var e osvEntry
	e.ID = "RLSA-2024:1234"
	e.Aliases = []string{"CVE-2024-1111", "CVE-2024-2222"}
	e.DatabaseSpecific.Severity = "Important"
	e.Affected = append(e.Affected, e.Affected...)
	d.add(&e) // nothing affected, ignored
	if d.Count() != 0 {
		t.Fatal("an advisory without fixes was kept")
	}
	raw := `{"id": "RLSA-2024:1234", "aliases": ["CVE-2024-1111", "CVE-2024-2222"], "database_specific": {"severity": "Important"},
		"affected": [{"package": {"ecosystem": "Rocky Linux:9", "name": "openssl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-27.el9"}]}]},
		{"package": {"ecosystem": "Rocky Linux:9", "name": "openssl-libs"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-27.el9"}]}]}]}`
	dir := t.TempDir()
	path := filepath.Join(dir, "all.zip")
	os.WriteFile(path, osvZip(t, map[string]string{"RLSA-2024:1234.json": raw}), 0o600)
	feed, _ := FeedByID("osv-rocky")
	d, err := ReadOSVZip(path, feed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	n := d.Notes["RLSA-2024:1234"]
	if n.Severity != model.High || len(n.CVEs) != 2 {
		t.Errorf("note = %+v", n)
	}
	rocky := &model.OS{ID: "rocky", Version: "9.3"}
	hits := d.MatchPackages(rocky, []model.Package{{Name: "openssl-libs", Version: "1:3.0.7-25.el9_3", Source: "openssl"}, {Name: "openssl", Version: "1:3.0.7-25.el9_3"}})
	if len(hits) != 1 || hits[0].Package != "openssl" {
		t.Errorf("one advisory should match once per source package: %+v", hits)
	}
}

func TestCVSS3Score(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N": 4.7,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:N/A:N": 4.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		if got, ok := cvss3Score(vec); !ok || got != want {
			t.Errorf("cvss3Score(%s) = %v, %v, want %v", vec, got, ok, want)
		}
	}
	for _, bad := range []string{"CVSS:2.0/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:Q/UI:N/S:U/C:H/I:H/A:H"} {
		if _, ok := cvss3Score(bad); ok {
			t.Errorf("cvss3Score(%s) should fail", bad)
		}
	}
	for s, want := range map[string]model.Severity{"moderate": model.Medium, "Critical": model.Critical, "negligible": model.Low} {
		if got, ok := distroSeverity(s); !ok || got != want {
			t.Errorf("distroSeverity(%s) = %v", s, got)
		}
	}
	if severityOf(0) != model.Info || severityOf(3) != model.Low {
		t.Error("severityOf")
	}
	if firstLine(strings.Repeat("x", 400)) != strings.Repeat("x", 297)+"..." {
		t.Error("firstLine should cut long lines")
	}
}

func TestChoice(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadChoice(dir)
	if err != nil || !slices.Equal(c.Picked(), []string{"nvd", "kev", "epss"}) {
		t.Fatalf("defaults = %v, %v", c.Picked(), err)
	}
	c, err = ParseChoice(" nvd-full, osv-debian ,kev")
	if err != nil || !slices.Equal(c.Picked(), []string{"nvd-full", "kev", "osv-debian"}) {
		t.Fatalf("ParseChoice = %v, %v", c, err)
	}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadChoice(dir); !slices.Equal(got.Picked(), c.Picked()) {
		t.Errorf("saved choice = %v", got.Picked())
	}
	if _, err := ParseChoice("nvd,windows"); err == nil || !strings.Contains(err.Error(), "windows") {
		t.Errorf("unknown feed: %v", err)
	}
	if _, err := ParseChoice(" , "); err == nil {
		t.Error("an empty choice should fail")
	}
	os.WriteFile(filepath.Join(dir, ChoiceFile), []byte("{"), 0o600)
	if _, err := LoadChoice(dir); err == nil {
		t.Error("a broken choice file should fail")
	}
	if _, ok := FeedByID("nope"); ok {
		t.Error("FeedByID")
	}
}

func TestUpdatePickedFeeds(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	f := &fakeFeeds{down: map[string]bool{}, osv: map[string][]byte{"Debian": osvZip(t, debianZip)}}
	u := newUpdater(t, f, dir, now)
	var states []string
	u.OnFeed = func(feed, state string) { states = append(states, feed+" "+state) }
	u.Use = Choice{"nvd-full": true, "osv-debian": true, "epss": true}
	defer func(n int) { epssBulk = n }(epssBulk)
	epssBulk = 2

	db, res, err := u.Update(context.Background(), []string{"openbsd:openssh"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Feeds, []string{"nvd-full", "osv-debian", "epss"}) || len(res.Warnings) != 0 {
		t.Errorf("result = %+v", res)
	}
	for _, want := range []string{"nvd skipped", "nvd-full done", "osv-debian done", "osv-alpine skipped", "kev skipped", "epss done"} {
		if !slices.Contains(states, want) {
			t.Errorf("states %v miss %q", states, want)
		}
	}
	// Two CVEs from NVD and the two Debian ones NVD doesn't have.
	if db.Len() != 4 || db.Sources["nvd-full"].Count != 2 || db.Sources["osv-debian"].Count != 2 {
		t.Fatalf("db has %d CVEs, sources %+v", db.Len(), db.Sources)
	}
	if a, _ := db.Get("CVE-2023-4911"); a == nil || !a.Distro || a.Severity != model.High {
		t.Errorf("distro CVE = %+v", a)
	}
	if a, _ := db.Get("CVE-2020-0001"); a == nil || a.EPSS != 0.1 {
		t.Errorf("bulk EPSS = %+v", a)
	}
	if !exists(filepath.Join(dir, DistroFile("osv-debian"))) {
		t.Error("the Debian feed wasn't saved")
	}

	// Back to network products only: the CVE for acme:widget goes, the
	// Debian ones stay.
	u.Use = Choice{"nvd": true}
	db, _, err = u.Update(context.Background(), []string{"openbsd:openssh"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := db.Get("CVE-2020-0001"); ok || db.Sources["nvd-full"] != (Source{}) || db.Len() != 4 {
		t.Errorf("after going back: %d CVEs, %+v", db.Len(), db.Sources)
	}

	// Removing the Debian feed takes its CVEs with it.
	res, err = u.Remove("osv-debian", []string{"openbsd:openssh"})
	if err != nil || res.Removed != 2 || exists(filepath.Join(dir, DistroFile("osv-debian"))) {
		t.Errorf("remove debian: %+v, %v", res, err)
	}
	if _, err := u.Remove("kev", nil); err == nil {
		t.Error("KEV can't be removed")
	}

	// Every CVE again, then remove that.
	u.Use = Choice{"nvd-full": true}
	if _, _, err := u.Update(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	res, err = u.Remove("nvd-full", []string{"openbsd:openssh"})
	if err != nil || res.CVEs != 2 {
		t.Errorf("remove every CVE: %+v, %v", res, err)
	}

	// A distro feed that fails, with nothing else picked and no old data.
	f.osv = nil
	u = newUpdater(t, f, t.TempDir(), now)
	u.Use = Choice{"osv-alpine": true}
	if _, res, err := u.Update(context.Background(), nil); err == nil || len(res.Warnings) != 1 {
		t.Errorf("failed distro feed: %v %+v", err, res)
	}
	f.down["nvd-full"] = true
	u.Use = Choice{"nvd-full": true}
	if _, _, err := u.Update(context.Background(), nil); err == nil {
		t.Error("NVD down for every CVE, with no old data, should fail")
	}
}

func TestImportOSV(t *testing.T) {
	from := t.TempDir()
	os.MkdirAll(filepath.Join(from, "osv"), 0o700)
	os.WriteFile(filepath.Join(from, "osv", "Debian.zip"), osvZip(t, debianZip), 0o600)
	dir := t.TempDir()
	db, res, err := (&Updater{Dir: dir}).Import(from)
	if err != nil || db.Len() != 2 || res.Added != 2 || db.Sources["osv-debian"].Count != 2 {
		t.Fatalf("import = %v %+v %v", db.Len(), res, err)
	}
	os.WriteFile(filepath.Join(from, "osv", "Debian.zip"), []byte("not a zip"), 0o600)
	if _, _, err := (&Updater{Dir: dir}).Import(from); err == nil {
		t.Error("a broken zip should fail")
	}
}
