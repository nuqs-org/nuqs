// Tests reading CVE data, saving it, and matching services against it.

package advisory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// importFeeds loads testdata/feeds into a fresh data folder.
func importFeeds(t *testing.T) (*DB, string) {
	t.Helper()
	dir := t.TempDir()
	u := &Updater{Dir: dir, Now: func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) }}
	db, res, err := u.Import("testdata/feeds")
	if err != nil {
		t.Fatal(err)
	}
	if res.CVEs != 5 || res.Added != 5 || res.KEV != 2 || res.EPSS != 2 {
		t.Fatalf("import result = %+v", res)
	}
	return db, dir
}

func ids(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.CheckID)
	}
	return out
}

func TestImportAndMatch(t *testing.T) {
	db, dir := importFeeds(t)
	if _, ok := db.Get("CVE-2023-0001"); ok {
		t.Error("a rejected CVE was kept")
	}
	a, ok := db.Get(" cve-2024-6387 ")
	if !ok || a.Severity != model.High || a.Score != 8.1 || !a.KEV || !a.Ransomware || a.EPSS != 0.60503 ||
		len(a.Affects) != 2 || len(a.Links) != 1 || !strings.HasPrefix(a.Summary, "A signal handler") || a.Published.Year() != 2024 {
		t.Fatalf("regreSSHion = %+v", a)
	}
	if b, _ := db.Get("CVE-2016-6210"); b.Severity != model.Medium || b.Affects[0].Version != "7.2p2" || b.EPSS != 0.12 {
		t.Errorf("CVSS 2 and exact version = %+v", b)
	}
	if c, _ := db.Get("CVE-2022-9999"); c.Severity != model.Info || c.EPSS != 0 || len(c.Affects) != 1 {
		t.Errorf("no score, out of range EPSS and OS CPE = %+v", c)
	}
	if d, _ := db.Get("CVE-2023-0002"); d.Severity != model.Critical || len(d.Affects) != 1 {
		t.Errorf("CVSS 4, negated node and platform = %+v", d)
	}

	// Loading it back gives the same thing.
	again, err := Load(dir)
	if err != nil || again.Len() != db.Len() || again.Sources["kev"].Count != 2 || again.Sources["nvd"].Count != 5 {
		t.Fatalf("load: %v %+v", err, again)
	}

	ssh := func(ver, cpe string) model.Service {
		return model.Service{Port: 22, Protocol: "tcp", Name: "ssh", Product: "OpenSSH", Version: ver, CPE: cpe}
	}
	cases := []struct {
		name string
		svc  model.Service
		want string
	}{
		{"in the range, from the CPE", ssh("8.9p1 Ubuntu 3ubuntu0.10", "cpe:/a:openbsd:openssh:8.9p1"), "CVE-2024-6387"},
		{"in the range, from the name", ssh("9.7p1", ""), "CVE-2024-6387"},
		{"start of the range counts", ssh("8.5p1", ""), "CVE-2024-6387"},
		{"fixed version", ssh("9.8p1", ""), ""},
		{"before the range", ssh("8.4p1", ""), ""},
		{"old range", ssh("3.9p1", ""), "CVE-2024-6387"},
		{"exact version", ssh("7.2p2", ""), "CVE-2016-6210"},
		{"other exact version", ssh("7.2p1", ""), ""},
		{"no version", ssh("", ""), ""},
		{"guessed from the port", model.Service{Port: 22, Name: "ssh", Product: "OpenSSH", Version: "8.9p1", Guessed: true}, ""},
		{"unknown product", model.Service{Port: 80, Product: "Mystery httpd", Version: "1.0"}, ""},
		{"nginx up to and with 1.20.0", model.Service{Port: 80, Product: "nginx", Version: "1.20.0"}, "CVE-2021-23017"},
		{"nginx after", model.Service{Port: 80, Product: "nginx", Version: "1.20.1"}, ""},
		{"nginx from Nmap's old CPE name", model.Service{Port: 80, CPE: "cpe:/a:igor_sysoev:nginx:1.18.0"}, "CVE-2021-23017"},
		{"redis after the start", model.Service{Port: 6379, Product: "Redis key-value store", Version: "7.0.11"}, "CVE-2022-9999"},
		{"redis at the excluded start", model.Service{Port: 6379, Product: "Redis key-value store", Version: "7.0.0"}, ""},
		{"bad version", ssh("banana", ""), ""},
	}
	for _, c := range cases {
		got := strings.Join(ids(db.Match("10.0.0.5", c.svc)), ",")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	f := db.Match("10.0.0.5", ssh("8.9p1", "cpe:/a:openbsd:openssh:8.9p1"))[0]
	if f.ID != model.FindingID("10.0.0.5", "CVE-2024-6387", 22, "tcp") || f.Confidence != model.Inferred || !f.KEV ||
		f.EPSS != 0.60503 || f.Severity != model.High || f.Title != "CVE-2024-6387 in OpenSSH" || f.Remediation != "Upgrade OpenSSH" ||
		f.Fix != "Upgrade OpenSSH to 9.8 or later." || !strings.Contains(f.Evidence, "versions from 8.5 before 9.8") ||
		!strings.Contains(f.Evidence, "Nmap saw OpenSSH 8.9p1") {
		t.Errorf("finding = %+v", f)
	}
	if f := db.Match("h", model.Service{Port: 80, Product: "nginx", Version: "1.18.0"})[0]; f.Fix != "Upgrade nginx to a version newer than 1.20.0." {
		t.Errorf("end including fix = %q", f.Fix)
	}
	if f := db.Match("h", ssh("7.2p2", ""))[0]; !strings.Contains(f.Fix, "lists as fixed") || !strings.Contains(f.Evidence, "version 7.2p2") {
		t.Errorf("exact version finding = %+v", f)
	}
	if f := db.Match("h", model.Service{Port: 80, CPE: "cpe:/a:igor_sysoev:nginx:1.18.0"})[0]; f.Title != "CVE-2021-23017 in f5" && f.Title != "CVE-2021-23017 in nginx" {
		t.Errorf("label from the CPE = %q", f.Title)
	}

	hosts := []model.Host{{Address: "10.0.0.5", Services: []model.Service{ssh("8.9p1", ""), {Port: 80, Product: "nginx", Version: "1.18.0"}}}}
	if got := ids(db.Findings(hosts)); strings.Join(got, ",") != "CVE-2024-6387,CVE-2021-23017" {
		t.Errorf("findings = %v", got)
	}
}

func TestNilAndEmpty(t *testing.T) {
	var db *DB
	if db.Len() != 0 || db.Findings([]model.Host{{Address: "x"}}) != nil || db.Match("x", model.Service{}) != nil {
		t.Error("a nil DB should have nothing")
	}
	if _, ok := db.Get("CVE-2024-6387"); ok {
		t.Error("a nil DB found a CVE")
	}
	got, err := Load(t.TempDir())
	if got != nil || err != nil {
		t.Errorf("no data: %v %v", got, err)
	}
	if _, _, err := (&Updater{Dir: t.TempDir()}).Import(t.TempDir()); err == nil || !strings.Contains(err.Error(), "no CVE data") {
		t.Errorf("empty folder: %v", err)
	}
}

func TestBrokenData(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("broken file should fail to load")
	}
	if _, _, err := (&Updater{Dir: dir}).Import("testdata/feeds"); err == nil {
		t.Error("import should refuse to overwrite data it can't read")
	}
	if _, _, err := (&Updater{Dir: dir}).Update(t.Context(), nil); err == nil {
		t.Error("update should refuse to overwrite data it can't read")
	}

	from := t.TempDir()
	for name, body := range map[string]string{"kev.json": `{"vulnerabilities": []}`, "epss.json": "{", "epss.csv": "a,\"b"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(from, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := (&Updater{Dir: dir}).Import(from); err == nil {
			t.Errorf("%s should fail", name)
		}
		_ = os.Remove(filepath.Join(from, name))
	}
	if err := os.MkdirAll(filepath.Join(from, "nvd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "nvd", "bad.json"), []byte("["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (&Updater{Dir: t.TempDir()}).Import(from); err == nil {
		t.Error("a broken NVD page should fail")
	}
	// A folder that can't be written to can't be saved to.
	if err := (New()).Save(filepath.Join(from, "nvd", "bad.json")); err == nil {
		t.Error("saving into a file should fail")
	}
}

func TestEPSSFile(t *testing.T) {
	scores, err := readEPSSCSV(strings.NewReader("#model_version:v2025.03.14,score_date:2026-12-01\ncve,epss,percentile\nCVE-2024-6387,0.6,0.99\nCVE-2016-6210,x,0.1\nshort\n"))
	if err != nil || len(scores) != 1 || scores["CVE-2024-6387"] != 0.6 {
		t.Fatalf("csv = %v %v", scores, err)
	}
	// The gzipped daily file works through Import too.
	from := t.TempDir()
	writeGzip(t, filepath.Join(from, "epss.csv.gz"), "cve,epss,percentile\nCVE-2024-6387,0.7,0.99\n")
	_, dir := importFeeds(t)
	db, res, err := (&Updater{Dir: dir}).Import(from)
	if err != nil || res.Changed != 1 || db.Advisories["CVE-2024-6387"].EPSS != 0.7 {
		t.Fatalf("gzip import: %v %+v", err, res)
	}
}

func TestIdentify(t *testing.T) {
	keys, ver := Identify(model.Service{Product: "Apache httpd", Version: "v2.4.62", CPE: "cpe:/a:apache:http_server:2.4.62"})
	if strings.Join(keys, ",") != "apache:http_server" || ver != "2.4.62" {
		t.Errorf("apache = %v %q", keys, ver)
	}
	if keys, ver := Identify(model.Service{CPE: "cpe:/o:linux:linux_kernel:5.4"}); keys != nil || ver != "" {
		t.Errorf("an OS CPE = %v %q", keys, ver)
	}
	if keys := KeysFor("Redis key-value store", "cpe:/a:redislabs:redis:7.0.11"); strings.Join(keys, ",") != "redis:redis,redislabs:redis" {
		t.Errorf("redis keys = %v", keys)
	}
	for _, c := range []string{"cpe:/a:", "cpe:/a::x", "cpe:2.3:a:openbsd:openssh:*:*", "nope"} {
		_, _, v, ok := parseCPE(c)
		if ok && (c != "cpe:2.3:a:openbsd:openssh:*:*" || v != "") {
			t.Errorf("parseCPE(%q) = %v %q", c, ok, v)
		}
	}
	if productLabel(model.Service{CPE: "cpe:/a:beasts:vsftpd:3.0.3"}) != "vsftpd" || productLabel(model.Service{Name: "ftp"}) != "ftp" {
		t.Error("labels without a product name")
	}
	for id, want := range map[string]bool{"CVE-2024-6387": true, "CVE-2024-12345": true, "CVE-24-6387": false, "CVE-2024-63": false, "CVE-2024-63a7": false, "telnet-open": false} {
		if IsCVE(id) != want {
			t.Errorf("IsCVE(%q) = %v", id, !want)
		}
	}
}

// One upgrade to the newest fixed version fixes every CVE on a service, so
// they all say that one, like OpenSSH 8.1p1 with dozens of CVEs.
func TestOneFixPerService(t *testing.T) {
	db := New()
	add := func(id string, af Affected) {
		af.Product = "openbsd:openssh"
		db.Advisories[id] = &Advisory{ID: id, Severity: model.High, Affects: []Affected{af}}
	}
	add("CVE-1", Affected{EndExcl: "8.4"})
	add("CVE-2", Affected{EndIncl: "9.8"})
	add("CVE-3", Affected{EndExcl: "9.6"})
	add("CVE-4", Affected{Version: "8.1p1"}) // no fixed version in the data
	ssh := model.Service{Port: 22, Protocol: "tcp", Name: "ssh", Product: "OpenSSH", Version: "8.1p1"}

	check := func(n int, want string) {
		t.Helper()
		db.index()
		fs := db.Match("h", ssh)
		if len(fs) != n {
			t.Fatalf("%d findings, want %d", len(fs), n)
		}
		for _, f := range fs {
			if f.Fix != want {
				t.Errorf("%s: fix %q, want %q", f.CheckID, f.Fix, want)
			}
		}
	}
	check(4, "Upgrade OpenSSH to a version newer than 9.8.")
	add("CVE-5", Affected{EndExcl: "9.8"}) // the same version, "newer than" still wins
	check(5, "Upgrade OpenSSH to a version newer than 9.8.")
	add("CVE-6", Affected{EndExcl: "10.6"})
	check(6, "Upgrade OpenSSH to 10.6 or later.")
}
