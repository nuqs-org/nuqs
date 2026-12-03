// Tests logged in scans: logging in, package findings, and never saving the password.

package tools

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/hostinfo"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/sshprobe"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/version"
)

// saveDebian puts a small Debian feed in dir: one openssl CVE and one
// glibc CVE that NVD data rates.
func saveDebian(t *testing.T, dir string) {
	t.Helper()
	d := &advisory.Distro{Feed: "osv-debian", Updated: time.Now(),
		Fixes: map[string]map[string][]advisory.Fix{"Debian:12": {
			"openssl": {{ID: "DEBIAN-CVE-2023-5678", Fixed: "3.0.11-1~deb12u1"}},
			"openssh": {{ID: "DEBIAN-CVE-2024-6387", Fixed: "1:9.2p1-2+deb12u3"}},
		}},
		Notes: map[string]advisory.Note{
			"DEBIAN-CVE-2023-5678": {Summary: "Slow DH checks.", Severity: model.Medium, Rated: true, CVEs: []string{"CVE-2023-5678"}},
			"DEBIAN-CVE-2024-6387": {Severity: model.Medium, CVEs: []string{"CVE-2024-6387"}},
		}}
	if err := d.Save(dir); err != nil {
		t.Fatal(err)
	}
}

var debianHost = &hostinfo.Info{
	OS: &model.OS{ID: "debian", Version: "12", Name: "Debian GNU/Linux 12 (bookworm)"},
	Packages: []model.Package{
		{Name: "libssl3", Version: "3.0.9-1", Source: "openssl"},
		{Name: "openssl", Version: "3.0.9-1"},
		{Name: "openssh-server", Version: "1:9.2p1-2", Source: "openssh"},
		{Name: "bash", Version: "5.2.15-2"},
	},
	HostKey: "SHA256:abc",
}

func TestLoggedInScan(t *testing.T) {
	dir := t.TempDir()
	svc := newTestService(&fakeRunner{xml: []byte(sshXML)})
	svc.DataDir = dir
	var gotAddr string
	var gotCreds hostinfo.Creds
	svc.Collect = func(_ context.Context, addr string, c hostinfo.Creds) (*hostinfo.Info, error) {
		gotAddr, gotCreds = addr, c
		return debianHost, nil
	}
	req := ScanRequest{Target: "127.0.0.1", SSHUser: " alice ", SSHPassword: "pw"}

	// No Debian data yet: logged in, but the packages weren't checked.
	rep, err := svc.RunScan(context.Background(), req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotAddr != "127.0.0.1:22" || gotCreds != (hostinfo.Creds{User: "alice", Password: "pw"}) {
		t.Errorf("logged in to %s with %+v", gotAddr, gotCreds)
	}
	if rep.Hosts[0].OS == nil || len(rep.Hosts[0].Packages) != 4 {
		t.Errorf("host = %+v", rep.Hosts[0])
	}
	if !hasError(rep.Errors, "cve-data", "no Debian packages data yet") || findingFor(rep.Findings, "ssh-login") == nil {
		t.Fatalf("without data: %+v %+v", rep.Errors, rep.Findings)
	}
	if ev := findingFor(rep.Findings, "ssh-login").Evidence; !strings.Contains(ev, "Logged in as alice and read 4 installed packages on Debian GNU/Linux 12 (bookworm). Host key SHA256:abc.") {
		t.Errorf("login evidence = %q", ev)
	}

	importCVEs(t, dir) // NVD data: CVE-2024-6387 is high and known exploited
	saveDebian(t, dir)
	rep, err = svc.RunScan(context.Background(), req, nil)
	if err != nil {
		t.Fatal(err)
	}
	ssl := findingFor(rep.Findings, "CVE-2023-5678")
	if ssl == nil || ssl.Title != "CVE-2023-5678 in openssl" || ssl.Port != 0 || ssl.Confidence != model.Confirmed || ssl.Severity != model.Medium ||
		ssl.Remediation != "Upgrade the openssl package" ||
		!strings.Contains(ssl.Evidence, "found openssl 3.0.9-1 (installed as libssl3, openssl) on Debian GNU/Linux 12 (bookworm). Debian says DEBIAN-CVE-2023-5678 is fixed in 3.0.11-1~deb12u1. Slow DH checks.") ||
		ssl.Fix != "Upgrade openssl to 3.0.11-1~deb12u1 or later." {
		t.Fatalf("openssl finding = %+v", ssl)
	}
	// Debian gave no rating, so NVD's is used, and KEV and EPSS come along.
	var pkgSSH *model.Finding
	for i, f := range rep.Findings {
		if f.CheckID == "CVE-2024-6387" && f.Port == 0 {
			pkgSSH = &rep.Findings[i]
		}
	}
	if pkgSSH == nil || pkgSSH.Severity != model.High || !pkgSSH.KEV || pkgSSH.EPSS == 0 || pkgSSH.Title != "CVE-2024-6387 in openssh" {
		t.Errorf("openssh package finding = %+v", pkgSSH)
	}
	if hasError(rep.Errors, "cve-data", "") {
		t.Errorf("errors = %+v", rep.Errors)
	}
}

func TestLoginErrors(t *testing.T) {
	svc := newTestService(&fakeRunner{xml: []byte(telnetXML)})
	svc.Collect = func(context.Context, string, hostinfo.Creds) (*hostinfo.Info, error) {
		t.Error("no SSH server, so no login")
		return nil, nil
	}
	rep, err := svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1", SSHUser: "a", SSHPassword: "b"}, nil)
	if err != nil || !hasError(rep.Errors, "ssh-login", "no SSH server found") {
		t.Fatalf("%v %+v", err, rep)
	}

	for in, want := range map[error]string{
		sshprobe.ErrLoginFailed:                                  "couldn't log in as bob, the server didn't accept the username and password",
		context.DeadlineExceeded:                                 "logging in took too long",
		errors.Join(hostinfo.ErrHostKeyChanged, errors.New("x")): "host key changed",
		errors.New("key exchange: nope"):                         "couldn't log in: key exchange: nope",
	} {
		if got := loginError(in, "bob"); !strings.Contains(got, want) {
			t.Errorf("loginError(%v) = %q, want %q", in, got, want)
		}
	}

	for req, want := range map[ScanRequest]string{
		{Target: "127.0.0.1", SSHPassword: "x"}:                 "username too",
		{Target: "127.0.0.1", SSHUser: "x"}:                     "password too",
		{Target: "127.0.0.1", SSHUser: "a b", SSHPassword: "x"}: "doesn't look right",
	} {
		if _, err := svc.ValidateScan(req); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateScan(%+v) = %v, want %q", req, err, want)
		}
	}
	if !newer(version.Debian, "3.7.9-2+deb12u10", "3.7.9-2+deb12u7") || newer(version.Debian, "3.7.9-2+deb12u7", "3.7.9-2+deb12u10") || !newer(version.Debian, "1:2.0", "3.0") {
		t.Error("newer")
	}
	if got := shortList([]string{"a", "b", "c"}, 2); strings.Join(got, ",") != "a,b,and 1 more" {
		t.Errorf("shortList = %v", got)
	}
}

func TestPasswordIsNeverSaved(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	svc := newTestService(&fakeRunner{xml: []byte(sshXML)})
	svc.DataDir = dir
	svc.Collect = func(context.Context, string, hostinfo.Creds) (*hostinfo.Info, error) { return debianHost, nil }
	saveDebian(t, dir)
	m := &Scans{Service: svc, Store: st}
	s, err := m.Start(NewScan{Name: "Logged in", Kind: "custom", Settings: ScanRequest{Target: "127.0.0.1", SSHUser: "alice", SSHPassword: "hunter2"}})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, m, s.ID, finished)
	saved, err := st.Run(1)
	if err != nil || saved.Status != store.Completed {
		t.Fatalf("saved: %+v, %v", saved, err)
	}
	if strings.Contains(saved.Settings, "hunter2") || !strings.Contains(saved.Settings, `"ssh_user":"alice"`) {
		t.Errorf("saved settings = %s", saved.Settings)
	}
	if got, _ := m.Get(s.ID); got.Settings.SSHPassword != "" {
		t.Error("the scan in memory still has the password")
	}
	// The packages are saved, so retro-scan can match them again.
	if h := saved.Report.Hosts[0]; h.OS == nil || len(h.Packages) != 4 {
		t.Errorf("saved host = %+v", h)
	}
	db := advisory.New()
	res, err := svc.Rematch(st, db, time.Now())
	if err != nil || res.Scans != 1 || res.New != 0 {
		t.Errorf("rematch = %+v, %v", res, err)
	}
}

func findingFor(fs []model.Finding, checkID string) *model.Finding {
	for i := range fs {
		if fs[i].CheckID == checkID {
			return &fs[i]
		}
	}
	return nil
}

func hasError(errs []engine.CheckError, checkID, text string) bool {
	for _, e := range errs {
		if e.CheckID == checkID && strings.Contains(e.Error, text) {
			return true
		}
	}
	return false
}

// The lab runs one SSH server per container on 127.0.0.1. Logging in must
// try each, and say nothing about the ones that refused once one worked.
func TestLoginTriesEverySSHPort(t *testing.T) {
	threeSSH := `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="13022"><state state="open"/><service name="ssh" method="probed"/></port>
<port protocol="tcp" portid="13023"><state state="open"/><service name="ssh" method="probed"/></port>
<port protocol="tcp" portid="12222"><state state="open"/><service name="ssh" method="probed"/></port>
</ports></host></nmaprun>`
	svc := newTestService(&fakeRunner{xml: []byte(threeSSH)})
	var tried []string
	accept := "127.0.0.1:13023"
	svc.Collect = func(_ context.Context, addr string, _ hostinfo.Creds) (*hostinfo.Info, error) {
		tried = append(tried, addr)
		if addr == accept {
			return debianHost, nil
		}
		return nil, sshprobe.ErrLoginFailed
	}
	rep, err := svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1", SSHUser: "lab", SSHPassword: "lab"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tried, " ") != "127.0.0.1:13022 127.0.0.1:13023" {
		t.Errorf("tried %q, want the first two in order", tried)
	}
	if f := findingFor(rep.Findings, "ssh-login"); f == nil || f.Port != 13023 {
		t.Errorf("login finding %+v", f)
	}
	if hasError(rep.Errors, "ssh-login", "") || rep.Hosts[0].OS == nil {
		t.Errorf("a refused port is no error once another worked: %+v", rep.Errors)
	}

	// None take it: one error for each port.
	accept, tried = "", nil
	rep, _ = svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1", SSHUser: "lab", SSHPassword: "nope"}, nil)
	n := 0
	for _, e := range rep.Errors {
		if e.CheckID == "ssh-login" {
			n++
		}
	}
	if n != 3 || len(tried) != 3 {
		t.Errorf("%d login errors after trying %q", n, tried)
	}
}

// Every CVE in a package is fixed by upgrading to the newest of their fixed
// versions, so all of them say that version and By fix shows it once.
func TestPackageFixSaysNewestVersion(t *testing.T) {
	dir := t.TempDir()
	svc := newTestService(&fakeRunner{xml: []byte(sshXML)})
	svc.DataDir = dir
	svc.Collect = func(context.Context, string, hostinfo.Creds) (*hostinfo.Info, error) { return debianHost, nil }
	d := &advisory.Distro{Feed: "osv-debian", Updated: time.Now(),
		Fixes: map[string]map[string][]advisory.Fix{"Debian:12": {"openssl": {
			{ID: "DEBIAN-CVE-2023-5678", Fixed: "3.0.11-1~deb12u1"},
			{ID: "DEBIAN-CVE-2024-0727", Fixed: "3.0.13-1~deb12u1"},
			{ID: "DEBIAN-CVE-2023-6129", Fixed: "3.0.11-1~deb12u2"},
		}}},
		Notes: map[string]advisory.Note{
			"DEBIAN-CVE-2023-5678": {Severity: model.Medium, Rated: true, CVEs: []string{"CVE-2023-5678"}},
			"DEBIAN-CVE-2024-0727": {Severity: model.Low, Rated: true, CVEs: []string{"CVE-2024-0727"}},
			"DEBIAN-CVE-2023-6129": {Severity: model.Medium, Rated: true, CVEs: []string{"CVE-2023-6129"}},
		}}
	if err := d.Save(dir); err != nil {
		t.Fatal(err)
	}
	rep, err := svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1", SSHUser: "a", SSHPassword: "b"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range rep.Findings {
		if f.Remediation != "Upgrade the openssl package" {
			continue
		}
		n++
		if f.Fix != "Upgrade openssl to 3.0.13-1~deb12u1 or later." {
			t.Errorf("%s fix = %q", f.CheckID, f.Fix)
		}
	}
	if n != 3 {
		t.Errorf("%d openssl findings, want 3", n)
	}
	// Each one's evidence still says the version that fixes it on its own.
	if ev := findingFor(rep.Findings, "CVE-2023-5678").Evidence; !strings.Contains(ev, "fixed in 3.0.11-1~deb12u1") {
		t.Errorf("evidence %q", ev)
	}
}
