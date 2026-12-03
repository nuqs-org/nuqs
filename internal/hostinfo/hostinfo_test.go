// Tests reading the OS and packages, and trusting host keys.

package hostinfo

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/sshprobe"
)

const debianOut = `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
@@nuqs dpkg
install ok installed	openssl	3.0.9-1	
install ok installed	libssl3	3.0.9-1	openssl
install ok installed	libc6	2.36-9+deb12u1	glibc
install ok installed	libpcre2-8-0	10.42-1	pcre2 (10.42-1+b1)
deinstall ok config-files	oldthing	1.0	
@@nuqs rpm
@@nuqs apk
@@nuqs end
`

func TestParseDebian(t *testing.T) {
	info, err := Parse(debianOut)
	if err != nil {
		t.Fatal(err)
	}
	if *info.OS != (model.OS{ID: "debian", Version: "12", Name: "Debian GNU/Linux 12 (bookworm)"}) {
		t.Errorf("OS = %+v", info.OS)
	}
	want := []model.Package{
		{Name: "libc6", Version: "2.36-9+deb12u1", Source: "glibc"},
		{Name: "libpcre2-8-0", Version: "10.42-1", Source: "pcre2", SourceVersion: "10.42-1+b1"},
		{Name: "libssl3", Version: "3.0.9-1", Source: "openssl"},
		{Name: "openssl", Version: "3.0.9-1"},
	}
	if len(info.Packages) != len(want) {
		t.Fatalf("packages = %+v", info.Packages)
	}
	for i := range want {
		if info.Packages[i] != want[i] {
			t.Errorf("package %d = %+v, want %+v", i, info.Packages[i], want[i])
		}
	}
}

func TestParseRPMAndApk(t *testing.T) {
	rpm := "ID=\"rocky\"\nVERSION_ID=\"9.3\"\nNAME=\"Rocky Linux\"\n@@nuqs dpkg\n@@nuqs rpm\n" +
		"openssl-libs\t1:3.0.7-25.el9_3\topenssl-3.0.7-25.el9_3.src.rpm\n" +
		"bash\t0:5.1.8-6.el9\tbash-5.1.8-6.el9.src.rpm\n" +
		"gpg-pubkey\t0:abc-def\t(none)\n@@nuqs apk\n@@nuqs end\n"
	info, err := Parse(rpm)
	if err != nil {
		t.Fatal(err)
	}
	if info.OS.ID != "rocky" || info.OS.Version != "9.3" || info.OS.Name != "Rocky Linux" || len(info.Packages) != 2 {
		t.Fatalf("info = %+v %+v", info.OS, info.Packages)
	}
	if info.Packages[0] != (model.Package{Name: "bash", Version: "5.1.8-6.el9"}) ||
		info.Packages[1] != (model.Package{Name: "openssl-libs", Version: "1:3.0.7-25.el9_3", Source: "openssl"}) {
		t.Errorf("packages = %+v", info.Packages)
	}

	apk := "ID=alpine\nVERSION_ID=3.11.13\n@@nuqs dpkg\n@@nuqs rpm\n@@nuqs apk\n" +
		"C:Q1abc\nP:musl\nV:1.1.24-r3\no:musl\n\nP:libssl1.1\nV:1.1.1k-r0\no:openssl\n@@nuqs end\n"
	info, err = Parse(apk)
	if err != nil {
		t.Fatal(err)
	}
	if info.OS.Name != "alpine" || len(info.Packages) != 2 || info.Packages[0] != (model.Package{Name: "libssl1.1", Version: "1.1.1k-r0", Source: "openssl"}) ||
		info.Packages[1] != (model.Package{Name: "musl", Version: "1.1.24-r3"}) {
		t.Errorf("apk = %+v %+v", info.OS, info.Packages)
	}
}

func TestParseErrors(t *testing.T) {
	for out, want := range map[string]string{
		"fish: unknown command":                  "login shell",
		"@@nuqs dpkg\n@@nuqs end\n":              "os-release",
		"ID=freebsd\nNAME=FreeBSD\n@@nuqs end\n": "couldn't list packages on FreeBSD",
	} {
		if _, err := Parse(out); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) = %v, want %q", out, err, want)
		}
	}
}

func TestSourceRPMName(t *testing.T) {
	for in, want := range map[string]string{
		"openssl-3.0.7-25.el9_3.src.rpm":  "openssl",
		"python3.11-3.11.5-1.el9.src.rpm": "python3.11",
		"(none)":                          "",
		"glibc-2.34-60.el9.src.rpm":       "glibc",
	} {
		if got := sourceRPMName(in); got != want {
			t.Errorf("sourceRPMName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKnownHosts(t *testing.T) {
	dir := t.TempDir()
	k := NewKnownHosts(filepath.Join(dir, "data"))
	a := sshprobe.HostKey{Type: "ssh-ed25519", Blob: []byte("key one")}
	b := sshprobe.HostKey{Type: "ssh-ed25519", Blob: []byte("key two")}
	if err := k.Check("10.0.0.5:22", a); err != nil {
		t.Fatal(err)
	}
	if err := k.Check("10.0.0.5:22", a); err != nil {
		t.Errorf("same key again: %v", err)
	}
	if err := k.Check("10.0.0.6:22", b); err != nil {
		t.Errorf("other host: %v", err)
	}
	err := k.Check("10.0.0.5:22", b)
	if !errors.Is(err, ErrHostKeyChanged) || !strings.Contains(err.Error(), "didn't send the password") {
		t.Errorf("changed key: %v", err)
	}
	raw, _ := os.ReadFile(k.Path)
	if lines := strings.Count(string(raw), "\n"); lines != 2 || !strings.Contains(string(raw), "10.0.0.5:22 ssh-ed25519 SHA256:") {
		t.Errorf("file = %q", raw)
	}
	// Only where the file system keeps modes, some mounted folders don't.
	probe := filepath.Join(dir, "probe")
	os.WriteFile(probe, nil, 0o600)
	if p, _ := os.Stat(probe); p.Mode().Perm() == 0o600 {
		if fi, _ := os.Stat(k.Path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v", fi.Mode())
		}
	}
	if Addr("::1", 22) != "[::1]:22" {
		t.Error("Addr should bracket IPv6")
	}
}
