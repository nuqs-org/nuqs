// Tests the By fix view: each fix text once, the command split out, and
// what it fixes listed most urgent first.

package web

import (
	"slices"
	"testing"

	"github.com/nuqs-org/nuqs/internal/model"
)

func TestSplitCommand(t *testing.T) {
	for text, want := range map[string][2]string{
		"Upgrade glibc to 2.36 or later: sudo apt install --only-upgrade libc6": {"Upgrade glibc to 2.36 or later:", "sudo apt install --only-upgrade libc6"},
		"Upgrade musl to 1.2.4 or later: apk upgrade musl":                      {"Upgrade musl to 1.2.4 or later:", "apk upgrade musl"},
		"Allow only TLS 1.2 and 1.3.":                                           {"Allow only TLS 1.2 and 1.3.", ""},
		"Set this in sshd_config: PasswordAuthentication no":                    {"Set this in sshd_config: PasswordAuthentication no", ""},
	} {
		text2, cmd := splitCommand(text)
		if text2 != want[0] || cmd != want[1] {
			t.Errorf("splitCommand(%q) = %q, %q", text, text2, cmd)
		}
	}
}

func TestFixCards(t *testing.T) {
	fix := "Upgrade glibc to 2.36-9 or later: sudo apt install --only-upgrade libc6"
	f := func(id, host string, sev model.Severity, kev bool) model.Finding {
		return model.Finding{CheckID: id, Title: id + " in glibc", Host: host, Severity: sev, KEV: kev, Remediation: "Upgrade the glibc package", Fix: fix}
	}
	rows := groupByFix([]model.Finding{
		f("CVE-1", "10.0.0.1", model.Low, false),
		f("CVE-2", "10.0.0.1", model.High, false),
		f("CVE-3", "10.0.0.1", model.Medium, true),
		f("CVE-2", "10.0.0.2", model.High, false),
	}, nil)
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	r := rows[0]
	if len(r.Steps) != 1 || r.Steps[0].Command != "sudo apt install --only-upgrade libc6" || r.Steps[0].For != "" {
		t.Errorf("steps %+v", r.Steps)
	}
	var order []string
	for _, it := range r.Items {
		order = append(order, it.CheckID)
	}
	if !slices.Equal(order, []string{"CVE-3", "CVE-2", "CVE-1"}) { // known exploited, then severity
		t.Errorf("items in order %q", order)
	}
	if r.SameHosts || !slices.Equal(r.Items[1].Hosts, []string{"10.0.0.1", "10.0.0.2"}) || !slices.Equal(r.HostList, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Errorf("hosts: same %v, items %+v", r.SameHosts, r.Items)
	}

	// Different texts under one fix each get a step, saying which findings they're for.
	rows = groupByFix([]model.Finding{
		{CheckID: "a", Title: "A", Host: "h", Remediation: "Fix it", Fix: "Do one thing."},
		{CheckID: "b", Title: "B", Host: "h", Remediation: "Fix it", Fix: "Do another."},
		{CheckID: "c", Title: "C", Host: "h", Remediation: "Fix it", Fix: "Do one thing."},
	}, nil)
	if s := rows[0].Steps; len(s) != 2 || s[0].For != "A, C" || s[1].For != "B" || !rows[0].SameHosts {
		t.Errorf("steps %+v", s)
	}
	if got := shortList([]string{"a", "b", "c", "d", "e"}, 3); !slices.Equal(got, []string{"a", "b", "c", "2 more"}) {
		t.Errorf("shortList %q", got)
	}
}
