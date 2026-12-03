// Tests turning a scan back into the request that runs it again.

package tools

import "testing"

func TestAgain(t *testing.T) {
	s := Scan{Name: "Office", Description: "every Friday", Kind: "full", Targets: []string{"10.0.0.1", "10.0.0.0/30"},
		Settings: ScanRequest{Target: "10.0.0.1 10.0.0.0/30", Ports: "22,80", UDP: true, Discovery: "icmp", SSHUser: "admin", SSHPassword: "leftover"}}
	in := s.Again()
	if in.Name != "Office" || in.Description != "every Friday" || in.Kind != "full" {
		t.Errorf("again = %+v", in)
	}
	st := in.Settings
	if st.Target != "10.0.0.1, 10.0.0.0/30" || st.Ports != "22,80" || !st.UDP || st.Discovery != "icmp" || st.SSHUser != "admin" || st.SSHPassword != "" {
		t.Errorf("settings = %+v", st)
	}
	for kind, want := range map[string]string{"cli": "custom", "": "custom", "quick": "quick", "discover": "discover"} {
		if got := (Scan{Kind: kind}).Again().Kind; got != want {
			t.Errorf("kind %q again is %q, want %q", kind, got, want)
		}
	}
	if got := (Scan{Kind: "cli", Settings: ScanRequest{PingOnly: true}}).Again().Kind; got != "discover" {
		t.Errorf("a ping only CLI scan again is %q", got)
	}
}
