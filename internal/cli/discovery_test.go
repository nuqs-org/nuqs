// Tests the host discovery, UDP and ping only flags of "nuqs scan".

package cli

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestScanDiscoveryFlags(t *testing.T) {
	r := &fakeRunner{}
	app, _, errOut := newApp(t, r)
	if code := app.Run(context.Background(), []string{"scan", "--udp", "127.0.0.1"}); code != ExitUsage || !strings.Contains(errOut.String(), "sudo") {
		t.Fatalf("udp without root: exit %d, %q", code, errOut.String())
	}
	app.Privileged = func() bool { return true }
	if code := app.Run(context.Background(), []string{"scan", "--discovery", "icmp", "--udp", "--no-save", "127.0.0.1"}); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !slices.Contains(r.args, "-PE") || !slices.Contains(r.args, "-sU") {
		t.Errorf("args %q", r.args)
	}
	if code := app.Run(context.Background(), []string{"scan", "--ping-only", "--no-save", "127.0.0.1"}); code != ExitOK || !slices.Contains(r.args, "-sn") {
		t.Errorf("ping only: exit %d, args %q", code, r.args)
	}
	if code := app.Run(context.Background(), []string{"scan", "--discovery", "arp", "127.0.0.1"}); code != ExitUsage || !strings.Contains(errOut.String(), "own network") {
		t.Errorf("arp on loopback: exit %d, %q", code, errOut.String())
	}
}
