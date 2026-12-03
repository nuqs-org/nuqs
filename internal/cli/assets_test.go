// Tests "nuqs assets".

package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAssets(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{})
	run := func(args ...string) string {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if code := app.Run(context.Background(), args); code != ExitOK {
			t.Fatalf("%q: exit %d: %s", args, code, errOut.String())
		}
		return out.String()
	}
	if got := run("assets"); !strings.Contains(got, "No assets yet") {
		t.Errorf("empty: %q", got)
	}
	run("scan", "192.168.1.0/24")
	got := run("assets")
	for _, want := range []string{"ADDRESS", "192.168.1.1", "router.lan", "Example", "22, 23, 53, 80, 443", "1 medium", "fd00::10", "3 assets."} {
		if !strings.Contains(got, want) {
			t.Errorf("list misses %q:\n%s", want, got)
		}
	}
	got = run("assets", "192.168.1.1")
	for _, want := range []string{"192.168.1.1", "AA:BB:CC:DD:EE:FF Example", "Open ports (scan 1", "23/tcp", "nuqs show 1", "Seen in 1 scan:"} {
		if !strings.Contains(got, want) {
			t.Errorf("one asset misses %q:\n%s", want, got)
		}
	}
	var list []assetJSON
	if err := json.Unmarshal([]byte(run("assets", "--json")), &list); err != nil || len(list) == 0 || list[0].Address != "192.168.1.1" || list[0].PortScan != 1 {
		t.Errorf("json: %v %+v", err, list)
	}
	if code := app.Run(context.Background(), []string{"assets", "10.9.9.9"}); code != ExitError || !strings.Contains(errOut.String(), "no saved scan has seen 10.9.9.9") {
		t.Errorf("unknown asset: %d %q", code, errOut.String())
	}
	if code := app.Run(context.Background(), []string{"assets", "a", "b"}); code != ExitUsage {
		t.Errorf("two addresses: %d", code)
	}
}
