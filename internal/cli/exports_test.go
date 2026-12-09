// Tests saved-report exports and format validation at the CLI boundary.
package cli

import (
	"context"
	"strings"
	"testing"
)

func TestShowExports(t *testing.T) {
	a, out, stderr := newApp(t, &fakeRunner{})
	ctx := context.Background()
	if code := a.Run(ctx, []string{"scan", "127.0.0.1"}); code != ExitOK {
		t.Fatal(stderr.String())
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"show", "1", "--html"}, "<!doctype html>"},
		{[]string{"show", "--csv", "1"}, "check_id"},
	} {
		out.Reset()
		stderr.Reset()
		if code := a.Run(ctx, tc.args); code != ExitOK || !strings.Contains(out.String(), tc.want) || stderr.Len() != 0 {
			t.Fatalf("%v: output=%s stderr=%s", tc.args, out, stderr)
		}
	}
	for _, args := range [][]string{{"show", "1", "--html", "--json"}, {"show", "--csv", "--html", "1"}, {"show", "--csv", "--finding", "telnet-open", "1"}} {
		out.Reset()
		if code := a.Run(ctx, args); code != ExitUsage || out.Len() != 0 {
			t.Fatalf("accepted %v: %d", args, code)
		}
	}
}
