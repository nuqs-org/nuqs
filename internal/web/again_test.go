// Tests "Scan again": the button, the form filled in from a scan, and that
// what the button sends is a scan the API takes.

package web

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/tools"
)

func TestScanAgain(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	first, err := h.Scans.Start(tools.NewScan{Name: "Lab box", Description: "the lab", Kind: "custom",
		Settings: tools.ScanRequest{Target: "127.0.0.1", Ports: "21,23", Discovery: "tcp", Timeout: "45s", Workers: 7}})
	if err != nil {
		t.Fatal(err)
	}
	first = waitDone(t, h, first.ID)

	_, body := get(t, h, "/scans/"+first.ID)
	m := regexp.MustCompile(`id="scanAgain" data-again="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no Scan again button:\n%s", body)
	}
	// The API decodes with DisallowUnknownFields, so the JSON must be a NewScan exactly.
	var in tools.NewScan
	dec := json.NewDecoder(bytes.NewReader([]byte(html.UnescapeString(m[1]))))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		t.Fatal(err)
	}
	if in.Name != "Lab box" || in.Kind != "custom" || in.Settings.Ports != "21,23" || in.Settings.Discovery != "tcp" || in.Settings.Workers != 7 {
		t.Errorf("again = %+v", in)
	}
	second := waitDone(t, h, mustStart(t, h, in).ID)
	if second.ID == first.ID || second.Name != "Lab box" || second.Report == nil {
		t.Errorf("second scan = %+v", second)
	}

	// The form filled in from it.
	_, body = get(t, h, "/scans/new/custom?again="+first.ID)
	mustContain(t, "filled in form", body, `The same settings as "Lab box"`, `id="name" maxlength="100" value="Lab box"`,
		`>the lab</textarea>`, `value="127.0.0.1"`, `value="custom" selected`, `id="ports" value="21,23"`,
		`value="tcp" selected`, `id="timeout" value="45s"`, `value="7" required`, `data-open="basic"`)
	_, body = get(t, h, "/scans/new/custom?again=nope")
	if strings.Contains(body, "The same settings") {
		t.Error("an unknown scan fills nothing in")
	}
}

func TestScanAgainLoggedIn(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	h.Service.Collect = nil
	s, err := h.Scans.Start(tools.NewScan{Kind: "full", Settings: tools.ScanRequest{Target: "127.0.0.1", SSHUser: "lab", SSHPassword: "lab"}})
	if err != nil {
		t.Fatal(err)
	}
	s = waitDone(t, h, s.ID)
	_, body := get(t, h, "/scans/"+s.ID)
	if strings.Contains(body, `id="scanAgain"`) || !strings.Contains(body, `href="/scans/new/full?again=`+s.ID+`"`) {
		t.Error("a logged in scan opens the form, the password has to be typed again")
	}
	_, body = get(t, h, "/scans/new/full?again="+s.ID)
	mustContain(t, "logged in form", body, `id="sshUser" maxlength="100" value="lab"`, `data-open="credentials"`, "Enter the SSH password again")
	if !strings.Contains(body, `<input id="sshPassword" type="password" autocomplete="new-password">`) {
		t.Error("the password box must be empty")
	}
}

func mustStart(t *testing.T, h *Handler, in tools.NewScan) tools.Scan {
	t.Helper()
	s, err := h.Scans.Start(in)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// waitDone waits for a scan to finish and returns it.
func waitDone(t *testing.T, h *Handler, id string) tools.Scan {
	t.Helper()
	for range 500 {
		if s, _ := h.Scans.Get(id); s.Status != tools.ScanRunning {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan never finished")
	return tools.Scan{}
}
