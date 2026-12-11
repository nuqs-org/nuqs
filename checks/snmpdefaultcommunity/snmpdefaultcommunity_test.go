// Tests the SNMP default community check against a fake agent.

package snmpdefaultcommunity

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// fakeAgent answers GETs that use one of accept, like a real agent it
// ignores the rest. status is the error status it answers with.
func fakeAgent(t *testing.T, status int32, accept ...string) check.Target {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg, _, err := read(buf[:n], 0x30)
			if err != nil {
				continue
			}
			_, msg, _ = read(msg, 0x02)
			comm, msg, _ := read(msg, 0x04)
			pdu, _, _ := read(msg, 0xa0)
			rid, _, _ := read(pdu, 0x02)
			ok := false
			for _, a := range accept {
				ok = ok || string(comm) == a
			}
			if !ok {
				continue
			}
			value := tlv(0x04, []byte("Linux lab 6.1.0 #1 SMP x86_64"))
			varbind := tlv(0x30, append(tlv(0x06, sysDescr), value...))
			resp := tlv(0xa2, concat(tlv(0x02, rid), integer(status), integer(0), tlv(0x30, varbind)))
			_, _ = pc.WriteTo(tlv(0x30, concat(integer(1), tlv(0x04, comm), resp)), from)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return check.Target{Host: "127.0.0.1", Service: model.Service{Port: port, Protocol: "udp", Name: "snmp"}}
}

func TestRun(t *testing.T) {
	wait = 200 * time.Millisecond
	cases := []struct {
		name   string
		status int32
		accept []string
		want   string
	}{
		{"public", 0, []string{"public"}, `community "public", device description: "Linux lab 6.1.0 #1 SMP x86_64"`},
		{"both", 0, []string{"public", "private"}, `community "public" and "private"`},
		{"private only", 0, []string{"private"}, `community "private",`},
		{"changed community", 0, []string{"s3cret-community"}, ""},
		{"agent says no", 2, []string{"public"}, ""},
	}
	for _, c := range cases {
		res, err := Check{}.Run(context.Background(), fakeAgent(t, c.status, c.accept...))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		switch {
		case c.want == "" && res != nil:
			t.Errorf("%s: unexpected finding %+v", c.name, res)
		case c.want != "" && (res == nil || !strings.Contains(res.Evidence, c.want)):
			t.Errorf("%s: got %+v, want %q", c.name, res, c.want)
		}
	}
}

func TestGetRequest(t *testing.T) {
	// The same bytes snmpget -v2c -c public sends for sysDescr.0, with request ID 1.
	want := "\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"
	if got := string(getRequest("public", 1)); got != want {
		t.Errorf("getRequest = %q\nwant         %q", got, want)
	}
}

func TestParseResponseRejects(t *testing.T) {
	good := tlv(0x30, concat(integer(1), tlv(0x04, []byte("public")),
		tlv(0xa2, concat(integer(5), integer(0), integer(0), tlv(0x30, tlv(0x30, append(tlv(0x06, sysDescr), 0x05, 0x00)))))))
	if d, err := parseResponse(good, "public", 5); err != nil || d != "" {
		t.Errorf("answer without text: %q %v", d, err)
	}
	for name, b := range map[string][]byte{
		"other id":      good,
		"empty":         {},
		"wrong tag":     {0x31, 0x00},
		"bad length":    {0x30, 0x85, 1, 2, 3, 4, 5},
		"short":         {0x30, 0x10, 1},
		"trailing junk": append(append([]byte(nil), good...), 0),
	} {
		id := int32(5)
		if name == "other id" {
			id = 6
		}
		if _, err := parseResponse(b, "public", id); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseResponse(good, "private", 5); err == nil {
		t.Error("other community accepted")
	}
}

func TestBER(t *testing.T) {
	for v, want := range map[int32]string{0: "\x02\x01\x00", 127: "\x02\x01\x7f", 128: "\x02\x02\x00\x80", -1: "\x02\x01\xff", 0x7fffffff: "\x02\x04\x7f\xff\xff\xff"} {
		if got := string(integer(v)); got != want {
			t.Errorf("integer(%d) = %q", v, got)
		}
		val, _, _ := read([]byte(want), 0x02)
		if toInt(val) != int64(v) {
			t.Errorf("toInt(%q) = %d", want, toInt(val))
		}
	}
	long := tlv(0x04, make([]byte, 300))
	if v, rest, err := read(long, 0x04); err != nil || len(v) != 300 || len(rest) != 0 {
		t.Errorf("long form: %d %d %v", len(v), len(rest), err)
	}
	if toInt(nil) != -1 || shorten("abcdef", 3) != "abc..." {
		t.Error("helpers")
	}
}
