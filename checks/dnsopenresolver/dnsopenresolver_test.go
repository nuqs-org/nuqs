// Tests the DNS open resolver check against fake DNS servers.

package dnsopenresolver

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// fakeDNS answers every query with flags and an answer count, or nothing when answer is false.
func fakeDNS(t *testing.T, answer bool, flags, answers uint16) check.Target {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if !answer || n < 12 {
				continue
			}
			r := append([]byte(nil), buf[:n]...)
			binary.BigEndian.PutUint16(r[2:], 0x8000|flags)
			binary.BigEndian.PutUint16(r[6:], answers)
			_, _ = pc.WriteTo(r, from)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return check.Target{Host: "127.0.0.1", Service: model.Service{Port: port, Protocol: "udp", Name: "domain"}}
}

func TestRun(t *testing.T) {
	wait = 300 * time.Millisecond
	const ra, rd = 0x0080, 0x0100
	cases := []struct {
		name    string
		answer  bool
		flags   uint16
		answers uint16
		want    string // part of the evidence, "" for no finding
		conf    model.Confidence
	}{
		{"looks it up", true, rd | ra, 1, "looked it up: 1 answer", model.Inferred},
		{"tries, no internet", true, rd | ra | 2, 0, "tried the lookup (SERVFAIL)", model.Inferred},
		{"refuses", true, rd | ra | 5, 0, "", ""},
		{"recursion off", true, rd, 0, "", ""},
		{"no reply", false, 0, 0, "", ""},
	}
	for _, c := range cases {
		res, err := Check{}.Run(context.Background(), fakeDNS(t, c.answer, c.flags, c.answers))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		switch {
		case c.want == "" && res != nil:
			t.Errorf("%s: unexpected finding %+v", c.name, res)
		case c.want != "" && (res == nil || !strings.Contains(res.Evidence, c.want) || res.Confidence != c.conf):
			t.Errorf("%s: got %+v, want %q", c.name, res, c.want)
		}
	}
}

func TestJudge(t *testing.T) {
	answer := func(id, flags, n uint16) []byte {
		r := make([]byte, 12)
		binary.BigEndian.PutUint16(r[0:], id)
		binary.BigEndian.PutUint16(r[2:], 0x8000|flags)
		binary.BigEndian.PutUint16(r[6:], n)
		return r
	}
	// A public address that looks it up is a confirmed finding.
	res, err := judge(answer(7, 0x0180, 2), 7, "203.0.113.5")
	if err != nil || res == nil || res.Confidence != "" || !strings.Contains(res.Evidence, "2 answers") || strings.Contains(res.Evidence, "private") {
		t.Errorf("public: %+v %v", res, err)
	}
	// A private one says why it may be fine.
	if res, _ := judge(answer(7, 0x0180, 1), 7, "192.168.1.1"); res == nil || !strings.Contains(res.Evidence, "private address") {
		t.Errorf("private: %+v", res)
	}
	if _, err := judge(answer(8, 0x0180, 1), 7, "x"); err == nil {
		t.Error("a different ID isn't our answer")
	}
	if _, err := judge([]byte{0, 7, 1}, 7, "x"); err == nil {
		t.Error("too short")
	}
	q := answer(7, 0x0180, 1)
	binary.BigEndian.PutUint16(q[2:], 0x0100) // a query, not an answer
	if _, err := judge(q, 7, "x"); err == nil {
		t.Error("a query isn't an answer")
	}
}

func TestQuery(t *testing.T) {
	q := query(0xabcd)
	want := "\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
	if string(q) != want {
		t.Errorf("query = %q", q)
	}
}

func TestInfo(t *testing.T) {
	in := Check{}.Info()
	if !in.UDP || !check.Applies(in, model.Service{Port: 53, Protocol: "udp"}) || check.Applies(in, model.Service{Port: 53, Protocol: "tcp", Name: "domain"}) {
		t.Error("runs on UDP DNS only")
	}
}

func TestClosedPort(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	wait = 300 * time.Millisecond
	res, err := Check{}.Run(context.Background(), check.Target{Host: "127.0.0.1", Service: model.Service{Port: port, Protocol: "udp"}})
	if res != nil || err != nil {
		t.Errorf("closed port: %+v %v", res, err)
	}
}
