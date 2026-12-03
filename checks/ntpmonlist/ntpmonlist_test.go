// Tests the NTP monlist check against fake NTP servers.

package ntpmonlist

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// fakeNTP answers monlist for one implementation with packets of 6 clients
// each, or with an error code, or not at all when packets is 0.
func fakeNTP(t *testing.T, impl byte, packets int, errCode byte) check.Target {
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
			if n < 8 || buf[2] != impl || buf[3] != 0x2a {
				continue
			}
			for i := range packets {
				r := make([]byte, 8+6*72) // 6 entries of 72 bytes, like ntpd
				r[0] = 0x97               // response, version 2, mode 7
				if i < packets-1 {
					r[0] |= 0x40 // more to come
				}
				r[2], r[3] = impl, 0x2a
				r[4], r[5] = errCode<<4, 6
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return check.Target{Host: "127.0.0.1", Service: model.Service{Port: port, Protocol: "udp", Name: "ntp"}}
}

func TestRun(t *testing.T) {
	wait = 200 * time.Millisecond
	cases := []struct {
		name    string
		impl    byte
		packets int
		errCode byte
		want    string
	}{
		{"answers", 3, 3, 0, "sent a monlist request of 8 bytes and got 3 packets back, 1320 bytes (165x bigger), listing 18 recent clients"},
		{"old ntpd", 2, 1, 0, "got 1 packet back"},
		{"monitoring off", 3, 1, 5, ""},
		{"no answer", 3, 0, 0, ""},
	}
	for _, c := range cases {
		res, err := Check{}.Run(context.Background(), fakeNTP(t, c.impl, c.packets, c.errCode))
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

func TestParse(t *testing.T) {
	ok := []byte{0x97, 0, 3, 0x2a, 0x00, 2, 0, 72}
	if n, good := parse(ok); !good || n != 2 {
		t.Errorf("good packet: %d %v", n, good)
	}
	for name, p := range map[string][]byte{
		"short":     {0x97, 0, 3},
		"a request": {0x17, 0, 3, 0x2a, 0, 0, 0, 0},
		"mode 3":    {0x9b, 0, 3, 0x2a, 0, 0, 0, 0},
		"other req": {0x97, 0, 3, 0x2b, 0, 0, 0, 0},
		"error":     {0x97, 0, 3, 0x2a, 0x50, 0, 0, 0},
	} {
		if _, good := parse(p); good {
			t.Errorf("%s: accepted", name)
		}
	}
}
