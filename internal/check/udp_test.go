// Tests sending a UDP request and collecting the replies.

package check

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

func TestExchangeUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 64)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		for _, r := range []string{"one", "two", string(buf[:n])} {
			_, _ = pc.WriteTo([]byte(r), from)
		}
	}()
	tg := Target{Host: "127.0.0.1", Service: model.Service{Port: pc.LocalAddr().(*net.UDPAddr).Port}}
	replies, err := ExchangeUDP(context.Background(), tg, []byte("ping"), 200*time.Millisecond)
	if err != nil || len(replies) != 3 || string(replies[2]) != "ping" {
		t.Fatalf("replies %q, %v", replies, err)
	}

	// Nobody there: no replies, no error, and it doesn't wait past ctx.
	pc2, _ := net.ListenPacket("udp", "127.0.0.1:0")
	silent := Target{Host: "127.0.0.1", Service: model.Service{Port: pc2.LocalAddr().(*net.UDPAddr).Port}}
	defer pc2.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	replies, err = ExchangeUDP(ctx, silent, []byte("ping"), 5*time.Second)
	if err != nil || len(replies) != 0 || time.Since(start) > 2*time.Second {
		t.Errorf("silent: %q %v after %v", replies, err, time.Since(start))
	}
	if _, err := ExchangeUDP(context.Background(), Target{Host: "not a host name!", Service: model.Service{Port: 1}}, nil, time.Millisecond); err == nil {
		t.Error("a bad address should fail to send")
	}
}
