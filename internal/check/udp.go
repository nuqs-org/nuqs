// A UDP request and its replies, for checks that talk UDP.

package check

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"time"
)

// maxUDP is the most one UDP reply can hold.
const maxUDP = 65535

// ExchangeUDP sends req to t and collects the replies that come back until
// none has come for wait, or ctx ends. UDP has no "no", so a service that
// ignores the request gives no replies and no error. Only failing to send
// is an error.
func ExchangeUDP(ctx context.Context, t Target, req []byte, wait time.Duration) ([][]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", t.Address())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	var replies [][]byte
	buf := make([]byte, maxUDP)
	for {
		deadline := time.Now().Add(wait)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			// A timeout means it's done talking. "Connection refused" is
			// the ICMP port unreachable a closed port sends, same thing.
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, os.ErrDeadlineExceeded) || isRefused(err) || ctx.Err() != nil {
				return replies, nil
			}
			return replies, err
		}
		replies = append(replies, append([]byte(nil), buf[:n]...))
	}
}

func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
