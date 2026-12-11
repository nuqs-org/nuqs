// Package dnsopenresolver checks if a DNS server looks up any name for anyone.
//
// It sends one recursive query for example.com, like any client would. A
// server that only answers for its own names refuses it or says recursion
// isn't available. An open resolver looks it up, and anyone can use it to
// flood someone else with big DNS answers (DNS amplification).
package dnsopenresolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// The name we ask for. It's reserved for examples, so looking it up is harmless.
const qname = "example.com"

// wait is how long we wait for the answer.
var wait = 3 * time.Second

// Check reports DNS servers that answer recursive queries for anyone.
type Check struct{}

// Info describes the check.
func (Check) Info() check.Info {
	return check.Info{
		ID:          "dns-open-resolver",
		Title:       "DNS server looks up any name for anyone",
		Description: "This DNS server answers recursive queries, so anyone who can reach it can use it to look up names.\nOn the internet, open resolvers are used to flood other people with large DNS answers they never asked for (DNS amplification). A resolver for your own network is fine as long as only your network can reach it.",
		Severity:    model.Medium,
		Fix:         "Only answer recursive queries from your own networks. In BIND set allow-recursion to your networks, in dnsmasq don't listen on the internet side, and block UDP and TCP port 53 from the internet on the firewall.",
		Ports:       []int{53},
		Services:    []string{"domain", "dns"},
		UDP:         true,
		References: []check.Reference{
			{Title: "CISA Alert: DNS Amplification Attacks", URL: "https://www.cisa.gov/news-events/alerts/2013/03/29/dns-amplification-attacks"},
			{Title: "RFC 5358: Preventing Use of Recursive Nameservers in Reflector Attacks", URL: "https://www.rfc-editor.org/rfc/rfc5358"},
		},
	}
}

// Run sends one recursive query and reports a finding if it gets looked up.
func (Check) Run(ctx context.Context, t check.Target) (*check.Result, error) {
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	replies, err := check.ExchangeUDP(ctx, t, query(id), wait)
	if err != nil {
		return nil, err
	}
	for _, r := range replies {
		res, err := judge(r, id, t.Host)
		if err != nil {
			continue // not an answer to our query, maybe someone else's packet
		}
		return res, nil
	}
	return nil, nil // no answer, nothing to say
}

// query is a standard DNS query for qname, type A, with recursion desired.
func query(id uint16) []byte {
	b := make([]byte, 12, 32)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // one question
	for _, label := range []string{"example", "com"} {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, 0, 1, 0, 1) // end of name, type A, class IN
}

// judge reads the answer's header. Recursion available and no refusal
// means it did, or tried to do, the lookup for us.
func judge(r []byte, id uint16, host string) (*check.Result, error) {
	if len(r) < 12 || binary.BigEndian.Uint16(r[0:]) != id {
		return nil, errors.New("not our answer")
	}
	flags := binary.BigEndian.Uint16(r[2:])
	if flags&0x8000 == 0 {
		return nil, errors.New("not an answer")
	}
	ra := flags&0x0080 != 0
	rcode := flags & 0x000f
	answers := binary.BigEndian.Uint16(r[6:])
	const noError, servFail, refused = 0, 2, 5
	switch {
	case !ra || rcode == refused:
		return nil, nil // recursion off or refused: not open
	case rcode == noError && answers > 0:
		res := &check.Result{Evidence: fmt.Sprintf("asked for %s with recursion, and it looked it up: %d %s, recursion available", qname, answers, plural(answers))}
		return private(res, host), nil
	case rcode == noError || rcode == servFail:
		// It tried, maybe it can't reach the internet right now.
		res := &check.Result{Evidence: fmt.Sprintf("asked for %s with recursion, it says recursion is available and tried the lookup (%s)", qname, rcodeName(rcode)), Confidence: model.Inferred}
		return private(res, host), nil
	}
	return nil, nil
}

// private notes that a resolver on a private address is only a problem when
// the internet can reach it, like the one in most home routers.
func private(res *check.Result, host string) *check.Result {
	if a, err := netip.ParseAddr(host); err == nil && (a.IsPrivate() || a.IsLoopback()) {
		res.Evidence += ". This is a private address, so it's only a problem if the internet can reach it, a router's resolver for its own network is normal"
		res.Confidence = model.Inferred
	}
	return res
}

func rcodeName(c uint16) string {
	if c == 2 {
		return "SERVFAIL"
	}
	return "NOERROR, no answers"
}

func plural(n uint16) string {
	if n == 1 {
		return "answer"
	}
	return "answers"
}
