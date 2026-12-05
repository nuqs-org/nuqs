// Package ntpmonlist checks if an NTP server answers the "monlist" command.
//
// monlist asks ntpd for the last 600 clients it talked to. The request is
// 8 bytes and the answer can be 100 packets, so anyone can use the server to
// flood someone else (NTP amplification, CVE-2013-5211). It sends one monlist
// request and counts what comes back. The clients in the answer aren't kept.
package ntpmonlist

import (
	"context"
	"fmt"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// wait is how long we wait for more answer packets.
var wait = 2 * time.Second

// monlist builds the request: NTP mode 7 (private), version 2, for one ntpd
// implementation, request code 42 (MON_GETLIST_1), no data.
func monlist(impl byte) []byte { return []byte{0x17, 0x00, impl, 0x2a, 0, 0, 0, 0} }

// implementations are tried in order, newer ntpd answers to 3, old to 2.
var implementations = []byte{3, 2}

// Check reports NTP servers that answer monlist.
type Check struct{}

// Info describes the check.
func (Check) Info() check.Info {
	return check.Info{
		ID:          "ntp-monlist",
		Title:       "NTP server answers monlist",
		Description: "This NTP server answers the monlist command, which lists its recent clients in a reply far bigger than the request.\nAnyone can send it a small request with someone else's address and the server floods them (NTP amplification). It also tells anyone which machines use this server.",
		Severity:    model.Medium,
		Fix:         "Upgrade ntpd to 4.2.7p26 or later, where monlist is gone. On older versions add \"disable monitor\" to ntp.conf, or \"restrict default noquery\", and restart ntpd.",
		Ports:       []int{123},
		Services:    []string{"ntp"},
		UDP:         true,
		References: []check.Reference{
			{Title: "CVE-2013-5211: ntpd monlist amplification", URL: "https://www.cve.org/CVERecord?id=CVE-2013-5211"},
			{Title: "CISA Alert: NTP Amplification Attacks Using CVE-2013-5211", URL: "https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211"},
		},
	}
}

// Run sends monlist and reports a finding when the server answers it.
func (Check) Run(ctx context.Context, t check.Target) (*check.Result, error) {
	for _, impl := range implementations {
		req := monlist(impl)
		replies, err := check.ExchangeUDP(ctx, t, req, wait)
		if err != nil {
			return nil, err
		}
		packets, bytes, clients := 0, 0, 0
		for _, r := range replies {
			n, ok := parse(r)
			if !ok {
				continue
			}
			packets++
			bytes += len(r)
			clients += n
		}
		if packets == 0 {
			continue
		}
		ev := fmt.Sprintf("sent a monlist request of %d bytes and got %d %s back, %d bytes (%dx bigger), listing %d recent %s",
			len(req), packets, plural(packets, "packet", "packets"), bytes, bytes/len(req), clients, plural(clients, "client", "clients"))
		return &check.Result{Evidence: ev}, nil
	}
	return nil, nil
}

// parse reads one answer packet: it must be a mode 7 response to monlist
// with no error. It returns how many clients the packet lists.
func parse(r []byte) (int, bool) {
	if len(r) < 8 || r[0]&0x80 == 0 || r[0]&0x07 != 7 || r[3]&0x7f != 0x2a {
		return 0, false
	}
	if r[4]>>4 != 0 { // ntpd said no, like "no data" when monitoring is off
		return 0, false
	}
	return int(r[4]&0x0f)<<8 | int(r[5]), true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
