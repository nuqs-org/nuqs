// Package snmpdefaultcommunity checks if an SNMP agent still takes the
// default community strings "public" or "private".
//
// A community string is SNMP's password. It sends one read-only SNMPv2c GET
// for the device description (sysDescr) with each default. An agent that
// answers lets anyone read the device's details, and with "private" often
// change its settings. Nothing is changed, it only reads.
package snmpdefaultcommunity

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// communities are the defaults most devices ship with.
var communities = []string{"public", "private"}

// sysDescr is 1.3.6.1.2.1.1.1.0, the device description, BER encoded.
var sysDescr = []byte{0x2b, 6, 1, 2, 1, 1, 1, 0}

// wait is how long we wait for each answer. A wrong community gets no
// answer at all, so this is also how long a "no" takes.
var wait = 2 * time.Second

// Check reports SNMP agents that take a default community string.
type Check struct{}

// Info describes the check.
func (Check) Info() check.Info {
	return check.Info{
		ID:          "snmp-default-community",
		Title:       "SNMP takes a default community string",
		Description: "This device answers SNMP with a default community string, which is SNMP's password, like \"public\".\nAnyone who can reach it can read the device's name, software, interfaces and often its network setup. With \"private\" they can often change settings too.",
		Severity:    model.High,
		Fix:         "Change the SNMP community strings to long random ones, or better switch to SNMPv3 with a username and password. Turn SNMP off if nothing uses it, and only let your monitoring server reach UDP port 161.",
		Ports:       []int{161},
		Services:    []string{"snmp"},
		UDP:         true,
		References: []check.Reference{
			{Title: "CISA: Reducing the Risk of SNMP Abuse", URL: "https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse"},
			{Title: "CVE-1999-0517: SNMP default community string", URL: "https://www.cve.org/CVERecord?id=CVE-1999-0517"},
			{Title: "CWE-1392: Use of Default Credentials", URL: "https://cwe.mitre.org/data/definitions/1392.html"},
		},
	}
}

// Run tries each default community and reports the ones that got an answer.
func (Check) Run(ctx context.Context, t check.Target) (*check.Result, error) {
	var took []string
	var descr string
	for _, c := range communities {
		var idb [4]byte
		_, _ = rand.Read(idb[:])
		id := int32(binary.BigEndian.Uint32(idb[:]) & 0x7fffffff)
		replies, err := check.ExchangeUDP(ctx, t, getRequest(c, id), wait)
		if err != nil {
			return nil, err
		}
		for _, r := range replies {
			if d, err := parseResponse(r, c, id); err == nil {
				took = append(took, c)
				if descr == "" {
					descr = d
				}
				break
			}
		}
	}
	if len(took) == 0 {
		return nil, nil
	}
	ev := fmt.Sprintf("SNMP answered with the community %s", quoteList(took))
	if descr != "" {
		ev += fmt.Sprintf(", device description: %q", shorten(descr, 120))
	}
	return &check.Result{Evidence: ev}, nil
}

// getRequest is an SNMPv2c GET for sysDescr.0.
func getRequest(community string, id int32) []byte {
	varbind := tlv(0x30, append(tlv(0x06, sysDescr), 0x05, 0x00)) // the OID, then NULL
	pdu := tlv(0xa0, concat(integer(id), integer(0), integer(0), tlv(0x30, varbind)))
	return tlv(0x30, concat(integer(1), tlv(0x04, []byte(community)), pdu)) // version 1 is SNMPv2c
}

// parseResponse reads a GetResponse to our request and returns the value,
// when it's text.
func parseResponse(b []byte, community string, id int32) (string, error) {
	msg, rest, err := read(b, 0x30)
	if err != nil || len(rest) != 0 {
		return "", errors.New("not an SNMP message")
	}
	if _, msg, err = read(msg, 0x02); err != nil { // version
		return "", err
	}
	comm, msg, err := read(msg, 0x04)
	if err != nil || string(comm) != community {
		return "", errors.New("not for our community")
	}
	pdu, _, err := read(msg, 0xa2)
	if err != nil {
		return "", errors.New("not a GetResponse")
	}
	rid, pdu, err := read(pdu, 0x02)
	if err != nil || toInt(rid) != int64(id) {
		return "", errors.New("not our request")
	}
	status, pdu, err := read(pdu, 0x02)
	if err != nil || toInt(status) != 0 {
		return "", errors.New("the agent said no")
	}
	if _, pdu, err = read(pdu, 0x02); err != nil { // error index
		return "", err
	}
	list, _, err := read(pdu, 0x30)
	if err != nil {
		return "", err
	}
	vb, _, err := read(list, 0x30)
	if err != nil {
		return "", err
	}
	if _, vb, err = read(vb, 0x06); err != nil {
		return "", err
	}
	if len(vb) >= 2 && vb[0] == 0x04 {
		if v, _, err := read(vb, 0x04); err == nil {
			return strings.TrimSpace(string(v)), nil
		}
	}
	return "", nil // an answer without text still means it took the community
}

// read takes one BER element of the given tag off the front of b.
func read(b []byte, tag byte) (value, rest []byte, err error) {
	if len(b) < 2 || b[0] != tag {
		return nil, nil, fmt.Errorf("want tag %#x", tag)
	}
	n, i := int(b[1]), 2
	if n&0x80 != 0 { // long form length
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return nil, nil, errors.New("bad length")
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		i += k
	}
	if len(b)-i < n {
		return nil, nil, errors.New("too short")
	}
	return b[i : i+n], b[i+n:], nil
}

func toInt(b []byte) int64 {
	if len(b) == 0 || len(b) > 8 {
		return -1
	}
	v := int64(int8(b[0])) // sign of the first byte
	for _, c := range b[1:] {
		v = v<<8 | int64(c)
	}
	return v
}

func tlv(tag byte, v []byte) []byte {
	var out []byte
	if len(v) < 0x80 {
		out = []byte{tag, byte(len(v))}
	} else {
		out = []byte{tag, 0x82, byte(len(v) >> 8), byte(len(v))}
	}
	return append(out, v...)
}

func integer(v int32) []byte {
	b := []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	for len(b) > 1 && (b[0] == 0 && b[1]&0x80 == 0 || b[0] == 0xff && b[1]&0x80 != 0) {
		b = b[1:]
	}
	return tlv(0x02, b)
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func quoteList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = "\"" + s + "\""
	}
	return strings.Join(q, " and ")
}

func shorten(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
