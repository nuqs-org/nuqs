// Logged in scans: after Nmap, log in to each host's SSH server and read
// what's installed, so distro advisories can be matched to real packages.

package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/hostinfo"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/sshprobe"
)

// loginCheck is the check ID for logging in: its finding says what we read,
// its errors say why we couldn't.
const loginCheck = "ssh-login"

// loginTimeout is how long logging in to one host and reading its packages may take.
var loginTimeout = 2 * time.Minute

// collect logs in to one host. Tests replace Service.Collect.
func (s *Service) collect(ctx context.Context, addr string, c hostinfo.Creds) (*hostinfo.Info, error) {
	if s.Collect != nil {
		return s.Collect(ctx, addr, c)
	}
	var known *hostinfo.KnownHosts
	if s.DataDir != "" {
		known = hostinfo.NewKnownHosts(s.DataDir)
	}
	return hostinfo.Collect(ctx, addr, c, known)
}

// logIn logs in to every host with an SSH server and fills in its OS and
// packages. Hosts we can't log in to get an error saying why, they're still
// in the report with everything Nmap found.
func (s *Service) logIn(ctx context.Context, rep *engine.Report, c hostinfo.Creds) {
	for i := range rep.Hosts {
		if ctx.Err() != nil {
			return
		}
		h := &rep.Hosts[i]
		port := sshPort(*h)
		if port == 0 {
			rep.Errors = append(rep.Errors, engine.CheckError{CheckID: loginCheck, Host: h.Address,
				Error: "no SSH server found on the scanned ports, so we couldn't log in"})
			continue
		}
		hctx, cancel := context.WithTimeout(ctx, loginTimeout)
		info, err := s.collect(hctx, hostinfo.Addr(h.Address, port), c)
		cancel()
		if err != nil {
			rep.Errors = append(rep.Errors, engine.CheckError{CheckID: loginCheck, Host: h.Address, Port: port, Error: loginError(err, c.User)})
			continue
		}
		h.OS, h.Packages = info.OS, info.Packages
		evidence := fmt.Sprintf("Logged in as %s and read %d installed packages on %s. Host key %s.", c.User, len(info.Packages), info.OS.Name, info.HostKey)
		if _, ok := advisory.FeedForOS(info.OS.ID); !ok {
			evidence += " Nuqs has no package advisories for this OS yet, so only network findings apply."
		}
		rep.Findings = append(rep.Findings, model.Finding{
			ID:         model.FindingID(h.Address, loginCheck, port, "tcp"),
			CheckID:    loginCheck,
			Title:      "Logged in over SSH",
			Severity:   model.Info,
			Confidence: model.Confirmed,
			Host:       h.Address,
			Port:       port,
			Protocol:   "tcp",
			Evidence:   evidence,
			Fix:        "Nothing to fix, this says the logged in scan worked.",
		})
	}
}

// sshPort is the first port Nmap saw SSH on, or 0.
func sshPort(h model.Host) int {
	for _, svc := range h.Services {
		if svc.Name == "ssh" && svc.Protocol == "tcp" {
			return svc.Port
		}
	}
	return 0
}

// loginError says in plain words why a login failed. It never includes the
// password.
func loginError(err error, user string) string {
	var ne net.Error
	switch {
	case errors.Is(err, sshprobe.ErrLoginFailed):
		return fmt.Sprintf("couldn't log in as %s, the server didn't accept the username and password", user)
	case errors.Is(err, hostinfo.ErrHostKeyChanged):
		return err.Error()
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return "logging in took too long"
	}
	return "couldn't log in: " + strings.TrimSpace(err.Error())
}
