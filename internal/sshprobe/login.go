// Logs in with a username and password and runs commands, for logged in scans.

package sshprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// More message numbers, for logging in and running commands (RFC 4252, 4254).
const (
	msgUserauthInfoRequest  = 60 // keyboard-interactive questions, or "change your password"
	msgUserauthInfoResponse = 61
	msgGlobalRequest        = 80
	msgRequestFailure       = 82
	msgChannelOpen          = 90
	msgChannelOpenConfirm   = 91
	msgChannelOpenFailure   = 92
	msgChannelWindowAdjust  = 93
	msgChannelData          = 94
	msgChannelExtendedData  = 95
	msgChannelEOF           = 96
	msgChannelClose         = 97
	msgChannelRequest       = 98
	msgChannelSuccess       = 99
	msgChannelFailure       = 100
)

const (
	// loginRead caps everything we read in one logged in session. A package
	// list is usually under 200 KB, so this is plenty.
	loginRead = 64 << 20
	// maxOutput caps what one command may print.
	maxOutput = 32 << 20
	// window is how much a command may send before we say "send more".
	window = 1 << 21
)

// ErrLoginFailed means the server didn't accept the username and password.
var ErrLoginFailed = errors.New("the server didn't accept that username and password")

// Session is a logged in SSH connection. Close it when done.
type Session struct {
	c       *conn
	HostKey HostKey
	next    uint32 // our next channel number
}

// Login connects, checks the server's host key signature, asks trust whether
// that key is the right one for addr, and only then logs in as user with the
// password. Servers that only offer keyboard-interactive ("type your
// password") work too. trust may refuse a key it hasn't seen or one that
// changed, then Login stops without sending anything.
func Login(ctx context.Context, addr, user, password string, trust func(HostKey) error) (*Session, error) {
	c, err := dialLimit(ctx, addr, loginRead)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.close()
		}
	}()
	if err := c.hello(); err != nil {
		return nil, err
	}
	if err := c.keyExchange(); err != nil {
		return nil, fmt.Errorf("key exchange: %w", err)
	}
	key, err := verifyHostKey(c.hostKey, c.hostSig, c.sessionID)
	if err != nil {
		return nil, err
	}
	if trust != nil {
		if err := trust(key); err != nil {
			return nil, err
		}
	}
	if err := c.login(user, password); err != nil {
		return nil, err
	}
	ok = true
	return &Session{c: c, HostKey: key}, nil
}

// login asks for the login service and tries "password", then
// "keyboard-interactive" if the server offers it.
func (c *conn) login(user, password string) error {
	if err := c.writePacket(newMsg(msgServiceRequest).str("ssh-userauth").bytes()); err != nil {
		return err
	}
	if _, err := c.expect(msgServiceAccept); err != nil {
		return fmt.Errorf("asking for the login service: %w", err)
	}
	req := newMsg(msgUserauthRequest).str(user).str("ssh-connection").str("password").bool(false).str(password)
	if err := c.writePacket(req.bytes()); err != nil {
		return err
	}
	methods, err := c.authReply(password)
	if err != nil || methods == nil {
		return err
	}
	if !slices.Contains(methods, "keyboard-interactive") {
		return ErrLoginFailed
	}
	req = newMsg(msgUserauthRequest).str(user).str("ssh-connection").str("keyboard-interactive").str("").str("")
	if err := c.writePacket(req.bytes()); err != nil {
		return err
	}
	methods, err = c.authReply(password)
	if err != nil {
		return err
	}
	if methods != nil {
		return ErrLoginFailed
	}
	return nil
}

// authReply reads replies to a login request. It answers keyboard-interactive
// questions with the password when they ask for one. It returns nil and no
// error when we're in, or the methods the server still accepts when we're not.
func (c *conn) authReply(password string) ([]string, error) {
	for {
		p, err := c.next()
		if err != nil {
			return nil, fmt.Errorf("reading the login reply: %w", err)
		}
		r := reader{b: p[1:]}
		switch p[0] {
		case msgUserauthBanner:
			continue
		case msgUserauthSuccess:
			return nil, nil
		case msgUserauthFailure:
			methods := r.nameList()
			if r.err != nil {
				return nil, fmt.Errorf("bad login reply: %w", r.err)
			}
			if methods == nil {
				methods = []string{} // in, but nothing left to try
			}
			return methods, nil
		case msgUserauthInfoRequest:
			// For "password" this means the password expired. For
			// keyboard-interactive it's the server's questions.
			r.string() // name
			r.string() // instruction
			r.string() // language
			n := r.uint32()
			if r.err != nil {
				return nil, errors.New("the server wants a new password before anyone can log in as this user")
			}
			if n > 20 {
				return nil, fmt.Errorf("the server asked %d login questions, that's not a password prompt", n)
			}
			reply := newMsg(msgUserauthInfoResponse).uint32(n)
			for range n {
				prompt := strings.ToLower(r.string())
				r.bool() // echo
				if strings.Contains(prompt, "password") || strings.Contains(prompt, "passcode") {
					reply.str(password)
				} else {
					reply.str("")
				}
			}
			if r.err != nil {
				return nil, fmt.Errorf("bad login question: %w", r.err)
			}
			if err := c.writePacket(reply.bytes()); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unexpected message %d after the login request", p[0])
		}
	}
}

// Run runs one command and returns what it printed. Errors printed by the
// command are dropped. A command that exits with an error isn't an error
// here, callers look at the output.
func (s *Session) Run(cmd string) ([]byte, error) {
	c := s.c
	ours := s.next
	s.next++
	open := newMsg(msgChannelOpen).str("session").uint32(ours).uint32(window).uint32(32 << 10)
	if err := c.writePacket(open.bytes()); err != nil {
		return nil, err
	}
	var theirs uint32
	for {
		p, err := c.next()
		if err != nil {
			return nil, err
		}
		if p[0] == msgGlobalRequest {
			if err := c.globalRequest(p); err != nil {
				return nil, err
			}
			continue
		}
		r := reader{b: p[1:]}
		if p[0] == msgChannelOpenFailure {
			r.uint32()
			r.uint32()
			return nil, fmt.Errorf("the server won't run commands for this user: %s", r.string())
		}
		if p[0] != msgChannelOpenConfirm {
			return nil, fmt.Errorf("unexpected message %d when starting a command", p[0])
		}
		if r.uint32() != ours {
			return nil, errors.New("the server answered for another command")
		}
		theirs = r.uint32()
		if r.err != nil {
			return nil, fmt.Errorf("bad reply when starting a command: %w", r.err)
		}
		break
	}

	exec := newMsg(msgChannelRequest).uint32(theirs).str("exec").bool(true).str(cmd)
	if err := c.writePacket(exec.bytes()); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	used := 0 // bytes received since we last opened the window
	for {
		p, err := c.next()
		if err != nil {
			return nil, err
		}
		r := reader{b: p[1:]}
		switch p[0] {
		case msgGlobalRequest:
			if err := c.globalRequest(p); err != nil {
				return nil, err
			}
			continue
		case msgChannelSuccess, msgChannelWindowAdjust, msgChannelEOF:
			continue // we only send the command, so the window to the server doesn't matter
		case msgChannelFailure:
			return nil, errors.New("the server refused to run the command")
		case msgChannelData, msgChannelExtendedData:
			r.uint32() // channel, we only have one open
			stderr := p[0] == msgChannelExtendedData
			if stderr {
				r.uint32() // data type, always stderr
			}
			data := r.blob()
			if r.err != nil {
				return nil, fmt.Errorf("bad command output: %w", r.err)
			}
			if !stderr {
				if out.Len()+len(data) > maxOutput {
					return nil, errors.New("the command printed too much")
				}
				out.Write(data)
			}
			used += len(data)
			if used >= window/2 {
				if err := c.writePacket(newMsg(msgChannelWindowAdjust).uint32(theirs).uint32(uint32(used)).bytes()); err != nil {
					return nil, err
				}
				used = 0
			}
		case msgChannelRequest:
			r.uint32()
			r.string() // "exit-status" or "exit-signal", we don't need them
			if r.bool() {
				if err := c.writePacket(newMsg(msgChannelFailure).uint32(theirs).bytes()); err != nil {
					return nil, err
				}
			}
		case msgChannelClose:
			_ = c.writePacket(newMsg(msgChannelClose).uint32(theirs).bytes())
			return out.Bytes(), nil
		default:
			return nil, fmt.Errorf("unexpected message %d while a command ran", p[0])
		}
	}
}

// globalRequest says no to requests about the whole connection, like
// OpenSSH's "here are my other host keys".
func (c *conn) globalRequest(p []byte) error {
	r := reader{b: p[1:]}
	r.string()
	if r.bool() {
		return c.writePacket([]byte{msgRequestFailure})
	}
	return nil
}

// Close says goodbye and closes the connection.
func (s *Session) Close() {
	s.c.disconnect()
	s.c.close()
}
