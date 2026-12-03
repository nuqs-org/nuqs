// Tests logging in, running commands and checking host key signatures.

package sshprobe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func TestLoginAndRun(t *testing.T) {
	big := strings.Repeat("libfoo\t1.2-3\n", 200000) // 2.6 MB, needs window updates
	f := (&fakeSSH{password: "s3cret", outputs: map[string]string{"uname": "Linux\n", "big": big}}).start(t)
	var trusted HostKey
	s, err := Login(ctx(t), f.addr, "alice", "s3cret", func(k HostKey) error { trusted = k; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if trusted.Type != "ssh-ed25519" || !strings.HasPrefix(trusted.Fingerprint(), "SHA256:") || s.HostKey.Fingerprint() != trusted.Fingerprint() {
		t.Errorf("host key = %+v", trusted)
	}
	if got := <-f.gotUser; got != "alice|ssh-connection|password" {
		t.Errorf("login request = %q", got)
	}
	out, err := s.Run("uname")
	if err != nil || string(out) != "Linux\n" {
		t.Fatalf("Run = %q, %v", out, err)
	}
	out, err = s.Run("big")
	if err != nil || len(out) != len(big) {
		t.Fatalf("big Run = %d bytes, %v", len(out), err)
	}
	if _, err := s.Run("nope"); err == nil {
		t.Error("a refused command should fail")
	}
}

func TestLoginKeyboardInteractive(t *testing.T) {
	f := (&fakeSSH{password: "pw", kbdOnly: true, outputs: map[string]string{"id": "uid=0\n"}}).start(t)
	s, err := Login(ctx(t), f.addr, "bob", "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if out, err := s.Run("id"); err != nil || string(out) != "uid=0\n" {
		t.Fatalf("Run = %q, %v", out, err)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	for _, kbd := range []bool{false, true} {
		f := (&fakeSSH{password: "right", kbdOnly: kbd}).start(t)
		_, err := Login(ctx(t), f.addr, "bob", "wrong", nil)
		if !errors.Is(err, ErrLoginFailed) {
			t.Errorf("kbd=%v: err = %v, want ErrLoginFailed", kbd, err)
		}
	}
}

func TestLoginChecksHostKey(t *testing.T) {
	f := (&fakeSSH{password: "pw", badSig: true}).start(t)
	if _, err := Login(ctx(t), f.addr, "bob", "pw", nil); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("bad signature: err = %v", err)
	}
	select {
	case got := <-f.gotUser:
		t.Errorf("sent a login after a bad signature: %q", got)
	default:
	}

	f = (&fakeSSH{password: "pw"}).start(t)
	stop := errors.New("not this key")
	if _, err := Login(ctx(t), f.addr, "bob", "pw", func(HostKey) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("untrusted key: err = %v", err)
	}
	select {
	case got := <-f.gotUser:
		t.Errorf("sent a login to an untrusted key: %q", got)
	default:
	}
}

func TestVerifyHostKeyTypes(t *testing.T) {
	h := sha256.Sum256([]byte("exchange hash"))
	sig := func(alg string, b []byte) []byte { return newMsg(0).str(alg).blob(b).bytes()[1:] }

	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	point, _ := ec.PublicKey.Bytes()
	ecKey := newMsg(0).str("ecdsa-sha2-nistp384").str("nistp384").blob(point).bytes()[1:]
	digest := sha512.Sum384(h[:])
	r, s, _ := ecdsa.Sign(rand.Reader, ec, digest[:])
	ecSig := sig("ecdsa-sha2-nistp384", newMsg(0).mpint(r.Bytes()).mpint(s.Bytes()).bytes()[1:])
	if _, err := verifyHostKey(ecKey, ecSig, h[:]); err != nil {
		t.Errorf("ecdsa: %v", err)
	}
	if _, err := verifyHostKey(ecKey, ecSig, []byte("other")); err == nil {
		t.Error("ecdsa: wrong hash passed")
	}

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaKey := newMsg(0).str("ssh-rsa").mpint(big.NewInt(int64(rk.E)).Bytes()).mpint(rk.N.Bytes()).bytes()[1:]
	d := sha512.Sum512(h[:])
	rs, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA512, d[:])
	if _, err := verifyHostKey(rsaKey, sig("rsa-sha2-512", rs), h[:]); err != nil {
		t.Errorf("rsa: %v", err)
	}
	if _, err := verifyHostKey(rsaKey, sig("rsa-sha2-256", rs), h[:]); err == nil {
		t.Error("rsa: wrong algorithm passed")
	}

	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	edKey := newMsg(0).str("ssh-ed25519").blob(ed.Public().(ed25519.PublicKey)).bytes()[1:]
	if _, err := verifyHostKey(edKey, sig("ssh-rsa", ed25519.Sign(ed, h[:])), h[:]); err == nil {
		t.Error("ed25519: wrong signature type passed")
	}

	dss := newMsg(0).str("ssh-dss").bytes()[1:]
	if _, err := verifyHostKey(dss, sig("ssh-dss", nil), h[:]); err == nil || !strings.Contains(err.Error(), "won't send") {
		t.Errorf("dss: %v", err)
	}
}
