// Remembers each host's SSH key, so a logged in scan never sends a password
// to a machine pretending to be one we scanned before.

package hostinfo

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nuqs-org/nuqs/internal/sshprobe"
)

// KnownHostsFile is the file in the data folder that keeps host keys.
const KnownHostsFile = "known_hosts"

// KnownHosts trusts a host's key the first time we log in and saves it.
// After that only the same key is trusted, like ssh does. The file has one
// "host:port key-type fingerprint" line per host.
type KnownHosts struct {
	Path string

	mu sync.Mutex
}

// NewKnownHosts keeps host keys in dir.
func NewKnownHosts(dir string) *KnownHosts {
	return &KnownHosts{Path: filepath.Join(dir, KnownHostsFile)}
}

// ErrHostKeyChanged means a host has a different key than last time. Either
// it was reinstalled, or something is in the middle.
var ErrHostKeyChanged = errors.New("host key changed")

// Check trusts key for addr if it's the one we saved, or if we have none
// for addr yet, then it saves it.
func (k *KnownHosts) Check(addr string, key sshprobe.HostKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	saved, err := k.read()
	if err != nil {
		return err
	}
	fp := key.Fingerprint()
	if old, ok := saved[addr]; ok {
		if old == key.Type+" "+fp {
			return nil
		}
		return fmt.Errorf("%w: %s has a different SSH key than last time (now %s), so we didn't send the password. If you reinstalled it, delete its line from %s", ErrHostKeyChanged, addr, fp, k.Path)
	}
	if err := os.MkdirAll(filepath.Dir(k.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(k.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s %s %s\n", addr, key.Type, fp)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// read returns every saved host and its "type fingerprint".
func (k *KnownHosts) read() (map[string]string, error) {
	out := map[string]string{}
	f, err := os.Open(k.Path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 3 && !strings.HasPrefix(fields[0], "#") {
			out[fields[0]] = fields[1] + " " + fields[2]
		}
	}
	return out, sc.Err()
}
