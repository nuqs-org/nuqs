// Whether Nmap can send raw packets, which ICMP, ARP and UDP need.

package nmap

import (
	"os"
	"runtime"
)

// Privileged reports whether Nmap will run with raw packet access, so it
// can ping with ICMP and ARP and scan UDP. On Linux and macOS that means
// running as root. On Windows Nmap uses Npcap, which works for normal users.
func Privileged() bool {
	return runtime.GOOS == "windows" || os.Geteuid() == 0
}
