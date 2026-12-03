// Asking for a password on the terminal without showing it.

package cli

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func (a *App) readPassword(prompt string) (string, error) {
	if a.ReadPassword != nil {
		return a.ReadPassword(prompt)
	}
	fmt.Fprint(a.Stderr, prompt)
	// Turn echo off with stty, so the password isn't shown. On Windows, or
	// when stdin isn't a terminal, it's just read as is.
	if runtime.GOOS != "windows" && stty("-echo") == nil {
		defer func() {
			_ = stty("echo")
			fmt.Fprintln(a.Stderr)
		}()
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func stty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
