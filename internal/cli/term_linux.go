//go:build linux

package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func readPasswordFromTTY(f *os.File, stderr io.Writer, prompt string) (string, error) {
	fd := int(f.Fd())
	termios, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", err
	}
	noEcho := *termios
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return "", err
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, termios)
		fmt.Fprintln(stderr)
	}()

	fmt.Fprint(stderr, prompt)
	br := bufio.NewReader(f)
	line, readErr := br.ReadString('\n')
	if readErr != nil && readErr != io.EOF {
		return "", readErr
	}
	return strings.TrimRight(line, "\r\n"), nil
}
