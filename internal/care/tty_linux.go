package care

import (
	"os"

	"golang.org/x/sys/unix"
)

// rawTerminal switches off line editing, echo and the keys that end a program, and
// returns how to put it back.
func rawTerminal(f *os.File) (func(), error) {
	fd := int(f.Fd()) //nolint:gosec // a file descriptor fits
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	t := *old
	t.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG | unix.IEXTEN
	t.Iflag &^= unix.IXON | unix.ICRNL
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &t); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, old) }, nil
}
