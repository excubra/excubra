//go:build !linux

package care

import (
	"errors"
	"os"
)

// rawTerminal exists on a box, and a box is a Linux.
func rawTerminal(*os.File) (func(), error) { return nil, errors.New("care: the menu runs on Linux") }
