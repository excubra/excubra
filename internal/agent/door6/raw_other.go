//go:build !linux

package door6

import (
	"context"
	"net/netip"
)

func platformWatch(context.Context, func([]byte)) error { return ErrUnsupported }

func platformOwn() netip.Addr { return netip.Addr{} }
