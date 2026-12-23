package syslogd

import (
	"bufio"
	"strings"
)

// readFrame reads one message from a TCP stream (RFC 6587): "123 <14>…" counts its
// bytes, everything else ends at a line feed (or a NUL, which some send instead). It
// is decided message by message, because the devices do not say which they use. What
// is longer than maxLine is read to its end and cut. A last message without an end
// comes with the error that ended the stream.
func readFrame(r *bufio.Reader) ([]byte, error) {
	for {
		b, err := r.Peek(1)
		if err != nil {
			return nil, err
		}
		if b[0] != '\n' && b[0] != '\r' && b[0] != 0 && b[0] != ' ' {
			break
		}
		_, _ = r.Discard(1)
	}
	if n := counted(r); n > 0 {
		out := make([]byte, 0, min(n, maxLine))
		for ; n > 0; n-- {
			c, err := r.ReadByte()
			if err != nil {
				return out, err
			}
			if len(out) < maxLine {
				out = append(out, c)
			}
		}
		return out, nil
	}
	var out []byte
	for {
		c, err := r.ReadByte()
		if err != nil || c == '\n' || c == 0 {
			return out, err
		}
		if len(out) < maxLine {
			out = append(out, c)
		}
	}
}

// counted takes "123 " off the stream when a "<" follows, and returns the number. A
// line that merely begins with digits ("2026-10-11 …") stays as it is.
func counted(r *bufio.Reader) int {
	const maxDigits = 6
	n := 0
	for i := range maxDigits + 1 {
		b, err := r.Peek(i + 1)
		if err != nil {
			return 0
		}
		c := b[i]
		if c == ' ' && i > 0 {
			if b, err = r.Peek(i + 2); err != nil || b[i+1] != '<' {
				return 0
			}
			_, _ = r.Discard(i + 1)
			return n
		}
		if !strings.ContainsRune("0123456789", rune(c)) || i == 0 && c == '0' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return 0
}
