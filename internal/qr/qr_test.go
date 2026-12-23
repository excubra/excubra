package qr

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// The worked example everybody checks against: "HELLO WORLD" in version 1-M.
func TestCorrection(t *testing.T) {
	data := []byte{32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17}
	want := []byte{196, 35, 39, 119, 235, 215, 231, 226, 93, 23}
	if got := correction(data, 10); string(got) != string(want) {
		t.Errorf("correction: %v, want %v", got, want)
	}
}

// ISO/IEC 18004: the format of level M with mask 0, and the version words of 7 and 10.
func TestFormatAndVersionWords(t *testing.T) {
	if got := bch(0, 0x537, 10) ^ 0x5412; got != 0b101010000010010 {
		t.Errorf("format: %015b", got)
	}
	if got := 5<<10 | bch(5, 0x537, 10); got^0x5412 != 0b100000011001110 {
		t.Errorf("format of mask 5: %015b", got^0x5412)
	}
	for v, want := range map[int]int{7: 0x07c94, 10: 0x0a4d3} {
		if got := v<<12 | bch(v, 0x1f25, 12); got != want {
			t.Errorf("version %d: %05x, want %05x", v, got, want)
		}
	}
}

// read takes a finished code apart again: format, mask, zigzag, blocks. It trusts the
// layout tables, so it proves the way there and back, not the tables; those were held
// against two readers (see TestDrawing).
func read(t *testing.T, c *Code) string {
	t.Helper()
	word := 0
	for i := range 8 {
		if c.Dark(c.Size-1-i, 8) {
			word |= 1 << i
		}
	}
	for i := 8; i < 15; i++ {
		if c.Dark(8, c.Size-15+i) {
			word |= 1 << i
		}
	}
	word ^= 0x5412
	if word>>13 != 0 {
		t.Fatalf("level %b, want M", word>>13)
	}
	m := word >> 10
	var bits []bool
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for v := range c.Size {
			y := v
			if (right+1)&2 == 0 {
				y = c.Size - 1 - v
			}
			for _, x := range [2]int{right, right - 1} {
				if !c.fixed[y*c.Size+x] {
					bits = append(bits, c.Dark(x, y) != masks[m](x, y))
				}
			}
		}
	}
	words := make([]byte, len(bits)/8)
	for i := range words {
		for _, b := range bits[8*i : 8*i+8] {
			words[i] <<= 1
			if b {
				words[i] |= 1
			}
		}
	}
	l := layouts[c.version]
	blocks := make([][]byte, l.blocks+l.longer)
	n := 0
	for i := range l.data + 1 {
		for b := range blocks {
			if i < l.data || b >= l.blocks {
				blocks[b] = append(blocks[b], words[n])
				n++
			}
		}
	}
	var data []byte
	for b := range blocks {
		ec := correction(blocks[b], l.ec)
		for i := range ec {
			if words[n+i*len(blocks)+b] != ec[i] {
				t.Fatalf("version %d, block %d: wrong correction", c.version, b)
			}
		}
		data = append(data, blocks[b]...)
	}
	if data[0]>>4 != 0b0100 {
		t.Fatalf("mode %b", data[0]>>4)
	}
	nibbles := func(at, count int) int {
		v := 0
		for i := at; i < at+count; i++ {
			v = v<<4 | int(data[i/2]>>(4*(1-i%2))&15)
		}
		return v
	}
	size, at := nibbles(1, countBits(c.version)/4), 1+countBits(c.version)/4
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(nibbles(at+2*i, 2)) //nolint:gosec // two nibbles
	}
	return string(out)
}

func TestEveryLengthReadsBack(t *testing.T) {
	text := strings.Repeat("otpauth://totp/EX0:erika?secret=ABCDEFGH234567&issuer=EX0;", 4)
	seen := map[int]bool{}
	for n := 0; n <= 213; n++ {
		c, err := Encode(text[:n])
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		seen[c.version] = true
		if got := read(t, c); got != text[:n] {
			t.Fatalf("%d bytes, version %d: %q", n, c.version, got)
		}
	}
	if len(seen) != 10 {
		t.Errorf("versions seen: %v", seen)
	}
	if _, err := Encode(text[:214]); !errors.Is(err, ErrTooLong) {
		t.Errorf("214 bytes: %v", err)
	}
}

// One code of every version, as Apple's two readers (Vision and CoreImage) read them
// when this was written. A changed sum means: hold the codes against a reader again.
func TestDrawing(t *testing.T) {
	text := strings.Repeat("otpauth://totp/EX0:erika?secret=ABCDEFGH234567&issuer=EX0;", 4)
	h := sha256.New()
	for i, n := range []int{10, 20, 40, 60, 80, 100, 120, 150, 178, 213} {
		c, err := Encode(text[:n])
		if err != nil || c.version != i+1 || c.Size != 21+4*i {
			t.Fatalf("%d bytes: %+v, %v", n, c, err)
		}
		h.Write([]byte(c.Path()))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != "f935d4a41d13a67364d67c023b884a9e5ceefd910b4ec34f4690e85e0869829c" {
		t.Errorf("the drawing changed: %s", got)
	}
}
