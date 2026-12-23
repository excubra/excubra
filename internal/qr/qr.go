// Package qr draws a QR code (ISO/IEC 18004) for a short text: bytes only, error
// correction level M, versions 1 to 10, which is up to 213 bytes. That is what the
// otpauth:// address of a second factor needs (ADR-0033), and nothing else asks for one.
package qr

import (
	"errors"
	"strconv"
	"strings"
)

// ErrTooLong means the text does not fit into version 10.
var ErrTooLong = errors.New("qr: the text is too long")

// Quiet is the empty border a reader needs, in modules.
const Quiet = 4

// Code is a finished code: a square of dark and light modules.
type Code struct {
	Size    int // modules per side, without the border
	dark    []bool
	fixed   []bool // finder, timing, alignment, format and version: not data, never masked
	version int
}

// version M: how the codewords are cut into blocks (ISO/IEC 18004, table 9).
type layout struct {
	ec     int // error correction codewords per block
	blocks int // blocks of the first kind
	data   int // data codewords in each of them
	longer int // blocks with one data codeword more
}

var layouts = [...]layout{{}, {10, 1, 16, 0}, {16, 1, 28, 0}, {26, 1, 44, 0}, {18, 2, 32, 0}, {24, 2, 43, 0}, {16, 4, 27, 0}, {18, 4, 31, 0}, {22, 2, 38, 2}, {22, 3, 36, 2}, {26, 4, 43, 1}}

// Where the alignment patterns sit, by version (table E.1).
var aligned = [...][]int{nil, nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50}}

func (l layout) capacity() int { return l.blocks*l.data + l.longer*(l.data+1) }

// Encode returns the smallest code that holds the text.
func Encode(text string) (*Code, error) {
	for v := 1; v < len(layouts); v++ {
		l := layouts[v]
		if 4+countBits(v)+8*len(text) > 8*l.capacity() {
			continue
		}
		c := &Code{Size: 17 + 4*v, version: v}
		c.dark, c.fixed = make([]bool, c.Size*c.Size), make([]bool, c.Size*c.Size)
		c.patterns()
		c.place(l.interleave(dataCodewords(text, v, l.capacity())))
		c.mask()
		return c, nil
	}
	return nil, ErrTooLong
}

// Dark reports whether the module in column x and row y is dark; outside it is light.
func (c *Code) Dark(x, y int) bool {
	return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.dark[y*c.Size+x]
}

// Path is the dark modules as an SVG path, one unit per module, with the border inside.
func (c *Code) Path() string {
	var b strings.Builder
	for y := range c.Size {
		for x := 0; x < c.Size; x++ {
			n := 0
			for c.Dark(x+n, y) {
				n++
			}
			if n > 0 {
				w := strconv.Itoa(n)
				b.WriteString("M" + strconv.Itoa(x+Quiet) + " " + strconv.Itoa(y+Quiet) + "h" + w + "v1h-" + w + "z")
				x += n
			}
		}
	}
	return b.String()
}

// ---- data ----------------------------------------------------------------------------

// countBits is the width of the length field in byte mode.
func countBits(version int) int {
	if version < 10 {
		return 8
	}
	return 16
}

// dataCodewords is the text as the code holds it: mode, length, bytes, end, filler.
func dataCodewords(text string, version, capacity int) []byte {
	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, v>>i&1 == 1)
		}
	}
	put(0b0100, 4)
	put(len(text), countBits(version))
	for i := range len(text) {
		put(int(text[i]), 8)
	}
	put(0, min(4, 8*capacity-len(bits)))
	put(0, (8-len(bits)%8)%8)
	out := make([]byte, 0, capacity)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for _, bit := range bits[i : i+8] {
			b <<= 1
			if bit {
				b |= 1
			}
		}
		out = append(out, b)
	}
	for filler := byte(0xec); len(out) < capacity; filler ^= 0xec ^ 0x11 {
		out = append(out, filler)
	}
	return out
}

// interleave cuts the data into blocks, adds the error correction of each, and deals
// both out one codeword per block at a time.
func (l layout) interleave(data []byte) []byte {
	var blocks, ecs [][]byte
	for i := range l.blocks + l.longer {
		n := l.data
		if i >= l.blocks {
			n++
		}
		blocks = append(blocks, data[:n])
		ecs = append(ecs, correction(data[:n], l.ec))
		data = data[n:]
	}
	var out []byte
	for i := range l.data + 1 {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := range l.ec {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

// correction is the remainder of the data divided by the Reed-Solomon generator.
func correction(data []byte, n int) []byte {
	gen := make([]byte, n) // the coefficients below the leading one, highest first
	gen[n-1] = 1
	root := byte(1)
	for range n {
		for i := range n {
			gen[i] = mul(gen[i], root)
			if i+1 < n {
				gen[i] ^= gen[i+1]
			}
		}
		root = mul(root, 2)
	}
	rem := make([]byte, n)
	for _, d := range data {
		factor := d ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for i := range rem {
			rem[i] ^= mul(gen[i], factor)
		}
	}
	return rem
}

// mul multiplies in GF(256) modulo x^8 + x^4 + x^3 + x^2 + 1.
func mul(a, b byte) byte {
	var p byte
	for ; b > 0; b >>= 1 {
		if b&1 == 1 {
			p ^= a
		}
		carry := a&0x80 != 0
		a <<= 1
		if carry {
			a ^= 0x1d
		}
	}
	return p
}

// ---- the square ----------------------------------------------------------------------

func (c *Code) set(x, y int, dark bool) {
	c.dark[y*c.Size+x], c.fixed[y*c.Size+x] = dark, true
}

// patterns draws everything that is not data and reserves the room for the format.
func (c *Code) patterns() {
	for i := range c.Size {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	for _, f := range [][2]int{{3, 3}, {c.Size - 4, 3}, {3, c.Size - 4}} { // the three eyes, with their light rim
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y, ring := f[0]+dx, f[1]+dy, max(abs(dx), abs(dy))
				if x >= 0 && y >= 0 && x < c.Size && y < c.Size {
					c.set(x, y, ring != 2 && ring != 4)
				}
			}
		}
	}
	at := aligned[c.version]
	for i, x := range at {
		for j, y := range at {
			if last := len(at) - 1; i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue // an eye is there
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.format(0)
	if c.version >= 7 {
		bits := c.version<<12 | bch(c.version, 0x1f25, 12)
		for i := range 18 {
			a, b := c.Size-11+i%3, i/3
			c.set(a, b, bits>>i&1 == 1)
			c.set(b, a, bits>>i&1 == 1)
		}
	}
}

// format writes level M and the mask, twice.
func (c *Code) format(mask int) {
	bits := (mask<<10 | bch(mask, 0x537, 10)) ^ 0x5412 // level M is 00
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := range 6 {
		c.set(8, i, bit(i))
		c.set(14-9-i, 8, bit(9+i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := range 8 {
		c.set(c.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.Size-15+i, bit(i))
	}
	c.set(8, c.Size-8, true)
}

// bch is the remainder that protects the format and the version.
func bch(v, poly, n int) int {
	rem := v
	for range n {
		rem = rem<<1 ^ (rem>>(n-1))*poly
	}
	return rem
}

// place writes the codewords in the zigzag from the lower right corner.
func (c *Code) place(words []byte) {
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 { // the timing column belongs to nobody
			right = 5
		}
		for v := range c.Size {
			y := v
			if (right+1)&2 == 0 {
				y = c.Size - 1 - v
			}
			for _, x := range [2]int{right, right - 1} {
				if !c.fixed[y*c.Size+x] && i < 8*len(words) {
					c.dark[y*c.Size+x] = words[i/8]>>(7-i%8)&1 == 1
					i++
				}
			}
		}
	}
}

var masks = [8]func(x, y int) bool{
	func(x, y int) bool { return (x+y)%2 == 0 },
	func(_, y int) bool { return y%2 == 0 },
	func(x, _ int) bool { return x%3 == 0 },
	func(x, y int) bool { return (x+y)%3 == 0 },
	func(x, y int) bool { return (x/3+y/2)%2 == 0 },
	func(x, y int) bool { return x*y%2+x*y%3 == 0 },
	func(x, y int) bool { return (x*y%2+x*y%3)%2 == 0 },
	func(x, y int) bool { return ((x+y)%2+x*y%3)%2 == 0 },
}

func (c *Code) flip(mask int) {
	for i := range c.dark {
		if !c.fixed[i] && masks[mask](i%c.Size, i/c.Size) {
			c.dark[i] = !c.dark[i]
		}
	}
}

// mask picks the pattern that leaves the fewest shapes a reader trips over.
func (c *Code) mask() {
	best, least := 0, -1
	for m := range masks {
		c.flip(m)
		c.format(m)
		if p := c.penalty(); least < 0 || p < least {
			best, least = m, p
		}
		c.flip(m)
	}
	c.flip(best)
	c.format(best)
}

func (c *Code) penalty() int {
	total, darks := 0, 0
	eye := [11]bool{true, false, true, true, true, false, true} // 1:1:3:1:1 and four light ones
	for a := range c.Size {
		for _, at := range [2]func(int) bool{func(b int) bool { return c.Dark(b, a) }, func(b int) bool { return c.Dark(a, b) }} {
			run := 0
			for b := range c.Size {
				if b > 0 && at(b) == at(b-1) {
					run++
				} else {
					run = 1
				}
				switch {
				case run == 5:
					total += 3
				case run > 5:
					total++
				}
				if b+len(eye) > c.Size {
					continue
				}
				there, back := true, true
				for i := range eye {
					there = there && at(b+i) == eye[i]
					back = back && at(b+i) == eye[len(eye)-1-i]
				}
				if there {
					total += 40
				}
				if back {
					total += 40
				}
			}
		}
		for x := range c.Size {
			if c.Dark(x, a) {
				darks++
			}
			if x > 0 && a > 0 && c.Dark(x, a) == c.Dark(x-1, a) && c.Dark(x, a) == c.Dark(x, a-1) && c.Dark(x, a) == c.Dark(x-1, a-1) {
				total += 3
			}
		}
	}
	return total + abs(darks*20-c.Size*c.Size*10)/(c.Size*c.Size)*10
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
