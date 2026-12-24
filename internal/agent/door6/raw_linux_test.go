//go:build linux

package door6

import (
	"strings"
	"testing"

	"golang.org/x/net/bpf"
)

// The kernel's filter keeps what the parser reads, and nothing else.
func TestFilter(t *testing.T) {
	t.Parallel()
	raw := make([]bpf.RawInstruction, len(keep))
	for i, k := range keep {
		raw[i] = bpf.RawInstruction{Op: k.Code, Jt: k.Jt, Jf: k.Jf, K: k.K}
	}
	prog, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("no program")
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}
	v4 := make([]byte, 80)
	v4[12], v4[13], v4[23], v4[20] = 0x08, 0, 6, 6
	udp := syn(outpost, box, 53, 0x02)
	udp[20] = 17
	other := advert(0, 1800)
	other[54] = 135
	for name, c := range map[string]struct {
		f    []byte
		pass bool
	}{
		"a knock": {syn(outpost, box, 443, 0x02), true}, "an answer": {syn(outpost, box, 443, 0x12), false}, "data": {syn(outpost, box, 443, 0x10), false},
		"a router behind a header": {behind(advert(0, 1800), hopByHop), true}, "a multicast report": {hops(behind(advert(0, 1800), hopByHop), 1), false}, "ESP": {behind(advert(0, 1800), 50), false},
		"behind one for the target": {behind(advert(0, 1800), destination), true}, "behind a route": {behind(advert(0, 1800), routing), true},
		"a router": {advert(0, 1800), true}, "a neighbour": {other, false}, "UDP": {udp, false}, "IPv4": {v4, false},
	} {
		n, err := vm.Run(c.f)
		if err != nil || (n > 0) != c.pass {
			t.Errorf("%s: %d, %v", name, n, err)
		}
	}
}

func TestOwn(t *testing.T) {
	t.Parallel()
	const table = `fe800000000000000000005efe005301 02 40 20 80     eth0
20010db8000100000000000000000001 02 40 00 01     eth0
20010db8000100000000000000000002 02 40 00 20     eth0
20010db8000100000000000000000003 02 40 00 40     eth0
fd000000000000000000000000000004 02 40 00 80     eth0
20010db8000100000000000000000005 03 40 00 80      wt0
zz
20010db8000100000000000000000009 02 40 00 80     eth0
2001000000000000000000000000000a 02 40 00 80     eth0
`
	if a := ownIn(strings.NewReader(table), "eth0"); a.String() != box {
		t.Errorf("picked %s", a)
	}
	if a := ownIn(strings.NewReader(table), "eth1"); a.IsValid() {
		t.Errorf("picked %s", a)
	}
}

func hops(f []byte, n byte) []byte { f[ethernet+7] = n; return f }
