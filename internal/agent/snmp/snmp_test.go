package snmp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/snmp/snmptest"
)

// The keys of RFC 3414 A.3.2 and A.5.2 for SHA-1. RFC 7860 has no samples of its own
// for SHA-256: it takes the same two steps with the other hash. Those values were
// computed apart from this code, with hashlib of Python.
func TestKeys(t *testing.T) {
	engineID, _ := hex.DecodeString("000000000000000000000002")
	for _, c := range []struct {
		hash                 Hash
		password, key, local string
	}{
		{SHA1, "maplesyrup", "9fb5cc0381497b3793528939ff788d5d79145211", "6695febc9288e36282235fc7151f128497b38f3f"},
		{SHA1, "newsyrup", "3a51a6d736aa347b83dc4a87e3e55ee4d698ac71", "78e2dcce79d59403b58c1bbaa5bff46391f1cd25"},
		{SHA256, "maplesyrup", "ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac", "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"},
	} {
		key := passwordKey(c.hash, c.password)
		if got := hex.EncodeToString(key); got != c.key {
			t.Errorf("%s of %q: %s", c.hash, c.password, got)
		}
		if got := hex.EncodeToString(localKey(c.hash, key, engineID)); got != c.local {
			t.Errorf("%s of %q for the engine: %s", c.hash, c.password, got)
		}
	}
}

// RFC 7860 points to RFC 4231 for samples of the HMAC, RFC 3414 to RFC 2202. A message
// carries the first 24 octets of the one and the first 12 of the other.
func TestMAC(t *testing.T) {
	key := bytes.Repeat([]byte{0x0b}, 20)
	for _, c := range []struct {
		hash           Hash
		key, msg, want string
	}{
		{SHA256, string(key), "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da7"},
		{SHA256, "Jefe", "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d273983"},
		{SHA1, string(key), "Hi There", "b617318655057264e28bc0b6"},
		{SHA1, "Jefe", "what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5"},
	} {
		if got := hex.EncodeToString(mac(c.hash, []byte(c.key), []byte(c.msg))); got != c.want {
			t.Errorf("%s: %s", c.hash, got)
		}
	}
}

// The CFB samples of NIST SP 800-38A, F.3.13, cut in the middle of a block as well.
func TestCrypt(t *testing.T) {
	un := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	key, iv := un("2b7e151628aed2a6abf7158809cf4f3c"), un("000102030405060708090a0b0c0d0e0f")
	plain := un("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
	secret := un("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")
	for _, n := range []int{0, 1, 16, 21, 32} {
		got, err := crypt(key, 0x00010203, 0x04050607, iv[8:], plain[:n], false)
		if err != nil || !bytes.Equal(got, secret[:n]) {
			t.Errorf("%d octets: %x, %v", n, got, err)
		}
		back, err := crypt(key, 0x00010203, 0x04050607, iv[8:], secret[:n], true)
		if err != nil || !bytes.Equal(back, plain[:n]) {
			t.Errorf("%d octets back: %x, %v", n, back, err)
		}
	}
	if _, err := crypt(key, 0, 0, []byte{1}, plain, true); err == nil {
		t.Error("a short salt was taken")
	}
}

func TestNumbersAndNames(t *testing.T) {
	for _, n := range []int64{0, 1, 127, 128, 255, 256, 65535, 1<<31 - 1, -1, -3, -128, -129, -1 << 31} {
		got, err := newDecoder(encInt(n)).integer()
		if err != nil || got != n {
			t.Errorf("%d came back as %d, %v", n, got, err)
		}
	}
	for _, s := range []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.6574.2.1.1.5.0", "2.39.4294967295", "0.0", "1.3.128.16383.16384.2097152.268435456"} {
		_, in, err := newDecoder(encOID(ParseOID(s))).next()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := in.oid(); err != nil || got.String() != s {
			t.Errorf("%s came back as %s, %v", s, got, err)
		}
	}
}

const (
	user    = "ex0"
	authPw  = "muster-anmeldung"
	privPw  = "muster-schluessel"
	sysName = "1.3.6.1.2.1.1.5.0"
	table   = "1.3.6.1.2.1.2.2.1.2"
)

func objects(rows int) map[string]any {
	o := map[string]any{sysName: "geraet-muster", "1.3.6.1.2.1.1.3.0": snmptest.Ticks(360000), "1.3.6.1.2.1.31.1.1.1.6.1": snmptest.Counter(1 << 63), "1.3.6.1.2.1.31.1.1.1.6.2": snmptest.Counter(7)}
	for i := 1; i <= rows; i++ {
		o[table+"."+OID{uint32(i)}.String()] = "port"
	}
	return o
}

func v2(t *testing.T, a *snmptest.Agent) *Client {
	t.Helper()
	a.Change(func(a *snmptest.Agent) { a.Community = "muster" })
	return dial(t, Config{Address: a.Addr(), Community: "muster"})
}

func dial(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := Dial(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func v3(a *snmptest.Agent, sha1 bool) Config {
	a.Change(func(a *snmptest.Agent) { a.User, a.AuthPassword, a.PrivPassword, a.SHA1 = user, authPw, privPw, sha1 })
	return Config{Address: a.Addr(), User: user, AuthPassword: authPw, PrivPassword: privPw, Hash: SHA256}
}

func checkReads(t *testing.T, c *Client) {
	t.Helper()
	ctx := t.Context()
	got, err := c.Get(ctx, ParseOID(sysName), ParseOID("1.3.6.1.9.9.0"), ParseOID("1.3.6.1.2.1.1.3.0"), ParseOID("1.3.6.1.2.1.31.1.1.1.6.1"), ParseOID("1.3.6.1.2.1.31.1.1.1.6.2"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got[0].Bytes()) != "geraet-muster" || got[1].Exists() || !got[2].Exists() {
		t.Errorf("got %+v", got)
	}
	if n, ok := got[2].Int(); !ok || n != 360000 {
		t.Errorf("ticks: %d %v", n, ok)
	}
	if n, ok := got[3].Int(); ok {
		t.Errorf("a counter above what fits became %d", n)
	}
	if n, ok := got[4].Int(); !ok || n != 7 {
		t.Errorf("counter: %d %v", n, ok)
	}
	rows, cut, err := c.Walk(ctx, ParseOID(table), 200)
	if err != nil || cut || len(rows) != 45 || rows[44].OID.String() != table+".45" {
		t.Errorf("%d rows, cut %v, %v", len(rows), cut, err)
	}
}

func TestVersion2(t *testing.T) {
	a := snmptest.New(t, objects(45))
	checkReads(t, v2(t, a))
	for _, k := range a.Asked() {
		if k != pduGet && k != pduGetBulk && k != pduGetNext {
			t.Errorf("a question of kind %#x", k)
		}
	}
}

func TestVersion3(t *testing.T) {
	for _, h := range []Hash{SHA256, SHA1} {
		t.Run(string(h), func(t *testing.T) {
			a := snmptest.New(t, objects(45))
			cfg := v3(a, h == SHA1)
			cfg.Hash = h
			checkReads(t, dial(t, cfg))
		})
	}
}

// A device names the time wrongly when it is asked who it is, or restarts in between:
// it says so, signed, and the question goes out once more.
func TestClock(t *testing.T) {
	a := snmptest.New(t, objects(3))
	c := dial(t, v3(a, false))
	c.eng.clock, c.eng.boots = 0, 0
	if v, err := c.Get(t.Context(), ParseOID(sysName)); err != nil || !v[0].Exists() {
		t.Fatal(v, err)
	}
	if c.eng.seenBoots != 3 || c.eng.seenClock != 4711 {
		t.Errorf("the clock stands at %d/%d", c.eng.seenBoots, c.eng.seenClock)
	}
	for _, x := range []struct {
		boots, clock uint32
		ok           bool
	}{{3, 4600, true}, {3, 4500, false}, {2, 9999, false}, {4, 1, true}, {1<<31 - 1, 5, false}} {
		e := engine{seenBoots: 3, seenClock: 4711}
		if err := e.accept(x.boots, x.clock); (err == nil) != x.ok {
			t.Errorf("%d/%d: %v", x.boots, x.clock, err)
		}
	}
}

func TestRefusedLogins(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Config, *snmptest.Agent)
		want   error
	}{
		"user":         {func(c *Config, _ *snmptest.Agent) { c.User = "wer" }, errUnknownUser},
		"password":     {func(c *Config, _ *snmptest.Agent) { c.AuthPassword = "falsch-falsch" }, ErrDigest},
		"other method": {func(_ *Config, a *snmptest.Agent) { a.SHA1 = true }, ErrDigest},
	} {
		t.Run(name, func(t *testing.T) {
			a := snmptest.New(t, objects(1))
			cfg := v3(a, false)
			a.Change(func(a *snmptest.Agent) { c.change(&cfg, a) })
			_, err := dial(t, cfg).Get(t.Context(), ParseOID(sysName))
			if !errors.Is(err, c.want) || !errors.Is(err, ErrLogin) {
				t.Errorf("got %v", err)
			}
			for _, secret := range []string{cfg.AuthPassword, cfg.PrivPassword, cfg.User} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error names the login: %v", err)
				}
			}
		})
	}
}

// quick shortens the waiting: nothing here takes long to answer.
func quick(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 700*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

func TestSilence(t *testing.T) {
	a := snmptest.New(t, objects(1))
	a.Change(func(a *snmptest.Agent) { a.Community = "muster" })
	c := dial(t, Config{Address: a.Addr(), Community: "falsch"})
	if _, err := c.Get(quick(t), ParseOID(sysName)); err == nil || strings.Contains(err.Error(), "falsch") {
		t.Errorf("got %v", err)
	}
	// nobody there at all
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	_ = l.Close()
	c = dial(t, Config{Address: addr, Community: "muster"})
	if _, err := c.Get(quick(t), ParseOID(sysName)); err == nil {
		t.Error("an answer from nobody")
	}
}

// What comes back counts only as the signed answer to this question.
func TestForeignAnswers(t *testing.T) {
	flip := func(at int) func(byte, []byte) [][]byte {
		return func(kind byte, p []byte) [][]byte {
			if kind == 0 {
				return [][]byte{p} // the device's name and time
			}
			q := bytes.Clone(p)
			q[len(q)+at] ^= 1
			return [][]byte{q}
		}
	}
	t.Run("changed on the way", func(t *testing.T) {
		a := snmptest.New(t, objects(1))
		cfg := v3(a, false)
		a.Change(func(a *snmptest.Agent) { a.Tamper = flip(-3) })
		if v, err := dial(t, cfg).Get(quick(t), ParseOID(sysName)); err == nil {
			t.Errorf("taken: %v", v)
		}
	})
	t.Run("the right one behind noise", func(t *testing.T) {
		a := snmptest.New(t, objects(1))
		cfg := v3(a, false)
		a.Change(func(a *snmptest.Agent) {
			a.Tamper = func(kind byte, p []byte) [][]byte {
				return append(append([][]byte{{}, {0x30}, []byte("hallo"), bytes.Repeat([]byte{0xFF}, 2000)}, flip(-3)(kind|1, p)...), p)
			}
		})
		if v, err := dial(t, cfg).Get(t.Context(), ParseOID(sysName)); err != nil || !v[0].Exists() {
			t.Errorf("got %v, %v", v, err)
		}
	})
	t.Run("another number", func(t *testing.T) {
		a := snmptest.New(t, objects(1))
		c := v2(t, a)
		var first []byte
		a.Change(func(a *snmptest.Agent) {
			a.Tamper = func(_ byte, p []byte) [][]byte {
				if first == nil {
					first = bytes.Clone(p)
				}
				return [][]byte{first}
			}
		})
		if _, err := c.Get(t.Context(), ParseOID(sysName)); err != nil {
			t.Fatal(err)
		}
		if v, err := c.Get(quick(t), ParseOID(sysName)); err == nil {
			t.Errorf("the answer to the question before was taken: %v", v)
		}
	})
	t.Run("another port", func(t *testing.T) {
		a := snmptest.New(t, objects(1))
		c := v2(t, a)
		other, err := net.Dial("udp4", c.conn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = other.Close() }()
		a.Change(func(a *snmptest.Agent) {
			a.Tamper = func(_ byte, p []byte) [][]byte { _, _ = other.Write(p); return nil }
		})
		if v, err := c.Get(quick(t), ParseOID(sysName)); err == nil {
			t.Errorf("an answer from another port was taken: %v", v)
		}
	})
}

func TestWalkEnds(t *testing.T) {
	ctx := t.Context()
	t.Run("at the limit", func(t *testing.T) {
		rows, cut, err := v2(t, snmptest.New(t, objects(45))).Walk(ctx, ParseOID(table), 30)
		if err != nil || !cut || len(rows) != 30 {
			t.Errorf("%d rows, cut %v, %v", len(rows), cut, err)
		}
	})
	t.Run("with exactly as many", func(t *testing.T) {
		rows, cut, err := v2(t, snmptest.New(t, objects(45))).Walk(ctx, ParseOID(table), 45)
		if err != nil || cut || len(rows) != 45 {
			t.Errorf("%d rows, cut %v, %v", len(rows), cut, err)
		}
	})
	t.Run("in a circle", func(t *testing.T) {
		a := snmptest.New(t, objects(5))
		c := v2(t, a)
		a.Change(func(a *snmptest.Agent) {
			a.Tamper = func(_ byte, p []byte) [][]byte {
				// every object is called ….2: the first answer goes on, the second does not
				return [][]byte{bytes.ReplaceAll(p, []byte{0x02, 0x02, 0x01, 0x02, 0x03}, []byte{0x02, 0x02, 0x01, 0x02, 0x02})}
			}
		})
		rows, cut, err := c.Walk(ctx, ParseOID(table), 200)
		if n := len(a.Asked()); err != nil || !cut || len(rows) != 2 || n > 2 {
			t.Errorf("%d rows, cut %v, %d questions, %v", len(rows), cut, n, err)
		}
	})
	t.Run("on a device that cannot do many at once", func(t *testing.T) {
		a := snmptest.New(t, objects(45))
		a.Change(func(a *snmptest.Agent) {
			a.Error = func(kind byte, _ int) int {
				if kind == pduGetBulk {
					return 5
				}
				return 0
			}
		})
		rows, cut, err := v2(t, a).Walk(ctx, ParseOID(table), 200)
		if err != nil || cut || len(rows) != 45 {
			t.Errorf("%d rows, cut %v, %v", len(rows), cut, err)
		}
	})
}

// One object too many, or one the device does not know and says so for all of them.
func TestGetApart(t *testing.T) {
	a := snmptest.New(t, objects(45))
	a.Change(func(a *snmptest.Agent) {
		a.Error = func(_ byte, n int) int {
			if n > 3 {
				return 1
			}
			return 0
		}
	})
	c := v2(t, a)
	var oids []OID
	for i := range 40 {
		oids = append(oids, ParseOID(table).Append(uint32(i+1)))
	}
	got, err := c.Get(t.Context(), oids...)
	if err != nil || len(got) != 40 || slices.ContainsFunc(got, func(v Value) bool { return !v.Exists() }) {
		t.Errorf("%d values, %v", len(got), err)
	}
	a.Change(func(a *snmptest.Agent) { a.Error = func(byte, int) int { return statusNoSuchName } })
	if got, err = c.Get(t.Context(), oids[:3]...); err != nil || len(got) != 3 || got[0].Exists() {
		t.Errorf("%v, %v", got, err)
	}
	a.Change(func(a *snmptest.Agent) { a.Error = func(byte, int) int { return statusAuthorization } })
	if _, err = c.Get(t.Context(), oids[:3]...); !errors.Is(err, ErrLogin) {
		t.Errorf("got %v", err)
	}

	// one sensor the device stumbles over takes nothing else with it
	a.Change(func(a *snmptest.Agent) { a.Error, a.Broken = nil, []string{oids[7].String()} })
	if got, err = c.Get(t.Context(), oids...); err != nil || len(got) != 40 || got[7].Exists() || !got[6].Exists() || !got[8].Exists() {
		t.Errorf("%v, %v", got, err)
	}
	// and if there was nothing else, it is an error and not an answer
	if _, err = c.Get(t.Context(), oids[7]); err == nil || errors.Is(err, ErrLogin) {
		t.Errorf("got %v", err)
	}
}

// A device that says nothing to a question for many rows is asked for one at a time, and
// what it manages is known for the next conversation.
func TestRowsAtOnce(t *testing.T) {
	t.Parallel()
	a := snmptest.New(t, objects(12))
	a.Change(func(a *snmptest.Agent) {
		a.Tamper = func(kind byte, p []byte) [][]byte {
			if kind == pduGetBulk {
				return nil
			}
			return [][]byte{p}
		}
	})
	c := v2(t, a)
	if c.Rows() != 0 {
		t.Errorf("nobody asked for rows yet: %d", c.Rows())
	}
	for range 2 {
		if rows, cut, err := c.Walk(t.Context(), ParseOID(table), 200); err != nil || cut || len(rows) != 12 {
			t.Fatalf("%d rows, cut %v, %v", len(rows), cut, err)
		}
	}
	bulks := 0
	for _, k := range a.Asked() {
		if k == pduGetBulk {
			bulks++
		}
	}
	if bulks != tries || c.Rows() != 1 {
		t.Errorf("%d questions for many rows, %d at once", bulks, c.Rows())
	}
	a.Change(func(a *snmptest.Agent) { a.Tamper = nil })
	next := dial(t, Config{Address: a.Addr(), Community: a.Community, Rows: c.Rows()})
	if _, _, err := next.Walk(t.Context(), ParseOID(table), 200); err != nil || next.Rows() != 1 {
		t.Errorf("the next conversation: %d at once, %v", next.Rows(), err)
	}
	// a device that is gone costs one question more, not three
	a.Change(func(a *snmptest.Agent) { a.Tamper = func(byte, []byte) [][]byte { return nil } })
	start := time.Now()
	if _, _, err := dial(t, Config{Address: a.Addr(), Community: a.Community}).Walk(t.Context(), ParseOID(table), 200); !errors.Is(err, ErrSilent) || time.Since(start) > 12*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

// A string of any length costs a kibibyte, and lengths that lie cost nothing.
func TestBounds(t *testing.T) {
	a := snmptest.New(t, map[string]any{sysName: strings.Repeat("x", 9000)})
	v, err := v2(t, a).Get(t.Context(), ParseOID(sysName))
	if err != nil || len(v[0].Bytes()) != maxText {
		t.Fatalf("%d octets, %v", len(v[0].Bytes()), err)
	}
	for name, raw := range map[string]string{
		"no end given":        "30800201",
		"longer than it is":   "30847fffffff0201",
		"a number of 9 bytes": "0209010101010101010101",
		"an empty number":     "0200",
		"a name without end":  "0602ff80",
		"a part too large":    "06062b9fffffff7f",
	} {
		b, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := newDecoder(b).value(); err == nil {
			t.Errorf("%s: %+v", name, v)
		}
	}
	many := pdu{kind: pduResponse, id: 1}
	for range maxBindings + 1 {
		many.binds = append(many.binds, Binding{OID: OID{1, 3}})
	}
	if _, err := newDecoder(many.encode()).pdu(); err == nil {
		t.Error("more objects than the bound were taken")
	}
}

// The operations that change a device are not in the code: a SET, a trap or an inform
// starts with 0xA3, 0xA4, 0xA6 or 0xA7, and no file of this package says so.
func TestReadsOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 3 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, tag := range []string{"0xA3", "0xA4", "0xA6", "0xA7"} {
			if strings.Contains(strings.ToUpper(string(b)), strings.ToUpper(tag)) {
				t.Errorf("%s knows the operation %s", f, tag)
			}
		}
	}
}

// Whatever comes from the network is read without a panic, and what a client opens
// with the wrong key is no answer.
func FuzzPacket(f *testing.F) {
	question := pdu{kind: pduResponse, id: 7, binds: []Binding{{OID: ParseOID(sysName)}}}
	f.Add(tlv(tagSequence, encInt(1), tlv(tagOctets, []byte("muster")), question.encode()))
	e := engine{id: []byte("engine"), authKey: make([]byte, 32), privKey: make([]byte, 32), boots: 1, clock: 2}
	signed, err := e.seal(SHA256, user, 7, 1, question)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed)
	f.Add(message3{id: 7, scoped: tlv(tagSequence, tlv(tagOctets), tlv(tagOctets), pdu{kind: pduReport, binds: []Binding{{OID: statNoUser}}}.encode())}.encode())
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := &Client{cfg: Config{Community: "muster", User: user, Hash: SHA256}, eng: e}
		if p, err := c.open2(raw, 7); err == nil && len(p.binds) > maxBindings {
			t.Errorf("%d objects", len(p.binds))
		}
		if p, err := c.open3(raw, []int32{7}, 7); err == nil && p.kind == pduResponse && !bytes.Equal(raw, signed) {
			// only somebody with the key can have made it: nothing the fuzzer finds
			t.Errorf("an answer nobody signed was taken: %x", raw)
		}
		if v, err := newDecoder(raw).value(); err == nil && len(v.Bytes()) > maxText {
			t.Errorf("a string of %d octets", len(v.Bytes()))
		}
	})
}

// Whoever gave up waiting gets no more questions asked in his name.
func TestWalkEndsWithItsContext(t *testing.T) {
	const table = "1.3.6.1.2.1.2.2.1.2"
	objects := map[string]any{}
	for i := range 100 {
		objects[fmt.Sprintf("%s.%d", table, i+1)] = "x"
	}
	a := snmptest.New(t, objects)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	a.Change(func(a *snmptest.Agent) {
		a.Community = "muster"
		a.Tamper = func(_ byte, answer []byte) [][]byte {
			if n++; n == 3 {
				cancel()
			}
			return [][]byte{answer}
		}
	})
	c := dial(t, Config{Address: a.Addr(), Community: "muster", Rows: 1})
	if _, cut, err := c.Walk(ctx, ParseOID(table), 200); !errors.Is(err, context.Canceled) || !cut {
		t.Errorf("cut %v, %v", cut, err)
	}
	if asked := len(a.Asked()); asked > 3 {
		t.Errorf("%d questions, three were asked before", asked)
	}
}
