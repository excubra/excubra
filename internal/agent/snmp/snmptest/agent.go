// Package snmptest is an SNMP agent on the loopback address with invented answers,
// for tests. It shares no code with the client it tests: a mistake made twice in the
// same way would otherwise look like agreement.
package snmptest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // one of the two methods under test
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The kinds of values an object can hold besides int and string.
type (
	OID       string // an object identifier as a value
	Counter   uint64 // Counter64
	Counter32 uint32
	Gauge     uint32
	Ticks     uint32 // hundredths of a second
	Raw       []byte // a value as it stands on the wire, tag and all
)

// Agent answers for one device. It runs from the start: change its fields with Change.
type Agent struct {
	Community string // version 2c; empty: it does not speak it

	User, AuthPassword, PrivPassword string // version 3; no user: it does not speak it
	SHA1                             bool   // the method of the user, else SHA-256
	Engine                           []byte
	Boots, Time                      uint32
	SilentOnWrongDigest              bool // says nothing instead of what is wrong

	// Tamper changes what goes out: any number of packets instead of the one.
	Tamper func(kind byte, answer []byte) [][]byte
	// Error lets a question fail with this status, by its kind and number of objects.
	Error func(kind byte, objects int) int
	// Broken are objects that end every GET they are part of with an error (genErr).
	Broken []string

	conn *net.UDPConn
	mu   sync.Mutex
	objs []object
	seen []byte
}

type object struct {
	oid []uint32
	val []byte
}

// New starts an agent; it ends with the test.
func New(t testing.TB, objects map[string]any) *Agent {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{conn: conn, Engine: []byte("\x80\x00\x1f\x88\x04muster"), Boots: 3, Time: 4711}
	a.Set(objects)
	done := make(chan struct{})
	t.Cleanup(func() { _ = conn.Close(); <-done })
	go func() {
		defer close(done)
		a.serve()
	}()
	return a
}

// Set replaces what the device has.
func (a *Agent) Set(objects map[string]any) {
	objs := make([]object, 0, len(objects))
	for k, v := range objects {
		objs = append(objs, object{parts(k), encode(v)})
	}
	slices.SortFunc(objs, func(x, y object) int { return slices.Compare(x.oid, y.oid) })
	a.mu.Lock()
	a.objs = objs
	a.mu.Unlock()
}

// Change sets fields between two answers.
func (a *Agent) Change(f func(*Agent)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

// Addr is where it listens.
func (a *Agent) Addr() string { return a.conn.LocalAddr().String() }

// URL is the same as the address of a connector.
func (a *Agent) URL() string { return "snmp://" + a.Addr() }

// Asked returns the kinds of the questions that came, in their order.
func (a *Agent) Asked() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.seen)
}

func (a *Agent) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		a.mu.Lock()
		kind, answer := a.answer(bytes.Clone(buf[:n]))
		if kind != 0 {
			a.seen = append(a.seen, kind)
		}
		tamper := a.Tamper
		a.mu.Unlock()
		if answer == nil {
			continue
		}
		out := [][]byte{answer}
		if tamper != nil {
			out = tamper(kind, answer)
		}
		for _, p := range out {
			_, _ = a.conn.WriteToUDP(p, from)
		}
	}
}

func (a *Agent) answer(raw []byte) (byte, []byte) {
	_, msg, _ := take(raw)
	_, version, msg := take(msg)
	switch {
	case len(version) == 1 && version[0] == 1:
		_, community, msg := take(msg)
		if a.Community == "" || string(community) != a.Community {
			return 0, nil // a wrong community is met with silence
		}
		kind, p := a.reply(msg)
		return kind, put(0x30, put(2, []byte{1}), put(4, community), p)
	case len(version) == 1 && version[0] == 3 && a.User != "":
		return a.answer3(raw, msg)
	}
	return 0, nil
}

func (a *Agent) answer3(raw, msg []byte) (byte, []byte) {
	_, head, msg := take(msg)
	_, id, head := take(head)
	_, _, head = take(head)
	_, flags, _ := take(head)
	_, sec, scoped := take(msg)
	_, sec, _ = take(sec)
	_, engine, sec := take(sec)
	_, boots, sec := take(sec)
	_, clock, sec := take(sec)
	_, user, sec := take(sec)
	_, digest, sec := take(sec)
	_, salt, _ := take(sec)

	report := func(stat string) []byte {
		p := put(0xA8, put(2, []byte{0}), put(2, []byte{0}), put(2, []byte{0}),
			put(0x30, put(0x30, encode(OID("1.3.6.1.6.3.15.1.1."+stat+".0")), put(0x41, []byte{1}))))
		return a.message(id, 0, user, put(0x30, put(4, a.Engine), put(4), p))
	}
	switch {
	case !bytes.Equal(engine, a.Engine):
		return 0, report("4")
	case string(user) != a.User:
		return 0, report("3")
	case flags[0]&3 != 3:
		return 0, report("1")
	}
	zeroed := bytes.Replace(raw, digest, make([]byte, len(digest)), 1)
	if len(digest) != a.macLen() || !hmac.Equal(digest, a.sign(zeroed)) {
		if a.SilentOnWrongDigest {
			return 0, nil
		}
		return 0, report("5")
	}
	at, up := number(clock), number(boots)
	if up != uint64(a.Boots) || at+150 < uint64(a.Time) || at > uint64(a.Time)+150 {
		p := put(0xA8, put(2, []byte{0}), put(2, []byte{0}), put(2, []byte{0}),
			put(0x30, put(0x30, encode(OID("1.3.6.1.6.3.15.1.1.2.0")), put(0x41, []byte{1}))))
		return 0, a.message(id, 1, user, put(0x30, put(4, a.Engine), put(4), p))
	}
	_, secret, _ := take(scoped)
	plain := make([]byte, len(secret))
	cipher.NewCFBDecrypter(a.block(), iv(uint32(up), uint32(at), salt)).XORKeyStream(plain, secret) //nolint:staticcheck,gosec // a second implementation of the mode is the point
	tag, inner, _ := take(plain)
	if tag != 0x30 {
		return 0, nil // the wrong key makes noise of it
	}
	_, _, inner = take(inner)
	_, _, inner = take(inner)
	kind, p := a.reply(inner)
	return kind, a.message(id, 3, user, put(0x30, put(4, a.Engine), put(4), p))
}

func (a *Agent) message(id []byte, flags byte, user, scoped []byte) []byte {
	var salt, digest []byte
	if flags&2 != 0 {
		salt = []byte{1, 2, 3, 4, 5, 6, 7, 8}
		secret := make([]byte, len(scoped))
		cipher.NewCFBEncrypter(a.block(), iv(a.Boots, a.Time, salt)).XORKeyStream(secret, scoped) //nolint:staticcheck // see above
		scoped = put(4, secret)
	}
	mark := bytes.Repeat([]byte{0xA5}, a.macLen())
	if flags&1 != 0 {
		digest = mark
	}
	sec := put(4, put(0x30, put(4, a.Engine), encode(int(a.Boots)), encode(int(a.Time)), put(4, user), put(4, digest), put(4, salt)))
	out := put(0x30, put(2, []byte{3}), put(0x30, put(2, id), encode(1472), put(4, []byte{flags}), put(2, []byte{3})), sec, scoped)
	if flags&1 != 0 {
		at := bytes.Index(out, mark)
		clear(out[at : at+len(mark)])
		copy(out[at:], a.sign(out))
	}
	return out
}

func iv(boots, clock uint32, salt []byte) []byte {
	return append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, boots), clock), salt...)
}

func (a *Agent) hash() func() hash.Hash {
	if a.SHA1 {
		return sha1.New
	}
	return sha256.New
}

func (a *Agent) macLen() int {
	if a.SHA1 {
		return 12
	}
	return 24
}

// key follows RFC 3414 A.2 step by step.
func (a *Agent) key(password string) []byte {
	h := a.hash()()
	h.Write([]byte(strings.Repeat(password, 1<<20/len(password)+1)[:1<<20]))
	ku := h.Sum(nil)
	h.Reset()
	h.Write(append(append(slices.Clone(ku), a.Engine...), ku...))
	return h.Sum(nil)
}

func (a *Agent) sign(msg []byte) []byte {
	m := hmac.New(a.hash(), a.key(a.AuthPassword))
	m.Write(msg)
	return m.Sum(nil)[:a.macLen()]
}

func (a *Agent) block() cipher.Block {
	b, err := aes.NewCipher(a.key(a.PrivPassword)[:16])
	if err != nil {
		panic(err)
	}
	return b
}

// reply answers a PDU.
func (a *Agent) reply(raw []byte) (byte, []byte) {
	kind, p, _ := take(raw)
	_, id, p := take(p)
	_, _, p = take(p)
	_, most, p := take(p)
	_, list, _ := take(p)
	var asked [][]uint32
	for len(list) > 0 {
		var one, name []byte
		_, one, list = take(list)
		_, name, _ = take(one)
		asked = append(asked, decodeOID(name))
	}
	if a.Error != nil {
		if status := a.Error(kind, len(asked)); status != 0 {
			return kind, put(0xA2, put(2, id), encode(status), encode(1), put(0x30))
		}
	}
	for _, o := range asked {
		if kind == 0xA0 && slices.ContainsFunc(a.Broken, func(b string) bool { return slices.Equal(parts(b), o) }) {
			return kind, put(0xA2, put(2, id), encode(5), encode(1), put(0x30))
		}
	}
	var out [][]byte
	add := func(oid []uint32, val []byte) { out = append(out, put(0x30, encodeOID(oid), val)) }
	switch kind {
	case 0xA0:
		for _, o := range asked {
			i, ok := a.find(o)
			if ok {
				add(o, a.objs[i].val)
			} else {
				add(o, []byte{0x80, 0})
			}
		}
	case 0xA1, 0xA5:
		rows := 1
		if kind == 0xA5 {
			rows = int(number(most)) //nolint:gosec // a test's own question
		}
		i, exact := a.find(asked[0])
		if exact {
			i++
		}
		for ; rows > 0; rows, i = rows-1, i+1 {
			if i >= len(a.objs) {
				add(asked[0], []byte{0x82, 0})
				break
			}
			add(a.objs[i].oid, a.objs[i].val)
		}
	default:
		return kind, put(0xA2, put(2, id), encode(5), encode(0), put(0x30))
	}
	return kind, put(0xA2, put(2, id), encode(0), encode(0), put(0x30, out...))
}

func (a *Agent) find(oid []uint32) (int, bool) {
	return slices.BinarySearchFunc(a.objs, oid, func(o object, want []uint32) int { return slices.Compare(o.oid, want) })
}

// ---- BER, once more ----------------------------------------------------------

func put(tag byte, contents ...[]byte) []byte {
	body := bytes.Join(contents, nil)
	if len(body) < 128 {
		return append([]byte{tag, byte(len(body))}, body...) //nolint:gosec // below 128
	}
	size := big.NewInt(int64(len(body))).Bytes()
	return append(append([]byte{tag, 0x80 | byte(len(size))}, size...), body...) //nolint:gosec // at most eight
}

func take(b []byte) (tag byte, body, rest []byte) {
	if len(b) < 2 {
		return 0, nil, nil
	}
	tag, n := b[0], int(b[1])
	b = b[2:]
	if n >= 128 {
		size := n - 128
		if size > len(b) {
			return 0, nil, nil
		}
		n = int(number(b[:size])) //nolint:gosec // bounded by the packet below
		b = b[size:]
	}
	if n < 0 || n > len(b) {
		return 0, nil, nil
	}
	return tag, b[:n], b[n:]
}

func number(b []byte) uint64 { return new(big.Int).SetBytes(b).Uint64() }

// shortest drops the leading bytes a number can do without.
func shortest(b []byte) []byte {
	for len(b) > 1 && (b[0] == 0 && b[1] < 128 || b[0] == 0xFF && b[1] >= 128) {
		b = b[1:]
	}
	return b
}

func unsigned(tag byte, n uint64) []byte {
	return put(tag, shortest(binary.BigEndian.AppendUint64([]byte{0}, n)))
}

func encode(v any) []byte {
	switch v := v.(type) {
	case int:
		return put(2, shortest(binary.BigEndian.AppendUint64(nil, uint64(v)))) //nolint:gosec // two's complement is what the wire has
	case string:
		return put(4, []byte(v))
	case OID:
		return encodeOID(parts(string(v)))
	case Counter:
		return unsigned(0x46, uint64(v))
	case Counter32:
		return unsigned(0x41, uint64(v))
	case Gauge:
		return unsigned(0x42, uint64(v))
	case Ticks:
		return unsigned(0x43, uint64(v))
	case Raw:
		return v
	}
	panic("snmptest: no such type of value")
}

func parts(s string) []uint32 {
	var out []uint32
	for _, p := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			panic("snmptest: bad object identifier " + s)
		}
		out = append(out, uint32(n))
	}
	return out
}

func encodeOID(o []uint32) []byte {
	body := []byte{byte(o[0]*40 + o[1])} //nolint:gosec // the tests ask below 1.3
	for _, n := range o[2:] {
		var arc []byte
		for more := byte(0); ; more = 0x80 {
			arc = append([]byte{byte(n%128) | more}, arc...)
			if n /= 128; n == 0 {
				break
			}
		}
		body = append(body, arc...)
	}
	return put(6, body)
}

func decodeOID(b []byte) []uint32 {
	if len(b) == 0 {
		return []uint32{0, 0}
	}
	out := []uint32{uint32(b[0] / 40), uint32(b[0] % 40)}
	var n uint32
	for _, c := range b[1:] {
		if n = n*128 + uint32(c%128); c < 128 {
			out, n = append(out, n), 0
		}
	}
	return out
}
