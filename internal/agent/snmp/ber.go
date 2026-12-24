package snmp

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The tags of BER as SNMP uses them (RFC 3417 §8, RFC 3416 §3).
const (
	tagInteger   = 0x02
	tagOctets    = 0x04
	tagNull      = 0x05
	tagOID       = 0x06
	tagSequence  = 0x30
	tagIPAddress = 0x40
	tagCounter32 = 0x41
	tagGauge32   = 0x42
	tagTimeTicks = 0x43
	tagOpaque    = 0x44
	tagCounter64 = 0x46

	tagNoSuchObject   = 0x80
	tagNoSuchInstance = 0x81
	tagEndOfMibView   = 0x82

	pduGet      = 0xA0
	pduGetNext  = 0xA1
	pduResponse = 0xA2
	pduGetBulk  = 0xA5
	pduReport   = 0xA8
)

// Bounds of what is taken from a packet.
const (
	maxArcs     = 128  // RFC 3416: an object identifier has at most this many parts
	maxBindings = 512  // in one answer
	maxText     = 1024 // of a string; what is longer is cut
)

var errMalformed = errors.New("malformed answer")

// OID is an object identifier, part by part.
type OID []uint32

// ParseOID reads "1.3.6.1.2.1.1.1". It is for the constants of a reader and panics
// on anything else; nothing a device says goes through it.
func ParseOID(s string) OID {
	var o OID
	for _, p := range strings.Split(strings.TrimPrefix(s, "."), ".") {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			panic("snmp: bad object identifier " + strconv.Quote(s))
		}
		o = append(o, uint32(n))
	}
	if len(o) < 2 || o[0] > 2 || o[0] < 2 && o[1] > 39 {
		panic("snmp: bad object identifier " + strconv.Quote(s))
	}
	return o
}

func (o OID) String() string {
	var b strings.Builder
	for i, n := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(n), 10))
	}
	return b.String()
}

// Append returns o with more parts behind it.
func (o OID) Append(parts ...uint32) OID { return append(slices.Clone(o), parts...) }

// Under says whether o is below root.
func (o OID) Under(root OID) bool { return len(o) > len(root) && slices.Equal(o[:len(root)], root) }

// Value is what an object holds.
type Value struct {
	tag   byte
	num   int64
	big   uint64
	bytes []byte
	oid   OID
}

// Exists says whether the device has this object, and shows it to this login.
func (v Value) Exists() bool {
	switch v.tag {
	case 0, tagNull, tagNoSuchObject, tagNoSuchInstance, tagEndOfMibView:
		return false
	}
	return true
}

// Int is the number, for an INTEGER, a counter, a gauge or time ticks.
func (v Value) Int() (int64, bool) {
	switch v.tag {
	case tagInteger:
		return v.num, true
	case tagCounter32, tagGauge32, tagTimeTicks, tagCounter64:
		if v.big > 1<<63-1 {
			return 0, false
		}
		return int64(v.big), true
	}
	return 0, false
}

// Bytes is the content of an OCTET STRING, at most a kibibyte of it.
func (v Value) Bytes() []byte {
	if v.tag != tagOctets {
		return nil
	}
	return v.bytes
}

// OID is the object identifier this object holds.
func (v Value) OID() OID { return v.oid }

// Binding is an object and what it holds.
type Binding struct {
	OID   OID
	Value Value
}

// ---- encoding ----------------------------------------------------------------

// tlv puts a tag and a length before the parts.
func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n+6)
	out = append(out, tag)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default: // nothing this client sends is longer than a packet
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func encInt(n int64) []byte {
	b := []byte{byte(n)} //nolint:gosec // one byte after the other
	for n > 0x7F || n < -0x80 {
		n >>= 8
		b = append(b, byte(n)) //nolint:gosec // the same
	}
	slices.Reverse(b)
	return tlv(tagInteger, b)
}

func encOID(o OID) []byte {
	b := encArc(nil, o[0]*40+o[1])
	for _, n := range o[2:] {
		b = encArc(b, n)
	}
	return tlv(tagOID, b)
}

func encArc(b []byte, n uint32) []byte {
	shift := 28
	for shift > 0 && n>>shift == 0 {
		shift -= 7
	}
	for ; shift > 0; shift -= 7 {
		b = append(b, byte(n>>shift)&0x7F|0x80) //nolint:gosec // seven bits after the other
	}
	return append(b, byte(n)&0x7F) //nolint:gosec // the same
}

// ---- decoding ----------------------------------------------------------------

// decoder walks through a packet. pos counts from the start of the packet also
// inside nested parts: the check of the signature needs to know where it stood.
type decoder struct {
	b   []byte
	pos int
	end int
}

func newDecoder(b []byte) *decoder { return &decoder{b: b, end: len(b)} }

func (d *decoder) more() bool { return d.pos < d.end }

// next returns the tag of the next element and a decoder for what is in it.
func (d *decoder) next() (byte, *decoder, error) {
	if d.end-d.pos < 2 {
		return 0, nil, errMalformed
	}
	tag, n, at := d.b[d.pos], int(d.b[d.pos+1]), d.pos+2
	if n >= 0x80 {
		size := n & 0x7F
		if size == 0 || size > 3 || d.end-at < size {
			return 0, nil, errMalformed // no end given, or longer than any packet
		}
		n = 0
		for range size {
			n = n<<8 | int(d.b[at])
			at++
		}
	}
	if n > d.end-at {
		return 0, nil, errMalformed
	}
	d.pos = at + n
	return tag, &decoder{b: d.b, pos: at, end: at + n}, nil
}

// want is next for an element that has to be there.
func (d *decoder) want(tag byte) (*decoder, error) {
	got, in, err := d.next()
	if err != nil {
		return nil, err
	}
	if got != tag {
		return nil, fmt.Errorf("%w: %#x where %#x belongs", errMalformed, got, tag)
	}
	return in, nil
}

func (d *decoder) rest() []byte { return d.b[d.pos:d.end] }

func (d *decoder) integer() (int64, error) {
	in, err := d.want(tagInteger)
	if err != nil {
		return 0, err
	}
	return in.signed()
}

func (d *decoder) octets() ([]byte, error) {
	in, err := d.want(tagOctets)
	if err != nil {
		return nil, err
	}
	return in.rest(), nil
}

func (d *decoder) signed() (int64, error) {
	b := d.rest()
	if len(b) == 0 || len(b) > 8 {
		return 0, errMalformed
	}
	n := int64(int8(b[0])) //nolint:gosec // the first byte carries the sign
	for _, c := range b[1:] {
		n = n<<8 | int64(c)
	}
	return n, nil
}

func (d *decoder) unsigned() (uint64, error) {
	b := d.rest()
	if len(b) == 9 && b[0] == 0 {
		b = b[1:] // the zero that keeps a large number positive
	}
	if len(b) == 0 || len(b) > 8 {
		return 0, errMalformed
	}
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n, nil
}

func (d *decoder) oid() (OID, error) {
	b := d.rest()
	if len(b) == 0 || b[len(b)-1]&0x80 != 0 {
		return nil, errMalformed
	}
	var o OID
	var n uint64
	for _, c := range b {
		if n = n<<7 | uint64(c&0x7F); n > 1<<32-1 {
			return nil, errMalformed
		}
		if c&0x80 != 0 {
			continue
		}
		if o == nil {
			first := min(n/40, 2)
			o = append(o, uint32(first), uint32(n-first*40)) //nolint:gosec // both are at most n, which fits
		} else {
			o = append(o, uint32(n)) //nolint:gosec // checked above
		}
		if len(o) > maxArcs {
			return nil, errMalformed
		}
		n = 0
	}
	return o, nil
}

func (d *decoder) value() (Value, error) {
	tag, in, err := d.next()
	if err != nil {
		return Value{}, err
	}
	v := Value{tag: tag}
	switch tag {
	case tagInteger:
		v.num, err = in.signed()
	case tagCounter32, tagGauge32, tagTimeTicks, tagCounter64:
		v.big, err = in.unsigned()
	case tagOctets:
		v.bytes = slices.Clone(in.rest()[:min(len(in.rest()), maxText)])
	case tagOID:
		v.oid, err = in.oid()
	case tagNull, tagIPAddress, tagOpaque, tagNoSuchObject, tagNoSuchInstance, tagEndOfMibView:
	default:
		return Value{}, fmt.Errorf("%w: value of type %#x", errMalformed, tag)
	}
	return v, err
}

// pdu is a question or an answer.
type pdu struct {
	kind   byte
	id     int32
	status int // the error status of an answer; the non-repeaters of a GETBULK
	index  int // the error index of an answer; the repetitions of a GETBULK
	binds  []Binding
}

// encode writes a question: every object is asked with an empty value.
func (p pdu) encode() []byte {
	var binds []byte
	for _, b := range p.binds {
		binds = append(binds, tlv(tagSequence, encOID(b.OID), []byte{tagNull, 0})...)
	}
	return tlv(p.kind, encInt(int64(p.id)), encInt(int64(p.status)), encInt(int64(p.index)), tlv(tagSequence, binds))
}

func (d *decoder) pdu() (pdu, error) {
	kind, in, err := d.next()
	if err != nil {
		return pdu{}, err
	}
	if kind != pduResponse && kind != pduReport {
		return pdu{}, fmt.Errorf("%w: message of type %#x", errMalformed, kind)
	}
	var head [3]int64
	for i := range head {
		if head[i], err = in.integer(); err != nil {
			return pdu{}, err
		}
		if head[i] != int64(int32(head[i])) { //nolint:gosec // that it fits is what is asked here
			return pdu{}, errMalformed
		}
	}
	p := pdu{kind: kind, id: int32(head[0]), status: int(head[1]), index: int(head[2])} //nolint:gosec // checked above
	list, err := in.want(tagSequence)
	if err != nil {
		return pdu{}, err
	}
	for list.more() {
		if len(p.binds) == maxBindings {
			return pdu{}, fmt.Errorf("%w: more than %d objects", errMalformed, maxBindings)
		}
		one, err := list.want(tagSequence)
		if err != nil {
			return pdu{}, err
		}
		name, err := one.want(tagOID)
		if err != nil {
			return pdu{}, err
		}
		var b Binding
		if b.OID, err = name.oid(); err != nil {
			return pdu{}, err
		}
		if b.Value, err = one.value(); err != nil {
			return pdu{}, err
		}
		p.binds = append(p.binds, b)
	}
	return p, nil
}
