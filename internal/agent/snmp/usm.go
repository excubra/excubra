package snmp

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // HMAC-SHA-1 is what older devices offer; a collision of SHA-1 does not break it
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
)

// Hash is the method that proves who sent a message.
type Hash string

// The two methods this client knows. MD5 is left out, and DES with it.
const (
	SHA256 Hash = "sha256" // RFC 7860: usmHMAC192SHA256AuthProtocol
	SHA1   Hash = "sha1"   // RFC 3414: usmHMACSHAAuthProtocol
)

func (h Hash) new() hash.Hash {
	if h == SHA1 {
		return sha1.New() //nolint:gosec // see the import
	}
	return sha256.New()
}

// macLen is how much of the HMAC a message carries.
func (h Hash) macLen() int {
	if h == SHA1 {
		return 12
	}
	return 24
}

// passwordKey makes a key of a password (RFC 3414 A.2.2): the hash of one mebibyte
// of the password, repeated.
func passwordKey(h Hash, password string) []byte {
	const total = 1 << 20
	sum := h.new()
	block := make([]byte, 0, 64*len(password))
	for range 64 {
		block = append(block, password...)
	}
	for left := total; left > 0; left -= len(block) {
		sum.Write(block[:min(left, len(block))])
	}
	return sum.Sum(nil)
}

// localKey ties a key to one device (RFC 3414 §2.6): what leaks from one opens no other.
func localKey(h Hash, key, engine []byte) []byte {
	sum := h.new()
	sum.Write(key)
	sum.Write(engine)
	sum.Write(key)
	return sum.Sum(nil)
}

// mac signs a message whose signature field holds zeros.
func mac(h Hash, key, msg []byte) []byte {
	m := hmac.New(h.new, key)
	m.Write(msg)
	return m.Sum(nil)[:h.macLen()]
}

// crypt is AES-128 in CFB mode with whole blocks as feedback (RFC 3826 §3.1). The
// standard library has the mode and calls it deprecated, because it proves nothing
// about who wrote a text. Here the signature over the message does that.
func crypt(key []byte, boots, clock uint32, salt, in []byte, decrypt bool) ([]byte, error) {
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	if len(salt) != 8 {
		return nil, errMalformed
	}
	var iv [aes.BlockSize]byte
	binary.BigEndian.PutUint32(iv[:4], boots)
	binary.BigEndian.PutUint32(iv[4:8], clock)
	copy(iv[8:], salt)
	out := make([]byte, len(in))
	feedback := iv[:]
	for i := 0; i < len(in); i += aes.BlockSize {
		var pad [aes.BlockSize]byte
		block.Encrypt(pad[:], feedback)
		end := min(i+aes.BlockSize, len(in))
		for j := i; j < end; j++ {
			out[j] = in[j] ^ pad[j-i]
		}
		if feedback = out[i:end]; decrypt {
			feedback = in[i:end]
		}
	}
	return out, nil
}

// engine is what the client knows about the device's side of the user security
// model: who it is, and its clock.
type engine struct {
	id      []byte
	authKey []byte
	privKey []byte
	// boots and clock are what the next question claims. They come from an answer that
	// need not be signed, and prove nothing.
	boots, clock uint32
	// seenBoots and seenClock come from signed answers only. An answer from before is
	// a recorded one, played again (RFC 3414 §3.2, step 7b).
	seenBoots, seenClock uint32
}

// window is how far apart the clocks of a genuine message may be, in seconds.
const window = 150

var errOld = errors.New("answer from outside the time window")

// accept checks the clock of a signed answer and moves the client's along.
func (e *engine) accept(boots, clock uint32) error {
	const latched = 1<<31 - 1 // a device whose counter ran out says so with this number
	if boots == latched || boots < e.seenBoots || boots == e.seenBoots && int64(clock) < int64(e.seenClock)-window {
		return errOld
	}
	if boots > e.seenBoots || clock > e.seenClock {
		e.seenBoots, e.seenClock = boots, clock
	}
	e.boots, e.clock = boots, clock
	return nil
}

// securityParams is the part of a message the user security model reads.
type securityParams struct {
	engine       []byte
	boots, clock uint32
	user         []byte
	mac          []byte
	macAt        int // where in the packet the signature stands
	salt         []byte
}

func (s securityParams) encode() []byte {
	return tlv(tagOctets, tlv(tagSequence, tlv(tagOctets, s.engine), encInt(int64(s.boots)), encInt(int64(s.clock)),
		tlv(tagOctets, s.user), tlv(tagOctets, s.mac), tlv(tagOctets, s.salt)))
}

func (d *decoder) securityParams() (securityParams, error) {
	var s securityParams
	outer, err := d.want(tagOctets)
	if err != nil {
		return s, err
	}
	in, err := outer.want(tagSequence)
	if err != nil {
		return s, err
	}
	if s.engine, err = in.octets(); err != nil {
		return s, err
	}
	for _, to := range []*uint32{&s.boots, &s.clock} {
		n, err := in.integer()
		if err != nil {
			return s, err
		}
		if n < 0 || n > 1<<31-1 {
			return s, errMalformed
		}
		*to = uint32(n) //nolint:gosec // checked above
	}
	if s.user, err = in.octets(); err != nil {
		return s, err
	}
	sig, err := in.want(tagOctets)
	if err != nil {
		return s, err
	}
	s.mac, s.macAt = sig.rest(), sig.pos
	s.salt, err = in.octets()
	return s, err
}

const (
	flagAuth   = 1
	flagPriv   = 2
	flagReport = 4 // the device may say what is wrong with the question
)

// message3 is a message of version 3 (RFC 3412 §6).
type message3 struct {
	id     int32
	flags  byte
	sec    securityParams
	scoped []byte // the PDU with its context, or that encrypted
}

func (m message3) encode() []byte {
	return tlv(tagSequence, encInt(3),
		tlv(tagSequence, encInt(int64(m.id)), encInt(maxPacket), tlv(tagOctets, []byte{m.flags}), encInt(3)),
		m.sec.encode(), m.scoped)
}

func (d *decoder) message3() (message3, error) {
	var m message3
	msg, err := d.want(tagSequence)
	if err != nil {
		return m, err
	}
	version, err := msg.integer()
	if err != nil {
		return m, err
	}
	head, err := msg.want(tagSequence)
	if err != nil {
		return m, err
	}
	id, err := head.integer()
	if err != nil {
		return m, err
	}
	if _, err := head.integer(); err != nil { // how large an answer to it may be
		return m, err
	}
	flags, err := head.octets()
	if err != nil {
		return m, err
	}
	model, err := head.integer()
	if err != nil {
		return m, err
	}
	if version != 3 || model != 3 || len(flags) != 1 || id < 0 || id > 1<<31-1 {
		return m, errMalformed
	}
	m.id, m.flags = int32(id), flags[0]
	if m.sec, err = msg.securityParams(); err != nil {
		return m, err
	}
	m.scoped = msg.rest()
	return m, nil
}

// scopedPDU reads a PDU with its context.
func (d *decoder) scopedPDU() (pdu, error) {
	in, err := d.want(tagSequence)
	if err != nil {
		return pdu{}, err
	}
	for range 2 { // the context's engine and name
		if _, err := in.octets(); err != nil {
			return pdu{}, err
		}
	}
	return in.pdu()
}

// seal signs and encrypts a question for the device.
func (e *engine) seal(h Hash, user string, id int32, salt uint64, p pdu) ([]byte, error) {
	m := message3{id: id, flags: flagAuth | flagPriv | flagReport, sec: securityParams{engine: e.id, boots: e.boots, clock: e.clock, user: []byte(user),
		mac: make([]byte, h.macLen()), salt: binary.BigEndian.AppendUint64(nil, salt)}}
	plain := tlv(tagSequence, tlv(tagOctets, e.id), tlv(tagOctets), p.encode())
	secret, err := crypt(e.privKey, e.boots, e.clock, m.sec.salt, plain, false)
	if err != nil {
		return nil, err
	}
	m.scoped = tlv(tagOctets, secret)
	out := m.encode()
	back, err := newDecoder(out).message3()
	if err != nil {
		return nil, err
	}
	copy(out[back.sec.macAt:], mac(h, e.authKey, out))
	return out, nil
}

// open checks the signature of an answer and decrypts it. raw is the whole packet.
func (e *engine) open(h Hash, raw []byte, m message3) (pdu, error) {
	if len(m.sec.mac) != h.macLen() {
		return pdu{}, errors.New("answer without a signature")
	}
	unsigned := make([]byte, len(raw))
	copy(unsigned, raw)
	clear(unsigned[m.sec.macAt : m.sec.macAt+len(m.sec.mac)])
	if !hmac.Equal(m.sec.mac, mac(h, e.authKey, unsigned)) {
		return pdu{}, errors.New("answer with a wrong signature")
	}
	if err := e.accept(m.sec.boots, m.sec.clock); err != nil {
		return pdu{}, err
	}
	if m.flags&flagPriv == 0 {
		p, err := newDecoder(m.scoped).scopedPDU()
		if err == nil && p.kind != pduReport {
			return pdu{}, errors.New("answer that is not encrypted")
		}
		return p, err
	}
	secret, err := newDecoder(m.scoped).octets()
	if err != nil {
		return pdu{}, err
	}
	plain, err := crypt(e.privKey, m.sec.boots, m.sec.clock, m.sec.salt, secret, true)
	if err != nil {
		return pdu{}, err
	}
	return newDecoder(plain).scopedPDU()
}

func randomUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return binary.BigEndian.Uint64(b[:])
}

// randomID is the number of a question: 31 bits nobody can guess.
func randomID() int32 { return int32(randomUint64() >> 33) } //nolint:gosec // 31 bits are left
