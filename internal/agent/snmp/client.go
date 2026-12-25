// Package snmp is a small SNMP client that can only read (ADR-0039). It asks with
// GET, GETNEXT and GETBULK. The operations that change a device, SET, traps and
// informs, are not in the code.
//
// It speaks version 3 with a signed and encrypted exchange (user security model,
// authPriv: HMAC-SHA-256 or HMAC-SHA-1, AES-128), and version 2c, whose community
// travels in the clear. Everything a device sends is untrusted: an answer counts only
// if it comes from the address that was asked and carries the number of the question,
// and every length, count and duration has a bound.
package snmp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"
	"time"
)

// Bounds of a conversation.
const (
	maxPacket  = 65507 // what a UDP packet can carry
	tries      = 3
	firstWait  = 1500 * time.Millisecond // for an answer; the second and third try wait longer
	bulkSize   = 20                      // rows asked for at once
	maxPerAsk  = 24                      // objects in one GET
	maxIgnored = 200                     // packets that are no answer to the question, per try
)

// What can be wrong with a login. ErrLogin is behind every one of them.
var (
	ErrLogin = errors.New("the device refused the login")
	// ErrSilent says that nothing came back. With version 2c a device says nothing to
	// a wrong community either.
	ErrSilent = errors.New("no answer over SNMP")

	// ErrDigest: the password for the signature is wrong, or the device signs with the
	// other method. ErrKey is the same for the encryption; many devices say nothing then.
	ErrDigest = fmt.Errorf("%w: wrong authentication password, or a method other than SHA-256 and SHA-1", ErrLogin)
	ErrKey    = fmt.Errorf("%w: wrong privacy password, or a method other than AES-128", ErrLogin)

	errUnknownUser = fmt.Errorf("%w: it does not know this user", ErrLogin)
	errNoPrivacy   = fmt.Errorf("%w: the user is set up without encryption (authPriv)", ErrLogin)
	errView        = fmt.Errorf("%w: this login may not see it", ErrLogin)
	errClock       = errors.New("the device does not accept the time it named itself")
)

// Config says whom to ask, and as whom.
type Config struct {
	Address string // host:port
	// Version 3: the user, both passwords, and the method the device knows the first by.
	User, AuthPassword, PrivPassword string
	Hash                             Hash
	// Version 2c, if there is no user.
	Community string
	// Rows is how many rows to ask for at once, if it is known what the device manages.
	Rows int
}

// Client talks to one device. It is not for use by several goroutines at once.
type Client struct {
	cfg   Config
	conn  net.Conn
	eng   engine
	salt  uint64
	bulk  int // rows asked for at once
	good  int // rows the device did manage at once
	tries int
	buf   []byte
}

// Dial prepares a conversation. With version 3 it asks the device who it is; whether
// the login is right shows with the first question.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	// A connected socket: the system drops what comes from any other address or port.
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", cfg.Address)
	if err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, conn: conn, salt: randomUint64(), bulk: rowsAtOnce(cfg.Rows), tries: tries, buf: make([]byte, maxPacket+1)}
	if cfg.User == "" {
		return c, nil
	}
	if err := c.discover(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func rowsAtOnce(known int) int {
	if known < 1 || known > bulkSize {
		return bulkSize
	}
	return known
}

// Rows is what the device turned out to manage at once, for the next conversation; 0 if
// nobody asked it for rows, or it said nothing.
func (c *Client) Rows() int { return c.good }

// Close ends the conversation.
func (c *Client) Close() error { return c.conn.Close() }

// discover asks the device for its name in the user security model (RFC 3414 §4).
// Nothing in this exchange is signed. Whoever answers in the device's place gains
// nothing by it: the login never leaves the box, and an answer that counts has to
// carry a signature made with it.
func (c *Client) discover(ctx context.Context) error {
	var got securityParams
	_, err := c.exchange(ctx, func(id int32) ([]byte, error) {
		empty := tlv(tagSequence, tlv(tagOctets), tlv(tagOctets), pdu{kind: pduGet, id: id}.encode())
		return message3{id: id, flags: flagReport, scoped: empty}.encode(), nil
	}, func(raw []byte, ids []int32) (pdu, error) {
		m, err := newDecoder(raw).message3()
		if err != nil {
			return pdu{}, err
		}
		if !slices.Contains(ids, m.id) || m.flags&flagPriv != 0 {
			return pdu{}, errMalformed
		}
		// 5 to 32 octets by RFC 3411; some devices use fewer
		if len(m.sec.engine) == 0 || len(m.sec.engine) > 32 {
			return pdu{}, errMalformed
		}
		got = m.sec
		got.engine = bytes.Clone(got.engine)
		return pdu{}, nil
	})
	if err != nil {
		return err
	}
	c.eng = engine{id: got.engine, boots: got.boots, clock: got.clock,
		authKey: localKey(c.cfg.Hash, passwordKey(c.cfg.Hash, c.cfg.AuthPassword), got.engine),
		privKey: localKey(c.cfg.Hash, passwordKey(c.cfg.Hash, c.cfg.PrivPassword), got.engine)}
	return nil
}

// ask puts one question and returns its answer.
func (c *Client) ask(ctx context.Context, p pdu) (pdu, error) {
	p.id = randomID()
	if c.cfg.User == "" {
		return c.exchange(ctx, func(int32) ([]byte, error) {
			return tlv(tagSequence, encInt(1), tlv(tagOctets, []byte(c.cfg.Community)), p.encode()), nil
		}, func(raw []byte, _ []int32) (pdu, error) { return c.open2(raw, p.id) })
	}
	for round := 0; ; round++ {
		a, err := c.exchange(ctx, func(id int32) ([]byte, error) {
			c.salt++
			return c.eng.seal(c.cfg.Hash, c.cfg.User, id, c.salt, p)
		}, func(raw []byte, ids []int32) (pdu, error) { return c.open3(raw, ids, p.id) })
		if err != nil || a.kind != pduReport {
			return a, err
		}
		// The device's clock moved since the last answer, or it restarted: the report
		// names the time, and the question goes out once more.
		if round > 0 {
			return pdu{}, errClock
		}
	}
}

func (c *Client) open2(raw []byte, want int32) (pdu, error) {
	msg, err := newDecoder(raw).want(tagSequence)
	if err != nil {
		return pdu{}, err
	}
	version, err := msg.integer()
	if err != nil {
		return pdu{}, err
	}
	community, err := msg.octets()
	if err != nil {
		return pdu{}, err
	}
	p, err := msg.pdu()
	if err != nil {
		return pdu{}, err
	}
	if version != 1 || string(community) != c.cfg.Community || p.kind != pduResponse || p.id != want {
		return pdu{}, errMalformed
	}
	return p, nil
}

// What a report says is wrong (RFC 3414 §5).
var (
	statNoLevel     = ParseOID("1.3.6.1.6.3.15.1.1.1.0")
	statNoWindow    = ParseOID("1.3.6.1.6.3.15.1.1.2.0")
	statNoUser      = ParseOID("1.3.6.1.6.3.15.1.1.3.0")
	statNoEngine    = ParseOID("1.3.6.1.6.3.15.1.1.4.0")
	statWrongDigest = ParseOID("1.3.6.1.6.3.15.1.1.5.0")
	statNoDecrypt   = ParseOID("1.3.6.1.6.3.15.1.1.6.0")
)

// refusal is a report that ends the question.
type refusal struct{ err error }

func (r refusal) Error() string { return r.err.Error() }

func (c *Client) open3(raw []byte, ids []int32, want int32) (pdu, error) {
	m, err := newDecoder(raw).message3()
	if err != nil {
		return pdu{}, err
	}
	if !slices.Contains(ids, m.id) {
		return pdu{}, errMalformed
	}
	if m.flags&flagAuth == 0 {
		// Only a report comes unsigned: the device could not check who asks. It is a hint,
		// good enough to say why there is no answer and never an answer itself.
		p, err := newDecoder(m.scoped).scopedPDU()
		if err != nil || p.kind != pduReport || len(p.binds) != 1 {
			return pdu{}, errMalformed
		}
		return c.report(p, m.sec)
	}
	if !bytes.Equal(m.sec.engine, c.eng.id) || string(m.sec.user) != c.cfg.User {
		return pdu{}, errMalformed
	}
	p, err := c.eng.open(c.cfg.Hash, raw, m)
	if err != nil {
		return pdu{}, err
	}
	if p.kind == pduReport && len(p.binds) == 1 {
		return c.report(p, m.sec)
	}
	if p.kind != pduResponse || p.id != want {
		return pdu{}, errMalformed
	}
	return p, nil
}

func (c *Client) report(p pdu, sec securityParams) (pdu, error) {
	switch what := p.binds[0].OID; {
	case slices.Equal(what, statNoWindow):
		c.eng.boots, c.eng.clock = sec.boots, sec.clock
		return p, nil
	case slices.Equal(what, statNoUser):
		return pdu{}, refusal{errUnknownUser}
	case slices.Equal(what, statWrongDigest):
		return pdu{}, refusal{ErrDigest}
	case slices.Equal(what, statNoLevel):
		return pdu{}, refusal{errNoPrivacy}
	case slices.Equal(what, statNoDecrypt):
		return pdu{}, refusal{ErrKey}
	case slices.Equal(what, statNoEngine):
		return pdu{}, refusal{errors.New("the device changed its engine ID while it was asked")}
	}
	return pdu{}, errMalformed
}

// exchange sends a question until an answer comes that open accepts, and gives up
// after three tries. Whatever else arrives is dropped.
func (c *Client) exchange(ctx context.Context, build func(id int32) ([]byte, error), open func(raw []byte, ids []int32) (pdu, error)) (pdu, error) {
	var ids []int32 // an answer to an earlier try is an answer
	var heard error // the last thing that came and did not count
	for try := range c.tries {
		id := randomID()
		ids = append(ids, id)
		msg, err := build(id)
		if err != nil {
			return pdu{}, err
		}
		until := time.Now().Add(firstWait * time.Duration(try+1))
		if dl, ok := ctx.Deadline(); ok && dl.Before(until) {
			until = dl
		}
		if err := c.conn.SetDeadline(until); err != nil {
			return pdu{}, err
		}
		if _, err := c.conn.Write(msg); err != nil {
			return pdu{}, sockError(err)
		}
		for range maxIgnored {
			n, err := c.conn.Read(c.buf)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if err != nil {
				return pdu{}, sockError(err)
			}
			p, err := open(c.buf[:n], ids)
			var no refusal
			if errors.As(err, &no) {
				return pdu{}, no.err
			}
			if err == nil {
				return p, nil
			}
			heard = err
		}
		if err := ctx.Err(); err != nil {
			return pdu{}, err
		}
	}
	if heard != nil {
		return pdu{}, fmt.Errorf("%w that counts: %w", ErrSilent, heard)
	}
	return pdu{}, ErrSilent
}

func sockError(err error) error {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%w: the device says nobody listens there; SNMP is switched off, or it uses another port", ErrSilent)
	}
	return err
}

// The error status of an answer (RFC 3416 §3).
const (
	statusNoSuchName    = 2
	statusNoAccess      = 6
	statusAuthorization = 16
)

func statusError(status int) error {
	switch status {
	case 0:
		return nil
	case statusNoAccess, statusAuthorization:
		return errView
	}
	return fmt.Errorf("the device answers with error %d", status)
}

// Get asks for objects and returns what they hold, in the same order. What the device
// does not have is a Value that does not exist, and no error. Neither is one object it
// stumbles over, as long as it says something to another: a sensor that is broken does
// not take the rest of the answer with it.
func (c *Client) Get(ctx context.Context, oids ...OID) ([]Value, error) {
	var stumbled error
	out, err := c.get(ctx, oids, &stumbled)
	if err == nil && stumbled != nil && !slices.ContainsFunc(out, Value.Exists) {
		return nil, stumbled
	}
	return out, err
}

func (c *Client) get(ctx context.Context, oids []OID, stumbled *error) ([]Value, error) {
	if len(oids) > maxPerAsk {
		return c.halves(ctx, oids, stumbled)
	}
	q := pdu{kind: pduGet}
	for _, o := range oids {
		q.binds = append(q.binds, Binding{OID: o})
	}
	a, err := c.ask(ctx, q)
	if err != nil {
		return nil, err
	}
	if a.status != 0 {
		// One object is too much for the answer, or unknown to a device that still says
		// so for the whole question: the others are asked apart from it.
		if a.status == statusAuthorization {
			return nil, statusError(a.status)
		}
		if len(oids) > 1 {
			return c.halves(ctx, oids, stumbled)
		}
		if a.status != statusNoSuchName {
			*stumbled = statusError(a.status)
		}
		return make([]Value, len(oids)), nil
	}
	out := make([]Value, len(oids))
	for i, o := range oids {
		for _, b := range a.binds {
			if slices.Equal(b.OID, o) {
				out[i] = b.Value
				break
			}
		}
	}
	return out, nil
}

func (c *Client) halves(ctx context.Context, oids []OID, stumbled *error) ([]Value, error) {
	a, err := c.get(ctx, oids[:len(oids)/2], stumbled)
	if err != nil {
		return nil, err
	}
	b, err := c.get(ctx, oids[len(oids)/2:], stumbled)
	return append(a, b...), err
}

// Walk returns what is below root, at most limit objects of it. cut says that there is
// more, or that the device lost its way: one that names an object again, or an earlier
// one, would be asked forever.
func (c *Client) Walk(ctx context.Context, root OID, limit int) (found []Binding, cut bool, err error) {
	at := root
	for {
		if err := ctx.Err(); err != nil {
			return found, len(found) > 0, err
		}
		q := pdu{kind: pduGetBulk, index: min(c.bulk, limit-len(found)+1), binds: []Binding{{OID: at}}}
		if c.bulk <= 1 {
			q = pdu{kind: pduGetNext, binds: q.binds}
		}
		a, err := c.ask(ctx, q)
		if errors.Is(err, ErrSilent) && c.bulk > 1 && ctx.Err() == nil {
			// Some devices say nothing to a question for many rows, or their answer is too
			// large for the way to here. One row at a time is the last thing to try, and to
			// a device that is gone it costs one question.
			c.bulk, c.tries = 1, 1
			continue
		}
		c.tries = tries
		if err != nil {
			return found, len(found) > 0, err
		}
		switch {
		case a.status == statusNoSuchName && q.kind == pduGetNext:
			return found, false, nil // how older devices say that nothing follows
		case a.status != 0 && a.status != statusAuthorization && c.bulk > 1:
			c.bulk /= 4 // the answer was too large, or the device cannot do this question
			continue
		case a.status != 0:
			return found, len(found) > 0, statusError(a.status)
		}
		if len(a.binds) == 0 {
			return found, len(found) > 0, errMalformed
		}
		c.good = max(c.bulk, 1)
		for _, b := range a.binds {
			if b.Value.tag == tagEndOfMibView || !b.OID.Under(root) {
				return found, false, nil
			}
			if slices.Compare(b.OID, at) <= 0 || len(found) == limit {
				return found, true, nil
			}
			found = append(found, b)
			at = b.OID
		}
	}
}
