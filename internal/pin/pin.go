// Package pin computes the PIN of the day for the menu on a box's screen (ADR-0043).
// Server and box share a secret and compute the same eight digits from it, so the PIN
// works on a box that has no connection: that is when people stand in front of it.
package pin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Digits is how long a PIN is.
const Digits = 8

const (
	secretLen = 32
	purpose   = "ex0-screen-pin:v1:"
	day       = 24 * 60 * 60
)

// ErrSecret says that a text is no secret of this package.
var ErrSecret = errors.New("pin: not a secret")

// NewSecret makes the secret of one box.
func NewSecret() string {
	b := make([]byte, secretLen)
	if _, err := rand.Read(b); err != nil {
		panic("pin: " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(b)
}

func decode(secret string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(b) != secretLen {
		return nil, ErrSecret
	}
	return b, nil
}

// Valid says whether secret is one.
func Valid(secret string) bool {
	_, err := decode(secret)
	return err == nil
}

// Day is the day a PIN belongs to: days since 1970, in UTC on both sides.
func Day(t time.Time) int64 {
	u := t.Unix()
	if u < 0 {
		return 0
	}
	return u / day
}

// Start is when a day's PIN begins to hold; the one of the next day ends it.
func Start(d int64) time.Time { return time.Unix(d*day, 0).UTC() }

// Code is the PIN of one day.
func Code(secret string, d int64) (string, error) {
	key, err := decode(secret)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(m, "%s%d", purpose, d)
	return fmt.Sprintf("%0*d", Digits, binary.BigEndian.Uint64(m.Sum(nil))%100_000_000), nil
}

// grace is how far the two clocks may be apart around midnight.
const grace = 10 * time.Minute

// Check says whether code is the PIN at now, or was it a moment ago or will be in one.
func Check(secret, code string, now time.Time) bool {
	ok := 0
	for _, at := range []time.Time{now, now.Add(-grace), now.Add(grace)} {
		want, err := Code(secret, Day(at))
		if err != nil {
			return false
		}
		ok |= subtle.ConstantTimeCompare([]byte(want), []byte(code))
	}
	return ok == 1
}
