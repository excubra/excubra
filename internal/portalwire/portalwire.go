// Package portalwire is what the server tells the customer's portal, and how it proves that
// it was the server (ADR-0037). The server sends, the portal answers with a few words about
// its accounts, and nothing else passes between them.
//
// What is not in these types does not leave the server: no address, no MAC, no version, no
// text of a finding.
package portalwire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Version of the messages; both ends speak the same one.
const Version = 1

// Where and how a message travels.
const (
	Path            = "/in"
	HeadHeader      = "X-Ex0-Head"
	SignatureHeader = "X-Ex0-Signature"
	ProgramHeader   = "X-Ex0-Program" // of an answer: which program the portal runs, see Program
	MaxBody         = 4 << 20
	maxHead         = 2 << 10
	context         = "ex0-portal-v1\n" // so that a signature made for this is good for nothing else
)

// Head travels in a header of the request, signed. It says enough about the body that the
// portal reads not a byte of one the server did not send.
type Head struct {
	V   int       `json:"v"`
	To  string    `json:"to"`  // host[:port] of the portal it is meant for
	Seq int64     `json:"seq"` // grows with every message; the portal takes none twice
	At  time.Time `json:"at"`
	Len int       `json:"len"`
	Sum []byte    `json:"sum"` // SHA-256 of the body
	// Release is a newer program for the portal, if the server knows one.
	Release *Release `json:"release,omitempty"`
}

// Release is a program the portal may fetch. Whether it is one of ours says its own
// signature, made with the release key, which the server does not have (ADR-0006).
type Release struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// Program is what the portal says about itself: "0.22.0 linux/amd64", and the version it
// tried and gave up, if there is one: "0.22.0 linux/amd64 0.23.0".
type Program struct {
	Version string
	OS      string
	Arch    string
	GaveUp  string
}

func (p Program) String() string {
	return strings.TrimSpace(p.Version + " " + p.OS + "/" + p.Arch + " " + p.GaveUp)
}

var programRe = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+[-+.0-9A-Za-z]{0,40}) ([a-z0-9]{1,20})/([a-z0-9]{1,20})(?: ([0-9]+\.[0-9]+\.[0-9]+[-+.0-9A-Za-z]{0,40}))?$`)

// ParseProgram reads what a portal said. It stands in the open, so what it says has to look
// like a version and nothing else.
func ParseProgram(s string) (Program, bool) {
	m := programRe.FindStringSubmatch(s)
	if m == nil {
		return Program{}, false
	}
	return Program{Version: m[1], OS: m[2], Arch: m[3], GaveUp: m[4]}, true
}

// Message is the body: one of its three parts.
type Message struct {
	Roster   *Roster   `json:"roster,omitempty"`
	Customer *Customer `json:"customer,omitempty"`
	Report   *Report   `json:"report,omitempty"`
}

// Roster is everybody who is in the portal. Whoever is not in it is removed.
type Roster struct {
	Operator  string    `json:"operator"` // who runs EX0 for these customers, "" for nobody named
	Phone     string    `json:"phone"`
	Mail      string    `json:"mail"`
	Imprint   string    `json:"imprint"` // addresses of the operator's own pages, "" for none
	Privacy   string    `json:"privacy"`
	Customers []Named   `json:"customers"`
	Accounts  []Account `json:"accounts"`
}

// Named is a customer.
type Named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Account is a person who may sign in. Invite is the hash of the code in their invitation;
// another one than before means: start over.
type Account struct {
	ID       string    `json:"id"`
	Customer string    `json:"customer"`
	Name     string    `json:"name"`
	Mail     string    `json:"mail"`
	Invite   string    `json:"invite"`
	Until    time.Time `json:"until"`
	Open     bool      `json:"open"` // the invitation may still be taken up
}

// Customer is how things stand at one customer.
type Customer struct {
	ID      string   `json:"id"`
	Shows   Shows    `json:"shows"`
	Package *Package `json:"package,omitempty"`
	Points  int      `json:"points"`  // open points of the prevention list
	Signals int      `json:"signals"` // attack signals of the last 30 days
	From    string   `json:"from"`    // the day System.Days begins with, YYYY-MM-DD
	Sites   []Site   `json:"sites"`
}

// Shows is what of it the customer gets to see: what they booked.
type Shows struct {
	Devices bool `json:"devices"`
	Reports bool `json:"reports"`
	Points  bool `json:"points"`
	Signals bool `json:"signals"`
}

// Package is what the customer booked.
type Package struct {
	Name      string     `json:"name"`
	Functions []Function `json:"functions"`
	Extras    []string   `json:"extras,omitempty"`
}

// Function is a part of the package. State is on, part, off or service (package booking).
type Function struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	What  string `json:"what"`
	State string `json:"state"`
	Sites int    `json:"sites,omitempty"`
	Of    int    `json:"of,omitempty"`
}

// States of a site.
const (
	SiteOK     = "ok"
	SiteDown   = "down"   // something is out
	SiteSilent = "silent" // EX0 cannot see the site
	SiteQuiet  = "quiet"  // it cannot, and that is fine right now
	SiteSetup  = "setup"  // there is no box yet
	SiteOff    = "off"    // there was one, and nobody watches any more
)

// Site is one location.
type Site struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	State    string     `json:"state"`
	Since    *time.Time `json:"since,omitempty"` // of silent
	Systems  []System   `json:"systems"`
	Outages  []Outage   `json:"outages"` // newest first
	Silences []Outage   `json:"silences"`
	Devices  []Device   `json:"devices"`
	Mobile   int        `json:"mobile"` // phones and tablets: how many, not whose
}

// System is something that is watched. State is a class of core.HostView.
type System struct {
	Name  string     `json:"name"`
	Kind  string     `json:"kind"`
	State string     `json:"state"`
	Since *time.Time `json:"since,omitempty"` // of down
	Hours string     `json:"hours,omitempty"` // when it is meant to run
	Up    float64    `json:"up"`              // percent of the time since From
	Seen  bool       `json:"seen"`            // it was measured at all
	Days  []int      `json:"days"`            // minutes down per day, -1 for a day without a measurement
}

// Outage is a stretch of time in which something was out.
type Outage struct {
	Name string    `json:"name"`
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	Open bool      `json:"open"`
	Lost bool      `json:"lost,omitempty"` // of open: nobody can tell right now whether it goes on
	Secs int64     `json:"secs"`
}

// Device is something in the network.
type Device struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Vendor string `json:"vendor"`
}

// Report is one month, cut down by report.Monthly.Public.
type Report struct {
	Customer string          `json:"customer"`
	Month    string          `json:"month"` // 2026-11
	Body     json.RawMessage `json:"body"`
}

// Reply is the answer to a roster.
type Reply struct {
	Accounts []Seen `json:"accounts"`
}

// Seen is what the portal knows about an account.
type Seen struct {
	ID     string     `json:"id"`
	Invite string     `json:"invite"` // the invitation it speaks of
	Active bool       `json:"active"`
	Last   *time.Time `json:"last,omitempty"`
}

// ErrKey is a key that is none.
var ErrKey = errors.New("portalwire: not an Ed25519 key in base64")

// Seal makes both headers for a body; the head it takes says where to, which number and when.
func Seal(key ed25519.PrivateKey, h Head, body []byte) (head, signature string, err error) {
	sum := sha256.Sum256(body)
	h.V, h.Len, h.Sum = Version, len(body), sum[:]
	raw, err := json.Marshal(h)
	if err != nil {
		return "", "", err
	}
	head = Text(raw)
	return head, Sign(key, head), nil
}

// Sign is the value of SignatureHeader for a head.
func Sign(key ed25519.PrivateKey, head string) string {
	return Text(ed25519.Sign(key, []byte(context+head)))
}

// Open reads a head, if the holder of the key signed it. Of a version this program does not
// speak, only V, To, At and Release mean something: these stay what they are for good, so
// that a portal that understands nothing else any more still gets its update.
func Open(key ed25519.PublicKey, head, signature string) (Head, bool) {
	var h Head
	if head == "" || len(head) > maxHead || len(signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) || len(key) != ed25519.PublicKeySize {
		return h, false
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(key, []byte(context+head), sig) {
		return h, false
	}
	raw, err := base64.StdEncoding.DecodeString(head)
	if err != nil {
		return h, false
	}
	var v struct{ V int }
	if json.Unmarshal(raw, &v) != nil {
		return h, false
	}
	if v.V != Version {
		var few struct {
			To      string    `json:"to"`
			At      time.Time `json:"at"`
			Release *Release  `json:"release"`
		}
		if json.Unmarshal(raw, &few) != nil {
			return Head{V: v.V}, true
		}
		return Head{V: v.V, To: few.To, At: few.At, Release: few.Release}, true
	}
	return h, json.Unmarshal(raw, &h) == nil
}

// Fits says whether the body is the one the head speaks of.
func (h Head) Fits(body []byte) bool {
	sum := sha256.Sum256(body)
	return len(body) == h.Len && string(sum[:]) == string(h.Sum)
}

// Host is what a portal is called in a head: the host of its address, with the port only
// where it is not the usual one.
func Host(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if p := u.Port(); (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") {
		return strings.TrimSuffix(host, ":"+p)
	}
	return host
}

// PublicKey reads the key as the console shows it.
func PublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrKey
	}
	return raw, nil
}

// PrivateKey reads the key as the server stores it: its seed.
func PrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, ErrKey
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// Text is a key as it is stored or shown.
func Text(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }
