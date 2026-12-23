package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// The logs of the devices in a customer's LAN (ADR-0030): they send syslog to the
// box, the box sends it here in batches of its own, apart from the heartbeat.

// SyslogConfig switches the box's log collector on: UDP and TCP port 514 on the
// LAN address. Off until a person switches it on for the site.
type SyslogConfig struct {
	Enabled bool `json:"enabled"`
	// Key names what is being collected. It changes with the site and every time the
	// switch goes on. The box puts it on every batch and throws away what it still
	// holds under another one, so nothing of one customer, and nothing from before a
	// switch-off, ever arrives under the next key. It names no customer and chooses
	// none: tenant and site come from the box's certificate and assignment.
	Key string `json:"key,omitempty"`
	// Local are networks outside RFC 1918 that the site's operator declared to be
	// its LAN (ADR-0024): their devices may send like those with private addresses.
	Local []string `json:"local,omitempty"`
}

// SyslogReport is the log collector's state and its counters since the last
// acknowledged heartbeat.
type SyslogReport struct {
	Listening   string `json:"listening,omitempty"`    // "192.168.1.9:514", or "" when it does not
	Error       string `json:"error,omitempty"`        // why it does not listen
	Blocked     bool   `json:"blocked,omitempty"`      // the box's own firewall does not let port 514 through
	Received    int    `json:"received,omitempty"`     // lines taken
	Limited     int    `json:"limited,omitempty"`      // lines dropped because a sender, or all together, were too fast
	Lost        int    `json:"lost,omitempty"`         // lines dropped, oldest first, because the box's buffer was full
	Over        int    `json:"over,omitempty"`         // lines dropped because the customer's daily volume was used up
	Refused     int    `json:"refused,omitempty"`      // lines and connections from outside the LAN
	Queued      int    `json:"queued,omitempty"`       // lines waiting on the box now
	QueuedBytes int64  `json:"queued_bytes,omitempty"` // and their size, packed
}

// Limits of POST /v1/syslog.
const (
	MaxSyslogText    = 8 << 10 // bytes of one line's text; a longer one is cut
	MaxSyslogName    = 100     // characters of the host, the application and the time a device writes
	MaxSyslogLines   = 5000    // lines per batch
	MaxSyslogSenders = 512     // senders per batch
	MaxSyslogBody    = 1 << 20 // bytes of a batch as it travels, packed
	MaxSyslogBatch   = 4 << 20 // bytes of a batch once unpacked
)

// SyslogBatch is POST /v1/syslog: JSON, packed with gzip.
type SyslogBatch struct {
	Key string `json:"key"` // SyslogConfig.Key under which the lines were collected
	// Epoch and Seq name the batch: the epoch is random and new with every start of
	// the agent, the number counts up within it. A batch whose answer was lost comes
	// again under the same name and is stored once.
	Epoch   string        `json:"epoch"`
	Seq     int64         `json:"seq"`
	Senders SyslogSenders `json:"senders"`
	Lines   SyslogLines   `json:"lines"`
}

// SyslogSender is one address lines came from, and the MAC the discovery knows for it.
type SyslogSender struct {
	IP  string `json:"ip"`
	MAC string `json:"mac,omitempty"`
}

// SyslogLine is one line a device sent.
type SyslogLine struct {
	From     int    `json:"f"`           // index into Senders
	At       int64  `json:"t"`           // when the box got it: milliseconds since 1970, on the server's clock as far as the box knows it
	Severity int    `json:"s"`           // 0 emergency … 7 debug
	Host     string `json:"h,omitempty"` // what the sender calls itself
	App      string `json:"a,omitempty"` // the program, the FortiGate log type
	Stamp    string `json:"d,omitempty"` // the time as the device wrote it
	Text     string `json:"m"`
}

// SyslogResponse is the answer to a batch.
type SyslogResponse struct {
	Stored int `json:"stored"`
	Over   int `json:"over,omitempty"` // lines not stored: the customer's daily volume is used up
	// PauseS asks the box to drop new lines at its door for this long before it
	// tries again: sending what will not be stored helps nobody.
	PauseS int `json:"pause_s,omitempty"`
}

// SyslogSenders and SyslogLines decode with a limit: four megabytes of "{}," would
// otherwise become a list many times that size in memory.
type (
	SyslogSenders []SyslogSender
	SyslogLines   []SyslogLine
)

// UnmarshalJSON decodes at most MaxSyslogSenders.
func (l *SyslogSenders) UnmarshalJSON(b []byte) (err error) {
	*l, err = bounded[SyslogSender](b, MaxSyslogSenders)
	return err
}

// UnmarshalJSON decodes at most MaxSyslogLines.
func (l *SyslogLines) UnmarshalJSON(b []byte) (err error) {
	*l, err = bounded[SyslogLine](b, MaxSyslogLines)
	return err
}

func bounded[T any](b []byte, limit int) ([]T, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	open, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if open == nil {
		return nil, nil // null
	}
	if open != json.Delim('[') {
		return nil, fmt.Errorf("wire: a list, not %v", open)
	}
	var out []T
	for dec.More() {
		if len(out) == limit {
			return nil, fmt.Errorf("wire: more than %d entries", limit)
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
