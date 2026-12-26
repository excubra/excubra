package agent

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/viico-labs/excubra/internal/agent/syslogd"
	"github.com/viico-labs/excubra/internal/wire"
)

// serverClock is what the server's clock said, and when that was on the box's own,
// which runs on evenly even when somebody sets it.
type serverClock struct {
	server, local time.Time
}

// serverNow is the server's time as far as the box knows it. A box may have no
// battery for its clock, and a line that is stamped an hour off is found by nobody.
// Within two seconds the box trusts itself: the difference is the way there and back.
func (a *Agent) serverNow() time.Time {
	now := a.now()
	ref := a.clock.Load()
	if ref == nil {
		return now
	}
	if est := ref.server.Add(now.Sub(ref.local)); est.Sub(now).Abs() > 2*time.Second {
		return est
	}
	return now
}

// newSyslog builds the collector of the devices' logs (ADR-0030).
func (a *Agent) newSyslog() *syslogd.Collector {
	c := syslogd.New(a.log, a.st.Dir)
	c.Clock = a.serverNow
	c.Ready = a.hbOK.Load
	c.Note = a.note
	c.Blocked = syslogd.FirewallBlocks
	c.MACs = func() map[string]string {
		addrs := a.disc.Table.Addresses()
		out := make(map[string]string, len(addrs))
		for _, ad := range addrs {
			out[ad.IP] = ad.MAC
		}
		return out
	}
	c.Send = func(ctx context.Context, body []byte) (wire.SyslogResponse, error) {
		ctx, cancel := context.WithTimeout(ctx, requestTimeout)
		defer cancel()
		resp, err := a.client.Load().Syslog(ctx, body)
		return resp, syslogError(err)
	}
	return c
}

// syslogError tells the collector what an answer means for the batch.
func syslogError(err error) error {
	var se *ServerError
	if !errors.As(err, &se) {
		return err // the line, a timeout: try again
	}
	switch {
	case se.Code == wire.ErrSyslogOff:
		return syslogd.ErrOff
	case se.Status == http.StatusBadRequest, se.Status == http.StatusRequestEntityTooLarge, se.Status == http.StatusUnprocessableEntity:
		return syslogd.ErrRefused
	case se.Status == http.StatusTooManyRequests:
		return &syslogd.Wait{After: se.RetryAfter}
	}
	return err
}
