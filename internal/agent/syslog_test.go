package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/agent/syslogd"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// The whole way: a person switches the site on, the box learns it with its next
// heartbeat, a device sends a line, the line is in the store under the right customer
// at the right time, although the box's clock is an hour ahead. Switched off, the port
// is shut and the server takes no more.
func TestDeviceLogsReachTheServer(t *testing.T) {
	w := newWorld(t)
	a := w.agent()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := w.eng.AssignBox(ctx, a.st.BoxID, "site_a", "test"); err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return time.Now().Add(time.Hour) }
	addr := make(chan string, 1)
	a.syslog.LAN = func() string { return "127.0.0.1" }
	a.syslog.Blocked = nil
	a.syslog.ListenPacket = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		if err == nil {
			addr <- pc.LocalAddr().String()
		}
		return pc, err
	}
	a.syslog.Listen = func(ctx context.Context, network, _ string) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, network, "127.0.0.1:0")
	}
	done := make(chan struct{})
	go func() { defer close(done); a.syslog.Run(ctx) }()

	a.heartbeat(ctx)
	select {
	case <-addr:
		t.Fatal("it listens before anybody switched it on")
	case <-time.After(100 * time.Millisecond):
	}
	if b, _ := w.st.Box(ctx, a.st.BoxID); b.Syslog == nil {
		t.Fatal("the server does not learn that this agent can do it")
	}
	if err := w.eng.SetSiteSyslog(ctx, "site_a", true, false, "test"); err != nil {
		t.Fatal(err)
	}
	a.heartbeat(ctx)
	conn, err := net.Dial("udp4", <-addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("<11>Oct 11 22:14:15 fw kernel: link down")); err != nil {
		t.Fatal(err)
	}
	q := store.SyslogQuery{TenantID: "ten_a", SiteID: "site_a", Ref: "127.0.0.1", From: time.Now().Add(-time.Hour), To: time.Now().Add(3 * time.Hour), Severity: 7, Limit: 10}
	var got []store.SyslogRow
	for range 300 {
		p, err := w.st.SyslogLines(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if got = p.Lines; len(got) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(got) != 1 || got[0].Text != "link down" || got[0].Host != "fw" || got[0].App != "kernel" || got[0].Severity != 3 {
		t.Fatalf("stored: %+v", got)
	}
	if off := time.Since(got[0].At).Abs(); off > time.Minute {
		t.Errorf("the line is %s off", off)
	}

	if err := w.eng.SetSiteSyslog(ctx, "site_a", false, true, "test"); err != nil {
		t.Fatal(err)
	}
	a.heartbeat(ctx)
	for range 300 {
		if a.syslog.Drain().Listening == "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r := a.syslog.Drain(); r.Listening != "" {
		t.Fatalf("switched off it still listens: %+v", r)
	}
	if days, _ := w.st.SyslogDays("ten_a"); len(days) != 0 {
		t.Fatalf("deleted, and there is %v", days)
	}
	cancel()
	<-done
}

func TestSyslogError(t *testing.T) {
	var wait *syslogd.Wait
	for _, c := range []struct {
		in   error
		want func(error) bool
	}{
		{nil, func(err error) bool { return err == nil }},
		{errors.New("timeout"), func(err error) bool { return strings.Contains(err.Error(), "timeout") }},
		{&ServerError{Status: http.StatusConflict, Code: wire.ErrSyslogOff}, func(err error) bool { return errors.Is(err, syslogd.ErrOff) }},
		{&ServerError{Status: http.StatusBadRequest}, func(err error) bool { return errors.Is(err, syslogd.ErrRefused) }},
		{&ServerError{Status: http.StatusRequestEntityTooLarge}, func(err error) bool { return errors.Is(err, syslogd.ErrRefused) }},
		{&ServerError{Status: http.StatusTooManyRequests, RetryAfter: 7 * time.Second}, func(err error) bool { return errors.As(err, &wait) && wait.After == 7*time.Second }},
		{&ServerError{Status: http.StatusNotFound}, func(err error) bool { // an older server: the lines wait, nothing breaks
			return !errors.Is(err, syslogd.ErrOff) && !errors.Is(err, syslogd.ErrRefused)
		}},
		{&ServerError{Status: http.StatusInternalServerError}, func(err error) bool { return !errors.Is(err, syslogd.ErrRefused) }},
	} {
		if got := syslogError(c.in); !c.want(got) {
			t.Errorf("%v became %v", c.in, got)
		}
	}
}
