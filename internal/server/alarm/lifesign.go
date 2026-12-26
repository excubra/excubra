package alarm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/server/notsent"
)

// The sign of life: as long as this server works, it calls an address every minute. An
// outside watchdog behind that address alarms when the calls stop, because a server
// that is down cannot say so itself.

const (
	lifeEvery   = time.Minute
	lifeFirst   = 15 * time.Second // after the start: the engine has ticked by then
	lifeTimeout = 10 * time.Second
	lifeHops    = 3
	tickLate    = 2 * time.Minute // a tick comes every ten seconds
	passLate    = 5 * time.Minute // a pass may wait for slow mail servers
)

type lifesign struct {
	kick chan struct{}

	mu      sync.Mutex
	lastOK  time.Time
	failing time.Time // since when
	err     string
}

// Life is how the sign of life is doing. The address is a secret of its own kind:
// whoever knows it can keep the watchdog quiet. Only the server's name is shown.
type Life struct {
	Set          bool       `json:"set"`
	Host         string     `json:"host"`
	LastOK       *time.Time `json:"lastOk"`
	FailingSince *time.Time `json:"failingSince"`
	Error        string     `json:"error"`
}

// Life returns how the sign of life is doing.
func (s *Service) Life(ctx context.Context) (Life, error) {
	raw, err := s.Store.Setting(ctx, settingLife)
	if err != nil || raw == "" {
		return Life{}, err
	}
	v := Life{Set: true}
	if u, err := url.Parse(raw); err == nil {
		v.Host = u.Host
	}
	s.life.mu.Lock()
	defer s.life.mu.Unlock()
	if at := s.life.lastOK; !at.IsZero() {
		v.LastOK = &at
	}
	if at := s.life.failing; !at.IsZero() {
		v.FailingSince, v.Error = &at, s.life.err
	}
	return v, nil
}

// SaveLife sets the address, "" switches the sign of life off. The first call goes out
// at once.
func (s *Service) SaveLife(ctx context.Context, raw string) error {
	if raw != "" {
		u, err := address(raw)
		if err != nil {
			return err
		}
		raw = u.String()
	}
	if err := s.Store.SetSetting(ctx, settingLife, raw); err != nil {
		return err
	}
	s.life.mu.Lock()
	s.life.lastOK, s.life.failing, s.life.err = time.Time{}, time.Time{}, ""
	s.life.mu.Unlock()
	select {
	case s.life.kick <- struct{}{}:
	default:
	}
	return nil
}

// RunLife gives the sign of life until ctx ends. It has nothing to do with the alarms
// but the service: neither waits for the other.
func (s *Service) RunLife(ctx context.Context) {
	t := time.NewTimer(lifeFirst)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.life.kick:
		}
		s.signOfLife(ctx)
		t.Reset(lifeEvery)
	}
}

// signOfLife calls the address once, if this server is alive.
func (s *Service) signOfLife(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, lifeTimeout)
	defer cancel()
	raw, err := s.Store.Setting(ctx, settingLife)
	if err == nil && raw == "" {
		return // switched off
	}
	if err == nil {
		if err = s.alive(ctx); err == nil {
			err = s.call(ctx, raw)
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return // the server stops; the watchdog waits longer than a restart takes
	}
	now := s.Now()
	s.life.mu.Lock()
	defer s.life.mu.Unlock()
	if err == nil {
		s.life.lastOK, s.life.failing, s.life.err = now, time.Time{}, ""
		return
	}
	if s.life.failing.IsZero() {
		s.life.failing = now
		s.Log.Warn("sign of life", "err", err)
	}
	s.life.err = err.Error()
}

// alive says what keeps this server from calling itself alive: an engine or an alarm
// pass that stands still, or a database that takes nothing any more.
func (s *Service) alive(ctx context.Context) error {
	now := s.Now()
	late := func(last time.Time, limit time.Duration) bool {
		if last.Before(s.started) {
			last = s.started
		}
		return now.Sub(last) > limit
	}
	if late(s.Engine.TickedAt(), tickLate) {
		return trouble("Der Server prüft gerade nichts, sein Takt steht")
	}
	if late(time.Unix(0, s.ran.Load()), passLate) {
		return trouble("Der Server sieht seine Alarme nicht mehr durch")
	}
	if err := s.Store.SetSetting(ctx, settingLifeAt, now.UTC().Format(time.RFC3339)); err != nil {
		return trouble("Die Datenbank nimmt nichts an")
	}
	return nil
}

func (s *Service) call(ctx context.Context, raw string) error {
	u, err := address(raw)
	if err != nil {
		return err
	}
	c := s.client(u)
	c.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if next.URL.Host != u.Host || next.URL.Scheme != u.Scheme || len(via) > lifeHops {
			return trouble("Die Adresse leitet woandershin um")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return notsent.Why(err)
	}
	req.Header.Set("User-Agent", "excubra")
	resp, err := c.Do(req)
	if err != nil {
		return notsent.Why(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return trouble(fmt.Sprintf("Die Adresse antwortet mit %d", resp.StatusCode))
	}
	return nil
}
