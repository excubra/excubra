// Package alarm tells people directly what the engine reported (ADR-0029): by mail
// and by push, without the CRM in between, and it tells an outside watchdog every
// minute that this server is alive. It decides nothing about outages: it takes the
// events the engine publishes, waits a few minutes, asks the engine whether the thing
// is still gone, and writes once to everybody who wants to hear.
//
// Nothing here is on until a person adds a recipient or a sign-of-life address in the
// console.
package alarm

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/viico-labs/excubra/internal/event"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
)

// The kinds of problems that alarm.
const (
	KindBox      = "box"      // a box went silent
	KindHost     = "host"     // a monitored device is down
	KindSecurity = "security" // a critical security alert
	KindSource   = "source"   // an application that reports itself stopped doing so (ADR-0023)
	KindDevice   = "device"   // a device never seen at the site before, where the site says so
)

// Every is how often the alarms are looked through: the engine's own beat.
const Every = 10 * time.Second

const (
	defaultDelay = 5                  // minutes
	maxDelay     = 60                 // minutes
	gap          = time.Minute        // between two alarms to one person; what comes meanwhile goes together
	giveUp       = time.Hour          // how long a message is tried
	stale        = 7 * 24 * time.Hour // after that neither an alert nor an all-clear is news
	unfound      = 24 * time.Hour     // how long an alert counts whose finding nobody finds
	settled      = 24 * time.Hour     // after its first device a site knows what belongs to it
	maxNew       = 20                 // unknown devices of a site in an hour that are told of
	keep         = 30 * 24 * time.Hour
	sendTimeout  = 20 * time.Second
	maxTogether  = 8 // recipients written to at the same time
)

// Engine is what the alarms ask the engine.
type Engine interface {
	HostAway(hostID, siteID string) core.Away
	BoxAway(boxID, siteID string) core.Away
	SiteInMaintenance(tenantID, siteID string) bool
	ListeningSince() time.Time
	TickedAt() time.Time
	Zone() *time.Location
}

// Service holds the alarms and the sign of life.
type Service struct {
	Store  *store.Store
	Engine Engine
	Log    *slog.Logger
	Now    func() time.Time
	Base   string // where the console is, for the link in a message

	roots   *x509.CertPool // tests only: who may sign a mail or push server
	started time.Time
	ran     atomic.Int64 // when the last pass went through, unix nanoseconds

	pass   sync.Mutex // one pass at a time; Take never waits for it
	pruned time.Time  // under pass: when old alarms were last forgotten
	life   lifesign
}

// New returns the service. The engine is set once it is loaded: loading it needs the
// publisher this service is part of.
func New(st *store.Store, base string, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{Store: st, Log: log, Now: time.Now, Base: base, started: time.Now(), life: lifesign{kick: make(chan struct{}, 1)}}
}

// Also returns a publisher that hands every event to next and to the alarms, to one
// also when the other fails. The engine publishes again what failed, and both make one
// thing of an event they have seen.
func Also(next core.Publisher, s *Service) core.Publisher { return also{next, s} }

type also struct {
	next core.Publisher
	s    *Service
}

func (a also) Publish(ctx context.Context, ev event.Event) error {
	return errors.Join(a.next.Publish(ctx, ev), a.s.Take(ctx, ev))
}

// ---- settings -------------------------------------------------------------------------

// Settings say what alarms, when, and how much a message says.
type Settings struct {
	Box      bool `json:"box"`
	Host     bool `json:"host"`
	Security bool `json:"security"`
	Source   bool `json:"source"`
	Delay    int  `json:"delay"` // minutes a problem lasts before anybody is told
	Names    bool `json:"names"` // customer, site and device in the message, not only how many
}

const (
	settingAlarm  = "alarm.settings"
	settingMail   = "alarm.smtp_secret"     // the mail server with its password, sealed like every setting with this suffix
	settingLife   = "alarm.lifesign_secret" // the address of the watchdog
	settingLifeAt = "alarm.lifesign_at"
)

func (s Settings) tells(kind string) bool {
	switch kind {
	case KindBox:
		return s.Box
	case KindHost:
		return s.Host
	case KindSecurity:
		return s.Security
	case KindSource:
		return s.Source
	case KindDevice:
		return true // the switch is at the site, and Take asked it
	}
	return false
}

// Settings returns what is set; before anybody set anything, everything alarms after
// five minutes and no message names a customer.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	set := Settings{Box: true, Host: true, Security: true, Source: true, Delay: defaultDelay}
	err := s.loadJSON(ctx, settingAlarm, &set)
	return set, err
}

// SaveSettings stores them.
func (s *Service) SaveSettings(ctx context.Context, set Settings) error {
	if set.Delay < 0 || set.Delay > maxDelay {
		return Refused("Die Wartezeit liegt zwischen 0 und 60 Minuten.")
	}
	return s.saveJSON(ctx, settingAlarm, set)
}

// loadJSON reads a setting into v, which stays as it is when nothing is set.
func (s *Service) loadJSON(ctx context.Context, key string, v any) error {
	raw, err := s.Store.Setting(ctx, key)
	if err != nil || raw == "" {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Service) saveJSON(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, key, string(b))
}

// Refused is an input that cannot be taken, in the words the console shows.
type Refused string

func (r Refused) Error() string { return string(r) }

// ---- intake ---------------------------------------------------------------------------

// Take keeps what an event says about a problem. The engine calls it in the middle of
// its own work, so it asks the store and nobody else. An event it has seen changes
// nothing, and without a recipient it keeps nothing.
func (s *Service) Take(ctx context.Context, ev event.Event) error {
	p := store.AlarmProblem{EventID: ev.ID, TenantID: ev.TenantID, SiteID: ev.SiteID, Since: ev.OccurredAt, ReportedAt: ev.OccurredAt, WaitFrom: ev.OccurredAt}
	if ev.Since != nil {
		p.Since = *ev.Since
	}
	rule, _ := ev.Details["rule"].(string)
	switch ev.Type {
	case event.BoxBack:
		return s.Store.AlarmTargetBack(ctx, KindBox, ev.BoxID, ev.OccurredAt)
	case event.HostUp:
		return s.Store.AlarmTargetBack(ctx, KindHost, ev.HostID, ev.OccurredAt)
	case event.BoxSilent:
		p.Kind, p.TargetID = KindBox, ev.BoxID
	case event.HostDown:
		p.Kind, p.TargetID = KindHost, ev.HostID
	case event.SecurityAlert:
		p.Kind, p.TargetID = KindSecurity, ev.DeviceID
		if rule == ruleSourceSilent {
			p.Kind = KindSource
		} else if ev.Severity != event.Critical {
			return nil
		}
	case event.DeviceNew:
		if unknown, err := s.unknownDevice(ctx, ev); err != nil || !unknown {
			return err
		}
		p.Kind, p.TargetID = KindDevice, ev.DeviceID
	default:
		return nil
	}
	if wanted, err := s.wanted(ctx, p.Kind); err != nil || !wanted {
		return err
	}
	switch p.Kind {
	case KindSource:
		if dev, err := s.Store.Device(ctx, ev.DeviceID); err == nil && dev.LastSeen.Before(p.Since) {
			p.Since = dev.LastSeen
		}
	case KindSecurity:
		key, _ := ev.Details["key"].(string)
		var err error
		if p.FindingID, err = s.Store.FindingOpenedAt(ctx, ev.DeviceID, rule, key, ev.OccurredAt); err != nil {
			return err
		}
	}
	return s.Store.OpenAlarmProblem(ctx, p, p.Kind != KindSecurity && p.Kind != KindDevice)
}

// ruleSourceSilent is the rule behind the alert for a source that stopped reporting.
const ruleSourceSilent = "app.silent"

// unknownDevice says whether a new device is one to tell about: the site wants to know, the
// device was never here before, and the site had a day to show what belongs to it.
func (s *Service) unknownDevice(ctx context.Context, ev event.Event) (bool, error) {
	if ev.Since == nil || ev.OccurredAt.Sub(*ev.Since) > time.Minute {
		return false, nil // it was gone and is back
	}
	site, err := s.Store.Site(ctx, ev.SiteID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !site.NewDeviceAlarm) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	first, err := s.Store.SiteKnownSince(ctx, ev.SiteID)
	if err != nil || first.IsZero() || ev.OccurredAt.Sub(first) < settled {
		return false, err
	}
	// a device that invents an address a second would otherwise be a message a minute, for days
	n, err := s.Store.AlarmProblemsSince(ctx, KindDevice, ev.SiteID, ev.OccurredAt.Add(-time.Hour))
	return err == nil && n < maxNew, err
}

// wanted says whether there is anybody to tell about this kind of problem. Whether somebody
// hears about this customer does not matter: the customer may be given to them while it lasts.
func (s *Service) wanted(ctx context.Context, kind string) (bool, error) {
	rs, err := s.Store.AlarmRecipients(ctx)
	if err != nil {
		return false, err
	}
	for _, r := range rs {
		if r.Enabled {
			set, err := s.Settings(ctx)
			return set.tells(kind), err
		}
	}
	return false, nil
}
