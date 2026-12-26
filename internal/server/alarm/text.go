package alarm

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/store"
)

// What a message says (ADR-0029 §4). It leaves the house, and it is read on a phone:
// how many, since when, and where to look. With names it also says who and what, but
// never an address and never what a finding found.

// message is one message, ready for any channel.
type message struct {
	id    string // the same for every attempt
	kind  string
	title string
	lines []string
	link  string
	at    time.Time
}

const kindTest = "test"

// text is the message as plain text.
func (m message) text() string {
	return strings.Join(append(append([]string{}, m.lines...), m.link), "\n")
}

const (
	maxLines = 20 // of single problems in one message
	maxLabel = 60 // of a name in it, in characters
	stamp    = "02.01.2006 15:04"
)

func (s *Service) compose(ctx context.Context, set Settings, m store.AlarmMessage, ps []problem, now time.Time) message {
	out := message{id: m.ID, kind: m.Kind, title: headline(m.Kind, ps), link: s.Base + "/", at: now}
	if set.Names {
		who := s.names(ctx)
		loc := s.Engine.Zone()
		seen := map[string]bool{}
		for _, p := range ps {
			if p.Kind != KindSecurity && p.Kind != KindDevice {
				if seen[p.target()] {
					continue // it was away twice and is back once
				}
				seen[p.target()] = true
			}
			where, what := who.line(ctx, m.Kind, p)
			at := p.Since
			if m.Kind == store.AlarmClear {
				at = p.OverAt
			}
			word := ", seit "
			if p.Kind == KindSecurity || p.Kind == KindDevice {
				word = ", "
			}
			out.lines = append(out.lines, where+what+word+at.In(loc).Format("02.01. 15:04"))
			if len(ps) == 1 {
				out.title = "EX0: " + what
			}
		}
		slices.Sort(out.lines) // one customer after the other
		if n := len(out.lines); n > maxLines {
			out.lines = append(out.lines[:maxLines], fmt.Sprintf("und %d weitere", n-maxLines))
		}
	}
	out.lines = append(out.lines, "Stand "+now.In(s.Engine.Zone()).Format(stamp))
	return out
}

// headline counts: "EX0: 2 Störungen, 1 Sicherheitsalarm", "EX0: 2 wieder da".
func headline(kind string, ps []problem) string {
	things := map[string]bool{}
	alerts, unknown := 0, 0
	for _, p := range ps {
		switch p.Kind {
		case KindSecurity:
			alerts++
		case KindDevice:
			unknown++
		default:
			things[p.target()] = true
		}
	}
	if kind == store.AlarmClear {
		return fmt.Sprintf("EX0: %d wieder da", len(things))
	}
	var parts []string
	if n := len(things); n > 0 {
		parts = append(parts, count(n, "Störung", "Störungen"))
	}
	if alerts > 0 {
		parts = append(parts, count(alerts, "Sicherheitsalarm", "Sicherheitsalarme"))
	}
	if unknown > 0 {
		parts = append(parts, count(unknown, "unbekanntes Gerät", "unbekannte Geräte"))
	}
	return "EX0: " + strings.Join(parts, ", ")
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// directory names customers, sites and things.
type directory struct {
	st      *store.Store
	tenants map[string]string
	sites   map[string]string
}

func (s *Service) names(ctx context.Context) directory {
	d := directory{st: s.Store, tenants: map[string]string{}, sites: map[string]string{}}
	if ts, err := s.Store.Tenants(ctx); err == nil {
		for _, t := range ts {
			d.tenants[t.ID] = t.Name
		}
	}
	if ss, err := s.Store.Sites(ctx, ""); err == nil {
		for _, x := range ss {
			d.sites[x.ID] = x.Name
		}
	}
	return d
}

// line says where a problem is and what it is.
func (d directory) line(ctx context.Context, kind string, p problem) (where, what string) {
	for _, n := range []string{d.tenants[p.TenantID], d.sites[p.SiteID]} {
		if n = label(n); n != "" {
			if where != "" {
				where += " · "
			}
			where += n
		}
	}
	if where != "" {
		where += ": "
	}
	back := kind == store.AlarmClear
	switch p.Kind {
	case KindBox:
		name := "Box"
		if b, err := d.st.Box(ctx, p.TargetID); err == nil && label(b.Name) != "" {
			name += " " + label(b.Name)
		}
		if back {
			return where, name + " ist wieder da"
		}
		return where, name + " schweigt"
	case KindHost:
		name := "Gerät ohne Namen"
		if h, err := d.st.Host(ctx, p.TargetID); err == nil && label(h.Name) != "" {
			name = label(h.Name)
		}
		if back {
			return where, name + " antwortet wieder"
		}
		return where, name + " antwortet nicht"
	case KindSource:
		name := d.device(ctx, p.TargetID)
		if back {
			return where, name + " meldet sich wieder"
		}
		return where, name + " meldet sich nicht"
	case KindDevice:
		return where, "Unbekanntes Gerät, " + d.stranger(ctx, p.TargetID)
	}
	return where, "Sicherheitsalarm, " + d.device(ctx, p.TargetID)
}

// stranger is an unknown device by its own name, or by who made it.
func (d directory) stranger(ctx context.Context, id string) string {
	if dev, err := d.st.Device(ctx, id); err == nil {
		for _, n := range []string{dev.GuestName, dev.Hostname, dev.Vendor} {
			if n = label(n); n != "" {
				return n
			}
		}
	}
	return "ohne Namen"
}

func (d directory) device(ctx context.Context, id string) string {
	if dev, err := d.st.Device(ctx, id); err == nil {
		for _, n := range []string{dev.GuestName, dev.Hostname} {
			if n = label(n); n != "" {
				return n
			}
		}
	}
	return "Gerät ohne Namen"
}

// label is a name as a message carries it: one plain line without anything that is an
// address. A device in a customer's network chose it.
func label(name string) string { return observed.WithoutAddress(name, maxLabel) }
