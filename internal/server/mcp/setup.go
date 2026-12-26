package mcp

// The three things a person had to click before a box could be born: a
// customer, a site, an enrollment key. They are setup, not action on a
// customer's systems — nothing here reaches a customer network, and the key is
// made on the server exactly as the console makes it (ADR-0017: the box assigns
// itself from the key, never from anything it sends). So a session may do them,
// audited under the actor it runs as.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/server/geocode"
	"github.com/viico-labs/excubra/internal/server/installer"
	"github.com/viico-labs/excubra/internal/server/remote"
	"github.com/viico-labs/excubra/internal/server/store"
)

const (
	keyDaysDefault = 30
	keyDaysMax     = 365
)

// createTenant makes a customer the way the console does — and, because a
// session is an AI (ADR-0019), only with the customer's written consent to the
// AI assessment on the record: the tenant comes out on "facts", the sentence
// goes into the audit log, and the session can go on. Without consent the
// customer is made in the console, by a person.
func (s *Server) createTenant(ctx context.Context, slug, name, consent string) (string, error) {
	tid, err := id.FromSlug("ten", slug)
	if err != nil {
		return "", errors.New("Kürzel: a-z, 0-9, Bindestrich, 1-40 Zeichen")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("name required")
	}
	consent = strings.TrimSpace(consent)
	if len(consent) < 12 {
		return "", errors.New("consent: Ohne schriftliche Zustimmung des Kunden zur KI-Auswertung legt ein Mensch den Kunden in der Konsole an (ADR-0019). Mit Zustimmung: wer hat wann zugestimmt, wo liegt sie (Vertrag, AVV) — ein Satz")
	}
	if _, err := s.Store.Tenant(ctx, tid); err == nil {
		return "", fmt.Errorf("%s gibt es schon", tid)
	}
	now := s.Now()
	if err := s.Store.CreateTenant(ctx, store.Tenant{ID: tid, Name: name, CreatedAt: now}); err != nil {
		return "", err
	}
	_ = s.Store.Audit(ctx, now, s.Actor, "tenant.create", tid, name)
	if err := s.Store.SetTenantAI(ctx, tid, store.AIScopeFacts); err != nil {
		return "", err
	}
	_ = s.Store.Audit(ctx, now, s.Actor, "tenant.ai", tid, "facts — "+consent)
	return pretty(map[string]any{"tenant_id": tid, "name": name, "ai_scope": store.AIScopeFacts, "next": "ex0_create_site mit tenant_id " + tid}), nil
}

// createSite makes a site and, when an address is given, puts it on the map the
// way the console does: looked up on the server, best candidate taken. A site
// without an address is fine; it is only missing from the map.
func (s *Server) createSite(ctx context.Context, tenantID, slug, name, address string) (string, error) {
	if _, err := s.Store.Tenant(ctx, tenantID); err != nil {
		return "", fmt.Errorf("tenant %q: %w", tenantID, err)
	}
	sid, err := id.FromSlug("site", slug)
	if err != nil {
		return "", errors.New("Kürzel: a-z, 0-9, Bindestrich, 1-40 Zeichen")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("name required")
	}
	if _, err := s.Store.Site(ctx, sid); err == nil {
		return "", fmt.Errorf("%s gibt es schon", sid)
	}
	now := s.Now()
	if s.Engine != nil {
		// in the server: the engine keeps the sites in memory and audits itself
		if err := s.Engine.CreateSite(ctx, store.Site{ID: sid, TenantID: tenantID, Name: name, CreatedAt: now}, s.Actor); err != nil {
			return "", err
		}
	} else {
		if err := s.Store.CreateSite(ctx, store.Site{ID: sid, TenantID: tenantID, Name: name, CreatedAt: now}); err != nil {
			return "", err
		}
		_ = s.Store.Audit(ctx, now, s.Actor, "site.create", sid, name)
	}
	out := map[string]any{"site_id": sid, "tenant_id": tenantID, "name": name, "next": "ex0_new_box mit site_id " + sid}

	address = strings.TrimSpace(address)
	if address == "" {
		out["map"] = "ohne Adresse; der Standort fehlt auf der Karte, bis eine eingetragen ist"
		return pretty(out), nil
	}
	if len(address) > 300 {
		return "", errors.New("die Adresse ist zu lang")
	}
	service, _ := s.Store.Setting(ctx, geocode.SettingService)
	places, err := geocode.New(service).Lookup(ctx, address)
	switch {
	case errors.Is(err, geocode.ErrNothingFound), err == nil && len(places) == 0:
		// Keep the address text so a person sees what was asked; no coordinates.
		_ = s.Store.SetSiteLocation(ctx, sid, address, 0, 0, false)
		out["map"] = "Adresse gespeichert, aber nicht gefunden — in der Konsole unter Standort → Adresse nachbessern"
	case err != nil:
		_ = s.Store.SetSiteLocation(ctx, sid, address, 0, 0, false)
		out["map"] = "Adresse gespeichert; das Nachschlagen ist fehlgeschlagen (" + err.Error() + ") — später in der Konsole nachholen"
	default:
		p := places[0]
		if err := s.Store.SetSiteLocation(ctx, sid, address, p.Lat, p.Lon, true); err != nil {
			return "", err
		}
		_ = s.Store.Audit(ctx, now, s.Actor, "site.location", sid, address)
		out["map"] = map[string]any{"placed_as": p.Label, "lat": p.Lat, "lon": p.Lon}
	}
	return pretty(out), nil
}

// newBox mints one enrollment key for a site and returns the two commands,
// exactly what the console shows once — with everything the session knows about
// the container already in them. The key is a one-time secret: it goes into the
// command and nowhere else, is consumed on enrollment, and can be revoked in
// the console until then.
func (s *Server) newBox(ctx context.Context, siteID, note string, days int, opts installer.Options) (string, error) {
	if s.CAFingerprint == "" || s.Ingest == "" {
		return "", errors.New("this MCP server was started without the CA and ingest address; enrollment keys need both")
	}
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		return "", fmt.Errorf("site %q: %w", siteID, err)
	}
	tenant, err := s.Store.Tenant(ctx, site.TenantID)
	if err != nil {
		return "", err
	}
	if err := opts.Validate(); err != nil {
		return "", err
	}
	// where the box belongs is the server's knowledge, not the caller's (ADR-0026)
	opts.OverlayDomains = remote.StackDomains(ctx, s.Store)
	if days < 1 || days > keyDaysMax {
		days = keyDaysDefault
	}
	note = strings.TrimSpace(note)
	if note == "" {
		note = tenant.Name + " · " + site.Name
	}
	k, err := pki.NewEnrollmentKey(s.Ingest, s.IngestPt, s.CAFingerprint)
	if err != nil {
		return "", err
	}
	now := s.Now()
	rec := store.EnrollmentKey{ID: id.New("key"), SecretHash: k.SecretHash(), Note: note, SiteID: siteID, CreatedAt: now, ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour)}
	if err := s.Store.CreateEnrollmentKey(ctx, rec); err != nil {
		return "", err
	}
	_ = s.Store.Audit(ctx, now, s.Actor, "key.new", rec.ID, note+" site="+siteID)
	hostname := installer.Hostname(site.TenantID, siteID)
	_, ver := installer.Base()
	out := map[string]any{
		"key_id":     rec.ID,
		"site_id":    siteID,
		"expires_at": rec.ExpiresAt.UTC().Format(time.RFC3339),
		"hostname":   hostname,
		"version":    ver,
		"commands":   installer.Commands(k.String(), hostname, opts),
		"note":       "Der Key steht nur im Befehl. Nicht in salt, nicht in ein Ticket. Der Befehl ist vollständig: genau so ausführen, nichts anhängen. Er endet mit einer Zeile »EX0-RESULT: ok …« oder »EX0-RESULT: failed …«; danach zeigt ex0_rollout_status, wie weit die Box ist. Bis die Box den Key verbraucht hat, lässt er sich in der Konsole unter Enrollment-Keys widerrufen.",
	}
	if len(opts.SSHKeys) == 0 {
		out["warning"] = "Ohne ssh_keys kommt niemand per SSH auf die Box: sshd nimmt nur Schlüssel, und die Box hat kein Passwort. Die öffentlichen Schlüssel der Techniker gehören in diesen Aufruf."
	} else {
		// the keys came through a session; whoever runs the command sees whose they are
		out["ssh_keys"] = installer.Fingerprints(opts.SSHKeys)
		out["check"] = "Vor dem Ausführen dem Menschen zeigen: Genau diese Schlüssel bekommen root auf der Box. »ssh-keygen -lf <Datei>« zeigt denselben Fingerabdruck."
	}
	return pretty(out), nil
}

// installerArgs reads what ex0_new_box was told about the container and about
// who may log in. Numbers arrive as JSON numbers.
func installerArgs(args map[string]any) installer.Options {
	num := func(key string) int {
		if v, ok := args[key].(float64); ok {
			return int(v)
		}
		return 0
	}
	o := installer.Options{CTID: num("ctid"), Bridge: argString(args, "bridge"), IP: argString(args, "ip"), GW: argString(args, "gw"),
		Storage: argString(args, "storage"), Disk: num("disk"), Memory: num("memory")}
	if list, ok := args["ssh_keys"].([]any); ok {
		for _, v := range list {
			if k, ok := v.(string); ok && strings.TrimSpace(k) != "" {
				o.SSHKeys = append(o.SSHKeys, strings.TrimSpace(k))
			}
		}
	}
	return o
}
