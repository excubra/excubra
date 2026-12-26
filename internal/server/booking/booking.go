// Package booking knows what a customer booked (ADR-0037 §8): a package is a name and a
// list of functions its operator put together from what EX0 does. It knows no prices and no
// contracts, and it switches nothing; it says whether what was booked runs.
package booking

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// Setting holds the packages as JSON.
const Setting = "packages"

// Bounds of what somebody types.
const (
	MaxPackages = 20
	MaxName     = 40
	MaxExtras   = 12
	MaxExtra    = 80
)

// Errors of Save.
var (
	ErrName  = errors.New("booking: a package needs a name of at most 40 characters that no other has")
	ErrEmpty = errors.New("booking: a package without anything in it")
	ErrMany  = errors.New("booking: too many packages or lines")
)

// Function is something EX0 does that can be part of a package. Label and What are for the
// customer; what they promise has to be true of the program as it is.
type Function struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	What  string `json:"what"`
}

// Functions is everything that can be booked, in the order a page lists it.
var Functions = []Function{
	{"watch", "Überwachung", "EX0 prüft rund um die Uhr, ob Ihre Systeme antworten."},
	{"devices", "Geräteübersicht", "Jedes Gerät in Ihrem Netz auf einen Blick."},
	{"report", "Monatsbericht", "Verfügbarkeit und Ausfälle, jeden Monat als PDF."},
	{"signals", "Angriffserkennung", "Es fällt auf, wenn jemand Ihr Netz abtastet."},
	{"scan", "Schwachstellen-Prüfung", "Ihre Geräte werden regelmäßig auf bekannte Lücken geprüft."},
	{"outside", "Blick von außen", "Geprüft wird, was aus dem Internet erreichbar ist."},
	{"dns", "DNS-Schutz", "Aufrufe bekannter Schadseiten fallen auf."},
	{"ai", "KI-Auswertung", "Eine KI geht jede Nacht durch, was EX0 gefunden hat."},
	{"ai_live", "Sofort-Bewertung", "Bei einem dringenden Signal sieht die KI sofort hin."},
	{"ai_house", "KI im eigenen Haus", "Die KI läuft bei uns. Ihre Daten gehen an keinen KI-Anbieter."},
	{"firewall", "Firewall-Prüfung", "Einstellungen und Stand Ihrer Firewall werden mitgelesen."},
	{"servers", "Server-Prüfung", "Zustand Ihrer virtuellen Server und der Maschinen, auf denen sie laufen."},
	{"backup", "Backup-Prüfung", "Es fällt auf, wenn eine Sicherung ausbleibt oder fehlschlägt."},
	{"logs", "Geräte-Protokolle", "Meldungen Ihrer Geräte werden gesammelt und aufbewahrt."},
	{"patches", "Windows-Updates", "Fehlende Updates auf Ihren Windows-Rechnern fallen auf."},
	{"prevention", "Vorsorge-Gespräch", "Wir gehen die offenen Punkte mit Ihnen durch."},
}

func function(id string) (Function, bool) {
	i := slices.IndexFunc(Functions, func(f Function) bool { return f.ID == id })
	if i < 0 {
		return Function{}, false
	}
	return Functions[i], true
}

// Package is what an operator sells under one name. Extras are lines of their own, for what
// people do and EX0 does not.
type Package struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Functions []string `json:"functions"`
	Extras    []string `json:"extras,omitempty"`
}

// Load returns the packages in the order they were made.
func Load(ctx context.Context, st *store.Store) ([]Package, error) {
	raw, err := st.Setting(ctx, Setting)
	if err != nil || raw == "" {
		return nil, err
	}
	var out []Package
	return out, json.Unmarshal([]byte(raw), &out)
}

// Clean brings a package into the form it is stored in.
func Clean(p Package) (Package, error) {
	p.Name = observed.Text(p.Name, MaxName+1)
	if p.Name == "" || len([]rune(p.Name)) > MaxName {
		return p, ErrName
	}
	var fs, extras []string
	for _, f := range Functions { // known ones only, each once, in the order of the list
		if slices.Contains(p.Functions, f.ID) {
			fs = append(fs, f.ID)
		}
	}
	for _, e := range p.Extras {
		if e = observed.Text(e, MaxExtra); e != "" && !slices.Contains(extras, e) {
			extras = append(extras, e)
		}
	}
	if len(extras) > MaxExtras {
		return p, ErrMany
	}
	p.Functions, p.Extras = fs, extras
	if len(fs)+len(extras) == 0 {
		return p, ErrEmpty
	}
	return p, nil
}

// Save stores a package: a new one without an id, else in place of the one it names.
func Save(ctx context.Context, st *store.Store, p Package) (Package, error) {
	p, err := Clean(p)
	if err != nil {
		return p, err
	}
	all, err := Load(ctx, st)
	if err != nil {
		return p, err
	}
	for _, o := range all {
		if o.ID != p.ID && strings.EqualFold(o.Name, p.Name) {
			return p, ErrName
		}
	}
	if p.ID == "" {
		if len(all) >= MaxPackages {
			return p, ErrMany
		}
		p.ID = id.New("pkg")
		all = append(all, p)
	} else {
		i := slices.IndexFunc(all, func(o Package) bool { return o.ID == p.ID })
		if i < 0 {
			return p, store.ErrNotFound
		}
		all[i] = p
	}
	return p, write(ctx, st, all)
}

// ErrInUse: a customer has the package.
var ErrInUse = errors.New("booking: a customer has this package")

// Delete removes a package no customer has.
func Delete(ctx context.Context, st *store.Store, pkg string) (Package, error) {
	all, err := Load(ctx, st)
	if err != nil {
		return Package{}, err
	}
	i := slices.IndexFunc(all, func(o Package) bool { return o.ID == pkg })
	if i < 0 {
		return Package{}, store.ErrNotFound
	}
	ts, err := st.Tenants(ctx)
	if err != nil {
		return Package{}, err
	}
	if slices.ContainsFunc(ts, func(t store.Tenant) bool { return t.Package == pkg }) {
		return all[i], ErrInUse
	}
	gone := all[i]
	return gone, write(ctx, st, slices.Delete(all, i, i+1))
}

func write(ctx context.Context, st *store.Store, all []Package) error {
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, Setting, string(raw))
}

// States of a booked function.
const (
	On      = "on"      // it runs, at every site
	Part    = "part"    // at some of them
	Off     = "off"     // booked, and it does not run
	Service = "service" // people do it, there is nothing to switch
)

// Status is a booked function and whether it runs.
type Status struct {
	Function
	State string `json:"state"`
	Sites int    `json:"sites,omitempty"` // at how many sites, where a site has the switch
	Of    int    `json:"of,omitempty"`
}

// Booked is what a customer has.
type Booked struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Functions []Status `json:"functions"`
	Extras    []string `json:"extras"`
}

// Of returns what the customer booked and how much of it runs; nil when nothing is said.
func Of(ctx context.Context, st *store.Store, t store.Tenant, now time.Time) (*Booked, error) {
	if t.Package == "" {
		return nil, nil
	}
	all, err := Load(ctx, st)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(o Package) bool { return o.ID == t.Package })
	if i < 0 {
		return nil, nil
	}
	f, err := look(ctx, st, t, now)
	if err != nil {
		return nil, err
	}
	out := &Booked{ID: all[i].ID, Name: all[i].Name, Functions: []Status{}, Extras: append([]string{}, all[i].Extras...)}
	for _, id := range all[i].Functions {
		if fn, ok := function(id); ok {
			out.Functions = append(out.Functions, f.status(fn))
		}
	}
	return out, nil
}

// fresh is how long ago something may have looked for its silence to mean anything. A scan
// runs once a day, and a weekend without one is no reason to say nothing.
const fresh = 72 * time.Hour

// Looked says which of the functions that find something have looked at a customer lately,
// at one site at least, whatever they booked. A switch that is on is no look: only where
// one ended does "nothing found" mean nothing was there.
func Looked(ctx context.Context, st *store.Store, t store.Tenant, now time.Time) (map[string]bool, error) {
	f, err := look(ctx, st, t, now)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{"firewall": f.reads[wire.ConnectorFortiGate], "servers": f.hypervisor(), "backup": f.reads[wire.ConnectorPBS]}
	for _, s := range f.sites {
		if s.CanaryEnabled && s.armed {
			out["signals"] = true
		}
		for _, l := range []struct {
			fn           string
			on, external bool
		}{{"scan", s.ScanEnabled, false}, {"outside", s.OutsideEnabled, true}} {
			if !l.on || out[l.fn] {
				continue
			}
			at, err := st.LastScan(ctx, s.ID, l.external)
			if err != nil {
				return nil, err
			}
			out[l.fn] = now.Sub(at) < fresh
		}
	}
	if f.patch {
		ms, err := st.PatchMachines(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		out["patches"] = slices.ContainsFunc(ms, func(m store.PatchMachine) bool { return now.Sub(m.SyncedAt) < fresh })
	}
	return out, nil
}

// works says whether a connector reads what it is there for. One that never did, or has not
// for days, is one that only somebody set up.
func works(c store.Connector, now time.Time) bool {
	switch {
	case c.Disabled || c.LastAt == nil || now.Sub(*c.LastAt) >= fresh:
		return false
	case c.LastOK != nil && *c.LastOK:
		return true
	}
	return c.FactsAt != nil && c.FailingSince != nil && now.Sub(*c.FailingSince) < fresh
}

// facts is what decides whether a function runs.
type facts struct {
	tenant  store.Tenant
	sites   []site
	reads   map[string]bool // kinds of connectors that work
	patch   bool
	outpost bool // somebody looks from outside
}

type site struct {
	store.Site
	box, watched bool
	armed        bool // a box listens at its decoys
}

func look(ctx context.Context, st *store.Store, t store.Tenant, now time.Time) (facts, error) {
	f := facts{tenant: t, reads: map[string]bool{}}
	sites, err := st.Sites(ctx, t.ID)
	if err != nil {
		return f, err
	}
	hosts, err := st.Hosts(ctx, t.ID, "")
	if err != nil {
		return f, err
	}
	for _, s := range sites {
		boxes, err := st.Boxes(ctx, s.ID)
		if err != nil {
			return f, err
		}
		v, outpost := site{Site: s}, false
		for _, b := range boxes {
			if b.RevokedAt != nil {
				continue
			}
			if b.Role == store.RoleOutpost {
				outpost = true
			} else {
				v.box = true
				v.armed = v.armed || (len(b.Canary) > 0 && now.Sub(b.LastSeen) < fresh)
			}
		}
		if outpost && !v.box {
			continue // it looks at others from outside, it is no site of the customer's
		}
		v.watched = slices.ContainsFunc(hosts, func(h store.Host) bool { return h.SiteID == s.ID })
		f.sites = append(f.sites, v)
	}
	all, err := st.Boxes(ctx, "")
	if err != nil {
		return f, err
	}
	f.outpost = slices.ContainsFunc(all, func(b store.Box) bool { return b.Role == store.RoleOutpost && b.RevokedAt == nil })
	conns, err := st.Connectors(ctx, t.ID)
	if err != nil {
		return f, err
	}
	for _, c := range conns {
		if works(c, now) {
			f.reads[c.Kind] = true
		}
	}
	orgs, err := st.PatchOrgs(ctx)
	if err != nil {
		return f, err
	}
	f.patch = slices.ContainsFunc(orgs, func(o store.PatchOrg) bool { return o.TenantID == t.ID })
	return f, nil
}

// hypervisor says whether a connector reads the machines the customer's servers run on.
func (f facts) hypervisor() bool {
	return f.reads[wire.ConnectorProxmox] || f.reads[wire.ConnectorVMware]
}

func (f facts) status(fn Function) Status {
	switch fn.ID {
	case "watch":
		return f.perSite(fn, func(s site) bool { return s.watched })
	case "devices", "report":
		return f.perSite(fn, func(site) bool { return true })
	case "signals":
		return f.perSite(fn, func(s site) bool { return s.CanaryEnabled })
	case "scan":
		return f.perSite(fn, func(s site) bool { return s.ScanEnabled })
	case "outside":
		return f.perSite(fn, func(s site) bool { return s.OutsideEnabled && f.outpost })
	case "dns":
		return f.perSite(fn, func(s site) bool { return s.DNSEnabled })
	case "logs":
		return f.perSite(fn, func(s site) bool { return s.SyslogEnabled })
	case "ai":
		return whole(fn, f.tenant.AIOn())
	case "ai_live":
		return whole(fn, f.tenant.AIOn() && f.tenant.AILive)
	case "ai_house":
		return whole(fn, f.tenant.AIScope == store.AIScopeLocal)
	case "firewall":
		return whole(fn, f.reads[wire.ConnectorFortiGate])
	case "servers":
		return whole(fn, f.hypervisor())
	case "backup":
		return whole(fn, f.reads[wire.ConnectorPBS])
	case "patches":
		return whole(fn, f.patch)
	}
	return Status{Function: fn, State: Service}
}

func whole(fn Function, on bool) Status {
	if on {
		return Status{Function: fn, State: On}
	}
	return Status{Function: fn, State: Off}
}

// perSite counts the sites at which a function runs. Without a box nothing does.
func (f facts) perSite(fn Function, on func(site) bool) Status {
	s := Status{Function: fn, State: Off, Of: len(f.sites)}
	for _, v := range f.sites {
		if v.box && on(v) {
			s.Sites++
		}
	}
	switch {
	case s.Sites > 0 && s.Sites == s.Of:
		s.State = On
	case s.Sites > 0:
		s.State = Part
	}
	return s
}
