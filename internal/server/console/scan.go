package console

// The service scan (ADR-0018): the switch per site, what the last rounds saw, and
// the services the scan found on a device.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// newServiceDays is how long a service counts as "new" on the device page.
const newServiceDays = 7

type serviceView struct {
	store.Service
	TLSInfo *wire.TLSInfo `json:"TLSInfo"`
	New     bool          `json:"New"` // first seen within the last days
}

func (s *Server) deviceServices(ctx context.Context, deviceID string) []serviceView {
	svcs, err := s.Store.ServicesForDevice(ctx, deviceID)
	if err != nil {
		return nil
	}
	now := s.Now()
	out := make([]serviceView, 0, len(svcs))
	for _, v := range svcs {
		row := serviceView{Service: v, New: v.GoneAt == nil && now.Sub(v.FirstSeen) < newServiceDays*24*time.Hour}
		if len(v.TLS) > 0 {
			var t wire.TLSInfo
			if json.Unmarshal(v.TLS, &t) == nil {
				row.TLSInfo = &t
			}
		}
		row.TLS = nil
		out = append(out, row)
	}
	return out
}

// outpostTarget is one public address an outpost looks at (ADR-0018 §5).
type outpostTarget struct {
	SiteID   string     `json:"siteId"`
	Site     string     `json:"site"`
	Tenant   string     `json:"tenant"`
	IP       string     `json:"ip"`
	DeviceID string     `json:"deviceId"` // stands for the address, "" until the first round
	Last     *time.Time `json:"last"`
	Ports    int        `json:"ports"`
	Findings int        `json:"findings"`
}

// apiOutpost lists what an outpost sees: every site whose outside view is on.
func (s *Server) apiOutpost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targets, err := s.Store.ScanTargets(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	open, err := s.leftToDo(ctx, "")
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	found := map[string]int{}
	for _, f := range open {
		if f.ConnectorID == "wan" || f.ConnectorID == "wan6" {
			found[f.SiteID]++
		}
	}
	out := []outpostTarget{}
	for _, t := range targets {
		v := outpostTarget{SiteID: t.SiteID, Site: sm[t.SiteID].Name, Tenant: tm[sm[t.SiteID].TenantID].Name, IP: t.IP, Findings: found[t.SiteID]}
		if rounds, err := s.Store.ScanRounds(ctx, t.SiteID, 10); err == nil {
			for _, rd := range rounds {
				if rd.External {
					v.Last = &rd.StartedAt
					break
				}
			}
		}
		if ext, err := s.Store.ExternalDevice(ctx, t.SiteID); err == nil {
			v.DeviceID = ext.ID
			if svcs, err := s.Store.ServicesForDevice(ctx, ext.ID); err == nil {
				for _, sv := range svcs {
					if sv.GoneAt == nil {
						v.Ports++
					}
				}
			}
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Tenant+" "+out[i].Site) < strings.ToLower(out[j].Tenant+" "+out[j].Site)
	})
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

// scanView is a site's scan as the app shows it: the inside (the box in the LAN)
// and the outside (an outpost at the site's public address).
type scanView struct {
	Enabled   bool              `json:"enabled"`
	Outside   bool              `json:"outside"` // the outpost looks at the public address (ADR-0018 §5)
	HasBox    bool              `json:"hasBox"`
	Canary    bool              `json:"canary"`    // the live detection switch (ADR-0018 §7)
	Armed     []int             `json:"armed"`     // decoy ports the box reports as listening
	NewDevice bool              `json:"newDevice"` // a device never seen here before is an alarm (ADR-0029)
	Told      bool              `json:"told"`      // somebody hears about this customer
	Signals   int               `json:"signals"`   // findings of the live detection, like every number here without the acknowledged ones
	Last      *store.ScanRound  `json:"last"`
	Rounds    []store.ScanRound `json:"rounds"`
	Services  int               `json:"services"` // open services on the site's devices
	Devices   int               `json:"devices"`  // devices with at least one service
	Findings  int               `json:"findings"` // open findings from the scan
	Skipped   []skippedDevice   `json:"skipped"`  // devices it leaves alone
	WAN       *wanView          `json:"wan"`      // nil until an outpost looked
	IPv6      *ipv6View         `json:"ipv6"`     // nil while nobody looks from outside

	Published *publishedView `json:"published"` // what the site's firewall says it publishes, nil when none told us
}

// skippedDevice is one the scan leaves alone because somebody said so.
type skippedDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type wanView struct {
	IP       string           `json:"ip"`
	DeviceID string           `json:"deviceId"`
	Last     *store.ScanRound `json:"last"`
	Services int              `json:"services"`
	Findings int              `json:"findings"`
	Outpost  bool             `json:"outpost"` // an outpost exists that will look
	// What the look covers, so nobody takes a short list for everything: whether the
	// outposts ask every TCP port, and the last round that did.
	AllPorts bool             `json:"allPorts"`
	LastFull *store.ScanRound `json:"lastFull"`
}

// ipv6View is whether the internet reaches the site over IPv6 (ADR-0042), or why nobody can
// tell: open, shut, none (the site has no IPv6), old (the box cannot do it yet), outpost (no
// outpost has IPv6), path (the box does not get out over IPv6), waiting.
type ipv6View struct {
	State string     `json:"state"`
	At    *time.Time `json:"at"`
	Ports []int      `json:"ports"`
}

// door6Stale is how long a judgement holds: the outposts knock every hour.
const door6Stale = 3 * time.Hour

func (s *Server) siteIPv6(ctx context.Context, site store.Site, box *store.Box) *ipv6View {
	if !site.OutsideEnabled || box == nil || box.Role == store.RoleOutpost {
		return nil
	}
	d, ok, err := s.Store.Door6(ctx, box.ID)
	if err != nil {
		s.Log.Error("door6", "box", box.ID, "err", err)
		return nil
	}
	v := &ipv6View{State: "waiting", Ports: []int{}}
	outposts, err := s.Store.Door6s(ctx)
	if err != nil {
		s.Log.Error("door6", "box", box.ID, "err", err)
	}
	fresh := d.JudgedAt != nil && s.Now().Sub(*d.JudgedAt) < door6Stale
	switch {
	case !ok:
		v.State = "old"
	case d.Address == "":
		v.State = "none"
	case fresh && d.State != "":
		v.State, v.At = d.State, d.JudgedAt
		v.Ports = append(v.Ports, d.Ports...)
	case !slices.ContainsFunc(outposts, func(o store.Door6) bool { return o.Role == store.RoleOutpost }):
		v.State = "outpost"
	case d.MissedAt != nil && d.ReachedAt == nil:
		v.State = "path"
	}
	return v
}

func (s *Server) apiSiteScan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	siteID := r.PathValue("id")
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	v := scanView{Enabled: site.ScanEnabled, Outside: site.OutsideEnabled, Canary: site.CanaryEnabled, NewDevice: site.NewDeviceAlarm, Armed: []int{}, Skipped: []skippedDevice{}}
	if rs, err := s.Store.AlarmRecipients(ctx); err == nil {
		v.Told = slices.ContainsFunc(rs, func(r store.AlarmRecipient) bool { return r.Enabled && r.HearsOf(site.TenantID) })
	}
	if box, err := s.siteBox(ctx, siteID); err == nil && box != nil {
		v.HasBox = true
		if box.Canary != nil {
			v.Armed = box.Canary
		}
		v.IPv6 = s.siteIPv6(ctx, site, box)
	}
	wan := &wanView{}
	if all, err := s.Store.Setting(ctx, store.SettingAllPorts); err == nil {
		wan.AllPorts = all == "on"
	}
	if full, err := s.Store.LastFullRound(ctx, siteID); err == nil {
		wan.LastFull = &full
	}
	if boxes, err := s.Store.Boxes(ctx, siteID); err == nil {
		for _, b := range boxes {
			if b.RevokedAt == nil && b.PublicIP != "" {
				wan.IP = b.PublicIP
			}
		}
	}
	if all, err := s.Store.Boxes(ctx, ""); err == nil {
		for _, b := range all {
			if b.RevokedAt == nil && b.Role == store.RoleOutpost {
				wan.Outpost = true
			}
		}
	}
	if rounds, err := s.Store.ScanRounds(ctx, siteID, 10); err == nil {
		for i := range rounds {
			switch {
			case rounds[i].External && wan.Last == nil:
				wan.Last = &rounds[i]
			case !rounds[i].External:
				v.Rounds = append(v.Rounds, rounds[i])
				if v.Last == nil {
					v.Last = &rounds[i]
				}
			}
		}
	}
	ext, extErr := s.Store.ExternalDevice(ctx, siteID)
	if extErr == nil {
		wan.DeviceID = ext.ID
	}
	if devs, err := s.Store.Devices(ctx, site.TenantID, siteID, time.Time{}); err == nil {
		names := map[string]string{} // what is watched has a name of its own
		if hosts, err := s.Store.Hosts(ctx, site.TenantID, ""); err == nil {
			for _, h := range hosts {
				names[h.DeviceID] = h.Name
			}
		}
		for _, d := range devs {
			if d.ScanSkip {
				v.Skipped = append(v.Skipped, skippedDevice{ID: d.ID, Name: firstNonEmpty(names[d.ID], deviceName(d))})
			}
		}
	}
	if svcs, err := s.Store.OpenServicesForSite(ctx, siteID); err == nil {
		devs := map[string]bool{}
		for _, sv := range svcs {
			if extErr == nil && sv.DeviceID == ext.ID {
				wan.Services++
				continue
			}
			devs[sv.DeviceID] = true
			v.Services++
		}
		v.Devices = len(devs)
	}
	v.Published = s.publishedCount(ctx, site.TenantID, siteID)
	if open, err := s.leftToDo(ctx, site.TenantID); err == nil {
		for _, f := range open {
			if f.SiteID != siteID {
				continue
			}
			switch f.ConnectorID {
			case "scan":
				v.Findings++
			case "wan", "wan6":
				wan.Findings++
			case "signal":
				v.Signals++
			}
			if v.Published != nil && rules.IsForward(f.Rule) {
				v.Published.Findings++
			}
		}
	}
	if wan.IP != "" || wan.Last != nil {
		v.WAN = wan
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) siteScanSet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=technik"
	enabled := r.PostForm.Get("enabled") == "1"
	if err := s.Engine.SetSiteScan(r.Context(), siteID, enabled, actor(r)); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if enabled {
		s.flash(w, r, "Schwachstellen-Scan ist an, die erste Runde beginnt in wenigen Minuten.", back)
		return
	}
	s.flash(w, r, "Schwachstellen-Scan ist aus.", back)
}

func (s *Server) siteOutsideSet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=technik"
	enabled := r.PostForm.Get("enabled") == "1"
	if err := s.Engine.SetSiteOutside(r.Context(), siteID, enabled, actor(r)); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if enabled {
		s.flash(w, r, "Außenansicht ist an, geprüft wird ab der nächsten Stunde.", back)
		return
	}
	s.flash(w, r, "Außenansicht ist aus.", back)
}

// apiOutsideSettings and outsideSettingsSave are the switch for every port of the
// public addresses (ADR-0018 §5). It is one switch for the installation because the
// reason to leave it off is where the outpost stands, not who the customer is.
func (s *Server) apiOutsideSettings(w http.ResponseWriter, r *http.Request) {
	all, _ := s.Store.Setting(r.Context(), store.SettingAllPorts)
	writeJSON(w, http.StatusOK, map[string]any{"allPorts": all == "on"})
}

func (s *Server) outsideSettingsSave(w http.ResponseWriter, r *http.Request) {
	state := "off"
	if r.PostForm.Get("all_ports") == "1" {
		state = "on"
	}
	if err := s.Store.SetSetting(r.Context(), store.SettingAllPorts, state); err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.outside", "all_ports", state)
	if state == "on" {
		s.flash(w, r, "Der Außenposten prüft ab jetzt einmal am Tag alle 65.535 TCP-Ports je Adresse. Eine Adresse dauert etwa 22 Minuten.", "/settings")
		return
	}
	s.flash(w, r, "Der Außenposten prüft nur noch die üblichen Ports und die, die schon einmal offen waren.", "/settings")
}

// siteNewDeviceSet says whether a device never seen at a site before is an alarm.
func (s *Server) siteNewDeviceSet(w http.ResponseWriter, r *http.Request) {
	siteID, on := r.PathValue("id"), r.PostForm.Get("enabled") == "1"
	if err := s.Store.SetSiteNewDeviceAlarm(r.Context(), siteID, on); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "site.newdevice", siteID, map[bool]string{true: "on", false: "off"}[on])
	s.flash(w, r, map[bool]string{true: "Ein unbekanntes Gerät ist hier jetzt ein Alarm.", false: "Ein unbekanntes Gerät ist hier kein Alarm mehr."}[on], "/sites/"+siteID+"?tab=technik")
}

func (s *Server) siteCanarySet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=technik"
	enabled := r.PostForm.Get("enabled") == "1"
	if err := s.Engine.SetSiteCanary(r.Context(), siteID, enabled, actor(r)); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if enabled {
		s.flash(w, r, "Live-Erkennung ist an.", back)
		return
	}
	s.flash(w, r, "Live-Erkennung ist aus.", back)
}
