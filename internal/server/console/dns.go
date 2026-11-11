package console

// The DNS sensor (ADR-0020): the switches per site, what the box reports, the
// day's totals, and the blocklist with the operator's own domains.

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/server/blocklist"
	"github.com/excubra/excubra/internal/server/installer"
	"github.com/excubra/excubra/internal/server/store"
	"github.com/excubra/excubra/internal/wire"
)

type dnsView struct {
	Enabled   bool             `json:"enabled"`
	Block     bool             `json:"block"`
	Upstreams []string         `json:"upstreams"`
	HasBox    bool             `json:"hasBox"`
	BoxIP     string           `json:"boxIp"`  // what to enter in the router
	Report    *wire.DNSReport  `json:"report"` // the box's last report
	ReportAt  *time.Time       `json:"reportAt"`
	Days      []store.DNSDay   `json:"days"`
	Findings  int              `json:"findings"` // open findings of the DNS kinds
	List      blocklist.Status `json:"list"`
	ListOff   bool             `json:"listOff"`
	// Reinstall is set when the box's installation cannot open port 53: the
	// installer one-liner that brings it up to date, to run once on the box.
	Reinstall string `json:"reinstall,omitempty"`
	BoxSSH    string `json:"boxSsh,omitempty"`
}

func (s *Server) apiSiteDNS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	siteID := r.PathValue("id")
	site, err := s.Store.Site(ctx, siteID)
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	v := dnsView{Enabled: site.DNSEnabled, Block: site.DNSBlock, Upstreams: site.DNSUpstreams, Days: []store.DNSDay{}, List: s.Blocklist.Status(), ListOff: s.Blocklist == nil}
	if v.Upstreams == nil {
		v.Upstreams = []string{}
	}
	if box, err := s.siteBox(ctx, siteID); err == nil && box != nil {
		v.HasBox = true
		v.BoxIP = boxLANAddress(box)
		v.Report = box.DNS
		if box.DNS != nil {
			at := box.LastSeen
			v.ReportAt = &at
		}
		if len(box.Caps) > 0 && !hasCap(box.Caps, "CAP_NET_BIND_SERVICE") {
			v.Reinstall = installer.Reinstall()
			if box.NetbirdOpIP != "" {
				v.BoxSSH = "ssh root@" + box.NetbirdOpIP
			}
		}
	}
	if days, err := s.Store.DNSDays(ctx, siteID, 14); err == nil && days != nil {
		v.Days = days
	}
	if open, err := s.Store.OpenFindings(ctx, site.TenantID); err == nil {
		for _, f := range open {
			if f.SiteID == siteID && strings.HasPrefix(f.Rule, "signal.dns_") {
				v.Findings++
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// boxLANAddress is the address the box reports as its own on the LAN: what the
// router must hand out as the DNS server.
func boxLANAddress(box *store.Box) string {
	if box.LANIP != "" {
		return box.LANIP
	}
	if box.DNS != nil && box.DNS.Listening != "" {
		if h, _, err := net.SplitHostPort(box.DNS.Listening); err == nil {
			return h
		}
	}
	return ""
}

func (s *Server) siteDNSSet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=technik"
	f := r.PostForm
	enabled, block := f.Get("enabled") == "1", f.Get("block") == "1"
	var ups []string
	for _, u := range strings.FieldsFunc(f.Get("upstreams"), func(c rune) bool { return c == ',' || c == '\n' || c == ' ' || c == ';' }) {
		if u = strings.TrimSpace(u); u != "" {
			ups = append(ups, u)
		}
	}
	if len(ups) > 4 {
		s.flashErr(w, r, "Höchstens vier Upstream-Resolver.", back)
		return
	}
	if err := s.Engine.SetSiteDNS(r.Context(), siteID, enabled, block, ups, actor(r)); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	switch {
	case !enabled:
		s.flash(w, r, "DNS-Sensor abgeschaltet. Die Box schließt Port 53 mit dem nächsten Heartbeat; im Router den DNS-Server wieder umstellen, sonst bleiben die Geräte ohne Namensauflösung.", back)
	case block:
		s.flash(w, r, "DNS-Sensor eingeschaltet, bekannte Schad-Domains werden geblockt. Jetzt im Router die Box als DNS-Server eintragen.", back)
	default:
		s.flash(w, r, "DNS-Sensor eingeschaltet, Schad-Domains werden gemeldet. Jetzt im Router die Box als DNS-Server eintragen.", back)
	}
}

func (s *Server) apiDNSSettings(w http.ResponseWriter, r *http.Request) {
	if s.Blocklist == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	extra, _ := s.Store.Setting(r.Context(), blocklist.SettingExtra)
	key, _ := s.Store.Setting(r.Context(), blocklist.SettingAuthKey)
	writeJSON(w, http.StatusOK, map[string]any{"available": true, "status": s.Blocklist.Status(), "extra": extra, "hasKey": key != ""})
}

func (s *Server) dnsSettingsSave(w http.ResponseWriter, r *http.Request) {
	if s.Blocklist == nil {
		s.flashErr(w, r, "Die Blockliste ist auf diesem Server nicht aktiv.", "/settings")
		return
	}
	if _, key := r.PostForm["key"]; key || r.PostForm.Get("clear") == "1" {
		s.dnsKeySave(w, r)
		return
	}
	extra := strings.TrimSpace(r.PostForm.Get("extra"))
	if err := s.Store.SetSetting(r.Context(), blocklist.SettingExtra, extra); err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	changed, err := s.Blocklist.Refresh(r.Context(), false)
	if err != nil {
		s.flashErr(w, r, "Gespeichert, aber die Listen antworten nicht: "+err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), "settings.dns", "block_extra", map[bool]string{true: "changed", false: "unchanged"}[changed])
	s.flash(w, r, "Eigene Domains gespeichert; die Boxen holen die neue Liste mit dem nächsten Config-Pull.", "/settings")
}

// dnsKeySave stores or removes the Auth-Key abuse.ch asks for (ADR-0020,
// amendment of 2026-11-11) and fetches the lists at once, so that whoever
// typed the key sees whether it works instead of finding out tomorrow.
func (s *Server) dnsKeySave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key := strings.TrimSpace(r.PostForm.Get("key"))
	switch {
	case r.PostForm.Get("clear") == "1":
		key = ""
	case key == "":
		s.flash(w, r, "Nichts geändert.", "/settings")
		return
	case !blocklist.ValidAuthKey(key):
		s.flashErr(w, r, "Das ist kein Auth-Key: nur Buchstaben und Ziffern, wie abuse.ch ihn im Konto anzeigt.", "/settings")
		return
	}
	if err := s.Store.SetSetting(ctx, blocklist.SettingAuthKey, key); err != nil {
		s.flashErr(w, r, err.Error(), "/settings")
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "settings.dns", "abusech_key", map[bool]string{true: "set", false: "cleared"}[key != ""])
	if key == "" {
		s.flash(w, r, "Schlüssel entfernt. Die Liste bleibt, wie sie ist, und wird nicht mehr aktualisiert.", "/settings")
		return
	}
	if _, err := s.Blocklist.Refresh(ctx, true); err != nil {
		s.flashErr(w, r, "Schlüssel gespeichert, aber die Listen kommen nicht: "+err.Error(), "/settings")
		return
	}
	st := s.Blocklist.Status()
	s.flash(w, r, fmt.Sprintf("Schlüssel gespeichert, %d Domains geladen. Die Boxen holen die Liste mit dem nächsten Config-Pull.", st.Domains), "/settings")
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}
