package console

// Findings (salt: Vollausbau 3.8): what the rules say, on the device page and on the
// prevention page, acknowledgeable like every other problem.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/store"
)

// findingView is a finding with the names a person needs.
type findingView struct {
	ID          string          `json:"id"`
	TenantID    string          `json:"tenantId"`
	TenantName  string          `json:"tenant"`
	SiteID      string          `json:"siteId"`
	SiteName    string          `json:"site"`
	DeviceID    string          `json:"deviceId"`
	DeviceName  string          `json:"device"`
	DeviceAddr  string          `json:"-"`      // tells devices of one name apart on paper
	OwnBox      bool            `json:"ownBox"` // the device is the site's EX0 box itself: the operator's to look after, not the customer's
	ConnectorID string          `json:"connectorId"`
	Source      string          `json:"source"` // where it comes from: Schwachstellen-Scan, Außenansicht, Versionsabgleich, or the connector's kind
	Rule        string          `json:"rule"`
	Key         string          `json:"key"`
	Severity    string          `json:"severity"`
	Title       string          `json:"title"`
	Detail      string          `json:"detail"`
	Evidence    json.RawMessage `json:"evidence"`
	FirstSeen   time.Time       `json:"firstSeen"`
	LastSeen    time.Time       `json:"lastSeen"`
	ResolvedAt  *time.Time      `json:"resolvedAt"`
	Ack         *ackView        `json:"ack,omitempty"`
	AckLapsed   *lapsedView     `json:"ackLapsed,omitempty"` // it was acknowledged, and got worse since
	AwaySince   *time.Time      `json:"awaySince,omitempty"` // the device is not in the network, so the scan could not look again
	Look        *lookView       `json:"look,omitempty"`      // what the AI says about an urgent signal (ADR-0035)
}

// lapsedView is an acknowledgement that no longer covers its finding, and why.
type lapsedView struct {
	ackView
	Why string `json:"why"`
}

// deviceAway is how long a device must be unseen before the page says that what the
// scan found on it could not be checked again: several rounds of asking around.
const deviceAway = time.Hour

var severityLabel = map[string]string{"high": "hoch", "medium": "mittel", "low": "niedrig"}

func whyLapsed(a store.Ack, severity string) string {
	switch a.Lapsed {
	case store.LapsedSeverity:
		return "Stufe " + severityLabel[a.Basis.Severity] + " → " + severityLabel[severity]
	case store.LapsedExploited:
		return "eine weitere Schwachstelle wird aktiv ausgenutzt"
	case store.LapsedCritical:
		return "eine kritische Schwachstelle ist dazugekommen"
	}
	return ""
}

type findingsData struct {
	Open     []findingView `json:"open"`
	Resolved []findingView `json:"resolved,omitempty"`
	Older    int           `json:"older,omitempty"` // resolved before that, and not in the answer
}

// boxAddr is where a box stands: its site and its own address in the LAN there.
type boxAddr struct{ siteID, ip string }

// ownBoxes are the addresses of our own boxes: the scan asks them like every other
// device, and what it finds on them is ours to fix.
func (s *Server) ownBoxes(ctx context.Context) map[boxAddr]bool {
	out := map[boxAddr]bool{}
	boxes, err := s.Store.Boxes(ctx, "")
	if err != nil {
		s.Log.Error("findings: boxes", "err", err)
		return out
	}
	for _, b := range boxes {
		if b.RevokedAt == nil && b.SiteID != "" && b.LANIP != "" {
			out[boxAddr{b.SiteID, b.LANIP}] = true
		}
	}
	return out
}

func (s *Server) viewFindings(ctx context.Context, fs []store.Finding) []findingView {
	out := make([]findingView, 0, len(fs))
	if len(fs) == 0 {
		return out
	}
	tm, sm, err := s.lookups(ctx)
	if err != nil {
		s.Log.Error("lookups", "err", err)
	}
	acks, _ := s.Store.Acks(ctx)
	lapsed, _ := s.Store.LapsedAcks(ctx)
	own := s.ownBoxes(ctx)
	isBox := map[string]bool{}
	away := map[string]*time.Time{}
	now := s.Now()
	called, err := s.watchedNames(ctx)
	if err != nil {
		s.Log.Error("findings: names", "err", err)
	}
	looks := s.looks(ctx, fs)
	names, addrs := map[string]string{}, map[string]string{}
	kinds := map[string]string{}
	for _, f := range fs {
		v := findingView{ID: f.ID, TenantID: f.TenantID, SiteID: f.SiteID, DeviceID: f.DeviceID, ConnectorID: f.ConnectorID, Rule: f.Rule, Key: f.Key, Severity: f.Severity,
			Title: f.Title, Detail: f.Detail, Evidence: f.Evidence, FirstSeen: f.FirstSeen, LastSeen: f.LastSeen, ResolvedAt: f.ResolvedAt}
		if len(v.Evidence) == 0 {
			v.Evidence = json.RawMessage("{}")
		}
		if t, ok := tm[f.TenantID]; ok {
			v.TenantName = t.Name
		}
		if st, ok := sm[f.SiteID]; ok {
			v.SiteName = st.Name
		}
		if n, ok := names[f.DeviceID]; ok {
			v.DeviceName = n
		} else if dev, err := s.Store.Device(ctx, f.DeviceID); err == nil {
			v.DeviceName = firstNonEmpty(called[dev.ID], deviceName(dev))
			names[f.DeviceID], addrs[f.DeviceID] = v.DeviceName, firstNonEmpty(dev.IP, dev.MAC)
			isBox[f.DeviceID] = !dev.External && own[boxAddr{dev.SiteID, dev.IP}]
			if !dev.External && now.Sub(dev.LastSeen) > deviceAway {
				away[f.DeviceID] = &dev.LastSeen
			}
		}
		v.DeviceAddr = addrs[f.DeviceID]
		v.OwnBox = isBox[f.DeviceID]
		v.Source = s.findingSource(ctx, f.ConnectorID, kinds)
		if f.ResolvedAt == nil {
			v.Look = looks(f)
			v.Ack = ackFor(acks, store.AckFinding, f.ID, f.FirstSeen)
			if a := ackFor(lapsed, store.AckFinding, f.ID, f.FirstSeen); a != nil {
				v.AckLapsed = &lapsedView{ackView: *a, Why: whyLapsed(lapsed[store.AckFinding+"/"+f.ID], f.Severity)}
			}
			if fromScan(f) {
				v.AwaySince = away[f.DeviceID]
			}
		}
		out = append(out, v)
	}
	return out
}

// fromScan says whether only a scan can confirm or close a finding.
func fromScan(f store.Finding) bool {
	switch f.ConnectorID {
	case "scan", "version", core.SourceVuln:
		return !strings.HasPrefix(f.Key, "connector") // the version a connector read is not the scan's
	}
	return false
}

// leftToDo are the open findings nobody has acknowledged: what a number on a page counts.
func (s *Server) leftToDo(ctx context.Context, tenantID string) ([]store.Finding, error) {
	fs, err := s.Store.OpenFindings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	acks, err := s.Store.Acks(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(fs, func(f store.Finding) bool { _, acked := acks[store.AckFinding+"/"+f.ID]; return acked }), nil
}

// apiFindings lists every open finding, worst first.
func (s *Server) apiFindings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fs, err := s.Store.OpenFindings(ctx, r.URL.Query().Get("tenant"))
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, findingsData{Open: s.viewFindings(ctx, fs)})
}

// apiDeviceFindings lists a device's open findings and those resolved in the last 30 days,
// or with all=1 every one EX0 still knows.
func (s *Server) apiDeviceFindings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fs, err := s.Store.FindingsForDevice(ctx, r.PathValue("id"), time.Time{})
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	d := findingsData{Open: []findingView{}, Resolved: []findingView{}}
	if recent := s.Now().Add(-30 * 24 * time.Hour); r.URL.Query().Get("all") != "1" {
		fs = slices.DeleteFunc(fs, func(f store.Finding) bool {
			old := f.ResolvedAt != nil && f.ResolvedAt.Before(recent)
			if old {
				d.Older++
			}
			return old
		})
	}
	for _, v := range s.viewFindings(ctx, fs) {
		if v.ResolvedAt == nil {
			d.Open = append(d.Open, v)
		} else {
			d.Resolved = append(d.Resolved, v)
		}
	}
	writeJSON(w, http.StatusOK, d)
}

// findingSource names where a finding comes from.
func (s *Server) findingSource(ctx context.Context, connectorID string, kinds map[string]string) string {
	switch connectorID {
	case "scan":
		return "Schwachstellen-Scan"
	case "wan", "wan6":
		return "Außenansicht"
	case "version":
		return "Versionsabgleich"
	case "signal":
		return "Live-Erkennung"
	case "vuln":
		return "CVE-Abgleich"
	case "patch":
		return "Patch-Stand"
	case "ki":
		return "KI-Auswertung"
	case core.SourceApp, core.SourceAppCert, core.SourceAppSilence, core.SourceAppUpdates:
		return "Meldung der Anwendung"
	case "":
		return ""
	}
	if k, ok := kinds[connectorID]; ok {
		return k
	}
	label := "Konnektor"
	if c, err := s.Store.Connector(ctx, connectorID); err == nil {
		label = ConnectorLabel(c.Kind)
	}
	kinds[connectorID] = label
	return label
}
