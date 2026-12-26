package console

// The logs of the devices in the LAN (ADR-0030): the switch per site, what arrives,
// how long it is kept, and reading it. Only a person at this console reads the lines:
// they are in no packet for a model, no MCP tool, no status API and no report.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/installer"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

type syslogView struct {
	Enabled bool `json:"enabled"`
	HasBox  bool `json:"hasBox"`
	// TooOld: the box's agent does not know device logs; it needs an update first.
	TooOld       bool   `json:"tooOld"`
	AgentVersion string `json:"agentVersion"`
	// Address is what to enter in the devices.
	Address string             `json:"address"`
	Port    string             `json:"port"`
	Report  *wire.SyslogReport `json:"report"`
	Senders []syslogSenderView `json:"senders"`
	Dropped syslogDrops        `json:"dropped"` // today (UTC)
	Kept    bool               `json:"kept"`    // lines of this site are there, whatever the switch says
	// Per customer, over all sites.
	KeepDays int   `json:"keepDays"`
	CapMB    int   `json:"capMb"`
	Used     int64 `json:"used"`    // bytes of today's volume
	DiskLow  bool  `json:"diskLow"` // the server stores nothing at the moment
	// Reinstall is set when the box's installation is older than this feature and its
	// firewall keeps port 514 shut: the installer one-liner, to run once on the box.
	Reinstall string `json:"reinstall,omitempty"`
	BoxSSH    string `json:"boxSsh,omitempty"`
}

type syslogDrops struct {
	Limited int `json:"limited"`
	Lost    int `json:"lost"`
	Over    int `json:"over"`
	Refused int `json:"refused"`
}

type syslogSenderView struct {
	Ref      string    `json:"ref"`
	DeviceID string    `json:"deviceId"` // "" for an address no device is known for
	Name     string    `json:"name"`
	IP       string    `json:"ip"`
	Last     time.Time `json:"last"`
	Lines    []int     `json:"lines"` // the last hour in slots of five minutes
	Bad      []int     `json:"bad"`   // of these, errors and worse
}

func (s *Server) apiSiteSyslog(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.Now()
	site, err := s.Store.Site(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	ten, err := s.Store.Tenant(ctx, site.TenantID)
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	v := syslogView{Enabled: site.SyslogEnabled, Port: "514", Senders: []syslogSenderView{}, KeepDays: ten.SyslogKeepDays, CapMB: ten.SyslogCapMB, DiskLow: s.Engine.SyslogDiskLow()}
	box, err := s.siteBox(ctx, site.ID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	if box != nil {
		v.HasBox, v.Report, v.AgentVersion = true, box.Syslog, box.AgentVersion
		v.TooOld = core.TooOldForLogs(*box)
		v.Address = boxLANAddress(box)
		if box.Syslog != nil {
			if h, p, err := net.SplitHostPort(box.Syslog.Listening); err == nil {
				v.Address, v.Port = h, p
			}
			if box.Syslog.Blocked || len(box.Caps) > 0 && !hasCap(box.Caps, "CAP_NET_BIND_SERVICE") {
				v.Reinstall = installer.Reinstall()
				if box.NetbirdOpIP != "" {
					v.BoxSSH = "ssh root@" + box.NetbirdOpIP
				}
			}
		}
	}
	if v.Kept, err = s.Store.HasSyslog(ctx, site.TenantID, site.ID, ""); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	senders, err := s.Store.SyslogSenders(ctx, site.TenantID, site.ID, now)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	called, err := s.watchedNames(ctx)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	for _, o := range senders {
		row := syslogSenderView{Ref: o.Ref, DeviceID: o.DeviceID, Name: o.IP, IP: o.IP, Last: o.Last}
		if o.DeviceID != "" {
			if d, err := s.Store.Device(ctx, o.DeviceID); err == nil {
				row.Name = firstNonEmpty(called[d.ID], deviceName(d))
			} else {
				row.DeviceID = "" // the device is gone, its lines are not
			}
		}
		for _, b := range o.Bars {
			row.Lines, row.Bad = append(row.Lines, b.Lines), append(row.Bad, b.Bad)
		}
		v.Senders = append(v.Senders, row)
	}
	slices.SortStableFunc(v.Senders, func(a, b syslogSenderView) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	drops, err := s.Store.SyslogDropsOf(ctx, site.ID, now)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	v.Dropped = syslogDrops(drops)
	if v.Used, err = s.Store.SyslogUsed(ctx, site.TenantID, now); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) siteSyslogSet(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	back := "/sites/" + siteID + "?tab=technik"
	enabled, drop := r.PostForm.Get("enabled") == "1", r.PostForm.Get("drop") == "1"
	if enabled && r.PostForm.Get("consent") != "1" {
		s.flashErr(w, r, "Geräte-Logs enthalten personenbezogene Daten. Ohne Einwilligung des Kunden bleiben sie aus.", back)
		return
	}
	if enabled {
		if err := core.LogsPossible(r.Context(), s.Store, siteID); err != nil {
			s.fail(w, r, err, statusFor(err))
			return
		}
	}
	if err := s.Engine.SetSiteSyslog(r.Context(), siteID, enabled, drop, actor(r)); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	switch {
	case enabled:
		s.flash(w, r, "Geräte-Logs sind an. Jetzt an den Geräten die Box als Syslog-Server eintragen.", back)
	case drop:
		s.flash(w, r, "Geräte-Logs sind aus, die gespeicherten Zeilen sind gelöscht.", back)
	default:
		s.flash(w, r, "Geräte-Logs sind aus.", back)
	}
}

func (s *Server) tenantSyslogSet(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	keep, err1 := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("keep")))
	limit, err2 := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("cap")))
	err := errors.Join(err1, err2)
	if err == nil {
		err = s.Engine.SetTenantSyslog(r.Context(), tenantID, keep, limit, actor(r))
	} else {
		err = store.ErrSyslogLimits
	}
	switch {
	case errors.Is(err, store.ErrSyslogLimits):
		s.flashErr(w, r, fmt.Sprintf("Möglich sind %d bis %d Tage und %d bis %d MB am Tag.", store.SyslogMinKeep, store.SyslogMaxKeep, store.SyslogMinCapMB, store.SyslogMaxCapMB), "/tenants/"+tenantID)
	case err != nil:
		s.fail(w, r, err, statusFor(err))
	default:
		s.flash(w, r, fmt.Sprintf("Geräte-Logs: %d Tage, höchstens %d MB am Tag.", keep, limit), "/tenants/"+tenantID)
	}
}

// ---- reading ------------------------------------------------------------------------

type syslogRow struct {
	ID       string    `json:"id"` // its place in the log, and the cursor for what is older
	At       time.Time `json:"at"`
	Severity int       `json:"severity"`
	Host     string    `json:"host"`
	App      string    `json:"app"`
	Stamp    string    `json:"stamp"`
	Text     string    `json:"text"`
}

type syslogLines struct {
	Lines []syslogRow `json:"lines"` // newest first
	Next  string      `json:"next"`  // cursor for the lines before these; "" at the end
	To    int64       `json:"to"`    // the server's time of the answer, in milliseconds: where a live view goes on
}

type syslogBars struct {
	From  time.Time `json:"from"`
	StepS int       `json:"stepS"`
	Lines []int     `json:"lines"`
	Bad   []int     `json:"bad"` // of these, errors and worse
}

const (
	syslogPageSize = 200
	syslogPageMax  = 500
	syslogSearch   = 200 // characters of a search
	syslogBarCount = 48
)

// syslogQuery reads what to show from the request: whose lines, how far back, which.
func (s *Server) syslogQuery(r *http.Request) (store.SyslogQuery, error) {
	q := r.URL.Query()
	site, err := s.Store.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		return store.SyslogQuery{}, err
	}
	num := func(key string, def, low, high int) int {
		if n, err := strconv.Atoi(q.Get(key)); err == nil {
			return min(max(n, low), high)
		}
		return def
	}
	now := s.Now()
	out := store.SyslogQuery{TenantID: site.TenantID, SiteID: site.ID, Ref: q.Get("ref"), To: now,
		From:     now.Add(-time.Duration(num("hours", 1, 1, store.SyslogMaxKeep*24)) * time.Hour),
		Severity: num("severity", 7, 0, 7), Limit: num("limit", syslogPageSize, 1, syslogPageMax),
		Text: strings.TrimSpace(observed.Text(q.Get("q"), syslogSearch))}
	if out.Before, err = store.ParseSyslogCursor(q.Get("before")); err != nil {
		return store.SyslogQuery{}, err
	}
	// the live view asks for what came since, not for everything again
	if ms, err := strconv.ParseInt(q.Get("since"), 10, 64); err == nil && ms > out.From.UnixMilli() && ms <= now.UnixMilli() {
		out.From = time.UnixMilli(ms)
	}
	return out, nil
}

func (s *Server) apiSyslogLines(w http.ResponseWriter, r *http.Request) {
	q, err := s.syslogQuery(r)
	if err != nil {
		s.fail(w, r, err, queryStatus(err))
		return
	}
	page, err := s.Store.SyslogLines(r.Context(), q)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	out := syslogLines{Lines: make([]syslogRow, 0, len(page.Lines)), Next: page.Next.String(), To: q.To.UnixMilli()}
	for _, l := range page.Lines {
		out.Lines = append(out.Lines, syslogRow{ID: store.SyslogCursor{At: l.At.UnixMilli(), ID: l.ID}.String(), At: l.At, Severity: l.Severity, Host: l.Host, App: l.App, Stamp: l.Stamp, Text: l.Text})
	}
	writeJSON(w, http.StatusOK, out)
}

// apiSyslogBars says how much came when, without looking at a line.
func (s *Server) apiSyslogBars(w http.ResponseWriter, r *http.Request) {
	q, err := s.syslogQuery(r)
	if err != nil {
		s.fail(w, r, err, queryStatus(err))
		return
	}
	n := min(syslogBarCount, max(1, int(q.To.Sub(q.From)/store.SyslogSlot))) // the store counts in slots
	bars, err := s.Store.SyslogBars(r.Context(), q.TenantID, q.SiteID, q.Ref, q.From, q.To, n)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	out := syslogBars{From: q.From, StepS: int(q.To.Sub(q.From).Seconds()) / max(len(bars), 1), Lines: []int{}, Bad: []int{}}
	for _, b := range bars {
		out.Lines, out.Bad = append(out.Lines, b.Lines), append(out.Bad, b.Bad)
	}
	writeJSON(w, http.StatusOK, out)
}

func queryStatus(err error) int {
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound
	}
	return http.StatusBadRequest
}

// What a download holds at most: the newest lines of the range.
const (
	syslogFileLines = 100_000
	syslogFileBytes = 20 << 20
	syslogFileTime  = 25 * time.Second
)

var syslogWords = [8]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

// syslogText hands out what the viewer shows as a text file, oldest line first.
func (s *Server) syslogText(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q, err := s.syslogQuery(r)
	if err != nil {
		s.fail(w, r, err, queryStatus(err))
		return
	}
	q.Limit = 5000
	var lines []string
	size, cut := 0, false
	for start := s.Now(); ; {
		page, err := s.Store.SyslogLines(ctx, q)
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		for _, l := range page.Lines {
			from := strings.TrimSpace(l.Host + " " + l.App)
			if from != "" {
				from += ": "
			}
			line := l.At.In(s.Loc).Format("2006-01-02T15:04:05.000Z07:00") + " " + syslogWords[l.Severity&7] + " " + from + l.Text
			lines = append(lines, line)
			size += len(line) + 1
		}
		if page.Next == (store.SyslogCursor{}) {
			break
		}
		if len(lines) >= syslogFileLines || size >= syslogFileBytes || s.Now().Sub(start) > syslogFileTime {
			cut = true
			break
		}
		q.Before = page.Next
	}
	name := "ex0-logs-" + fileWord(q.Ref) + "-" + q.To.In(s.Loc).Format("2006-01-02-1504") + ".txt"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	out := bufio.NewWriter(w)
	if cut {
		_, _ = fmt.Fprintf(out, "# nur die neuesten %d Zeilen\n", len(lines))
	}
	for _, l := range slices.Backward(lines) {
		_, _ = out.WriteString(l)
		_ = out.WriteByte('\n')
	}
	_ = out.Flush()
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "site.syslog.download", q.SiteID, fmt.Sprintf("%s %d", observed.Text(q.Ref, 60), len(lines)))
}

// fileWord is a value from a request as part of a file name.
func fileWord(v string) string {
	var out bytes.Buffer
	for _, c := range v {
		if c == '.' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			out.WriteRune(c)
		} else {
			out.WriteByte('-')
		}
		if out.Len() >= 60 {
			break
		}
	}
	return out.String()
}
