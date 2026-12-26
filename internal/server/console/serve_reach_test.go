//go:build preview

package console_test

import (
	"context"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/reportmail"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// seedReach adds who hears what (ADR-0029, ADR-0038): reports by mail in every state, a
// recipient for one customer, sites that report a new device; and IPv6 as the outpost finds
// it (ADR-0042): open at one site, shut at another, not to be told at a third.
func seedReach(t *testing.T, f *fixture) {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	if f.con.Portal != nil {
		f.con.Reports = reportmail.New(f.st, f.con.Alarm, time.Local, nil)
		f.con.Reports.Shows = f.con.Portal.Shows
		month := time.Date(now.Year(), now.Month(), 1, 8, 0, 0, 0, time.Local)
		last := month.AddDate(0, -1, 0).Format("2006-01")
		for i, r := range []struct{ name, mail, state, err string }{
			{"Kim Muster", "kim@autohaus.example", store.ReportSent, ""},
			{"Buchhaltung", "buchhaltung@autohaus.example", store.ReportFailed, "Der Mailserver kennt die Adresse nicht."},
			{"Robin Beispiel", "robin@autohaus.example", "", ""},
		} {
			id := "rrc_" + string(rune('a'+i))
			must(t, f.st.AddReportRecipient(ctx, store.ReportRecipient{ID: id, TenantID: "ten_autohaus", Name: r.name, Mail: r.mail, CreatedAt: now.AddDate(0, -2, 0), CreatedBy: "erika"}))
			if r.state != "" {
				m := store.ReportMail{RecipientID: id, Month: last, State: r.state, AskedAt: month, NextAttemptAt: month, Attempts: 1, LastError: r.err}
				if r.state == store.ReportSent {
					m.SentAt = &month
				}
				must(t, f.st.SaveReportMail(ctx, m))
			}
		}
	}
	token := "preview"
	must(t, f.st.SaveAlarmRecipient(ctx, store.AlarmRecipient{ID: "rcp_4", Name: "IT Autohaus Muster", Channel: store.AlarmMail, Address: "it@autohaus.example", Enabled: true, Tenants: []string{"ten_autohaus"}, CreatedAt: now.Add(-time.Hour), ActiveFrom: now}, &token))
	must(t, f.st.SetSiteNewDeviceAlarm(ctx, "site_geschaeftsstelle", true))

	out, err := f.st.Box(ctx, "box_o5s2r8t4m6vb")
	must(t, err)
	const outpost = "2001:db8:ffff::1"
	say := func(b store.Box, r *wire.Door6Report, at time.Time) {
		_, err := f.eng.Heartbeat(ctx, b, wire.Heartbeat{SentAt: at, Agent: wire.AgentInfo{Version: "v0.23.0", UptimeS: 90_000}, Box: wire.BoxInfo{DiskTotalBytes: 8e9, DiskFreeBytes: 6e9, Canary: []int{23, 445, 1433, 3389, 5900}}, Door6: r})
		must(t, err)
	}
	say(out, &wire.Door6Report{Address: outpost}, now)
	for site, addr := range map[string]string{"site_geschaeftsstelle": "2001:db8:1::9", "site_buero": "2001:db8:2::9"} {
		boxes, err := f.st.Boxes(ctx, site)
		must(t, err)
		if len(boxes) == 0 {
			continue
		}
		b, r := boxes[0], &wire.Door6Report{Address: addr, Watching: true, Asked: []wire.Door6Asked{{SiteID: out.SiteID, IP: outpost, At: now, Sent: true, Answered: true}}}
		say(b, &wire.Door6Report{Address: addr, Watching: true}, now)
		if site == "site_geschaeftsstelle" {
			for _, p := range []int{22, 80, 443, 445, 3389, 49152} {
				r.Knocks = append(r.Knocks, wire.Door6Knock{From: outpost, Port: p, At: now})
			}
		}
		say(b, r, now)
		say(out, &wire.Door6Report{Address: outpost, Asked: []wire.Door6Asked{{SiteID: site, IP: addr, At: now, Sent: true}}}, now)
		if site == "site_buero" { // what two silent rounds would bring
			d, _, err := f.st.Door6(ctx, b.ID)
			must(t, err)
			d.State, d.JudgedAt = store.Door6Shut, &now
			must(t, f.st.SaveDoor6(ctx, d))
		}
	}
}
