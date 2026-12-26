package console

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/store"
)

// Direct alarms (ADR-0029): who is told about an outage, on which way, and the sign of
// life for an outside watchdog. Passwords, tokens and the watchdog's address go in here
// and never come out again: the answers say that one is stored, not which.

type alarmView struct {
	Available  bool             `json:"available"`
	Settings   alarm.Settings   `json:"settings"`
	Mail       alarmMailView    `json:"mail"`
	Life       alarm.Life       `json:"life"`
	Recipients []alarmRecipient `json:"recipients"`
	Tenants    []alarmTenant    `json:"tenants"` // to choose from
	Nobody     []string         `json:"nobody"`  // customers nobody hears about, once anybody hears about any
}

type alarmTenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type alarmMailView struct {
	alarm.MailServer
	HasPassword bool `json:"hasPassword"`
}

type alarmRecipient struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Channel      string     `json:"channel"`
	Address      string     `json:"address"`
	Enabled      bool       `json:"enabled"`
	Hours        hours.Week `json:"hours"`
	Tenants      []string   `json:"tenants"` // ids, empty for every customer
	HasToken     bool       `json:"hasToken"`
	LastOK       *time.Time `json:"lastOk"`
	FailingSince *time.Time `json:"failingSince"`
	Error        string     `json:"error"`
	ErrorAt      *time.Time `json:"errorAt"`
	GaveUpAt     *time.Time `json:"gaveUpAt"`
}

func (s *Server) apiAlarmSettings(w http.ResponseWriter, r *http.Request) {
	if s.Alarm == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	v, err := s.alarmView(r.Context())
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) alarmView(ctx context.Context) (alarmView, error) {
	v := alarmView{Available: true, Recipients: []alarmRecipient{}, Tenants: []alarmTenant{}, Nobody: []string{}}
	var err error
	if v.Settings, err = s.Alarm.Settings(ctx); err != nil {
		return v, err
	}
	if v.Mail.MailServer, v.Mail.HasPassword, err = s.Alarm.MailServer(ctx); err != nil {
		return v, err
	}
	if v.Life, err = s.Alarm.Life(ctx); err != nil {
		return v, err
	}
	rs, err := s.Store.AlarmRecipients(ctx)
	if err != nil {
		return v, err
	}
	for _, r := range rs {
		token, err := s.Store.Setting(ctx, store.AlarmTokenSetting(r.ID))
		if err != nil {
			return v, err
		}
		v.Recipients = append(v.Recipients, alarmRecipient{ID: r.ID, Name: r.Name, Channel: r.Channel, Address: r.Address, Enabled: r.Enabled, Hours: r.Hours, Tenants: r.Tenants,
			HasToken: token != "", LastOK: r.LastOKAt, FailingSince: r.FailingSince, Error: r.LastError, ErrorAt: r.LastErrorAt, GaveUpAt: r.GaveUpAt})
	}
	ts, err := s.Store.Tenants(ctx)
	if err != nil {
		return v, err
	}
	anybody := slices.ContainsFunc(rs, func(r store.AlarmRecipient) bool { return r.Enabled })
	for _, t := range ts {
		v.Tenants = append(v.Tenants, alarmTenant{ID: t.ID, Name: t.Name})
		if anybody && !slices.ContainsFunc(rs, func(r store.AlarmRecipient) bool { return r.Enabled && r.HearsOf(t.ID) }) {
			v.Nobody = append(v.Nobody, t.Name)
		}
	}
	return v, nil
}

// withAlarm answers for a server without the service, which is only one in a test.
func (s *Server) withAlarm(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Alarm == nil {
			s.flashErr(w, r, "Alarme gibt es auf diesem Server nicht.", "/settings")
			return
		}
		h(w, r)
	}
}

// alarmDone answers a change: with the reason when it was refused, otherwise with an
// entry in the log and a word.
func (s *Server) alarmDone(w http.ResponseWriter, r *http.Request, err error, action, target, summary, msg string) {
	if refused := new(alarm.Refused); errors.As(err, refused) {
		s.flashErr(w, r, refused.Error(), "/settings")
		return
	}
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(r.Context(), s.Now(), actor(r), action, target, summary)
	s.flash(w, r, msg, "/settings")
}

func (s *Server) alarmSettingsSave(w http.ResponseWriter, r *http.Request) {
	on := func(name string) bool { return r.PostForm.Get(name) == "1" }
	delay, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("delay")))
	if err != nil {
		s.flashErr(w, r, "Die Wartezeit ist eine Zahl von Minuten.", "/settings")
		return
	}
	set := alarm.Settings{Box: on("box"), Host: on("host"), Security: on("security"), Source: on("source"), Delay: delay, Names: on("names")}
	var told []string
	for _, k := range []struct {
		on   bool
		name string
	}{{set.Box, "Box"}, {set.Host, "Gerät"}, {set.Security, "Sicherheit"}, {set.Source, "Quelle"}} {
		if k.on {
			told = append(told, k.name)
		}
	}
	summary := "Alarm bei: " + firstNonEmpty(strings.Join(told, ", "), "nichts") + "; nach " + strconv.Itoa(set.Delay) + " min; Inhalt " + map[bool]string{true: "mit Namen", false: "knapp"}[set.Names]
	s.alarmDone(w, r, s.Alarm.SaveSettings(r.Context(), set), "settings.alarm", "alarm", summary, "Alarm gespeichert.")
}

func (s *Server) alarmMailSave(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Get("clear") == "1" {
		s.alarmDone(w, r, s.Alarm.ForgetMailServer(r.Context()), "settings.alarm.mail", "smtp", "entfernt", "Mailserver entfernt. Alarme per Mail gehen nicht mehr hinaus.")
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("port")))
	m := alarm.MailServer{Host: r.PostForm.Get("host"), Port: port, TLS: r.PostForm.Get("tls"), User: r.PostForm.Get("user"), From: r.PostForm.Get("from")}
	err := s.Alarm.SaveMailServer(r.Context(), m, r.PostForm.Get("password"))
	s.alarmDone(w, r, err, "settings.alarm.mail", "smtp", strings.TrimSpace(m.Host)+":"+strconv.Itoa(port), "Mailserver gespeichert. Ob er Post annimmt, zeigt eine Testnachricht.")
}

func (s *Server) alarmLifeSave(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.PostForm.Get("url"))
	if raw == "" && r.PostForm.Get("clear") != "1" {
		s.flash(w, r, "Nichts geändert.", "/settings")
		return
	}
	if r.PostForm.Get("clear") == "1" {
		raw = ""
	}
	err := s.Alarm.SaveLife(r.Context(), raw)
	summary, msg := "aus", "Lebenszeichen ist aus. Fällt dieser Server aus, sagt das niemand."
	if raw != "" {
		msg = "Lebenszeichen ist an, jede Minute einmal."
		if v, lerr := s.Alarm.Life(r.Context()); lerr == nil {
			summary = "an " + v.Host
		}
	}
	s.alarmDone(w, r, err, "settings.alarm.life", "lifesign", summary, msg)
}

func (s *Server) alarmRecipientSave(w http.ResponseWriter, r *http.Request) {
	in := alarm.Input{ID: r.PathValue("id"), Name: r.PostForm.Get("name"), Channel: r.PostForm.Get("channel"), Address: r.PostForm.Get("address"),
		Token: r.PostForm.Get("token"), NoToken: r.PostForm.Get("no_token") == "1"}
	for id := range strings.SplitSeq(r.PostForm.Get("tenants"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			in.Tenants = append(in.Tenants, id)
		}
	}
	if r.PostForm.Get("reach") == "some" && len(in.Tenants) == 0 {
		s.flashErr(w, r, "Bitte mindestens einen Kunden auswählen.", "/settings")
		return
	}
	var err error
	if in.Hours, err = hours.Parse(r.PostForm.Get("hours")); err != nil {
		s.flashErr(w, r, badHours, "/settings")
		return
	}
	rcp, err := s.Alarm.SaveRecipient(r.Context(), in)
	action, msg := "alarm.recipient.create", rcp.Name+" bekommt jetzt Alarme. Ob sie ankommen, zeigt eine Testnachricht."
	if in.ID != "" {
		action, msg = "alarm.recipient.update", rcp.Name+" gespeichert."
	}
	summary := recipientText(rcp)
	if len(rcp.Hours) > 0 {
		summary += ", " + rcp.Hours.Text()
	}
	if len(rcp.Tenants) > 0 {
		summary += ", nur " + strings.Join(rcp.Tenants, " ")
	}
	s.alarmDone(w, r, err, action, rcp.ID, summary, msg)
}

func (s *Server) alarmRecipientSwitch(w http.ResponseWriter, r *http.Request) {
	on := r.PostForm.Get("on") == "1"
	rcp, err := s.Alarm.SwitchRecipient(r.Context(), r.PathValue("id"), on)
	word := map[bool]string{true: "an", false: "aus"}[on]
	msg := rcp.Name + " bekommt keine Alarme mehr."
	if on {
		msg = rcp.Name + " bekommt Alarme über alles, was ab jetzt ausfällt."
	}
	s.alarmDone(w, r, err, "alarm.recipient.update", rcp.ID, recipientText(rcp)+", "+word, msg)
}

func (s *Server) alarmRecipientDelete(w http.ResponseWriter, r *http.Request) {
	rcp, err := s.Store.AlarmRecipient(r.Context(), r.PathValue("id"))
	if err == nil {
		err = s.Store.DeleteAlarmRecipient(r.Context(), rcp.ID)
	}
	s.alarmDone(w, r, err, "alarm.recipient.delete", rcp.ID, recipientText(rcp), rcp.Name+" bekommt keine Alarme mehr.")
}

func (s *Server) alarmRecipientTest(w http.ResponseWriter, r *http.Request) {
	rcp, err := s.Alarm.Test(r.Context(), r.PathValue("id"))
	s.alarmDone(w, r, err, "alarm.recipient.test", rcp.ID, recipientText(rcp), "Testnachricht an "+rcp.Name+" ist hinaus.")
}

// recipientText names a recipient in the log: not where their messages go, because
// whoever knows a topic can read along.
func recipientText(r store.AlarmRecipient) string {
	return r.Name + " (" + map[string]string{store.AlarmMail: "Mail", store.AlarmNtfy: "ntfy"}[r.Channel] + ")"
}

// failedAlarms says that somebody who counts on being told is not: a warning that
// cannot come as an alarm.
func (s *Server) failedAlarms(ctx context.Context) []attention {
	if s.Alarm == nil {
		return nil
	}
	var out []attention
	rs, err := s.Store.AlarmRecipients(ctx)
	if err != nil {
		s.Log.Error("alarm recipients", "err", err)
	}
	for _, r := range rs {
		if r.Enabled && r.FailingSince != nil {
			out = append(out, attention{Kind: "alarm_failing", ID: r.ID, Name: "Alarm an " + r.Name, Href: "/settings", Since: *r.FailingSince, Detail: r.LastError})
		}
	}
	life, err := s.Alarm.Life(ctx)
	if err != nil {
		s.Log.Error("sign of life", "err", err)
	}
	if life.FailingSince != nil {
		out = append(out, attention{Kind: "lifesign_failing", ID: "lifesign", Name: "Lebenszeichen", Href: "/settings", Since: *life.FailingSince, Detail: life.Error})
	}
	return out
}
