package alarm

import (
	"context"
	"errors"
	"net/mail"
	"regexp"
	"slices"
	"strings"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/server/hours"
	"github.com/viico-labs/excubra/internal/server/store"
)

// maxRecipients bounds the list: this is a rota, not a newsletter.
const maxRecipients = 20

// Input is a recipient as the console sends one.
type Input struct {
	ID      string // empty for a new one
	Name    string
	Channel string
	Address string
	Hours   hours.Week
	Tenants []string // the customers to hear about; empty for all
	Token   string   // ntfy only; empty keeps the stored one
	NoToken bool     // forget the stored one
}

// SaveRecipient adds a recipient or changes one.
func (s *Service) SaveRecipient(ctx context.Context, in Input) (store.AlarmRecipient, error) {
	now := s.Now()
	r := store.AlarmRecipient{ID: id.New("rcp"), Enabled: true, CreatedAt: now, ActiveFrom: now}
	if in.ID != "" {
		var err error
		if r, err = s.Store.AlarmRecipient(ctx, in.ID); err != nil {
			return r, err
		}
	} else if all, err := s.Store.AlarmRecipients(ctx); err != nil {
		return r, err
	} else if len(all) >= maxRecipients {
		return r, Refused("Mehr als 20 Empfänger gibt es nicht.")
	}
	before := r
	if r.Name = observed.Text(in.Name, 60); r.Name == "" {
		return r, Refused("Der Empfänger braucht einen Namen.")
	}
	r.Channel, r.Address, r.Hours, r.Tenants = in.Channel, strings.TrimSpace(in.Address), in.Hours, nil
	for _, t := range in.Tenants {
		if _, err := s.Store.Tenant(ctx, t); errors.Is(err, store.ErrNotFound) {
			return r, Refused("Einen der Kunden gibt es nicht mehr. Bitte neu auswählen.")
		} else if err != nil {
			return r, err
		}
		if !slices.Contains(r.Tenants, t) {
			r.Tenants = append(r.Tenants, t)
		}
	}
	token := strings.TrimSpace(in.Token)
	switch r.Channel {
	case store.AlarmMail:
		addr, err := mailAddress(r.Address)
		if err != nil {
			return r, err
		}
		r.Address, token, in.NoToken = addr, "", true
	case store.AlarmNtfy:
		u, _, err := topic(r.Address)
		if err != nil {
			return r, err
		}
		stored, err := s.Store.Setting(ctx, store.AlarmTokenSetting(r.ID))
		if err != nil {
			return r, err
		}
		if in.NoToken {
			stored = ""
		}
		if old, _, err := topic(before.Address); stored != "" && token == "" && (err != nil || old.Scheme != u.Scheme || old.Host != u.Host) {
			return r, Refused("Das hinterlegte Zugriffstoken gehört zum bisherigen Server. Für einen anderen bitte neu eingeben oder entfernen.")
		}
		if (token != "" || stored != "") && u.Scheme != "https" {
			return r, Refused("Ein Zugriffstoken geht nur an eine Adresse mit https://.")
		}
		if strings.ContainsFunc(token, func(c rune) bool { return c <= ' ' || c > '~' }) || len(token) > 200 {
			return r, Refused("Das ist kein Zugriffstoken.")
		}
	default:
		return r, Refused("Diesen Weg gibt es nicht.")
	}
	if token == "" && !in.NoToken {
		return r, s.Store.SaveAlarmRecipient(ctx, r, nil)
	}
	return r, s.Store.SaveAlarmRecipient(ctx, r, &token)
}

// SwitchRecipient turns a recipient on or off. Whoever is switched on hears about what
// is reported from now on, not about what is already in the console.
func (s *Service) SwitchRecipient(ctx context.Context, recipientID string, on bool) (store.AlarmRecipient, error) {
	r, err := s.Store.AlarmRecipient(ctx, recipientID)
	if err != nil || r.Enabled == on {
		return r, err
	}
	if r.Enabled = on; on {
		r.ActiveFrom = s.Now()
	}
	return r, s.Store.SaveAlarmRecipient(ctx, r, nil)
}

// Test sends a test message, whether the recipient is on or not and whatever their
// hours are: somebody is standing there with the phone.
func (s *Service) Test(ctx context.Context, recipientID string) (store.AlarmRecipient, error) {
	r, err := s.Store.AlarmRecipient(ctx, recipientID)
	if err != nil {
		return r, err
	}
	now := s.Now()
	m := message{id: id.New("alm"), kind: kindTest, title: "EX0: Testnachricht", link: s.Base + "/settings", at: now,
		lines: []string{"So kommt ein Alarm an.", "Stand " + now.In(s.Engine.Zone()).Format(stamp)}}
	err = s.send(ctx, r, m)
	text := ""
	if err != nil {
		text = err.Error()
	}
	if serr := s.Store.SetAlarmResult(context.WithoutCancel(ctx), r.ID, s.Now(), text, false); serr != nil {
		return r, serr
	}
	if err != nil {
		return r, Refused("Nicht angekommen: " + text)
	}
	return r, nil
}

// send brings a message to a recipient. One that is on its way is not called back when
// the server stops: it would arrive and count as not sent.
func (s *Service) send(ctx context.Context, r store.AlarmRecipient, m message) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
	defer cancel()
	switch r.Channel {
	case store.AlarmMail:
		return s.post(ctx, r, m)
	case store.AlarmNtfy:
		return s.push(ctx, r, m)
	}
	return errors.New("alarm: unknown channel " + r.Channel)
}

// ---- the mail server --------------------------------------------------------------------

// mailAccess is what is stored: the server and its password in one piece, so there is
// no moment in which one of them belongs to another server.
type mailAccess struct {
	MailServer
	Password string `json:"password"`
}

func (s *Service) mailServer(ctx context.Context) (mailAccess, error) {
	var m mailAccess
	err := s.loadJSON(ctx, settingMail, &m)
	return m, err
}

// MailServer returns the mail server and whether a password is stored for it.
func (s *Service) MailServer(ctx context.Context) (MailServer, bool, error) {
	m, err := s.mailServer(ctx)
	return m.MailServer, m.Password != "", err
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$`)

// SaveMailServer stores the mail server. An empty password keeps the stored one, as
// long as it still goes to the same server for the same user.
func (s *Service) SaveMailServer(ctx context.Context, m MailServer, password string) error {
	m.Host, m.User = strings.TrimSpace(m.Host), strings.TrimSpace(m.User)
	if !hostRe.MatchString(m.Host) {
		return Refused("Der Mailserver ist ein Name wie smtp.example, ohne https:// davor.")
	}
	if m.Port < 1 || m.Port > 65535 {
		return Refused("Der Port liegt zwischen 1 und 65535.")
	}
	if m.TLS != startTLS && m.TLS != implicitTLS {
		return Refused("Ohne Verschlüsselung geht keine Mail hinaus.")
	}
	from, err := mailAddress(m.From)
	if err != nil {
		return err
	}
	m.From = from
	if len(m.User) > 200 || observed.Text(m.User, 200) != m.User {
		return Refused("Das ist kein Benutzername.")
	}
	old, err := s.mailServer(ctx)
	if err != nil {
		return err
	}
	switch {
	case m.User == "":
		password = "" // nothing to log in with: a stored password goes
	case password != "":
	case old.Password == "":
		return Refused("Zum Benutzer gehört ein Passwort.")
	case old.Host != m.Host || old.User != m.User:
		return Refused("Das hinterlegte Passwort gehört zum bisherigen Server und Benutzer. Bitte neu eingeben.")
	default:
		password = old.Password
	}
	return s.saveJSON(ctx, settingMail, mailAccess{m, password})
}

// ForgetMailServer removes the mail server and its password.
func (s *Service) ForgetMailServer(ctx context.Context) error {
	return s.Store.SetSetting(ctx, settingMail, "")
}

// mailAddress takes one plain address: no name in front, no second address behind.
func mailAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	a, err := mail.ParseAddress(raw)
	if err != nil || a.Name != "" || a.Address != raw || len(raw) > 254 || strings.ContainsFunc(raw, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return "", Refused("Das ist keine Mailadresse. Sie sieht aus wie alarm@muster.example.")
	}
	return raw, nil
}
