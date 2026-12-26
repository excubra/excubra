// Package reportmail sends a customer's monthly report by mail (ADR-0038): on the first
// morning of a month the one that ended, to the addresses a person added to the customer.
// It is the report the customers' portal shows, never more.
package reportmail

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/alarm"
	"github.com/viico-labs/excubra/internal/server/operator"
	"github.com/viico-labs/excubra/internal/server/report"
	"github.com/viico-labs/excubra/internal/server/store"
)

const (
	every         = time.Minute
	hour          = 8                  // of the first morning, in the house's time zone
	giveUp        = 3 * 24 * time.Hour // a report is no alarm, and a mail server may have a bad weekend
	firstWait     = 5 * time.Minute
	longestWait   = 6 * time.Hour
	maxRecipients = 10 // per customer
)

// Refused is why something cannot be done, in the words the console shows.
type Refused string

func (r Refused) Error() string { return string(r) }

// Post is the way out: the mail server of the alarms.
type Post interface {
	CanWrite(ctx context.Context) (bool, error)
	Write(ctx context.Context, l alarm.Letter) error
}

// Service sends the reports.
type Service struct {
	Store *store.Store
	Post  Post
	Log   *slog.Logger
	Loc   *time.Location
	Now   func() time.Time
	// Shows is what a customer sees of their own (ADR-0037 §5).
	Shows func(ctx context.Context, t store.Tenant) (portalwire.Shows, error)
	// Contact is where a customer reaches the house; both may be empty.
	Contact func(ctx context.Context) (phone, mail string, err error)

	kick  chan struct{}
	round sync.Mutex // one round at a time
}

// New wires the service; it sends once Run runs.
func New(st *store.Store, post Post, loc *time.Location, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{Store: st, Post: post, Log: log, Loc: loc, Now: time.Now, kick: make(chan struct{}, 1)}
}

// Run sends until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Round(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("report mail", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// Drain waits for the round that is running: a mail on its way is noted as sent before
// the store closes.
func (s *Service) Drain() {
	s.round.Lock()
	defer s.round.Unlock()
}

// Due is the month whose report is out, and since when.
func (s *Service) Due() (month string, since time.Time) {
	now := s.Now().In(s.Loc)
	since = time.Date(now.Year(), now.Month(), 1, hour, 0, 0, 0, s.Loc)
	if now.Before(since) {
		since = time.Date(now.Year(), now.Month()-1, 1, hour, 0, 0, 0, s.Loc)
	}
	return time.Date(since.Year(), since.Month()-1, 1, 0, 0, 0, 0, s.Loc).Format("2006-01"), since
}

// Next is the next month that goes out by itself, and when.
func (s *Service) Next() (month string, at time.Time) {
	_, since := s.Due()
	return since.Format("2006-01"), time.Date(since.Year(), since.Month()+1, 1, hour, 0, 0, 0, s.Loc)
}

// Round sends what is due. One customer whose report cannot be made does not keep the
// others from theirs.
func (s *Service) Round(stop context.Context) error {
	s.round.Lock()
	defer s.round.Unlock()
	if stop.Err() != nil {
		return stop.Err()
	}
	ctx := context.WithoutCancel(stop) // what was handed over is written down, also while the server stops
	rs, err := s.Store.ReportRecipients(ctx, "")
	if err != nil || len(rs) == 0 {
		return err
	}
	if ok, err := s.Post.CanWrite(ctx); err != nil || !ok {
		return err // nothing is lost: what is due goes out once there is a mail server
	}
	byTenant := map[string][]store.ReportRecipient{}
	for _, r := range rs {
		byTenant[r.TenantID] = append(byTenant[r.TenantID], r)
	}
	ts, err := s.Store.Tenants(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range ts {
		if len(byTenant[t.ID]) == 0 {
			continue
		}
		if err := s.customer(ctx, stop, t, byTenant[t.ID]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.ID, err))
		}
		if stop.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

func (s *Service) customer(ctx, stop context.Context, t store.Tenant, rs []store.ReportRecipient) error {
	now := s.Now()
	month, since := s.Due()
	var due []store.ReportMail
	who := map[string]store.ReportRecipient{}
	for _, r := range rs {
		m, ok, err := s.Store.ReportMail(ctx, r.ID, month)
		if err != nil {
			return err
		}
		if !ok {
			if !r.CreatedAt.Before(s.over(month)) {
				continue // the month was over before anybody named this address
			}
			m = store.ReportMail{RecipientID: r.ID, Month: month, State: store.ReportPending, AskedAt: since}
			if now.Sub(since) > giveUp {
				m.AskedAt = now // the server was away; the days to try begin now
			}
		}
		if m.State == store.ReportPending && !m.NextAttemptAt.After(now) {
			due, who[r.ID] = append(due, m), r
		}
	}
	if len(due) == 0 {
		return nil
	}
	// a report that cannot be made is as little there as one that did not arrive
	unmade := func(err error) error {
		s.Log.Error("report not made", "tenant", t.ID, "month", month, "err", err)
		for _, m := range due {
			m.Attempts++
			if err := s.failed(ctx, m, who[m.RecipientID], errors.New("Der Bericht ließ sich nicht erstellen.")); err != nil { //nolint:staticcheck // read by people
				return err
			}
		}
		return err
	}
	shows, err := s.Shows(ctx, t)
	if err != nil {
		return unmade(err)
	}
	if !shows.Reports {
		return nil // not booked; should it be again within the month, it goes out
	}
	rep, err := report.Build(ctx, s.Store, t.ID, month, s.Loc, now)
	if err != nil {
		return unmade(err)
	}
	if !rep.Measured() {
		for _, m := range due {
			m.State = store.ReportNothing
			if err := s.Store.SaveReportMail(ctx, m); err != nil {
				return err
			}
		}
		return nil
	}
	l, err := s.letter(ctx, rep.Public(shows.Points, shows.Signals))
	if err != nil {
		return unmade(err)
	}
	for _, m := range due {
		if stop.Err() != nil {
			return nil
		}
		if err := s.send(ctx, l, m, who[m.RecipientID]); err != nil {
			return err
		}
	}
	return nil
}

// over is the moment a month ended.
func (s *Service) over(month string) time.Time {
	from, err := time.ParseInLocation("2006-01", month, s.Loc)
	if err != nil {
		return time.Time{}
	}
	return time.Date(from.Year(), from.Month()+1, 1, 0, 0, 0, 0, s.Loc)
}

// send tries one address once. The error is one of the store: that a mail did not arrive
// is noted at the address.
func (s *Service) send(ctx context.Context, l alarm.Letter, m store.ReportMail, r store.ReportRecipient) error {
	l.To, l.At = r.Mail, s.Now()
	l.ID = r.ID + "." + m.Month + "." + fmt.Sprint(m.AskedAt.Unix())
	// The attempt is written down first: if what became of it cannot be, on a full disk,
	// the customer does not get the same report every minute.
	m.Attempts++
	m.NextAttemptAt = l.At.Add(backoff(m.Attempts))
	if err := s.Store.SaveReportMail(ctx, m); err != nil {
		return err
	}
	if err := s.Post.Write(ctx, l); err != nil {
		return s.failed(ctx, m, r, err)
	}
	now := s.Now()
	m.State, m.SentAt, m.LastError = store.ReportSent, &now, ""
	s.Log.Info("report sent", "tenant", r.TenantID, "recipient", r.ID, "month", m.Month)
	if err := s.Store.SaveReportMail(ctx, m); err != nil {
		return err
	}
	return s.Store.Audit(ctx, now, "server", "report.mail", r.TenantID, m.Month+", "+r.Name+" <"+r.Mail+">")
}

// failed notes at the address why an attempt came to nothing, and when the next one is due.
func (s *Service) failed(ctx context.Context, m store.ReportMail, r store.ReportRecipient, why error) error {
	now := s.Now()
	m.LastError, m.NextAttemptAt = why.Error(), now.Add(backoff(m.Attempts))
	if now.Sub(m.AskedAt) >= giveUp {
		m.State = store.ReportFailed
	}
	s.Log.Warn("report not delivered", "tenant", r.TenantID, "recipient", r.ID, "month", m.Month, "attempt", m.Attempts, "gave_up", m.State == store.ReportFailed, "err", m.LastError)
	return s.Store.SaveReportMail(ctx, m)
}

func backoff(attempts int) time.Duration {
	d := firstWait
	for range attempts - 1 {
		if d *= 2; d > longestWait {
			return longestWait
		}
	}
	return d
}

func (s *Service) letter(ctx context.Context, rep report.Monthly) (alarm.Letter, error) {
	by := operator.Name(ctx, s.Store)
	file, err := rep.PDF(by)
	if err != nil {
		return alarm.Letter{}, err
	}
	phone, mail, err := s.Contact(ctx)
	if err != nil {
		return alarm.Letter{}, err
	}
	lines := []string{"Guten Tag,", "", "im Anhang ist der Monatsbericht für " + rep.MonthName() + ".", "", "Kurz gesagt:"}
	if all, ok := rep.Total(); ok {
		lines = append(lines, "- "+report.Percent(all, true)+" erreichbar")
	}
	silent := rep.Silent()
	outs, down := 0, report.Duration(0)
	for _, st := range rep.Sites {
		outs, down = outs+len(st.Outages), down+st.DownTotal
	}
	switch outs {
	case 0:
		if silent > 0 {
			lines = append(lines, "- kein Ausfall gemessen")
		} else {
			lines = append(lines, "- kein Ausfall")
		}
	case 1:
		lines = append(lines, "- 1 Ausfall, "+report.Length(down))
	default:
		lines = append(lines, fmt.Sprintf("- %d Ausfälle, zusammen %s", outs, report.Length(down)))
	}
	if silent > 0 {
		lines = append(lines, "- "+report.Length(silent)+" ohne Verbindung, in dieser Zeit wurde nicht gemessen")
	}
	switch {
	case mail != "" && phone != "":
		lines = append(lines, "", "Fragen dazu? Antworten Sie auf diese Mail oder rufen Sie an: "+phone)
	case mail != "":
		lines = append(lines, "", "Fragen dazu? Antworten Sie auf diese Mail.")
	case phone != "":
		lines = append(lines, "", "Fragen dazu? Rufen Sie an: "+phone)
	}
	from := by
	if from == "" {
		from = "EX0"
	} else {
		lines = append(lines, "", by)
	}
	return alarm.Letter{From: from, ReplyTo: mail, Subject: "Monatsbericht " + rep.MonthName(), Text: strings.Join(lines, "\n"),
		Name: "Monatsbericht " + rep.Month + ".pdf", Type: "application/pdf", File: file}, nil
}

// ---- addresses ------------------------------------------------------------------------------

// Add adds an address to a customer. The first report it gets by itself is the one of the
// month that runs.
func (s *Service) Add(ctx context.Context, tenantID, name, address, by string) (store.ReportRecipient, error) {
	r := store.ReportRecipient{ID: id.New("rrc"), TenantID: tenantID, Name: observed.Text(name, 60), CreatedAt: s.Now(), CreatedBy: by}
	if _, err := s.Store.Tenant(ctx, tenantID); err != nil {
		return r, err
	}
	if r.Name == "" {
		return r, Refused("Der Empfänger braucht einen Namen.")
	}
	a, err := alarm.MailAddress(address)
	if err != nil {
		return r, Refused(err.Error())
	}
	r.Mail = strings.ToLower(a)
	have, err := s.Store.ReportRecipients(ctx, tenantID)
	if err != nil {
		return r, err
	}
	if len(have) >= maxRecipients {
		return r, Refused(fmt.Sprintf("Mehr als %d Empfänger je Kunde gibt es nicht.", maxRecipients))
	}
	if err := s.Store.AddReportRecipient(ctx, r); errors.Is(err, store.ErrMailTaken) {
		return r, Refused("Diese Adresse bekommt den Bericht schon.")
	} else if err != nil {
		return r, err
	}
	return r, nil
}

// Remove takes an address away.
func (s *Service) Remove(ctx context.Context, tenantID, recipientID string) (store.ReportRecipient, error) {
	r, err := s.Store.ReportRecipient(ctx, tenantID, recipientID)
	if err != nil {
		return r, err
	}
	return r, s.Store.DeleteReportRecipient(ctx, tenantID, recipientID)
}

// Again sends the last report to an address now, also one it has.
func (s *Service) Again(ctx context.Context, t store.Tenant, recipientID string) (store.ReportRecipient, string, error) {
	r, err := s.Store.ReportRecipient(ctx, t.ID, recipientID)
	if err != nil {
		return r, "", err
	}
	if ok, err := s.Post.CanWrite(ctx); err != nil {
		return r, "", err
	} else if !ok {
		return r, "", Refused("Zuerst in den Einstellungen unter Alarm den Mailserver einrichten.")
	}
	if shows, err := s.Shows(ctx, t); err != nil {
		return r, "", err
	} else if !shows.Reports {
		return r, "", Refused("Der Monatsbericht gehört nicht zum Paket dieses Kunden.")
	}
	month, _ := s.Due()
	if err := s.Store.SaveReportMail(ctx, store.ReportMail{RecipientID: r.ID, Month: month, State: store.ReportPending, AskedAt: s.Now()}); err != nil {
		return r, "", err
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return r, month, nil
}
