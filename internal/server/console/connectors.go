package console

// Connectors (ADR-0015): the device page lists them, the browser seals the
// credential to the box, the box reads the device and the readings land here.

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/seal"
	"github.com/viico-labs/excubra/internal/server/core"
	"github.com/viico-labs/excubra/internal/server/devsay"
	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/server/store"
	"github.com/viico-labs/excubra/internal/wire"
)

// connectorLabels are the German names of the closed connector list.
var connectorLabels = map[string]string{wire.ConnectorFortiGate: "FortiGate", wire.ConnectorStarface: "STARFACE", wire.ConnectorProxmox: "Proxmox VE", wire.ConnectorPBS: "Proxmox Backup Server", wire.ConnectorSNMP: "SNMP", wire.ConnectorUniFi: "UniFi", wire.ConnectorVMware: "VMware"}

// ConnectorLabel names a kind for people.
func ConnectorLabel(kind string) string {
	if l, ok := connectorLabels[kind]; ok {
		return l
	}
	return kind
}

// connectorView is a connector without its ciphertext.
type connectorView struct {
	ID              string             `json:"id"`
	DeviceID        string             `json:"deviceId"`
	Kind            string             `json:"kind"`
	KindLabel       string             `json:"kindLabel"`
	URL             string             `json:"url"`
	SealedBy        string             `json:"sealedBy"`
	SealedAt        time.Time          `json:"sealedAt"`
	IntervalS       int                `json:"intervalS"`
	TLSFingerprint  string             `json:"tlsFingerprint"`
	SeenFingerprint string             `json:"seenFingerprint"`
	Disabled        bool               `json:"disabled"`
	LastOK          *bool              `json:"lastOk"`
	LastError       string             `json:"lastError"` // in German
	Said            string             `json:"said"`      // the same as the box said it
	LastAt          *time.Time         `json:"lastAt"`
	Facts           json.RawMessage    `json:"facts"`
	FactsAt         *time.Time         `json:"factsAt"`
	Metrics         map[string]float64 `json:"metrics"`
	Class           string             `json:"class"` // ok | failed | paused | pending
	Forwards        *forwardsView      `json:"forwards,omitempty"`
	Backups         *backupView        `json:"backups,omitempty"`
}

// backupView is what the server makes of a backup server's machines (ADR-0034): the
// state and the name of each, which the rules decide, and the guests that have none.
type backupView struct {
	Machines map[string]backupMachine `json:"machines"` // by datastore[/namespace]/type/id
	Missing  []backupGuest            `json:"missing"`  // guests in use without a backup here
	Compared int                      `json:"compared"` // guests that were looked at; 0: nothing to compare with
	Sure     bool                     `json:"sure"`     // the token sees the whole server
}

type backupMachine struct {
	State  string    `json:"state"` // fresh | late | rests | unknown
	Name   string    `json:"name"`
	LateAt time.Time `json:"lateAt"` // without a new backup it is late from then on
}

type backupGuest struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
}

// viewBackups judges a backup server's last reading the way the findings do, now.
func viewBackups(c store.Connector, cons []store.Connector, now time.Time) *backupView {
	facts := map[string]any{}
	if json.Unmarshal(c.Facts, &facts) != nil {
		return nil
	}
	in := rules.Input{Kind: c.Kind, Facts: facts, Now: now, Hypervisors: core.Hypervisors(cons, now)}
	v := &backupView{Machines: map[string]backupMachine{}, Missing: []backupGuest{}}
	machines := rules.PBSMachines(in)
	for _, m := range machines {
		v.Machines[m.Key] = backupMachine{State: m.State, Name: m.Name, LateAt: m.Late}
	}
	gaps := rules.PBSMissing(in, machines)
	v.Compared, v.Sure = gaps.InUse, gaps.Sure
	for _, g := range gaps.Guests {
		v.Missing = append(v.Missing, backupGuest{Ref: g.Ref(), Name: g.Name})
	}
	return v
}

func viewConnector(c store.Connector, now time.Time) connectorView {
	v := connectorView{ID: c.ID, DeviceID: c.DeviceID, Kind: c.Kind, KindLabel: ConnectorLabel(c.Kind), URL: c.URL, SealedBy: strings.TrimPrefix(c.SealedBy, "console:"), SealedAt: c.SealedAt,
		IntervalS: c.IntervalS, TLSFingerprint: c.TLSFingerprint, SeenFingerprint: c.SeenFingerprint, Disabled: c.Disabled, LastOK: c.LastOK, LastError: devsay.Error(c.LastError), Said: c.LastError, LastAt: c.LastAt,
		Facts: germanProblems(c.Facts), FactsAt: c.FactsAt, Metrics: c.Metrics}
	if len(v.Facts) == 0 {
		v.Facts = json.RawMessage("{}")
	}
	if v.Metrics == nil {
		v.Metrics = map[string]float64{}
	}
	switch {
	case c.Disabled:
		v.Class = "paused"
	case c.LastOK == nil:
		v.Class = "pending"
	case *c.LastOK && c.LastAt != nil && now.Sub(*c.LastAt) > max(3*time.Duration(c.IntervalS)*time.Second, 15*time.Minute):
		v.Class = "stale" // it went well, but that was long ago: the box is silent, or stuck
	case *c.LastOK:
		v.Class = "ok"
	default:
		v.Class = "failed"
	}
	return v
}

// germanProblems puts the parts that could not be read into German and leaves the rest of
// the facts as they came. "_said" has each line as the box said it.
func germanProblems(facts json.RawMessage) json.RawMessage {
	var all map[string]json.RawMessage
	var problems []any
	if json.Unmarshal(facts, &all) != nil || json.Unmarshal(all["problems"], &problems) != nil {
		return facts
	}
	lines, said := devsay.Problems(problems)
	for key, v := range map[string]any{"problems": lines, "_said": said} { // the console shows no fact that begins with "_"
		b, err := json.Marshal(v)
		if err != nil {
			return facts
		}
		all[key] = b
	}
	b, err := json.Marshal(all)
	if err != nil {
		return facts
	}
	return b
}

// deviceConnectors feeds the connector tab of a device page.
type deviceConnectors struct {
	Box         *boxRow         `json:"box"` // the site's box, nil when the site has none
	SealKey     string          `json:"sealKey"`
	Fingerprint string          `json:"fingerprint"`
	Online      bool            `json:"online"`
	Kinds       []kindOption    `json:"kinds"`
	Connectors  []connectorView `json:"connectors"`
}

type kindOption struct {
	Kind   string     `json:"kind"`
	Label  string     `json:"label"`
	Fields []string   `json:"fields"` // what the credential document needs
	Modes  []kindMode `json:"modes,omitempty"`
}

// kindMode is an alternative credential document for a kind.
type kindMode struct {
	ID     string   `json:"id"`
	Label  string   `json:"label"`
	Hint   string   `json:"hint"`
	Fields []string `json:"fields"`
	Blank  []string `json:"blank,omitempty"` // which of them may stay empty
	Why    string   `json:"why,omitempty"`   // what stands behind the ⓘ
	// Commands make the credential on the device, one per line, to be copied. Extra are
	// further ones that only some need; Optional asks whether this is one of them.
	Commands []string `json:"commands,omitempty"`
	Extra    []string `json:"extra,omitempty"`
	Optional string   `json:"optional,omitempty"`
}

var kindOptions = []kindOption{
	{Kind: wire.ConnectorFortiGate, Label: "FortiGate", Fields: []string{"token"}, Modes: []kindMode{
		{ID: "token", Label: "API-Token, das nur lesen darf", Hint: "Auf der FortiGate unter System → Admin Profiles ein Profil »excubra-ro« anlegen, jeden Bereich auf Read, auch Firewall: Daraus liest die Box die Portfreigaben. Dann unter System → Administrators → Create New → REST API Admin den Benutzer »excubra« mit diesem Profil, Trusted Host = Adresse der Box. Beim Speichern zeigt die FortiGate den Token genau einmal. EX0 meldet sich nie als Administrator an.", Fields: []string{"token"}},
	}},
	{Kind: wire.ConnectorStarface, Label: "STARFACE", Fields: []string{"user", "password"}},
	// Proxmox VE: a token that can change nothing, and no administrator's login,
	// not even once (ADR-0027 §2). One connector reads the whole cluster.
	{Kind: wire.ConnectorProxmox, Label: "Proxmox VE", Fields: []string{"token_id", "secret"}, Modes: []kindMode{
		{ID: "token", Label: "API-Token, das nur lesen darf (PVEAuditor)", Hint: "Auf einem Knoten als root: »pveum user add ex0@pve«, dann »pveum acl modify / --users ex0@pve --roles PVEAuditor«, dann »pveum user token add ex0@pve ex0 --privsep 0«. Der letzte Befehl zeigt das Geheimnis genau einmal. Die Rolle liest und kann nichts starten, ändern oder löschen. Ein Konnektor je Cluster genügt; als Adresse einen Knoten angeben (Port 8006).", Fields: []string{"token_id", "secret"}},
	}},
	// Proxmox Backup Server: the role that sees the lists and no contents. The box
	// refuses a token that may do more (ADR-0034 §2).
	{Kind: wire.ConnectorPBS, Label: "Proxmox Backup Server", Fields: []string{"token_id", "secret"}, Modes: []kindMode{
		{ID: "token", Label: "API-Token, das nur Listen sieht (DatastoreAudit)", Hint: "Auf dem Backup-Server als root ausführen. Der zweite Befehl zeigt das Geheimnis genau einmal.",
			Why: "Die Rolle DatastoreAudit sieht, was wann gesichert wurde, aber keinen Inhalt, und sie darf nichts löschen. Benutzer und Token brauchen sie beide. Ein Token, das mehr darf, lehnt EX0 ab. Sichern auf diesem Server mehrere Kunden, statt /datastore nur den Namespace dieses Kunden angeben, zum Beispiel /datastore/main/muster.",
			Commands: []string{
				"proxmox-backup-manager user create ex0@pbs",
				"proxmox-backup-manager user generate-token ex0@pbs ex0",
				"proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id ex0@pbs",
				"proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id 'ex0@pbs!ex0'",
			},
			Optional: "Holt er Sicherungen von einem anderen Backup-Server?",
			Extra: []string{
				"proxmox-backup-manager acl update /remote RemoteAudit --auth-id ex0@pbs",
				"proxmox-backup-manager acl update /remote RemoteAudit --auth-id 'ex0@pbs!ex0'",
			},
			Fields: []string{"token_id", "secret"}},
	}},
	// VMware: an account, because the API knows no token. The box refuses one that may
	// do more than read, and stops after two wrong passwords (ADR-0041 §2, §3).
	{Kind: wire.ConnectorVMware, Label: "VMware", Fields: []string{"user", "password"}, Modes: []kindMode{
		{ID: "esxi", Label: "Einzelner ESXi-Host", Hint: "Auf dem Host als root ausführen (SSH). Der erste Befehl fragt nach dem neuen Passwort.",
			Why: "Die Rolle »Read-only« sieht Host, Datastores und virtuelle Maschinen und kann nichts starten, ändern oder löschen. Ein Konto, das mehr darf, lehnt EX0 ab, root immer. Ohne SSH geht es im Host Client: Manage → Security & users → Users, danach Rechtsklick auf Host → Permissions, Rolle »Read-only«.",
			Commands: []string{
				"esxcli system account add -i ex0 -p -c",
				"esxcli system permission set --id ex0 -r ReadOnly",
			},
			Fields: []string{"user", "password"}},
		{ID: "vcenter", Label: "vCenter", Hint: "Im vSphere Client unter Administration → Users and Groups den Benutzer »ex0« in der Domäne vsphere.local anlegen. Dann unter Global Permissions hinzufügen: Rolle »Read-only«, »Propagate to children« an. Der Benutzer heißt hier ex0@vsphere.local.",
			Why:    "Ein Konnektor am vCenter liest alle Hosts, die daran hängen; sie brauchen keinen eigenen. Die Rolle »Read-only« kann nichts starten, ändern oder löschen. Ein Konto, das mehr darf, lehnt EX0 ab.",
			Fields: []string{"user", "password"}},
	}},
	// UniFi: a key carries the rights of the account that made it, and nothing tells the
	// box what those are. The dialog says so instead of promising more (ADR-0040 §2).
	{Kind: wire.ConnectorUniFi, Label: "UniFi", Fields: []string{"key", "site"}, Modes: []kindMode{
		{ID: "key", Label: "API-Schlüssel", Hint: "In UniFi Network unter Settings → Control Plane → Integrations anlegen, er wird nur einmal gezeigt. Der Schlüssel darf meist mehr als lesen, EX0 nutzt nur Lesen.",
			Why:    "Der Schlüssel darf so viel wie das Konto, mit dem er angelegt wurde. EX0 kann das nicht nachsehen. Deshalb ein eigenes lokales Konto nehmen, damit den Schlüssel anlegen und das Konto danach auf »View Only« stellen: Nach Berichten von Anwendern liest der Schlüssel dann weiter und ändert nichts mehr. Zugesagt hat das der Hersteller nicht. Eine alte, selbst betriebene Network-Anwendung ohne UniFi OS (Port 8443) kennt keine Schlüssel.",
			Fields: []string{"key", "site"}, Blank: []string{"site"}},
	}},
	// SNMP: whatever speaks it. Version 3 first; version 2c sends the word that opens the
	// device in the clear, and says so here (ADR-0039 §3).
	{Kind: wire.ConnectorSNMP, Label: "SNMP", Fields: []string{"user", "auth_password", "priv_password"}, Modes: []kindMode{
		{ID: "v3", Label: "SNMP v3, verschlüsselt", Hint: "Für NAS, USV, Drucker und Switch. Auf dem Gerät SNMP v3 einschalten und einen Benutzer »ex0« anlegen, der nur lesen darf: Anmeldung mit SHA, Verschlüsselung mit AES.",
			Why:    "Synology: Systemsteuerung → Terminal & SNMP → SNMP. QNAP: Systemsteuerung → Netzwerk- und Dateiservices → SNMP. APC: Configuration → Network → SNMPv3, dort Benutzer und Zugriff. Zwei verschiedene Passwörter mit mindestens 12 Zeichen nehmen und, wo es geht, nur die Adresse der Box zulassen. EX0 liest nur, es kennt keinen Befehl zum Ändern.",
			Fields: []string{"user", "auth_password", "priv_password"}},
		{ID: "v2c", Label: "SNMP v2c, unverschlüsselt", Hint: "Nur für Geräte, die v3 mit AES nicht können. Die Community geht im Klartext durchs Netz: eine eigene vergeben, nicht »public«, und nur zum Lesen.",
			Why:    "Wer im Netz mitliest, kennt danach die Community und kann das Gerät selbst auslesen. Wo es geht, auf dem Gerät nur die Adresse der Box zulassen.",
			Fields: []string{"community"}},
	}},
}

func (s *Server) siteBox(ctx context.Context, siteID string) (*store.Box, error) {
	boxes, err := s.Store.Boxes(ctx, siteID)
	if err != nil {
		return nil, err
	}
	for _, b := range boxes {
		if b.RevokedAt == nil {
			b := b
			return &b, nil
		}
	}
	return nil, nil //nolint:nilnil // no box is a normal state
}

func (s *Server) apiDeviceConnectors(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	d := deviceConnectors{Kinds: kindOptions, Connectors: []connectorView{}}
	box, err := s.siteBox(ctx, dev.SiteID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	if box != nil {
		tm, sm, err := s.lookups(ctx)
		if err != nil {
			s.fail(w, r, err, http.StatusInternalServerError)
			return
		}
		row := s.boxRow(*box, sm, tm)
		d.Box = &row
		d.SealKey = box.SealKey
		d.Fingerprint = seal.Fingerprint(box.SealKey)
		d.Online = row.State.Status != "silent" && !row.State.LastHeartbeat.IsZero()
	}
	cons, err := s.Store.ConnectorsForDevice(ctx, dev.ID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	for _, c := range cons {
		var forwards *forwardsView
		forwards, c.Facts = s.connectorForwards(ctx, c)
		v := viewConnector(c, s.Now())
		v.Forwards = forwards
		if c.Kind == wire.ConnectorPBS && len(c.Facts) > 0 {
			tenant, err := s.Store.Connectors(ctx, c.TenantID)
			if err != nil {
				s.fail(w, r, err, http.StatusInternalServerError)
				return
			}
			v.Backups = viewBackups(c, tenant, s.Now())
		}
		d.Connectors = append(d.Connectors, v)
	}
	writeJSON(w, http.StatusOK, d)
}

// connectorCreate stores a sealed credential for a device. The browser did the
// sealing; this handler never sees a token.
func (s *Server) connectorCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.Store.Device(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	back := "/devices/" + dev.ID + "?tab=konnektor"
	kind := r.PostForm.Get("kind")
	if !wire.ValidConnectorKind(kind) {
		s.flashErr(w, r, "Unbekannte Konnektor-Art.", back)
		return
	}
	u, ok := cleanDeviceURL(kind, r.PostForm.Get("url"))
	if !ok {
		s.flashErr(w, r, badAddress(kind), back)
		return
	}
	sealed := strings.TrimSpace(r.PostForm.Get("sealed"))
	if len(sealed) < 80 || len(sealed) > 16*1024 {
		s.flashErr(w, r, "Versiegelte Zugangsdaten fehlen; der Browser muss sie für die Box versiegeln.", back)
		return
	}
	box, err := s.siteBox(ctx, dev.SiteID)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	if box == nil {
		s.flashErr(w, r, "Am Standort steht keine Box.", back)
		return
	}
	if box.SealKey == "" {
		s.flashErr(w, r, "Die Box ist zu alt dafür und braucht ein Update.", back)
		return
	}
	interval := 300
	if v, err := strconv.Atoi(r.PostForm.Get("interval_s")); err == nil && v >= 60 && v <= 3600 {
		interval = v
	}
	now := s.Now()
	c := store.Connector{ID: id.New("con"), TenantID: dev.TenantID, SiteID: dev.SiteID, BoxID: box.ID, DeviceID: dev.ID, Kind: kind, URL: u, Sealed: sealed,
		SealedBy: actor(r), SealedAt: now, IntervalS: interval, TLSFingerprint: connectorPinned(kind, r.PostForm.Get("tls_fingerprint")), CreatedAt: now}
	if err := s.Store.CreateConnector(ctx, c); err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	_ = s.Store.Audit(ctx, now, actor(r), "connector.create", c.ID, ConnectorLabel(kind)+" "+u+" for "+dev.ID)
	s.flash(w, r, ConnectorLabel(kind)+" verbunden. Das erste Ergebnis kommt in ein bis zwei Minuten.", back)
}

// connectorSecret replaces credential, address, interval or pin.
func (s *Server) connectorSecret(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.Store.Connector(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	back := "/devices/" + c.DeviceID + "?tab=konnektor"
	u := c.URL
	if said := strings.TrimSpace(r.PostForm.Get("url")); said != "" {
		clean, ok := cleanDeviceURL(c.Kind, said)
		if !ok {
			s.flashErr(w, r, badAddress(c.Kind), back)
			return
		}
		u = clean
	}
	sealed := strings.TrimSpace(r.PostForm.Get("sealed"))
	if sealed == "" {
		sealed = c.Sealed
	} else if len(sealed) < 80 || len(sealed) > 16*1024 {
		s.flashErr(w, r, "Versiegelte Zugangsdaten sind unbrauchbar.", back)
		return
	}
	interval := c.IntervalS
	if v, err := strconv.Atoi(r.PostForm.Get("interval_s")); err == nil && v >= 60 && v <= 3600 {
		interval = v
	}
	fp := c.TLSFingerprint
	if _, given := r.PostForm["tls_fingerprint"]; given {
		fp = connectorPinned(c.Kind, r.PostForm.Get("tls_fingerprint"))
	}
	by := c.SealedBy
	if sealed != c.Sealed {
		by = actor(r)
	}
	if err := s.Store.UpdateConnectorSecret(ctx, c.ID, u, sealed, by, fp, interval, s.Now()); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "connector.update", c.ID, u)
	s.flash(w, r, "Gespeichert.", back)
}

// connectorPin pins the certificate the box last saw.
func (s *Server) connectorPin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.Store.Connector(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	back := "/devices/" + c.DeviceID + "?tab=konnektor"
	if c.SeenFingerprint == "" {
		s.flashErr(w, r, "Die Box hat noch kein Zertifikat dieses Geräts gesehen.", back)
		return
	}
	if err := s.Store.UpdateConnectorSecret(ctx, c.ID, c.URL, c.Sealed, c.SealedBy, c.SeenFingerprint, c.IntervalS, c.SealedAt); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "connector.pin", c.ID, c.SeenFingerprint)
	s.flash(w, r, "Zertifikat bestätigt. Ein anderes wird ab jetzt abgelehnt.", back)
}

func (s *Server) connectorToggle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.Store.Connector(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	back := "/devices/" + c.DeviceID + "?tab=konnektor"
	if err := s.Store.SetConnectorDisabled(ctx, c.ID, !c.Disabled); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	if !c.Disabled {
		s.closeFindings(ctx, c.ID)
	}
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "connector.toggle", c.ID, strconv.FormatBool(!c.Disabled))
	if c.Disabled {
		s.flash(w, r, "Konnektor wieder aktiv.", back)
		return
	}
	s.flash(w, r, "Konnektor pausiert; die Box liest das Gerät nicht mehr.", back)
}

func (s *Server) connectorDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.Store.Connector(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	back := "/devices/" + c.DeviceID + "?tab=konnektor"
	if err := s.Store.DeleteConnector(ctx, c.ID); err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	s.closeFindings(ctx, c.ID)
	_ = s.Store.Audit(ctx, s.Now(), actor(r), "connector.delete", c.ID, ConnectorLabel(c.Kind)+" "+c.URL)
	s.flash(w, r, "Konnektor entfernt; die versiegelten Zugangsdaten sind gelöscht.", back)
}

// apiConnectorSamples returns one metric over a range for the chart.
func (s *Server) apiConnectorSamples(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.Store.Connector(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err, statusFor(err))
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		s.fail(w, r, errBadKey, http.StatusBadRequest)
		return
	}
	now := s.Now()
	from := now.Add(-24 * time.Hour)
	if r.URL.Query().Get("range") == "7d" {
		from = now.Add(-7 * 24 * time.Hour)
	}
	samples, err := s.Store.ConnectorSamples(ctx, c.TenantID, c.ID, key, from, now)
	if err != nil {
		s.fail(w, r, err, http.StatusInternalServerError)
		return
	}
	type point struct {
		At    time.Time `json:"at"`
		Value float64   `json:"value"`
	}
	out := make([]point, 0, len(samples))
	for _, smp := range samples {
		out = append(out, point{At: smp.At, Value: smp.Value})
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": key, "points": out})
}

func badAddress(kind string) string {
	if kind == wire.ConnectorSNMP {
		return "Adresse muss snmp://host sein, mit Port nur, wenn es nicht 161 ist."
	}
	return "Adresse muss https://host oder http://host sein, ohne Pfad."
}

// cleanDeviceURL accepts scheme://host[:port] and nothing else: http and https, and for
// SNMP snmp alone.
func cleanDeviceURL(kind, raw string) (string, bool) {
	schemes := []string{"https", "http"}
	if kind == wire.ConnectorSNMP {
		schemes = []string{"snmp"}
	}
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = schemes[0] + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !slices.Contains(schemes, u.Scheme) || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if kind == wire.ConnectorSNMP {
		port, err := strconv.ParseUint(cmp.Or(u.Port(), "161"), 10, 16)
		if err != nil || port == 0 || u.Hostname() == "" {
			return "", false
		}
	}
	return u.Scheme + "://" + u.Host, true
}

// connectorPinned is the certificate the box should insist on. SNMP has none.
func connectorPinned(kind, raw string) string {
	if kind == wire.ConnectorSNMP {
		return ""
	}
	return cleanFingerprint(raw)
}

// cleanFingerprint normalises a sha256 hex fingerprint (colons allowed) or returns "".
func cleanFingerprint(raw string) string {
	raw = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
	if len(raw) != 64 {
		return ""
	}
	for _, ch := range raw {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return ""
		}
	}
	return raw
}

var errBadKey = errBadRequest("key fehlt")

type errBadRequest string

func (e errBadRequest) Error() string { return string(e) }

// closeFindings resolves a connector's findings and drops their acknowledgements.
func (s *Server) closeFindings(ctx context.Context, connectorID string) {
	ids, err := s.Store.ResolveConnectorFindings(ctx, connectorID, s.Now())
	if err != nil {
		s.Log.Error("resolve findings", "connector", connectorID, "err", err)
		return
	}
	for _, id := range ids {
		_ = s.Store.DeleteAck(ctx, "finding", id)
	}
}
