package care

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/debver"
)

// An update of NetBird on a box at a customer (ADR-0043 §4). On 12.09.2026 a change to
// NetBird cut a customer's LAN off, so nothing starts here without a way back, and
// nothing counts as done before the box is connected as it was.

// The two clients of a box: one program, two daemons. The technicians' lives in a network
// namespace of its own.
const (
	customerUnit   = "netbird"
	operatorUnit   = "netbird-operator"
	operatorSocket = "unix:///var/run/netbird-operator.sock"
)

const (
	settleTime = 3 * time.Minute // for NetBird to connect again
	settleStep = 5 * time.Second
)

// How far an update is.
const (
	phaseReady = "ready" // both packages are here, nothing is changed
	phaseNew   = "new"   // the new one is going on
	phaseBack  = "back"  // the old one is going back on
	phaseDone  = "done"  // the new one is on and connected, only the result is missing
)

type netbirdStep struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Phase string `json:"phase"`
	// how it was before, and how it has to be again
	Runs     []string `json:"runs,omitempty"` // the daemons that ran
	Customer bool     `json:"customer"`       // connected
	Operator bool     `json:"operator"`
	Route    string   `json:"route,omitempty"`
	Gateway  string   `json:"gateway,omitempty"` // only if it answered
}

func (r *Runner) mark(st netbirdStep, step string) error {
	return change(r.P, func(s *State) {
		if s.Job != nil {
			s.Job.Netbird, s.Job.Step = &st, step
		}
	})
}

func (r *Runner) netbirdUpdate(ctx context.Context) (string, error) {
	if r.guest() {
		return "", errGuest
	}
	have, err := r.Exec(ctx, "dpkg-query", "-W", "-f", "${Version}", "netbird")
	have = strings.TrimSpace(have)
	if err != nil || have == "" {
		return "", sentence("NetBird ist auf dieser Box nicht installiert.")
	}
	if !newerNetbird(have) {
		return "NetBird ist schon auf " + have + ".", nil
	}
	if err := r.room(); err != nil {
		return "", err
	}
	if _, err := r.lists(ctx); err != nil {
		return "", err
	}
	r.step("NetBird " + NetbirdVersion + " holen")
	if err := r.fetchPackages(ctx, have, NetbirdVersion); err != nil {
		return "", err
	}
	st := netbirdStep{From: have, To: NetbirdVersion, Phase: phaseReady, Customer: r.connected(ctx, customerUnit), Operator: r.connected(ctx, operatorUnit)}
	for _, u := range []string{customerUnit, operatorUnit} {
		if r.active(ctx, u) {
			st.Runs = append(st.Runs, u)
		}
	}
	var gw netip.Addr
	if st.Route, gw = r.route(); gw.IsValid() && r.answers(ctx, gw.String()) {
		st.Gateway = gw.String()
	}
	st.Phase = phaseNew
	if err := r.mark(st, "NetBird "+st.To+" installieren"); err != nil {
		return "", err // without the note there is no way back after a power cut
	}
	why := r.put(ctx, st, st.To)
	if why == nil {
		r.step("Warten, bis das VPN wieder steht")
		why = r.settled(ctx, st)
	}
	if why == nil {
		// The packages stay until the result is written. If not even this note can be, the
		// next start goes back, and says so.
		st.Phase = phaseDone
		_ = r.mark(st, "")
		return r.netbirdDone(st), nil
	}
	return r.goBack(ctx, st, why.Error())
}

func (r *Runner) netbirdDone(st netbirdStep) string {
	r.spent = true
	return "NetBird " + st.From + " → " + st.To + "."
}

// finishNetbird ends an update a power cut interrupted. Whether the new version would have
// worked nobody knows, so the box gets the old one.
func (r *Runner) finishNetbird(ctx context.Context, st netbirdStep) (string, error) {
	if st.Phase == phaseReady {
		return "", sentence("Unterbrochen, bevor etwas geändert war. NetBird ist auf " + st.From + ".")
	}
	if st.Phase == phaseDone {
		return r.netbirdDone(st), nil
	}
	return r.goBack(ctx, st, "Das Update wurde unterbrochen")
}

func (r *Runner) goBack(ctx context.Context, st netbirdStep, why string) (string, error) {
	st.Phase = phaseBack
	if err := r.mark(st, "Zurück auf NetBird "+st.From); err != nil {
		r.Log.Error("care: state", "err", err)
	}
	why = strings.TrimSuffix(why, ".")
	if err := r.put(ctx, st, st.From); err != nil {
		return "", sentence(fmt.Sprintf("%s. Auch der Weg zurück auf %s ist gescheitert: %s. Bitte jetzt ansehen.", why, st.From, strings.TrimSuffix(err.Error(), ".")))
	}
	if err := r.settled(ctx, st); err != nil {
		return "", sentence(fmt.Sprintf("%s. Zurück auf %s, aber: %s. Bitte jetzt ansehen.", why, st.From, strings.TrimSuffix(err.Error(), ".")))
	}
	r.spent = true
	return "", sentence(fmt.Sprintf("%s. Zurück auf %s, alles ist verbunden wie vorher.", why, st.From))
}

// ---- packages ------------------------------------------------------------------------

// fetchPackages gets the packages of both versions. apt checks them against the signed
// lists of NetBird's repository.
func (r *Runner) fetchPackages(ctx context.Context, old, next string) error {
	dir := r.P.packageDir()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, v := range []string{old, next} {
		out, err := r.Exec(ctx, "env", "-C", dir, "apt-get", "-q", "download", "netbird="+v)
		if err != nil || r.packageFile(v) == "" {
			if v == old {
				return sentence("Das Paket der jetzigen Version " + old + " ist nicht mehr zu bekommen. Ohne Rückweg gibt es kein Update.")
			}
			if err == nil {
				err = errors.New("no file")
			}
			return said("NetBird "+v+" lässt sich nicht holen", out, err)
		}
	}
	return nil
}

func (r *Runner) packageFile(v string) string {
	m, _ := filepath.Glob(filepath.Join(r.P.packageDir(), "netbird_"+v+"_*.deb"))
	if len(m) != 1 {
		return ""
	}
	return m[0]
}

// put installs one of the two packages and restarts the technicians' client. The
// customer's is restarted by the package itself.
func (r *Runner) put(ctx context.Context, st netbirdStep, v string) error {
	f := r.packageFile(v)
	if f == "" {
		return sentence("Das Paket von NetBird " + v + " fehlt")
	}
	out, err := r.apt(ctx, "--allow-downgrades", "--allow-change-held-packages", "install", f)
	// held again whatever happened: no automatic update may touch it
	if hout, herr := r.Exec(ctx, "apt-mark", "hold", "netbird"); herr != nil {
		r.Log.Error("care: hold", "err", herr, "said", lastLine(hout))
	}
	if err != nil {
		return said("NetBird "+v+" lässt sich nicht installieren", out, err)
	}
	if slices.Contains(st.Runs, operatorUnit) {
		if out, err := r.Exec(ctx, "systemctl", "restart", operatorUnit); err != nil {
			return said("Der Techniker-Zugang startet nicht", out, err)
		}
	}
	return nil
}

// ---- is it as it was? -----------------------------------------------------------------

func (r *Runner) active(ctx context.Context, unit string) bool {
	_, err := r.Exec(ctx, "systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// connected asks one of the clients whether it has its server.
func (r *Runner) connected(ctx context.Context, unit string) bool {
	args := []string{"status", "--json"}
	if unit == operatorUnit {
		args = append([]string{"--daemon-addr", operatorSocket}, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := r.Exec(ctx, "netbird", args...)
	if err != nil {
		return false
	}
	var st struct {
		Management struct {
			Connected bool `json:"connected"`
		} `json:"management"`
	}
	i := strings.IndexByte(out, '{') // a warning may stand before it
	return i >= 0 && json.Unmarshal([]byte(out[i:]), &st) == nil && st.Management.Connected
}

// settled waits until everything is as it was before the update.
func (r *Runner) settled(ctx context.Context, st netbirdStep) error {
	for end := r.Now().Add(settleTime); ; r.Wait(ctx, settleStep) {
		why := r.asBefore(ctx, st)
		if ctx.Err() != nil { // then every question fails, and says nothing about the box
			return sentence("Die Zeit war um, bevor alles geprüft war")
		}
		if why == nil || r.Now().After(end) {
			return why
		}
	}
}

func (r *Runner) asBefore(ctx context.Context, st netbirdStep) error {
	for _, u := range st.Runs {
		if !r.active(ctx, u) {
			return sentence("NetBird läuft nicht")
		}
	}
	if route, _ := r.route(); route != st.Route {
		return sentence("Der Weg ins Internet hat sich geändert")
	}
	if st.Gateway != "" && !r.answers(ctx, st.Gateway) {
		return sentence("Das Gateway antwortet nicht mehr")
	}
	if st.Operator && !r.connected(ctx, operatorUnit) {
		return sentence("Der Techniker-Zugang verbindet sich nicht")
	}
	if st.Customer && !r.connected(ctx, customerUnit) {
		return sentence("Das Kunden-VPN verbindet sich nicht")
	}
	return nil
}

// route is the default route of the box as the kernel has it: interface and gateway.
func (r *Runner) route() (string, netip.Addr) { return defaultRoute(r.P.Root) }

func defaultRoute(root string) (string, netip.Addr) {
	f, err := os.Open(filepath.Join(root, "proc/net/route"))
	if err != nil {
		return "", netip.Addr{}
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.Fields(sc.Text()) // Iface Destination Gateway Flags … Mask
		if len(w) < 8 || w[1] != "00000000" || w[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(w[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var a [4]byte
		binary.LittleEndian.PutUint32(a[:], binary.BigEndian.Uint32(b)) // the kernel prints it the way a PC stores it
		gw := netip.AddrFrom4(a)
		return w[0] + " " + gw.String(), gw
	}
	return "", netip.Addr{}
}

func (r *Runner) answers(ctx context.Context, ip string) bool {
	_, err := r.Exec(ctx, "ping", "-n", "-c", "1", "-W", "2", ip)
	return err == nil
}

// sentence is an error a person reads as it is.
type sentence string

func (s sentence) Error() string { return string(s) }

// newerNetbird says whether this release would bring an installed version further.
func newerNetbird(have string) bool { return have != "" && debver.Newer(NetbirdVersion, have) }
