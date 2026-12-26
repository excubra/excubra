package care

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/viico-labs/excubra/internal/id"
	"github.com/viico-labs/excubra/internal/pin"
	"github.com/viico-labs/excubra/internal/pki"
	"github.com/viico-labs/excubra/internal/wire"
)

// The menu on the box's screen (ADR-0043 §3). What everybody sees is the state of the box;
// behind the PIN of the day are the few things for which somebody used to log in.

const (
	homeEvery = 5 * time.Second
	menuEvery = 2 * time.Second
	menuIdle  = 5 * time.Minute // then it closes: somebody walked away
	noteFor   = 4 * time.Second
	// a job that was asked for begins at once, or a minute later when another one was killed
	startWithin = 3 * time.Minute
	agentUnit   = "excubra-agent.service"
	careUnit    = "excubra-care.service"
	agentUser   = "excubra-agent"
)

type menu struct {
	r      *Runner
	t      *term
	screen bool // the box's screen: people have to show the PIN
	idle   time.Duration
	note   time.Duration
	// Pipe is Exec with something to read, for a key that must not stand in the process list.
	pipe     func(ctx context.Context, in, name string, args ...string) (string, error)
	replaced func() bool

	unlocked bool
	netbird  string // the installed version
	box      bool   // no container
	asked    string // the request whose result is to be shown
	askedAt  time.Time
	last     Result
}

// RunMenu shows the menu on this terminal until somebody leaves it, on the box's screen
// until systemd stops it.
func RunMenu(p Paths, screen bool, log *slog.Logger) error {
	restore, err := rawTerminal(os.Stdin)
	if err != nil {
		return fmt.Errorf("care: no terminal: %w", err)
	}
	defer restore()
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP)
	if !screen {
		log = slog.New(slog.DiscardHandler) // the lines would land in the menu
	}
	for _, d := range []string{p.State, p.Run} {
		if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // see Runner.Run
			return err
		}
	}
	m := newMenu(New(p, log), newTerm(os.Stdin, os.Stdout), screen)
	defer m.t.leave()
	if !screen {
		m.unlocked = true
		m.main()
		return nil
	}
	m.home()
	return nil
}

func newMenu(r *Runner, t *term, screen bool) *menu {
	m := &menu{r: r, t: t, screen: screen, idle: menuIdle, note: noteFor}
	t.now = func() time.Time { return r.Now() }
	t.last = r.Now()
	m.pipe = func(ctx context.Context, in, name string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // names and arguments are this package's
		cmd.Stdin = strings.NewReader(in)
		// Without the terminal: it runs as the agent's user, and whoever took the agent over
		// could type into root's menu through it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	m.replaced = func() bool {
		now, err := os.Stat(r.P.Self)
		mine, merr := os.Stat("/proc/self/exe")
		return err == nil && merr == nil && !os.SameFile(now, mine)
	}
	return m
}

// ---- the screen everybody sees ---------------------------------------------------------

func (m *menu) head(title string) []string {
	now := m.r.Now().Format("02.01.2006 15:04")
	name := "EX0  " + hostname()
	return []string{bold + green + "EX0" + plain + bold + strings.TrimPrefix(pad(name, width-len(now)-1), "EX0") + plain + dim + now, dim + strings.Repeat("─", width-1), bold + title, ""}
}

func (m *menu) state() []string {
	var out []string
	for _, f := range facts(m.r.P, m.r.Now()) {
		color := ""
		if f.Bad {
			color = red
		}
		out = append(out, dim+pad(f.Name, 11)+plain+color+clip(f.Text, width-13))
	}
	return out
}

// home waits for somebody. It ends when the terminal is gone or a newer version of this
// program lies ready; systemd starts it again.
func (m *menu) home() {
	for {
		m.unlocked = false
		if err := noteClock(m.r.P, m.r.Now()); err != nil {
			m.r.Log.Error("care: the day of the PIN", "err", err)
		}
		m.t.paint(append(append(m.head("Zustand"), m.state()...), "", dim+"Enter: Menü"))
		switch m.t.key(homeEvery) {
		case keyEOF:
			return
		case keyRet, ' ':
			if m.enter() {
				m.main()
			}
			m.t.forget()
		}
		if m.replaced() {
			return
		}
	}
}

// enter asks for the PIN. A box without an identity, or one its server does not take any
// more, opens without: nobody could look its PIN up. All one can do then is enroll it.
func (m *menu) enter() bool { return m.stranded() || m.unlock() }

func (m *menu) stranded() bool {
	return readBoxID(m.r.P) == "" || readAgent(m.r.P.AgentSays).refused()
}

func (m *menu) unlock() bool {
	if m.unlocked {
		return true
	}
	if st, _ := ReadState(m.r.P.stateFile()); !st.PIN {
		m.say("PIN", "Diese Box hat noch keine PIN vom Server. Sie kommt, sobald die Box verbunden ist.", false)
		return false
	}
	why := ""
	for {
		now := m.r.Now()
		ls := append(m.head("PIN vom "+pin.Start(pin.Day(pinTime(m.r.P, now))).Format("02.01.2006")),
			"Sie steht in der EX0-Konsole bei dieser Box und gilt nur an diesem Tag.",
			dim+readBoxID(m.r.P), "")
		if why != "" {
			ls = append(ls, red+why, "")
		}
		d, err := waiting(m.r.P, now)
		if err != nil {
			m.say("PIN", "Die PIN lässt sich nicht prüfen: "+err.Error(), false)
			return false
		}
		if d > 0 {
			m.t.paint(append(ls, "Wieder möglich in "+short(d)+".", "", dim+"Esc: zurück"))
			switch m.t.key(menuEvery) {
			case keyEOF, keyEsc:
				return false
			}
			if m.r.Now().Sub(now) > m.idle {
				return false
			}
			continue
		}
		m.t.paint(ls)
		code, ok := m.t.ask("PIN", pin.Digits, digits, '•', m.idle)
		if !ok {
			return false
		}
		if code == "" {
			continue
		}
		ok, wait, err := tryPIN(m.r.P, code, m.r.Now())
		switch {
		case err != nil:
			m.say("PIN", "Die PIN lässt sich nicht prüfen: "+err.Error(), false)
			return false
		case ok:
			m.unlocked = true
			m.tell(wire.CareUnlocked, "")
			return true
		case wait > 0:
			why = "Zu oft falsch."
			m.tell(wire.CareWrongPIN, strconv.Itoa(readLock(m.r.P).Wrong))
		default:
			why = "Falsche PIN."
		}
	}
}

// ---- the menu -------------------------------------------------------------------------

func (m *menu) main() {
	ctx := context.Background()
	m.box = m.r.machine(ctx).Container == ""
	m.readNetbird(ctx)
	m.last, m.asked = Result{}, ""
	shown := m.r.Now() // the last key here, or the last news
	for {
		st, _ := ReadState(m.r.P.stateFile())
		if m.asked != "" {
			if res, done := st.Find(m.asked); done {
				m.asked, m.last, shown = "", res, m.r.Now()
				m.readNetbird(ctx)
			} else if st.Job == nil && m.r.Now().Sub(m.askedAt) > startWithin {
				m.withdraw(m.asked)
				m.asked, m.last, shown = "", Result{ID: m.asked, Detail: "Das hat nicht angefangen. Bitte noch einmal versuchen."}, m.r.Now()
			}
		}
		if m.gone() {
			// Whoever waits for a job may go on looking. The next key needs the PIN again: it
			// may be somebody else's.
			m.unlocked = !m.screen
			if m.asked == "" && m.r.Now().Sub(shown) >= m.idle {
				return
			}
		}
		m.t.paint(m.menuLines(st))
		c := m.t.key(menuEvery)
		if c == keyNo {
			continue
		}
		shown = m.r.Now()
		busy := st.Job != nil || m.asked != ""
		switch c {
		case keyEOF, keyEsc, '0', 'q':
			return
		case '1':
			if !busy && m.unlock() {
				m.ask(ctx, wire.TaskOSUpdate)
			}
		case '2':
			if !busy && m.unlock() {
				m.ask(ctx, wire.TaskNetbirdUpdate)
			}
		case '3':
			if m.box && m.unlock() {
				m.restart(ctx, st.Job)
			}
		case '4':
			if m.unlock() {
				m.keys(ctx)
			}
		case '5':
			if !busy && (m.stranded() || m.unlock()) {
				m.enroll(ctx)
			}
		}
		if m.replaced() && m.screen {
			return
		}
	}
}

// gone says that nobody pressed a key for a while, on whatever page.
func (m *menu) gone() bool { return m.r.Now().Sub(m.t.last) >= m.idle }

func (m *menu) menuLines(st State) []string {
	a := readAgent(m.r.P.AgentSays)
	updates := ""
	if n, err := strconv.Atoi(a["updates"]); err == nil {
		updates = map[bool]string{true: "aktuell", false: a["updates"] + " warten"}[n == 0]
	}
	nb := m.netbird
	switch {
	case nb == "":
		nb = "nicht installiert"
	case newerNetbird(nb):
		nb += " → " + NetbirdVersion
	default:
		nb += ", aktuell"
	}
	again := ""
	if st.RestartAt != nil {
		again = "geplant am " + st.RestartAt.In(m.r.Now().Location()).Format("02.01. 15:04")
	}
	if !m.box {
		again = "macht der Host"
	}
	ks, _ := technicians(m.r.P.SSHKeys)
	enroll := "Anmelden"
	if readBoxID(m.r.P) != "" {
		enroll = "Neu anmelden"
	}
	item := func(key, name, more string) string {
		return green + bold + key + plain + "  " + pad(name, 26) + dim + more
	}
	ls := append(append(m.head("Menü"), m.state()...), "",
		item("1", "Linux aktualisieren", updates),
		item("2", "NetBird aktualisieren", nb),
		item("3", "Neu starten", again),
		item("4", "Techniker-Schlüssel", strconv.Itoa(len(ks))),
		item("5", enroll, ""), "")
	switch {
	case st.Job != nil:
		ls = append(ls, bold+jobName(st.Job.Kind)+plain+dim+" läuft seit "+short(m.r.Now().Sub(st.Job.Since))+". "+plain+st.Job.Step, "")
	case m.asked != "":
		ls = append(ls, dim+"Es geht gleich los …", "")
	case m.last.ID != "":
		color := green
		if !m.last.OK {
			color = red
		}
		text := wrapped(m.last.Detail, width-2)
		for _, l := range text[:min(len(text), 4)] {
			ls = append(ls, color+l)
		}
		ls = append(ls, "")
	}
	return append(ls, dim+"Esc: schließen")
}

func jobName(kind string) string {
	switch kind {
	case wire.TaskOSUpdate:
		return "Linux aktualisieren"
	case wire.TaskNetbirdUpdate:
		return "NetBird aktualisieren"
	default:
		return "Neustart planen"
	}
}

func (m *menu) readNetbird(ctx context.Context) {
	v, err := m.r.Exec(ctx, "dpkg-query", "-W", "-f", "${Version}", "netbird")
	if m.netbird = strings.TrimSpace(v); err != nil {
		m.netbird = ""
	}
}

// ask hands a job to the runner. The menu does not do it itself: it may be stopped, and a
// half-installed package is worse than an old one.
func (m *menu) ask(ctx context.Context, kind string) {
	q := Request{ID: id.New("screen"), Kind: kind}
	if err := WriteRequests(m.r.P.screenAsks(), append(m.waitingJobs(""), q)); err != nil {
		m.say(jobName(kind), err.Error(), false)
		return
	}
	if out, err := m.r.Exec(ctx, "systemctl", "start", "--no-block", careUnit); err != nil {
		m.withdraw(q.ID)
		m.say(jobName(kind), said("Das startet nicht", out, err).Error(), false)
		return
	}
	m.asked, m.askedAt, m.last = q.ID, m.r.Now(), Result{}
	m.tell(wire.CareAsked, kind)
}

// waitingJobs are the jobs of the screen that have not run yet, all but one.
func (m *menu) waitingJobs(but string) []Request {
	var reqs []Request
	st, _ := ReadState(m.r.P.stateFile())
	if b, err := readBounded(m.r.P.screenAsks(), 4096); err == nil {
		for _, q := range ParseRequests(b) {
			if _, done := st.Find(q.ID); !done && q.ID != but {
				reqs = append(reqs, q)
			}
		}
	}
	return reqs
}

// withdraw takes a job back that has not begun. Nobody expects it any more when the box
// gets to it later.
func (m *menu) withdraw(id string) {
	if err := WriteRequests(m.r.P.screenAsks(), m.waitingJobs(id)); err != nil {
		m.r.Log.Error("care: taking a job back", "err", err)
	}
}

// tell writes down what changed nothing that would have to wait for it.
func (m *menu) tell(kind, detail string) {
	if err := Tell(m.r.P, kind, detail, m.r.Now()); err != nil {
		m.r.Log.Error("care: state", "err", err)
	}
}

func (m *menu) restart(ctx context.Context, job *Job) {
	text := "Die Box startet sofort neu. Das dauert ein bis zwei Minuten."
	if job != nil { // TimeoutStopSec= in excubra-care.service
		text = "Es läuft noch: " + jobName(job.Kind) + ". Die Box wartet damit höchstens 15 Minuten und startet dann neu."
	}
	if !m.yes("Neu starten", text) {
		return
	}
	m.tell(wire.CareRestart, "")
	m.t.paint(append(m.head("Neu starten"), "Die Box startet neu …"))
	if out, err := m.r.Exec(ctx, "systemctl", "reboot"); err != nil {
		m.say("Neu starten", said("Das ging nicht", out, err).Error(), false)
		return
	}
	m.t.key(time.Minute)
}

// ---- keys ------------------------------------------------------------------------------

func (m *menu) keys(ctx context.Context) {
	const title = "Techniker-Schlüssel"
	for !m.gone() {
		ks, err := technicians(m.r.P.SSHKeys)
		if err != nil {
			m.say(title, err.Error(), false)
			return
		}
		ls := append(m.head(title), dim+"Wer einen davon hat, kommt über das Techniker-VPN per SSH auf die Box.", "")
		ls = append(ls, keyRows(ks)...)
		if len(ks) == 0 {
			ls = append(ls, "Keiner. Niemand kommt per SSH auf die Box.")
		}
		ls = append(ls, "", green+bold+"u"+plain+"  vom USB-Stick lesen", green+bold+"t"+plain+"  eintippen")
		if len(ks) > 0 {
			ls = append(ls, green+bold+"l"+plain+"  löschen")
		}
		m.t.paint(append(ls, "", dim+"Esc: zurück"))
		switch m.t.key(m.idle) {
		case keyEOF, keyNo, keyEsc, '0':
			return
		case 'u':
			f := m.stick(ctx, title)
			if len(f.SSH) == 0 {
				m.say(title, nothing(f, "SSH-Schlüssel"), false)
				continue
			}
			if i, ok := m.pick(title, "Welcher soll dazu?", keyRows(f.SSH)); ok {
				m.addKey(f.SSH[i])
			}
		case 't':
			m.t.paint(append(m.head(title), "Der ganze öffentliche Schlüssel in einer Zeile, zum Beispiel:", dim+"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… name", ""))
			s, ok := m.t.ask(">", 6000, printable, 0, m.idle)
			if !ok || s == "" {
				continue
			}
			k, ok := parseSSHKey(s)
			if !ok {
				m.say(title, "Das ist kein öffentlicher SSH-Schlüssel, oder es fehlt ein Stück.", false)
				continue
			}
			m.addKey(k)
		case 'l':
			if len(ks) == 0 {
				continue
			}
			i, ok := m.pick(title, "Welcher soll weg?", keyRows(ks))
			if !ok {
				continue
			}
			text := name(ks[i]) + " kommt danach nicht mehr auf die Box."
			if len(ks) == 1 {
				text = "Das ist der letzte. Danach kommt niemand mehr per SSH auf die Box."
			}
			if !m.yes("Schlüssel löschen", text) {
				continue
			}
			if !m.noted(title, wire.CareKeyRemoved, ks[i]) {
				continue
			}
			if err := removeKey(m.r.P.SSHKeys, ks[i]); err != nil {
				m.tell(wire.CareKeyAdded, ks[i].says()) // it is still there
				m.say(title, err.Error(), false)
				continue
			}
			m.say(title, "Gelöscht: "+name(ks[i]), true)
		}
	}
}

func (m *menu) addKey(k sshKey) {
	const title = "Techniker-Schlüssel"
	ks, err := technicians(m.r.P.SSHKeys)
	if err != nil {
		m.say(title, err.Error(), false)
		return
	}
	if hasKey(ks, k) {
		m.say(title, "Der ist schon auf der Box: "+name(k), true)
		return
	}
	if !m.noted(title, wire.CareKeyAdded, k) {
		return
	}
	if _, err := addKey(m.r.P.SSHKeys, k); err != nil {
		m.tell(wire.CareKeyRemoved, k.says()) // it never came
		m.say(title, err.Error(), false)
		return
	}
	m.say(title, "Eingetragen: "+name(k), true)
}

// noted writes the change of a key down before it is made. The server has to learn of
// every one: without room for it nothing is changed.
func (m *menu) noted(title, kind string, k sshKey) bool {
	st, _ := ReadState(m.r.P.stateFile())
	n := 0
	for _, a := range st.Actions {
		if !dispensable(a) {
			n++
		}
	}
	if n >= keepActions {
		m.say(title, "Zu viele Änderungen, von denen EX0 noch nichts weiß. Erst muss die Box wieder verbunden sein.", false)
		return false
	}
	if err := Tell(m.r.P, kind, k.says(), m.r.Now()); err != nil {
		m.r.Log.Error("care: state", "err", err)
		m.say(title, "Nichts geändert: Die Box kann es nicht aufschreiben. Ist die Platte voll?", false)
		return false
	}
	return true
}

func name(k sshKey) string {
	if k.Name != "" {
		return k.Name
	}
	return clip(k.fingerprint(), 24)
}

func keyRows(ks []sshKey) []string {
	out := make([]string, 0, len(ks))
	for i, k := range ks {
		who := k.Name
		if who == "" {
			who = "ohne Namen" // its fingerprint stands at the end of the row
		}
		out = append(out, green+bold+pad(strconv.Itoa(i+1), 3)+plain+pad(clip(who, 30), 32)+dim+pad(k.kind(), 9)+clip(k.fingerprint(), 22))
	}
	return out
}

// ---- enrollment ------------------------------------------------------------------------

func (m *menu) enroll(ctx context.Context) {
	title, old := "Anmelden", readBoxID(m.r.P)
	if old != "" {
		title = "Neu anmelden"
	}
	ls := append(m.head(title), "Den Anmelde-Schlüssel macht die EX0-Konsole unter „Neue Box“.")
	if old != "" {
		ls = append(ls, "Die Box bekommt eine neue Kennung. In der Konsole steht sie dann als neue Box.")
	}
	m.t.paint(append(ls, "", green+bold+"u"+plain+"  vom USB-Stick lesen", green+bold+"t"+plain+"  eintippen", "", dim+"Esc: zurück"))
	var key string
	switch m.t.key(m.idle) {
	case 'u':
		f := m.stick(ctx, title)
		if len(f.Enroll) == 0 {
			m.say(title, nothing(f, "Anmelde-Schlüssel"), false)
			return
		}
		rows := make([]string, 0, len(f.Enroll))
		for i, k := range f.Enroll {
			e, _ := pki.ParseEnrollmentKey(k)
			rows = append(rows, green+bold+pad(strconv.Itoa(i+1), 3)+plain+e.Address())
		}
		i, ok := m.pick(title, "Welcher Server?", rows)
		if !ok {
			return
		}
		key = f.Enroll[i]
	case 't':
		m.t.paint(append(m.head(title), "Der ganze Schlüssel. Er beginnt mit EX0:1:", ""))
		s, ok := m.t.ask(">", 512, printable, 0, m.idle)
		if !ok || s == "" {
			return
		}
		if _, err := pki.ParseEnrollmentKey(s); err != nil {
			m.say(title, "Das ist kein Anmelde-Schlüssel, oder es fehlt ein Stück.", false)
			return
		}
		key = s
	default:
		return
	}
	// Without the PIN a box only goes back to the server it knows. Another one would send
	// its own PIN, and with that comes the page with the technicians' keys.
	if e, err := pki.ParseEnrollmentKey(key); err == nil && old != "" && e.CAFingerprint != serverOf(m.r.P) && !m.unlocked {
		m.say(title, "Dieser Schlüssel gehört zu einem anderen Server. Dafür braucht es die PIN.", false)
		if !m.unlock() {
			return
		}
	}
	m.t.paint(append(m.head(title), "Die Box meldet sich an …"))
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// as the agent: the identity is its own, and root writes nothing into its directory
	out, err := m.pipe(ctx, key+"\n", "runuser", "-u", agentUser, "--", m.r.P.Self, "agent", "reenroll", "--state-dir", m.r.P.Agent)
	word, more, _ := strings.Cut(lastLine(out), " ")
	switch {
	case err == nil && word == "ok" && boxID.MatchString(more):
		if out, err := m.r.Exec(ctx, "systemctl", "restart", agentUnit); err != nil {
			m.say(title, said("Angemeldet, aber EX0 startet nicht", out, err).Error(), false)
			return
		}
		m.tell(wire.CareEnrolled, more)
		m.say(title, "Angemeldet als "+more+".", true)
	case word == "refused":
		m.say(title, "Der Server nimmt diesen Schlüssel nicht: Er ist benutzt, abgelaufen oder gesperrt. Es bleibt alles, wie es war.", false)
	case word == "unreachable":
		m.say(title, "Der Server ist nicht erreichbar. Es bleibt alles, wie es war. "+more, false)
	default:
		m.say(title, "Das ging nicht. Es bleibt alles, wie es war. "+clip(lastLine(out), 200), false)
	}
}

// serverOf is the fingerprint of the server's CA this box was enrolled at.
func serverOf(p Paths) string {
	b, _ := readBounded(p.agent("ca.fp"), 256)
	return strings.TrimSpace(string(b))
}

// ---- pieces ----------------------------------------------------------------------------

func (m *menu) stick(ctx context.Context, title string) stickFinds {
	m.t.paint(append(m.head(title), "Der USB-Stick wird gelesen …"))
	return m.r.readSticks(ctx)
}

func nothing(f stickFinds, what string) string {
	if f.Sticks == 0 {
		return "Kein USB-Stick gefunden."
	}
	return "Auf dem Stick ist kein " + what + ". Er gehört in eine Textdatei im obersten Ordner."
}

// pick lets somebody choose a row by its number.
func (m *menu) pick(title, question string, rows []string) (int, bool) {
	ls := append(append(m.head(title), rows...), "", question+dim+"  Esc: zurück", "")
	m.t.paint(ls)
	s, ok := m.t.ask("Nummer", 3, digits, 0, m.idle)
	n, err := strconv.Atoi(s)
	return n - 1, ok && err == nil && n >= 1 && n <= len(rows)
}

func (m *menu) yes(title, text string) bool {
	ls := m.head(title)
	ls = append(ls, wrapped(text, width-2)...)
	m.t.paint(append(ls, "", green+bold+"j"+plain+"  ja", green+bold+"n"+plain+"  nein"))
	m.t.forget()
	for {
		switch m.t.key(m.idle) {
		case 'j', 'J', 'y':
			return true
		case 'n', 'N', keyEsc, keyEOF, keyNo:
			return false
		}
	}
}

// say shows a sentence until a key is pressed or a moment has passed.
func (m *menu) say(title, text string, good bool) {
	color := red
	if good {
		color = green
	}
	ls := m.head(title)
	for _, l := range wrapped(text, width-2) {
		ls = append(ls, color+l)
	}
	m.t.paint(append(ls, "", dim+"Weiter mit Enter"))
	wait := m.note
	if !good {
		wait = m.idle // what went wrong stays until somebody has read it
	}
	m.t.key(wait)
}

func short(d time.Duration) string {
	if d < time.Minute {
		return strconv.Itoa(max(int(d.Seconds()), 1)) + " s"
	}
	return strconv.Itoa(int((d+59*time.Second)/time.Minute)) + " min"
}
