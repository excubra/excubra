package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// unifi reads one site of a UniFi Network application through the vendor's own local
// API (ADR-0040): its gateways, switches and access points, its wireless networks, and
// how many devices are connected. The sealed credential is {"key": "…", "site": "…"};
// the site may be left out where the key sees only one. Every request is a GET.
//
// One application can hold the sites of several customers, and a key sees all that its
// account sees. So this reader takes one site and never says a word about the others
// but how many there are. And a key does not say what it may do: nothing here can
// refuse one that may do more than read.
type unifi struct{}

// Bounds of one read (ADR-0040 §4). What the facts carry is bounded in finish.
const (
	unifiPage       = 200 // the most the API gives at once
	unifiMaxSites   = 1000
	unifiMaxDevices = 400
	unifiMaxWLANs   = 64

	unifiFilterFrom = 10              // the major release from which lists can be filtered, and tell of wireless networks
	unifiReserve    = 5 * time.Second // no further question when less of the read is left
)

var (
	unifiKey = regexp.MustCompile(`^[\x21-\x7e]{16,256}$`) // the vendor does not say what a key looks like
	unifiID  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)  // sites and devices are named by UUIDs in a path

	errNoUniFi = errors.New("no UniFi Network API at this address: it takes a UniFi OS console, a Cloud Key or a UniFi OS Server (often port 11443) with Network 9.0 or newer; an application installed on its own (port 8443) has no API keys")
)

// What the API returns, as far as the reader looks at it.
type (
	unifiSiteRow struct {
		ID   string `json:"id"`
		Ref  string `json:"internalReference"` // the short name in the application's address bar
		Name string `json:"name"`
	}
	unifiWLANRow struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Enabled  bool   `json:"enabled"`
		Security struct {
			Type string `json:"type"`
		} `json:"securityConfiguration"`
		Hotspot *struct {
			Type string `json:"type"`
		} `json:"hotspotConfiguration"`
	}
	// unifiWLAN is a wireless network as the facts carry it.
	unifiWLAN struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Security string `json:"security"`
		Enabled  bool   `json:"enabled"`
		Portal   bool   `json:"portal,omitempty"` // whoever joins meets a page first: a guest network
	}
)

func (unifi) Read(ctx context.Context, t Target) (Reading, error) {
	var cred struct {
		Key  string `json:"key"`
		Site string `json:"site"`
	}
	if err := json.Unmarshal(t.Secret, &cred); err != nil || !unifiKey.MatchString(cred.Key) {
		return Reading{}, errors.New("credential needs key (the API key), and site where the key sees several")
	}
	base, err := unifiBase(t.URL)
	if err != nil {
		return Reading{}, err
	}
	client := *t.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // the key goes to this console and nowhere else
	c := &unifiClient{ctx: ctx, http: &client, base: base, key: cred.Key}
	r := &unifiReading{c: c, state: t.State, now: t.Now, facts: map[string]any{}, metrics: map[string]float64{}, seen: map[string]bool{}}
	if r.state == nil {
		r.state = map[string]string{}
	}
	if r.now.IsZero() {
		r.now = time.Now()
	}

	version, err := c.version()
	if err != nil {
		return Reading{}, err
	}
	site, total, err := c.site(strings.TrimSpace(cred.Site))
	if err != nil {
		return Reading{}, err
	}
	r.site = "/v1/sites/" + site.ID
	r.filters = unifiMajor(version) >= unifiFilterFrom
	r.facts["version"], r.facts["site"], r.facts["sites"] = version, pveText(site.Name, pveNameLen), total

	devices := r.devices()
	r.clients()
	r.wifi()
	r.load(devices)
	for key := range r.state {
		if !r.seen[key] {
			delete(r.state, key) // the device is gone
		}
	}
	r.finish(devices)
	return Reading{Facts: r.facts, Metrics: r.metrics}, nil
}

// unifiReading is one read in progress.
type unifiReading struct {
	c        *unifiClient
	site     string // the path of the site
	filters  bool   // this release filters lists
	state    map[string]string
	now      time.Time
	facts    map[string]any
	metrics  map[string]float64
	problems []string
	unread   []string
	seen     map[string]bool // what of the state still belongs to something
}

// miss names a part that did not come: once in the fixed form the rules know, once for
// a person.
func (r *unifiReading) miss(part string, err error) {
	r.unread = append(r.unread, part)
	r.problems = append(r.problems, part+": "+pveText(plainly(err), pveTextLen))
}

// left says whether there is time for another question.
func (r *unifiReading) left() bool {
	dl, ok := r.c.ctx.Deadline()
	return r.c.ctx.Err() == nil && (!ok || time.Until(dl) >= unifiReserve)
}

// version asks what runs there, which is also how an address without the API shows.
func (c *unifiClient) version() (string, error) {
	var info struct {
		Version string `json:"applicationVersion"`
	}
	err := c.get("/v1/info", &info)
	var status unifiStatus
	switch {
	case errors.As(err, &status) && (status == http.StatusNotFound || status < 400), errors.Is(err, errNoJSON), err == nil && info.Version == "":
		return "", errNoUniFi
	case errors.Is(err, ErrAuth):
		return "", fmt.Errorf("%w: the API key is wrong, was deleted, or belongs to another console", ErrAuth)
	case err != nil:
		return "", fmt.Errorf("version: %w", err)
	}
	return pveText(info.Version, 40), nil
}

// site picks the site to read, and says how many the key sees. The names of the others
// belong to other customers: they are in no error and in no fact.
func (c *unifiClient) site(want string) (unifiSiteRow, int, error) {
	rows, total, err := unifiList[unifiSiteRow](c, "/v1/sites", unifiMaxSites)
	if err != nil {
		return unifiSiteRow{}, 0, fmt.Errorf("sites: %w", err)
	}
	total = max(total, len(rows))
	if total == 0 {
		return unifiSiteRow{}, 0, errors.New("the key sees no site: its account needs the role View Only at the customer's site")
	}
	if want == "" && total > 1 {
		return unifiSiteRow{}, 0, fmt.Errorf("the key sees %d sites: the name of this customer's site is needed", total)
	}
	var fits []unifiSiteRow
	for _, s := range rows {
		if unifiID.MatchString(s.ID) && (want == "" || strings.EqualFold(pveText(s.Name, pveTextLen), pveText(want, pveTextLen)) || s.Ref == want || s.ID == want) {
			fits = append(fits, s)
		}
	}
	switch len(fits) {
	case 1:
		return fits[0], total, nil
	case 0:
		return unifiSiteRow{}, 0, fmt.Errorf("the site that was named is not among the %d the key sees", total)
	}
	return unifiSiteRow{}, 0, errors.New("more than one site has this name: the short name from the application's address bar (/network/<short name>/) tells them apart")
}

// clients counts who is connected. A list of nothing carries the total, so not one name
// or address of somebody's phone comes to the box.
func (r *unifiReading) clients() {
	count := func(filter string) (float64, error) {
		if !r.left() {
			return 0, errNoTime
		}
		q := url.Values{"offset": {"0"}, "limit": {"0"}}
		if filter != "" {
			q.Set("filter", filter)
		}
		var page struct {
			Total *int `json:"totalCount"`
		}
		if err := r.c.get(r.site+"/clients?"+q.Encode(), &page); err != nil {
			return 0, err
		}
		if page.Total == nil || *page.Total < 0 {
			return 0, errors.New("no number in the answer")
		}
		return float64(*page.Total), nil
	}
	all, err := count("")
	if err != nil {
		r.miss("clients", err)
		return
	}
	r.metrics["clients"] = all
	if !r.filters {
		return
	}
	parts := map[string]float64{}
	for key, filter := range map[string]string{"clients_wired": "type.eq('WIRED')", "clients_wireless": "type.eq('WIRELESS')", "clients_guest": "access.type.eq('GUEST')"} {
		n, err := count(filter)
		if err != nil {
			r.miss("clients by kind", err)
			return
		}
		parts[key] = n
	}
	if all > 0 && parts["clients_wired"] == all && parts["clients_wireless"] == all {
		r.miss("clients by kind", errors.New("the application does not filter them"))
		return
	}
	for key, n := range parts {
		r.metrics[key] = n
	}
}

// wifi lists the wireless networks and how they are protected. The list says no
// passphrase; the page of a single network would, and is never asked for.
func (r *unifiReading) wifi() {
	if !r.filters {
		r.miss("wifi", errors.New("this release does not tell it, Network 10 and newer do"))
		return
	}
	if !r.left() {
		r.miss("wifi", errNoTime)
		return
	}
	rows, total, err := unifiList[unifiWLANRow](r.c, r.site+"/wifi/broadcasts", unifiMaxWLANs)
	if err != nil {
		r.miss("wifi", err)
		return
	}
	if total > len(rows) {
		r.miss("wifi", fmt.Errorf("%d networks, only the first %d are read", total, len(rows)))
	}
	out := []unifiWLAN{}
	for _, w := range rows {
		if !unifiID.MatchString(w.ID) {
			continue
		}
		out = append(out, unifiWLAN{ID: w.ID, Name: pveText(w.Name, pveNameLen), Security: strings.ToUpper(pveText(w.Security.Type, 40)), Enabled: w.Enabled, Portal: w.Hotspot != nil})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	r.facts["wifi"] = out
}

// ---- asking ---------------------------------------------------------------------------

type unifiClient struct {
	ctx  context.Context
	http *http.Client
	base string
	key  string
}

// unifiStatus is an answer that is not the one asked for.
type unifiStatus int

func (s unifiStatus) Error() string {
	if s == http.StatusForbidden {
		return "not permitted"
	}
	return "HTTP " + strconv.Itoa(int(s))
}

var (
	errNoJSON = errors.New("the answer is not JSON")
	errNoTime = errors.New("out of time, the rest follows")
)

// get asks one question. What the console writes into an error is not repeated: it
// could name what is not this customer's.
func (c *unifiClient) get(path string, out any) error {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.base+"/proxy/network/integration"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-KEY", c.key)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err // without the address, which has the ids of the site in it
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrAuth
	case resp.StatusCode != http.StatusOK:
		return unifiStatus(resp.StatusCode)
	}
	if err := decodeAnswer(resp.Body, out); err != nil {
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		if errors.Is(err, errTooMuch) {
			return errTooMuch
		}
		return errNoJSON
	}
	return nil
}

// unifiList reads a list to its end or to the bound, and says how long it really is.
func unifiList[T any](c *unifiClient, path string, most int) ([]T, int, error) {
	var out []T
	for {
		q := url.Values{"offset": {strconv.Itoa(len(out))}, "limit": {strconv.Itoa(min(unifiPage, most-len(out)))}}
		var page struct {
			Total int `json:"totalCount"`
			Data  []T `json:"data"`
		}
		if err := c.get(path+"?"+q.Encode(), &page); err != nil {
			return nil, 0, err
		}
		out = append(out, page.Data...)
		if len(page.Data) == 0 || len(out) >= page.Total || len(out) >= most {
			return out[:min(len(out), most)], page.Total, nil
		}
	}
}

// unifiBase is where the console answers: https, with the port of the address.
func unifiBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", errors.New("the address is not a URL")
	}
	if u.Scheme != "https" {
		return "", errors.New("UniFi is read over https only")
	}
	return "https://" + u.Host, nil
}

// unifiMajor is the first number of a release, 0 when there is none.
func unifiMajor(version string) int {
	major, _, _ := strings.Cut(version, ".")
	n, _ := strconv.Atoi(major)
	return n
}
