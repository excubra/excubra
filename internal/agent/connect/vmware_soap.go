package connect

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
)

// The vSphere Web Services API as far as the reader speaks it (ADR-0041): SOAP over
// https at /sdk, on a single ESXi host and on a vCenter alike.

// Bounds of what a host may answer.
const (
	vmwMaxAnswer = 4 << 20  // bytes in one answer
	vmwMaxRead   = 64 << 20 // and in all answers of one reading
	vmwMaxDepth  = 128      // nested elements; a chain of 32 snapshots, VMware's limit, needs about 45
	vmwMaxPages  = 300      // parts one question may come in

	vmwMaxNodes     = 100_000   // elements in one answer: an empty one takes four bytes on the wire and a hundred in memory
	vmwMaxReadNodes = 1_500_000 // and in all answers of one reading; a thousand machines need about 600,000
)

// vmwMethod is a method of the API.
type vmwMethod string

// The methods this reader knows, the whole list. Two open and close its session, one
// makes a list that lives in that session and ends with it, the others only answer.
const (
	vmwContent  vmwMethod = "RetrieveServiceContent"
	vmwLogin    vmwMethod = "Login"
	vmwLogout   vmwMethod = "Logout"
	vmwView     vmwMethod = "CreateContainerView"
	vmwRetrieve vmwMethod = "RetrievePropertiesEx"
	vmwContinue vmwMethod = "ContinueRetrievePropertiesEx"
	vmwMay      vmwMethod = "HasPrivilegeOnEntity"
)

// vmwVersions are the API versions the reader asks for, the first one a host knows.
// What it reads exists since 5.0. An old version is asked for on purpose: a host
// answers in the words of the version it is asked in, so 8.0 and 9.0 answer alike.
var vmwVersions = []string{"6.5", "6.0", "5.5", "5.1", "5.0"}

var (
	vmwVersionText = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,5}){0,4}$`)
	vmwFaultKind   = regexp.MustCompile(`^[A-Za-z]{1,60}$`)
)

// vmwFault is a question the host answered with a fault.
type vmwFault struct {
	Method vmwMethod
	Status int    // the HTTP status where there was no fault in it
	Kind   string // "InvalidLogin", "NoPermission"; empty where the host names none
	Text   string
}

func (e *vmwFault) Error() string {
	switch {
	case e.Kind != "":
		return string(e.Method) + ": " + e.Kind
	case e.Text != "":
		return string(e.Method) + ": " + e.Text
	}
	return fmt.Sprintf("HTTP %d from %s", e.Status, e.Method)
}

func vmwIs(err error, kind string) bool {
	var f *vmwFault
	return errors.As(err, &f) && f.Kind == kind
}

type vmwClient struct {
	http    *http.Client
	base    string
	version string
	left    int64 // bytes this reading may still take in
	nodes   int   // elements it has taken in
}

// newVMWClient talks to one host: the session's cookie stays with it, and a redirect is
// not followed, because the password would go along.
func newVMWClient(c *http.Client, base string) (*vmwClient, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	own := *c
	own.Jar = jar
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &vmwClient{http: &own, base: base, left: vmwMaxRead}, nil
}

// choose asks which versions of the API the host speaks. The question carries no
// credential, so an address that is no VMware host never sees one.
func (c *vmwClient) choose(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/sdk/vimServiceVersions.xml", nil)
	if err != nil {
		return err
	}
	var doc struct {
		Spaces []struct {
			Name    string   `xml:"name"`
			Version string   `xml:"version"`
			Prior   []string `xml:"priorVersions>version"`
		} `xml:"namespace"`
	}
	status, err := c.do(req, &doc)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("HTTP %d from /sdk/vimServiceVersions.xml: is this an ESXi host or a vCenter?", status)
	}
	for _, s := range doc.Spaces {
		if strings.TrimSpace(s.Name) != "urn:vim25" {
			continue
		}
		for _, v := range vmwVersions {
			if slices.ContainsFunc(append(s.Prior, s.Version), func(k string) bool { return strings.TrimSpace(k) == v }) {
				c.version = v
				return nil
			}
		}
		// a release that has dropped all of them is asked in its own version
		own := strings.TrimSpace(s.Version)
		major, _, _ := strings.Cut(own, ".")
		if n, _ := strconv.Atoi(major); n < 5 || !vmwVersionText.MatchString(own) {
			return errors.New("the host is too old: its API is older than vSphere 5.0")
		}
		c.version = own
		return nil
	}
	return errors.New("the host does not speak the vSphere API")
}

// do sends a request and decodes the XML that comes back, within the bounds.
func (c *vmwClient) do(req *http.Request, out any) (int, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	// a fault comes with the status 500 and the reason in the body
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusInternalServerError {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return resp.StatusCode, nil
	}
	flat := &vmwFlat{c: c, d: xml.NewDecoder(&vmwTags{r: &vmwBody{r: resp.Body, c: c, left: vmwMaxAnswer}})}
	if err := xml.NewTokenDecoder(flat).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("answer: %w", err)
	}
	return resp.StatusCode, nil
}

// vmwBody ends an answer that is larger than any there is, and a reading that takes in
// more than all of them together.
type vmwBody struct {
	r    io.Reader
	c    *vmwClient
	left int64
}

func (b *vmwBody) Read(p []byte) (int, error) {
	most := min(b.left, b.c.left)
	if most <= 0 {
		return 0, errors.New("larger than expected")
	}
	n, err := b.r.Read(p[:min(int64(len(p)), most)])
	b.left, b.c.left = b.left-int64(n), b.c.left-int64(n)
	return n, err
}

// vmwTags refuses a tag longer than any the API has. The decoder keeps the attributes of
// one tag together before anybody sees them, and four megabytes of `a=""` are a hundred in
// memory.
type vmwTags struct {
	r     io.Reader
	in    int  // bytes of the tag that is open, 0 outside
	quote byte // the one that is open in it
}

const vmwMaxTag = 64 << 10

func (t *vmwTags) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	for _, b := range p[:n] {
		switch {
		case t.in == 0:
			if b == '<' {
				t.in = 1
			}
			continue
		case t.in == 1 && (b == '!' || b == '?'): // a comment or an instruction, which has no attributes
			t.in = 0
			continue
		case t.quote != 0:
			if b == t.quote {
				t.quote = 0
			}
		case b == '"' || b == '\'':
			t.quote = b
		case b == '>':
			t.in = 0
			continue
		}
		if t.in++; t.in > vmwMaxTag {
			return 0, errors.New("larger than expected")
		}
	}
	return n, err
}

// vmwFlat refuses a document that is nested deeper than any answer is, or has more in it.
type vmwFlat struct {
	c        *vmwClient
	d        *xml.Decoder
	depth, n int
}

func (f *vmwFlat) Token() (xml.Token, error) {
	t, err := f.d.RawToken()
	switch t.(type) {
	case xml.StartElement:
		if f.depth++; f.depth > vmwMaxDepth {
			return nil, errors.New("nested too deep")
		}
		f.n++
		if f.c.nodes++; f.n > vmwMaxNodes || f.c.nodes > vmwMaxReadNodes {
			return nil, errors.New("more elements than expected")
		}
	case xml.EndElement:
		f.depth--
	}
	return t, err
}

// vmwAsk calls one method and returns what it returns. args are the elements of the
// request in the order of the API reference; every value in them went through vmwEl or
// vmwRef.element.
func vmwAsk[T any](ctx context.Context, c *vmwClient, method vmwMethod, args string) (T, error) {
	var env struct {
		Body struct {
			Fault *struct {
				Text   string `xml:"faultstring"`
				Detail struct {
					Kinds []struct {
						XMLName xml.Name
						Type    string `xml:"type,attr"`
					} `xml:",any"`
				} `xml:"detail"`
			} `xml:"Fault"`
			Answer struct {
				Value T `xml:"returnval"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	var none T
	body := xml.Header + `<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><e:Body>` +
		`<` + string(method) + ` xmlns="urn:vim25">` + args + `</` + string(method) + `></e:Body></e:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/sdk", bytes.NewReader([]byte(body)))
	if err != nil {
		return none, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"urn:vim25/`+c.version+`"`)
	status, err := c.do(req, &env)
	switch {
	case err != nil:
		return none, fmt.Errorf("%s: %w", method, err)
	case env.Body.Fault != nil:
		f := &vmwFault{Method: method, Status: status, Text: observed.Text(env.Body.Fault.Text, pveTextLen)}
		for _, k := range env.Body.Fault.Detail.Kinds {
			_, kind, prefixed := strings.Cut(k.Type, ":")
			if !prefixed {
				kind = k.Type
			}
			if kind == "" { // <InvalidLoginFault> says as much as its type does
				kind = strings.TrimSuffix(k.XMLName.Local, "Fault")
			}
			if vmwFaultKind.MatchString(kind) {
				f.Kind = kind
			}
		}
		return none, f
	case status != http.StatusOK:
		return none, &vmwFault{Method: method, Status: status}
	}
	return env.Body.Answer.Value, nil
}

// vmwEl is one element of a request with its text escaped.
func vmwEl(name, text string) string {
	return "<" + name + ">" + vmwEscape(text) + "</" + name + ">"
}

func vmwEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a strings.Builder does not fail
	return b.String()
}

// vmwRef names an object on the host: {VirtualMachine vm-12}.
type vmwRef struct {
	Type string `xml:"type,attr"`
	ID   string `xml:",chardata"`
}

func (r vmwRef) element(name string) string {
	return "<" + name + ` type="` + vmwEscape(r.Type) + `">` + vmwEscape(r.ID) + "</" + name + ">"
}

// vmwNode is a value as it came. The values of a dozen properties have a dozen shapes;
// what is wanted of each is a few fields.
type vmwNode struct {
	XMLName xml.Name
	Type    string    `xml:"type,attr"`
	Text    string    `xml:",chardata"`
	Kids    []vmwNode `xml:",any"`
}

// at follows the names downwards; what is not there is an empty value.
func (n vmwNode) at(path ...string) vmwNode {
	for _, name := range path {
		i := slices.IndexFunc(n.Kids, func(k vmwNode) bool { return k.XMLName.Local == name })
		if i < 0 {
			return vmwNode{}
		}
		n = n.Kids[i]
	}
	return n
}

func (n vmwNode) all(name string) []vmwNode {
	var out []vmwNode
	for _, k := range n.Kids {
		if k.XMLName.Local == name {
			out = append(out, k)
		}
	}
	return out
}

func (n vmwNode) str() string { return strings.TrimSpace(n.Text) }

func (n vmwNode) num() (float64, bool) {
	f, err := strconv.ParseFloat(n.str(), 64)
	return f, err == nil && f >= 0 && f < 1<<62 // NaN is not >= 0
}

func (n vmwNode) yes() bool { return n.str() == "true" || n.str() == "1" }

func (n vmwNode) time() (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, n.str())
	return t.UTC(), err == nil && t.Year() > 2000 && t.Year() < 3000 // "never" is 1970
}

// vmwObject is one object with the properties that were asked for and that it has.
type vmwObject struct {
	Obj   vmwRef `xml:"obj"`
	Props []struct {
		Name  string  `xml:"name"`
		Value vmwNode `xml:"val"`
	} `xml:"propSet"`
	Missing []struct {
		Path string `xml:"path"`
	} `xml:"missingSet"`
}

// get is a property, and whether the object has it. An optional one that is not set is
// left out by the host.
func (o vmwObject) get(path string) (vmwNode, bool) {
	for _, p := range o.Props {
		if p.Name == path {
			return p.Value, true
		}
	}
	return vmwNode{}, false
}

func (o vmwObject) val(path string) vmwNode { v, _ := o.get(path); return v }

// refused says that the host has the property and did not give it.
func (o vmwObject) refused(path string) bool {
	for _, m := range o.Missing {
		if m.Path == path || strings.HasPrefix(path, m.Path+".") {
			return true
		}
	}
	return false
}

type vmwRows struct {
	Token   string      `xml:"token"`
	Objects []vmwObject `xml:"objects"`
}

// properties hands over the given properties of objects of one type, page by page so that
// not all of them lie in memory at once, and stops at most. It says whether that was all
// of them.
func (c *vmwClient) properties(ctx context.Context, collector vmwRef, objects, typ string, paths []string, page, most int, each func(vmwObject)) (bool, error) {
	var set strings.Builder
	for _, p := range paths {
		set.WriteString(vmwEl("pathSet", p))
	}
	rows, err := vmwAsk[vmwRows](ctx, c, vmwRetrieve, collector.element("_this")+
		"<specSet><propSet>"+vmwEl("type", typ)+set.String()+"</propSet>"+objects+"</specSet>"+
		"<options>"+vmwEl("maxObjects", strconv.Itoa(page))+"</options>")
	for n, pages := 0, 1; ; pages++ {
		if err != nil {
			return false, err
		}
		for _, o := range rows.Objects {
			if n++; n > most {
				return false, nil
			}
			each(o)
		}
		switch {
		case rows.Token == "":
			return true, nil
		case pages >= vmwMaxPages:
			return false, errors.New("the answer does not come to an end")
		}
		rows, err = vmwAsk[vmwRows](ctx, c, vmwContinue, collector.element("_this")+vmwEl("token", rows.Token))
	}
}

// one is the same for a single object.
func (c *vmwClient) one(ctx context.Context, collector, obj vmwRef, typ string, paths ...string) (vmwObject, error) {
	var out vmwObject
	_, err := c.properties(ctx, collector, vmwOne(obj), typ, paths, 1, 1, func(o vmwObject) { out = o })
	return out, err
}

// vmwOne and vmwIn say which objects are meant: one, or those in a view.
func vmwOne(r vmwRef) string { return "<objectSet>" + r.element("obj") + "</objectSet>" }

func vmwIn(view vmwRef) string {
	return "<objectSet>" + view.element("obj") + vmwEl("skip", "true") +
		`<selectSet xsi:type="TraversalSpec">` + vmwEl("type", "ContainerView") + vmwEl("path", "view") + vmwEl("skip", "false") + "</selectSet></objectSet>"
}
