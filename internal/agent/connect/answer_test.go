package connect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/viico-labs/excubra/internal/observed"
	"github.com/viico-labs/excubra/internal/wire"
)

func TestListed(t *testing.T) {
	for in, want := range map[string]int{
		``: 0, `{}`: 0, `{"a":1,"b":2}`: 0, `[]`: 1, `[1]`: 1, `[1,2,3]`: 3, `{"data":[{"a":1,"b":[1,2]},{}]}`: 4,
		`["a,b","c\",d\\",{"x":"[,"}]`: 3, `]]],,,`: 0, `[[[`: 3, `"[,,,`: 0,
	} {
		if got := listed([]byte(in)); got != want {
			t.Errorf("%s: %d, want %d", in, got, want)
		}
	}
}

// Whatever a device sends, the box stays small: the program may use 256 MB and is killed
// above that, with everything it watches.
func TestAnswersThatWantMemory(t *testing.T) {
	rows := strings.Repeat("{},", maxAnswer/3-100) + "{}"
	soap := `<e:Envelope xmlns:e="x"><e:Body><R xmlns="urn:vim25"><returnval><objects><obj type="HostSystem">h</obj><propSet><name>name</name><val>` +
		strings.Repeat("<a/>", vmwMaxAnswer/4-200) + `</val></propSet></objects></returnval></R></e:Body></e:Envelope>`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "vimServiceVersions.xml"):
			_, _ = w.Write([]byte(vmwVersionsDoc))
		case r.URL.Path == "/sdk":
			_, _ = w.Write([]byte(soap))
		default:
			_, _ = w.Write([]byte(`{"data":[` + rows + `],"totalCount":9}`))
		}
	}))
	defer srv.Close()
	r := testRunner()
	for kind, sealed := range map[string]string{
		wire.ConnectorProxmox: pveTestCred, wire.ConnectorVMware: vmwTestCred, wire.ConnectorUniFi: `{"key":"muster-schluessel-0123456789abcdef"}`,
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		cfg := wire.ConnectorConfig{ID: "con_" + kind, Kind: kind, URL: srv.URL, Sealed: sealed}
		r.ReadOnce(context.Background(), cfg)
		runtime.ReadMemStats(&after)
		if rep, _ := r.Latest(cfg.ID); rep.OK || kind != wire.ConnectorUniFi && !strings.Contains(rep.Error, "than expected") {
			t.Errorf("%s: %+v", kind, rep)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 120 { // all of it together, whether it was given back or not
			t.Errorf("%s took %d MB for one answer", kind, mb)
		}
	}
}

// The words of an error are in part the device's: they must not fill the heartbeat, which
// the server then refuses with everything in it.
func TestAnErrorOfThreeMegabytes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<" + strings.Repeat("a\u202e", 1<<19) + ">x</b>"))
	}))
	defer srv.Close()
	r := testRunner()
	cfg := wire.ConnectorConfig{ID: "con_v", Kind: wire.ConnectorVMware, URL: srv.URL, Sealed: vmwTestCred}
	r.ReadOnce(context.Background(), cfg)
	rep, _ := r.Latest("con_v")
	if rep.OK || rep.Error == "" || len(rep.Error) > 4*observed.MaxDetail || strings.Contains(rep.Error, "\u202e") {
		t.Errorf("an error of %d bytes", len(rep.Error))
	}
}
