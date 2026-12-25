package devsay

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Words that stand in every other English sentence and in no German one.
var english = regexp.MustCompile(`(?:^|[^/\w])(the|is|are|and|of|with|for|from|not|needs?|wrong|only|first|than|it|its|this|that|does|did|says?|none|there|answers?|device|account|host|login|key|or|to|on|by|no|more|read|expected|larger|deep|address)(?:[^/\w]|$)`)

// Every sentence of the readers has a German one: whoever writes a new one is told here.
func TestEveryReaderSpeaksGerman(t *testing.T) {
	seen := 0
	for _, dir := range []string{"../../agent/connect", "../../agent/snmp"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, filepath.Join(dir, e.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				problem := false
				var args []ast.Expr
				switch f := call.Fun.(type) {
				case *ast.SelectorExpr:
					x, _ := f.X.(*ast.Ident)
					switch {
					case x != nil && x.Name == "errors" && f.Sel.Name == "New", x != nil && x.Name == "fmt" && f.Sel.Name == "Errorf":
						args = call.Args[:1]
					case f.Sel.Name == "miss":
						problem = true
						args = call.Args[:1]
					case f.Sel.Name == "more" && len(call.Args) == 2:
						args = call.Args[1:2]
					}
				case *ast.Ident:
					switch f.Name {
					case "append":
						if to := name(call.Args[0]); (to == "problems" || to == "Problems") && len(call.Args) == 2 {
							problem, args = true, call.Args[1:]
						}
					case "optional", "note":
						problem, args = true, call.Args[:1]
					}
				}
				for _, a := range args {
					said, ok := sentence(a)
					if !ok {
						continue
					}
					seen++
					got := Error(said)
					if problem {
						if !strings.Contains(said, ": ") {
							said += ": not permitted"
						}
						got = Problem(said)
					}
					if w := english.FindString(strings.ReplaceAll(got, "Read-only", "")); w != "" {
						t.Errorf("%s: %q becomes %q, with %q in it", set.Position(call.Pos()), said, got, strings.TrimSpace(w))
					}
				}
				return true
			})
		}
	}
	if seen < 150 {
		t.Errorf("only %d sentences were found: this test looks in the wrong place", seen)
	}
}

func name(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.SliceExpr:
		return name(x.X)
	}
	return ""
}

// sentence is a literal with something in the place of each verb, also where it is put
// together with a name.
func sentence(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(x.Value)
		if err != nil || x.Kind != token.STRING {
			return "", false
		}
		for verb, v := range map[string]string{"%d": "7", "%s": "xyz", "%q": `"xyz"`, "%w": "xyz", "%#x": "0x30"} {
			s = strings.ReplaceAll(s, verb, v)
		}
		return s, true
	case *ast.BinaryExpr:
		a, okA := sentence(x.X)
		b, okB := sentence(x.Y)
		if !okA && !okB {
			return "", false
		}
		if !okA { // a name: of a part, of a node
			a = "disks"
		}
		if !okB {
			b = "disks"
		}
		return a + b, true
	case *ast.CallExpr:
		if f, ok := x.Fun.(*ast.SelectorExpr); ok && (f.Sel.Name == "Sprintf" || f.Sel.Name == "Errorf") {
			return sentence(x.Args[0])
		}
	}
	return "", false
}

func TestError(t *testing.T) {
	for said, want := range map[string]string{
		"":                              "",
		"device refused the credential": "Das Gerät lehnt den Zugang ab",
		"device refused the credential: it does not know this user":                                                                                  "Das Gerät lehnt den Zugang ab: es kennt diesen Benutzer nicht",
		`Get "https://192.0.2.10:8006/api2/json/version": dial tcp 192.0.2.10:8006: connect: connection refused`:                                     "192.0.2.10:8006: dort nimmt nichts die Verbindung an: Adresse und Port prüfen, und ob der Dienst eingeschaltet ist",
		`version: Get "https://192.0.2.10:8006/api2/json/version": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`:       "Version: das Gerät antwortet nicht rechtzeitig",
		"HTTP 500 from /api2/json/cluster/resources":                                                                                                 "Antwort HTTP 500 auf /api2/json/cluster/resources",
		"device certificate changed: expected 11aa, got 22bb":                                                                                        "Das Zertifikat des Geräts ist ein anderes als das bestätigte. Bestätigt: 11aa, jetzt: 22bb",
		"the token may do more than look (Datastore.Modify on /datastore, 2 more): it is not used; give it the role DatastoreAudit and nothing else": "Das Token darf mehr als lesen (Datastore.Modify on /datastore, 2 weitere). Es wird nicht benutzt: nur die Rolle DatastoreAudit geben",
		"no answer over SNMP: the device says nobody listens there; SNMP is switched off, or it uses another port":                                   "Keine Antwort über SNMP: dort hört nichts zu. SNMP ist abgeschaltet, oder das Gerät nimmt einen anderen Port",
		`unknown connector kind "vmware"`: "Die Box kennt dieses Gerät noch nicht (»vmware«). Sie braucht zuerst ihr Update",
		"Fehler 0x17 im Modul":            "Fehler 0x17 im Modul", // the device's own words stay
	} {
		if got := Error(said); got != want {
			t.Errorf("%q\n got %q\nwant %q", said, got, want)
		}
	}
}

func TestProblem(t *testing.T) {
	for said, want := range map[string]string{
		"disks on pve1: not permitted":                                        "Platten (pve1): nicht erlaubt",
		"groups@haupt/kunden: HTTP 500 from /api2/json/x":                     "Sicherungen (haupt/kunden): Antwort HTTP 500 auf /api2/json/x",
		"raid: the device shows none; the view of the login may leave it out": "RAID: das Gerät zeigt keine. Vielleicht fehlt sie in der Ansicht des Zugangs",
		"backups of 3 machines: not read yet, the rest follows":               "Sicherungen von 3 Rechnern: noch nicht gelesen, der Rest folgt",
		"disks, pools and updates: not read yet on 2 node(s)":                 "Platten, Pools und Updates: auf 2 Servern noch nicht gelesen",
		"and 4 more": "Und 4 weitere",
	} {
		if got := Problem(said); got != want {
			t.Errorf("%q\n got %q\nwant %q", said, got, want)
		}
	}
	if got := Problems([]any{"disks: not permitted", 7}); got[0] != "Platten: nicht erlaubt" || got[1] != 7 {
		t.Errorf("%v", got)
	}
}
