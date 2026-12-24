package envfile

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := `
# comment
EXCUBRA_DATA_DIR=/data
export EXCUBRA_INGEST_LISTEN=":8443"
EXCUBRA_OVERLAY_LISTEN='100.64.0.5:8080'
EMPTY=
`
	m, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if m["EXCUBRA_DATA_DIR"] != "/data" || m["EXCUBRA_INGEST_LISTEN"] != ":8443" || m["EXCUBRA_OVERLAY_LISTEN"] != "100.64.0.5:8080" || m["EMPTY"] != "" {
		t.Fatalf("parsed: %v", m)
	}
	if _, err := Parse(strings.NewReader("NOEQUALS\n")); err == nil {
		t.Fatal("line without = accepted")
	}
}
