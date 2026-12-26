package console

import (
	"strings"
	"testing"

	"github.com/viico-labs/excubra/internal/server/ai"
	"github.com/viico-labs/excubra/internal/server/ownnet"
)

func TestWhatToDoAboutTheHouse(t *testing.T) {
	for err, want := range map[string]string{
		"":                              "",
		ai.ErrTruncated.Error() + ": x": "Kontextlänge",
		`Post "http://10.0.0.5:11434/v1/chat/completions": dial tcp 10.0.0.5:11434: connect: connection refused`:      "auf diesem Port",
		`Post "http://10.0.0.5:11434/v1/chat/completions": dial tcp 10.0.0.5:11434: i/o timeout`:                      "nicht erreichbar",
		`Post "http://10.0.0.5:11434/v1/chat/completions": context deadline exceeded`:                                 "zu lange",
		`Post "https://ki.example.test/v1/chat/completions": dial tcp 198.51.100.7:443: ` + ownnet.ErrOutside.Error(): "ins Internet",
		`HTTP 404: {"error":{"message":"model 'x' not found"}}`:                                                       "gibt es auf dem KI-Server nicht",
		`HTTP 400: {"error":{"message":"the prompt is longer than the context length currently available"}}`:          "Kontextlänge",
		ai.ErrCloudModel.Error():  "in der Cloud von Ollama",
		ai.ErrTooLong.Error():     "passt nicht in die Kontextlänge",
		"HTTP 500: etwas anderes": "HTTP 500: etwas anderes",
	} {
		if got := houseWords(err); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: %q", err, got)
		}
	}
}
