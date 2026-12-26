package console

import "github.com/viico-labs/excubra/internal/brake"

// The brakes on guessing (ADR-0011, ADR-0033). An account locks after five failures,
// whoever makes them. An address gets twenty in a quarter of an hour, whatever it tries
// them on: password, code, set-up link.
const (
	triesPerAddress = 20
	tooManyMsg      = "Zu viele Versuche von dieser Adresse. In einer Viertelstunde geht es weiter."
)

func network(addr string) string { return brake.Network(addr) }
