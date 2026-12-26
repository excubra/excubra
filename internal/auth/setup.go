package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/id"
)

// SetupFor is how long the link counts with which a person sets up their own account
// (ADR-0033).
const SetupFor = 48 * time.Hour

// NewSetupCode returns the code of such a link and the hash the store keeps. Nobody
// can read the code a second time.
func NewSetupCode() (code, hash string) {
	code = id.Secret(20)
	return code, HashSetupCode(code)
}

// HashSetupCode is what the store knows a code by. A person may have typed it: case and
// spaces do not count.
func HashSetupCode(code string) string {
	code = strings.ToLower(strings.Join(strings.Fields(code), ""))
	if code == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}
