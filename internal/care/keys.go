package care

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/viico-labs/excubra/internal/agent/durable"
)

// The technicians' keys: root's authorized_keys. Only somebody in front of the box
// changes them (ADR-0024, ADR-0043 §3).

// sshKey is a public key as it stands in one line: a type, the key, a name. Options are
// not taken: with them a key can carry a command.
type sshKey struct{ Type, Blob, Name string }

var sshLine = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/]+={0,2})(?: (.*))?$`)

const (
	minRSA     = 256  // bytes of the modulus: 2048 bits
	maxKeyText = 4000 // an RSA key of 16384 bits has 2800
)

func parseSSHKey(line string) (sshKey, bool) {
	m := sshLine.FindStringSubmatch(strings.Join(strings.Fields(line), " "))
	if m == nil || len(m[2]) > maxKeyText {
		return sshKey{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil {
		return sshKey{}, false
	}
	// the key says its own type first; one that was cut off when it was copied does not end
	// where its parts end
	var parts [][]byte
	for rest := raw; len(rest) > 0; {
		if len(rest) < 4 || int64(binary.BigEndian.Uint32(rest)) > int64(len(rest)-4) {
			return sshKey{}, false
		}
		n := binary.BigEndian.Uint32(rest)
		parts, rest = append(parts, rest[4:4+n]), rest[4+n:]
	}
	if len(parts) < 2 || string(parts[0]) != m[1] {
		return sshKey{}, false
	}
	if m[1] == "ssh-ed25519" && (len(parts) != 2 || len(parts[1]) != 32) {
		return sshKey{}, false
	}
	if m[1] == "ssh-rsa" && (len(parts) != 3 || len(bytes.TrimLeft(parts[2], "\x00")) < minRSA) {
		return sshKey{}, false
	}
	name := strings.Map(func(c rune) rune {
		if c > ' ' && c < 0x7f {
			return c
		}
		return '-'
	}, strings.TrimSpace(m[3]))
	return sshKey{Type: m[1], Blob: m[2], Name: clip(name, 60)}, true
}

func (k sshKey) line() string { return strings.TrimSpace(k.Type + " " + k.Blob + " " + k.Name) }

func (k sshKey) fingerprint() string {
	raw, _ := base64.StdEncoding.DecodeString(k.Blob)
	h := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

func (k sshKey) kind() string {
	t := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(k.Type, "sk-"), "ssh-"), "@openssh.com")
	if strings.HasPrefix(t, "ecdsa") {
		return "ECDSA"
	}
	return strings.ToUpper(strings.TrimPrefix(t, "ssh-"))
}

// says is what the audit log gets: enough to know which key it is.
func (k sshKey) says() string { return strings.TrimSpace(k.fingerprint() + " " + k.Name) }

// keyFile is the file behind the path: on some systems it is a link.
func keyFile(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

// technicians returns the keys that may log in, in their order. A line with options is
// one too; it is shown and can be removed.
func technicians(path string) ([]sshKey, error) {
	b, err := os.ReadFile(keyFile(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []sshKey
	for _, l := range strings.Split(string(b), "\n") {
		if k, ok := keyOf(l); ok {
			out = append(out, k)
		}
	}
	return out, nil
}

// keyOf finds the key in a line of authorized_keys, behind options if there are any.
func keyOf(l string) (sshKey, bool) {
	l = strings.TrimSpace(l)
	if l == "" || l[0] == '#' {
		return sshKey{}, false
	}
	if k, ok := parseSSHKey(l); ok {
		return k, true
	}
	if i := regexp.MustCompile(` (?:sk-)?(?:ssh|ecdsa)-`).FindStringIndex(l); i != nil {
		return parseSSHKey(l[i[0]+1:])
	}
	return sshKey{}, false
}

func addKey(path string, k sshKey) (bool, error) {
	have, err := technicians(path)
	if err != nil {
		return false, err
	}
	if hasKey(have, k) {
		return false, nil
	}
	return true, editKeys(path, func(ls []string) []string { return append(ls, k.line()) })
}

func hasKey(ks []sshKey, k sshKey) bool {
	return slices.ContainsFunc(ks, func(h sshKey) bool { return h.Blob == k.Blob })
}

func removeKey(path string, k sshKey) error {
	return editKeys(path, func(ls []string) []string {
		return slices.DeleteFunc(ls, func(l string) bool {
			h, ok := keyOf(l)
			return ok && h.Blob == k.Blob
		})
	})
}

func editKeys(path string, f func([]string) []string) error {
	path = keyFile(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var ls []string
	if s := strings.TrimRight(string(b), "\n"); s != "" {
		ls = strings.Split(s, "\n")
	}
	ls = f(ls)
	text := strings.Join(ls, "\n")
	if text != "" {
		text += "\n"
	}
	return durable.WriteFile(path, []byte(text), 0o600)
}
