// Package envfile reads the settings a role of the binary starts with (ADR-0009): from the
// environment, and from a file for what the environment does not say.
package envfile

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Load returns a lookup over the environment and a file; the environment wins. Without a
// path it reads usual, if there is such a file.
func Load(path, usual string, getenv func(string) string) (get func(key, def string) string, err error) {
	if path == "" {
		if _, err := os.Stat(usual); err == nil {
			path = usual
		}
	}
	values := map[string]string{}
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		values, err = Parse(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		if v := values[key]; v != "" {
			return v
		}
		return def
	}, nil
}

// Parse reads KEY=value lines (systemd EnvironmentFile style): blank lines
// and # comments are skipped, an optional "export " prefix and surrounding single
// or double quotes are stripped.
func Parse(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		s = strings.TrimPrefix(s, "export ")
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=value", line)
		}
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, " \t") {
			return nil, fmt.Errorf("line %d: bad key", line)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
