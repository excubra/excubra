package alarm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/viico-labs/excubra/internal/server/notsent"
	"github.com/viico-labs/excubra/internal/server/store"
)

var topicRe = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)

// topic takes the address of an ntfy topic apart: https://push.example/ex0 is the
// server https://push.example/ and the topic ex0.
func topic(raw string) (*url.URL, string, error) {
	u, err := address(raw)
	if err != nil {
		return nil, "", err
	}
	path := strings.TrimRight(u.Path, "/")
	i := strings.LastIndexByte(path, '/')
	if i < 0 || !topicRe.MatchString(path[i+1:]) || u.RawQuery != "" {
		return nil, "", Refused("Die Adresse endet mit dem Thema, zum Beispiel https://ntfy.example/ex0-alarm.")
	}
	name := path[i+1:]
	u.Path, u.RawPath = path[:i+1], ""
	return u, name, nil
}

// push sends a message to an ntfy topic. It goes as JSON to the server's address, so
// neither the topic nor a name from a customer's network ever is a header.
func (s *Service) push(ctx context.Context, r store.AlarmRecipient, m message) error {
	token, err := s.Store.Setting(ctx, store.AlarmTokenSetting(r.ID))
	if err != nil {
		return err
	}
	u, name, err := topic(r.Address)
	if err != nil {
		return err
	}
	if token != "" && u.Scheme != "https" {
		return trouble("Das Zugriffstoken geht nur über eine verschlüsselte Verbindung")
	}
	priority, tag := 3, "information_source"
	switch m.kind {
	case store.AlarmRaised:
		priority, tag = 4, "rotating_light"
	case store.AlarmClear:
		tag = "white_check_mark"
	}
	body, err := json.Marshal(map[string]any{"topic": name, "title": m.title, "message": m.text(), "priority": priority, "tags": []string{tag}, "click": m.link})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return notsent.Why(err, name, token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "excubra")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client(u).Do(req)
	if err != nil {
		return notsent.Why(err, name, token)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return notsent.Why(notsent.Answer(resp.StatusCode), name, token)
}
