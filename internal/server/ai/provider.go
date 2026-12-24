package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/excubra/excubra/internal/observed"
)

// Request is one completion: a fixed system prompt and the situation as the user
// message. Response is the model's text and what it cost in tokens.
type Request struct {
	System    string
	User      string
	MaxTokens int
}

type Response struct {
	Text         string
	Model        string // the one that answered, which may not be the one that was asked
	InputTokens  int
	OutputTokens int
}

// ErrDeclined is a model that refused. The provider did its work; asking the same thing
// again brings the same answer.
var ErrDeclined = errors.New("the model declined to answer")

// ErrCutOff is an answer that did not fit into the tokens it was given.
var ErrCutOff = errors.New("the answer was cut off")

// StatusError is an answer of the provider that is not a success.
type StatusError struct {
	Status int
	Text   string
}

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Text) }

// Provider is the exchangeable model backend (E21).
type Provider interface {
	Name() string
	Model() string
	Complete(ctx context.Context, req Request) (Response, error)
}

// Anthropic speaks the Messages API.
type Anthropic struct {
	URL  string
	Key  string
	Mdl  string
	HTTP *http.Client
	// Fallback lets the API ask a second model when the first refuses. What the
	// boxes see of an attack is the kind of text a safety filter stumbles over.
	Fallback bool
}

// The API's own retry on another model, a beta feature: it picks the model by the
// reason of the refusal, and bills what was used.
const anthropicFallbackBeta = "server-side-fallback-2026-07-01"

func (a *Anthropic) Name() string  { return "anthropic" }
func (a *Anthropic) Model() string { return a.Mdl }

func (a *Anthropic) Complete(ctx context.Context, req Request) (Response, error) {
	// No temperature, top_p or top_k: the current Claude models (Fable 5.x, Opus
	// 5.x, Sonnet 5.5) answer a sampling parameter with HTTP 400. They also think
	// before they answer, and that thinking counts against max_tokens.
	body := map[string]any{"model": a.Mdl, "max_tokens": req.MaxTokens, "system": req.System,
		"messages": []map[string]any{{"role": "user", "content": req.User}}}
	headers := map[string]string{"x-api-key": a.Key, "anthropic-version": "2023-06-01"}
	if a.Fallback {
		body["fallbacks"] = "default"
		headers["anthropic-beta"] = anthropicFallbackBeta
	}
	var out struct {
		Model   string `json:"model"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			In  int `json:"input_tokens"`
			Out int `json:"output_tokens"`
		} `json:"usage"`
		StopReason  string `json:"stop_reason"`
		StopDetails *struct {
			Category    string `json:"category"`
			Explanation string `json:"explanation"`
			// the second model, where it would have been asked and was busy
			Recommended string `json:"recommended_model"`
		} `json:"stop_details"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	to, second := strings.TrimRight(a.URL, "/")+"/v1/messages", a.Fallback
	err := post(ctx, a.HTTP, to, headers, body, &out)
	var st *StatusError
	if a.Fallback && errors.As(err, &st) && st.Status == http.StatusBadRequest && strings.Contains(strings.ToLower(st.Text), "fallback") {
		// not offered for this model or this account: better one model than none
		second = false
		delete(body, "fallbacks")
		delete(headers, "anthropic-beta")
		err = post(ctx, a.HTTP, to, headers, body, &out)
	}
	if err != nil {
		return Response{}, err
	}
	if out.Error != nil {
		return Response{}, errors.New(out.Error.Message)
	}
	usage := Response{Model: firstNonEmpty(out.Model, a.Mdl), InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}
	switch out.StopReason {
	case "refusal": // HTTP 200, but the model declined: say so instead of parsing nothing
		why := "no reason given"
		if d := out.StopDetails; d != nil && (d.Category != "" || d.Explanation != "") {
			why = strings.TrimSpace(d.Category + " " + d.Explanation)
		}
		if d := out.StopDetails; second && d != nil && d.Recommended != "" { // worth asking again later
			return usage, fmt.Errorf("the model declined (%s), and the second one (%s) was busy", why, d.Recommended)
		}
		return usage, fmt.Errorf("%w (%s)", ErrDeclined, why)
	case "max_tokens":
		return usage, fmt.Errorf("%w after %d output tokens (max_tokens %d)", ErrCutOff, out.Usage.Out, req.MaxTokens)
	}
	var text strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	usage.Text = text.String()
	return usage, nil
}

// OpenAI speaks the chat completions API, which Ollama, OpenAI and most others
// offer under /v1/chat/completions.
type OpenAI struct {
	URL  string
	Key  string
	Mdl  string
	HTTP *http.Client
}

func (o *OpenAI) Name() string  { return "openai" }
func (o *OpenAI) Model() string { return o.Mdl }

func (o *OpenAI) Complete(ctx context.Context, req Request) (Response, error) {
	body := map[string]any{"model": o.Mdl, "max_tokens": req.MaxTokens, "temperature": 0.2,
		"messages": []map[string]any{{"role": "system", "content": req.System}, {"role": "user", "content": req.User}}}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			In  int `json:"prompt_tokens"`
			Out int `json:"completion_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	headers := map[string]string{}
	if o.Key != "" {
		headers["Authorization"] = "Bearer " + o.Key
	}
	if err := post(ctx, o.HTTP, strings.TrimRight(o.URL, "/")+"/v1/chat/completions", headers, body, &out); err != nil {
		return Response{}, err
	}
	if out.Error != nil {
		return Response{}, errors.New(out.Error.Message)
	}
	if len(out.Choices) == 0 {
		return Response{}, errors.New("empty answer")
	}
	return Response{Text: out.Choices[0].Message.Content, Model: o.Mdl, InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}, nil
}

func post(ctx context.Context, hc *http.Client, url string, headers map[string]string, body any, out any) error {
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Minute}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		return &StatusError{Status: res.StatusCode, Text: observed.Text(string(data), 300)}
	}
	return json.Unmarshal(data, out)
}
