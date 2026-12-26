package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/observed"
)

// Request is one completion: a fixed system prompt and the situation as the user
// message. Response is the model's text and what it cost in tokens.
type Request struct {
	System    string
	User      string
	MaxTokens int
	Schema    json.RawMessage // the shape of the answer, for a server that can be held to one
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
	Label string // what it is called in what it wrote; empty: openai
	URL   string
	Key   string
	Mdl   string
	HTTP  *http.Client
	// Structured holds the server to the shape of the answer, where the request has one.
	Structured bool
	// Effort is how long a thinking model thinks; empty leaves it to the server.
	Effort string
	// Context is what the server is to give a request, in tokens; 0 is a provider's own
	// matter. Where it is set the server is asked first whether the model runs there and
	// gets that much, and an answer to a request that was read in part is refused.
	Context int
}

func (o *OpenAI) Name() string  { return firstNonEmpty(o.Label, "openai") }
func (o *OpenAI) Model() string { return o.Mdl }

// base is the server's address, however much of the API's path was entered with it.
func (o *OpenAI) base() string {
	return strings.TrimSuffix(strings.TrimRight(o.URL, "/"), "/v1")
}

// thoughts are what a model without a field of its own for them writes before the answer.
// Some servers write the opening tag into the question, so only the closing one comes back.
var thoughts = regexp.MustCompile(`(?s)^.*?</think(?:ing)?>`)

func withoutThoughts(text string) string {
	if t := strings.TrimSpace(text); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "```") {
		return t // the answer itself; what looks like a tag in it is a name some device gave itself
	}
	return thoughts.ReplaceAllString(text, "")
}

// serves asks an Ollama about the model before anything is sent to it: whether it runs
// there at all, or is a name for one in somebody's cloud, and how much it reads at once.
// Other servers do not know the question; they are asked for the answer right away. One
// that knows it and will not say is sent nothing. enough: the server named its context.
func (o *OpenAI) serves(ctx context.Context, headers map[string]string) (enough bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var is struct {
		RemoteHost  string `json:"remote_host"`
		RemoteModel string `json:"remote_model"`
		Context     int    `json:"serving_context_length"`
	}
	err = post(ctx, o.HTTP, o.base()+"/api/show", headers, map[string]string{"model": o.Mdl}, &is)
	var down *url.Error
	var st *StatusError
	switch {
	case errors.As(err, &down):
		return false, err // out of reach, or out of the house
	case errors.As(err, &st) && st.Status == http.StatusForbidden:
		return false, fmt.Errorf("%w (%w)", ErrUnsaid, err)
	case errors.As(err, &st) && (st.Status == http.StatusUnauthorized || st.Status == http.StatusTooManyRequests || st.Status >= 500):
		return false, err
	case err != nil:
		return false, nil // no such page, or a page that is none of an Ollama's
	case is.RemoteHost != "" || is.RemoteModel != "":
		return false, ErrCloudModel
	case is.Context > 0 && is.Context < o.Context:
		return false, fmt.Errorf("%w: the server gives it %d tokens, %d are entered", ErrTruncated, is.Context, o.Context)
	}
	return is.Context > 0, nil
}

// leastTokens is fewer than any server counts that read the whole request: German prose has
// up to four and a half bytes a token, JSON about three. A run of one character, which
// whoever names a device or a user can choose, is packed into next to nothing: it counts as one.
func leastTokens(req Request) int {
	size := func(text string) (n int) {
		for i := range len(text) {
			if i == 0 || text[i] != text[i-1] {
				n++
			}
		}
		return n
	}
	return size(req.System)/5 + size(req.User)/4
}

func (o *OpenAI) Complete(ctx context.Context, req Request) (Response, error) {
	body := map[string]any{"model": o.Mdl, "max_tokens": req.MaxTokens, "temperature": 0.2,
		"messages": []map[string]any{{"role": "system", "content": req.System}, {"role": "user", "content": req.User}}}
	if o.Structured && len(req.Schema) > 0 {
		body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "answer", "strict": true, "schema": req.Schema}}
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
			Finish string `json:"finish_reason"`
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
	if o.Effort != "" {
		body["reasoning_effort"] = o.Effort
	}
	enough := true
	if o.Context > 0 {
		var err error
		if enough, err = o.serves(ctx, headers); err != nil {
			return Response{}, err
		}
	}
	to := o.base() + "/v1/chat/completions"
	err := post(ctx, o.HTTP, to, headers, body, &out)
	for _, extra := range extras { // servers and models differ in what they know: better without it than not at all
		var st *StatusError
		if body[extra.field] != nil && errors.As(err, &st) && st.Status == http.StatusBadRequest && extra.names.MatchString(st.Text) {
			delete(body, extra.field)
			err = post(ctx, o.HTTP, to, headers, body, &out)
		}
	}
	if err != nil {
		return Response{}, err
	}
	if out.Error != nil {
		return Response{}, errors.New(out.Error.Message)
	}
	if len(out.Choices) == 0 {
		return Response{}, errors.New("empty answer")
	}
	usage := Response{Model: o.Mdl, InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}
	c := out.Choices[0]
	if !enough && out.Usage.In > 0 && out.Usage.In < leastTokens(req) {
		return usage, fmt.Errorf("%w: %d bytes sent, %d tokens read", ErrTruncated, len(req.System)+len(req.User), out.Usage.In)
	}
	switch {
	case c.Finish == "length":
		return usage, fmt.Errorf("%w after %d output tokens (max_tokens %d)", ErrCutOff, out.Usage.Out, req.MaxTokens)
	case c.Finish == "content_filter", c.Message.Refusal != "":
		return usage, fmt.Errorf("%w (%s)", ErrDeclined, firstNonEmpty(observed.Text(c.Message.Refusal, 200), "no reason given"))
	}
	usage.Text = withoutThoughts(c.Message.Content)
	return usage, nil
}

// extras are what a request can do without, and how a server that does not know one says so.
var extras = []struct {
	field string
	names *regexp.Regexp
}{
	{"reasoning_effort", regexp.MustCompile(`(?i)reasoning|think|effort`)},
	{"response_format", regexp.MustCompile(`(?i)response_format|schema|grammar`)},
}

func post(ctx context.Context, hc *http.Client, to string, headers map[string]string, body any, out any) error {
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Minute}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(b))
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
