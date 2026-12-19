package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// apiVersion is the REST API version the requests are written for.
const apiVersion = "2022-11-28"

// maxAnswer is the most of an answer's body that is read.
const maxAnswer = 4 << 20

// client sends requests to the REST API with one token. No message or
// error it makes holds the token.
type client struct {
	api   string
	token string
	http  *http.Client
}

// answer is a response: its status, body and the headers that are used.
type answer struct {
	status int
	body   []byte
	header http.Header
}

// errNotFound is a 404.
var errNotFound = errors.New("not found")

// do sends one request. body, when not nil, is sent as JSON.
func (c *client) do(ctx context.Context, method, path string, body any) (*answer, error) {
	return c.send(ctx, method, path, "application/vnd.github+json", body, maxAnswer)
}

// send sends one request that accepts the media type accept, and reads at
// most max bytes of the answer's body.
func (c *client) send(ctx context.Context, method, path, accept string, body any, max int64) (*answer, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, reader)
	if err != nil {
		return nil, fmt.Errorf("github: %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", "bunkhouse-init")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// A url.Error names the URL, which holds no secret.
		return nil, fmt.Errorf("github: %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, max))
	if err != nil {
		return nil, fmt.Errorf("github: %s %s: %v", method, path, err)
	}
	return &answer{status: resp.StatusCode, body: data, header: resp.Header}, nil
}

// call sends one request and decodes a 2xx answer into out, when out is
// not nil. A 404 wraps errNotFound; any other answer outside 2xx is an
// error with GitHub's message.
func (c *client) call(ctx context.Context, method, path string, body, out any) (*answer, error) {
	a, err := c.do(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if a.status == http.StatusNotFound {
		return a, fmt.Errorf("github: %s %s: %w", method, path, errNotFound)
	}
	if a.status < 200 || a.status > 299 {
		return a, apiError(method, path, a)
	}
	if out != nil && len(a.body) > 0 {
		if err := json.Unmarshal(a.body, out); err != nil {
			return a, fmt.Errorf("github: %s %s: the answer is not what was expected: %v", method, path, err)
		}
	}
	return a, nil
}

// apiError makes an error of an answer GitHub gave, with its message.
func apiError(method, path string, a *answer) error {
	var m struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(a.body, &m)
	msg := m.Message
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	if needsPaidPlan(a) {
		return fmt.Errorf("github: %s %s: %w (GitHub said %q)", method, path, ErrPlan, msg)
	}
	return fmt.Errorf("github: %s %s: GitHub answered %d %s: %q", method, path, a.status, http.StatusText(a.status), msg)
}

// ErrPlan is a feature the account's GitHub plan does not have for a
// private repository.
var ErrPlan = errors.New("the GitHub plan of the repository's owner does not offer this for a private repository")

// needsPaidPlan reports whether GitHub refused for want of a paid plan.
func needsPaidPlan(a *answer) bool {
	if a.status != http.StatusForbidden {
		return false
	}
	lower := strings.ToLower(string(a.body))
	return strings.Contains(lower, "upgrade to github pro") || strings.Contains(lower, "make this repository public")
}

// esc escapes one path segment.
func esc(s string) string { return url.PathEscape(s) }
