// Package tsapi is the tailnet policy file in Tailscale's API, over plain
// net/http: the PolicyFile of package tailnet.
//
// From Tailscale's API reference (https://tailscale.com/api, "Policy
// File"), with the tailnet "-" for the credential's own:
//
//   - GET /api/v2/tailnet/{tailnet}/acl with Accept: application/hujson
//     returns the file as HuJSON, comments and all, and its version in the
//     ETag header.
//   - POST /api/v2/tailnet/{tailnet}/acl/validate with a HuJSON body checks
//     it as a whole new policy file and changes nothing. A 200 with an
//     empty body, or {}, passes; one with "message" and "data" lists errors
//     or warnings per entry.
//   - POST /api/v2/tailnet/{tailnet}/acl with a HuJSON body and If-Match:
//     the ETag replaces the file only if it is still at that version, and
//     answers 412 if not.
//
// Requests carry a bearer token: an API access token as it is, or one an
// OAuth client gets from POST /api/v2/oauth/token by the client credentials
// grant, which lasts an hour (https://tailscale.com/docs/features/oauth-clients).
// The OAuth scope policy_file covers all three calls.
package tsapi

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
	"sync"
	"time"

	"bunkhouse.io/internal/tailscale/tailnet"
)

// DefaultBaseURL is Tailscale's API.
const DefaultBaseURL = "https://api.tailscale.com"

// DefaultTailnet is the tailnet of the credential.
const DefaultTailnet = "-"

// hujsonType is the media type of HuJSON in the API.
const hujsonType = "application/hujson"

// maxBody is the most of a reply that is read: more than any policy file.
const maxBody = 4 << 20

// Credential gives the bearer token for a request.
type Credential interface {
	Token(ctx context.Context) (string, error)
}

// APIToken is an API access token, used as it is.
type APIToken string

// Token returns the token.
func (t APIToken) Token(context.Context) (string, error) { return string(t), nil }

// OAuthClient gets tokens with an OAuth client's ID and secret, and keeps
// each until shortly before it expires.
type OAuthClient struct {
	ID, Secret string

	// BaseURL is DefaultBaseURL when empty.
	BaseURL string

	HTTP *http.Client
	Now  func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// early is how long before its expiry a token is replaced.
const early = 5 * time.Minute

// Token returns a token for the client.
func (c *OAuthClient) Token(ctx context.Context) (string, error) {
	now := c.Now
	if now == nil {
		now = time.Now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && now().Before(c.expires.Add(-early)) {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ID}, "client_secret": {c.Secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base(c.BaseURL)+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, body, err := do(c.HTTP, req)
	if err != nil {
		return "", fmt.Errorf("asking Tailscale for a token: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tailscale refused the OAuth client's token: %s%s", resp.Status, message(body))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", errors.New("tailscale's token reply has no access_token")
	}
	c.token, c.expires = out.AccessToken, now().Add(time.Duration(out.ExpiresIn)*time.Second)
	return c.token, nil
}

// Client is a tailnet's policy file in Tailscale's API.
type Client struct {
	// BaseURL is DefaultBaseURL when empty; Tailnet is DefaultTailnet.
	BaseURL, Tailnet string

	Credential Credential
	HTTP       *http.Client
}

var _ tailnet.PolicyFile = (*Client)(nil)

// Read returns the policy file as HuJSON and its ETag.
func (c *Client) Read(ctx context.Context) ([]byte, string, error) {
	resp, body, err := c.call(ctx, http.MethodGet, "/acl", nil, nil)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", c.failure("reading the policy file", resp, body)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		return nil, "", errors.New("tailscale sent the policy file without an ETag, so a write could overwrite someone else's change: nothing is written")
	}
	return body, etag, nil
}

// Validate checks body as the whole policy file.
func (c *Client) Validate(ctx context.Context, body []byte) ([]string, error) {
	resp, reply, err := c.call(ctx, http.MethodPost, "/acl/validate", body, nil)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest:
		return nil, &tailnet.Refused{Message: messageText(reply, resp.Status)}
	default:
		return nil, c.failure("validating the policy file", resp, reply)
	}
	if len(bytes.TrimSpace(reply)) == 0 {
		return nil, nil
	}
	var v struct {
		Message string `json:"message"`
		Data    []struct {
			User     string   `json:"user"`
			Errors   []string `json:"errors"`
			Warnings []string `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(reply, &v); err != nil {
		return nil, fmt.Errorf("tailscale's reply to validating the policy file is not JSON: %w", err)
	}
	if v.Message == "" && len(v.Data) == 0 {
		return nil, nil
	}
	var errs, warnings []string
	for _, d := range v.Data {
		for _, e := range d.Errors {
			errs = append(errs, entry(d.User, e))
		}
		for _, w := range d.Warnings {
			warnings = append(warnings, entry(d.User, w))
		}
	}
	// A message with nothing but warnings passes; anything else is
	// refused, a message with no entries too.
	if len(errs) > 0 || len(warnings) == 0 {
		return nil, &tailnet.Refused{Message: v.Message, Details: errs}
	}
	return warnings, nil
}

// Write replaces the policy file with body if its ETag is still etag.
func (c *Client) Write(ctx context.Context, body []byte, etag string) error {
	resp, reply, err := c.call(ctx, http.MethodPost, "/acl", body, map[string]string{"If-Match": etag})
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusPreconditionFailed:
		return tailnet.ErrConflict
	case http.StatusBadRequest:
		return &tailnet.Refused{Message: messageText(reply, resp.Status)}
	}
	return c.failure("writing the policy file", resp, reply)
}

// call sends a request to the tailnet's path, with a HuJSON body when body
// is not nil.
func (c *Client) call(ctx context.Context, method, path string, body []byte, header map[string]string) (*http.Response, []byte, error) {
	if c.Credential == nil {
		return nil, nil, errors.New("no Tailscale credential")
	}
	token, err := c.Credential.Token(ctx)
	if err != nil {
		return nil, nil, err
	}
	tn := c.Tailnet
	if tn == "" {
		tn = DefaultTailnet
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base(c.BaseURL)+"/api/v2/tailnet/"+url.PathEscape(tn)+path, r)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", hujsonType)
	if path == "/acl/validate" {
		req.Header.Set("Accept", "application/json")
	}
	if body != nil {
		req.Header.Set("Content-Type", hujsonType)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, reply, err := do(c.HTTP, req)
	if err != nil {
		return nil, nil, fmt.Errorf("tailscale's API: %w", err)
	}
	return resp, reply, nil
}

// failure is an answer other than the ones a call expects.
func (c *Client) failure(doing string, resp *http.Response, body []byte) error {
	hint := ""
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		hint = " (the credential needs the policy_file scope, and must be of this tailnet)"
	case http.StatusNotFound:
		hint = " (no such tailnet for this credential)"
	}
	return fmt.Errorf("%s: tailscale answered %s%s%s", doing, resp.Status, message(body), hint)
}

// do sends req and reads at most maxBody of the reply.
func do(hc *http.Client, req *http.Request) (*http.Response, []byte, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxBody {
		return nil, nil, fmt.Errorf("the reply is larger than %d bytes", maxBody)
	}
	return resp, body, nil
}

func base(u string) string {
	if u == "" {
		return DefaultBaseURL
	}
	return strings.TrimSuffix(u, "/")
}

// messageText is the "message" of an error reply, or def.
func messageText(body []byte, def string) string {
	var v struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &v) == nil && v.Message != "" {
		return firstLine(v.Message)
	}
	return def
}

// message is ": " and the "message" of an error reply, or "".
func message(body []byte) string {
	if m := messageText(body, ""); m != "" {
		return ": " + m
	}
	return ""
}

func entry(user, text string) string {
	if user == "" {
		return firstLine(text)
	}
	return user + ": " + firstLine(text)
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}
