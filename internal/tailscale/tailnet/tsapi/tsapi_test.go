package tsapi_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/tailscale/tailnet"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi/faketailscale"
)

const policy = "// mine\n{\"ssh\": []}\n"

func oauth(s *faketailscale.Server) *tsapi.Client {
	return &tsapi.Client{BaseURL: s.URL, Credential: &tsapi.OAuthClient{ID: faketailscale.ClientID, Secret: faketailscale.ClientSecret, BaseURL: s.URL}}
}

func TestReadValidateWrite(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, policy)
	c := oauth(s)
	body, etag, err := c.Read(ctx)
	if err != nil || string(body) != policy || etag != `"v1"` {
		t.Fatalf("Read: %q %q %v", body, etag, err)
	}
	next := []byte("// mine\n{\"ssh\": [], \"acls\": []}\n")
	if w, err := c.Validate(ctx, next); err != nil || w != nil {
		t.Fatalf("Validate: %v %v", w, err)
	}
	if err := c.Write(ctx, next, etag); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if s.Policy() != string(next) {
		t.Errorf("the file is %q", s.Policy())
	}
	// The old ETag no longer matches.
	if err := c.Write(ctx, []byte("{}"), etag); !errors.Is(err, tailnet.ErrConflict) {
		t.Errorf("a stale write: %v", err)
	}
	// One token for all of it.
	tokens := 0
	for _, r := range s.Requests {
		if r == "POST /api/v2/oauth/token" {
			tokens++
		}
	}
	if tokens != 1 {
		t.Errorf("%d tokens for one client: %v", tokens, s.Requests)
	}
}

func TestValidateRefusesAndWarns(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, policy)
	c := &tsapi.Client{BaseURL: s.URL, Credential: tsapi.APIToken(faketailscale.APIToken)}

	s.Refuse = func([]byte) (string, []string) {
		return "test(s) failed", []string{"address \"2.2.2.2:22\": want: Drop, got: Accept"}
	}
	_, err := c.Validate(ctx, []byte("{}"))
	var refused *tailnet.Refused
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "test(s) failed: address") {
		t.Errorf("a failing file: %v", err)
	}
	if err := c.Write(ctx, []byte("{}"), `"v1"`); !errors.As(err, &refused) {
		t.Errorf("writing a failing file: %v", err)
	}

	s.Refuse = nil
	s.Warn = []string{"group is not syncing from SCIM"}
	w, err := c.Validate(ctx, []byte("{}"))
	if err != nil || len(w) != 1 || w[0] != "group:x: group is not syncing from SCIM" {
		t.Errorf("warnings only: %q %v", w, err)
	}
}

func TestCredentialFailures(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, policy)
	bad := &tsapi.Client{BaseURL: s.URL, Credential: &tsapi.OAuthClient{ID: faketailscale.ClientID, Secret: "wrong", BaseURL: s.URL}}
	if _, _, err := bad.Read(ctx); err == nil || !strings.Contains(err.Error(), "refused the OAuth client's token: 401 Unauthorized: invalid client credentials") {
		t.Errorf("a wrong secret: %v", err)
	}
	token := &tsapi.Client{BaseURL: s.URL, Credential: tsapi.APIToken("tskey-api-wrong")}
	if _, _, err := token.Read(ctx); err == nil || !strings.Contains(err.Error(), "needs the policy_file scope") {
		t.Errorf("a wrong token: %v", err)
	}
	other := &tsapi.Client{BaseURL: s.URL, Tailnet: "example.com", Credential: tsapi.APIToken(faketailscale.APIToken)}
	if _, _, err := other.Read(ctx); err == nil || !strings.Contains(err.Error(), "no such tailnet") {
		t.Errorf("another tailnet: %v", err)
	}
}

// A token is kept until five minutes before it expires.
func TestTokenCache(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, policy)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	o := &tsapi.OAuthClient{ID: faketailscale.ClientID, Secret: faketailscale.ClientSecret, BaseURL: s.URL, Now: func() time.Time { return now }}
	a, _ := o.Token(ctx)
	now = now.Add(54 * time.Minute)
	b, _ := o.Token(ctx)
	now = now.Add(2 * time.Minute)
	c, err := o.Token(ctx)
	if err != nil || a != b || b == c {
		t.Errorf("tokens %q %q %q, %v", a, b, c, err)
	}
}
