package microsoft

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"bunkhouse.io/internal/dirsync/idp"
)

// DefaultAuthorityURL is the Microsoft identity platform.
const DefaultAuthorityURL = "https://login.microsoftonline.com"

// FederatedAudience is the audience Entra expects of a federated token,
// such as GitHub's OIDC token, set on the app's federated credential.
const FederatedAudience = "api://AzureADTokenExchange"

// assertionType is the form of a federated client assertion.
const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// early is how long before its expiry a cached token is replaced.
const early = 5 * time.Minute

// ClientSecret gets a token with the app registration's client secret, by
// the client credentials grant.
type ClientSecret struct {
	Tenant, ClientID, Secret string

	// AuthorityURL is DefaultAuthorityURL when empty.
	AuthorityURL string

	HTTP *http.Client
	Now  func() time.Time

	cache tokenCache
}

var _ idp.Credential = (*ClientSecret)(nil)

// Token returns a token for Graph, cached until shortly before it expires.
func (c *ClientSecret) Token(ctx context.Context) (string, error) {
	return c.cache.get(c.Now, func() (string, time.Duration, error) {
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {c.ClientID},
			"client_secret": {c.Secret},
			"scope":         {Scope},
		}
		return requestToken(ctx, c.HTTP, c.AuthorityURL, c.Tenant, form)
	})
}

// FederatedOIDC gets a token with an OIDC token from elsewhere, GitHub's
// for the job that runs, as a federated client assertion: no secret is
// stored anywhere. The app registration has a federated credential that
// trusts the issuer and subject of that token.
type FederatedOIDC struct {
	Tenant, ClientID string

	// IDToken returns a fresh OIDC token for the audience, which is
	// FederatedAudience.
	IDToken func(ctx context.Context, audience string) (string, error)

	// AuthorityURL is DefaultAuthorityURL when empty.
	AuthorityURL string

	HTTP *http.Client
	Now  func() time.Time

	cache tokenCache
}

var _ idp.Credential = (*FederatedOIDC)(nil)

// Token returns a token for Graph, cached until shortly before it expires.
func (f *FederatedOIDC) Token(ctx context.Context) (string, error) {
	return f.cache.get(f.Now, func() (string, time.Duration, error) {
		assertion, err := f.IDToken(ctx, FederatedAudience)
		if err != nil {
			return "", 0, err
		}
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {f.ClientID},
			"client_assertion_type": {assertionType},
			"client_assertion":      {assertion},
			"scope":                 {Scope},
		}
		return requestToken(ctx, f.HTTP, f.AuthorityURL, f.Tenant, form)
	})
}

// tokenCache holds one token until shortly before it expires.
type tokenCache struct {
	mu      sync.Mutex
	token   string
	expires time.Time
}

func (c *tokenCache) get(now func() time.Time, fetch func() (string, time.Duration, error)) (string, error) {
	if now == nil {
		now = time.Now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && now().Before(c.expires.Add(-early)) {
		return c.token, nil
	}
	token, life, err := fetch()
	if err != nil {
		return "", err
	}
	c.token, c.expires = token, now().Add(life)
	return token, nil
}

// requestToken posts form to the tenant's token endpoint and returns the
// access token and how long it lasts.
func requestToken(ctx context.Context, hc *http.Client, authority, tenant string, form url.Values) (string, time.Duration, error) {
	if authority == "" {
		authority = DefaultAuthorityURL
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	if tenant == "" {
		return "", 0, fmt.Errorf("no tenant: sync.yaml names it")
	}
	u := strings.TrimSuffix(authority, "/") + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("asking Microsoft for a token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", 0, fmt.Errorf("asking Microsoft for a token: %w", err)
	}
	var out struct {
		AccessToken      string `json:"access_token"`
		ExpiresIn        int64  `json:"expires_in"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != http.StatusOK {
		if out.Error != "" {
			// The description is Microsoft's and says what to fix,
			// such as a permission without admin consent.
			return "", 0, fmt.Errorf("microsoft refused the token: %s: %s", out.Error, firstLine(out.ErrorDescription))
		}
		return "", 0, fmt.Errorf("microsoft refused the token: %s", resp.Status)
	}
	if out.AccessToken == "" {
		return "", 0, fmt.Errorf("microsoft's token reply has no access_token")
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}
