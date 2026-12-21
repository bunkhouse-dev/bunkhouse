package google

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"bunkhouse.io/internal/dirsync/idp"
)

// The addresses of Google's token services.
const (
	DefaultTokenURL = "https://oauth2.googleapis.com/token"
	DefaultSTSURL   = "https://sts.googleapis.com/v1/token"
	DefaultIAMURL   = "https://iamcredentials.googleapis.com"
)

// jwtBearer is the grant type of a signed assertion (RFC 7523).
const jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// lifetime is how long an assertion asks for: Google's most, one hour.
const lifetime = time.Hour

// early is how long before its expiry a cached token is replaced.
const early = 2 * time.Minute

// claims are the claims of the assertion that asks for a Directory token
// on behalf of an admin (domain-wide delegation): the service account, the
// admin as sub, and the read-only scopes.
type claims struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Scope string `json:"scope"`
	Aud   string `json:"aud"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

func newClaims(serviceAccount, subject, aud string, now time.Time) claims {
	return claims{
		Iss: serviceAccount, Sub: subject, Scope: strings.Join(Scopes, " "), Aud: aud,
		Iat: now.Unix(), Exp: now.Add(lifetime).Unix(),
	}
}

// cache keeps one access token until shortly before it expires.
type cache struct {
	mu      sync.Mutex
	token   string
	expires time.Time
}

func (c *cache) get(now time.Time, fetch func() (string, time.Duration, error)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && now.Before(c.expires.Add(-early)) {
		return c.token, nil
	}
	token, life, err := fetch()
	if err != nil {
		return "", err
	}
	c.token, c.expires = token, now.Add(life)
	return token, nil
}

// ServiceAccountKey is a service account's key file, with domain-wide
// delegation to an admin: it signs an RS256 assertion for the read-only
// Scopes, with the admin as sub, and exchanges it for an access token. It
// is an idp.Credential.
type ServiceAccountKey struct {
	// Email is the service account (client_email), KeyID its key's ID.
	Email, KeyID string

	// Subject is the admin the service account acts as.
	Subject string

	// TokenURL is where the assertion is exchanged: the key file's
	// token_uri, or DefaultTokenURL.
	TokenURL string

	// HTTP sends the request; http.DefaultClient when nil. Now is the
	// clock; time.Now when nil.
	HTTP *http.Client
	Now  func() time.Time

	key   *rsa.PrivateKey
	cache cache
}

var _ idp.Credential = (*ServiceAccountKey)(nil)

// NewServiceAccountKey reads a service account's JSON key file. subject is
// the admin the account acts as through domain-wide delegation.
func NewServiceAccountKey(keyJSON []byte, subject string) (*ServiceAccountKey, error) {
	var f struct {
		Type         string `json:"type"`
		ClientEmail  string `json:"client_email"`
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
		TokenURI     string `json:"token_uri"`
	}
	if err := json.Unmarshal(keyJSON, &f); err != nil {
		return nil, fmt.Errorf("the service account key file is not readable: %w", err)
	}
	if f.Type != "service_account" || f.ClientEmail == "" || f.PrivateKey == "" {
		return nil, errors.New("the file is not a service account key: it has no type service_account, client_email or private_key")
	}
	if subject == "" {
		return nil, errors.New("a service account key needs the admin it acts as (domain-wide delegation)")
	}
	key, err := parseKey(f.PrivateKey)
	if err != nil {
		return nil, err
	}
	tokenURL := f.TokenURI
	if tokenURL == "" {
		tokenURL = DefaultTokenURL
	}
	return &ServiceAccountKey{Email: f.ClientEmail, KeyID: f.PrivateKeyID, Subject: subject, TokenURL: tokenURL, key: key}, nil
}

// parseKey reads an RSA private key in PEM, PKCS #8 or PKCS #1.
func parseKey(text string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("the service account's private_key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("the service account's private_key is not an RSA key")
	}
	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the service account's private_key is not readable: %w", err)
	}
	return k, nil
}

func (k *ServiceAccountKey) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// Token returns an access token for the Directory API.
func (k *ServiceAccountKey) Token(ctx context.Context) (string, error) {
	now := k.now()
	return k.cache.get(now, func() (string, time.Duration, error) {
		assertion, err := signRS256(k.key, k.KeyID, newClaims(k.Email, k.Subject, k.TokenURL, now))
		if err != nil {
			return "", 0, err
		}
		return exchangeAssertion(ctx, k.HTTP, k.TokenURL, assertion)
	})
}

// signRS256 makes a JWT signed with RS256.
func signRS256(key *rsa.PrivateKey, keyID string, c claims) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if keyID != "" {
		header["kid"] = keyID
	}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(p)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// exchangeAssertion trades a signed assertion for an access token at
// tokenURL (RFC 7523).
func exchangeAssertion(ctx context.Context, hc *http.Client, tokenURL, assertion string) (string, time.Duration, error) {
	form := url.Values{"grant_type": {jwtBearer}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := send(hc, req, &out); err != nil {
		return "", 0, fmt.Errorf("exchanging the assertion for a Google access token: %w", err)
	}
	if out.AccessToken == "" {
		return "", 0, errors.New("the token answer from Google has no access_token")
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

// send makes a request and reads a JSON answer into out.
func send(hc *http.Client, req *http.Request, out any) error {
	if hc == nil {
		hc = http.DefaultClient
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body[:min(len(body), 300)])))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("the answer is not readable: %w", err)
	}
	return nil
}

// WorkloadIdentity reads with no key file: it trades the job's GitHub OIDC
// token for a federated token at Google's Security Token Service, has the
// IAM Credentials API sign the delegation assertion as the service account
// (signJwt), and exchanges that assertion for an access token with the
// read-only Scopes and the admin as sub. It is an idp.Credential.
type WorkloadIdentity struct {
	// Provider is the workload identity provider's resource name:
	// projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER.
	Provider string

	// ServiceAccount is the email of the service account that has
	// domain-wide delegation; Subject the admin it acts as.
	ServiceAccount, Subject string

	// IDToken returns the job's OIDC token for an audience
	// (idp.GitHubOIDC.IDToken in GitHub Actions).
	IDToken func(ctx context.Context, audience string) (string, error)

	// STSURL, IAMURL and TokenURL are Google's services; the defaults
	// when empty.
	STSURL, IAMURL, TokenURL string

	HTTP *http.Client
	Now  func() time.Time

	cache cache
}

var _ idp.Credential = (*WorkloadIdentity)(nil)

func (w *WorkloadIdentity) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Token returns an access token for the Directory API.
func (w *WorkloadIdentity) Token(ctx context.Context) (string, error) {
	now := w.now()
	return w.cache.get(now, func() (string, time.Duration, error) { return w.fetch(ctx, now) })
}

func (w *WorkloadIdentity) fetch(ctx context.Context, now time.Time) (string, time.Duration, error) {
	provider := normalizeProvider(w.Provider)
	if provider == "" || w.ServiceAccount == "" || w.Subject == "" || w.IDToken == nil {
		return "", 0, errors.New("workload identity needs the provider, the service account, the admin it acts as and an OIDC token")
	}
	stsURL, iamURL, tokenURL := or(w.STSURL, DefaultSTSURL), strings.TrimSuffix(or(w.IAMURL, DefaultIAMURL), "/"), or(w.TokenURL, DefaultTokenURL)

	// 1. The job's own OIDC token, made for the provider.
	oidc, err := w.IDToken(ctx, "https://iam.googleapis.com/"+provider)
	if err != nil {
		return "", 0, err
	}

	// 2. A federated token from the Security Token Service.
	exchange, err := json.Marshal(map[string]string{
		"grantType":          "urn:ietf:params:oauth:grant-type:token-exchange",
		"audience":           "//iam.googleapis.com/" + provider,
		"scope":              "https://www.googleapis.com/auth/cloud-platform",
		"requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
		"subjectToken":       oidc,
		"subjectTokenType":   "urn:ietf:params:oauth:token-type:jwt",
	})
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stsURL, bytes.NewReader(exchange))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	var sts struct {
		AccessToken string `json:"access_token"`
	}
	if err := send(w.HTTP, req, &sts); err != nil {
		return "", 0, fmt.Errorf("exchanging the OIDC token at Google's Security Token Service: %w", err)
	}
	if sts.AccessToken == "" {
		return "", 0, errors.New("the Security Token Service's answer has no access_token")
	}

	// 3. The delegation assertion, signed by the service account.
	payload, err := json.Marshal(newClaims(w.ServiceAccount, w.Subject, tokenURL, now))
	if err != nil {
		return "", 0, err
	}
	body, err := json.Marshal(map[string]string{"payload": string(payload)})
	if err != nil {
		return "", 0, err
	}
	signURL := iamURL + "/v1/projects/-/serviceAccounts/" + url.PathEscape(w.ServiceAccount) + ":signJwt"
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, signURL, bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sts.AccessToken)
	var signed struct {
		SignedJwt string `json:"signedJwt"`
	}
	if err := send(w.HTTP, req, &signed); err != nil {
		return "", 0, fmt.Errorf("having the service account sign the assertion (signJwt): %w", err)
	}
	if signed.SignedJwt == "" {
		return "", 0, errors.New("signJwt's answer has no signedJwt")
	}

	// 4. The Directory access token.
	return exchangeAssertion(ctx, w.HTTP, tokenURL, signed.SignedJwt)
}

func normalizeProvider(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "https://iam.googleapis.com/")
	p = strings.TrimPrefix(p, "//iam.googleapis.com/")
	return strings.TrimPrefix(p, "/")
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
