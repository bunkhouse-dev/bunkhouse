// Package githubapp authenticates as a GitHub App with the standard library
// alone: a JWT signed with the app's private key (RS256), and from it a
// short-lived installation token for one repository. The sync job writes to
// the policy repository with such a token when the default branch requires
// pull requests and only the app may bypass that.
package githubapp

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
	"strconv"
	"strings"
	"time"
)

// DefaultAPI is GitHub's REST API.
const DefaultAPI = "https://api.github.com"

// ErrNotInstalled is an app that is not installed on the repository.
var ErrNotInstalled = errors.New("the GitHub App is not installed on the repository")

// App is a GitHub App: its ID and private key.
type App struct {
	ID  int64
	Key *rsa.PrivateKey

	// API is GitHub's REST API; "" for DefaultAPI.
	API  string
	HTTP *http.Client
	Now  func() time.Time
}

// ParseKey reads the app's private key, PEM in PKCS #1 as GitHub hands it
// out, or PKCS #8.
func ParseKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the GitHub App's private key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the GitHub App's private key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the GitHub App's private key is not an RSA key")
	}
	return rk, nil
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// JWT returns the app's JSON Web Token, as GitHub's "Generating a JSON Web
// Token (JWT) for a GitHub App" asks: RS256, iat 60 seconds in the past,
// exp at most 10 minutes ahead (9 here), iss the app's ID.
func (a *App) JWT() (string, error) {
	if a.Key == nil || a.ID <= 0 {
		return "", errors.New("a GitHub App needs its ID and its private key")
	}
	now := a.now()
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(a.ID, 10),
	})
	signed := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.Key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signed + "." + enc.EncodeToString(sig), nil
}

// Installation returns the ID of the app's installation that covers
// owner/repo: GET /repos/{owner}/{repo}/installation. It is
// ErrNotInstalled when there is none.
func (a *App) Installation(ctx context.Context, owner, repo string) (int64, error) {
	var out struct {
		ID int64 `json:"id"`
	}
	status, err := a.call(ctx, "GET", "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/installation", nil, &out)
	if status == http.StatusNotFound {
		return 0, fmt.Errorf("%w %s/%s", ErrNotInstalled, owner, repo)
	}
	if err != nil {
		return 0, err
	}
	return out.ID, nil
}

// Token is an installation token and when it expires.
type Token struct {
	Value   string
	Expires time.Time
}

// RepoToken returns an installation token for owner/repo alone, with
// contents: write and nothing else: POST
// /app/installations/{id}/access_tokens. GitHub makes it last an hour.
func (a *App) RepoToken(ctx context.Context, owner, repo string) (Token, error) {
	id, err := a.Installation(ctx, owner, repo)
	if err != nil {
		return Token{}, err
	}
	body := map[string]any{
		"repositories": []string{repo},
		"permissions":  map[string]string{"contents": "write"},
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if _, err := a.call(ctx, "POST", "/app/installations/"+strconv.FormatInt(id, 10)+"/access_tokens", body, &out); err != nil {
		return Token{}, err
	}
	if out.Token == "" {
		return Token{}, errors.New("GitHub returned no installation token")
	}
	return Token{Value: out.Token, Expires: out.ExpiresAt}, nil
}

func (a *App) call(ctx context.Context, method, path string, in, out any) (int, error) {
	jwt, err := a.JWT()
	if err != nil {
		return 0, err
	}
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(data)
	}
	api := strings.TrimSuffix(a.API, "/")
	if api == "" {
		api = DefaultAPI
	}
	req, err := http.NewRequestWithContext(ctx, method, api+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := a.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(data, &e)
		return resp.StatusCode, fmt.Errorf("GitHub: %s %s: %d %s", method, path, resp.StatusCode, e.Message)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("GitHub: %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}
