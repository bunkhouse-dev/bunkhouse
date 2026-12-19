// Package fakegoogle is Google in memory, for the tests of the Google
// backend: the three Admin SDK Directory lists, the OAuth token endpoint
// that takes a signed assertion, the Security Token Service and the IAM
// Credentials signJwt call. It checks each request the way Google
// documents it: the bearer token it issued, domain on the lists, the page
// tokens it issued, the read-only scopes and the delegated admin in the
// assertion, and an assertion signed by the service account's key.
package fakegoogle

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The scopes a Directory token must be asked for, exactly.
var Scopes = []string{
	"https://www.googleapis.com/auth/admin.directory.user.readonly",
	"https://www.googleapis.com/auth/admin.directory.group.readonly",
	"https://www.googleapis.com/auth/admin.directory.group.member.readonly",
}

// User, Group and Member are the API's objects, as the fake serves them.
type (
	User struct {
		ID           string `json:"id"`
		PrimaryEmail string `json:"primaryEmail"`
		Name         Name   `json:"name"`
		Suspended    bool   `json:"suspended"`
		Archived     bool   `json:"archived"`
	}
	Name struct {
		GivenName  string `json:"givenName,omitempty"`
		FamilyName string `json:"familyName,omitempty"`
		FullName   string `json:"fullName,omitempty"`
	}
	Group struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	Member struct {
		ID   string `json:"id"`
		Type string `json:"type"` // USER, GROUP or CUSTOMER
	}
)

// Server is the fake. Set its fields before it serves.
type Server struct {
	// Domain is the domain the lists must ask for.
	Domain string

	// ServiceAccount is the account whose Key signs assertions, Subject
	// the admin an assertion must name.
	ServiceAccount, Subject string
	Key                     *rsa.PrivateKey

	// Provider is the workload identity provider's resource name, and
	// OIDCToken the job's OIDC token the STS accepts for it.
	Provider, OIDCToken string

	// PageSize is the most items of a page; the request's maxResults when
	// smaller.
	PageSize int

	Users   []User
	Groups  []Group
	Members map[string][]Member // by group ID; a missing key has no member list

	// Throttle is how many list requests, from now, are throttled, each
	// with ThrottleStatus: 429, or 403 with the reason rateLimitExceeded.
	Throttle       int
	ThrottleStatus int

	// FailPages makes every request that carries a pageToken fail with
	// FailStatus (500 when 0).
	FailPages  bool
	FailStatus int

	mu sync.Mutex
	// directory and sts are the tokens issued, by kind.
	directory, sts map[string]bool
	pageTokens     map[string]bool
	n              int

	// TokenRequests counts the assertions exchanged; ListRequests the
	// list requests answered, throttled ones included.
	TokenRequests, ListRequests int
}

// New returns a fake for domain with a fresh service account key.
func New(domain string) *Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Server{
		Domain: domain, ServiceAccount: "sync@project.iam.gserviceaccount.com", Subject: "admin@" + domain,
		Key: key, Provider: "projects/123/locations/global/workloadIdentityPools/github/providers/policy",
		OIDCToken: "github-oidc-token", PageSize: 2, Members: map[string][]Member{}, ThrottleStatus: 429,
	}
}

// KeyFile is a service account key file for the fake's account, whose
// token_uri is the fake's token endpoint at base.
func (s *Server) KeyFile(base string) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(s.Key)
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(map[string]string{
		"type":           "service_account",
		"client_email":   s.ServiceAccount,
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"private_key_id": "key-1",
		"token_uri":      base + "/token",
	})
	return b
}

// IssueToken returns a Directory token, as if an assertion had been
// exchanged, for tests that do not exercise the credentials.
func (s *Server) IssueToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issue("directory")
}

func (s *Server) issue(kind string) string {
	if s.directory == nil {
		s.directory, s.sts, s.pageTokens = map[string]bool{}, map[string]bool{}, map[string]bool{}
	}
	s.n++
	t := fmt.Sprintf("ya29.%s-%d", kind, s.n)
	if kind == "sts" {
		s.sts[t] = true
	} else {
		s.directory[t] = true
	}
	return t
}

// ServeHTTP serves every endpoint of the fake.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.directory == nil {
		s.directory, s.sts, s.pageTokens = map[string]bool{}, map[string]bool{}, map[string]bool{}
	}
	path := r.URL.Path
	switch {
	case path == "/token" && r.Method == http.MethodPost:
		s.token(w, r)
	case path == "/v1/token" && r.Method == http.MethodPost:
		s.exchange(w, r)
	case strings.HasPrefix(path, "/v1/projects/-/serviceAccounts/") && strings.HasSuffix(path, ":signJwt") && r.Method == http.MethodPost:
		s.signJwt(w, r)
	case path == "/admin/directory/v1/users" && r.Method == http.MethodGet:
		s.list(w, r, "users", 500, func() []any { return anys(s.Users) })
	case path == "/admin/directory/v1/groups" && r.Method == http.MethodGet:
		s.list(w, r, "groups", 200, func() []any { return anys(s.Groups) })
	case strings.HasPrefix(path, "/admin/directory/v1/groups/") && strings.HasSuffix(path, "/members") && r.Method == http.MethodGet:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/admin/directory/v1/groups/"), "/members")
		if !slices.ContainsFunc(s.Groups, func(g Group) bool { return g.ID == id }) {
			apiError(w, 404, "notFound", "Resource Not Found: groupKey")
			return
		}
		members, ok := s.Members[id]
		s.list(w, r, "members", 200, func() []any {
			if !ok {
				return nil
			}
			return anys(members)
		})
	default:
		apiError(w, 404, "notFound", "no such endpoint: "+r.Method+" "+path)
	}
}

func anys[T any](list []T) []any {
	out := make([]any, len(list))
	for i, v := range list {
		out[i] = v
	}
	return out
}

func apiError(w http.ResponseWriter, code int, reason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code": code, "message": msg, "errors": []map[string]string{{"reason": reason, "message": msg}},
	}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// list serves one page of a list: it checks the bearer token, the domain
// (users and groups), maxResults and the page token.
func (s *Server) list(w http.ResponseWriter, r *http.Request, key string, most int, items func() []any) {
	s.ListRequests++
	if !s.directory[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		apiError(w, 401, "authError", "Invalid Credentials")
		return
	}
	q := r.URL.Query()
	if key != "members" && q.Get("domain") != s.Domain {
		apiError(w, 403, "forbidden", "Not Authorized to access this resource/api")
		return
	}
	if key == "users" && q.Get("projection") != "" && q.Get("projection") != "basic" {
		apiError(w, 400, "invalid", "Invalid projection")
		return
	}
	if s.Throttle > 0 {
		s.Throttle--
		if s.ThrottleStatus == 403 {
			apiError(w, 403, "rateLimitExceeded", "Rate Limit Exceeded")
		} else {
			apiError(w, 429, "rateLimitExceeded", "Quota exceeded")
		}
		return
	}
	size := s.PageSize
	if mr := q.Get("maxResults"); mr != "" {
		n, err := strconv.Atoi(mr)
		if err != nil || n < 1 || n > most {
			apiError(w, 400, "invalid", "Invalid value for maxResults")
			return
		}
		size = min(size, n)
	}
	offset := 0
	if pt := q.Get("pageToken"); pt != "" {
		if s.FailPages {
			status := s.FailStatus
			if status == 0 {
				status = 500
			}
			apiError(w, status, "backendError", "Backend Error")
			return
		}
		if !s.pageTokens[pt] {
			apiError(w, 400, "invalid", "Invalid pageToken")
			return
		}
		_, n, _ := strings.Cut(pt, ":")
		offset, _ = strconv.Atoi(n)
	}
	all := items()
	out := map[string]any{"kind": "admin#directory#" + key}
	if all != nil {
		end := min(offset+size, len(all))
		out[key] = all[min(offset, len(all)):end]
		if end < len(all) {
			pt := fmt.Sprintf("%s-%d:%d", key, s.n, end)
			s.n++
			s.pageTokens[pt] = true
			out["nextPageToken"] = pt
		}
	}
	writeJSON(w, out)
}

// token exchanges a signed assertion for a Directory token: grant type
// jwt-bearer, RS256 by the service account's key, iss the service account,
// sub the admin, aud this endpoint, scope exactly the read-only Scopes.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.TokenRequests++
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		oauthError(w, "unsupported_grant_type", "grant_type is not jwt-bearer")
		return
	}
	var c struct {
		Iss, Sub, Scope, Aud string
		Iat, Exp             int64
	}
	if err := s.verify(r.PostForm.Get("assertion"), &c); err != nil {
		oauthError(w, "invalid_grant", err.Error())
		return
	}
	now := time.Now().Unix()
	want := strings.Join(Scopes, " ")
	switch {
	case c.Iss != s.ServiceAccount:
		oauthError(w, "invalid_grant", "iss is not the service account")
	case c.Sub != s.Subject:
		oauthError(w, "unauthorized_client", "Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested.")
	case !sameScopes(c.Scope, want):
		oauthError(w, "invalid_scope", "the scopes are not the three read-only Directory scopes")
	case c.Aud != "http://"+r.Host+"/token":
		oauthError(w, "invalid_grant", "aud is not the token endpoint")
	case c.Exp <= now || c.Exp-c.Iat > 3600 || c.Iat > now+300:
		oauthError(w, "invalid_grant", "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe.")
	default:
		writeJSON(w, map[string]any{"access_token": s.issue("directory"), "expires_in": 3599, "token_type": "Bearer"})
	}
}

func sameScopes(got, want string) bool {
	g, w := strings.Fields(got), strings.Fields(want)
	slices.Sort(g)
	slices.Sort(w)
	return slices.Equal(g, w)
}

func oauthError(w http.ResponseWriter, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(400)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

// verify checks an RS256 JWT signed by the service account's key and reads
// its claims.
func (s *Server) verify(jwt string, claims any) error {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return fmt.Errorf("the assertion is not a JWT")
	}
	enc := base64.RawURLEncoding
	h, err1 := enc.DecodeString(parts[0])
	p, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return fmt.Errorf("the assertion is not base64url")
	}
	var header struct{ Alg, Typ string }
	if json.Unmarshal(h, &header) != nil || header.Alg != "RS256" {
		return fmt.Errorf("the assertion is not RS256")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&s.Key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		return fmt.Errorf("invalid JWT signature")
	}
	return json.Unmarshal(p, claims)
}

// exchange is the Security Token Service: it takes the job's OIDC token
// for the provider and returns a federated token.
func (s *Server) exchange(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&req) != nil {
		oauthError(w, "invalid_request", "the body is not JSON")
		return
	}
	switch {
	case req["grantType"] != "urn:ietf:params:oauth:grant-type:token-exchange":
		oauthError(w, "invalid_grant", "grantType")
	case req["audience"] != "//iam.googleapis.com/"+s.Provider:
		oauthError(w, "invalid_target", "The target service indicated by the \"audience\" parameters is invalid.")
	case req["subjectTokenType"] != "urn:ietf:params:oauth:token-type:jwt" || req["requestedTokenType"] != "urn:ietf:params:oauth:token-type:access_token":
		oauthError(w, "invalid_request", "token types")
	case req["scope"] != "https://www.googleapis.com/auth/cloud-platform":
		oauthError(w, "invalid_scope", "scope")
	case req["subjectToken"] != s.OIDCToken:
		oauthError(w, "invalid_grant", "The given subject token is not valid.")
	default:
		writeJSON(w, map[string]any{"access_token": s.issue("sts"), "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 3600})
	}
}

// signJwt signs a payload as the service account, for a caller holding a
// federated token.
func (s *Server) signJwt(w http.ResponseWriter, r *http.Request) {
	if !s.sts[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		apiError(w, 401, "authError", "Request had invalid authentication credentials.")
		return
	}
	account := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/projects/-/serviceAccounts/"), ":signJwt")
	if account != s.ServiceAccount {
		apiError(w, 403, "forbidden", "Permission 'iam.serviceAccounts.signJwt' denied")
		return
	}
	var req struct{ Payload string }
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.Payload == "" {
		apiError(w, 400, "invalid", "payload is missing")
		return
	}
	var c map[string]any
	if json.Unmarshal([]byte(req.Payload), &c) != nil {
		apiError(w, 400, "invalid", "payload is not JSON")
		return
	}
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "key-1"})
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString([]byte(req.Payload))
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.Key, crypto.SHA256, sum[:])
	if err != nil {
		apiError(w, 500, "internal", err.Error())
		return
	}
	writeJSON(w, map[string]string{"keyId": "key-1", "signedJwt": signing + "." + enc.EncodeToString(sig)})
}
