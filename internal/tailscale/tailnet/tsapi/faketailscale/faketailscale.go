// Package faketailscale is a stand-in for the policy-file part of
// Tailscale's API, for tests: an OAuth token endpoint, and a tailnet's
// policy file read, validated and written as package tsapi describes,
// with ETags. It never contacts Tailscale.
package faketailscale

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bunkhouse.io/internal/tailscale/hujson"
)

// Default credentials the server takes.
const (
	ClientID     = "k123CNTRL"
	ClientSecret = "tskey-client-k123CNTRL-secret"
	APIToken     = "tskey-api-k456CNTRL-token"
)

// Server is the stand-in.
type Server struct {
	*httptest.Server

	mu      sync.Mutex
	policy  []byte
	version int
	tokens  map[string]bool

	// Refuse, when set, says why a policy file would be refused: a
	// message and an error per entry, or "" to take it.
	Refuse func(body []byte) (message string, errs []string)

	// Warn are the warnings validation reports on a file it takes.
	Warn []string

	// BeforeWrite, when set, runs before a write is checked against the
	// version: a concurrent edit.
	BeforeWrite func(s *Server)

	// Requests are "METHOD PATH" of each request, in order.
	Requests []string

	// Writes counts the writes that replaced the file.
	Writes int
}

// New starts a server with the policy file policy, closed at the end of
// the test.
func New(t testing.TB, policy string) *Server {
	s := &Server{policy: []byte(policy), version: 1, tokens: map[string]bool{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Policy is the policy file as it is now.
func (s *Server) Policy() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.policy)
}

// Edit changes the policy file as another person would: a new version.
// It is called with the lock held, so it suits BeforeWrite.
func (s *Server) Edit(f func(string) string) {
	s.policy = []byte(f(string(s.policy)))
	s.version++
}

func (s *Server) etag() string { return fmt.Sprintf(`"v%d"`, s.version) }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.Path)
	if r.URL.Path == "/api/v2/oauth/token" && r.Method == http.MethodPost {
		s.token(w, r)
		return
	}
	auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || (!s.tokens[auth] && auth != APIToken) {
		reply(w, http.StatusUnauthorized, map[string]any{"message": "API token invalid"})
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v2/tailnet/-/")
	if !ok {
		reply(w, http.StatusNotFound, map[string]any{"message": "tailnet not found"})
		return
	}
	switch {
	case path == "acl" && r.Method == http.MethodGet:
		if r.Header.Get("Accept") != "application/hujson" {
			reply(w, http.StatusBadRequest, map[string]any{"message": "the fake serves HuJSON only"})
			return
		}
		w.Header().Set("Content-Type", "application/hujson")
		w.Header().Set("ETag", s.etag())
		w.Write(s.policy)
	case path == "acl/validate" && r.Method == http.MethodPost:
		body, ok := s.body(w, r)
		if !ok {
			return
		}
		if msg, errs := s.check(body); msg != "" {
			reply(w, http.StatusOK, map[string]any{"message": msg, "data": []any{map[string]any{"user": "", "errors": errs}}})
			return
		}
		if len(s.Warn) > 0 {
			reply(w, http.StatusOK, map[string]any{"message": "warning(s) found", "data": []any{map[string]any{"user": "group:x", "warnings": s.Warn}}})
			return
		}
		reply(w, http.StatusOK, map[string]any{})
	case path == "acl" && r.Method == http.MethodPost:
		body, ok := s.body(w, r)
		if !ok {
			return
		}
		if s.BeforeWrite != nil {
			s.BeforeWrite(s)
		}
		if m := r.Header.Get("If-Match"); m != "" && m != s.etag() {
			reply(w, http.StatusPreconditionFailed, map[string]any{"message": "precondition failed, invalid old hash"})
			return
		}
		if msg, _ := s.check(body); msg != "" {
			reply(w, http.StatusBadRequest, map[string]any{"message": msg})
			return
		}
		s.policy = body
		s.version++
		s.Writes++
		w.Header().Set("Content-Type", "application/hujson")
		w.Write(s.policy)
	default:
		reply(w, http.StatusNotFound, map[string]any{"message": "not found"})
	}
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") != ClientID || r.PostForm.Get("client_secret") != ClientSecret {
		reply(w, http.StatusUnauthorized, map[string]any{"message": "invalid client credentials"})
		return
	}
	if g := r.PostForm.Get("grant_type"); g != "" && g != "client_credentials" {
		reply(w, http.StatusBadRequest, map[string]any{"message": "unsupported grant type"})
		return
	}
	token := fmt.Sprintf("tskey-fake-%d", len(s.tokens)+1)
	s.tokens[token] = true
	reply(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600})
}

// body reads a HuJSON request body.
func (s *Server) body(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Header.Get("Content-Type") != "application/hujson" {
		reply(w, http.StatusUnsupportedMediaType, map[string]any{"message": "the fake takes HuJSON only"})
		return nil, false
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]any{"message": err.Error()})
		return nil, false
	}
	return b, true
}

// check is the fake's validation: the file decodes, and Refuse takes it.
func (s *Server) check(body []byte) (string, []string) {
	var v map[string]any
	if err := hujson.Unmarshal(body, &v); err != nil {
		return "parse error", []string{err.Error()}
	}
	if s.Refuse != nil {
		return s.Refuse(body)
	}
	return "", nil
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
