// Package fakegraph is Microsoft Graph and the Microsoft identity platform's
// token endpoint in memory, for the tests of the microsoft backend. It
// checks each request the way Microsoft documents it: the tenant in the
// token path, the client credentials grant with the .default scope and
// either the client secret or a federated client assertion, the bearer
// token it issued, and the $select and $top of each listing. It serves the
// listings in pages linked by @odata.nextLink with an opaque $skiptoken
// that it checks.
package fakegraph

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// The values the fake checks.
const (
	Scope         = "https://graph.microsoft.com/.default"
	AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	UsersSelect   = "id,mail,userPrincipalName,displayName,givenName,surname,accountEnabled,userType"
	GroupsSelect  = "id,mail,mailNickname,displayName"
	MembersSelect = "id"
	Top           = "999"
)

// The @odata.type of each kind of member.
const (
	TypeUser             = "#microsoft.graph.user"
	TypeGroup            = "#microsoft.graph.group"
	TypeServicePrincipal = "#microsoft.graph.servicePrincipal"
)

// User is a user of the tenant. An empty string is served as null.
type User struct {
	ID, Mail, UPN, DisplayName, GivenName, Surname string
	Enabled                                        bool
	// UserType is Member or Guest; Member when empty.
	UserType string
}

// Group is a group of the tenant.
type Group struct {
	ID, Mail, MailNickname, DisplayName string
}

// Member is one member of a group.
type Member struct {
	Type, ID string
}

// Server is the fake. Set its fields before serving.
type Server struct {
	Tenant, ClientID string

	// Secret is the client secret it accepts, and Assertion the federated
	// client assertion. Either may be empty, which refuses that way.
	Secret, Assertion string

	// PageSize is the number of items per page, 2 when 0.
	PageSize int

	Users   []User
	Groups  []Group
	Members map[string][]Member

	// Throttle is how many of the next Graph requests get 429, each with
	// RetryAfter as Retry-After ("" sends none).
	Throttle   int
	RetryAfter string

	// FailRequest makes the Graph request with this number, counted from
	// 1, fail with 500.
	FailRequest int

	// NextLinkBase, when set, is put in front of each nextLink in place
	// of the server's own address.
	NextLinkBase string

	// ExpiresIn is the life of a token in seconds, 3600 when 0.
	ExpiresIn int

	mu            sync.Mutex
	tokens        map[string]bool
	skip          map[string]skipState
	n             int
	graphRequests int

	// TokenRequests counts the tokens issued.
	TokenRequests int
}

type skipState struct {
	path   string
	offset int
}

// ServeHTTP serves the token endpoint and the three listings.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens == nil {
		s.tokens, s.skip = map[string]bool{}, map[string]skipState{}
	}
	if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		s.token(w, r)
		return
	}
	s.graph(w, r)
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, 405, "invalid_request", "POST only")
		return
	}
	if r.URL.Path != "/"+s.Tenant+"/oauth2/v2.0/token" {
		oauthError(w, 400, "invalid_tenant", "AADSTS90002: Tenant not found.")
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request", err.Error())
		return
	}
	f := r.PostForm
	switch {
	case f.Get("grant_type") != "client_credentials":
		oauthError(w, 400, "unsupported_grant_type", "only client_credentials")
		return
	case f.Get("scope") != Scope:
		oauthError(w, 400, "invalid_scope", "AADSTS1002012: the scope is not "+Scope)
		return
	case f.Get("client_id") != s.ClientID:
		oauthError(w, 400, "unauthorized_client", "AADSTS700016: application not found")
		return
	}
	switch {
	case f.Has("client_secret"):
		if s.Secret == "" || f.Get("client_secret") != s.Secret || f.Has("client_assertion") {
			oauthError(w, 401, "invalid_client", "AADSTS7000215: Invalid client secret provided.")
			return
		}
	case f.Has("client_assertion"):
		if f.Get("client_assertion_type") != AssertionType || s.Assertion == "" || f.Get("client_assertion") != s.Assertion {
			oauthError(w, 401, "invalid_client", "AADSTS700213: No matching federated identity record found.")
			return
		}
	default:
		oauthError(w, 401, "invalid_client", "AADSTS7000216: client_assertion or client_secret is required.")
		return
	}
	s.n++
	s.TokenRequests++
	tok := "graph-token-" + strconv.Itoa(s.n)
	s.tokens[tok] = true
	life := s.ExpiresIn
	if life == 0 {
		life = 3600
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": life, "access_token": tok})
}

func graphError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (s *Server) graph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		graphError(w, 405, "Request_BadRequest", "GET only")
		return
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !s.tokens[tok] {
		graphError(w, 401, "InvalidAuthenticationToken", "Access token is empty or not valid.")
		return
	}
	s.graphRequests++
	if s.graphRequests == s.FailRequest {
		graphError(w, 500, "UnknownError", "made to fail")
		return
	}
	if s.Throttle > 0 {
		s.Throttle--
		if s.RetryAfter != "" {
			w.Header().Set("Retry-After", s.RetryAfter)
		}
		graphError(w, 429, "TooManyRequests", "Too many requests.")
		return
	}
	q := r.URL.Query()
	var items []any
	var want string
	switch path := r.URL.Path; {
	case path == "/v1.0/users":
		want = UsersSelect
		for _, u := range s.Users {
			items = append(items, userJSON(u))
		}
	case path == "/v1.0/groups":
		want = GroupsSelect
		for _, g := range s.Groups {
			items = append(items, map[string]any{"id": g.ID, "mail": null(g.Mail), "mailNickname": null(g.MailNickname), "displayName": null(g.DisplayName)})
		}
	case strings.HasPrefix(path, "/v1.0/groups/") && strings.HasSuffix(path, "/members"):
		want = MembersSelect
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1.0/groups/"), "/members")
		members, ok := s.Members[id]
		if !ok && !s.hasGroup(id) {
			graphError(w, 404, "Request_ResourceNotFound", "Resource '"+id+"' does not exist.")
			return
		}
		for _, m := range members {
			items = append(items, map[string]any{"@odata.type": m.Type, "id": m.ID})
		}
	default:
		graphError(w, 400, "BadRequest", "Resource not found for the segment.")
		return
	}
	if q.Get("$select") != want || q.Get("$top") != Top {
		graphError(w, 400, "BadRequest", fmt.Sprintf("the fake wants $select=%s&$top=%s", want, Top))
		return
	}
	offset := 0
	if token := q.Get("$skiptoken"); token != "" {
		st, ok := s.skip[token]
		if !ok || st.path != r.URL.Path {
			graphError(w, 400, "Request_BadRequest", "Invalid $skiptoken.")
			return
		}
		offset = st.offset
	}
	size := s.PageSize
	if size == 0 {
		size = 2
	}
	end := min(offset+size, len(items))
	page := map[string]any{"value": append([]any{}, items[offset:end]...)}
	if end < len(items) {
		s.n++
		token := fmt.Sprintf("skip%08x", s.n*2654435761)
		s.skip[token] = skipState{path: r.URL.Path, offset: end}
		base := s.NextLinkBase
		if base == "" {
			base = "http://" + r.Host
		}
		next := url.Values{"$select": {want}, "$top": {Top}, "$skiptoken": {token}}
		page["@odata.nextLink"] = base + r.URL.Path + "?" + next.Encode()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(page)
}

func (s *Server) hasGroup(id string) bool {
	for _, g := range s.Groups {
		if g.ID == id {
			return true
		}
	}
	return false
}

func userJSON(u User) map[string]any {
	userType := u.UserType
	if userType == "" {
		userType = "Member"
	}
	return map[string]any{
		"id": u.ID, "mail": null(u.Mail), "userPrincipalName": null(u.UPN),
		"displayName": null(u.DisplayName), "givenName": null(u.GivenName), "surname": null(u.Surname),
		"accountEnabled": u.Enabled, "userType": userType,
	}
}

// null is s, or JSON null when s is empty.
func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}
