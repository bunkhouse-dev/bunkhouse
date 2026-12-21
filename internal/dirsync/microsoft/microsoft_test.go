package microsoft_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/dirsync/idp"
	"bunkhouse.io/internal/dirsync/microsoft"
	"bunkhouse.io/internal/dirsync/microsoft/fakegraph"
)

const (
	tenant   = "0f3e5c1a-1234-4abc-9def-0123456789ab"
	clientID = "7d1e2f3a-aaaa-4bbb-8ccc-0123456789ab"
	secret   = "made-up-secret"
	ghToken  = "made-up-github-oidc-token"
)

// tenantFake is a tenant with one of each kind of user, group and member.
func tenantFake() *fakegraph.Server {
	return &fakegraph.Server{
		Tenant: tenant, ClientID: clientID, Secret: secret, Assertion: ghToken,
		Users: []fakegraph.User{
			{ID: "u1", Mail: "sarah.chen@example.com", UPN: "sarah.chen@example.com", DisplayName: "Sarah Chen", GivenName: "Sarah", Surname: "Chen", Enabled: true},
			{ID: "u2", UPN: "priya@example.com", DisplayName: "Priya", GivenName: "Priya", Enabled: true},
			{ID: "u3", Mail: "jo@example.com", UPN: "jo@example.com", DisplayName: "Jo Doe", GivenName: "Jo", Surname: "Doe", Enabled: false},
			{ID: "g1", Mail: "guest@example.org", UPN: "guest_example.org#EXT#@example.onmicrosoft.com", DisplayName: "Guest", Enabled: true, UserType: "Guest"},
			{ID: "u4", Mail: "ana@example.com", UPN: "ana@example.com", DisplayName: "Ana Okafor", GivenName: "Ana", Surname: "Okafor", Enabled: true},
		},
		Groups: []fakegraph.Group{
			{ID: "grp1", Mail: "ml-research@example.com", MailNickname: "ML-Research", DisplayName: "ML research"},
			{ID: "grp2", MailNickname: "ba460c47-1", DisplayName: "bunkhouse-ops"},
			{ID: "grp3", Mail: "all@example.com", MailNickname: "all", DisplayName: "All"},
			{ID: "grp4", MailNickname: "legacy-sec"},
		},
		Members: map[string][]fakegraph.Member{
			"grp1": {
				{Type: fakegraph.TypeUser, ID: "u1"},
				{Type: fakegraph.TypeGroup, ID: "grp2"},
				{Type: fakegraph.TypeServicePrincipal, ID: "sp1"},
				{Type: fakegraph.TypeUser, ID: "u2"},
				{Type: fakegraph.TypeUser, ID: "u4"},
			},
		},
	}
}

type setup struct {
	fake   *fakegraph.Server
	dir    *microsoft.Directory
	sleeps []time.Duration
}

func newSetup(t *testing.T, fake *fakegraph.Server) *setup {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := &setup{fake: fake}
	cred := &microsoft.ClientSecret{Tenant: tenant, ClientID: clientID, Secret: secret, AuthorityURL: srv.URL, HTTP: srv.Client()}
	s.dir = microsoft.New(microsoft.Config{
		BaseURL: srv.URL, HTTP: srv.Client(), Credential: cred, Retries: 3,
		Sleep: func(_ context.Context, d time.Duration) error { s.sleeps = append(s.sleeps, d); return nil },
	})
	return s
}

func TestUsers(t *testing.T) {
	s := newSetup(t, tenantFake())
	users, err := s.dir.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []idp.User{
		{ID: "u1", Email: "sarah.chen@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"},
		// No mail: the userPrincipalName; no surname: "".
		{ID: "u2", Email: "priya@example.com", Name: "Priya", GivenName: "Priya"},
		// accountEnabled false is suspended.
		{ID: "u3", Email: "jo@example.com", Name: "Jo Doe", GivenName: "Jo", FamilyName: "Doe", Suspended: true},
		// The guest is skipped.
		{ID: "u4", Email: "ana@example.com", Name: "Ana Okafor", GivenName: "Ana", FamilyName: "Okafor"},
	}
	if !slices.Equal(users, want) {
		t.Errorf("Users:\n%+v\nwant\n%+v", users, want)
	}
}

func TestGroupsAndMembers(t *testing.T) {
	s := newSetup(t, tenantFake())
	groups, err := s.dir.Groups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []idp.Group{
		{ID: "grp1", Name: "ML-Research", Email: "ml-research@example.com"},
		{ID: "grp2", Name: "bunkhouse-ops"}, // a security group with no mail uses displayName
		{ID: "grp3", Name: "all", Email: "all@example.com"},
		{ID: "grp4", Name: "legacy-sec"}, // fallback when displayName is empty
	}
	if !slices.Equal(groups, want) {
		t.Errorf("Groups: %+v", groups)
	}
	// Three pages of two; the nested group and the service principal add
	// no one.
	members, err := s.dir.Members(context.Background(), "grp1")
	if err != nil || !slices.Equal(members, []string{"u1", "u2", "u4"}) {
		t.Errorf("Members: %v, %v", members, err)
	}
	members, err = s.dir.Members(context.Background(), "grp3")
	if err != nil || members == nil || len(members) != 0 {
		t.Errorf("Members of an empty group: %#v, %v", members, err)
	}
	if _, err := s.dir.Members(context.Background(), "nope"); err == nil || !strings.Contains(err.Error(), "Request_ResourceNotFound") {
		t.Errorf("Members of no group: %v", err)
	}
}

func TestPageSizeOne(t *testing.T) {
	fake := tenantFake()
	fake.PageSize = 1
	s := newSetup(t, fake)
	users, err := s.dir.Users(context.Background())
	if err != nil || len(users) != 4 {
		t.Errorf("Users with one per page: %d, %v", len(users), err)
	}
}

func TestThrottled(t *testing.T) {
	fake := tenantFake()
	fake.Throttle, fake.RetryAfter = 2, "7"
	s := newSetup(t, fake)
	users, err := s.dir.Users(context.Background())
	if err != nil || len(users) != 4 {
		t.Fatalf("Users: %d, %v", len(users), err)
	}
	if !slices.Equal(s.sleeps, []time.Duration{7 * time.Second, 7 * time.Second}) {
		t.Errorf("waits %v, want Retry-After twice", s.sleeps)
	}

	// No Retry-After: 1s, 2s, 4s. A long one is cut to 60s.
	fake.Throttle, fake.RetryAfter, s.sleeps = 2, "", nil
	if _, err := s.dir.Groups(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.Throttle, fake.RetryAfter = 1, "3600"
	if _, err := s.dir.Groups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.sleeps, []time.Duration{time.Second, 2 * time.Second, 60 * time.Second}) {
		t.Errorf("waits %v", s.sleeps)
	}

	// More throttling than Retries: the listing fails.
	fake.Throttle, fake.RetryAfter = 10, "1"
	if _, err := s.dir.Users(context.Background()); !errors.Is(err, idp.ErrThrottled) {
		t.Errorf("Users throttled: %v", err)
	}
}

func TestFailingPage(t *testing.T) {
	fake := tenantFake()
	fake.FailRequest = 2 // the second page of users
	s := newSetup(t, fake)
	if users, err := s.dir.Users(context.Background()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("Users with a failing page: %v, %v", users, err)
	}
}

func TestNextLinkElsewhere(t *testing.T) {
	fake := tenantFake()
	fake.NextLinkBase = "https://graph.example.net"
	s := newSetup(t, fake)
	if _, err := s.dir.Users(context.Background()); err == nil || !strings.Contains(err.Error(), "nextLink") {
		t.Errorf("Users: %v", err)
	}
}

func TestClientSecret(t *testing.T) {
	fake := tenantFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	cred := &microsoft.ClientSecret{Tenant: tenant, ClientID: clientID, Secret: secret, AuthorityURL: srv.URL, HTTP: srv.Client(), Now: func() time.Time { return now }}
	ctx := context.Background()
	a, err := cred.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Cached for the hour, less five minutes.
	now = now.Add(50 * time.Minute)
	if b, _ := cred.Token(ctx); b != a || fake.TokenRequests != 1 {
		t.Errorf("not cached: %q %q, %d requests", a, b, fake.TokenRequests)
	}
	now = now.Add(6 * time.Minute)
	if b, _ := cred.Token(ctx); b == a || fake.TokenRequests != 2 {
		t.Errorf("not renewed: %q %q", a, b)
	}

	for name, bad := range map[string]*microsoft.ClientSecret{
		"wrong secret": {Tenant: tenant, ClientID: clientID, Secret: "nope"},
		"wrong tenant": {Tenant: "11111111-2222-4333-8444-555555555555", ClientID: clientID, Secret: secret},
		"wrong client": {Tenant: tenant, ClientID: "x", Secret: secret},
	} {
		bad.AuthorityURL, bad.HTTP = srv.URL, srv.Client()
		if _, err := bad.Token(ctx); err == nil || !strings.Contains(err.Error(), "refused the token") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFederatedOIDC(t *testing.T) {
	fake := tenantFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	var audiences []string
	cred := &microsoft.FederatedOIDC{
		Tenant: tenant, ClientID: clientID, AuthorityURL: srv.URL, HTTP: srv.Client(),
		IDToken: func(_ context.Context, audience string) (string, error) {
			audiences = append(audiences, audience)
			return ghToken, nil
		},
	}
	dir := microsoft.New(microsoft.Config{BaseURL: srv.URL, HTTP: srv.Client(), Credential: cred})
	users, err := dir.Users(context.Background())
	if err != nil || len(users) != 4 {
		t.Fatalf("Users: %v, %v", users, err)
	}
	if _, err := dir.Groups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(audiences, []string{microsoft.FederatedAudience}) || fake.TokenRequests != 1 {
		t.Errorf("audiences %v, %d token requests", audiences, fake.TokenRequests)
	}

	fake.Assertion = "another"
	cred2 := &microsoft.FederatedOIDC{Tenant: tenant, ClientID: clientID, AuthorityURL: srv.URL, HTTP: srv.Client(),
		IDToken: func(context.Context, string) (string, error) { return ghToken, nil }}
	if _, err := cred2.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "AADSTS700213") {
		t.Errorf("an assertion Entra does not trust: %v", err)
	}
	cred3 := &microsoft.FederatedOIDC{Tenant: tenant, ClientID: clientID, AuthorityURL: srv.URL, HTTP: srv.Client(),
		IDToken: func(context.Context, string) (string, error) { return "", errors.New("no id-token permission") }}
	if _, err := cred3.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "id-token") {
		t.Errorf("no GitHub token: %v", err)
	}
}

func TestBadToken(t *testing.T) {
	fake := tenantFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := microsoft.New(microsoft.Config{BaseURL: srv.URL, HTTP: srv.Client(), Credential: staticToken("forged")})
	if _, err := dir.Users(context.Background()); err == nil || !strings.Contains(err.Error(), "InvalidAuthenticationToken") {
		t.Errorf("a token the fake did not issue: %v", err)
	}
}

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }
