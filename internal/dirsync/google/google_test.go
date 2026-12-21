package google_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/dirsync/google"
	"bunkhouse.io/internal/dirsync/google/fakegoogle"
	"bunkhouse.io/internal/dirsync/idp"
)

const domain = "example.com"

// fixed is a credential with a token the fake issued.
type fixed string

func (f fixed) Token(context.Context) (string, error) { return string(f), nil }

// start returns the fake with five users, three groups and their members,
// and a Directory that reads it with a token it issued.
func start(t *testing.T) (*fakegoogle.Server, *httptest.Server, *google.Directory, *[]time.Duration) {
	t.Helper()
	f := fakegoogle.New(domain)
	f.Users = []fakegoogle.User{
		{ID: "101", PrimaryEmail: "ana.okafor@example.com", Name: fakegoogle.Name{GivenName: "Ana", FamilyName: "Okafor", FullName: "Ana Okafor"}},
		{ID: "102", PrimaryEmail: "sarah.chen@example.com", Name: fakegoogle.Name{GivenName: "Sarah", FamilyName: "Chen", FullName: "Sarah Chen"}, Suspended: true},
		{ID: "103", PrimaryEmail: "priya@example.com", Name: fakegoogle.Name{GivenName: "Priya", FullName: "Priya"}, Archived: true},
		{ID: "104", PrimaryEmail: "jo@example.com", Name: fakegoogle.Name{FullName: "Jo"}},
		{ID: "105", PrimaryEmail: "ana@example.com", Name: fakegoogle.Name{GivenName: "Ana", FamilyName: "Lé", FullName: "Ana Lé"}},
	}
	f.Groups = []fakegoogle.Group{
		{ID: "g1", Email: "ML-Research@example.com", Name: "ML research"},
		{ID: "g2", Email: "engineering@example.com"},
		{ID: "g3", Email: "empty@example.com"},
	}
	f.Members["g1"] = []fakegoogle.Member{
		{ID: "101", Type: "USER"}, {ID: "g2", Type: "GROUP"}, {ID: "C0abc", Type: "CUSTOMER"},
		{ID: "102", Type: "USER"}, {ID: "105", Type: "USER"},
	}
	f.Members["g2"] = []fakegoogle.Member{{ID: "104", Type: "USER"}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var waits []time.Duration
	d := google.New(google.Config{
		Domain: domain, BaseURL: srv.URL, HTTP: srv.Client(), Credential: fixed(f.IssueToken()),
		Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil },
	})
	return f, srv, d, &waits
}

func TestUsersAcrossPages(t *testing.T) {
	f, _, d, _ := start(t)
	users, err := d.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 5 || f.ListRequests != 3 {
		t.Fatalf("%d users in %d requests: %+v", len(users), f.ListRequests, users)
	}
	want := idp.User{ID: "101", Email: "ana.okafor@example.com", Name: "Ana Okafor", GivenName: "Ana", FamilyName: "Okafor"}
	if users[0] != want {
		t.Errorf("users[0] = %+v", users[0])
	}
	// C1: "suspended or archived is true".
	if !users[1].Suspended || !users[2].Suspended || users[3].Suspended {
		t.Errorf("suspended: %+v", users)
	}
	if users[3].GivenName != "" || users[3].Name != "Jo" {
		t.Errorf("a user with no given name: %+v", users[3])
	}
}

func TestGroupsAndMembers(t *testing.T) {
	_, _, d, _ := start(t)
	ctx := context.Background()
	groups, err := d.Groups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []idp.Group{
		{ID: "g1", Name: "ML-Research", Email: "ML-Research@example.com"},
		{ID: "g2", Name: "engineering", Email: "engineering@example.com"},
		{ID: "g3", Name: "empty", Email: "empty@example.com"},
	}
	if !slices.Equal(groups, want) {
		t.Errorf("groups %+v", groups)
	}
	// Members of type USER only, across pages.
	m, err := d.Members(ctx, "g1")
	if err != nil || !slices.Equal(m, []string{"101", "102", "105"}) {
		t.Errorf("members of g1: %v, %v", m, err)
	}
	// A group with no member list.
	m, err = d.Members(ctx, "g3")
	if err != nil || len(m) != 0 {
		t.Errorf("members of g3: %v, %v", m, err)
	}
	if _, err := d.Members(ctx, "nope"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("an unknown group: %v", err)
	}
}

func TestThrottling(t *testing.T) {
	for _, status := range []int{429, 403} {
		f, _, d, waits := start(t)
		f.Throttle, f.ThrottleStatus = 3, status
		users, err := d.Users(context.Background())
		if err != nil || len(users) != 5 {
			t.Fatalf("status %d: %d users, %v", status, len(users), err)
		}
		if !slices.Equal(*waits, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
			t.Errorf("status %d: waits %v", status, *waits)
		}
	}
	f, _, d, waits := start(t)
	f.Throttle = 100
	_, err := d.Groups(context.Background())
	if !errors.Is(err, idp.ErrThrottled) {
		t.Errorf("throttled for ever: %v", err)
	}
	if len(*waits) != google.DefaultRetries || (*waits)[len(*waits)-1] != 16*time.Second {
		t.Errorf("waits %v", *waits)
	}
}

func TestFailures(t *testing.T) {
	// A page that cannot be fetched fails the whole list.
	f, _, d, _ := start(t)
	f.FailPages = true
	if _, err := d.Users(context.Background()); err == nil || errors.Is(err, idp.ErrThrottled) {
		t.Errorf("a failing page: %v", err)
	}
	f.FailStatus = 400
	if _, err := d.Users(context.Background()); err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("a refused page: %v", err)
	}
	// Another domain is refused.
	g, srv, _, _ := start(t)
	other := google.New(google.Config{Domain: "example.org", BaseURL: srv.URL, HTTP: srv.Client(), Credential: fixed(g.IssueToken())})
	if _, err := other.Groups(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("another domain: %v", err)
	}
	// A token the fake did not issue is refused.
	bad := google.New(google.Config{Domain: domain, BaseURL: srv.URL, HTTP: srv.Client(), Credential: fixed("made-up")})
	if _, err := bad.Users(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a made-up token: %v", err)
	}
}

// TestServiceAccountKey runs the key file flow end to end: the assertion
// is signed with the key, names the admin and the three read-only scopes,
// and the token it buys reads the directory. The token is kept.
func TestServiceAccountKey(t *testing.T) {
	f, srv, _, _ := start(t)
	key, err := google.NewServiceAccountKey(f.KeyFile(srv.URL), f.Subject)
	if err != nil {
		t.Fatal(err)
	}
	key.HTTP = srv.Client()
	d := google.New(google.Config{Domain: domain, BaseURL: srv.URL, HTTP: srv.Client(), Credential: key})
	ctx := context.Background()
	if users, err := d.Users(ctx); err != nil || len(users) != 5 {
		t.Fatalf("users: %d, %v", len(users), err)
	}
	if _, err := d.Groups(ctx); err != nil {
		t.Fatal(err)
	}
	if f.TokenRequests != 1 {
		t.Errorf("%d token requests: the token is not kept", f.TokenRequests)
	}
	// Close to its expiry the token is replaced. The fake refuses an
	// assertion dated an hour ahead; what matters is that one was sent.
	key.Now = func() time.Time { return time.Now().Add(time.Hour) }
	key.Token(ctx)
	if f.TokenRequests != 2 {
		t.Errorf("%d token requests after an hour", f.TokenRequests)
	}

	// Another admin than the delegated one is refused.
	wrong, err := google.NewServiceAccountKey(f.KeyFile(srv.URL), "someone@example.com")
	if err != nil {
		t.Fatal(err)
	}
	wrong.HTTP = srv.Client()
	if _, err := wrong.Token(ctx); err == nil || !strings.Contains(err.Error(), "unauthorized_client") {
		t.Errorf("another admin: %v", err)
	}
	if _, err := google.NewServiceAccountKey([]byte(`{"type":"authorized_user"}`), f.Subject); err == nil {
		t.Error("a file that is not a service account key was read")
	}
	if _, err := google.NewServiceAccountKey(f.KeyFile(srv.URL), ""); err == nil {
		t.Error("a key with no admin to act as was read")
	}
}

// TestWorkloadIdentity runs the keyless flow end to end: the OIDC token,
// the Security Token Service, signJwt and the assertion exchange.
func TestWorkloadIdentity(t *testing.T) {
	f, srv, _, _ := start(t)
	var audiences []string
	w := &google.WorkloadIdentity{
		Provider: f.Provider, ServiceAccount: f.ServiceAccount, Subject: f.Subject,
		IDToken: func(_ context.Context, aud string) (string, error) {
			audiences = append(audiences, aud)
			return f.OIDCToken, nil
		},
		STSURL: srv.URL + "/v1/token", IAMURL: srv.URL, TokenURL: srv.URL + "/token", HTTP: srv.Client(),
	}
	d := google.New(google.Config{Domain: domain, BaseURL: srv.URL, HTTP: srv.Client(), Credential: w})
	ctx := context.Background()
	if users, err := d.Users(ctx); err != nil || len(users) != 5 {
		t.Fatalf("users: %d, %v", len(users), err)
	}
	if _, err := d.Members(ctx, "g1"); err != nil {
		t.Fatal(err)
	}
	if len(audiences) != 1 || audiences[0] != "https://iam.googleapis.com/"+f.Provider || f.TokenRequests != 1 {
		t.Errorf("audiences %v, %d token requests", audiences, f.TokenRequests)
	}

	// Leading //iam.googleapis.com/ or https://iam.googleapis.com/ prefixes
	// on Provider are stripped rather than doubled.
	for _, raw := range []string{"//iam.googleapis.com/" + f.Provider, "https://iam.googleapis.com/" + f.Provider} {
		var gotAud string
		wp := &google.WorkloadIdentity{
			Provider: raw, ServiceAccount: f.ServiceAccount, Subject: f.Subject,
			IDToken: func(_ context.Context, aud string) (string, error) {
				gotAud = aud
				return f.OIDCToken, nil
			},
			STSURL: w.STSURL, IAMURL: w.IAMURL, TokenURL: w.TokenURL, HTTP: w.HTTP,
		}
		if _, err := wp.Token(ctx); err != nil {
			t.Errorf("Provider %q: %v", raw, err)
		}
		if gotAud != "https://iam.googleapis.com/"+f.Provider {
			t.Errorf("Provider %q: audience %q", raw, gotAud)
		}
	}

	// An OIDC token the STS does not accept.
	w2 := google.WorkloadIdentity{Provider: w.Provider, ServiceAccount: w.ServiceAccount, Subject: w.Subject,
		IDToken: func(context.Context, string) (string, error) { return "forged", nil },
		STSURL:  w.STSURL, IAMURL: w.IAMURL, TokenURL: w.TokenURL, HTTP: w.HTTP}
	if _, err := w2.Token(ctx); err == nil || !strings.Contains(err.Error(), "Security Token Service") {
		t.Errorf("a forged OIDC token: %v", err)
	}
	// Another service account than the one the federation may act as.
	w3 := google.WorkloadIdentity{Provider: w.Provider, ServiceAccount: "other@project.iam.gserviceaccount.com", Subject: w.Subject,
		IDToken: w.IDToken, STSURL: w.STSURL, IAMURL: w.IAMURL, TokenURL: w.TokenURL, HTTP: w.HTTP}
	if _, err := w3.Token(ctx); err == nil || !strings.Contains(err.Error(), "signJwt") {
		t.Errorf("another service account: %v", err)
	}
}

func TestScopes(t *testing.T) {
	if !slices.Equal(google.Scopes, fakegoogle.Scopes) {
		t.Errorf("Scopes %v", google.Scopes)
	}
	for _, s := range google.Scopes {
		if !strings.HasSuffix(s, ".readonly") {
			t.Errorf("%s is not read-only", s)
		}
	}
}
