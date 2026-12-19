// Package google is the Google Workspace backend of the sync job: it reads
// the users, groups and members of one domain through the Admin SDK
// Directory API v1, with plain net/http and encoding/json and no Google
// library.
//
// It maps the API onto the sync job's types by the table under "sync.yaml"
// in C1: a person's idp_id is the user's id, suspended is "suspended or
// archived is true", email is primaryEmail, the display name name.fullName,
// a group's name at the identity provider "the local part of its email",
// and members "the members of type USER".
//
// Every list is read to its last page or the call fails: C1, "It acts only
// on a complete listing. Any API error, and any page it could not fetch,
// aborts the run with no change." A throttled request is tried again a
// bounded number of times first ("A request that the identity provider
// throttles may be tried again a bounded number of times first").
//
// It is CLI-only: the host agent must not link it (internal/fence).
package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bunkhouse.io/internal/dirsync/idp"
)

// Scopes are the read-only scopes the sync job asks for. C1, "Read-only":
// "with google, the scopes admin.directory.user.readonly,
// admin.directory.group.readonly and admin.directory.group.member.readonly".
var Scopes = []string{
	"https://www.googleapis.com/auth/admin.directory.user.readonly",
	"https://www.googleapis.com/auth/admin.directory.group.readonly",
	"https://www.googleapis.com/auth/admin.directory.group.member.readonly",
}

// DefaultBaseURL is the Admin SDK's address.
const DefaultBaseURL = "https://admin.googleapis.com"

// DefaultRetries is how often a throttled or failed request is tried again.
const DefaultRetries = 5

// The page sizes asked for: the largest the API allows for each list.
const (
	usersPage   = 500
	groupsPage  = 200
	membersPage = 200
)

// The waits between tries: the first, doubled each time up to the most.
const (
	firstWait = time.Second
	mostWait  = 32 * time.Second
)

// maxResponse is the most bytes read of one response.
const maxResponse = 32 << 20

// Config is how a Directory reaches Google.
type Config struct {
	// Domain is sync.yaml's domain: the users and groups of that domain
	// are listed.
	Domain string

	// BaseURL is the Admin SDK's address; DefaultBaseURL when empty.
	BaseURL string

	// HTTP sends the requests; http.DefaultClient when nil.
	HTTP *http.Client

	// Credential gives the access token of every request.
	Credential idp.Credential

	// Retries is how often a throttled request, or one that met a server
	// error, is tried again; DefaultRetries when 0.
	Retries int

	// Sleep waits between tries; a sleep that ends early when ctx ends
	// when nil.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Directory reads one Google Workspace domain. It is an idp.Directory.
type Directory struct {
	c Config
}

var _ idp.Directory = (*Directory)(nil)

// New returns the Directory for c.
func New(c Config) *Directory {
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	c.BaseURL = strings.TrimSuffix(c.BaseURL, "/")
	if c.HTTP == nil {
		c.HTTP = http.DefaultClient
	}
	if c.Retries == 0 {
		c.Retries = DefaultRetries
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	return &Directory{c: c}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Users lists every user of the domain (users.list with domain), every
// page.
func (d *Directory) Users(ctx context.Context) ([]idp.User, error) {
	var out []idp.User
	q := url.Values{"domain": {d.c.Domain}, "maxResults": {fmt.Sprint(usersPage)}, "projection": {"basic"}}
	err := d.pages(ctx, "/admin/directory/v1/users", q, func(body []byte) (string, error) {
		var page struct {
			Users []struct {
				ID           string `json:"id"`
				PrimaryEmail string `json:"primaryEmail"`
				Name         struct {
					GivenName  string `json:"givenName"`
					FamilyName string `json:"familyName"`
					FullName   string `json:"fullName"`
				} `json:"name"`
				Suspended bool `json:"suspended"`
				Archived  bool `json:"archived"`
			} `json:"users"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return "", fmt.Errorf("a page of users is not readable: %w", err)
		}
		for _, u := range page.Users {
			out = append(out, idp.User{
				ID:         u.ID,
				Email:      u.PrimaryEmail,
				Name:       u.Name.FullName,
				GivenName:  u.Name.GivenName,
				FamilyName: u.Name.FamilyName,
				// C1: "suspended or archived is true".
				Suspended: u.Suspended || u.Archived,
			})
		}
		return page.NextPageToken, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Groups lists every group of the domain (groups.list with domain), every
// page. A group's name is the local part of its email.
func (d *Directory) Groups(ctx context.Context) ([]idp.Group, error) {
	var out []idp.Group
	q := url.Values{"domain": {d.c.Domain}, "maxResults": {fmt.Sprint(groupsPage)}}
	err := d.pages(ctx, "/admin/directory/v1/groups", q, func(body []byte) (string, error) {
		var page struct {
			Groups []struct {
				ID    string `json:"id"`
				Email string `json:"email"`
			} `json:"groups"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return "", fmt.Errorf("a page of groups is not readable: %w", err)
		}
		for _, g := range page.Groups {
			local, _, _ := strings.Cut(g.Email, "@")
			out = append(out, idp.Group{ID: g.ID, Name: local, Email: g.Email})
		}
		return page.NextPageToken, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Members lists the IDs of the group's direct members of type USER
// (members.list), every page. C1: "Members: the members of type USER"; a
// member that is a group or the whole customer adds no one.
func (d *Directory) Members(ctx context.Context, groupID string) ([]string, error) {
	out := []string{}
	q := url.Values{"maxResults": {fmt.Sprint(membersPage)}}
	path := "/admin/directory/v1/groups/" + url.PathEscape(groupID) + "/members"
	err := d.pages(ctx, path, q, func(body []byte) (string, error) {
		var page struct {
			Members []struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			} `json:"members"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return "", fmt.Errorf("a page of members is not readable: %w", err)
		}
		for _, m := range page.Members {
			if m.Type == "USER" {
				out = append(out, m.ID)
			}
		}
		return page.NextPageToken, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// pages fetches every page of a list. each reads one page and returns its
// nextPageToken. A token that comes back a second time is an error, so
// that a service that loops cannot keep the job reading for ever.
func (d *Directory) pages(ctx context.Context, path string, q url.Values, each func([]byte) (string, error)) error {
	seen := map[string]bool{}
	token := ""
	for {
		pq := url.Values{}
		for k, v := range q {
			pq[k] = v
		}
		if token != "" {
			pq.Set("pageToken", token)
		}
		body, err := d.get(ctx, path, pq)
		if err != nil {
			return err
		}
		next, err := each(body)
		if err != nil {
			return err
		}
		if next == "" {
			return nil
		}
		if seen[next] {
			return fmt.Errorf("%s: the page token %q came back a second time, so the listing is not complete", path, next)
		}
		seen[next] = true
		token = next
	}
}

// apiError is Google's error body.
type apiError struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
		Errors  []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"errors"`
	} `json:"error"`
}

// get makes one GET, trying a throttled request or a server error again
// with a growing wait, up to Retries times.
func (d *Directory) get(ctx context.Context, path string, q url.Values) ([]byte, error) {
	wait := firstWait
	for try := 0; ; try++ {
		body, status, err := d.once(ctx, path, q)
		if err != nil {
			return nil, err
		}
		if status == http.StatusOK {
			return body, nil
		}
		throttled, msg := judge(status, body)
		server := status >= 500
		if !throttled && !server {
			return nil, fmt.Errorf("%s: Google answered %d %s: %s", path, status, http.StatusText(status), msg)
		}
		if try >= d.c.Retries {
			if throttled {
				return nil, fmt.Errorf("%s: %w: %d tries, the last answered %d: %s", path, idp.ErrThrottled, try+1, status, msg)
			}
			return nil, fmt.Errorf("%s: Google answered %d %s %d times: %s", path, status, http.StatusText(status), try+1, msg)
		}
		if err := d.c.Sleep(ctx, wait); err != nil {
			return nil, err
		}
		wait = min(2*wait, mostWait)
	}
}

// once sends one request and returns the body and status.
func (d *Directory) once(ctx context.Context, path string, q url.Values) ([]byte, int, error) {
	if d.c.Credential == nil {
		return nil, 0, errors.New("google: no credential")
	}
	token, err := d.c.Credential.Token(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("getting an access token for Google: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.c.BaseURL+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := d.c.HTTP.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path, err)
	}
	if len(body) > maxResponse {
		return nil, 0, fmt.Errorf("%s: the answer is larger than %d bytes", path, maxResponse)
	}
	return body, resp.StatusCode, nil
}

// judge reads an error answer: whether Google throttled the request (429,
// or 403 with the reason rateLimitExceeded or userRateLimitExceeded), and
// Google's message.
func judge(status int, body []byte) (throttled bool, msg string) {
	var e apiError
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		msg = e.Error.Message
	} else {
		msg = strings.TrimSpace(string(body[:min(len(body), 200)]))
	}
	if status == http.StatusTooManyRequests {
		return true, msg
	}
	if status == http.StatusForbidden {
		for _, r := range e.Error.Errors {
			if r.Reason == "rateLimitExceeded" || r.Reason == "userRateLimitExceeded" {
				return true, msg
			}
		}
	}
	return false, msg
}
