// Package microsoft is the sync job's backend for Microsoft Entra ID,
// read through Microsoft Graph v1.0 with net/http and encoding/json: no
// Microsoft SDK.
//
// It maps Graph onto the types of package idp by the table under
// "sync.yaml" in C1:
//
//   - the people are "every user of the tenant whose userType is not
//     Guest";
//   - a person's idp_id is "the user's id (the object ID)";
//   - suspended is "accountEnabled is false";
//   - email is "mail, or userPrincipalName when mail is empty";
//   - name is displayName, and givenName and familyName are givenName and
//     surname, "" when Graph has none;
//   - a group's name at the identity provider is "its mailNickname when it
//     has mail, else its displayName", since Entra gives security groups
//     created in the portal a random mailNickname; its idp_email is "the
//     group's mail; absent when it has none";
//   - members are "the members that are users", direct members only.
//
// Every listing follows @odata.nextLink to the last page, or fails: "It
// acts only on a complete listing. Any API error, and any page it could not
// fetch, aborts the run with no change." A throttled request (429, 503 or
// 504) is tried again after Retry-After a bounded number of times: "A
// request that the identity provider throttles may be tried again a bounded
// number of times first."
//
// The app registration needs the application permissions User.Read.All and
// GroupMember.Read.All, and nothing else (C1, "Read-only"). Its token is
// asked for with Scope; ClientSecret and FederatedOIDC are the two ways to
// get one.
package microsoft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/dirsync/idp"
)

// Scope is the scope of the token: every application permission the app
// registration was granted, which are User.Read.All and
// GroupMember.Read.All.
const Scope = "https://graph.microsoft.com/.default"

// DefaultBaseURL is Microsoft Graph.
const DefaultBaseURL = "https://graph.microsoft.com"

// The queries of the three listings. $top=999 is the largest page Graph
// serves for users, groups and members; none of them needs an advanced
// query, so no ConsistencyLevel header is sent.
const (
	UsersQuery   = "$select=id,mail,userPrincipalName,displayName,givenName,surname,accountEnabled,userType&$top=999"
	GroupsQuery  = "$select=id,mail,mailNickname,displayName&$top=999"
	MembersQuery = "$select=id&$top=999"
)

// maxBody is the most bytes read from one reply.
const maxBody = 64 << 20

// maxWait is the longest one wait for a throttled request.
const maxWait = 60 * time.Second

// Config is how the backend reaches Graph.
type Config struct {
	// BaseURL is Graph, DefaultBaseURL when empty.
	BaseURL string

	// HTTP sends the requests; http.DefaultClient when nil.
	HTTP *http.Client

	// Credential gives the access token.
	Credential idp.Credential

	// Retries is how often a throttled request is tried again, 5 when 0.
	Retries int

	// Sleep waits between tries; a real wait that ends with ctx when nil.
	Sleep func(context.Context, time.Duration) error
}

// Directory is a tenant of Microsoft Entra ID.
type Directory struct {
	c    Config
	base *url.URL
}

var _ idp.Directory = (*Directory)(nil)

// New returns the directory that c reaches.
func New(c Config) *Directory {
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if c.HTTP == nil {
		c.HTTP = http.DefaultClient
	}
	if c.Retries == 0 {
		c.Retries = 5
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	base, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/"))
	if err != nil {
		base = &url.URL{}
	}
	return &Directory{c: c, base: base}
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

type graphUser struct {
	ID                string  `json:"id"`
	Mail              *string `json:"mail"`
	UserPrincipalName *string `json:"userPrincipalName"`
	DisplayName       *string `json:"displayName"`
	GivenName         *string `json:"givenName"`
	Surname           *string `json:"surname"`
	AccountEnabled    *bool   `json:"accountEnabled"`
	UserType          *string `json:"userType"`
}

type graphGroup struct {
	ID           string  `json:"id"`
	Mail         *string `json:"mail"`
	MailNickname *string `json:"mailNickname"`
	DisplayName  *string `json:"displayName"`
}

type graphMember struct {
	Type string `json:"@odata.type"`
	ID   string `json:"id"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Users lists every user of the tenant that is not a guest.
func (d *Directory) Users(ctx context.Context) ([]idp.User, error) {
	var out []idp.User
	err := pages(ctx, d, "/v1.0/users?"+UsersQuery, func(u graphUser) error {
		if u.ID == "" {
			return errors.New("the users from Graph include one without an id")
		}
		// C1: "every user of the tenant whose userType is not Guest".
		if str(u.UserType) == "Guest" {
			return nil
		}
		email := str(u.Mail)
		if email == "" {
			email = str(u.UserPrincipalName)
		}
		out = append(out, idp.User{
			ID:         u.ID,
			Email:      email,
			Name:       str(u.DisplayName),
			GivenName:  str(u.GivenName),
			FamilyName: str(u.Surname),
			// An account Graph does not say is enabled is taken as
			// not enabled: the stricter reading.
			Suspended: u.AccountEnabled == nil || !*u.AccountEnabled,
		})
		return nil
	})
	return out, err
}

// Groups lists every group of the tenant.
func (d *Directory) Groups(ctx context.Context) ([]idp.Group, error) {
	var out []idp.Group
	err := pages(ctx, d, "/v1.0/groups?"+GroupsQuery, func(g graphGroup) error {
		if g.ID == "" {
			return errors.New("the groups from Graph include one without an id")
		}
		mail := str(g.Mail)
		name := str(g.DisplayName)
		if mail != "" {
			if nick := str(g.MailNickname); nick != "" {
				name = nick
			}
		} else if name == "" {
			name = str(g.MailNickname)
		}
		out = append(out, idp.Group{ID: g.ID, Name: name, Email: mail})
		return nil
	})
	return out, err
}

// Members lists the IDs of the users who are direct members of the group.
// A member that is a group, a device or a service principal adds no one.
func (d *Directory) Members(ctx context.Context, groupID string) ([]string, error) {
	out := []string{}
	err := pages(ctx, d, "/v1.0/groups/"+url.PathEscape(groupID)+"/members?"+MembersQuery, func(m graphMember) error {
		if m.Type != "#microsoft.graph.user" {
			return nil
		}
		if m.ID == "" {
			return errors.New("the members from Graph include one without an id")
		}
		out = append(out, m.ID)
		return nil
	})
	return out, err
}

// pages fetches first and every page after it, and gives each item to
// each. A nextLink that leaves Graph's host, or comes back to a page
// already fetched, is an error.
func pages[T any](ctx context.Context, d *Directory, first string, each func(T) error) error {
	next := d.base.String() + first
	seen := map[string]bool{}
	for next != "" {
		if seen[next] {
			return fmt.Errorf("the nextLink from Graph came back to a page already read: %s", next)
		}
		seen[next] = true
		var page struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"@odata.nextLink"`
		}
		if err := d.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return fmt.Errorf("a page from Graph has no value: %s", next)
		}
		for _, raw := range page.Value {
			var item T
			if err := json.Unmarshal(raw, &item); err != nil {
				return fmt.Errorf("an item from Graph is not readable: %w", err)
			}
			if err := each(item); err != nil {
				return err
			}
		}
		if page.NextLink != "" {
			u, err := url.Parse(page.NextLink)
			if err != nil || u.Scheme != d.base.Scheme || u.Host != d.base.Host {
				return fmt.Errorf("the nextLink %q from Graph is not on %s", page.NextLink, d.base.Host)
			}
		}
		next = page.NextLink
	}
	return nil
}

// get fetches one page into v, trying a throttled request again.
func (d *Directory) get(ctx context.Context, u string, v any) error {
	for try := 0; ; try++ {
		token, err := d.c.Credential.Token(ctx)
		if err != nil {
			return fmt.Errorf("getting a token for Graph: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := d.c.HTTP.Do(req)
		if err != nil {
			return fmt.Errorf("reading %s from Graph: %w", req.URL.Path, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("reading %s from Graph: %w", req.URL.Path, err)
		}
		switch resp.StatusCode {
		case http.StatusOK:
			if err := json.Unmarshal(body, v); err != nil {
				return fmt.Errorf("the reply for %s from Graph is not readable: %w", req.URL.Path, err)
			}
			return nil
		case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if try >= d.c.Retries {
				return fmt.Errorf("%w: %s on %s after %d tries", idp.ErrThrottled, resp.Status, req.URL.Path, try+1)
			}
			if err := d.c.Sleep(ctx, retryAfter(resp.Header.Get("Retry-After"), try)); err != nil {
				return err
			}
			continue
		}
		return fmt.Errorf("graph refused %s: %s%s", req.URL.Path, resp.Status, graphError(body))
	}
}

// retryAfter is the wait Graph asks for in seconds, or 2^try seconds when
// it gives none, at most maxWait.
func retryAfter(header string, try int) time.Duration {
	wait := time.Duration(1<<min(try, 6)) * time.Second
	if n, err := strconv.Atoi(strings.TrimSpace(header)); err == nil && n >= 0 {
		wait = time.Duration(n) * time.Second
	}
	return min(wait, maxWait)
}

// graphError is Graph's error code and message from a reply, or "".
func graphError(body []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error.Code == "" {
		return ""
	}
	return fmt.Sprintf(": %s: %s", e.Error.Code, e.Error.Message)
}
