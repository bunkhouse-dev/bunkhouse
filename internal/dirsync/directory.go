package dirsync

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"bunkhouse.io/internal/dirsync/idp"
	"bunkhouse.io/internal/policy/load"
)

// The identity provider's types, from package idp.
type (
	Directory = idp.Directory
	User      = idp.User
	Group     = idp.Group
)

// Listing is a complete read of the identity provider: every person, and
// every group that matches include with its members.
type Listing struct {
	Users  map[string]User
	Groups map[string]ListedGroup
}

// ListedGroup is a group that matches include, with the IDs of its direct
// user members.
type ListedGroup struct {
	Group
	Members []string
}

// ErrIncomplete is a listing that cannot be trusted to be whole.
var ErrIncomplete = errors.New("the listing of the identity provider is not complete")

// List reads the identity provider. A group is listed when its name at the
// identity provider, with ASCII letters lowered, matches include (C1).
// Any error aborts the listing.
func List(ctx context.Context, dir Directory, s *load.Sync) (*Listing, error) {
	users, err := dir.Users(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing the people: %w", err)
	}
	l := &Listing{Users: make(map[string]User, len(users)), Groups: map[string]ListedGroup{}}
	for _, u := range users {
		if u.ID == "" {
			return nil, fmt.Errorf("%w: a user without an id", ErrIncomplete)
		}
		if _, dup := l.Users[u.ID]; dup {
			return nil, fmt.Errorf("%w: the user %s is listed twice", ErrIncomplete, u.ID)
		}
		l.Users[u.ID] = u
	}
	groups, err := dir.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing the groups: %w", err)
	}
	for _, g := range groups {
		if g.ID == "" {
			return nil, fmt.Errorf("%w: a group without an id", ErrIncomplete)
		}
		g.Name = lowerASCII(g.Name)
		if !s.MatchInclude(g.Name) {
			continue
		}
		if _, dup := l.Groups[g.ID]; dup {
			return nil, fmt.Errorf("%w: the group %s is listed twice", ErrIncomplete, g.ID)
		}
		members, err := dir.Members(ctx, g.ID)
		if err != nil {
			return nil, fmt.Errorf("listing the members of %s: %w", g.Name, err)
		}
		l.Groups[g.ID] = ListedGroup{Group: g, Members: members}
	}
	return l, nil
}

// lowerASCII lowers the letters A-Z and nothing else. C1: "A group's name
// at the identity provider is compared and used with ASCII letters in lower
// case."
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
