// Package idp is what the sync job needs from an identity provider: the
// small interface every backend carries out, and the credentials it reads
// with. Each backend is a package of its own (internal/dirsync/google,
// internal/dirsync/microsoft) and maps its service onto these types by the
// table under "sync.yaml" in C1. The core of the sync job
// (internal/dirsync) knows no service.
//
// It uses the standard library only: no vendor SDK.
package idp

import (
	"context"
	"errors"
)

// Directory is an identity provider, as the sync job reads it. Every
// method returns everything, every page fetched, or an error: C1, "It acts
// only on a complete listing. Any API error, and any page it could not
// fetch, aborts the run with no change."
type Directory interface {
	// Users are the people of the directory: Google's users of the
	// domain, Entra's users that are not guests.
	Users(ctx context.Context) ([]User, error)

	// Groups are every group of the directory.
	Groups(ctx context.Context) ([]Group, error)

	// Members are the IDs of the users who are direct members of the
	// group. C1: "Direct members only. A group that is a member of a
	// mirrored group adds no one."
	Members(ctx context.Context, groupID string) ([]string, error)
}

// User is one person at the identity provider.
type User struct {
	// ID is the provider's own ID, which becomes idp_id.
	ID string

	// Email, Name, GivenName and FamilyName are as the C1 table maps them.
	// A name the provider does not have is "".
	Email, Name, GivenName, FamilyName string

	// Suspended is Google's suspended or archived, or Entra's
	// accountEnabled false.
	Suspended bool
}

// Group is one group at the identity provider.
type Group struct {
	ID string

	// Name is the group's name at the identity provider: the local part of
	// Google's email, or Entra's mailNickname when it has mail and its
	// displayName otherwise, as the provider has it. The sync job lowers
	// its ASCII letters.
	Name string

	// Email is the group's address, or "" when it has none.
	Email string
}

// Credential gives the access token a backend sends with each request.
// Every credential asks only for read-only access (C1, "Read-only").
type Credential interface {
	Token(ctx context.Context) (string, error)
}

// ErrThrottled is a request the provider throttled more times than the
// backend retries.
var ErrThrottled = errors.New("the identity provider kept throttling the requests")
