// Package fakedir is an identity provider in memory, for the tests of the
// sync job. The HTTP fakes of each backend are in that backend's package.
package fakedir

import (
	"context"
	"slices"
	"sync"

	"bunkhouse.io/internal/dirsync/idp"
)

// Dir is a directory whose people and groups a test sets.
type Dir struct {
	mu      sync.Mutex
	users   []idp.User
	groups  []idp.Group
	members map[string][]string

	// Fail, when set, is returned by the next call of the method it
	// names: "Users", "Groups" or "Members".
	Fail map[string]error
}

// New returns an empty directory.
func New() *Dir { return &Dir{members: map[string][]string{}, Fail: map[string]error{}} }

// User adds or replaces a user.
func (d *Dir) User(u idp.User) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users = slices.DeleteFunc(d.users, func(x idp.User) bool { return x.ID == u.ID })
	d.users = append(d.users, u)
}

// Suspend marks a user suspended, or active again.
func (d *Dir) Suspend(id string, suspended bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.users {
		if d.users[i].ID == id {
			d.users[i].Suspended = suspended
		}
	}
}

// Delete removes a user and their memberships.
func (d *Dir) Delete(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users = slices.DeleteFunc(d.users, func(x idp.User) bool { return x.ID == id })
	for g, ms := range d.members {
		d.members[g] = slices.DeleteFunc(ms, func(m string) bool { return m == id })
	}
}

// Group adds or replaces a group, with its members.
func (d *Dir) Group(g idp.Group, members ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groups = slices.DeleteFunc(d.groups, func(x idp.Group) bool { return x.ID == g.ID })
	d.groups = append(d.groups, g)
	d.members[g.ID] = members
}

// DeleteGroup removes a group.
func (d *Dir) DeleteGroup(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groups = slices.DeleteFunc(d.groups, func(x idp.Group) bool { return x.ID == id })
	delete(d.members, id)
}

func (d *Dir) fail(method string) error {
	err := d.Fail[method]
	delete(d.Fail, method)
	return err
}

func (d *Dir) Users(context.Context) ([]idp.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.fail("Users"); err != nil {
		return nil, err
	}
	return slices.Clone(d.users), nil
}

func (d *Dir) Groups(context.Context) ([]idp.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.fail("Groups"); err != nil {
		return nil, err
	}
	return slices.Clone(d.groups), nil
}

func (d *Dir) Members(_ context.Context, id string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.fail("Members"); err != nil {
		return nil, err
	}
	return slices.Clone(d.members[id]), nil
}
