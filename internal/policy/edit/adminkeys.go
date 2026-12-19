package edit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// AdminKeysFile is the file of a person's admin account: its SSH keys. C1,
// "people/admin-keys/": "The file's existence registers the admin account
// <username>-admin."
func AdminKeysFile(username string) string { return "people/admin-keys/" + username + ".pub" }

// ErrNothing is a change that would change nothing.
var ErrNothing = errors.New("nothing to change")

// SetAdminKeys gives the person username an admin account with the key
// lines given, or adds them to the account the person has. C1,
// "people/admin-keys/": "<username> must be a person in people/people.yaml,
// not a service account." A new file is written whole; a file that exists
// gets the keys it lacks appended, and nothing else of it changes (C1,
// "Who writes each file"). Each key is read as the loader reads a key line:
// an allowed type, no options field, at most 1,024 characters. The lines
// are written with LF endings, whatever the lines given ended with.
//
// It fails with ErrNothing when the file holds every key already.
func SetAdminKeys(src source.Source, now time.Time, username string, keys []string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if err := s.adminOwner(username); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no key given: an admin account has 1 to 8 keys")
	}
	path := AdminKeysFile(username)
	data, exists, err := s.read(path)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if k, problem := load.ParseKeyLine(strings.TrimSpace(line)); problem == "" {
			have[k.String()] = true
		}
	}
	var add []string
	for _, line := range keys {
		line = strings.TrimSpace(line)
		k, problem := load.ParseKeyLine(line)
		if problem != "" {
			return nil, fmt.Errorf("the key %s: %s", load.Quote(line), problem)
		}
		if have[k.String()] {
			continue
		}
		have[k.String()] = true
		add = append(add, line)
	}
	if len(add) == 0 {
		return nil, fmt.Errorf("%w: %s holds every key given already", ErrNothing, path)
	}
	c := &Change{Files: map[string][]byte{path: appendText(data, strings.Join(add, "\n")+"\n")}}
	if exists {
		c.Summary = fmt.Sprintf("add %d %s to %s-admin", len(add), plural(len(add), "key", "keys"), username)
	} else {
		c.Summary = fmt.Sprintf("give %s an admin account, %s-admin", username, username)
	}
	if p := s.personEntry(username); p != nil && !p.Active() {
		c.Notes = append(c.Notes, fmt.Sprintf("%s is removed in people/people.yaml, so %s-admin stays suspended until they are restored: an admin account works only while its owner is active (C1, \"Ownership\").", username, username))
	}
	return c, nil
}

// RemoveAdminKeys takes the admin account of username away, as C1,
// "Suspended and revoked", has it: "admins sign a snapshot that no longer
// has the admin account, because its key file was deleted and its standing
// entries were removed". It deletes people/admin-keys/<username>.pub, takes
// user:<username> out of the standing_admins of every tag that lists it,
// changing that list in place as bunkhouse tag set does, and deletes the
// files of people/admin-dotfiles/<username>/, which may exist only for a
// person with an admin account (check 12).
func RemoveAdminKeys(src source.Source, now time.Time, username string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	path := AdminKeysFile(username)
	if !slices.Contains(s.p.AdminKeyFiles, username) {
		return nil, fmt.Errorf("%w: %s has no admin account, since there is no %s", ErrNothing, username, path)
	}
	c := &Change{Files: map[string][]byte{}, Removed: []string{path}}
	var did []string
	for _, t := range s.p.Tags {
		if !slices.ContainsFunc(t.StandingAdmins, func(r load.Ref) bool { return r.Name == username }) {
			continue
		}
		tc, err := ChangeTag(src, now, t.Name, TagChange{RemoveStandingAdmins: []string{"user:" + username}})
		if err != nil {
			return nil, fmt.Errorf("taking user:%s out of the standing admins of tag:%s: %w", username, t.Name, err)
		}
		for p, data := range tc.Files {
			c.Files[p] = data
		}
		did = append(did, "tag:"+t.Name)
	}
	for _, f := range s.p.AdminDotfiles[username] {
		c.Removed = append(c.Removed, "people/admin-dotfiles/"+username+"/"+f.Path)
	}
	slices.Sort(c.Removed)
	c.Summary = fmt.Sprintf("take %s-admin away", username)
	if len(did) > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("Took user:%s out of the standing admins of %s.", username, strings.Join(did, ", ")))
	}
	if n := len(c.Removed) - 1; n > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("Deleted %d admin %s of %s-admin in people/admin-dotfiles/%s/.", n, plural(n, "dotfile", "dotfiles"), username, username))
	}
	return c, nil
}

// adminOwner fails unless username is a person, who may own an admin
// account.
func (s *state) adminOwner(username string) error {
	if s.person(username) {
		return nil
	}
	if s.service(username) != nil {
		return fmt.Errorf("%s is a service account, and an admin account belongs to a person (C1, \"people/admin-keys/\")", username)
	}
	return fmt.Errorf("%s is not a person in %s: add them first, with bunkhouse person add", username, PeopleFile)
}

// personEntry is the person username of people/people.yaml, or nil.
func (s *state) personEntry(username string) *load.Person {
	i := slices.IndexFunc(s.p.People, func(p load.Person) bool { return p.Username == username })
	if i < 0 {
		return nil
	}
	return &s.p.People[i]
}

// plural is one or many, by n.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
