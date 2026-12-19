package edit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// ServiceAccountsFile is the file of service accounts.
const ServiceAccountsFile = "people/service-accounts.yaml"

// NewServiceAccount is a service account to add.
type NewServiceAccount struct {
	// Username is the account's name, under the rules for a username.
	Username string

	// Name is the display name, under the rule for a person's name.
	Name string

	// Keys are SSH key lines for people/keys/<username>.pub. There may be
	// none: the account then has no way in by SSH.
	Keys []string

	// Groups are the groups of groups.yaml the account is a member of: new
	// ones are made, and existing ones get the account as a member.
	Groups []string

	// SubIDs asks for a sub-ID block. C1: "A service account gets one only
	// when asked for at allocation."
	SubIDs bool
}

// AddServiceAccount adds a service account. C1,
// "people/service-accounts.yaml": "A service account is a normal account
// that people define by hand. Hosts treat it exactly like a person. It takes
// its UID from the same sequence as people, and subid_start is present only
// if a block was asked for."
//
// The entry is appended under service_accounts, which C1 makes the last key
// so that "the allocator appends new accounts"; a file still missing is
// written with schema: 1 and the entry, and one that writes
// service_accounts: {} fails with ErrPaste and the lines. The UID, and the
// block when asked for, are appended to retired-ids. Keys and groups are
// added as for a person (AddPerson). An identity provider does not stop it:
// service accounts are never the sync job's.
func AddServiceAccount(src source.Source, now time.Time, n NewServiceAccount) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if err := s.nameFree(n.Username); err != nil {
		return nil, err
	}
	if n.Name == "" {
		return nil, errors.New("a service account needs a display name")
	}
	if problem := load.DisplayNameProblem(n.Name); problem != "" {
		return nil, fmt.Errorf("the display name %s %s", load.Quote(n.Name), problem)
	}
	uid, block, err := NewAllocator(s.p).ServiceAccount(n.SubIDs)
	if err != nil {
		return nil, err
	}
	var entry strings.Builder
	fmt.Fprintf(&entry, "  %s:\n    uid: %d\n", n.Username, uid)
	if n.SubIDs {
		fmt.Fprintf(&entry, "    subid_start: %d\n", block)
	}
	fmt.Fprintf(&entry, "    name: %s\n    status: active\n", yamlQuote(n.Name))

	c := &Change{Files: map[string][]byte{}, Summary: "add the service account " + n.Username}
	data, exists, err := s.read(ServiceAccountsFile)
	if err != nil {
		return nil, err
	}
	switch {
	case !exists:
		c.Files[ServiceAccountsFile] = []byte("schema: 1\nservice_accounts:\n" + entry.String())
	case emptyMapping(data, "service_accounts"):
		return nil, fmt.Errorf("%w: %s writes service_accounts: {}, which a tool does not rewrite. Replace that line with these and run the command again:\nservice_accounts:\n%s", ErrPaste, ServiceAccountsFile, entry.String())
	default:
		c.Files[ServiceAccountsFile] = appendText(data, entry.String())
	}

	day := date(now)
	lines := []string{fmt.Sprintf("uid %d %s %s", uid, n.Username, day)}
	if n.SubIDs {
		lines = append(lines, fmt.Sprintf("subid %d %s %s", block, n.Username, day))
	}
	if err := s.addKeys(c, n.Username, n.Keys); err != nil {
		return nil, err
	}
	if len(n.Groups) > 0 {
		groupLines, err := s.addGroups(c, n.Username, n.Groups, now)
		if err != nil {
			return nil, err
		}
		lines = append(lines, groupLines...)
	}
	if err := s.retired(c, lines); err != nil {
		return nil, err
	}
	if n.SubIDs {
		c.Notes = append(c.Notes, fmt.Sprintf("%s has UID %d and the sub-ID block from %d.", n.Username, uid, block))
	} else {
		c.Notes = append(c.Notes, fmt.Sprintf("%s has UID %d and no sub-ID block: a service account gets one only when it is added, with --subids.", n.Username, uid))
	}
	if len(n.Keys) == 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("%s has no SSH key, so nothing logs in as it: bunkhouse service-account keys %s --key FILE gives it one.", n.Username, n.Username))
	}
	c.Notes = append(c.Notes, fmt.Sprintf("Nothing logs in as %s until a tag lets it: bunkhouse tag set TAG --add-login user:%s.", n.Username, n.Username))
	return c, nil
}

// yamlQuote writes a display name in double quotes, as C1 writes one:
// escaping only " and \.
func yamlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// SetServiceAccountStatus removes a service account (status removed) or
// restores one (status active). C1 lets a tool change the status value of
// one entry of people/service-accounts.yaml and no other byte of the file,
// so the value is replaced where it stands, in its own quoting, and the
// comments and layout around it stay as they were.
//
// Group lists and tags are left as they are, as for a person (SetStatus):
// a removed account is still an account, so its references resolve, and
// hosts lock it whatever its groups.
func SetServiceAccountStatus(src source.Source, now time.Time, username string, active bool) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	a := s.service(username)
	if a == nil {
		if s.person(username) {
			return nil, fmt.Errorf("%s is a person, not a service account: bunkhouse person remove and restore change a person", username)
		}
		return nil, fmt.Errorf("there is no service account %s in %s%s", load.Quote(username), ServiceAccountsFile, didYouMean(username, serviceNames(s.p)))
	}
	verb, status := "remove", "removed"
	if active {
		verb, status = "restore", "active"
	}
	if a.Active() == active {
		return nil, fmt.Errorf("%s is %s already: nothing to %s", username, a.Status.V, verb)
	}
	data, _, err := s.read(ServiceAccountsFile)
	if err != nil {
		return nil, err
	}
	edited, err := replaceScalar(data, a.Status.Pos, status)
	if err != nil {
		return nil, err
	}
	c := &Change{Files: map[string][]byte{ServiceAccountsFile: edited}, Summary: verb + " the service account " + username}
	if active {
		c.Notes = append(c.Notes, fmt.Sprintf("%s is active again with the next bundle: its keys, groups and logins are as they were.", username))
	} else {
		c.Notes = append(c.Notes, fmt.Sprintf("%s is locked on every host with the next bundle. Its entry, UID and files stay, and bunkhouse service-account restore %s brings it back.", username, username))
	}
	return c, nil
}

// replaceScalar replaces the scalar that starts at pos with value, written
// the way the old one was: in double quotes, in single quotes or plain.
// Every other byte of data stays as it was.
func replaceScalar(data []byte, pos load.Pos, value string) ([]byte, error) {
	lines := strings.SplitAfter(string(data), "\n")
	if pos.Line < 1 || pos.Line > len(lines) {
		return nil, fmt.Errorf("%s: no line %d", pos.File, pos.Line)
	}
	line := lines[pos.Line-1]
	// Column counts characters; start is its byte offset.
	start := 0
	for i := 1; i < pos.Column; i++ {
		if start >= len(line) {
			return nil, fmt.Errorf("%s: line %d has no column %d", pos.File, pos.Line, pos.Column)
		}
		_, size := utf8.DecodeRuneInString(line[start:])
		start += size
	}
	rest := line[start:]
	var end int
	switch {
	case strings.HasPrefix(rest, `"`), strings.HasPrefix(rest, `'`):
		q := rest[:1]
		i := strings.Index(rest[1:], q)
		if i < 0 {
			return nil, fmt.Errorf("%s:%d: the quoted value does not end on its line", pos.File, pos.Line)
		}
		end = i + 2
		value = q + value + q
	default:
		end = strings.IndexAny(rest, " \t\r\n#")
		if end < 0 {
			end = len(rest)
		}
	}
	if end == 0 {
		return nil, fmt.Errorf("%s:%d: no value at column %d", pos.File, pos.Line, pos.Column)
	}
	lines[pos.Line-1] = line[:start] + value + rest[end:]
	return []byte(strings.Join(lines, "")), nil
}

// SetServiceAccountKeys makes the keys of a service account the keys
// given: in people/keys/<username>.pub it takes out each key line whose
// key was not given, and appends the given keys the file lacks. Comment
// lines, blank lines and the lines of keys that stay are left as they
// were, comments after a key included. C1 lets bunkhouse service-account
// keys make this change, and no other to the file. It returns nil when the
// file holds the keys given already.
func SetServiceAccountKeys(src source.Source, now time.Time, username string, keys []string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if s.service(username) == nil {
		if s.person(username) {
			return nil, fmt.Errorf("%s is a person, not a service account: a person's keys are added with bunkhouse person add, or come from GitHub with bunkhouse person keys", username)
		}
		return nil, fmt.Errorf("there is no service account %s in %s%s", load.Quote(username), ServiceAccountsFile, didYouMean(username, serviceNames(s.p)))
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("give %s at least one key: bunkhouse service-account remove %s locks it instead", username, username)
	}
	want := map[string]bool{}
	for _, line := range keys {
		line = strings.TrimSpace(line)
		k, problem := load.ParseKeyLine(line)
		if problem != "" {
			return nil, fmt.Errorf("the key %s: %s", load.Quote(line), problem)
		}
		want[k.String()] = true
	}
	path := KeysFile(username)
	data, _, err := s.read(path)
	if err != nil {
		return nil, err
	}
	var kept strings.Builder
	dropped := 0
	for _, line := range strings.SplitAfter(string(data), "\n") {
		text := strings.TrimSpace(line)
		if k, problem := load.ParseKeyLine(text); problem == "" && !strings.HasPrefix(text, "#") && !want[k.String()] {
			dropped++
			continue
		}
		kept.WriteString(line)
	}
	c := &Change{Files: map[string][]byte{}, Summary: "set the keys of the service account " + username}
	if dropped > 0 {
		c.Files[path] = []byte(kept.String())
	}
	if err := s.addKeys(c, username, keys); err != nil {
		return nil, err
	}
	if len(c.Files) == 0 {
		return nil, nil
	}
	c.Notes = append(c.Notes, fmt.Sprintf("%s has %d key(s) now, with the next bundle; %d taken out.", username, len(want), dropped))
	return c, nil
}

// AccountUses says where user:NAME is named, as GroupUses does for a
// group: the groups that list it, and the login, sudo, local_groups and
// standing_admins of each tag. Membership through another group is not
// followed.
func AccountUses(p *load.Policy, name string) []string {
	var out []string
	is := func(r load.Ref) bool { return r.Prefix == "user" && r.Name == name }
	for _, g := range p.Groups {
		if slices.ContainsFunc(g.Members, is) {
			out = append(out, "a member of the group "+g.Name)
		}
	}
	for _, t := range p.Tags {
		var keys []string
		if slices.ContainsFunc(t.Login, is) {
			keys = append(keys, "login")
		}
		if slices.ContainsFunc(t.Sudo, is) {
			keys = append(keys, "sudo")
		}
		for _, lg := range t.LocalGroups {
			if slices.ContainsFunc(lg.Members, is) {
				keys = append(keys, "local_groups."+lg.Name)
			}
		}
		if slices.ContainsFunc(t.StandingAdmins, is) {
			keys = append(keys, "standing_admins")
		}
		if len(keys) > 0 {
			out = append(out, fmt.Sprintf("%s of tag:%s", strings.Join(keys, ", "), t.Name))
		}
	}
	return out
}

// serviceNames are the names of the service accounts.
func serviceNames(p *load.Policy) []string {
	var out []string
	for _, a := range p.ServiceAccounts {
		out = append(out, a.Username)
	}
	return out
}
