package edit

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/yamlprofile"
)

// NewTag is a tag to add: the keys of its file, machines/<name>.yaml. The
// references are as a person types them, user:NAME or group:NAME.
type NewTag struct {
	Name string

	// Kind is protected or delegated; it never changes (C1, "Machine
	// tags").
	Kind string

	AdminOnly                   bool
	Login, Sudo, StandingAdmins []string
	AllowedLocalGroups          []string
	LocalGroups                 []LocalGrant
}

// LocalGrant is one member of a local group on a tag's machines: NAME=REF
// on the command line, an item of local_groups.NAME in the file.
type LocalGrant struct {
	Group, Member string
}

// ParseLocalGrant reads NAME=REF.
func ParseLocalGrant(s string) (LocalGrant, error) {
	group, member, ok := strings.Cut(s, "=")
	if !ok || group == "" || member == "" {
		return LocalGrant{}, fmt.Errorf("%s is not NAME=REF, a local group and who joins it, such as docker=group:engineering", load.Quote(s))
	}
	return LocalGrant{Group: group, Member: member}, nil
}

// The keys of a tag file that this file writes, in the order it writes
// them; shared_folders is folder.go's, and addons is left to people.
const (
	keyLogin   = "login"
	keySudo    = "sudo"
	keyAdmins  = "standing_admins"
	keyAllowed = "allowed_local_groups"
	keyLocal   = "local_groups"
	keyLimits  = "user_limits"
)

// AddTag writes the file of a new tag, machines/<name>.yaml. The kind is
// signed, so a new tag file is signed in the same change: the caller has
// bunkhouse sign sign it, which also appends its retired-ids line. A name
// whose file was deleted comes back only with the kind its retired-ids line
// gives (C1, "retired-ids").
func AddTag(src source.Source, now time.Time, n NewTag) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if err := names.TagHostSecret(n.Name); err != nil {
		return nil, err
	}
	if n.Name == "enrolled" {
		return nil, errors.New("the tag name enrolled is reserved: machines/enrolled.yaml is the list of machines")
	}
	if s.tag(n.Name) != nil || s.p.Has(TagFile(n.Name)) {
		return nil, fmt.Errorf("the tag %s has its file %s already: bunkhouse tag set changes it", n.Name, TagFile(n.Name))
	}
	if n.Kind != "protected" && n.Kind != "delegated" {
		return nil, errors.New("give the kind, --delegated or --protected: it never changes")
	}
	for _, l := range s.p.RetiredIDs {
		if l.Kind == "tag" && l.Value == n.Name && l.Name != n.Kind {
			return nil, fmt.Errorf("the tag %s was %s before (retired-ids, %s), and a tag name comes back only with its kind: choose another name", n.Name, l.Name, l.Date.Format("2006-01-02"))
		}
	}
	r := rules{s: s, tag: n.Name, kind: n.Kind, adminOnly: n.AdminOnly}
	if n.AdminOnly && n.Kind != "protected" {
		return nil, r.wrongKind("--admin-only", "admin_only")
	}
	login, err := r.refs("--login", keyLogin, n.Login)
	if err != nil {
		return nil, err
	}
	sudo, err := r.refs("--sudo", keySudo, n.Sudo)
	if err != nil {
		return nil, err
	}
	admins, err := r.standingAdmins(n.StandingAdmins)
	if err != nil {
		return nil, err
	}
	allowed, err := r.allowed(n.AllowedLocalGroups)
	if err != nil {
		return nil, err
	}
	local := map[string][]string{}
	for _, g := range n.LocalGroups {
		m, err := r.localGrant(g, allowed)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(local[g.Group], m) {
			local[g.Group] = append(local[g.Group], m)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "schema: 1\nkind: %s\n", n.Kind)
	if n.AdminOnly {
		b.WriteString("admin_only: true\n")
	}
	for _, k := range []struct {
		key   string
		items []string
	}{{keyLogin, login}, {keySudo, sudo}, {keyAdmins, admins}, {keyAllowed, allowed}} {
		if len(k.items) > 0 {
			fmt.Fprintf(&b, "%s: [%s]\n", k.key, strings.Join(k.items, ", "))
		}
	}
	if len(local) > 0 {
		b.WriteString("local_groups:\n")
		for _, g := range slices.Sorted(mapKeysOf(local)) {
			slices.Sort(local[g])
			fmt.Fprintf(&b, "  %s: [%s]\n", g, strings.Join(local[g], ", "))
		}
	}
	c := &Change{Files: map[string][]byte{TagFile(n.Name): []byte(b.String())}, Summary: fmt.Sprintf("add the %s tag %s", n.Kind, n.Name)}
	c.Notes = append(c.Notes, fmt.Sprintf("tag:%s is %s for good: a machine keeps its kind for life, and the name keeps it too.", n.Name, n.Kind))
	return c, nil
}

// TagAddHint is the command that makes the tag name, for a message that
// finds it missing: the CLI first, and the file by hand second.
func TagAddHint(name string) string {
	return "bunkhouse tag add " + name + " --delegated|--protected --login REF ..."
}

// TagChange is what bunkhouse tag set changes in a tag's file. Kind, when
// given, must be the tag's own: a kind never changes.
type TagChange struct {
	Kind                                    string
	AddLogin, RemoveLogin                   []string
	AddSudo, RemoveSudo                     []string
	AddStandingAdmins, RemoveStandingAdmins []string
	Allow, Disallow                         []string
	AddLocal, RemoveLocal                   []LocalGrant

	// UserMemory, UserCPUs and UserTasks set one limit of user_limits
	// each, as a person types it: a size such as 64G, a number of CPUs
	// such as 16 or 0.5, and a number of tasks. "" leaves the limit as it
	// is. NoUserLimits takes user_limits out, and goes with none of them.
	UserMemory, UserCPUs, UserTasks string
	NoUserLimits                    bool
}

// Signed reports whether the change touches a key that is signed on every
// tag it is allowed on: standing_admins or allowed_local_groups (C1, "What
// needs an admin signature"). login, sudo, local_groups and user_limits are
// unsigned.
func (t TagChange) Signed() bool {
	return len(t.AddStandingAdmins)+len(t.RemoveStandingAdmins)+len(t.Allow)+len(t.Disallow) > 0
}

// empty reports whether the change changes nothing.
func (t TagChange) empty() bool {
	return !t.Signed() && len(t.AddLogin)+len(t.RemoveLogin)+len(t.AddSudo)+len(t.RemoveSudo)+len(t.AddLocal)+len(t.RemoveLocal) == 0 &&
		t.UserMemory == "" && t.UserCPUs == "" && t.UserTasks == "" && !t.NoUserLimits
}

// ErrKind is a change of a tag's kind, which never changes.
var ErrKind = errors.New("a tag's kind never changes")

// ChangeTag changes the file of the tag name in place. C1, "People own it":
// in machines/<tag>.yaml a tool "may add an item to, or take one out of, a
// list written on one line, add a line NAME: [REF] under local_groups, take
// out a line of local_groups whose list it empties, and the local_groups
// line when no entry is left, and add a key that the file lacks at its
// end". Every other byte of the file stays as it was, comments and order
// included. A list in another shape is left to people: the change is
// refused with what to change by hand.
func ChangeTag(src source.Source, now time.Time, name string, t TagChange) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag, err := s.existingTag(name)
	if err != nil {
		return nil, err
	}
	if t.Kind != "" && t.Kind != tag.Kind {
		return nil, fmt.Errorf("%w: tag:%s is %s. A machine keeps its kind for life (C1, \"Machine tags\"). For machines of the other kind, add a new tag with bunkhouse tag add NAME --%s, and enroll each machine again under it: take it out with bunkhouse machine remove, reinstall it, and add it with the new tag%s",
			ErrKind, name, tag.Kind, t.Kind, rotateNote(tag.Kind))
	}
	if t.empty() {
		return nil, errors.New("nothing to change: give what to add or take out, such as --add-login group:engineering")
	}
	data, _, err := s.read(TagFile(name))
	if err != nil {
		return nil, err
	}
	f := &tagFile{path: TagFile(name), lines: strings.SplitAfter(string(data), "\n")}
	r := rules{s: s, tag: name, kind: tag.Kind, adminOnly: tag.AdminOnly}

	allowed := map[string]bool{}
	for _, g := range tag.AllowedLocalGroups {
		allowed[g.V] = true
	}
	var did []string
	for _, op := range []struct {
		option, key string
		add, remove []string
		resolve     func([]string) ([]string, error)
	}{
		{"--login", keyLogin, t.AddLogin, t.RemoveLogin, func(v []string) ([]string, error) { return r.refs("--login", keyLogin, v) }},
		{"--sudo", keySudo, t.AddSudo, t.RemoveSudo, func(v []string) ([]string, error) { return r.refs("--sudo", keySudo, v) }},
		{"--standing-admin", keyAdmins, t.AddStandingAdmins, t.RemoveStandingAdmins, r.standingAdmins},
		{"--allow-local-group", keyAllowed, t.Allow, t.Disallow, r.allowed},
	} {
		if len(op.add)+len(op.remove) == 0 {
			continue
		}
		if err := r.allowedKey(op.option, op.key); err != nil {
			return nil, err
		}
		remove, err := r.typed(op.key, op.remove)
		if err != nil {
			return nil, err
		}
		for _, item := range remove {
			if err := f.listRemove(op.key, item); err != nil {
				return nil, err
			}
			if op.key == keyAllowed {
				allowed[item] = false
			}
			did = append(did, fmt.Sprintf("take %s out of %s", item, op.key))
		}
		add, err := op.resolve(op.add)
		if err != nil {
			return nil, err
		}
		for _, item := range add {
			if err := f.listAdd(op.key, item); err != nil {
				return nil, err
			}
			if op.key == keyAllowed {
				allowed[item] = true
			}
			did = append(did, fmt.Sprintf("add %s to %s", item, op.key))
		}
	}
	if len(t.AddLocal)+len(t.RemoveLocal) > 0 {
		if err := r.allowedKey("--add-local-group", keyLocal); err != nil {
			return nil, err
		}
	}
	for _, g := range t.RemoveLocal {
		ref, err := s.memberRef(g.Member)
		if err != nil {
			return nil, err
		}
		if err := f.localRemove(g.Group, ref.String()); err != nil {
			return nil, err
		}
		did = append(did, fmt.Sprintf("take %s out of the local group %s", ref, g.Group))
	}
	var allowedNow []string
	for g, ok := range allowed {
		if ok {
			allowedNow = append(allowedNow, g)
		}
	}
	for _, g := range t.AddLocal {
		m, err := r.localGrant(g, allowedNow)
		if err != nil {
			return nil, err
		}
		if err := f.localAdd(g.Group, m); err != nil {
			return nil, err
		}
		did = append(did, fmt.Sprintf("add %s to the local group %s", m, g.Group))
	}
	limits, err := r.userLimits(t)
	if err != nil {
		return nil, err
	}
	if t.NoUserLimits {
		if err := f.limitsRemove(); err != nil {
			return nil, err
		}
		did = append(did, "take out user_limits")
	}
	for _, l := range limits {
		if err := f.limitSet(l.key, l.value); err != nil {
			return nil, err
		}
		did = append(did, fmt.Sprintf("set user_limits %s to %s", l.key, l.value))
	}
	if tag.Kind == "protected" {
		for _, lg := range f.localGroups() {
			if !allowed[lg] {
				return nil, fmt.Errorf("local_groups of tag:%s still gives %s, which would no longer be allowed: on a protected tag every local group is one that admins signed as allowed. Take its members out first with --remove-local-group %s=REF", name, lg, lg)
			}
		}
	}
	c := &Change{Files: map[string][]byte{TagFile(name): []byte(strings.Join(f.lines, ""))}, Summary: fmt.Sprintf("change the tag %s: %s", name, strings.Join(did, ", "))}
	return c, nil
}

// RemoveTag deletes the file of the tag name, when no machine carries the
// tag and nothing names it: no secret, no ticket. Its kind leaves the
// signed snapshot, so the caller has bunkhouse sign sign the change. The
// name keeps its retired-ids line, and comes back only with that kind.
func RemoveTag(src source.Source, now time.Time, name string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag, err := s.existingTag(name)
	if err != nil {
		return nil, err
	}
	var uses []string
	if m := TagMachines(s.p, name); len(m) > 0 {
		uses = append(uses, "the machines "+strings.Join(m, ", ")+" carry it: take them out with bunkhouse machine remove")
	}
	if sec := TagSecrets(s.p, name); len(sec) > 0 {
		uses = append(uses, "secrets/access.yaml sends "+strings.Join(sec, ", ")+" to it, and an entry stays for good, removed or not")
	}
	if tk := TagTickets(s.p, name); len(tk) > 0 {
		uses = append(uses, "the tickets "+strings.Join(tk, ", ")+" in approvals/ name it")
	}
	if len(uses) > 0 {
		return nil, fmt.Errorf("tag:%s is still in use, so it stays: %s", name, strings.Join(uses, "; "))
	}
	c := &Change{Files: map[string][]byte{}, Removed: []string{TagFile(name)}, Summary: "remove the tag " + name}
	c.Notes = append(c.Notes, fmt.Sprintf("The name %s keeps its line in retired-ids: it comes back only as a %s tag.", name, tag.Kind))
	return c, nil
}

// TagMachines are the machines of machines/enrolled.yaml that carry the
// tag name, sorted.
func TagMachines(p *load.Policy, name string) []string {
	var out []string
	for _, h := range p.Hosts {
		if slices.ContainsFunc(h.Tags, func(r load.Ref) bool { return r.Name == name }) {
			out = append(out, h.Name)
		}
	}
	slices.Sort(out)
	return out
}

// TagSecrets are the secrets of secrets/access.yaml that go to the tag
// name, removed ones included, sorted.
func TagSecrets(p *load.Policy, name string) []string {
	var out []string
	if p.SecretAccess == nil {
		return nil
	}
	for _, e := range p.SecretAccess.Secrets {
		if slices.ContainsFunc(e.Machines, func(r load.Ref) bool { return r.Name == name }) {
			out = append(out, e.Name)
		}
	}
	slices.Sort(out)
	return out
}

// TagTickets are the approval tickets in approvals/ for the tag name.
func TagTickets(p *load.Policy, name string) []string {
	var out []string
	for _, t := range p.Tickets {
		if t.Ticket != nil && t.Ticket.Target.Tag == name {
			out = append(out, t.ID)
		}
	}
	return out
}

// tag is the tag name, or nil.
func (s *state) tag(name string) *load.Tag {
	for i, t := range s.p.Tags {
		if t.Name == name {
			return &s.p.Tags[i]
		}
	}
	return nil
}

// existingTag is the tag name, which must have its file.
func (s *state) existingTag(name string) (*load.Tag, error) {
	if t := s.tag(name); t != nil {
		return t, nil
	}
	var known []string
	for _, t := range s.p.Tags {
		known = append(known, t.Name)
	}
	return nil, fmt.Errorf("there is no tag %s: no file %s%s", load.Quote(name), TagFile(name), didYouMean(name, known))
}

// rotateNote is what C1 adds for a machine that leaves a protected tag for
// a delegated one.
func rotateNote(from string) string {
	if from == "protected" {
		return ". Rotate every secret those machines could decrypt as well: their old age key opens every earlier version of those secrets"
	}
	return ""
}

// rules are the rules of "machines/<tag>.yaml" for one tag, checked on
// what a person typed so that each refusal names the option.
type rules struct {
	s         *state
	tag, kind string
	adminOnly bool
}

// onKind are the keys allowed on one kind of tag only.
var onKind = map[string]string{
	keySudo:      "delegated",
	keyAdmins:    "protected",
	keyAllowed:   "protected",
	"admin_only": "protected",
}

// allowedKey refuses a key on the wrong kind of tag, and a key that an
// admin_only tag leaves empty.
func (r rules) allowedKey(option, key string) error {
	if k, ok := onKind[key]; ok && k != r.kind {
		return r.wrongKind(option, key)
	}
	if r.adminOnly && (key == keyLogin || key == keyAllowed || key == keyLocal) {
		return fmt.Errorf("%s: tag:%s is admin_only, and with admin_only: true, login, allowed_local_groups, local_groups and shared_folders are absent or empty", option, r.tag)
	}
	return nil
}

// wrongKind is C1's refusal of a key on the wrong kind of tag.
func (r rules) wrongKind(option, key string) error {
	return fmt.Errorf("%s: tag:%s is %s, and %s is allowed only on a %s tag: a key on the wrong kind of tag is an error, not ignored", option, r.tag, r.kind, key, onKind[key])
}

// refs checks the key on this tag and resolves the references for it,
// sorted, each once.
func (r rules) refs(option, key string, given []string) ([]string, error) {
	if len(given) == 0 {
		return nil, nil
	}
	if err := r.allowedKey(option, key); err != nil {
		return nil, err
	}
	return r.s.members(given)
}

// standingAdmins resolves standing admins: people, each with a file in
// people/admin-keys/.
func (r rules) standingAdmins(given []string) ([]string, error) {
	if len(given) == 0 {
		return nil, nil
	}
	if err := r.allowedKey("--standing-admin", keyAdmins); err != nil {
		return nil, err
	}
	refs, err := r.s.members(given)
	if err != nil {
		return nil, err
	}
	for _, ref := range refs {
		name, ok := strings.CutPrefix(ref, "user:")
		if !ok {
			return nil, fmt.Errorf("--standing-admin %s: a standing admin is a person, user:NAME", ref)
		}
		if r.s.service(name) != nil {
			return nil, fmt.Errorf("--standing-admin %s: %s is a service account, and a standing admin is a person with an admin account", ref, name)
		}
		if !slices.Contains(r.s.p.AdminKeyFiles, name) {
			return nil, fmt.Errorf("--standing-admin %s: a standing admin is a person with an admin account, and there is no file people/admin-keys/%s.pub", ref, name)
		}
	}
	return refs, nil
}

// allowed checks local group names for allowed_local_groups, and returns
// them sorted, each once.
func (r rules) allowed(given []string) ([]string, error) {
	if len(given) == 0 {
		return nil, nil
	}
	if err := r.allowedKey("--allow-local-group", keyAllowed); err != nil {
		return nil, err
	}
	var out []string
	for _, g := range given {
		if err := names.LocalGroup(g); err != nil {
			return nil, fmt.Errorf("--allow-local-group %s: %v", load.Quote(g), err)
		}
		if names.RefusedLocalGroup(g) {
			return nil, fmt.Errorf("--allow-local-group %s: %s is a refused local group: it gives root, or close to it, and may not be allowed on a protected tag", g, g)
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out, nil
}

// localGrant checks NAME=REF for local_groups, where allowed are the local
// groups the tag allows when it is protected, and returns the reference.
func (r rules) localGrant(g LocalGrant, allowed []string) (string, error) {
	if err := r.allowedKey("--local-group", keyLocal); err != nil {
		return "", err
	}
	if err := names.LocalGroup(g.Group); err != nil {
		return "", fmt.Errorf("--local-group %s: %v", load.Quote(g.Group), err)
	}
	if r.s.group(g.Group) != nil || r.s.account(g.Group) {
		return "", fmt.Errorf("--local-group %s: %s is the name of a managed group, a person or a service account, and a local group name in local_groups is not", g.Group, g.Group)
	}
	if r.kind == "protected" && !slices.Contains(allowed, g.Group) {
		return "", fmt.Errorf("--local-group %s: tag:%s is protected, and %s is not in its allowed_local_groups: on a protected tag every local group is one that admins signed as allowed. Allow it with --allow-local-group %s, which is signed", g.Group, r.tag, g.Group, g.Group)
	}
	ref, err := r.s.memberRef(g.Member)
	if err != nil {
		return "", err
	}
	return ref.String(), nil
}

// limit is one value of user_limits as the file writes it.
type limit struct{ key, value string }

// userLimits checks the limits of t against C1's rules for user_limits and
// returns them as the file writes them: memory in the largest unit that
// holds it, cpus as an integer or a decimal in quotes, tasks as an integer.
func (r rules) userLimits(t TagChange) ([]limit, error) {
	given := t.UserMemory != "" || t.UserCPUs != "" || t.UserTasks != ""
	switch {
	case !given && !t.NoUserLimits:
		return nil, nil
	case given && t.NoUserLimits:
		return nil, errors.New("--no-user-limits takes user_limits out, and goes with no --user-memory, --user-cpus or --user-tasks")
	case r.adminOnly:
		return nil, fmt.Errorf("tag:%s is admin_only: its machines serve no everyday account to limit, and with admin_only: true, user_limits is absent", r.tag)
	}
	var out []limit
	if s := t.UserMemory; s != "" {
		v, err := yamlprofile.Size(&yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.Unquoted, Text: s, Line: 1, Column: 1})
		if err == nil {
			err = names.UserMemory(v)
		}
		if err != nil {
			return nil, fmt.Errorf("--user-memory %s: %s", load.Quote(s), limitReason(err, "a whole number and K, M, G or T, from 256M to 1024T, such as 64G"))
		}
		out = append(out, limit{"memory", names.FormatSize(v)})
	}
	if s := t.UserCPUs; s != "" {
		v, err := yamlprofile.Decimal(&yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.DoubleQuoted, Text: s, Line: 1, Column: 1})
		if err == nil {
			err = names.UserCPU(v)
		}
		if err != nil {
			return nil, fmt.Errorf("--user-cpus %s: %s", load.Quote(s), limitReason(err, "a number of CPUs from 0.01 to 4096, with at most two digits after the point, such as 16 or 0.5"))
		}
		value := names.FormatCPUs(v)
		if v%100 != 0 {
			// A policy file holds no floats: a fraction is a decimal in
			// quotes (C1, "YAML profile").
			value = `"` + value + `"`
		}
		out = append(out, limit{"cpus", value})
	}
	if s := t.UserTasks; s != "" {
		v, err := yamlprofile.Integer(&yamlprofile.Node{Kind: yamlprofile.Scalar, Style: yamlprofile.Unquoted, Text: s, Line: 1, Column: 1})
		if err == nil {
			err = names.UserTasks(v)
		}
		if err != nil {
			return nil, fmt.Errorf("--user-tasks %s: %s", load.Quote(s), limitReason(err, "a whole number of tasks from 64 to 4194304, such as 4096"))
		}
		out = append(out, limit{"tasks", strconv.FormatInt(v, 10)})
	}
	return out, nil
}

// limitReason is the bound a value broke, or what the value should look
// like when it did not parse.
func limitReason(err error, form string) string {
	var ye *yamlprofile.Error
	if errors.As(err, &ye) {
		return "it is " + form
	}
	return err.Error()
}

// typed resolves what a person typed to take out of key: references for
// the lists of references, names for allowed_local_groups.
func (r rules) typed(key string, given []string) ([]string, error) {
	if key == keyAllowed {
		return given, nil
	}
	var out []string
	for _, g := range given {
		ref, err := r.s.memberRef(g)
		if err != nil {
			return nil, err
		}
		out = append(out, ref.String())
	}
	return out, nil
}

// tagFile is a tag file's lines, each with its line ending, being changed.
type tagFile struct {
	path  string
	lines []string
}

// byHand is the refusal of a list a tool does not change.
func (f *tagFile) byHand(what string) error {
	return fmt.Errorf("%s writes %s in a form the tool does not change, only a list on one line such as [user:a, group:b] is: change it there by hand", f.path, what)
}

// top is the index of the top-level line of key, or -1.
func (f *tagFile) top(key string) int {
	return slices.IndexFunc(f.lines, func(l string) bool { return topKey(l) == key })
}

// appendLines adds text at the end of the file.
func (f *tagFile) appendLines(text string) {
	if n := len(f.lines); n > 0 && f.lines[n-1] == "" {
		f.lines = f.lines[:n-1]
	}
	if n := len(f.lines); n > 0 && !strings.HasSuffix(f.lines[n-1], "\n") {
		f.lines[n-1] += "\n"
	}
	f.lines = append(f.lines, strings.SplitAfter(text, "\n")...)
}

// editLine applies fn to the body of line i, without its line ending.
func (f *tagFile) editLine(i int, fn func(body string) (string, bool)) bool {
	line := f.lines[i]
	body := strings.TrimRight(line, "\r\n")
	edited, ok := fn(body)
	if ok {
		f.lines[i] = edited + line[len(body):]
	}
	return ok
}

// listAdd adds item to the top-level list key, or adds the key at the end.
func (f *tagFile) listAdd(key, item string) error {
	i := f.top(key)
	if i < 0 {
		f.appendLines(fmt.Sprintf("%s: [%s]\n", key, item))
		return nil
	}
	already := false
	if !f.editLine(i, func(body string) (string, bool) {
		out, ok := flowAdd(body, valueStart(body, len(key)+1), item)
		already = ok && out == body
		return out, ok
	}) {
		return f.byHand(key)
	}
	if already {
		return fmt.Errorf("%s is in %s of %s already", item, key, f.path)
	}
	return nil
}

// listRemove takes item out of the top-level list key.
func (f *tagFile) listRemove(key, item string) error {
	i := f.top(key)
	found := false
	if i >= 0 && !f.editLine(i, func(body string) (string, bool) {
		out, has, ok := flowRemove(body, valueStart(body, len(key)+1), item)
		found = has
		return out, ok
	}) {
		return f.byHand(key)
	}
	if !found {
		return fmt.Errorf("%s is not in %s of %s", item, key, f.path)
	}
	return nil
}

// localBlock is the span of local_groups: its key line, and the index after
// its last entry line. ok is false when the file has no local_groups.
func (f *tagFile) localBlock() (key, end int, ok bool) {
	key = f.top(keyLocal)
	if key < 0 {
		return 0, 0, false
	}
	end = key + 1
	for i := key + 1; i < len(f.lines); i++ {
		content := strings.TrimSpace(f.lines[i])
		if content == "" || strings.HasPrefix(content, "#") {
			continue
		}
		if !strings.HasPrefix(f.lines[i], " ") {
			break
		}
		end = i + 1
	}
	return key, end, true
}

// localEntry is the index of the line "  group: ..." in local_groups, and
// where its key starts, or -1.
func (f *tagFile) localEntry(group string) (int, int) {
	key, end, ok := f.localBlock()
	if !ok {
		return -1, 0
	}
	for i := key + 1; i < end; i++ {
		body := strings.TrimRight(f.lines[i], "\r\n")
		trimmed := strings.TrimLeft(body, " ")
		if name, _, ok := strings.Cut(trimmed, ":"); ok && name == group {
			return i, len(body) - len(trimmed)
		}
	}
	return -1, 0
}

// localGroups are the local group names of local_groups, as written.
func (f *tagFile) localGroups() []string {
	key, end, ok := f.localBlock()
	if !ok {
		return nil
	}
	var out []string
	indent := -1
	for i := key + 1; i < end; i++ {
		body := strings.TrimRight(f.lines[i], "\r\n")
		trimmed := strings.TrimLeft(body, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indent < 0 {
			indent = len(body) - len(trimmed)
		}
		if len(body)-len(trimmed) != indent {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, ":"); ok {
			out = append(out, name)
		}
	}
	return out
}

// localAdd adds member to the local group group: in its list, as a new
// line at the end of local_groups, or as a new local_groups at the end of
// the file.
func (f *tagFile) localAdd(group, member string) error {
	key, end, ok := f.localBlock()
	if !ok {
		f.appendLines(fmt.Sprintf("%s:\n  %s: [%s]\n", keyLocal, group, member))
		return nil
	}
	if rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimRight(f.lines[key], "\r\n"), keyLocal+":")); rest != "" && !strings.HasPrefix(rest, "#") {
		return f.byHand(keyLocal)
	}
	if i, indent := f.localEntry(group); i >= 0 {
		already := false
		if !f.editLine(i, func(body string) (string, bool) {
			out, ok := flowAdd(body, valueStart(body, indent+len(group)+1), member)
			already = ok && out == body
			return out, ok
		}) {
			return f.byHand(keyLocal + "." + group)
		}
		if already {
			return fmt.Errorf("%s is in local_groups.%s of %s already", member, group, f.path)
		}
		return nil
	}
	indent := "  "
	if first, at := f.firstLocal(key, end); first >= 0 {
		indent = strings.Repeat(" ", at)
	}
	line := fmt.Sprintf("%s%s: [%s]\n", indent, group, member)
	if end > 0 && !strings.HasSuffix(f.lines[end-1], "\n") {
		f.lines[end-1] += "\n"
	}
	f.lines = slices.Insert(f.lines, end, line)
	return nil
}

// firstLocal is the first entry line of local_groups between key and end,
// and its indentation, or -1.
func (f *tagFile) firstLocal(key, end int) (int, int) {
	for i := key + 1; i < end; i++ {
		body := strings.TrimRight(f.lines[i], "\r\n")
		trimmed := strings.TrimLeft(body, " ")
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			return i, len(body) - len(trimmed)
		}
	}
	return -1, 0
}

// localRemove takes member out of the local group group. A list it empties
// takes its line with it, and the last line takes local_groups with it: a
// key left out is an empty list (C1, "machines/<tag>.yaml").
func (f *tagFile) localRemove(group, member string) error {
	i, indent := f.localEntry(group)
	if i < 0 {
		return fmt.Errorf("%s has no local group %s in local_groups", f.path, group)
	}
	found, emptied := false, false
	if !f.editLine(i, func(body string) (string, bool) {
		open := valueStart(body, indent+len(group)+1)
		out, has, ok := flowRemove(body, open, member)
		found = has
		if ok && has {
			items, _, _ := flowList(out, open)
			emptied = len(items) == 0
		}
		return out, ok
	}) {
		return f.byHand(keyLocal + "." + group)
	}
	if !found {
		return fmt.Errorf("%s is not in local_groups.%s of %s", member, group, f.path)
	}
	if !emptied {
		return nil
	}
	f.lines = slices.Delete(f.lines, i, i+1)
	if len(f.localGroups()) == 0 {
		key, _, _ := f.localBlock()
		f.lines = slices.Delete(f.lines, key, key+1)
	}
	return nil
}

// limitsBlock is the span of user_limits: its key line, and the index after
// its last entry line, as localBlock finds local_groups'. ok is false when
// the file has no user_limits.
func (f *tagFile) limitsBlock() (key, end int, ok bool) {
	key = f.top(keyLimits)
	if key < 0 {
		return 0, 0, false
	}
	end = key + 1
	for i := key + 1; i < len(f.lines); i++ {
		content := strings.TrimSpace(f.lines[i])
		if content == "" || strings.HasPrefix(content, "#") {
			continue
		}
		if !strings.HasPrefix(f.lines[i], " ") {
			break
		}
		end = i + 1
	}
	return key, end, true
}

// limitSet sets the limit name of user_limits to value: on its own line,
// as a new line at the end of user_limits, or as a new user_limits at the
// end of the file. C1, "Who writes each file": a tool may "set a value
// under user_limits, add user_limits at the end, or take user_limits out
// with every line under it".
func (f *tagFile) limitSet(name, value string) error {
	key, end, ok := f.limitsBlock()
	if !ok {
		f.appendLines(fmt.Sprintf("%s:\n  %s: %s\n", keyLimits, name, value))
		return nil
	}
	indent := "  "
	for i := key + 1; i < end; i++ {
		body := strings.TrimRight(f.lines[i], "\r\n")
		trimmed := strings.TrimLeft(body, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent = body[:len(body)-len(trimmed)]
		if k, _, ok := strings.Cut(trimmed, ":"); ok && k == name {
			f.lines[i] = indent + name + ": " + value + f.lines[i][len(body):]
			return nil
		}
	}
	if end > 0 && !strings.HasSuffix(f.lines[end-1], "\n") {
		f.lines[end-1] += "\n"
	}
	f.lines = slices.Insert(f.lines, end, indent+name+": "+value+"\n")
	return nil
}

// limitsRemove takes out user_limits with every line under it.
func (f *tagFile) limitsRemove() error {
	key, end, ok := f.limitsBlock()
	if !ok {
		return fmt.Errorf("%s has no user_limits to take out", f.path)
	}
	f.lines = slices.Delete(f.lines, key, end)
	return nil
}

func mapKeysOf[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
