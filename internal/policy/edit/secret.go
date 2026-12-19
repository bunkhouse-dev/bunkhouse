package edit

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// AccessFile is where each secret goes and who reads it.
const AccessFile = "secrets/access.yaml"

// SecretFile is the encrypted file of the secret name.
func SecretFile(name string) string { return "secrets/" + name + ".sops.yaml" }

// RecipientsFile is the file of a normal account's laptop age recipients.
func RecipientsFile(username string) string { return "people/keys/" + username + ".age" }

// MaxRecipients is how many laptop recipients one person may list. C1:
// "<username>.age: one age recipient per line, for laptop decryption, at
// most 8."
const MaxRecipients = 8

// NewSecret is an entry of secrets/access.yaml to add.
type NewSecret struct {
	Name string

	// Tags are the machines' tags, as tag:NAME or NAME.
	Tags []string

	// Group is the reader group, as group:NAME or NAME, or "" for a secret
	// that root alone reads.
	Group string

	EnvVar, HomeLink string
	Services         []string

	// Restart is "", manual or auto.
	Restart string
}

// AddSecret adds an entry to secrets/access.yaml, with generation 1.
//
// C1, "Who writes each file": secrets/access.yaml is YAML that tools own,
// written whole in its fixed form (owner decision, 2026-12-18), so the file
// is read, the entry added, and the file rendered again
// (load.RenderSecretAccess). A file that does not load cleanly is not
// rewritten: open refuses a state whose checks block, and a file with any
// blocking finding loads as nil.
func AddSecret(src source.Source, now time.Time, n NewSecret) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	entries, err := s.secretEntries()
	if err != nil {
		return nil, err
	}
	if err := names.TagHostSecret(n.Name); err != nil {
		return nil, fmt.Errorf("%q is not a secret's name: %v", n.Name, err)
	}
	if i := slices.IndexFunc(entries, func(e load.SecretEntry) bool { return e.Name == n.Name }); i >= 0 {
		if entries[i].Removed {
			return nil, fmt.Errorf("the secret %s was removed, and a removed secret's name is never used again (C1): choose another name", n.Name)
		}
		return nil, fmt.Errorf("there is a secret %s already: bunkhouse secret set %s replaces its value", n.Name, n.Name)
	}
	if len(n.Tags) == 0 {
		return nil, fmt.Errorf("give the tags of the machines that get %s, with --tags: a secret goes to 1 or more tags", n.Name)
	}
	e := load.SecretEntry{Name: n.Name, Generation: load.Value[int64]{V: 1}}
	for _, t := range n.Tags {
		ref, err := s.tagRef(t)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(e.Machines, func(r load.Ref) bool { return r.Name == ref.Name }) {
			e.Machines = append(e.Machines, ref)
		}
	}
	if n.Group != "" {
		ref, err := s.groupRef(n.Group)
		if err != nil {
			return nil, err
		}
		e.ReaderGroup = &ref
	}
	if (n.EnvVar != "" || n.HomeLink != "") && e.ReaderGroup == nil {
		return nil, fmt.Errorf("--env and --link are for the readers of a group, and %s is read by root alone: give --group too", n.Name)
	}
	if n.EnvVar != "" {
		e.EnvVar = load.Value[string]{Pos: load.Pos{Line: 1}, V: n.EnvVar}
	}
	if n.HomeLink != "" {
		e.HomeLink = load.Value[string]{Pos: load.Pos{Line: 1}, V: n.HomeLink}
	}
	for _, u := range n.Services {
		e.Services = append(e.Services, load.Value[string]{Pos: load.Pos{Line: 1}, V: u})
	}
	if n.Restart != "" {
		e.Restart = load.Value[string]{Pos: load.Pos{Line: 1}, V: n.Restart}
	}
	c := &Change{
		Files:   map[string][]byte{AccessFile: load.RenderSecretAccess(append(entries, e))},
		Summary: "add the secret " + n.Name,
	}
	return c, Check(src, c, now)
}

// ChangeSecret changes the entry of the secret name with fn and writes
// secrets/access.yaml again in its fixed form. A removed secret is not
// changed.
func ChangeSecret(src source.Source, now time.Time, name, summary string, fn func(s *Secrets, e *load.SecretEntry) error) (*Change, error) {
	st, err := open(src, now)
	if err != nil {
		return nil, err
	}
	entries, err := st.secretEntries()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(entries, func(e load.SecretEntry) bool { return e.Name == name })
	if i < 0 {
		return nil, NoSecret(st.p, name)
	}
	if entries[i].Removed {
		return nil, fmt.Errorf("the secret %s was removed: a removed secret stays removed", name)
	}
	if err := fn(&Secrets{s: st}, &entries[i]); err != nil {
		return nil, err
	}
	c := &Change{Files: map[string][]byte{AccessFile: load.RenderSecretAccess(entries)}, Summary: summary}
	return c, Check(src, c, now)
}

// RemoveSecret marks the secret name removed. C1: "A removed secret is
// left out of the snapshot and has no file", so the change is checked with
// secrets/<name>.sops.yaml gone, and the caller deletes it with the change
// (Change carries whole files only).
func RemoveSecret(src source.Source, now time.Time, name string) (*Change, error) {
	return ChangeSecret(without{src, SecretFile(name)}, now, name, "remove the secret "+name, MarkRemoved)
}

// without is a state with one file taken out.
type without struct {
	src  source.Source
	path string
}

func (w without) ReadDir(dir string) ([]source.Entry, error) {
	entries, err := w.src.ReadDir(dir)
	return slices.DeleteFunc(entries, func(e source.Entry) bool {
		return path.Join(dir, e.Name) == w.path
	}), err
}

func (w without) ReadFile(name string, max int64) ([]byte, error) {
	if name == w.path {
		return nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	return w.src.ReadFile(name, max)
}

// NoSecret is the error for a secret that secrets/access.yaml does not
// have, with the name it may have meant.
func NoSecret(p *load.Policy, name string) error {
	var known []string
	if p.SecretAccess != nil {
		for _, e := range p.SecretAccess.Secrets {
			known = append(known, e.Name)
		}
	}
	msg := fmt.Sprintf("there is no secret %s in %s", name, AccessFile)
	if m := Closest(name, known); m != "" {
		msg += fmt.Sprintf("; did you mean %s?", m)
	} else {
		msg += "; bunkhouse secret list shows the secrets, and bunkhouse secret add makes one"
	}
	return errors.New(msg)
}

// Secrets gives ChangeSecret's function what it needs to check a value
// against the state: the tags, groups and hosts there are.
type Secrets struct{ s *state }

// Tag returns the reference for a tag given as tag:NAME or NAME, or an
// error that says what to do.
func (s *Secrets) Tag(t string) (load.Ref, error) { return s.s.tagRef(t) }

// Group returns the reference for a group given as group:NAME or NAME.
func (s *Secrets) Group(g string) (load.Ref, error) { return s.s.groupRef(g) }

// Grant changes an entry so that what (tag:T or group:G) gets the secret.
// C1: a secret goes to tags, and has one reader group or none.
func Grant(s *Secrets, e *load.SecretEntry, what string) error {
	kind, name, _ := strings.Cut(what, ":")
	switch kind {
	case "tag":
		ref, err := s.Tag(name)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(e.Machines, func(r load.Ref) bool { return r.Name == ref.Name }) {
			return fmt.Errorf("%s goes to tag:%s already: nothing to change", e.Name, ref.Name)
		}
		e.Machines = append(e.Machines, ref)
	case "group":
		ref, err := s.Group(name)
		if err != nil {
			return err
		}
		if g := e.ReaderGroup; g != nil {
			if g.Name == ref.Name {
				return fmt.Errorf("the group %s reads %s already: nothing to change", ref.Name, e.Name)
			}
			return fmt.Errorf("%s is read by the group %s, and a secret has one reader group: revoke it first (bunkhouse secret revoke %s group:%s), or make a group that holds both", e.Name, g.Name, e.Name, g.Name)
		}
		e.ReaderGroup = &ref
	default:
		return whatError(what)
	}
	return nil
}

// Revoke changes an entry so that what (tag:T or group:G) no longer gets
// the secret. Taking the reader group away makes the secret root-only, and
// takes env_var and home_link with it, which need a reader group (C1).
func Revoke(s *Secrets, e *load.SecretEntry, what string) error {
	kind, name, _ := strings.Cut(what, ":")
	switch kind {
	case "tag":
		i := slices.IndexFunc(e.Machines, func(r load.Ref) bool { return r.Name == name })
		if i < 0 {
			if h := s.s.host(name); h != nil {
				return hostNotTag(s.s.p, h)
			}
			return fmt.Errorf("%s does not go to tag:%s: it goes to %s", e.Name, name, refList(e.Machines))
		}
		if len(e.Machines) == 1 {
			return fmt.Errorf("tag:%s is the only tag %s goes to, and a secret goes to 1 or more: to stop it everywhere, bunkhouse secret remove %s", name, e.Name, e.Name)
		}
		e.Machines = slices.Delete(e.Machines, i, i+1)
	case "group":
		if e.ReaderGroup == nil {
			return fmt.Errorf("%s is read by root alone already: no group reads it", e.Name)
		}
		if e.ReaderGroup.Name != name {
			return fmt.Errorf("%s is read by the group %s, not %s", e.Name, e.ReaderGroup.Name, name)
		}
		e.ReaderGroup = nil
		e.EnvVar, e.HomeLink = load.Value[string]{}, load.Value[string]{}
	default:
		return whatError(what)
	}
	return nil
}

// Rotate raises an entry's generation. C1: "raising it changes the
// secret's scope, so every older file stops being deliverable."
func Rotate(_ *Secrets, e *load.SecretEntry) error {
	e.Generation.V++
	return nil
}

// MarkRemoved marks an entry removed. C1: "The entry stays, so the name is
// never used for another secret. A removed secret is left out of the
// snapshot and has no file."
func MarkRemoved(_ *Secrets, e *load.SecretEntry) error {
	e.Removed = true
	e.EnvVar, e.HomeLink = load.Value[string]{}, load.Value[string]{}
	return nil
}

func whatError(what string) error {
	return fmt.Errorf("%q is neither tag:NAME nor group:NAME: say which machines (tag:gpu) or which group (group:ml-research)", what)
}

// AddRecipient appends a laptop age recipient to people/keys/<username>.age.
// C1: "Tools may append a line"; "at most 8"; "a recipient on two lines of
// an .age file" is an error, so a recipient that is there already changes
// nothing (nil, nil).
func AddRecipient(src source.Source, now time.Time, username, recipient string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(s.p.People, func(p load.Person) bool { return p.Username == username }) {
		return nil, fmt.Errorf("%s is not a person in %s", username, PeopleFile)
	}
	if err := agex25519.ParseRecipient(recipient); err != nil {
		return nil, err
	}
	path := RecipientsFile(username)
	data, _, err := s.read(path)
	if err != nil {
		return nil, err
	}
	n := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == recipient {
			return nil, nil
		}
		n++
	}
	if n >= MaxRecipients {
		return nil, fmt.Errorf("%s lists %d laptop keys, the most a person may have: take out one you no longer use first", path, n)
	}
	c := &Change{Files: map[string][]byte{path: appendText(data, recipient+"\n")}, Summary: "add a laptop key for " + username}
	return c, Check(src, c, now)
}

// secretEntries returns the entries of secrets/access.yaml, or none when
// the file is missing.
func (s *state) secretEntries() ([]load.SecretEntry, error) {
	if s.p.SecretAccess != nil {
		return slices.Clone(s.p.SecretAccess.Secrets), nil
	}
	if s.p.Has(AccessFile) {
		return nil, fmt.Errorf("%s does not load, so it is not rewritten: bunkhouse check says what to fix", AccessFile)
	}
	return nil, nil
}

// tagRef is a tag given as tag:NAME or NAME, which must have its file.
func (s *state) tagRef(t string) (load.Ref, error) {
	name := strings.TrimPrefix(t, "tag:")
	if slices.ContainsFunc(s.p.Tags, func(tag load.Tag) bool { return tag.Name == name }) {
		return load.Ref{Prefix: "tag", Name: name}, nil
	}
	// PLAN, unclear line 11: secrets go to tags, and a host given where a
	// tag is needed is answered with its tags and what else they reach.
	if h := s.host(name); h != nil {
		return load.Ref{}, hostNotTag(s.p, h)
	}
	var known []string
	for _, tag := range s.p.Tags {
		known = append(known, tag.Name)
	}
	msg := fmt.Sprintf("there is no tag %s: no file machines/%s.yaml", name, name)
	if m := Closest(name, known); m != "" {
		msg += fmt.Sprintf("; did you mean %s?", m)
	} else {
		msg += fmt.Sprintf(". Make it with %s, or write the file by hand", TagAddHint(name))
	}
	return load.Ref{}, errors.New(msg)
}

// groupRef is a group given as group:NAME or NAME, which groups.yaml must
// have.
func (s *state) groupRef(g string) (load.Ref, error) {
	name := strings.TrimPrefix(g, "group:")
	if slices.ContainsFunc(s.p.Groups, func(gr load.Group) bool { return gr.Name == name }) {
		return load.Ref{Prefix: "group", Name: name}, nil
	}
	var known []string
	for _, gr := range s.p.Groups {
		known = append(known, gr.Name)
	}
	msg := fmt.Sprintf("there is no group %s", name)
	if m := Closest(name, known); m != "" {
		msg += fmt.Sprintf("; did you mean %s?", m)
	} else {
		msg += fmt.Sprintf(" in %s", GroupsFile)
	}
	return load.Ref{}, errors.New(msg)
}

// host is the host called name, or nil.
func (s *state) host(name string) *load.Host {
	for i, h := range s.p.Hosts {
		if h.Name == name {
			return &s.p.Hosts[i]
		}
	}
	return nil
}

// hostNotTag says that secrets go to tags, which tags the host has, and
// which other hosts they reach.
func hostNotTag(p *load.Policy, h *load.Host) error {
	var tags []string
	var others []string
	for _, t := range h.Tags {
		tags = append(tags, t.Name)
		for _, o := range p.Hosts {
			if o.Name != h.Name && slices.ContainsFunc(o.Tags, func(r load.Ref) bool { return r.Name == t.Name }) && !slices.Contains(others, o.Name) {
				others = append(others, o.Name)
			}
		}
	}
	slices.Sort(others)
	msg := fmt.Sprintf("secrets go to tags, not machines. %s has tag %s", h.Name, strings.Join(tags, ", "))
	switch {
	case len(others) > 0 && len(tags) == 1:
		msg += ", which also reaches " + joinAnd(others)
	case len(others) > 0:
		msg += ", which also reach " + joinAnd(others)
	case len(tags) == 1:
		msg += ", which reaches no other machine yet"
	}
	return errors.New(msg)
}

// refList writes references for a message.
func refList(refs []load.Ref) string {
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.String()
	}
	return strings.Join(out, ", ")
}

// joinAnd writes a list for a sentence: a, b and c.
func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// Closest is the name of known nearest to name, when it is near enough to
// be a typing slip, or "".
func Closest(name string, known []string) string {
	best, bestDist := "", 3
	for _, k := range known {
		if d := distance(name, k); d < bestDist && d > 0 {
			best, bestDist = k, d
		}
	}
	return best
}

// distance is the Levenshtein distance between two names.
func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
