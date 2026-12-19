// Package edit makes the day-to-day changes to a state of the policy
// directory that tools make for a person, so that nobody edits YAML by hand
// for them: a person added, removed or restored (C1,
// "people/people.yaml", "Without an identity provider"), a group of
// groups.yaml made, changed or taken out (C1, "groups.yaml"), a tag's
// file written, changed or deleted (C1, "machines/<tag>.yaml"), a host added
// from the entry `bunkhoused enroll` printed (C1,
// "machines/enrolled.yaml") and a bundle key added to admins.yaml.
//
// Each function reads a state through a source.Source and returns the
// files that change, whole, as a Change. Nothing here writes to disk or
// runs Git: the caller writes the files where the change is made and
// finishes the job. Check runs the checks of package check on the state
// with the change in place, so that a change is written only if it passes.
//
// Each kind of file is changed the way C1 says tools change it. A file that
// tools own (people/people.yaml) is written whole in its fixed form. A file
// that people own is only appended to: retired-ids, people/keys/<user>.pub,
// groups.yaml under groups, machines/enrolled.yaml under hosts and
// admins.yaml under bundle_keys, apart from the exceptions C1 names, such
// as a key line from GitHub that GitHub no longer lists, or one member of a
// group's list on one line. "A tool
// that cannot append safely prints the lines for a person to paste. That
// includes a mapping that is still written {}": such a change fails with
// ErrPaste and the lines.
//
// It is CLI-only, like everything under internal/policy.
package edit

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// The files this package changes.
const (
	RetiredFile   = "retired-ids"
	PeopleFile    = "people/people.yaml"
	GroupsFile    = "groups.yaml"
	IDPGroupsFile = "people/idp-groups.yaml"
	EnrolledFile  = "machines/enrolled.yaml"
	SyncFile      = "sync.yaml"
)

// TagFile is the file of a tag: what it grants, and its kind.
func TagFile(name string) string { return "machines/" + name + ".yaml" }

// KeysFile is the file of a normal account's SSH keys.
func KeysFile(username string) string { return "people/keys/" + username + ".pub" }

// Change is a change to a state: the files that change, each whole, and
// what to tell the person who made it.
type Change struct {
	// Files are the new content of each file that changes, by slash path.
	Files map[string][]byte

	// Exec marks the files of Files that are written executable, with
	// mode 0755; the rest are written with mode 0644. Only dotfiles carry
	// a mode (C1, "dotfiles/": "A file travels with mode 0755 if it is
	// executable in the policy directory and 0644 otherwise").
	Exec map[string]bool

	// Removed are the files the change deletes, by slash path, sorted.
	Removed []string

	// Summary says the change in a few words, for a commit's first line.
	Summary string

	// Notes are said to the person after the change is written.
	Notes []string
}

// Paths are the changed files, sorted.
func (c *Change) Paths() []string { return slices.Sorted(maps.Keys(c.Files)) }

// ErrPaste is a change that a tool cannot make by appending. Its message
// holds the lines for a person to paste.
var ErrPaste = errors.New("cannot append safely")

// ErrBase is a state that fails the checks before the change: the tools
// change only a state that passes, so that rewriting a file never drops what
// the loader could not read.
var ErrBase = errors.New("the policy directory fails its checks before any change")

// state is a state loaded for a change.
type state struct {
	src source.Source
	p   *load.Policy
}

// open loads src and refuses it if a check blocks.
func open(src source.Source, now time.Time) (*state, error) {
	p, findings := load.Load(src)
	findings = append(findings, check.All(p, now)...)
	if blocking := blockingLines(findings); len(blocking) > 0 {
		return nil, fmt.Errorf("%w:\n%s", ErrBase, strings.Join(blocking, "\n"))
	}
	return &state{src: src, p: p}, nil
}

func blockingLines(findings []load.Finding) []string {
	load.Sort(findings)
	var out []string
	for _, f := range findings {
		if f.Severity == load.Blocking {
			out = append(out, "  "+f.String())
		}
	}
	return out
}

// read returns a file of the state, or nil and false when it is missing.
func (s *state) read(name string) ([]byte, bool, error) {
	data, err := s.src.ReadFile(name, load.MaxFileSize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", name, err)
	}
	return data, true, nil
}

// appendText returns data with text after it, on a line of its own.
func appendText(data []byte, text string) []byte {
	out := slices.Clone(data)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, text...)
}

// retired returns retired-ids with lines appended. C1: "Plain text, one
// entry per line, only ever appended to".
func (s *state) retired(c *Change, lines []string) error {
	data, ok := c.Files[RetiredFile]
	if !ok {
		var err error
		if data, _, err = s.read(RetiredFile); err != nil {
			return err
		}
	}
	c.Files[RetiredFile] = appendText(data, strings.Join(lines, "\n")+"\n")
	return nil
}

// Check loads src with the change in place and runs the checks of package
// check on it. It returns an error that lists every blocking finding, or
// nil.
func Check(src source.Source, c *Change, now time.Time) error {
	if blocking := blockingLines(check.Tree(With(src, c), now)); len(blocking) > 0 {
		return fmt.Errorf("the change fails the checks, so nothing was written:\n%s", strings.Join(blocking, "\n"))
	}
	return nil
}

// CheckBeforeSigning is Check for a change that bunkhouse sign signs next,
// in the same change: it leaves out the two checks that signing satisfies,
// check 9 (privileged.sig.json equals the snapshot derived from the files)
// and check 16 (the retired-ids line of a tag, a host key or a recipient,
// which sign appends). sign runs every check again on what it signs.
func CheckBeforeSigning(src source.Source, c *Change, now time.Time) error {
	var findings []load.Finding
	for _, f := range check.Tree(With(src, c), now) {
		if f.Check != 9 && f.Check != 16 {
			findings = append(findings, f)
		}
	}
	if blocking := blockingLines(findings); len(blocking) > 0 {
		return fmt.Errorf("the change fails the checks, so nothing was written:\n%s", strings.Join(blocking, "\n"))
	}
	return nil
}

// date is the date a retired-ids line carries.
func date(now time.Time) string { return now.UTC().Format("2006-01-02") }

// emptyMapping reports whether data writes the top-level key as {}, which
// a tool cannot append to.
func emptyMapping(data []byte, key string) bool {
	for line := range strings.SplitSeq(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, key+":")
		if !ok {
			continue
		}
		rest, _, _ = strings.Cut(rest, "#")
		return strings.TrimSpace(rest) == "{}"
	}
	return false
}

// With returns src as it is with the change in place. Nothing is copied:
// the changed files are served from the change, the removed ones are not
// there, and the rest come from src.
func With(src source.Source, c *Change) source.Source {
	return overlay{src: src, files: c.Files, exec: c.Exec, removed: c.Removed}
}

type overlay struct {
	src     source.Source
	files   map[string][]byte
	exec    map[string]bool
	removed []string
}

func (o overlay) ReadDir(dir string) ([]source.Entry, error) {
	entries, err := o.src.ReadDir(dir)
	prefix := dir + "/"
	if dir == "." {
		prefix = ""
	}
	entries = slices.DeleteFunc(slices.Clone(entries), func(e source.Entry) bool {
		return slices.Contains(o.removed, prefix+e.Name) || o.emptied(e, prefix+e.Name)
	})
	for i, e := range entries {
		if _, ok := o.files[prefix+e.Name]; ok && e.Kind == source.File {
			entries[i].Executable = o.exec[prefix+e.Name]
		}
	}
	added := map[string]source.Kind{}
	for name := range o.files {
		rest, ok := name, dir == "."
		if !ok {
			rest, ok = strings.CutPrefix(name, dir+"/")
		}
		if !ok {
			continue
		}
		if first, _, deeper := strings.Cut(rest, "/"); deeper {
			added[first] = source.Dir
		} else {
			added[first] = source.File
		}
	}
	if err != nil && len(added) == 0 {
		return nil, err
	}
	for name, kind := range added {
		if !slices.ContainsFunc(entries, func(e source.Entry) bool { return e.Name == name }) {
			entries = append(entries, source.Entry{Name: name, Kind: kind, Executable: kind == source.File && o.exec[prefix+name]})
		}
	}
	slices.SortFunc(entries, func(a, b source.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

// emptied reports whether e, at path, is a directory that the change's
// removals leave with nothing in it. Such a directory is gone once the
// change is written, as the caller removes the directories a removal
// empties, and a tree that lists it would hold an account's directory with
// no files that the written state does not hold.
func (o overlay) emptied(e source.Entry, path string) bool {
	if e.Kind != source.Dir || !slices.ContainsFunc(o.removed, func(r string) bool { return strings.HasPrefix(r, path+"/") }) {
		return false
	}
	left, err := o.ReadDir(path)
	return err == nil && len(left) == 0
}

func (o overlay) ReadFile(name string, max int64) ([]byte, error) {
	if slices.Contains(o.removed, name) {
		return nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	if data, ok := o.files[name]; ok {
		if int64(len(data)) > max {
			return nil, fmt.Errorf("%s: %w", name, source.ErrTooLarge)
		}
		return slices.Clone(data), nil
	}
	return o.src.ReadFile(name, max)
}
