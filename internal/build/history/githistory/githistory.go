// Package githistory is the history of a policy directory kept in Git, where
// the accepted policy is a branch. C1, Conventions: "A policy directory is
// often held in Git, where the accepted policy is the main branch and a
// proposed change is a branch".
//
// The accepted states are the commits on the first-parent line of the
// commit being built, newest first: each commit that the branch pointed at,
// whether a merge brought it there or not. A state's ID is its commit's full
// hash. Its files are read from the commit, never from the working tree, so
// what is built is exactly what the ID names.
//
// It runs the git program and links no Git library. The commands it runs
// only read the object database: rev-parse, rev-list, ls-tree and cat-file.
// The history must be complete back to the published state; a shallow clone
// that stops short makes a build stale. In GitHub Actions that means
// fetch-depth: 0 on the checkout.
package githistory

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/policy/source"
)

// Repo is a Git repository and the commit to build.
type Repo struct {
	dir    string
	prefix string // the policy directory's path in the repository, "" or ending in "/"
	commit string
}

var _ history.History = (*Repo)(nil)

// Open names the commit that rev resolves to in the repository that holds
// dir. rev is any revision Git reads, such as HEAD or a branch name. dir is
// the policy directory, which is the repository's top directory or one inside
// it; the files are read from the same directory of each commit.
func Open(ctx context.Context, dir, rev string) (*Repo, error) {
	if rev == "" || strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("githistory: %q is not a revision", rev)
	}
	r := &Repo{dir: dir}
	out, err := r.git(ctx, nil, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return nil, err
	}
	r.commit = strings.TrimSpace(string(out))
	if err := history.CheckID(r.commit); err != nil {
		return nil, err
	}
	// The policy directory may be a directory inside the repository.
	out, err = r.git(ctx, nil, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, err
	}
	r.prefix = strings.TrimSuffix(string(out), "\n")
	return r, nil
}

// Commit returns the full hash of the commit being built.
func (r *Repo) Commit() string { return r.commit }

// States yields the commit being built and then its first parents, in turn.
func (r *Repo) States(ctx context.Context) iter.Seq2[history.State, error] {
	return func(yield func(history.State, error) bool) {
		out, err := r.git(ctx, nil, "rev-list", "--first-parent", r.commit)
		if err != nil {
			yield(history.State{}, err)
			return
		}
		for _, commit := range strings.Fields(string(out)) {
			if err := history.CheckID(commit); err != nil {
				yield(history.State{}, err)
				return
			}
			if !yield(history.State{ID: commit, Files: &tree{repo: r, ctx: ctx, commit: commit}}, nil) {
				return
			}
		}
	}
}

// git runs git in the repository and returns its standard output. The error
// carries what git wrote to standard error.
func (r *Repo) git(ctx context.Context, stdout *bytes.Buffer, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", r.dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
	var out, stderr bytes.Buffer
	if stdout == nil {
		stdout = &out
	}
	cmd.Stdout, cmd.Stderr = stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[:500] + "..."
		}
		return nil, fmt.Errorf("githistory: git %s: %v: %s", args[0], err, msg)
	}
	return stdout.Bytes(), nil
}

// tree reads the files of one commit.
type tree struct {
	repo   *Repo
	ctx    context.Context
	commit string

	mu   sync.Mutex
	dirs map[string][]entry
}

var _ source.Source = (*tree)(nil)

// entry is one line of git ls-tree.
type entry struct {
	source.Entry
	object string
	size   int64
}

// listing returns the entries of dir, from git ls-tree, sorted by name.
func (t *tree) listing(dir string) ([]entry, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if list, ok := t.dirs[dir]; ok {
		return list, nil
	}
	path := t.repo.prefix + dir
	if dir == "." {
		path = t.repo.prefix
	}
	out, err := t.repo.git(t.ctx, nil, "ls-tree", "-z", "-l", "--full-tree", "--end-of-options", t.commit+":"+path)
	if err != nil {
		return nil, err
	}
	var list []entry
	for _, line := range bytes.Split(out, []byte{0}) {
		if len(line) == 0 {
			continue
		}
		e, err := parseLine(string(line))
		if err != nil {
			return nil, err
		}
		list = append(list, e)
	}
	slices.SortFunc(list, func(a, b entry) int { return strings.Compare(a.Name, b.Name) })
	if t.dirs == nil {
		t.dirs = map[string][]entry{}
	}
	t.dirs[dir] = list
	return list, nil
}

// parseLine reads "<mode> SP <type> SP <object> SP+ <size> TAB <name>".
func parseLine(line string) (entry, error) {
	meta, name, ok := strings.Cut(line, "\t")
	fields := strings.Fields(meta)
	if !ok || len(fields) != 4 || name == "" {
		return entry{}, fmt.Errorf("githistory: git ls-tree wrote %q", line)
	}
	e := entry{Entry: source.Entry{Name: name}, object: fields[2], size: -1}
	switch fields[0] {
	case "100644":
		e.Kind = source.File
	case "100755":
		e.Kind, e.Executable = source.File, true
	case "120000":
		e.Kind = source.Symlink
	case "040000":
		e.Kind = source.Dir
	default:
		e.Kind = source.Other
	}
	if e.Kind == source.File {
		size, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil {
			return entry{}, fmt.Errorf("githistory: git ls-tree wrote %q", line)
		}
		e.size = size
	}
	return e, nil
}

// ReadDir lists a directory of the commit, sorted by name.
func (t *tree) ReadDir(dir string) ([]source.Entry, error) {
	list, err := t.listing(dir)
	if err != nil {
		return nil, err
	}
	entries := make([]source.Entry, 0, len(list))
	for _, e := range list {
		entries = append(entries, e.Entry)
	}
	return entries, nil
}

// ReadFile returns the content of a regular file of the commit, at most max
// bytes. The size is known from the listing before the content is read.
func (t *tree) ReadFile(name string, max int64) ([]byte, error) {
	dir, base := ".", name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		dir, base = name[:i], name[i+1:]
	}
	list, err := t.listing(dir)
	if err != nil {
		return nil, err
	}
	i, found := slices.BinarySearchFunc(list, base, func(e entry, name string) int { return strings.Compare(e.Name, name) })
	if !found {
		return nil, fmt.Errorf("%s: %w", name, os.ErrNotExist)
	}
	e := list[i]
	switch {
	case e.Kind != source.File:
		return nil, fmt.Errorf("%s: %w", name, source.ErrNotRegular)
	case e.size > max:
		return nil, fmt.Errorf("%s: %d bytes: %w", name, e.size, source.ErrTooLarge)
	}
	var out bytes.Buffer
	data, err := t.repo.git(t.ctx, &out, "cat-file", "blob", e.object)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != e.size {
		return nil, fmt.Errorf("githistory: %s: git cat-file returned %d bytes, and ls-tree said %d", name, len(data), e.size)
	}
	return data, nil
}

// IsRepo reports whether dir is inside a Git work tree.
func IsRepo(ctx context.Context, dir string) bool {
	r := &Repo{dir: dir}
	out, err := r.git(ctx, nil, "rev-parse", "--is-inside-work-tree")
	return err == nil && strings.TrimSpace(string(out)) == "true"
}
