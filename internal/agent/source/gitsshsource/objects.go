package gitsshsource

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// file returns the content of the file at path in the tree of commit, from
// the pack. path is the names of its directories and its own name. The
// file must be a regular file: a blob of mode 100644 or 100755, not a
// symbolic link or a submodule.
func (p *pack) file(commit oid, path []string) ([]byte, error) {
	c, ok := p.byID[commit]
	if !ok || c.typ != objCommit {
		return nil, fmt.Errorf("gitsshsource: the pack does not hold the commit %s", commit)
	}
	// gitformat-commit: a commit starts with "tree " and its tree's name.
	line, _, _ := bytes.Cut(c.data, []byte("\n"))
	hexTree, ok := strings.CutPrefix(string(line), "tree ")
	if !ok {
		return nil, fmt.Errorf("gitsshsource: the commit %s does not start with its tree", commit)
	}
	id, err := parseOID(hexTree)
	if err != nil {
		return nil, err
	}
	for i, name := range path {
		t, ok := p.byID[id]
		if !ok || t.typ != objTree {
			return nil, fmt.Errorf("gitsshsource: the pack does not hold the tree %s", id)
		}
		mode, next, err := lookup(t.data, name)
		if err != nil {
			return nil, err
		}
		last := i == len(path)-1
		switch {
		case !last && mode == "40000":
		case last && (mode == "100644" || mode == "100755"):
		case last:
			return nil, fmt.Errorf("gitsshsource: %s is not a regular file (mode %s)", strings.Join(path, "/"), mode)
		default:
			return nil, fmt.Errorf("gitsshsource: %s is not a directory (mode %s)", strings.Join(path[:i+1], "/"), mode)
		}
		id = next
	}
	b, ok := p.byID[id]
	if !ok || b.typ != objBlob {
		return nil, fmt.Errorf("gitsshsource: the pack does not hold the blob %s of %s", id, strings.Join(path, "/"))
	}
	return b.data, nil
}

// errNoFile is a name that is not in a tree.
var errNoFile = errors.New("gitsshsource: no such file in the repository")

// lookup finds name in a tree: entries of an octal mode, a space, a name, a
// NUL and the 20 bytes of an object's name (gitformat-tree).
func lookup(tree []byte, name string) (string, oid, error) {
	for len(tree) > 0 {
		sp := bytes.IndexByte(tree, ' ')
		nul := bytes.IndexByte(tree, 0)
		if sp <= 0 || nul < sp || len(tree) < nul+1+len(oid{}) {
			return "", oid{}, errors.New("gitsshsource: a tree that is not well formed")
		}
		mode, entry := string(tree[:sp]), string(tree[sp+1:nul])
		var id oid
		copy(id[:], tree[nul+1:])
		tree = tree[nul+1+len(id):]
		if entry == name {
			return mode, id, nil
		}
	}
	return "", oid{}, fmt.Errorf("%w: %s", errNoFile, name)
}
