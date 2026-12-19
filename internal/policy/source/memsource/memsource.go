// Package memsource holds a state of the policy directory in memory. Tests
// build trees with it, change one thing and load the result, and the fuzz
// tests generate trees with it. It can hold what a disk can: symlinks and
// special files as well as files and directories, so a test can show that
// the loader refuses them.
package memsource

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/source"
)

// Mem is a tree in memory. The zero value is not usable; call New.
type Mem struct {
	nodes map[string]*node
}

type node struct {
	kind source.Kind
	data []byte
	exec bool
}

var _ source.Source = (*Mem)(nil)

// New returns an empty tree: a root directory and nothing in it.
func New() *Mem {
	return &Mem{nodes: map[string]*node{".": {kind: source.Dir}}}
}

// Copy reads every file and directory of another source into a new tree.
// Symlinks and special files are copied as what they are.
func Copy(src source.Source, max int64) (*Mem, error) {
	m := New()
	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := src.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := join(dir, e.Name)
			switch e.Kind {
			case source.Dir:
				m.Mkdir(name)
				if err := walk(name); err != nil {
					return err
				}
			case source.File:
				data, err := src.ReadFile(name, max)
				if err != nil {
					return err
				}
				m.put(name, &node{kind: source.File, data: data, exec: e.Executable})
			default:
				m.put(name, &node{kind: e.Kind})
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	return m, nil
}

// Clone returns a copy that shares nothing with m.
func (m *Mem) Clone() *Mem {
	c := &Mem{nodes: make(map[string]*node, len(m.nodes))}
	for name, n := range m.nodes {
		copied := *n
		copied.data = slices.Clone(n.data)
		c.nodes[name] = &copied
	}
	return c
}

// Write puts a regular file at name, making the directories above it. It
// replaces whatever was at name.
func (m *Mem) Write(name string, data []byte) {
	m.put(name, &node{kind: source.File, data: slices.Clone(data)})
}

// WriteString is Write with a string.
func (m *Mem) WriteString(name, data string) { m.Write(name, []byte(data)) }

// WriteExec puts an executable regular file at name.
func (m *Mem) WriteExec(name string, data []byte) {
	m.put(name, &node{kind: source.File, data: slices.Clone(data), exec: true})
}

// Symlink puts a symlink at name. Where it points does not matter: the
// loader refuses a symlink wherever C1 forbids one, without following it.
func (m *Mem) Symlink(name string) { m.put(name, &node{kind: source.Symlink}) }

// Special puts a special file, such as a named pipe, at name.
func (m *Mem) Special(name string) { m.put(name, &node{kind: source.Other}) }

// Mkdir makes a directory at name and the directories above it.
func (m *Mem) Mkdir(name string) {
	if n, ok := m.nodes[name]; ok && n.kind == source.Dir {
		return
	}
	m.put(name, &node{kind: source.Dir})
}

// Remove deletes name and everything below it. Removing what is not there
// does nothing.
func (m *Mem) Remove(name string) {
	for p := range m.nodes {
		if p == name || strings.HasPrefix(p, name+"/") {
			delete(m.nodes, p)
		}
	}
}

// Read returns the content of the file at name, and whether there is one.
func (m *Mem) Read(name string) ([]byte, bool) {
	n, ok := m.nodes[name]
	if !ok || n.kind != source.File {
		return nil, false
	}
	return slices.Clone(n.data), true
}

// put places a node, replacing what was at name and everything below it,
// and makes the directories above it.
func (m *Mem) put(name string, n *node) {
	if name == "." || name == "" || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		panic(fmt.Sprintf("memsource: %q is not a path below the root", name))
	}
	m.Remove(name)
	m.nodes[name] = n
	for dir := parent(name); dir != "."; dir = parent(dir) {
		if p, ok := m.nodes[dir]; ok && p.kind != source.Dir {
			delete(m.nodes, dir)
		}
		m.nodes[dir] = &node{kind: source.Dir}
	}
}

// ReadDir lists a directory, sorted by name.
func (m *Mem) ReadDir(dir string) ([]source.Entry, error) {
	if dir == "" {
		dir = "."
	}
	n, ok := m.nodes[dir]
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: dir, Err: fs.ErrNotExist}
	}
	if n.kind != source.Dir {
		return nil, &fs.PathError{Op: "readdir", Path: dir, Err: fmt.Errorf("%s, not a directory", n.kind)}
	}
	var entries []source.Entry
	for name, child := range m.nodes {
		if name != "." && parent(name) == dir {
			entries = append(entries, source.Entry{Name: name[strings.LastIndex(name, "/")+1:], Kind: child.kind, Executable: child.exec})
		}
	}
	slices.SortFunc(entries, func(a, b source.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

// ReadFile returns the content of a regular file, at most max bytes.
func (m *Mem) ReadFile(name string, max int64) ([]byte, error) {
	n, ok := m.nodes[name]
	switch {
	case !ok:
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	case n.kind != source.File:
		return nil, &fs.PathError{Op: "read", Path: name, Err: source.ErrNotRegular}
	case int64(len(n.data)) > max:
		return nil, &fs.PathError{Op: "read", Path: name, Err: source.ErrTooLarge}
	}
	return slices.Clone(n.data), nil
}

// parent returns the directory above a path, "." for one at the root.
func parent(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[:i]
	}
	return "."
}

// join puts a name under a directory path, where "." is the root.
func join(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}
