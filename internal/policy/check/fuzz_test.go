package check_test

import (
	"bytes"
	"slices"
	"testing"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
)

// fuzzPaths are the paths a generated change may touch: the files the loader
// reads, files it does not, and files C1 does not name.
var fuzzPaths = []string{
	"admins.yaml", "retired-ids", "groups.yaml", "people/people.yaml",
	"people/extras.yaml", "people/keys/tim.pub", "people/keys/tim.age",
	"people/keys/sarah.pub", "machines/dev.yaml", "machines/gpu.yaml",
	"machines/enrolled.yaml", "sync.yaml", "usernames.go",
	"people/admin-keys/tim.pub", "dotfiles/a/b", "machines/notes.txt",
	"shares.yaml", "admins.chain.json", "people", "machines",
}

// mutate applies the changes data describes to the tree. data is a list of
// changes separated by NUL bytes. In each, the first byte picks a path, the
// second what to put there (a file, a directory, a symlink, a special file
// or nothing), and the rest is the file's content.
func mutate(m *memsource.Mem, data []byte) {
	for _, op := range bytes.Split(data, []byte{0}) {
		if len(op) < 2 {
			continue
		}
		path := fuzzPaths[int(op[0])%len(fuzzPaths)]
		switch op[1] % 5 {
		case 0:
			m.Write(path, op[2:])
		case 1:
			m.Remove(path)
			m.Mkdir(path)
		case 2:
			m.Symlink(path)
		case 3:
			m.Special(path)
		case 4:
			m.Remove(path)
		}
	}
}

// FuzzTree loads and checks generated trees in memory: the first-login
// example with files replaced, added and removed. Every tree must give a
// result, the same one each time, and every finding must be well formed.
func FuzzTree(f *testing.F) {
	base := example(f)
	for i, path := range fuzzPaths {
		if data, ok := base.Read(path); ok {
			f.Add(append([]byte{byte(i), 0}, data...))
			// The same file again, with a line duplicated.
			f.Add(append(append([]byte{byte(i), 0}, data...), data[:bytes.IndexByte(data, '\n')+1]...))
		}
		for kind := byte(1); kind < 5; kind++ {
			f.Add([]byte{byte(i), kind})
		}
	}
	f.Add([]byte("\x08\x00schema: 1\nkind: protected\nsudo: [user:tim]\nlocal_groups:\n  video: [group:engineering]\n\x00\x0a\x00schema: 1\nhosts:\n  a:\n    host_key: x\n    tags: [tag:dev, tag:gpu]\n"))
	f.Add([]byte("\x02\x00schema: 1\ngroups:\n  a:\n    gid: 40101\n    members: [group:b]\n  b:\n    gid: 40102\n    members: [group:a]\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		m := base.Clone()
		mutate(m, data)
		first := check.Tree(m, now)
		second := check.Tree(m, now)
		if !slices.EqualFunc(first, second, func(a, b load.Finding) bool { return a == b }) {
			t.Fatalf("two runs differ:\n%v\n%v", first, second)
		}
		for _, finding := range first {
			wellFormed(t, finding)
		}
	})
}

// wellFormed checks a finding: a severity, a check number in C1's list for
// it, a place, and one line of printable ASCII when written out.
func wellFormed(t *testing.T, f load.Finding) {
	t.Helper()
	switch f.Severity {
	case load.Blocking:
		if f.Check < 1 || f.Check > 16 {
			t.Errorf("blocking check %d: %s", f.Check, f)
		}
	case load.FollowUp:
		if f.Check < 1 || f.Check > 7 {
			t.Errorf("follow-up %d: %s", f.Check, f)
		}
	default:
		t.Errorf("no severity: %s", f)
	}
	if f.File == "" || f.Line < 0 || f.Column < 0 || f.Message == "" {
		t.Errorf("no place or message: %#v", f)
	}
	for _, c := range []byte(f.String()) {
		if c < 0x20 || c > 0x7e {
			t.Errorf("a finding that is not one line of printable ASCII: %q", f.String())
			break
		}
	}
}
