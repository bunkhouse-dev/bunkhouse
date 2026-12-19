package check_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
)

// now is the clock of the tests: the day the example was written, 74 days
// before its bundle key's not_after.
var now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

var (
	exampleOnce sync.Once
	exampleTree *memsource.Mem
	exampleErr  error
)

// example returns a copy of the first-login example directory.
func example(t testing.TB) *memsource.Mem {
	t.Helper()
	exampleOnce.Do(func() {
		d, err := dirsource.Open("../testdata/first-login")
		if err != nil {
			exampleErr = err
			return
		}
		defer d.Close()
		exampleTree, exampleErr = memsource.Copy(d, load.MaxFileSize)
	})
	if exampleErr != nil {
		t.Fatal(exampleErr)
	}
	return exampleTree.Clone()
}

// edit replaces the first old in a file of the tree with new.
func edit(t testing.TB, m *memsource.Mem, path, old, new string) {
	t.Helper()
	data, ok := m.Read(path)
	if !ok {
		t.Fatalf("edit: no file %s", path)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("edit: %s does not hold %q", path, old)
	}
	m.WriteString(path, strings.Replace(string(data), old, new, 1))
}

// appendTo adds text at the end of a file of the tree.
func appendTo(m *memsource.Mem, path, text string) {
	data, _ := m.Read(path)
	m.WriteString(path, string(data)+text)
}

// addPerson appends an active person to people/people.yaml and their lines
// to retired-ids. The uid must be above every uid in the file for the fixed
// form to hold.
func addPerson(m *memsource.Mem, name string, uid, subid int64) {
	appendTo(m, "people/people.yaml", fmt.Sprintf("  %s:\n    uid: %d\n    subid_start: %d\n    name: \"%s\"\n    status: \"active\"\n", name, uid, subid, name))
	appendTo(m, "retired-ids", fmt.Sprintf("uid %d %s 2026-12-17\nsubid %d %s 2026-12-17\n", uid, name, subid, name))
}

// addGroup appends a group to groups.yaml and its line to retired-ids.
func addGroup(m *memsource.Mem, name string, gid int64, members string) {
	appendTo(m, "groups.yaml", fmt.Sprintf("  %s:\n    gid: %d\n    members: %s\n", name, gid, members))
	appendTo(m, "retired-ids", fmt.Sprintf("gid %d %s 2026-12-17\n", gid, name))
}

// addTag writes a tag file and its line in retired-ids.
func addTag(m *memsource.Mem, name, kind, body string) {
	m.WriteString("machines/"+name+".yaml", "schema: 1\n"+body)
	appendTo(m, "retired-ids", fmt.Sprintf("tag %s %s 2026-12-17\n", name, kind))
}

// sshKey returns a distinct ssh-ed25519 key line for each n.
func sshKey(n int) string {
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[1] = byte(n), byte(n>>8)
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		panic(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n")
}

// ed25519Key returns a distinct Ed25519 public key in base64 for each n.
func ed25519Key(n int) string {
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[1], seed[2] = byte(n), byte(n>>8), 0xa5
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(pub)
}

// recipientN returns a distinct age recipient for each n.
func recipientN(n int) string {
	const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	return "age1" + strings.Repeat("q", 56) + string(alphabet[n/32%32]) + string(alphabet[n%32])
}

// key writes a finding the way the tests expect it: file, line, severity
// and check.
func key(f load.Finding) string {
	return fmt.Sprintf("%s:%d %s %d", f.File, f.Line, f.Severity, f.Check)
}

// expect checks that the findings are exactly the ones wanted, in any order.
func expect(t testing.TB, got []load.Finding, want ...string) {
	t.Helper()
	keys := make([]string, len(got))
	for i, f := range got {
		keys[i] = key(f)
	}
	slices.Sort(keys)
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		var all strings.Builder
		for _, f := range got {
			fmt.Fprintf(&all, "\n\t%s", f)
		}
		t.Errorf("findings %q,\nwant %q:%s", keys, want, all.String())
	}
}

// rule is one change to the example and the findings it must give.
type rule struct {
	name   string
	change func(t *testing.T, m *memsource.Mem)
	want   []string
}

func runRules(t *testing.T, rules []rule) {
	t.Helper()
	for _, r := range rules {
		t.Run(r.name, func(t *testing.T) {
			m := example(t)
			r.change(t, m)
			expect(t, check.Tree(m, now), r.want...)
		})
	}
}
