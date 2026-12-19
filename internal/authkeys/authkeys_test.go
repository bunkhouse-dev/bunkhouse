package authkeys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/rootfile"
	"bunkhouse.io/internal/authkeys/table"
)

// Two security keys made by OpenSSH, from internal/signing/sshsig/testdata.
const (
	keyA = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBznSTdgTqLA7CgMwb3Sw8JdIpz0i+ybhUBnMEL2Zv/dAAAABHNzaDo="
	keyB = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGsFVAYab4Rs/wgZ5RcDkCVJHWW1fblUFgErwltoHOdJROuk6HJV0YBZbUuTlcbMyai4WukEOeIc/aSelKUK1ZAAAAAEc3NoOg=="
)

const deadline = 1798104600

var wantOut = keyA + "\n" + keyB + "\n"

// host is a temporary directory laid out like the host's, with:
//
//   - sarah, UID 10042, login 1, a keys file: the login that is accepted;
//   - lou, UID 10050, login 2 (a locked entry), and through a fault a keys
//     file still there;
//   - tim, UID 10060, login 1, no keys file;
//   - sarah-admin, UID 25042, login 1, a keys file.
type host struct {
	t   testing.TB
	l   lookup
	dir string
}

func newHost(t testing.TB) *host {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"keys", "nss"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := &host{t: t, dir: dir, l: lookup{
		keysDir:   filepath.Join(dir, "keys"),
		tablePath: filepath.Join(dir, "nss", "table"),
		owner:     uint32(os.Getuid()),
		now:       func() time.Time { return time.Unix(deadline-3600, 0) },
	}}
	h.writeTable(nil)
	h.writeKeys(keyfile.File{Account: "sarah", UID: 10042, Deadline: deadline, Keys: []string{keyA, keyB}})
	h.writeKeys(keyfile.File{Account: "lou", UID: 10050, Deadline: deadline, Keys: []string{keyA}})
	h.writeKeys(keyfile.File{Account: "sarah-admin", UID: 25042, Deadline: deadline, Keys: []string{keyB}})
	return h
}

// writeTable writes the table, after change has had its way with the
// accounts.
func (h *host) writeTable(change func([]table.Account) []table.Account) {
	h.t.Helper()
	accounts := []table.Account{
		{Name: "sarah", UID: 10042, GID: 10042, Gecos: "Sarah Chen", Home: "/home/sarah", Shell: "/bin/bash", Login: true},
		{Name: "lou", UID: 10050, GID: 10050, Gecos: "Lou", Home: "/home/lou", Shell: "/usr/sbin/nologin"},
		{Name: "tim", UID: 10060, GID: 10060, Gecos: "Tim", Home: "/home/tim", Shell: "/bin/sh", Login: true},
		{Name: "sarah-admin", UID: 25042, GID: 25042, Gecos: "Sarah Chen (admin)", Home: "/home/sarah-admin", Shell: "/bin/bash", Login: true},
	}
	if change != nil {
		accounts = change(accounts)
	}
	people := table.Group{Name: table.PeopleGroup, GID: table.PeopleGID}
	groups := []table.Group{}
	for _, a := range accounts {
		people.Members = append(people.Members, a.Name)
		groups = append(groups, table.Group{Name: a.Name, GID: a.GID})
	}
	b, err := table.Write(accounts, append(groups, people))
	if err != nil {
		h.t.Fatal(err)
	}
	h.writeRaw(filepath.Join(h.dir, "nss"), "table", b)
}

func (h *host) writeKeys(f keyfile.File) {
	h.t.Helper()
	b, err := keyfile.Write(f)
	if err != nil {
		h.t.Fatal(err)
	}
	h.writeRaw(h.l.keysDir, f.Account, b)
}

func (h *host) writeRaw(dir, name string, b []byte) {
	h.t.Helper()
	if err := rootfile.Replace(dir, name, b); err != nil {
		h.t.Fatal(err)
	}
}

// writes counts the calls to Write, so that a test can see the keys go out
// in one.
type writes struct {
	bytes.Buffer
	calls int
}

func (w *writes) Write(p []byte) (int, error) {
	w.calls++
	return w.Buffer.Write(p)
}

// run runs the lookup as the program does and checks what every run must
// hold: exit 0 with the keys in one write, or exit 1 with nothing on stdout;
// and nothing on stderr either way. It returns the exit code and stdout.
//
// stderr is os.Stderr swapped for a file for the length of the call, since
// the lookup has no stderr of its own to write to.
func (h *host) run(args ...string) (int, string) {
	h.t.Helper()
	stderr, err := os.CreateTemp(h.t.TempDir(), "stderr")
	if err != nil {
		h.t.Fatal(err)
	}
	defer stderr.Close()
	saved := os.Stderr
	os.Stderr = stderr
	var stdout writes
	code := h.l.main(args, &stdout)
	os.Stderr = saved

	switch code {
	case 0:
		if stdout.calls != 1 {
			h.t.Errorf("success with %d writes to stdout, want 1", stdout.calls)
		}
	case 1:
		if stdout.Len() != 0 {
			h.t.Errorf("failure printed %q on stdout", stdout.String())
		}
	default:
		h.t.Errorf("exit code %d", code)
	}
	if st, err := stderr.Stat(); err != nil || st.Size() != 0 {
		h.t.Errorf("%q wrote on stderr (%v)", args, err)
	}
	return code, stdout.String()
}

// refused requires the lookup to refuse, silently, and keys to give a
// reason that mentions why.
func (h *host) refused(why string, args ...string) {
	h.t.Helper()
	if code, _ := h.run(args...); code != 1 {
		h.t.Errorf("%q: exit %d, want 1", args, code)
	}
	out, err := h.l.keys(args)
	if err == nil {
		h.t.Errorf("%q: keys returned %q and no error", args, out)
		return
	}
	if !strings.Contains(err.Error(), why) {
		h.t.Errorf("%q: keys error %q, want one about %q", args, err, why)
	}
}

func TestAccepts(t *testing.T) {
	h := newHost(t)
	for range 2 { // sshd may run it more than once; each run stands alone
		code, out := h.run("sarah", "10042")
		if code != 0 || out != wantOut {
			t.Errorf("sarah: exit %d, stdout %q, want 0 and %q", code, out, wantOut)
		}
	}
	code, out := h.run("sarah-admin", "25042")
	if code != 0 || out != keyB+"\n" {
		t.Errorf("sarah-admin: exit %d, stdout %q", code, out)
	}
}

// Check 1, with arguments an attacker chooses.
func TestCheck1Arguments(t *testing.T) {
	h := newHost(t)
	tests := [][]string{
		nil,
		{},
		{"sarah"},
		{"sarah", "10042", "x"},
		{"sarah", "10042", ""},
		{"", "10042"},
		{".", "10042"},
		{"..", "10042"},
		{".sarah", "10042"},
		{"../keys/sarah", "10042"},
		{"sarah/../sarah", "10042"},
		{"/etc/passwd", "10042"},
		{"../../../etc/shadow", "0"},
		{"keys/sarah", "10042"},
		{strings.Repeat("a", 300), "10042"},
		{strings.Repeat("a", 27), "10042"},
		{"Sarah", "10042"},
		{"sarah\n", "10042"},
		{"sarah\x00", "10042"},
		{"sarah ", "10042"},
		{"-sarah", "10042"},
		{"_bunkhouse-keys", "10042"},
		{"sarah-admin-admin", "10042"},
		{"sarah", ""},
		{"sarah", "+10042"},
		{"sarah", "-10042"},
		{"sarah", "010042"},
		{"sarah", "0010042"},
		{"sarah", " 10042"},
		{"sarah", "10042 "},
		{"sarah", "10042\n"},
		{"sarah", "1e4"},
		{"sarah", "0x273a"},
		{"sarah", "0"},
		{"sarah", "9999"},
		{"sarah", "40000"},
		{"sarah", "4294977338"},
		{"sarah", "99999999999999999999999"},
		{"sarah", strings.Repeat("9", 300)},
	}
	for _, args := range tests {
		h.refused("check 1", args...)
	}
}

func TestCheck2KeysFile(t *testing.T) {
	keys := func(h *host) string { return filepath.Join(h.l.keysDir, "sarah") }
	tests := map[string]struct {
		change func(h *host)
		why    string
	}{
		"no keys file": {func(h *host) {
			if err := os.Remove(keys(h)); err != nil {
				t.Fatal(err)
			}
		}, "missing"},
		"owned by someone else": {func(h *host) { h.l.owner++ }, "not owned by root"},
		"writable by its group": {func(h *host) {
			if err := os.Chmod(keys(h), 0o664); err != nil {
				t.Fatal(err)
			}
		}, "writable"},
		"a symbolic link to another keys file": {func(h *host) {
			if err := os.Remove(keys(h)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(h.l.keysDir, "lou"), keys(h)); err != nil {
				t.Fatal(err)
			}
		}, "a symbolic link"},
		"too large": {func(h *host) {
			h.writeRaw(h.l.keysDir, "sarah", bytes.Repeat([]byte("x"), keyfile.MaxSize+1))
		}, "larger than its limit"},
		"a directory": {func(h *host) {
			if err := os.Remove(keys(h)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(keys(h), 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			tt.change(h)
			h.refused("check 2: keys file: "+tt.why, "sarah", "10042")
		})
	}
}

func TestCheck3Form(t *testing.T) {
	good := "bunkhouse-keys 1\naccount sarah\nuid 10042\ndeadline 1798104600\nkey " + keyA + "\n"
	tests := map[string]string{
		"cut short":              good[:len(good)-1],
		"version 2":              strings.Replace(good, "keys 1", "keys 2", 1),
		"a comment":              good + "# laptop\n",
		"the account of another": strings.Replace(good, "account sarah", "account lou", 1),
		"another UID":            strings.Replace(good, "uid 10042", "uid 10043", 1),
		"an admin's UID":         strings.Replace(good, "uid 10042", "uid 25042", 1),
		"a key with options":     strings.Replace(good, "key ", `key command="/bin/sh" `, 1),
		"empty":                  "",
	}
	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.writeRaw(h.l.keysDir, "sarah", []byte(text))
			h.refused("check 3", "sarah", "10042")
		})
	}
	// The file is right, the UID argument is not.
	h := newHost(t)
	h.refused("check 3: the keys file is for another account or UID", "sarah", "10043")
}

func TestCheck4Deadline(t *testing.T) {
	tests := []struct {
		now    time.Time
		accept bool
	}{
		{time.Unix(deadline-1, 0), true},
		{time.Unix(deadline-1, 999999999), true},
		{time.Unix(deadline, 0), false}, // equal to the clock: refused
		{time.Unix(deadline, 1), false},
		{time.Unix(deadline+86400, 0), false},
		{time.Unix(0, 0), true},
		{time.Unix(-1, 0), true},
	}
	for _, tt := range tests {
		h := newHost(t)
		h.l.now = func() time.Time { return tt.now }
		if tt.accept {
			if code, out := h.run("sarah", "10042"); code != 0 || out != wantOut {
				t.Errorf("at %v: exit %d, %q", tt.now, code, out)
			}
		} else {
			h.refused("check 4: the deadline has passed", "sarah", "10042")
		}
	}
	// A deadline of 0 is always past.
	h := newHost(t)
	h.writeKeys(keyfile.File{Account: "sarah", UID: 10042, Deadline: 0, Keys: []string{keyA}})
	h.refused("check 4", "sarah", "10042")
}

func TestCheck5Keys(t *testing.T) {
	head := "bunkhouse-keys 1\naccount sarah\nuid 10042\ndeadline 1798104600\n"
	tests := map[string]string{
		"padding missing":                        "key " + strings.TrimSuffix(keyA, "=") + "\n",
		"spare bits set":                         "key " + keyA[:len(keyA)-2] + "p=\n",
		"another type inside":                    "key ssh-ed25519 " + strings.SplitN(keyA, " ", 2)[1] + "\n",
		"a good key, then one that is cut short": "key " + keyB + "\nkey " + keyA[:len(keyA)-8] + "\n",
	}
	for name, lines := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.writeRaw(h.l.keysDir, "sarah", []byte(head+lines))
			h.refused("check 5", "sarah", "10042")
		})
	}
	// Check 5 comes after check 4: an expired file with a bad key is refused
	// for its deadline.
	h := newHost(t)
	h.writeRaw(h.l.keysDir, "sarah", []byte(strings.Replace(head, "1798104600", "1", 1)+"key ssh-ed25519 AAAA\n"))
	h.refused("check 4", "sarah", "10042")
}

func TestCheck6Table(t *testing.T) {
	tablePath := func(h *host) string { return h.l.tablePath }
	tests := map[string]struct {
		change func(h *host)
		args   []string
		why    string
	}{
		"no table": {func(h *host) {
			if err := os.Remove(tablePath(h)); err != nil {
				t.Fatal(err)
			}
		}, []string{"sarah", "10042"}, "check 6: table: missing"},
		"a table writable by others": {func(h *host) {
			if err := os.Chmod(tablePath(h), 0o646); err != nil {
				t.Fatal(err)
			}
		}, []string{"sarah", "10042"}, "check 6: table: writable"},
		"a table that is a symbolic link": {func(h *host) {
			other := filepath.Join(h.dir, "nss", "other")
			if err := os.Rename(tablePath(h), other); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, tablePath(h)); err != nil {
				t.Fatal(err)
			}
		}, []string{"sarah", "10042"}, "check 6: table: a symbolic link"},
		"a damaged table": {func(h *host) {
			b, err := os.ReadFile(tablePath(h))
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)-2] ^= 1
			h.writeRaw(filepath.Join(h.dir, "nss"), "table", b)
		}, []string{"sarah", "10042"}, "check 6: table: wrong checksum"},
		"a table of version 2": {func(h *host) {
			b, err := os.ReadFile(tablePath(h))
			if err != nil {
				t.Fatal(err)
			}
			b[8] = 2
			h.writeRaw(filepath.Join(h.dir, "nss"), "table", b)
		}, []string{"sarah", "10042"}, "version 2"},
		"the account is not in the table": {func(h *host) {
			h.writeTable(func(a []table.Account) []table.Account { return a[1:] })
		}, []string{"sarah", "10042"}, "no such account"},
		"the table gives another UID": {func(h *host) {
			h.writeTable(func(a []table.Account) []table.Account { a[0].UID = 10043; return a })
		}, []string{"sarah", "10042"}, "another UID"},
		// C4's example: a removed account whose keys file a fault left
		// behind. The table has its locked entry, login 2.
		"a keys file while the table says login 2": {func(h *host) {},
			[]string{"lou", "10050"}, "no login on this host"},
		"the table takes the login away": {func(h *host) {
			h.writeTable(func(a []table.Account) []table.Account { a[0].Login = false; return a })
		}, []string{"sarah", "10042"}, "no login on this host"},
		"no keys file for an account with a login": {func(h *host) {},
			[]string{"tim", "10060"}, "check 2: keys file: missing"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			tt.change(h)
			h.refused(tt.why, tt.args...)
		})
	}
}

func TestListed(t *testing.T) {
	members := []string{"a", "lou", "sarah", "tim"}
	for _, m := range members {
		if !listed(members, m) {
			t.Errorf("listed(%q) = false", m)
		}
	}
	for _, m := range []string{"", "b", "sara", "sarahh", "z"} {
		if listed(members, m) {
			t.Errorf("listed(%q) = true", m)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestStdoutFails(t *testing.T) {
	h := newHost(t)
	if code := h.l.main([]string{"sarah", "10042"}, failingWriter{}); code != 1 {
		t.Errorf("exit %d when stdout fails, want 1", code)
	}
}

// The reasons name a check and never carry the login name, which whoever
// connects chooses.
func TestReasonOmitsLoginName(t *testing.T) {
	h := newHost(t)
	for _, args := range [][]string{
		{"x\nsshd[1]: Accepted publickey for root", "10042"},
		{"accepted", "10042"},
	} {
		_, err := h.l.keys(args)
		if err == nil || strings.Contains(strings.ToLower(err.Error()), "accepted") {
			t.Errorf("%q: keys error %v", args, err)
		}
	}
}

// The program as sshd runs it on a host where none of the files exist:
// refused, and nothing on stdout.
func TestMainOnThisMachine(t *testing.T) {
	if _, err := os.Stat(table.Path); err == nil {
		t.Skip("this machine has a Bunkhouse table")
	}
	var stdout bytes.Buffer
	if code := Main([]string{"someone", "30000"}, &stdout); code != 1 || stdout.Len() != 0 {
		t.Errorf("Main = %d, stdout %q", code, stdout.String())
	}
}
