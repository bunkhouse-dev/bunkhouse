package load_test

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
)

// TestExample: the first-login example loads with no findings.
func TestExample(t *testing.T) {
	p, findings := load.Load(example(t))
	expect(t, findings)
	if len(p.People) != 1 || len(p.Groups) != 1 || len(p.Tags) != 1 || len(p.Hosts) != 1 || len(p.Keys) != 1 || len(p.RetiredIDs) != 6 || p.Admins == nil {
		t.Errorf("the example loaded as %+v", p)
	}
	if got := p.Keys[0].Keys[0].String(); got != edKey {
		t.Errorf("the key reads as %q, want %q without its comment", got, edKey)
	}
}

// rule is one change to the example and the findings it must give.
type rule struct {
	name   string
	change func(t *testing.T, m *memsource.Mem)
	want   []string
}

// replace makes a change that edits one file.
func replace(path, old, new string) func(*testing.T, *memsource.Mem) {
	return func(t *testing.T, m *memsource.Mem) { edit(t, m, path, old, new) }
}

// write makes a change that writes one file whole.
func write(path, content string) func(*testing.T, *memsource.Mem) {
	return func(t *testing.T, m *memsource.Mem) { m.WriteString(path, content) }
}

func runRules(t *testing.T, rules []rule) {
	t.Helper()
	for _, r := range rules {
		t.Run(r.name, func(t *testing.T) {
			m := example(t)
			r.change(t, m)
			_, findings := load.Load(m)
			expect(t, findings, r.want...)
		})
	}
}

// TestTree covers C1, "The tree".
func TestTree(t *testing.T) {
	runRules(t, []rule{
		{"admins.yaml missing", func(t *testing.T, m *memsource.Mem) { m.Remove("admins.yaml") }, []string{"admins.yaml:0 blocking 1"}},
		{"admins.chain.json missing", func(t *testing.T, m *memsource.Mem) { m.Remove("admins.chain.json") }, []string{"admins.chain.json:0 blocking 1"}},
		{"privileged.sig.json missing", func(t *testing.T, m *memsource.Mem) { m.Remove("privileged.sig.json") }, []string{"privileged.sig.json:0 blocking 1"}},
		{"optional files missing mean empty", func(t *testing.T, m *memsource.Mem) {
			for _, p := range []string{"retired-ids", "groups.yaml", "people", "machines"} {
				m.Remove(p)
			}
		}, nil},
		{"a named file that is a symlink", func(t *testing.T, m *memsource.Mem) { m.Symlink("people/people.yaml") }, []string{"people/people.yaml:0 blocking 1"}},
		{"a required file that is a symlink", func(t *testing.T, m *memsource.Mem) { m.Symlink("privileged.sig.json") }, []string{"privileged.sig.json:0 blocking 1", "privileged.sig.json:0 blocking 1"}},
		{"a tag file that is a symlink", func(t *testing.T, m *memsource.Mem) { m.Symlink("machines/gpu.yaml") }, []string{"machines/gpu.yaml:0 blocking 1"}},
		{"a named directory that is a symlink", func(t *testing.T, m *memsource.Mem) { m.Remove("people/keys"); m.Symlink("people/keys") }, []string{"people/keys:0 blocking 1"}},
		{"one of the five directories is a symlink", func(t *testing.T, m *memsource.Mem) { m.Remove("machines"); m.Symlink("machines") }, []string{"machines:0 blocking 1"}},
		{"one of the five directories is a file", write("secrets", "x\n"), []string{"secrets:0 blocking 1"}},
		{"a named file that is a directory", func(t *testing.T, m *memsource.Mem) { m.Remove("groups.yaml"); m.Mkdir("groups.yaml") }, []string{"groups.yaml:0 blocking 1"}},
		{"a named file that is a special file", func(t *testing.T, m *memsource.Mem) { m.Special("people/extras.yaml") }, []string{"people/extras.yaml:0 blocking 1"}},
		{"a symlink in dotfiles", func(t *testing.T, m *memsource.Mem) { m.Symlink("dotfiles/.bashrc") }, []string{"dotfiles/.bashrc:0 blocking 1"}},
		{"a special file in admin dotfiles", func(t *testing.T, m *memsource.Mem) { m.Special("people/admin-dotfiles/tim/.fifo") }, []string{"people/admin-dotfiles/tim/.fifo:0 blocking 1"}},
		{"other files at the root are ignored", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("build.toml", "x")
			m.Symlink("LINK")
			m.Special(".git/fifo")
			m.Mkdir(".github/workflows")
		}, nil},
		{"machines/notes.txt", write("machines/notes.txt", "x\n"), []string{"machines/notes.txt:0 blocking 1"}},
		{"CRLF line endings, as core.autocrlf writes them", func(t *testing.T, m *memsource.Mem) {
			data, _ := m.Read("groups.yaml")
			m.WriteString("groups.yaml", strings.ReplaceAll(string(data), "\n", "\r\n"))
		}, []string{"groups.yaml:0 blocking 1", "groups.yaml:1 blocking 1"}},
		{"a name Windows keeps for a device", write("people/keys/con.pub", edKey+"\n"), []string{"people/keys/con.pub:0 blocking 1"}},
		{"a device name with an extension, in a dotfile", write("dotfiles/Nul.txt", "x\n"), []string{"dotfiles/Nul.txt:0 blocking 1"}},
		{"a dotfile whose name ends in a dot", write("dotfiles/.vimrc.", "x\n"), []string{"dotfiles/.vimrc.:0 blocking 1"}},
		{"two dotfiles that differ only in case", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("dotfiles/.config/git/config", "x\n")
			m.WriteString("dotfiles/.Config/x", "x\n")
		}, []string{"dotfiles/.config/git/config:0 blocking 1"}},
		{"CRLF in a dotfile travels as it is", func(t *testing.T, m *memsource.Mem) { m.WriteString("dotfiles/.bashrc", "x\r\n") }, nil},
		{"a directory in machines", func(t *testing.T, m *memsource.Mem) { m.Mkdir("machines/old") }, []string{"machines/old:0 blocking 1"}},
		{"machines/.yaml", write("machines/.yaml", "x\n"), []string{"machines/.yaml:0 blocking 1"}},
		{"a .gitkeep in machines", write("machines/.gitkeep", ""), []string{"machines/.gitkeep:0 blocking 1"}},
		{"an unnamed file in people", write("people/notes.md", "x\n"), []string{"people/notes.md:0 blocking 1"}},
		{"an unnamed file in people/keys", write("people/keys/tim.txt", "x\n"), []string{"people/keys/tim.txt:0 blocking 1"}},
		{"people/keys/.pub", write("people/keys/.pub", "\n"), []string{"people/keys/.pub:0 blocking 1"}},
		{"a directory in people/keys", func(t *testing.T, m *memsource.Mem) { m.Mkdir("people/keys/old") }, []string{"people/keys/old:0 blocking 1"}},
		{"an .age file in people/admin-keys", write("people/admin-keys/tim.age", recipient+"\n"), []string{"people/admin-keys/tim.age:0 blocking 1"}},
		{"a file directly in people/admin-dotfiles", write("people/admin-dotfiles/.bashrc", "x\n"), []string{"people/admin-dotfiles/.bashrc:0 blocking 1"}},
		{"an unnamed file in secrets", write("secrets/hf-token.txt", "x\n"), []string{"secrets/hf-token.txt:0 blocking 1"}},
		{"an unnamed file in approvals", write("approvals/apr.txt", "x\n"), []string{"approvals/apr.txt:0 blocking 1"}},
		{"shares.yaml must be absent", write("shares.yaml", "schema: 1\n"), []string{"shares.yaml:0 blocking 1"}},
		{"a dotfile path of 8 segments", write("dotfiles/a/b/c/d/e/f/g/h", "x\n"), nil},
		{"a dotfile path of 9 segments", write("dotfiles/a/b/c/d/e/f/g/h/i", "x\n"), []string{"dotfiles/a/b/c/d/e/f/g/h:0 blocking 12"}},
		{"an admin dotfile path of 9 segments", write("people/admin-dotfiles/tim/a/b/c/d/e/f/g/h/i", "x\n"), []string{"people/admin-dotfiles/tim/a/b/c/d/e/f/g/h:0 blocking 12"}},
	})
}

// TestFilesRead: the files of secrets/, dotfiles/, people/dotfiles/,
// people/admin-dotfiles/, people/admin-keys/ and approvals/, sync.yaml,
// usernames.go, people/idp-groups.yaml and people/service-accounts.yaml are
// read, and the existence of each file that needs it is recorded.
func TestFilesRead(t *testing.T) {
	m := example(t)
	for _, path := range []string{
		"people/admin-dotfiles/tim/.bashrc", "people/admin-dotfiles/tim/.config/x",
		"dotfiles/.bashrc", "dotfiles/.config/git/config",
	} {
		m.WriteString(path, "x\n")
	}
	m.WriteString("usernames.go", "package usernames\n")
	m.WriteString("sync.yaml", "schema: 1\nprovider: google\ndomain: example.com\n")
	m.WriteString("people/idp-groups.yaml", "schema: 1\ngroups: {}\n")
	m.WriteString("people/service-accounts.yaml", "schema: 1\nservice_accounts:\n  batch-runner:\n    uid: 10043\n    name: \"Batch runner\"\n    status: active\n")
	m.WriteString("people/admin-keys/tim.pub", edKey+"\n")
	m.WriteString("approvals/apr-01jf3k9t7q2m8x4v6b0n5c1d2e.json", string(exampleTicketFile(t)))
	m.WriteString("approvals/revoked", "apr-01jf3k9t7q2m8x4v6b0n5c1d2e\n")
	m.WriteString("secrets/access.yaml", accessExample)
	m.Write("secrets/hf-token.sops.yaml", sopsExample(t))
	m.Mkdir("people/admin-dotfiles/sarah")
	m.WriteString("people/dotfiles/tim/.vimrc", "x\n")
	m.Mkdir("people/dotfiles/sarah")
	p, findings := load.Load(m)
	expect(t, findings)
	if !p.UsernamesGo || !p.SyncYAML || !p.IDPGroups || len(p.AdminKeyFiles) != 1 || p.AdminKeyFiles[0] != "tim" {
		t.Errorf("the files' existence was not recorded: %+v", p)
	}
	if len(p.AdminKeys) != 1 || len(p.Tickets) != 1 || len(p.Revoked) != 1 || p.SecretAccess == nil || len(p.SecretFiles) != 1 ||
		len(p.Dotfiles) != 2 || len(p.AdminDotfiles) != 2 || len(p.OwnDotfiles) != 2 || len(p.ServiceAccounts) != 1 {
		t.Errorf("the files that are read: %+v", p)
	}
	if !p.Has("sync.yaml") || p.Has("README.md") {
		t.Error("Has does not follow the files found")
	}
}

// TestServiceAccounts covers "people/service-accounts.yaml": uid, name and
// status are required, subid_start is optional, name follows the rule for
// a person's name, status is active or removed, and service_accounts is
// the last key, in block style, since the allocator appends to it. The file
// is people's, so it has no fixed form.
func TestServiceAccounts(t *testing.T) {
	const f = "people/service-accounts.yaml"
	c1 := "schema: 1\nservice_accounts:\n  batch-runner:\n    uid: 10043\n    name: \"Batch runner\"\n    status: active\n"
	runRules(t, []rule{
		{"C1's example", write(f, c1), nil},
		{"with a sub-ID block", write(f, strings.Replace(c1, "    status:", "    subid_start: 1881800704\n    status:", 1)), nil},
		{"removed, and quoted", write(f, strings.Replace(c1, "active", `"removed"`, 1)), nil},
		{"comments and blank lines", write(f, "# the robots\nschema: 1\n\nservice_accounts:\n  # nightly jobs\n  batch-runner:\n    uid: 10043   # from retired-ids\n    name: \"Batch runner\"\n    status: active\n"), nil},
		{"written {}", write(f, "schema: 1\nservice_accounts: {}\n"), nil},
		{"no uid", write(f, strings.Replace(c1, "    uid: 10043\n", "", 1)), []string{f + ":3 blocking 1"}},
		{"no name", write(f, strings.Replace(c1, "    name: \"Batch runner\"\n", "", 1)), []string{f + ":3 blocking 1"}},
		{"no status", write(f, strings.Replace(c1, "    status: active\n", "", 1)), []string{f + ":3 blocking 1"}},
		{"a status that is neither", write(f, strings.Replace(c1, "active", "suspended", 1)), []string{f + ":6 blocking 1"}},
		{"a uid that is text", write(f, strings.Replace(c1, "10043", `"10043"`, 1)), []string{f + ":4 blocking 1"}},
		{"a display name with a colon", write(f, strings.Replace(c1, "Batch runner", "Batch: runner", 1)), []string{f + ":5 blocking 1"}},
		{"an email, which only a person has", write(f, strings.Replace(c1, "    status:", "    email: \"ops@example.com\"\n    status:", 1)), []string{f + ":6 blocking 1"}},
		{"an entry that is not a mapping", write(f, "schema: 1\nservice_accounts:\n  batch-runner: x\n"), []string{f + ":3 blocking 1"}},
		{"no service_accounts key", write(f, "schema: 1\n"), []string{f + ":1 blocking 1"}},
		{"no schema", write(f, strings.Replace(c1, "schema: 1\n", "", 1)), []string{f + ":1 blocking 1"}},
		{"service_accounts not last", write(f, "service_accounts: {}\nschema: 1\n"), []string{f + ":1 blocking 1"}},
		{"four-space indentation", write(f, "schema: 1\nservice_accounts:\n    batch-runner:\n        uid: 10043\n        name: \"Batch runner\"\n        status: active\n"), []string{f + ":3 blocking 1"}},
	})
	m := example(t)
	m.WriteString(f, strings.Replace(c1, "    status:", "    subid_start: 1881800704\n    status:", 1))
	p, findings := load.Load(m)
	expect(t, findings)
	want := []load.ServiceAccount{{
		Pos: load.Pos{File: f, Line: 3, Column: 3}, Username: "batch-runner",
		UID:        load.Value[int64]{Pos: load.Pos{File: f, Line: 4, Column: 10}, V: 10043},
		SubIDStart: load.Value[int64]{Pos: load.Pos{File: f, Line: 6, Column: 18}, V: 1881800704},
		Name:       "Batch runner",
		Status:     load.Value[string]{Pos: load.Pos{File: f, Line: 7, Column: 13}, V: "active"},
	}}
	if !reflect.DeepEqual(p.ServiceAccounts, want) {
		t.Errorf("ServiceAccounts = %+v, want %+v", p.ServiceAccounts, want)
	}
	accounts := p.Accounts()
	if len(accounts) != 2 || accounts[0].Username != "tim" || accounts[0].Service || accounts[1].Username != "batch-runner" || !accounts[1].Service ||
		!accounts[1].Active() || accounts[1].SubIDStart.V != 1881800704 || accounts[1].UID.V != 10043 {
		t.Errorf("Accounts = %+v", accounts)
	}
}

// TestAdmins covers "admins.yaml".
func TestAdmins(t *testing.T) {
	const f = "admins.yaml"
	runRules(t, []rule{
		{"org_id form", replace(f, "org-7f3k2m9xq4", "org-7F3K2M9XQ4"), []string{f + ":2 blocking 1"}},
		{"org_id length", replace(f, "org-7f3k2m9xq4", "org-7f3k2m9xq"), []string{f + ":2 blocking 1"}},
		{"epoch starts at 1", replace(f, "epoch: 1", "epoch: 0"), []string{f + ":3 blocking 1"}},
		{"epoch is an integer", replace(f, "epoch: 1", `epoch: "1"`), []string{f + ":3 blocking 1"}},
		{"quorum at least 1", replace(f, "  approval: 1", "  approval: 0"), []string{f + ":7 blocking 1"}},
		{"quorum at most the admins", replace(f, "  privileged: 1", "  privileged: 2"), []string{f + ":6 blocking 1"}},
		{"quorum missing a key", replace(f, "  approval: 1\n", ""), []string{f + ":4 blocking 1"}},
		{"quorum not a mapping", replace(f, "quorum:\n  admins: 1\n  privileged: 1\n  approval: 1\n", "quorum: [1]\n"), []string{f + ":4 blocking 1"}},
		{"ttl.login at most 30d", replace(f, "login: 7d", "login: 31d"), []string{f + ":9 blocking 1"}},
		{"ttl.login of 30d", replace(f, "login: 7d", "login: 720h"), nil},
		{"ttl.privileged at least 5m", replace(f, "privileged: 24h", "privileged: 4m"), []string{f + ":10 blocking 1"}},
		{"ttl.privileged of 5m", replace(f, "privileged: 24h", "privileged: 5m"), nil},
		{"ttl.privileged at most ttl.login", replace(f, "privileged: 24h", "privileged: 8d"), []string{f + ":10 blocking 1"}},
		{"ttl a duration", replace(f, "login: 7d", "login: 7w"), []string{f + ":9 blocking 1"}},
		{"require_security_keys false", replace(f, "admins:\n", "require_security_keys: false\nadmins:\n"), []string{f + ":11 blocking 1"}},
		{"require_security_keys not a boolean", replace(f, "admins:\n", "require_security_keys: yes\nadmins:\n"), []string{f + ":11 blocking 1"}},
		{"require_security_keys with a plain key", replace(f, "admins:\n", "require_security_keys: true\nadmins:\n"), []string{f + ":15 blocking 1"}},
		{"require_security_keys with security keys", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, f, "admins:\n", "require_security_keys: true\nadmins:\n")
			edit(t, m, f, edKey+" laptop", skEdKey+" yubikey-1\"\n      - \""+skEcKey)
		}, nil},
		{"each of the four types", replace(f, edKey+" laptop", edKey+"\"\n      - \""+ecKey+"\"\n      - \""+skEdKey+"\"\n      - \""+skEcKey), nil},
		{"RSA", replace(f, edKey, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ=="), []string{f + ":14 blocking 1"}},
		{"a key twice in the file", replace(f, "admins:\n  tim:\n", "admins:\n  priya:\n    keys:\n      - \""+edKey+" other comment\"\n  tim:\n"), []string{f + ":17 blocking 1"}},
		{"keys not a list", replace(f, "    keys:\n      - \""+edKey+" laptop\"\n", "    keys: \""+edKey+"\"\n"), []string{f + ":13 blocking 1"}},
		{"an admin that is not a mapping", replace(f, "  tim:\n    keys:\n      - \""+edKey+" laptop\"\n", "  tim: []\n"), []string{f + ":12 blocking 1"}},
		{"admins not a mapping", replace(f, "admins:\n  tim:\n    keys:\n      - \""+edKey+" laptop\"\n", "admins: []\n"), []string{f + ":11 blocking 1"}},
		{"an admin with an unknown key", replace(f, "    keys:\n", "    email: \"ana@example.com\"\n    keys:\n"), []string{f + ":13 blocking 1"}},
		{"an unknown top-level key", replace(f, "epoch: 1\n", "epoch: 1\nversion: 3\n"), []string{f + ":4 blocking 1"}},
		{"a missing top-level key", replace(f, "epoch: 1\n", ""), []string{f + ":1 blocking 1"}},
		{"schema is the first key", replace(f, "schema: 1\norg_id: org-7f3k2m9xq4\n", "org_id: org-7f3k2m9xq4\nschema: 1\n"), []string{f + ":1 blocking 1"}},
		{"a bundle key that is not Ed25519", replace(f, bundleKey, "AAAA"), []string{f + ":17 blocking 1"}},
		{"a bundle key of small order", replace(f, bundleKey, zero32), []string{f + ":17 blocking 1"}},
		{"one Ed25519 key under two names", appendTo2(f, "  build-2027-03:\n    ed25519: \""+bundleKey+"\"\n    not_after: 2027-06-01T00:00:00Z\n"), []string{f + ":20 blocking 1"}},
		{"not_after missing", replace(f, "    not_after: 2027-03-01T00:00:00Z\n", ""), []string{f + ":16 blocking 1"}},
		{"not_after not a timestamp", replace(f, "2027-03-01T00:00:00Z", "2027-03-01"), []string{f + ":18 blocking 1"}},
		{"bundle_keys is not last", func(t *testing.T, m *memsource.Mem) {
			appendTo(t, m, f, "epoch_note: x\n")
		}, []string{f + ":15 blocking 1", f + ":19 blocking 1"}},
		{"bundle_keys indented four spaces", replace(f, "  build-2026-12:\n    ed25519: \""+bundleKey+"\"\n    not_after: 2027-03-01T00:00:00Z\n", "    build-2026-12:\n      ed25519: \""+bundleKey+"\"\n      not_after: 2027-03-01T00:00:00Z\n"), []string{f + ":16 blocking 1"}},
		{"a bundle key's fields indented four spaces", replace(f, "    ed25519: \""+bundleKey+"\"\n    not_after: 2027-03-01T00:00:00Z\n", "      ed25519: \""+bundleKey+"\"\n      not_after: 2027-03-01T00:00:00Z\n"), []string{f + ":17 blocking 1"}},
		{"bundle_keys written {}", replace(f, "bundle_keys:\n  build-2026-12:\n    ed25519: \""+bundleKey+"\"\n    not_after: 2027-03-01T00:00:00Z\n", "bundle_keys: {}\n"), nil},
		{"a bundle key that is not a mapping", replace(f, "  build-2026-12:\n    ed25519: \""+bundleKey+"\"\n    not_after: 2027-03-01T00:00:00Z\n", "  build-2026-12: x\n"), []string{f + ":16 blocking 1"}},
		{"not YAML of the profile", write(f, "schema: 1\norg_id: &a x\n"), []string{f + ":2 blocking 1"}},
	})
}

// appendTo2 makes a change that appends text to one file.
func appendTo2(path, text string) func(*testing.T, *memsource.Mem) {
	return func(t *testing.T, m *memsource.Mem) { appendTo(t, m, path, text) }
}

// TestKeyLines covers the key lines of people/keys/ and admins.yaml, and
// C2's "Keys are parsed, never passed through".
func TestKeyLines(t *testing.T) {
	const f = "people/keys/tim.pub"
	edBase64 := strings.TrimPrefix(edKey, "ssh-ed25519 ")
	ecBase64 := strings.TrimPrefix(ecKey, "ecdsa-sha2-nistp256 ")
	runRules(t, []rule{
		{"blank lines and comments are ignored", write(f, "\n# a comment\n\n"+edKey+"\n#"+ecKey+"\n"), nil},
		{"a key with no comment", write(f, edKey+"\n"), nil},
		{"a comment that is not ASCII", write(f, edKey+" ordinateur de Zoë\n"), nil},
		{"an empty file", write(f, ""), nil},
		{"each allowed type", write(f, edKey+"\n"+ecKey+"\n"+skEdKey+"\n"+skEcKey+"\n"), nil},
		{"RSA", write(f, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== x\n"), []string{f + ":1 blocking 1"}},
		{"an options field", write(f, `from="10.0.0.1" `+edKey+"\n"), []string{f + ":1 blocking 1"}},
		{"an options field with no value", write(f, "no-pty,no-agent-forwarding "+edKey+"\n"), []string{f + ":1 blocking 1"}},
		{"a type and no key", write(f, "ssh-ed25519\n"), []string{f + ":1 blocking 1"}},
		{"two spaces after the type", write(f, "ssh-ed25519  "+edBase64+"\n"), []string{f + ":1 blocking 1"}},
		{"a space after the key", write(f, edKey+" \n"), []string{f + ":1 blocking 1"}},
		{"a line that starts with a space", write(f, " "+edKey+"\n"), []string{f + ":1 blocking 1"}},
		{"base64 with no padding", write(f, strings.TrimSuffix(ecKey, "=")+"\n"), []string{f + ":1 blocking 1"}},
		{"not base64", write(f, "ssh-ed25519 !!!!\n"), []string{f + ":1 blocking 1"}},
		{"a type that differs from the key's", write(f, "ssh-ed25519 "+ecBase64+"\n"), []string{f + ":1 blocking 1"}},
		{"base64 that holds no key", write(f, "ssh-ed25519 AAAA\n"), []string{f + ":1 blocking 1"}},
		{"bytes after the key", write(f, "ssh-ed25519 "+withTrailing(edBase64)+"\n"), []string{f + ":1 blocking 1"}},
		{"an Ed25519 key of small order", write(f, smallOrderKey()+"\n"), []string{f + ":1 blocking 1"}},
		{"a key on two lines", write(f, edKey+" laptop\n"+ecKey+"\n"+edKey+" desktop\n"), []string{f + ":3 blocking 1"}},
		{"a tab", write(f, edKey+"\tlaptop\n"), []string{f + ":1 blocking 1"}},
		{"a carriage return", write(f, edKey+"\r\n"), []string{f + ":0 blocking 1", f + ":1 blocking 1"}},
		{"no final newline", write(f, edKey), []string{f + ":1 blocking 1"}},
		{"a byte order mark", write(f, "\ufeff"+edKey+"\n"), []string{f + ":1 blocking 1"}},
		{"not UTF-8", write(f, edKey+" \xff\n"), []string{f + ":1 blocking 1"}},
		{"a control character", write(f, edKey+" a\x01b\n"), []string{f + ":1 blocking 1"}},
		{"a direction override", write(f, edKey+" a\u202eb\n"), []string{f + ":1 blocking 1"}},
		{"a line separator", write(f, edKey+" a\u2028b\n"), []string{f + ":1 blocking 1"}},
		{"a byte order mark inside", write(f, edKey+" a\ufeffb\n"), []string{f + ":1 blocking 1"}},
		{"a noncharacter", write(f, edKey+" a\uffffb\n"), []string{f + ":1 blocking 1"}},
		{"a C1 control character", write(f, edKey+" a\u0085b\n"), []string{f + ":1 blocking 1"}},
		{"too large to read", write(f, strings.Repeat("#", load.MaxFileSize+1)), []string{f + ":0 blocking 1"}},
	})
}

// withTrailing returns a key's base64 with four zero bytes after the key.
func withTrailing(b64 string) string {
	blob, _ := decode(b64)
	return encode(append(blob, 0, 0, 0, 0))
}

// TestRecipients covers people/keys/<username>.age.
func TestRecipients(t *testing.T) {
	const f = "people/keys/tim.age"
	other := "age1" + strings.Repeat("q", 58)
	runRules(t, []rule{
		{"recipients", write(f, "# laptop\n"+recipient+"\n\n"+other+"\n"), nil},
		{"not a recipient", write(f, "age1abc\n"), []string{f + ":1 blocking 1"}},
		{"a character outside the alphabet", write(f, "age1"+strings.Repeat("b", 58)+"\n"), []string{f + ":1 blocking 1"}},
		{"a comment after the recipient", write(f, recipient+" laptop\n"), []string{f + ":1 blocking 1"}},
		{"a recipient on two lines", write(f, recipient+"\n"+recipient+"\n"), []string{f + ":2 blocking 1"}},
		{"no final newline", write(f, recipient), []string{f + ":1 blocking 1"}},
	})
}

// TestRetiredIDs covers the form of retired-ids.
func TestRetiredIDs(t *testing.T) {
	const f = "retired-ids"
	runRules(t, []rule{
		{"C1's lines", write(f, "uid 10042 sarah 2026-12-17\nsubid 1881800704 sarah 2026-12-17\ngid 40107 ml-research 2026-12-17\nhost_key "+hostKey+" gpu-3 2026-12-16\nage_recipient "+recipient+" gpu-3 2026-12-16\ntag gpu protected 2026-12-16\n"), nil},
		{"three fields", write(f, "uid 10000 tim\n"), []string{f + ":1 blocking 1"}},
		{"two spaces", write(f, "uid  10000 tim 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"a blank line", write(f, "uid 10000 tim 2026-12-17\n\n"), []string{f + ":2 blocking 1"}},
		{"a comment", write(f, "# ids\n"), []string{f + ":1 blocking 1"}},
		{"a date that does not exist", write(f, "uid 10000 tim 2026-02-30\n"), []string{f + ":1 blocking 1"}},
		{"a date in another form", write(f, "uid 10000 tim 2026-1-7\n"), []string{f + ":1 blocking 1"}},
		{"an ID with a leading zero", write(f, "uid 010000 tim 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"an ID that is not a number", write(f, "gid 4o100 eng 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"an empty ID", write(f, "gid  eng 2026-12-17 x\n"), []string{f + ":1 blocking 1"}},
		{"an ID over 2^53 - 1", write(f, "subid 9007199254740992 tim 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"an ID of 17 digits", write(f, "subid 10000000000000000 tim 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"an unknown kind", write(f, "user 10000 tim 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"a tag with no kind", write(f, "tag dev dev-1 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"a host key that is not one", write(f, "host_key ed25519:AAAA dev-1 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"a recipient that is not one", write(f, "age_recipient age1x dev-1 2026-12-17\n"), []string{f + ":1 blocking 1"}},
		{"a tab", write(f, "uid\t10000 tim 2026-12-17\n"), []string{f + ":1 blocking 1"}},
	})
}

// TestPeople covers "people/people.yaml" and its fixed form.
func TestPeople(t *testing.T) {
	const f = "people/people.yaml"
	sarah := "  sarah:\n    uid: 10042\n    subid_start: 1881800704\n    name: \"Sarah Chen\"\n    email: \"sarah@example.com\"\n    idp_id: \"118234567890123456789\"\n    status: \"active\"\n"
	runRules(t, []rule{
		{"every key", appendTo2(f, sarah), nil},
		{"a removed person", appendTo2(f, strings.Replace(sarah, `"active"`, "\"removed\"\n    removed_at: \"2026-12-17T09:30:00Z\"", 1)), nil},
		{"removed with no removed_at", appendTo2(f, strings.Replace(sarah, `"active"`, `"removed"`, 1)), []string{f + ":8 blocking 1"}},
		{"active with removed_at", appendTo2(f, sarah+"    removed_at: \"2026-12-17T09:30:00Z\"\n"), []string{f + ":15 blocking 1"}},
		{"removed_at not a timestamp", appendTo2(f, strings.Replace(sarah, `"active"`, "\"removed\"\n    removed_at: \"2026-12-17\"", 1)), []string{f + ":15 blocking 1"}},
		{"a status that is neither", replace(f, `"active"`, `"suspended"`), []string{f + ":7 blocking 1"}},
		{"a display name with a colon", replace(f, `"Tim"`, `"Tim: admin"`), []string{f + ":6 blocking 1"}},
		{"a display name of 129 bytes", replace(f, `"Tim"`, `"`+strings.Repeat("é", 64)+`x"`), []string{f + ":6 blocking 1"}},
		{"a display name of 128 bytes", replace(f, `"Tim"`, `"`+strings.Repeat("é", 64)+`"`), nil},
		{"an empty display name", replace(f, `"Tim"`, `""`), []string{f + ":6 blocking 1"}},
		{"a display name with a quote and a backslash", replace(f, `"Tim"`, `"Tim \"T\" \\ B"`), nil},
		{"a display name in single quotes", replace(f, `"Tim"`, `'Tim'`), []string{f + ":6 blocking 1"}},
		{"a display name that is a list", replace(f, `"Tim"`, `[Tim]`), []string{f + ":6 blocking 1"}},
		{"an email with no @", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "sarah.example.com", 1)), []string{f + ":12 blocking 1"}},
		{"an email with two @", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "sarah@x@example.com", 1)), []string{f + ":12 blocking 1"}},
		{"an email with a space", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "sarah chen@example.com", 1)), []string{f + ":12 blocking 1"}},
		{"an email with nothing before the @", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "@example.com", 1)), []string{f + ":12 blocking 1"}},
		{"an email of 2 characters", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "a@", 1)), []string{f + ":12 blocking 1"}},
		{"an email of 3 characters", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "a@b", 1)), nil},
		{"an email of 255 characters", appendTo2(f, strings.Replace(sarah, "sarah@example.com", strings.Repeat("a", 250)+"@b.cd", 1)), []string{f + ":12 blocking 1"}},
		{"an email that is not ASCII", appendTo2(f, strings.Replace(sarah, "sarah@example.com", "zoë@example.com", 1)), []string{f + ":12 blocking 1"}},
		{"an idp_id with a space", appendTo2(f, strings.Replace(sarah, "118234567890123456789", "1182 3456", 1)), []string{f + ":13 blocking 1"}},
		{"an idp_id of 65 characters", appendTo2(f, strings.Replace(sarah, "118234567890123456789", strings.Repeat("1", 65), 1)), []string{f + ":13 blocking 1"}},
		{"an idp_id unquoted", appendTo2(f, strings.Replace(sarah, `"118234567890123456789"`, "118234567890123456789", 1)), []string{f + ":13 blocking 1"}},
		{"no subid_start", replace(f, "    subid_start: 1879048192\n", ""), []string{f + ":3 blocking 1"}},
		{"an unknown key", replace(f, "    status:", "    shell: \"/bin/zsh\"\n    status:"), []string{f + ":7 blocking 1"}},
		{"a person that is not a mapping", write(f, "schema: 1\npeople:\n  tim: x\n"), []string{f + ":3 blocking 1"}},
		{"people written {}", write(f, "schema: 1\npeople: {}\n"), nil},
		{"no people key", write(f, "schema: 1\n"), []string{f + ":1 blocking 1"}},
		{"people in the wrong order", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, f, "people:\n", "people:\n"+strings.Replace(sarah, "10042", "9999", 1))
		}, nil},
		{"fixed form: ascending uid", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, f, "people:\n", "people:\n"+sarah)
		}, []string{f + ":3 blocking 1"}},
		{"fixed form: a comment", replace(f, "people:\n", "people: # everyone\n"), []string{f + ":2 blocking 1"}},
		{"fixed form: a comment before schema", replace(f, "schema: 1\n", "# people\nschema: 1\n"), []string{f + ":1 blocking 1"}},
		{"fixed form: a blank line", appendTo2(f, "\n"), []string{f + ":8 blocking 1"}},
		{"fixed form: a trailing space", replace(f, "uid: 10000", "uid: 10000 "), []string{f + ":4 blocking 1"}},
		{"fixed form: status unquoted", replace(f, `"active"`, `active`), []string{f + ":7 blocking 1"}},
		{"fixed form: keys out of order", replace(f, "    name: \"Tim\"\n    status: \"active\"\n", "    status: \"active\"\n    name: \"Tim\"\n"), []string{f + ":6 blocking 1"}},
		{"fixed form: four-space indentation", write(f, "schema: 1\npeople:\n    tim:\n        uid: 10000\n        subid_start: 1879048192\n        name: \"Tim\"\n        status: \"active\"\n"), []string{f + ":3 blocking 1"}},
		{"fixed form: {} for an empty list of people", write(f, "schema: 1\npeople:\n"), []string{f + ":2 blocking 1"}},
		{"fixed form: flow style is not written for people", write(f, "schema: 1\npeople: {}\n"), nil},
	})
}

// TestGroups covers "groups.yaml".
func TestGroups(t *testing.T) {
	const f = "groups.yaml"
	runRules(t, []rule{
		{"C1's example", write(f, "schema: 1\ngroups:\n  atlas:\n    gid: 40102\n    members: [user:sarah, group:ml-platform]\n  ml-readers:\n    gid: 40112\n    members: [group:ml-research, group:ml-platform]\n"), nil},
		{"members in block style", replace(f, "    members: [user:tim]\n", "    members:\n      - user:tim\n"), nil},
		{"no members", replace(f, "    members: [user:tim]\n", ""), []string{f + ":3 blocking 1"}},
		{"no members written []", replace(f, "[user:tim]", "[]"), nil},
		{"a member that is not a reference", replace(f, "[user:tim]", "[tim]"), []string{f + ":5 blocking 5"}},
		{"a member that is a tag", replace(f, "[user:tim]", "[tag:dev]"), []string{f + ":5 blocking 5"}},
		{"a member twice", replace(f, "[user:tim]", "[user:tim, user:tim]"), []string{f + ":5 blocking 1"}},
		{"members not a list", replace(f, "[user:tim]", "user:tim"), []string{f + ":5 blocking 1"}},
		{"a gid that is a string", replace(f, "gid: 40100", `gid: "40100"`), []string{f + ":4 blocking 1"}},
		{"a group that is a list", write(f, "schema: 1\ngroups:\n  engineering: []\n"), []string{f + ":3 blocking 1"}},
		{"groups written {}", write(f, "schema: 1\ngroups: {}\n"), nil},
		{"no groups key", write(f, "schema: 1\n"), []string{f + ":1 blocking 1"}},
		{"groups not last", write(f, "schema: 1\ngroups: {}\nnote: x\n"), []string{f + ":2 blocking 1", f + ":3 blocking 1"}},
		{"members a block sequence in its key's column", replace(f, "    members: [user:tim]\n", "    members:\n    - user:tim\n"), []string{f + ":6 blocking 1"}},
	})
}

// TestExtras covers "people/extras.yaml".
func TestExtras(t *testing.T) {
	const f = "people/extras.yaml"
	const c1 = "schema: 1\npeople:\n  tim:\n    shell: /usr/bin/zsh\n    dotfiles:\n      repo: \"https://git.example.com/tim/dotfiles\"\n      method: chezmoi                   # chezmoi | yadm | stow | install.sh\n"
	runRules(t, []rule{
		{"C1's example", write(f, c1), nil},
		{"an empty entry", write(f, "schema: 1\npeople:\n  tim: {}\n"), nil},
		{"each method", write(f, "schema: 1\npeople:\n  a:\n    dotfiles:\n      repo: \"https://x.example/a\"\n      method: yadm\n  b:\n    dotfiles:\n      repo: \"https://x.example/b\"\n      method: stow\n  c:\n    dotfiles:\n      repo: \"https://x.example/c\"\n      method: install.sh\n"), nil},
		{"a shell that is not absolute", write(f, "schema: 1\npeople:\n  tim:\n    shell: zsh\n"), []string{f + ":4 blocking 1"}},
		{"a shell of 65 characters", write(f, "schema: 1\npeople:\n  tim:\n    shell: /"+strings.Repeat("a", 64)+"\n"), []string{f + ":4 blocking 1"}},
		{"a shell with a space", write(f, "schema: 1\npeople:\n  tim:\n    shell: \"/bin/my shell\"\n"), []string{f + ":4 blocking 1"}},
		{"a repo over http", write(f, strings.Replace(c1, "https://", "http://", 1)), []string{f + ":6 blocking 1"}},
		{"a repo with a port", write(f, strings.Replace(c1, "git.example.com", "git.example.com:8443", 1)), nil},
		{"a repo on an IPv6 address", write(f, strings.Replace(c1, "git.example.com", "[2001:db8::1]", 1)), nil},
		{"a repo with a space", write(f, strings.Replace(c1, "tim/dotfiles", "tim/dot files", 1)), []string{f + ":6 blocking 1"}},
		{"a repo with no host", write(f, strings.Replace(c1, "https://git.example.com/tim/dotfiles", "https:///tim", 1)), []string{f + ":6 blocking 1"}},
		{"a repo that does not parse", write(f, strings.Replace(c1, "https://git.example.com/tim/dotfiles", "https://%zz", 1)), []string{f + ":6 blocking 1"}},
		{"a repo of 201 characters", write(f, strings.Replace(c1, "dotfiles\"", strings.Repeat("d", 173)+"\"", 1)), []string{f + ":6 blocking 1"}},
		{"a repo of 200 characters", write(f, strings.Replace(c1, "dotfiles\"", strings.Repeat("d", 172)+"\"", 1)), nil},
		{"a method outside the four", write(f, strings.Replace(c1, "method: chezmoi", "method: git", 1)), []string{f + ":7 blocking 1"}},
		{"dotfiles with no method", write(f, strings.Replace(c1, "      method: chezmoi                   # chezmoi | yadm | stow | install.sh\n", "", 1)), []string{f + ":5 blocking 1"}},
		{"dotfiles not a mapping", write(f, "schema: 1\npeople:\n  tim:\n    dotfiles: []\n"), []string{f + ":4 blocking 1"}},
		{"an unknown key", write(f, "schema: 1\npeople:\n  tim:\n    editor: vim\n"), []string{f + ":4 blocking 1"}},
		{"an entry that is not a mapping", write(f, "schema: 1\npeople:\n  tim: zsh\n"), []string{f + ":3 blocking 1"}},
		{"people not a mapping", write(f, "schema: 1\npeople: []\n"), []string{f + ":2 blocking 1"}},
		{"no people key", write(f, "schema: 1\n"), []string{f + ":1 blocking 1"}},
		{"not YAML of the profile", write(f, "schema: 1\npeople: ~\n"), []string{f + ":2 blocking 1"}},
	})
}

// TestTagFiles covers the types of "machines/<tag>.yaml".
func TestTagFiles(t *testing.T) {
	const f = "machines/dev.yaml"
	runRules(t, []rule{
		{"C1's protected tag", write("machines/gpu.yaml", "# machines/gpu.yaml\nschema: 1\nkind: protected\nlogin: [group:ml-research, group:ml-platform]\nstanding_admins: [user:tim]\nallowed_local_groups: [render]\nlocal_groups:\n  render: [group:ml-research]\naddons: [postgres-roles]\n"), nil},
		{"C1's admin-only tag", write("machines/inference.yaml", "# machines/inference.yaml\nschema: 1\nkind: protected\nadmin_only: true\nstanding_admins: [user:priya, user:tim]\n"), nil},
		{"C1's delegated tag", write(f, "# machines/dev.yaml\nschema: 1\nkind: delegated\nlogin: [group:engineering]\nsudo: [group:engineering]\nlocal_groups:\n  docker: [group:engineering]\naddons: [postgres-roles]\n"), nil},
		{"a tag file with no kind", write("machines/gpu.yaml", "schema: 1\n"), nil},
		{"a kind that is neither", replace(f, "kind: delegated", "kind: shared"), []string{f + ":2 blocking 1"}},
		{"an unknown key", appendTo2(f, "owners: [user:tim]\n"), []string{f + ":5 blocking 1"}},
		{"login with a tag", replace(f, "login: [group:engineering]", "login: [tag:gpu]"), []string{f + ":3 blocking 5"}},
		{"standing_admins with a group", write("machines/gpu.yaml", "schema: 1\nstanding_admins: [group:ops]\n"), []string{"machines/gpu.yaml:2 blocking 5"}},
		{"admin_only quoted", write("machines/gpu.yaml", "schema: 1\nadmin_only: \"true\"\n"), []string{"machines/gpu.yaml:2 blocking 1"}},
		{"allowed_local_groups not a list", write("machines/gpu.yaml", "schema: 1\nallowed_local_groups: render\n"), []string{"machines/gpu.yaml:2 blocking 1"}},
		{"allowed_local_groups twice", write("machines/gpu.yaml", "schema: 1\nallowed_local_groups: [render, render]\n"), []string{"machines/gpu.yaml:2 blocking 1"}},
		{"local_groups not a mapping", appendTo2(f, "local_groups: [docker]\n"), []string{f + ":5 blocking 1"}},
		{"addons not a list", appendTo2(f, "addons: postgres-roles\n"), []string{f + ":5 blocking 1"}},
		{"shared folders", appendTo2(f, "shared_folders:\n  - path: /data/ml-research\n    group: group:ml-research\n    needs_mount: /data\n    read_only_for: group:interns\n  - path: /scratch/ml\n    group: group:ml-research\n"), nil},
		{"user limits", appendTo2(f, "user_limits:\n  memory: 64G\n  cpus: 16\n  tasks: 4096\n"), nil},
		{"a fraction of a CPU, in quotes", appendTo2(f, "user_limits:\n  cpus: \"0.5\"\n"), nil},
		{"a fraction of a CPU, without quotes", appendTo2(f, "user_limits:\n  cpus: 0.5\n"), []string{f + ":6 blocking 1"}},
		{"memory without a unit", appendTo2(f, "user_limits:\n  memory: 68719476736\n"), []string{f + ":6 blocking 1"}},
		{"memory in lowercase", appendTo2(f, "user_limits:\n  memory: \"64g\"\n"), []string{f + ":6 blocking 1"}},
		{"tasks in quotes", appendTo2(f, "user_limits:\n  tasks: \"4096\"\n"), []string{f + ":6 blocking 1"}},
		{"a limit C1 does not give", appendTo2(f, "user_limits:\n  disk: 10G\n"), []string{f + ":6 blocking 1"}},
		{"user limits empty", appendTo2(f, "user_limits: {}\n"), []string{f + ":5 blocking 1"}},
		{"user limits not a mapping", appendTo2(f, "user_limits: [64G]\n"), []string{f + ":5 blocking 1"}},
		{"a shared folder under /home", appendTo2(f, "shared_folders:\n  - path: /home/ml\n    group: group:ml-research\n"), []string{f + ":6 blocking 1"}},
		{"a shared folder with ..", appendTo2(f, "shared_folders:\n  - path: /data/../etc\n    group: group:ml-research\n"), []string{f + ":6 blocking 1"}},
		{"a shared folder without a group", appendTo2(f, "shared_folders:\n  - path: /data/ml\n"), []string{f + ":6 blocking 1"}},
		{"a shared folder for a user", appendTo2(f, "shared_folders:\n  - path: /data/ml\n    group: user:tim\n"), []string{f + ":7 blocking 5"}},
		{"a shared folder with a mode", appendTo2(f, "shared_folders:\n  - path: /data/ml\n    group: group:ml\n    mode: 0777\n"), []string{f + ":8 blocking 1"}},
		{"needs_mount below the folder", appendTo2(f, "shared_folders:\n  - path: /data/ml\n    group: group:ml\n    needs_mount: /data/ml/x\n"), []string{f + ":8 blocking 1"}},
		{"read-only for its own group", appendTo2(f, "shared_folders:\n  - path: /data/ml\n    group: group:ml\n    read_only_for: group:ml\n"), []string{f + ":8 blocking 1"}},
		{"a shared folder inside another", appendTo2(f, "shared_folders:\n  - path: /data/ml\n    group: group:ml\n  - path: /data/ml/x\n    group: group:ml\n"), []string{f + ":8 blocking 1"}},
		{"seventeen shared folders", appendTo2(f, "shared_folders:\n"+func() string {
			var b strings.Builder
			for i := range 17 {
				b.WriteString("  - {path: /data/f" + strconv.Itoa(i) + ", group: group:ml}\n")
			}
			return b.String()
		}()), []string{f + ":6 blocking 1"}},
		{"the YAML profile", write(f, "schema: 1\nkind: {a: b}\n"), []string{f + ":2 blocking 1"}},
	})
}

// fetchKey and rsaFetchKey are public keys as lines of authorized_keys:
// the second is GitHub's RSA host key.
const (
	fetchKey    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"
	rsaFetchKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk="
)

// TestEnrolled covers "machines/enrolled.yaml".
func TestEnrolled(t *testing.T) {
	const f = "machines/enrolled.yaml"
	other := "  dev-2:\n    host_key: \"ed25519:" + bundleKey + "\"\n    age_recipient: age1" + strings.Repeat("q", 58) + "\n    tags: [tag:dev]\n    enrolled_at: 2026-12-18T09:30:00Z\n"
	runRules(t, []rule{
		{"a second host", appendTo2(f, other), nil},
		{"a host key with no prefix", replace(f, "ed25519:E3jd", "E3jd"), []string{f + ":4 blocking 1"}},
		{"a host key that is not 32 bytes", replace(f, hostKey, "ed25519:AAAA"), []string{f + ":4 blocking 1"}},
		{"a host key of small order", replace(f, hostKey, "ed25519:"+zero32), []string{f + ":4 blocking 1"}},
		{"two hosts with one host key", appendTo2(f, strings.Replace(other, bundleKey, strings.TrimPrefix(hostKey, "ed25519:"), 1)), []string{f + ":9 blocking 1"}},
		{"two hosts with one recipient", appendTo2(f, strings.Replace(other, "age1"+strings.Repeat("q", 58), recipient, 1)), []string{f + ":10 blocking 1"}},
		{"a recipient that is not one", replace(f, "age_recipient: "+recipient, "age_recipient: age1xyz"), []string{f + ":5 blocking 1"}},
		{"tags with a user", replace(f, "[tag:dev]", "[user:tim]"), []string{f + ":6 blocking 5"}},
		{"no enrolled_at", replace(f, "    enrolled_at: 2026-12-17T09:30:00Z\n", ""), []string{f + ":3 blocking 1"}},
		{"enrolled_at quoted", replace(f, "2026-12-17T09:30:00Z", `"2026-12-17T09:30:00Z"`), nil},
		{"enrolled_at with an offset", replace(f, "2026-12-17T09:30:00Z", "2026-12-17T09:30:00+01:00"), []string{f + ":7 blocking 1"}},
		{"a host that is not a mapping", write(f, "schema: 1\nhosts:\n  dev-1: []\n"), []string{f + ":3 blocking 1"}},
		{"hosts written {}", write(f, "schema: 1\nhosts: {}\n"), nil},
		{"no hosts key", write(f, "schema: 1\n"), []string{f + ":1 blocking 1"}},
		{"hosts not last", appendTo2(f, "note: x\n"), []string{f + ":2 blocking 1", f + ":8 blocking 1"}},
		{"a fetch_key", appendTo2(f, "    fetch_key: \""+fetchKey+" bunkhouse dev-1\"\n"), nil},
		{"a fetch_key that is not a key", appendTo2(f, "    fetch_key: \"ssh-ed25519 AAAA\"\n"), []string{f + ":8 blocking 1"}},
		{"a fetch_key of another type", appendTo2(f, "    fetch_key: \""+rsaFetchKey+"\"\n"), []string{f + ":8 blocking 1"}},
		{"a fetch_key with options", appendTo2(f, "    fetch_key: \"no-pty "+fetchKey+"\"\n"), []string{f + ":8 blocking 1"}},
		{"two hosts with one fetch_key", appendTo2(f, "    fetch_key: \""+fetchKey+"\"\n"+other+"    fetch_key: \""+fetchKey+" other\"\n"), []string{f + ":14 blocking 1"}},
		{"a host indented three spaces", write(f, "schema: 1\nhosts:\n   dev-1: {}\n"), []string{f + ":3 blocking 1", f + ":3 blocking 1", f + ":3 blocking 1", f + ":3 blocking 1", f + ":3 blocking 1"}},
	})
}
