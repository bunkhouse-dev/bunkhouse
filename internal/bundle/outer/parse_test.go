package outer

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// The C2 example parses, builds to canonical bytes, and both round trips
// hold.
func TestC2Example(t *testing.T) {
	p, err := Parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if p.OrgID != "org-7f3k2m9xq4" || p.Epoch != 1 || p.Serial != 4812 || p.SourceID != "a1381420c5e7" {
		t.Errorf("header: %+v", p)
	}
	if len(p.OwnDotfiles) != 1 || p.OwnDotfiles[0].Username != "sarah" || len(p.OwnDotfiles[0].Files) != 1 ||
		p.OwnDotfiles[0].Files[0].Path != ".vimrc" || string(p.OwnDotfiles[0].Files[0].Content) != "set number\nsyntax on\n" {
		t.Errorf("own dotfiles: %+v", p.OwnDotfiles)
	}
	if len(p.Accounts) != 4 || len(p.Groups) != 5 || len(p.Tags) != 3 || len(p.Secrets) != 3 || len(p.Approvals) != 1 {
		t.Errorf("counts: %d accounts, %d groups, %d tags, %d secrets, %d approvals",
			len(p.Accounts), len(p.Groups), len(p.Tags), len(p.Secrets), len(p.Approvals))
	}
	sarah := p.Accounts[2]
	if sarah.Username != "sarah" || sarah.UID != 10042 || sarah.SubIDStart != 1881800704 || sarah.Shell != "/usr/bin/zsh" ||
		sarah.Dotfiles == nil || sarah.Dotfiles.Method != MethodChezmoi {
		t.Errorf("sarah: %+v", sarah)
	}
	if p.Accounts[0].SubIDStart != 0 || p.Accounts[0].Keys != nil || !p.Accounts[0].Service || sarah.Service {
		t.Errorf("batch-runner: %+v", p.Accounts[0])
	}
	if p.Accounts[1].Gecos != "Priya Rāman" {
		t.Errorf("gecos outside ASCII: %q", p.Accounts[1].Gecos)
	}
	dev, gpu, inference := p.Tags[0], p.Tags[1], p.Tags[2]
	if dev.Delegated == nil || !slices.Equal(dev.Delegated.Addons, []string{AddonPostgresRoles}) {
		t.Errorf("dev: %+v", dev)
	}
	if gpu.Delegated != nil || inference.Delegated != nil || inference.Login != nil || inference.LocalGroups != nil {
		t.Errorf("protected tags: %+v %+v", gpu, inference)
	}
	if gpu.UserLimits == nil || *gpu.UserLimits != (UserLimits{MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096}) || dev.UserLimits != nil {
		t.Errorf("user limits: gpu %+v, dev %+v", gpu.UserLimits, dev.UserLimits)
	}
	if len(p.Lineage) != 1 || p.Lineage[0].LastCarried != 1797413700 ||
		string(p.Lineage[0].Snapshot) != `{"domain":"bunkhouse-privileged-policy-v1","policy_serial":17}` {
		t.Errorf("lineage: %+v", p.Lineage)
	}
	if got := signing.HashOf(p.Approvals[0].Payload).String(); got != "sha256:fc38b8cfc7ec47761728f83128ffbe0be8f03531b390237547f35744ccc0e1f1" {
		t.Errorf("the ticket is not C2's worked example: %s", got)
	}

	b, err := Build(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signing.Decode(b, signing.Rules{MaxBytes: signing.MaxBundleFile, Unicode: true, Canonical: true}); err != nil {
		t.Errorf("Build is not canonical: %v", err)
	}
	again, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, again) {
		t.Errorf("parse of build differs:\n%+v\n%+v", p, again)
	}
	b2, err := Build(again)
	if err != nil || !bytes.Equal(b, b2) {
		t.Errorf("build of parse differs: %v", err)
	}
}

// ruleCase changes one thing in the fixture and names the path the error must
// point at.
type ruleCase struct {
	name   string
	change func(signing.Value) signing.Value
	path   string // the error's Path; "" for the payload as a whole
	reason string // a part of the error's text
}

func setTo(nv signing.Value, path ...any) func(signing.Value) signing.Value {
	return func(v signing.Value) signing.Value { return set(v, nv, path...) }
}

func remove(path ...any) func(signing.Value) signing.Value {
	return func(v signing.Value) signing.Value { return del(v, path...) }
}

func both(fs ...func(signing.Value) signing.Value) func(signing.Value) signing.Value {
	return func(v signing.Value) signing.Value {
		for _, f := range fs {
			v = f(v)
		}
		return v
	}
}

func b64(s string) signing.String { return signing.String(signing.EncodeBase64([]byte(s))) }

// ownFiles returns n dotfiles of size bytes each, sorted by path.
func ownFiles(n, size int) signing.Array {
	files := make(signing.Array, n)
	for i := range files {
		files[i] = signing.Object{
			{Name: "path", Value: signing.String(fmt.Sprintf("f%03d", i))},
			{Name: "mode", Value: signing.Int(420)},
			{Name: "content", Value: signing.String(signing.EncodeBase64(bytes.Repeat([]byte{byte(i)}, size)))},
		}
	}
	return files
}

func ticketEnvelope(id string) signing.Value {
	return signing.Object{
		{Name: "payload", Value: b64(`{"approval_id":"` + id + `"}`)},
		{Name: "signatures", Value: signing.Array{}},
	}
}

// accountEntry is an account entry with the given name and uid.
func accountEntry(name string, uid int64) signing.Object {
	return signing.Object{
		{Name: "username", Value: signing.String(name)},
		{Name: "uid", Value: signing.Int(uid)},
		{Name: "gecos", Value: signing.String(name)},
		{Name: "shell", Value: signing.String("/bin/bash")},
		{Name: "status", Value: signing.String("active")},
		{Name: "keys", Value: signing.Array{}},
	}
}

func adminFile(content []byte) signing.Object {
	return signing.Object{
		{Name: "hash", Value: signing.String(signing.HashOf(content).String())},
		{Name: "content", Value: signing.String(signing.EncodeBase64(content))},
	}
}

// Every rule of the outer table, one change each. C2, Reject, drop or skip:
// "Any rule of the outer table is broken" rejects the bundle.
func TestRules(t *testing.T) {
	tooManyApprovals := make(signing.Array, MaxApprovals+1)
	for i := range tooManyApprovals {
		tooManyApprovals[i] = ticketEnvelope(fmt.Sprintf("apr-%026d", i))
	}
	tooManyKeys := make(signing.Array, MaxKeys+1)
	for i := range tooManyKeys {
		tooManyKeys[i] = signing.String(genEd25519(i))
	}
	slices.SortFunc(tooManyKeys, func(a, b signing.Value) int {
		return strings.Compare(string(a.(signing.String)), string(b.(signing.String)))
	})
	tooManyFiles := make(signing.Array, MaxDotfiles+1)
	for i := range tooManyFiles {
		tooManyFiles[i] = signing.Object{
			{Name: "path", Value: signing.String(fmt.Sprintf("f%04d", i))},
			{Name: "mode", Value: signing.Int(420)},
			{Name: "content", Value: signing.String("")},
		}
	}
	big := bytes.Repeat([]byte{'x'}, 2<<20+1)
	bigFiles := signing.Array{
		signing.Object{{Name: "path", Value: signing.String("a")}, {Name: "mode", Value: signing.Int(420)}, {Name: "content", Value: signing.String(signing.EncodeBase64(big))}},
		signing.Object{{Name: "path", Value: signing.String("b")}, {Name: "mode", Value: signing.Int(420)}, {Name: "content", Value: signing.String(signing.EncodeBase64(big))}},
	}
	var manyAdminFiles signing.Array
	for i := range MaxAdminDotfileTotal/MaxAdminDotfile + 1 {
		content := bytes.Repeat([]byte{byte(i)}, MaxAdminDotfile)
		manyAdminFiles = append(manyAdminFiles, adminFile(content))
	}
	slices.SortFunc(manyAdminFiles, func(a, b signing.Value) int {
		return strings.Compare(string(get(a, "hash").(signing.String)), string(get(b, "hash").(signing.String)))
	})
	adminLow, adminHigh := adminFile([]byte("a")), adminFile([]byte("b"))
	if get(adminLow, "hash").(signing.String) > get(adminHigh, "hash").(signing.String) {
		adminLow, adminHigh = adminHigh, adminLow
	}
	shortKey := sshKey(keyEd25519, make([]byte, 31))
	smallOrder := sshKey(keyEd25519, append([]byte{1}, make([]byte, 31)...))
	smallOrderSK := sshKey(keyEd25519SK, make([]byte, 32), []byte("ssh:"))
	point := p256Point(t, "ec", 0)
	compressed := append([]byte{2 + point[64]&1}, point[1:33]...)
	offCurve := slices.Clone(point)
	offCurve[64] ^= 1
	edPoint := ed25519Point("ed", 0)

	cases := []ruleCase{
		// The value rules.
		{"a byte after the object", nil, "", "after the object"},
		{"an unknown member", setTo(signing.Int(1), "extra"), "", `unknown member "extra"`},
		{"a missing member", remove("secrets"), "", `missing member "secrets"`},
		{"a null", setTo(signing.Null{}, "serial"), "", "null, which is not allowed"},
		{"an account is an object", setTo(signing.String("x"), "accounts", 0), "accounts[0]", "want an object"},
		{"accounts is an array", setTo(signing.Object{}, "accounts"), "accounts", "want an array"},
		{"dotfiles is an object", setTo(signing.Array{}, "dotfiles"), "dotfiles", "want an object"},
		{"a member is a string", setTo(signing.Array{signing.Int(1)}, "groups", 0, "members"), "groups[0].members[0]", "want a string"},
		{"gecos is a string", setTo(signing.Bool(true), "accounts", 2, "gecos"), "accounts[2].gecos", "want a string"},
		{"ASCII only outside gecos", setTo(signing.String("/bin/zsh\u00e9"), "accounts", 0, "shell"), "accounts[0].shell", "not a shell"},

		// Header.
		{"format is 1", setTo(signing.Int(2), "format"), "format", "only format"},
		{"format is an integer", setTo(signing.String("1"), "format"), "format", "want an integer"},
		{"org id", setTo(signing.String("org-7F3K2M9XQ4"), "org_id"), "org_id", "not an org id"},
		{"org id length", setTo(signing.String("org-7f3k2m9xq"), "org_id"), "org_id", "not an org id"},
		{"epoch at least 1", setTo(signing.Int(0), "epoch"), "epoch", "at least 1"},
		{"serial at least 1", setTo(signing.Int(0), "serial"), "serial", "at least 1"},
		{"issued_at is an integer", setTo(signing.String("now"), "issued_at"), "issued_at", "want an integer"},
		{"source id characters", setTo(signing.String("a b"), "source_id"), "source_id", "not a source id"},
		{"source id length", setTo(signing.String(strings.Repeat("a", 129)), "source_id"), "source_id", "not a source id"},
		{"source id empty", setTo(signing.String(""), "source_id"), "source_id", "not a source id"},
		{"admins_head is a hash", setTo(signing.String("sha256:5D0C0F3E8A41152C8789140A1960F46A8D13BBC8B2C66881B19CEA9B17687FD8"), "admins_head"), "admins_head", "hash"},

		// lineage.
		{"lineage is an array", setTo(signing.Object{}, "lineage"), "lineage", "want an array"},
		{"at most 1,024 lineage entries", setTo(manyLineage(signing.MaxLineage+1), "lineage"), "lineage", "over the limit of 1024"},
		{"a lineage entry is an object", setTo(signing.String("x"), "lineage", 0), "lineage[0]", "want an object"},
		{"a lineage entry has its members", setTo(signing.Int(1), "lineage", 0, "policy_serial"), "lineage[0]", `unknown member "policy_serial"`},
		{"a lineage entry has a snapshot", remove("lineage", 0, "snapshot"), "lineage[0]", `missing member "snapshot"`},
		{"a lineage snapshot is base64", setTo(signing.String("e30"), "lineage", 0, "snapshot"), "lineage[0].snapshot", "base64"},
		{"a lineage snapshot within its limit", setTo(signing.String(signing.EncodeBase64(make([]byte, signing.MaxSnapshot+1))), "lineage", 0, "snapshot"), "lineage[0].snapshot", "4 MiB"},
		{"last_carried is an integer", setTo(signing.String("1797413700"), "lineage", 0, "last_carried"), "lineage[0].last_carried", "want an integer"},

		// privileged.
		{"privileged is an envelope", setTo(signing.Int(1), "privileged", "extra"), "privileged", "unknown member"},
		{"privileged within its limit", setTo(signing.String(signing.EncodeBase64(make([]byte, signing.MaxSnapshot+1))), "privileged", "payload"), "privileged", "limit"},
		{"privileged signatures sorted", setTo(signing.Array{get(fixtureValue(t), "privileged", "signatures", 0), get(fixtureValue(t), "privileged", "signatures", 0)}, "privileged", "signatures"), "privileged", "signatures[1]"},

		// approvals.
		{"at most 256 tickets", setTo(tooManyApprovals, "approvals"), "approvals", "over the limit"},
		{"a ticket is an envelope", setTo(signing.String("x"), "approvals", 0), "approvals[0]", "an envelope is an object"},
		{"a ticket within its limit", setTo(signing.String(signing.EncodeBase64(make([]byte, signing.MaxTicket+1))), "approvals", 0, "payload"), "approvals[0]", "limit"},
		{"a ticket payload is a payload", setTo(b64(`{"approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2e"} `), "approvals", 0, "payload"), "approvals[0]", "after the object"},
		{"a ticket payload has approval_id", setTo(b64(`{"id":"x"}`), "approvals", 0, "payload"), "approvals[0]", "approval_id"},
		{"approval id alphabet", setTo(ticketEnvelope("apr-01jf3k9t7q2m8x4v6b0n5c1d2u"), "approvals", 0), "approvals[0]", "not an approval id"},
		{"approval id is ASCII", setTo(ticketEnvelope("apr-01jf3k9t7q2m8x4v6b0n5c1d2\u00e9"), "approvals", 0), "approvals[0]", "not printable ASCII"},
		{"tickets sorted", setTo(signing.Array{ticketEnvelope("apr-11111111111111111111111111"), ticketEnvelope("apr-00000000000000000000000000")}, "approvals"), "approvals[1]", "sorted by approval_id"},
		{"no two tickets share an approval_id", setTo(signing.Array{ticketEnvelope("apr-00000000000000000000000000"), ticketEnvelope("apr-00000000000000000000000000")}, "approvals"), "approvals[1]", "no two share"},

		// accounts.
		{"accounts sorted", setTo(signing.Array{accountEntry("zed", 10100), accountEntry("amy", 10101)}, "accounts"), "accounts[1]", "sorted by username"},
		{"no two accounts share a username", setTo(signing.Array{accountEntry("amy", 10100), accountEntry("amy", 10101)}, "accounts"), "accounts[1]", "no two share"},
		{"no two accounts share a uid", setTo(signing.Int(10042), "accounts", 3, "uid"), "accounts[3]", "also the uid"},
		{"no two accounts share a subid_start", setTo(signing.Int(1881800704), "accounts", 3, "subid_start"), "accounts[3]", "also that of"},
		{"an account has exactly its members", setTo(signing.String("sarah@example.com"), "accounts", 2, "email"), "accounts[2]", `unknown member "email"`},
		{"gecos is required", remove("accounts", 2, "gecos"), "accounts[2]", `missing member "gecos"`},
		{"username pattern", setTo(signing.String("Sarah"), "accounts", 2, "username"), "accounts[2].username", "not a username"},
		{"username length", setTo(signing.String("s"+strings.Repeat("a", 26)), "accounts", 2, "username"), "accounts[2].username", "not a username"},
		{"no -admin username (R2)", setTo(signing.String("tim-admin"), "accounts", 3, "username"), "accounts[3].username", "-admin"},
		{"no bunkhouse- username", setTo(signing.String("bunkhouse-x"), "accounts", 0, "username"), "accounts[0].username", "bunkhouse-"},
		{"no systemd- username", setTo(signing.String("systemd-x"), "accounts", 3, "username"), "accounts[3].username", "systemd-"},
		{"uid below 10000", setTo(signing.Int(9999), "accounts", 3, "uid"), "accounts[3].uid", "outside 10000-24999"},
		{"uid of an admin account (R2)", setTo(signing.Int(25001), "accounts", 3, "uid"), "accounts[3].uid", "outside 10000-24999"},
		{"uid 25000 (R2)", setTo(signing.Int(25000), "accounts", 3, "uid"), "accounts[3].uid", "outside 10000-24999"},
		{"uid of a group", setTo(signing.Int(40100), "accounts", 3, "uid"), "accounts[3].uid", "outside 10000-24999"},
		{"uid is an integer", setTo(signing.String("10001"), "accounts", 3, "uid"), "accounts[3].uid", "want an integer"},
		{"subid_start below the base", setTo(signing.Int(1879048192-65536), "accounts", 3, "subid_start"), "accounts[3].subid_start", "not 1879048192"},
		{"subid_start off a block", setTo(signing.Int(1879048192+1), "accounts", 3, "subid_start"), "accounts[3].subid_start", "not 1879048192"},
		{"subid_start above the last block", setTo(signing.Int(2147287040+65536), "accounts", 3, "subid_start"), "accounts[3].subid_start", "not 1879048192"},
		{"subid_start of 0", setTo(signing.Int(0), "accounts", 3, "subid_start"), "accounts[3].subid_start", "not 1879048192"},
		{"gecos empty", setTo(signing.String(""), "accounts", 2, "gecos"), "accounts[2].gecos", "1 to 128 bytes"},
		{"gecos 129 bytes", setTo(signing.String(strings.Repeat("\u00e9", 64)+"a"), "accounts", 2, "gecos"), "accounts[2].gecos", "1 to 128 bytes"},
		{"gecos colon", setTo(signing.String("Sarah: Chen"), "accounts", 2, "gecos"), "accounts[2].gecos", "colon"},
		{"shell pattern", setTo(signing.String("bin/bash"), "accounts", 2, "shell"), "accounts[2].shell", "not a shell"},
		{"shell length", setTo(signing.String("/"+strings.Repeat("a", 64)), "accounts", 2, "shell"), "accounts[2].shell", "not a shell"},
		{"shell of a slash", setTo(signing.String("/"), "accounts", 2, "shell"), "accounts[2].shell", "not a shell"},
		{"status", setTo(signing.String("locked"), "accounts", 2, "status"), "accounts[2].status", "not active or removed"},
		{"at most 16 keys", setTo(tooManyKeys, "accounts", 2, "keys"), "accounts[2].keys", "over the limit"},
		{"keys sorted", setTo(strs(genEd25519(0), genEd25519SK(0)), "accounts", 2, "keys"), "accounts[2].keys[1]", "sorted"},
		{"keys without duplicates", setTo(strs(genEd25519(0), genEd25519(0)), "accounts", 2, "keys"), "accounts[2].keys[1]", "sorted"},
		{"no keys when removed", setTo(signing.String("removed"), "accounts", 2, "status"), "accounts[2].keys", "removed account has no keys"},
		{"dotfiles has repo and method", remove("accounts", 2, "dotfiles", "method"), "accounts[2].dotfiles", `missing member "method"`},
		{"dotfiles method", setTo(signing.String("rsync"), "accounts", 2, "dotfiles", "method"), "accounts[2].dotfiles.method", "not chezmoi"},
		{"repo is https", setTo(signing.String("http://git.example.com/sarah/dotfiles"), "accounts", 2, "dotfiles", "repo"), "accounts[2].dotfiles.repo", "https://"},
		{"repo has a host", setTo(signing.String("https:///sarah"), "accounts", 2, "dotfiles", "repo"), "accounts[2].dotfiles.repo", "a host"},
		{"repo has no credential", setTo(signing.String("https://sarah:hunter2@git.example.com/d"), "accounts", 2, "dotfiles", "repo"), "accounts[2].dotfiles.repo", "user name"},
		{"repo length", setTo(signing.String("https://git.example.com/"+strings.Repeat("a", 177)), "accounts", 2, "dotfiles", "repo"), "accounts[2].dotfiles.repo", "at most 200"},
		{"repo has no space", setTo(signing.String("https://git.example.com/a b"), "accounts", 2, "dotfiles", "repo"), "accounts[2].dotfiles.repo", "no space"},

		// Login keys. C2, Encodings.
		{"key with a comment", setTo(strs(genEd25519(0)+" sarah@laptop"), "accounts", 2, "keys"), "accounts[2].keys[0]", "base64"},
		{"key with two spaces", setTo(strs(strings.Replace(genEd25519(0), " ", "  ", 1)), "accounts", 2, "keys"), "accounts[2].keys[0]", "base64"},
		{"key without padding", setTo(strs(strings.TrimRight(genEd25519SK(0), "=")), "accounts", 2, "keys"), "accounts[2].keys[0]", "base64"},
		{"key of another type", setTo(strs("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ=="), "accounts", 2, "keys"), "accounts[2].keys[0]", "not a type of login key"},
		{"key type mismatch", setTo(strs(keyEd25519SK+" "+strings.SplitN(genEd25519(0), " ", 2)[1]), "accounts", 2, "keys"), "accounts[2].keys[0]", "type inside"},
		{"key with a trailing key", setTo(strs(sshKey(keyEd25519, edPoint, []byte("more"))), "accounts", 2, "keys"), "accounts[2].keys[0]", "bytes follow"},
		{"key cut short", setTo(strs(shortKey), "accounts", 2, "keys"), "accounts[2].keys[0]", "32 bytes"},
		{"key of small order", setTo(strs(smallOrder), "accounts", 2, "keys"), "accounts[2].keys[0]", "small order"},
		{"security key of small order", setTo(strs(smallOrderSK), "accounts", 2, "keys"), "accounts[2].keys[0]", "small order"},
		{"security key without application", setTo(strs(sshKey(keyEd25519SK, edPoint)), "accounts", 2, "keys"), "accounts[2].keys[0]", "application"},
		{"ECDSA key on another curve", setTo(strs(sshKey(keyECDSA, []byte("nistp384"), point)), "accounts", 1, "keys"), "accounts[1].keys[0]", "nistp256"},
		{"ECDSA point compressed", setTo(strs(sshKey(keyECDSA, []byte("nistp256"), compressed)), "accounts", 1, "keys"), "accounts[1].keys[0]", "uncompressed"},
		{"ECDSA point off the curve", setTo(strs(sshKey(keyECDSA, []byte("nistp256"), offCurve)), "accounts", 1, "keys"), "accounts[1].keys[0]", "uncompressed"},

		// groups.
		{"groups sorted", setTo(get(fixtureValue(t), "groups", 0), "groups", 2), "groups[2]", "sorted by name"},
		{"group name pattern", setTo(signing.String("Data"), "groups", 0, "name"), "groups[0].name", "not a group name"},
		{"group name length", setTo(signing.String("a"+strings.Repeat("b", 32)), "groups", 0, "name"), "groups[0].name", "not a group name"},
		{"no -admin group", setTo(signing.String("data-admin"), "groups", 0, "name"), "groups[0].name", "-admin"},
		{"no bunkhouse- group", setTo(signing.String("bunkhouse-people"), "groups", 0, "name"), "groups[0].name", "bunkhouse-"},
		{"no systemd- group", setTo(signing.String("systemd-journal"), "groups", 4, "name"), "groups[4].name", "systemd-"},
		{"no group with an account's name", setTo(signing.String("priya"), "groups", 4, "name"), "groups[4].name", "name of an account"},
		{"gid below 40100", setTo(signing.Int(40099), "groups", 0, "gid"), "groups[0].gid", "outside 40100-59999"},
		{"gid of bunkhouse-people", setTo(signing.Int(40000), "groups", 0, "gid"), "groups[0].gid", "outside 40100-59999"},
		{"gid of an admin account (R2)", setTo(signing.Int(25001), "groups", 0, "gid"), "groups[0].gid", "outside 40100-59999"},
		{"gid above 59999", setTo(signing.Int(60000), "groups", 0, "gid"), "groups[0].gid", "outside 40100-59999"},
		{"no two groups share a gid", setTo(signing.Int(40108), "groups", 1, "gid"), "groups[1].gid", "also the gid"},
		{"group members from accounts", setTo(strs("priya", "zed"), "groups", 0, "members"), "groups[0].members[1]", "not the username"},
		{"group lists an admin account", setTo(strs("priya", "tim-admin"), "groups", 0, "members"), "groups[0].members[1]", "not the username"},
		{"group members sorted", setTo(strs("tim", "priya"), "groups", 1, "members"), "groups[1].members[1]", "sorted"},
		{"group members without duplicates", setTo(strs("priya", "priya"), "groups", 1, "members"), "groups[1].members[1]", "sorted"},

		// tags.
		{"tags sorted", setTo(get(fixtureValue(t), "tags", 0), "tags", 2), "tags[2]", "sorted by name"},
		{"tag name pattern", setTo(signing.String("Dev"), "tags", 0, "name"), "tags[0].name", "not a tag name"},
		{"login from accounts", setTo(strs("zed"), "tags", 1, "login"), "tags[1].login[0]", "not the username"},
		{"login sorted", setTo(strs("sarah", "priya"), "tags", 1, "login"), "tags[1].login[1]", "sorted"},
		{"login is required", remove("tags", 2, "login"), "tags[2]", `missing member "login"`},
		{"sudo without addons", setTo(strs(), "tags", 1, "sudo"), "tags[1]", "both sudo and addons"},
		{"addons without sudo", remove("tags", 0, "sudo"), "tags[0]", "both sudo and addons"},
		{"sudo from accounts", setTo(strs("tim-admin"), "tags", 0, "sudo"), "tags[0].sudo[0]", "not the username"},
		{"sudo sorted", setTo(strs("tim", "sarah"), "tags", 0, "sudo"), "tags[0].sudo[1]", "sorted"},
		{"add-on name", setTo(strs("Redis_roles"), "tags", 0, "addons"), "tags[0].addons[0]", "add-on name"},
		{"addons sorted", setTo(strs("postgres-roles", "mysql-roles"), "tags", 0, "addons"), "tags[0].addons[1]", "sorted"},
		{"local_groups is required", remove("tags", 2, "local_groups"), "tags[2]", `missing member "local_groups"`},
		{"user limits that set nothing", setTo(signing.Object{}, "tags", 1, "user_limits"), "tags[1].user_limits", "sets no limit"},
		{"user limits with a limit C2 does not list", setTo(limits("disk_max", 1<<30), "tags", 1, "user_limits"), "tags[1].user_limits", "disk_max"},
		{"memory_max below 256M", setTo(limits("memory_max", 256<<20-1), "tags", 1, "user_limits"), "tags[1].user_limits.memory_max", "256M to 1024T"},
		{"memory_max above 1024T", setTo(limits("memory_max", 1024<<40+1), "tags", 1, "user_limits"), "tags[1].user_limits.memory_max", "256M to 1024T"},
		{"cpu_quota of 0", setTo(limits("cpu_quota", 0), "tags", 1, "user_limits"), "tags[1].user_limits.cpu_quota", "0.01 to 4096"},
		{"cpu_quota above 4096 CPUs", setTo(limits("cpu_quota", 409601), "tags", 1, "user_limits"), "tags[1].user_limits.cpu_quota", "0.01 to 4096"},
		{"tasks_max below 64", setTo(limits("tasks_max", 63), "tags", 1, "user_limits"), "tags[1].user_limits.tasks_max", "64 to 4194304"},
		{"tasks_max as a string", setTo(signing.Object{{Name: "tasks_max", Value: signing.String("4096")}}, "tags", 1, "user_limits"), "tags[1].user_limits.tasks_max", "want an integer"},
		{"service false", setTo(signing.Bool(false), "accounts", 0, "service"), "accounts[0].service", "want true"},
		{"service a string", setTo(signing.String("true"), "accounts", 0, "service"), "accounts[0].service", "want true"},
		{"shared folders without sudo", setTo(signing.Array{folder("/data/a", "data")}, "tags", 1, "shared_folders"), "tags[1].shared_folders", "in the snapshot"},
		{"shared folders empty", setTo(signing.Array{}, "tags", 0, "shared_folders"), "tags[0].shared_folders", "1 to 16"},
		{"shared folder under /home", setTo(signing.Array{folder("/home/a", "data")}, "tags", 0, "shared_folders"), "tags[0].shared_folders[0].path", "/data, /srv"},
		{"shared folder group from groups", setTo(signing.Array{folder("/data/a", "staff")}, "tags", 0, "shared_folders"), "tags[0].shared_folders[0].group", "not the name of an entry in groups"},
		{"shared folders sorted", setTo(signing.Array{folder("/srv/a", "data"), folder("/data/a", "data")}, "tags", 0, "shared_folders"), "tags[0].shared_folders[1].path", "sorted by path"},
		{"shared folder inside another", setTo(signing.Array{folder("/data/a", "data"), folder("/data/a/b", "data")}, "tags", 0, "shared_folders"), "tags[0].shared_folders[1].path", "inside"},
		{"shared folder needs_mount below it", setTo(signing.Array{append(folder("/data/a", "data"), signing.Member{Name: "needs_mount", Value: signing.String("/data/a/b")})}, "tags", 0, "shared_folders"),
			"tags[0].shared_folders[0].needs_mount", "above it"},
		{"shared folder read-only for its own group", setTo(signing.Array{append(folder("/data/a", "data"), signing.Member{Name: "read_only_for", Value: signing.String("data")})}, "tags", 0, "shared_folders"),
			"tags[0].shared_folders[0].read_only_for", "own group"},
		{"shared folder with a gid", setTo(signing.Array{append(folder("/data/a", "data"), signing.Member{Name: "gid", Value: signing.Int(40108)})}, "tags", 0, "shared_folders"),
			"tags[0].shared_folders[0]", "gid"},
		{"local group pattern", setTo(signing.String("Docker"), "tags", 0, "local_groups", 0, "group"), "tags[0].local_groups[0].group", "not a local group name"},
		{"local group not a managed group", setTo(signing.String("engineering"), "tags", 0, "local_groups", 0, "group"), "tags[0].local_groups[0].group", "managed group"},
		{"local group not an account's", setTo(signing.String("sarah"), "tags", 0, "local_groups", 0, "group"), "tags[0].local_groups[0].group", "name of an account"},
		{"local group not bunkhouse-", setTo(signing.String("bunkhouse-people"), "tags", 0, "local_groups", 0, "group"), "tags[0].local_groups[0].group", "bunkhouse-"},
		{"local groups sorted", setTo(signing.Array{get(fixtureValue(t), "tags", 0, "local_groups", 0), get(fixtureValue(t), "tags", 0, "local_groups", 0)}, "tags", 0, "local_groups"), "tags[0].local_groups[1]", "sorted by group"},
		{"local group members from accounts", setTo(strs("zed"), "tags", 1, "local_groups", 0, "members"), "tags[1].local_groups[0].members[0]", "not the username"},
		{"local group has exactly its members", remove("tags", 1, "local_groups", 0, "members"), "tags[1].local_groups[0]", `missing member "members"`},

		// secrets.
		{"secrets sorted", setTo(get(fixtureValue(t), "secrets", 0), "secrets", 2), "secrets[2]", "sorted by name"},
		{"secret name pattern", setTo(signing.String("hf_token"), "secrets", 1, "name"), "secrets[1].name", "not a secret name"},
		{"sops is base64", setTo(signing.String("not base64!"), "secrets", 1, "sops"), "secrets[1].sops", "base64"},
		{"sops within 1 MiB", setTo(signing.String(signing.EncodeBase64(make([]byte, MaxSecretFile+1))), "secrets", 1, "sops"), "secrets[1].sops", "at most 1 MiB"},

		// dotfiles.
		{"dotfiles is required", remove("dotfiles"), "", `missing member "dotfiles"`},
		{"dotfiles has only files", setTo(signing.Array{}, "dotfiles", "dirs"), "dotfiles", `unknown member "dirs"`},
		{"at most 1,000 dotfiles", setTo(tooManyFiles, "dotfiles", "files"), "dotfiles.files", "over the limit"},
		{"dotfiles at most 4 MiB", setTo(bigFiles, "dotfiles", "files"), "dotfiles.files[1].content", "all dotfiles together are at most 4 MiB"},
		{"dotfiles sorted", setTo(signing.Array{get(fixtureValue(t), "dotfiles", "files", 0), get(fixtureValue(t), "dotfiles", "files", 0)}, "dotfiles", "files"), "dotfiles.files[1]", "sorted by path"},
		{"dotfile path ..", setTo(signing.String("../.bashrc"), "dotfiles", "files", 0, "path"), "dotfiles.files[0].path", "none of them . or .."},
		{"dotfile path .", setTo(signing.String("./.bashrc"), "dotfiles", "files", 0, "path"), "dotfiles.files[0].path", "none of them . or .."},
		{"dotfile path absolute", setTo(signing.String("/etc/passwd"), "dotfiles", "files", 0, "path"), "dotfiles.files[0].path", "none of them . or .."},
		{"dotfile path 9 segments", setTo(signing.String("a/b/c/d/e/f/g/h/i"), "dotfiles", "files", 0, "path"), "dotfiles.files[0].path", "1 to 8"},
		{"dotfile segment 65", setTo(signing.String(strings.Repeat("a", 65)), "dotfiles", "files", 0, "path"), "dotfiles.files[0].path", "1 to 64"},
		{"dotfile path characters", setTo(signing.String(".config/a b"), "dotfiles", "files", 0, "path"), "dotfiles.files[0].path", "1 to 64"},
		{"dotfile mode", setTo(signing.Int(0o600), "dotfiles", "files", 0, "mode"), "dotfiles.files[0].mode", "not 420 or 493"},
		{"dotfile content is base64", setTo(signing.String("@@"), "dotfiles", "files", 0, "content"), "dotfiles.files[0].content", "base64"},

		// dotfiles.accounts.
		{"own dotfiles not empty", setTo(signing.Array{}, "dotfiles", "accounts"), "dotfiles.accounts", "left out"},
		{"own dotfiles of an unknown account", setTo(signing.String("zed"), "dotfiles", "accounts", 0, "username"), "dotfiles.accounts[0].username", "not the username of an active entry"},
		{"own dotfiles of a removed account", both(
			setTo(signing.String("removed"), "accounts", 2, "status"),
			setTo(signing.Array{}, "accounts", 2, "keys")), "dotfiles.accounts[0].username", "not the username of an active entry"},
		{"own dotfiles of an admin account", setTo(signing.String("tim-admin"), "dotfiles", "accounts", 0, "username"), "dotfiles.accounts[0].username", "username"},
		{"own dotfiles sorted by username", setTo(signing.Array{
			get(fixtureValue(t), "dotfiles", "accounts", 0),
			signing.Object{{Name: "username", Value: signing.String("priya")}, {Name: "files", Value: ownFiles(1, 1)}},
		}, "dotfiles", "accounts"), "dotfiles.accounts[1]", "sorted by username"},
		{"own dotfiles have exactly their members", remove("dotfiles", "accounts", 0, "files"), "dotfiles.accounts[0]", `missing member "files"`},
		{"own dotfiles at least one file", setTo(signing.Array{}, "dotfiles", "accounts", 0, "files"), "dotfiles.accounts[0].files", "1 to 64"},
		{"own dotfiles at most 64 files", setTo(ownFiles(MaxOwnDotfiles+1, 1), "dotfiles", "accounts", 0, "files"), "dotfiles.accounts[0].files", "1 to 64"},
		{"own dotfile at most 64 KiB", setTo(ownFiles(1, MaxOwnDotfile+1), "dotfiles", "accounts", 0, "files"), "dotfiles.accounts[0].files[0].content", "at most 64 KiB"},
		{"own dotfiles sorted by path", setTo(signing.Array{get(fixtureValue(t), "dotfiles", "accounts", 0, "files", 0), get(fixtureValue(t), "dotfiles", "accounts", 0, "files", 0)}, "dotfiles", "accounts", 0, "files"), "dotfiles.accounts[0].files[1]", "sorted by path"},
		{"own dotfile path", setTo(signing.String("../.vimrc"), "dotfiles", "accounts", 0, "files", 0, "path"), "dotfiles.accounts[0].files[0].path", "none of them . or .."},
		{"own dotfile mode", setTo(signing.Int(0o600), "dotfiles", "accounts", 0, "files", 0, "mode"), "dotfiles.accounts[0].files[0].mode", "not 420 or 493"},
		{"all dotfiles at most 8 MiB", both(
			setTo(ownFiles(1, MaxDotfilesTotal), "dotfiles", "files"),
			setTo(signing.Array{
				signing.Object{{Name: "username", Value: signing.String("batch-runner")}, {Name: "files", Value: ownFiles(MaxOwnDotfiles, MaxOwnDotfile)}},
				signing.Object{{Name: "username", Value: signing.String("priya")}, {Name: "files", Value: ownFiles(1, 1)}},
			}, "dotfiles", "accounts")), "dotfiles.accounts[1].files[0].content", "at most 8 MiB"},

		// admin_dotfiles.
		{"admin dotfile hash form", setTo(signing.String("sha256:7c1e"), "admin_dotfiles", 0, "hash"), "admin_dotfiles[0].hash", "hash"},
		{"admin dotfile hashes to its hash", setTo(b64("other bytes\n"), "admin_dotfiles", 0, "content"), "admin_dotfiles[0].content", "does not hash"},
		{"admin dotfile at most 64 KiB", setTo(signing.Array{adminFile(make([]byte, MaxAdminDotfile+1))}, "admin_dotfiles"), "admin_dotfiles[0].content", "at most 64 KiB"},
		{"admin dotfiles at most 4 MiB", setTo(manyAdminFiles, "admin_dotfiles"), "admin_dotfiles[64].content", "together are at most 4 MiB"},
		{"admin dotfiles sorted", setTo(signing.Array{adminHigh, adminLow}, "admin_dotfiles"), "admin_dotfiles[1]", "sorted by hash"},
		{"admin dotfiles without duplicates", setTo(signing.Array{adminFile([]byte("a")), adminFile([]byte("a"))}, "admin_dotfiles"), "admin_dotfiles[1]", "sorted by hash"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var payload []byte
			if c.change == nil {
				payload = append(fixture(t), '}')
			} else {
				payload = encode(t, c.change(fixtureValue(t)))
			}
			p, err := Parse(payload)
			if err == nil {
				t.Fatalf("parsed, with %d accounts", len(p.Accounts))
			}
			e := mustReject(t, err)
			if e.Path != c.path {
				t.Errorf("path %q, want %q: %v", e.Path, c.path, err)
			}
			if !strings.Contains(err.Error(), c.reason) {
				t.Errorf("error does not say %q: %v", c.reason, err)
			}
		})
	}
}

// Changes that a rule might be read to refuse, and that C2 allows.
func TestAllowed(t *testing.T) {
	cases := []struct {
		name   string
		change func(signing.Value) signing.Value
	}{
		// C2, Outer bundle: "a host that finds one there ignores it".
		{"a removed account in members, login, sudo and local_groups", both(
			setTo(signing.String("removed"), "accounts", 2, "status"),
			setTo(signing.Array{}, "accounts", 2, "keys"),
			remove("dotfiles", "accounts"))},
		// C2: "A local group name in local_groups may end in -admin".
		{"a local group ending in -admin", setTo(signing.String("incus-admin"), "tags", 0, "local_groups", 0, "group")},
		{"a local group starting with systemd-", setTo(signing.String("systemd-journal"), "tags", 0, "local_groups", 0, "group")},
		{"a local group starting with an underscore", setTo(signing.String("_ssh"), "tags", 0, "local_groups", 0, "group")},
		{"the last sub-ID block", setTo(signing.Int(2147287040), "accounts", 3, "subid_start")},
		{"the first sub-ID block", setTo(signing.Int(1879048192), "accounts", 3, "subid_start")},
		{"uid 10000 and 24999", both(setTo(signing.Int(10000), "accounts", 0, "uid"), setTo(signing.Int(24999), "accounts", 3, "uid"))},
		{"gid 40100 and 59999", both(setTo(signing.Int(40100), "groups", 0, "gid"), setTo(signing.Int(59999), "groups", 4, "gid"))},
		{"a username of 26 characters", setTo(signing.String("b"+strings.Repeat("a", 25)), "accounts", 0, "username")},
		{"a gecos of 128 bytes", setTo(signing.String(strings.Repeat("\u00e9", 64)), "accounts", 2, "gecos")},
		{"no dotfiles and no subid_start", both(remove("accounts", 2, "dotfiles"), remove("accounts", 2, "subid_start"))},
		{"a delegated tag with empty sudo and addons", both(setTo(strs(), "tags", 0, "sudo"), setTo(strs(), "tags", 0, "addons"))},
		{"a delegated tag with shared folders", setTo(signing.Array{
			append(folder("/data/a", "data"), signing.Member{Name: "needs_mount", Value: signing.String("/data")}, signing.Member{Name: "read_only_for", Value: signing.String("engineering")}),
			folder("/data/a-b", "data"),
		}, "tags", 0, "shared_folders")},
		{"user limits on a protected tag and a delegated one, each limit at its bounds", both(
			setTo(signing.Object{{Name: "memory_max", Value: signing.Int(256 << 20)}, {Name: "cpu_quota", Value: signing.Int(1)}, {Name: "tasks_max", Value: signing.Int(64)}}, "tags", 1, "user_limits"),
			setTo(signing.Object{{Name: "memory_max", Value: signing.Int(1024 << 40)}, {Name: "cpu_quota", Value: signing.Int(409600)}, {Name: "tasks_max", Value: signing.Int(4194304)}}, "tags", 0, "user_limits"))},
		{"one limit alone", setTo(limits("cpu_quota", 50), "tags", 1, "user_limits")},
		{"a service account", setTo(signing.Bool(true), "accounts", 0, "service")},
		// C2, Value rules: an add-on name matches the pattern of a tag name.
		{"an add-on of the team's own", setTo(strs("redis-roles"), "tags", 0, "addons")},
		{"an executable dotfile, eight segments deep", both(
			setTo(signing.String("a/b/c/d/e/f/g/"+strings.Repeat("h", 64)), "dotfiles", "files", 0, "path"),
			setTo(signing.Int(493), "dotfiles", "files", 0, "mode"))},
		{"an empty dotfile", setTo(signing.String(""), "dotfiles", "files", 0, "content")},
		{"an empty lineage", setTo(signing.Array{}, "lineage")},
		{"1,024 lineage entries", setTo(manyLineage(signing.MaxLineage), "lineage")},
		{"a lineage snapshot of 4 MiB", setTo(signing.String(signing.EncodeBase64(make([]byte, signing.MaxSnapshot))), "lineage", 0, "snapshot")},
		{"everything empty", both(
			setTo(signing.Array{}, "lineage"),
			setTo(signing.Array{}, "approvals"), setTo(signing.Array{}, "accounts"), setTo(signing.Array{}, "groups"),
			setTo(signing.Array{}, "tags"), setTo(signing.Array{}, "secrets"), setTo(signing.Array{}, "dotfiles", "files"),
			remove("dotfiles", "accounts"), setTo(signing.Array{}, "admin_dotfiles"))},
		{"no own dotfiles", remove("dotfiles", "accounts")},
		{"64 own dotfiles of 64 KiB", setTo(ownFiles(MaxOwnDotfiles, MaxOwnDotfile), "dotfiles", "accounts", 0, "files")},
		{"all dotfiles 8 MiB", both(
			setTo(ownFiles(1, MaxDotfilesTotal), "dotfiles", "files"),
			setTo(signing.Array{
				signing.Object{{Name: "username", Value: signing.String("batch-runner")}, {Name: "files", Value: ownFiles(MaxOwnDotfiles, MaxOwnDotfile)}},
			}, "dotfiles", "accounts"))},
		{"own dotfiles of two accounts", setTo(signing.Array{
			signing.Object{{Name: "username", Value: signing.String("priya")}, {Name: "files", Value: ownFiles(1, 1)}},
			get(fixtureValue(t), "dotfiles", "accounts", 0),
		}, "dotfiles", "accounts")},
		{"every login key type", setTo(func() signing.Array {
			keys := []string{genEd25519(0), genEd25519SK(0), genECDSA(t, 0), genECDSASK(t, 0)}
			slices.Sort(keys)
			return strs(keys...)
		}(), "accounts", 3, "keys")},
		{"16 keys", setTo(func() signing.Array {
			var keys []string
			for i := range MaxKeys {
				keys = append(keys, genEd25519(i))
			}
			slices.Sort(keys)
			return strs(keys...)
		}(), "accounts", 3, "keys")},
		{"256 tickets", setTo(func() signing.Array {
			var a signing.Array
			for i := range MaxApprovals {
				a = append(a, ticketEnvelope(fmt.Sprintf("apr-%026d", i)))
			}
			return a
		}(), "approvals")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			payload := encode(t, c.change(fixtureValue(t)))
			p, err := Parse(payload)
			if err != nil {
				t.Fatal(err)
			}
			b, err := Build(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(b, payload) {
				t.Errorf("build of parse differs from the canonical input")
			}
		})
	}
}

// Parse accepts what is not canonical, because a host checks the signature
// over the bytes it was given (C2, Value rules), and Build writes it
// canonically.
func TestNotCanonical(t *testing.T) {
	in := fixture(t)
	p, err := Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	escaped := bytes.Replace(in, []byte(`"Batch runner"`), []byte(`"Batch \u0072unner"`), 1)
	q, err := Parse(escaped)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, q) {
		t.Error("an escape changed what was parsed")
	}
}

// Build refuses what Parse refuses, with the same kind of error.
func TestBuildRefuses(t *testing.T) {
	cases := map[string]func(*Payload){
		"an admin account name":  func(p *Payload) { p.Accounts[3].Username = "tim-admin" },
		"an admin account uid":   func(p *Payload) { p.Accounts[3].UID = 25001 },
		"a group in 25000-39999": func(p *Payload) { p.Groups[0].GID = 25001 },
		"accounts out of order":  func(p *Payload) { p.Accounts[0], p.Accounts[1] = p.Accounts[1], p.Accounts[0] },
		"a negative serial":      func(p *Payload) { p.Serial = -1 },
		"an integer over 2^53-1": func(p *Payload) { p.IssuedAt = signing.MaxInt + 1 },
		"a privileged too large": func(p *Payload) { p.Privileged.Payload = make([]byte, signing.MaxSnapshot+1) },
		"a lineage entry too large": func(p *Payload) {
			p.Lineage[0].Snapshot = make([]byte, signing.MaxSnapshot+1)
		},
		"1,025 lineage entries": func(p *Payload) {
			p.Lineage = make([]signing.LineageEntry, signing.MaxLineage+1)
		},
		"a negative last_carried": func(p *Payload) { p.Lineage[0].LastCarried = -1 },
		"a ticket out of order":   func(p *Payload) { p.Approvals = append(p.Approvals, p.Approvals[0]) },
		"a gecos with a newline":  func(p *Payload) { p.Accounts[0].Gecos = "Batch\nrunner" },
		"admin content mismatch":  func(p *Payload) { p.AdminDotfiles[0].Content = []byte("other") },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			q, err := Parse(fixture(t))
			if err != nil {
				t.Fatal(err)
			}
			change(q)
			b, err := Build(q)
			if err == nil {
				t.Fatalf("built %s", b)
			}
			mustReject(t, err)
		})
	}
}

// CheckHeader is step 5's comparison with the pinned org id and the head.
func TestCheckHeader(t *testing.T) {
	p, err := Parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	head := p.AdminsHead
	if err := p.CheckHeader("org-7f3k2m9xq4", 1, head); err != nil {
		t.Fatal(err)
	}
	other := head
	other[0] ^= 1
	for name, err := range map[string]error{
		"org_id":      p.CheckHeader("org-0000000000", 1, head),
		"epoch":       p.CheckHeader("org-7f3k2m9xq4", 2, head),
		"admins_head": p.CheckHeader("org-7f3k2m9xq4", 1, other),
	} {
		if e := mustReject(t, err); e.Path != name {
			t.Errorf("path %q, want %q", e.Path, name)
		}
	}
}

func TestOutcomeString(t *testing.T) {
	for o, want := range map[Outcome]string{Reject: "reject", Drop: "drop", Skip: "skip", 0: "Outcome(0)"} {
		if o.String() != want {
			t.Errorf("%d: %s", int(o), o)
		}
	}
	cause := fmt.Errorf("x")
	e := &Error{Outcome: Drop, Err: cause}
	if e.Error() != "outer payload: drop: x" || !errors.Is(e, cause) {
		t.Error(e.Error())
	}
}

// manyLineage returns n entries of lineage, each with a small placeholder
// snapshot.
func manyLineage(n int) signing.Array {
	a := make(signing.Array, 0, n)
	for i := range n {
		a = append(a, signing.Object{
			{Name: "snapshot", Value: signing.String(signing.EncodeBase64(fmt.Appendf(nil, `{"policy_serial":%d}`, i+1)))},
			{Name: "last_carried", Value: signing.Int(1797413700)},
		})
	}
	return a
}

// folder is one entry of a delegated tag's shared_folders.
// limits is a tag's user_limits with one limit.
func limits(name string, v int64) signing.Object {
	return signing.Object{{Name: name, Value: signing.Int(v)}}
}

func folder(path, group string) signing.Object {
	return signing.Object{{Name: "path", Value: signing.String(path)}, {Name: "group", Value: signing.String(group)}}
}
