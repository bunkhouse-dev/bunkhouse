package derive_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
)

// tomKey is the key of people/keys/tim.pub in the example.
const tomKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"

var outerHead = signing.HashOf([]byte("head"))

// outerSnapshot is the snapshot of p, as the first one.
func outerSnapshot(t *testing.T, p *load.Policy) *signing.Snapshot {
	t.Helper()
	s, err := derive.Snapshot(p, outerHead, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SignedAt = 1797499800
	return s
}

func payload(t *testing.T, m *memsource.Mem) *outer.Payload {
	t.Helper()
	p := loaded(t, m)
	out, err := derive.Outer(p, outerSnapshot(t, p))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The outer payload of the first-login example, member by member.
func TestOuterOfExample(t *testing.T) {
	got := payload(t, example(t))
	want := &outer.Payload{
		OrgID: "org-7f3k2m9xq4",
		Epoch: 1,
		Accounts: []outer.Account{{
			Username: "tim", UID: 10000, SubIDStart: 1879048192, Gecos: "Tim", Shell: "/bin/bash",
			Status: outer.Active, Keys: []string{tomKey},
		}},
		Groups: []outer.Group{{Name: "engineering", GID: 40100, Members: []string{"tim"}}},
		Tags: []outer.Tag{{
			Name: "dev", Login: []string{"tim"},
			Delegated: &outer.Delegated{Sudo: []string{"tim"}},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func withSarah(t *testing.T, status string) *memsource.Mem {
	t.Helper()
	m := example(t)
	extra := "\n"
	if status == "removed" {
		extra = "\n    removed_at: \"2026-12-17T10:00:00Z\"\n"
	}
	edit(t, m, "people/people.yaml", "    status: \"active\"\n", "    status: \"active\"\n  sarah:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Sarah Chen\"\n    status: \""+status+"\""+extra)
	m.WriteString("people/keys/sarah.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINIzYz2VJOhMcdb+Res4NviRkUjkpfwiNMyeZJTsDxHC sarah\n")
	edit(t, m, "groups.yaml", "members: [user:tim]", "members: [user:tim, group:research]\n  research:\n    gid: 40101\n    members: [user:sarah]")
	edit(t, m, "machines/dev.yaml", "sudo: [user:tim]", "sudo: [user:tim, user:sarah]\nlocal_groups:\n  docker: [group:engineering]\naddons: [postgres-roles, mysql-roles]\n"+
		"shared_folders:\n  - path: /srv/b\n    group: group:research\n    read_only_for: group:engineering\n  - path: /data/a\n    group: group:engineering\n")
	m.WriteString("people/extras.yaml", "schema: 1\npeople:\n  sarah:\n    shell: /usr/bin/zsh\n    dotfiles:\n      repo: \"https://example.org/sarah/dotfiles\"\n      method: chezmoi\n")
	return m
}

// Groups are flattened through nesting, every list is sorted, and shell and
// dotfiles come from people/extras.yaml.
func TestOuterNestingAndExtras(t *testing.T) {
	got := payload(t, withSarah(t, "active"))
	if len(got.Accounts) != 2 {
		t.Fatalf("accounts: %+v", got.Accounts)
	}
	sarah := got.Accounts[0]
	if sarah.Username != "sarah" || sarah.Shell != "/usr/bin/zsh" || sarah.Gecos != "Sarah Chen" || len(sarah.Keys) != 1 ||
		sarah.Dotfiles == nil || *sarah.Dotfiles != (outer.Repo{URL: "https://example.org/sarah/dotfiles", Method: "chezmoi"}) {
		t.Errorf("sarah: %+v", sarah)
	}
	if !reflect.DeepEqual(got.Groups[0].Members, []string{"sarah", "tim"}) {
		t.Errorf("engineering: %+v", got.Groups[0])
	}
	dev := got.Tags[0]
	if !reflect.DeepEqual(dev.Login, []string{"sarah", "tim"}) || !reflect.DeepEqual(dev.Delegated.Sudo, []string{"sarah", "tim"}) ||
		!reflect.DeepEqual(dev.Delegated.Addons, []string{"mysql-roles", "postgres-roles"}) ||
		!reflect.DeepEqual(dev.LocalGroups, []outer.LocalGroup{{Group: "docker", Members: []string{"sarah", "tim"}}}) {
		t.Errorf("dev: %+v %+v", dev, dev.Delegated)
	}
	if !reflect.DeepEqual(dev.Delegated.SharedFolders, []signing.SharedFolder{
		{Path: "/data/a", Group: "engineering"},
		{Path: "/srv/b", Group: "research", ReadOnlyFor: "engineering"},
	}) {
		t.Errorf("dev's shared folders: %+v", dev.Delegated.SharedFolders)
	}
}

// "A removed account stays in accounts with status: removed", with no keys,
// and "The builder leaves it out of every members, login, sudo and
// local_groups list."
func TestOuterRemoved(t *testing.T) {
	got := payload(t, withSarah(t, "removed"))
	sarah := got.Accounts[0]
	if sarah.Status != outer.Removed || len(sarah.Keys) != 0 {
		t.Errorf("sarah: %+v", sarah)
	}
	for _, list := range [][]string{got.Groups[0].Members, got.Groups[1].Members, got.Tags[0].Login, got.Tags[0].Delegated.Sudo, got.Tags[0].LocalGroups[0].Members} {
		for _, name := range list {
			if name == "sarah" {
				t.Errorf("sarah is in a list: %+v", got)
			}
		}
	}
	if got.Groups[1].Name != "research" || got.Groups[1].Members != nil {
		t.Errorf("research: %+v", got.Groups[1])
	}
}

// A protected tag has no sudo and addons in the payload, and an admin_only
// one an empty login.
func TestOuterProtected(t *testing.T) {
	m := example(t)
	m.WriteString("machines/gpu.yaml", "schema: 1\nlogin: [group:engineering]\nallowed_local_groups: [render]\nlocal_groups:\n  render: [user:tim]\n")
	m.WriteString("machines/prod.yaml", "schema: 1\nadmin_only: true\n")
	got := payload(t, m)
	gpu := outer.Tag{Name: "gpu", Login: []string{"tim"}, LocalGroups: []outer.LocalGroup{{Group: "render", Members: []string{"tim"}}}}
	prod := outer.Tag{Name: "prod"}
	if len(got.Tags) != 3 || !reflect.DeepEqual(got.Tags[1], gpu) || !reflect.DeepEqual(got.Tags[2], prod) {
		t.Fatalf("tags: %+v", got.Tags)
	}
}

// A tag's user_limits reaches the payload as it is, with memory in bytes
// and cpus in percent of one CPU, on either kind of tag; a tag without it
// has none.
func TestOuterUserLimits(t *testing.T) {
	m := example(t)
	edit(t, m, "machines/dev.yaml", "sudo: [user:tim]", "sudo: [user:tim]\nuser_limits:\n  memory: 64G\n  cpus: \"0.5\"")
	m.WriteString("machines/gpu.yaml", "schema: 1\nlogin: [group:engineering]\nuser_limits:\n  tasks: 4096\n")
	m.WriteString("machines/web.yaml", "schema: 1\nkind: delegated\nlogin: [group:engineering]\n")
	got := payload(t, m)
	if len(got.Tags) != 3 {
		t.Fatalf("tags: %+v", got.Tags)
	}
	for i, want := range []*outer.UserLimits{{MemoryMax: 64 << 30, CPUQuota: 50}, {TasksMax: 4096}, nil} {
		if g := got.Tags[i].UserLimits; !reflect.DeepEqual(g, want) {
			t.Errorf("%s: user limits %+v, want %+v", got.Tags[i].Name, g, want)
		}
	}
	got.Serial, got.IssuedAt, got.SourceID, got.AdminsHead = 1, 1797500100, "a1381420c5e7", outerHead
	got.Privileged = signing.Envelope{Payload: []byte(`{}`)}
	b, err := outer.Build(got)
	if err != nil {
		t.Fatalf("outer.Build: %v", err)
	}
	back, err := outer.Parse(b)
	if err != nil || !reflect.DeepEqual(back.Tags, got.Tags) {
		t.Errorf("parsed back: %+v, %v", back.Tags, err)
	}
	if !strings.Contains(string(b), `"user_limits":{"cpu_quota":50,"memory_max":68719476736}`) {
		t.Errorf("the payload's dev tag: %s", b)
	}
}

// The payload with its header filled in is one that outer.Build writes and
// CheckAgainst passes.
func TestOuterBuilds(t *testing.T) {
	for name, m := range map[string]*memsource.Mem{"example": example(t), "sarah": withSarah(t, "active"), "removed": withSarah(t, "removed")} {
		t.Run(name, func(t *testing.T) {
			p := loaded(t, m)
			s := outerSnapshot(t, p)
			got, err := derive.Outer(p, s)
			if err != nil {
				t.Fatal(err)
			}
			if err := derive.CheckAgainst(got, s); err != nil {
				t.Fatal(err)
			}
			got.Serial, got.IssuedAt, got.SourceID, got.AdminsHead = 1, 1797500100, "a1381420c5e7", outerHead
			got.Privileged = signing.Envelope{Payload: []byte(`{}`)}
			if _, err := outer.Build(got); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// approvals/ and people/admin-keys/ are read, so a state with them gives an
// outer payload, and approvals is left for the builder to fill.
func TestOuterLeavesApprovals(t *testing.T) {
	m := example(t)
	m.WriteString("people/admin-keys/tim.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd\n")
	m.WriteString("approvals/revoked", "apr-01jf3k9t7q2m8x4v6b0n5c1d2e\n")
	m.WriteString("approvals/apr-01jf3k9t7q2m8x4v6b0n5c1d2e.json", "x\n")
	p, _ := load.Load(m)
	out, err := derive.Outer(p, &signing.Snapshot{OrgID: "org-7f3k2m9xq4", Epoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Approvals) != 0 {
		t.Errorf("approvals %v", out.Approvals)
	}
}

// The rules of the outer table that refer to the snapshot.
func TestCheckAgainst(t *testing.T) {
	delegated := signing.SnapshotTag{Name: "dev", Kind: signing.Delegated}
	protected := signing.SnapshotTag{Name: "gpu", Kind: signing.Protected, AllowedLocalGroups: []string{"render"}}
	adminOnly := signing.SnapshotTag{Name: "prod", Kind: signing.Protected, AdminOnly: true}
	s := &signing.Snapshot{
		Tags:          []signing.SnapshotTag{delegated, protected, adminOnly},
		Secrets:       []signing.SnapshotSecret{{Name: "hf-token"}},
		AdminAccounts: []signing.AdminAccount{{Name: "tim-admin", Dotfiles: []signing.SignedDotfile{{Hash: signing.HashOf([]byte("rc"))}}}},
	}
	ok := outer.Payload{
		Tags: []outer.Tag{
			{Name: "dev", Delegated: &outer.Delegated{}},
			{Name: "gpu", LocalGroups: []outer.LocalGroup{{Group: "render"}}},
			{Name: "prod"},
		},
		Secrets:       []outer.Secret{{Name: "hf-token"}},
		AdminDotfiles: []outer.AdminDotfile{{Hash: signing.HashOf([]byte("rc"))}},
	}
	if err := derive.CheckAgainst(&ok, s); err != nil {
		t.Fatalf("the payload that passes: %v", err)
	}
	cases := map[string]func(p *outer.Payload){
		"a tag the snapshot lacks":    func(p *outer.Payload) { p.Tags = append(p.Tags, outer.Tag{Name: "zzz"}) },
		"delegated without sudo":      func(p *outer.Payload) { p.Tags[0].Delegated = nil },
		"protected with sudo":         func(p *outer.Payload) { p.Tags[1].Delegated = &outer.Delegated{} },
		"admin_only with a login":     func(p *outer.Payload) { p.Tags[2].Login = []string{"tim"} },
		"a local group not allowed":   func(p *outer.Payload) { p.Tags[1].LocalGroups[0].Group = "video" },
		"a secret the snapshot lacks": func(p *outer.Payload) { p.Secrets[0].Name = "aws" },
		"an admin dotfile not listed": func(p *outer.Payload) { p.AdminDotfiles[0].Hash = signing.HashOf([]byte("other")) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p := ok
			p.Tags = []outer.Tag{ok.Tags[0], {Name: "gpu", LocalGroups: []outer.LocalGroup{{Group: "render"}}}, ok.Tags[2]}
			p.Secrets = []outer.Secret{ok.Secrets[0]}
			p.AdminDotfiles = []outer.AdminDotfile{ok.AdminDotfiles[0]}
			change(&p)
			if err := derive.CheckAgainst(&p, s); err == nil {
				t.Fatal("passed")
			}
		})
	}
}

// Review cli H8: flattening walks each group once per list, so groups that
// share members through many paths do not take time exponential in the
// depth. Here 40 layers of two groups, each naming both groups of the next
// layer, give 2^40 paths to tim.
func TestReviewCliH8(t *testing.T) {
	m := example(t)
	const layers = 40
	var groups, retired strings.Builder
	gid := 40101
	for i := range layers {
		for _, side := range []string{"a", "b"} {
			members := fmt.Sprintf("[group:a%d, group:b%d]", i+1, i+1)
			if i == layers-1 {
				members = "[user:tim]"
			}
			fmt.Fprintf(&groups, "  %s%d:\n    gid: %d\n    members: %s\n", side, i, gid, members)
			fmt.Fprintf(&retired, "gid %d %s%d 2026-12-17\n", gid, side, i)
			gid++
		}
	}
	edit(t, m, "groups.yaml", "members: [user:tim]\n", "members: [user:tim, group:a0]\n"+groups.String())
	data, _ := m.Read("retired-ids")
	m.WriteString("retired-ids", string(data)+retired.String())
	done := make(chan *outer.Payload, 1)
	go func() { done <- payload(t, m) }()
	select {
	case got := <-done:
		if len(got.Groups) != 1+2*layers || !reflect.DeepEqual(got.Groups[0].Members, []string{"tim"}) {
			t.Errorf("groups: %+v", got.Groups[0])
		}
	case <-time.After(10 * time.Second):
		t.Fatal("flattening took more than 10 seconds")
	}
}

// withServices adds an active service account with a key, a sub-ID block,
// extras and its own dotfiles, and a removed one with a key, both in the
// group and the tag's login and sudo. C2, "People and service accounts
// differ only in service".
func withServices(t *testing.T) *memsource.Mem {
	t.Helper()
	m := example(t)
	m.WriteString("people/service-accounts.yaml", "schema: 1\nservice_accounts:\n"+
		"  batch-runner:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Batch runner\"\n    status: active\n"+
		"  ansible:\n    uid: 10002\n    name: \"Ansible\"\n    status: removed\n")
	edit(t, m, "retired-ids", "subid 1879048192 tim 2026-12-17\n", "subid 1879048192 tim 2026-12-17\nuid 10001 batch-runner 2026-12-17\nsubid 1879113728 batch-runner 2026-12-17\nuid 10002 ansible 2026-12-17\n")
	m.WriteString("people/keys/batch-runner.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINIzYz2VJOhMcdb+Res4NviRkUjkpfwiNMyeZJTsDxHC batch\n")
	m.WriteString("people/keys/ansible.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ansible\n")
	m.WriteString("people/extras.yaml", "schema: 1\npeople:\n  batch-runner:\n    shell: /bin/sh\n")
	m.WriteString("people/dotfiles/batch-runner/.profile", "umask 027\n")
	edit(t, m, "groups.yaml", "members: [user:tim]", "members: [user:tim, user:batch-runner, user:ansible]")
	edit(t, m, "machines/dev.yaml", "sudo: [user:tim]", "sudo: [user:tim, user:batch-runner, user:ansible]")
	return m
}

// A service account is an account in the payload like a person: its uid,
// its block, its keys, its shell from extras.yaml, its own dotfiles, and its
// place in groups, login and sudo. A removed one is locked, with no keys,
// and in no list. One with no block has subid_start 0, which the host reads
// as "no block".
func TestOuterServiceAccounts(t *testing.T) {
	m := withServices(t)
	p := loaded(t, m)
	got, err := derive.Outer(p, outerSnapshot(t, p))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Accounts) != 3 {
		t.Fatalf("accounts: %+v", got.Accounts)
	}
	ansible, batch := got.Accounts[0], got.Accounts[1]
	if ansible.Username != "ansible" || ansible.UID != 10002 || ansible.SubIDStart != 0 || ansible.Status != outer.Removed || len(ansible.Keys) != 0 {
		t.Errorf("ansible: %+v", ansible)
	}
	if batch.Username != "batch-runner" || batch.UID != 10001 || batch.SubIDStart != 1879113728 || batch.Gecos != "Batch runner" ||
		batch.Shell != "/bin/sh" || batch.Status != outer.Active || len(batch.Keys) != 1 || !strings.HasSuffix(batch.Keys[0], "DxHC") {
		t.Errorf("batch-runner: %+v", batch)
	}
	// C2: "People and service accounts differ only in service".
	if !ansible.Service || !batch.Service || got.Accounts[2].Service {
		t.Errorf("service: ansible %v, batch-runner %v, tim %v", ansible.Service, batch.Service, got.Accounts[2].Service)
	}
	if !reflect.DeepEqual(got.Groups[0].Members, []string{"batch-runner", "tim"}) {
		t.Errorf("engineering: %+v", got.Groups[0])
	}
	dev := got.Tags[0]
	if !reflect.DeepEqual(dev.Login, []string{"batch-runner", "tim"}) || !reflect.DeepEqual(dev.Delegated.Sudo, []string{"batch-runner", "tim"}) {
		t.Errorf("dev: %+v %+v", dev, dev.Delegated)
	}
	if len(got.OwnDotfiles) != 1 || got.OwnDotfiles[0].Username != "batch-runner" {
		t.Errorf("own dotfiles: %+v", got.OwnDotfiles)
	}
	if err := derive.CheckAgainst(got, outerSnapshot(t, p)); err != nil {
		t.Error(err)
	}
	got.Serial, got.IssuedAt, got.SourceID, got.AdminsHead = 1, 1797500100, "a1381420c5e7", outerHead
	got.Privileged = signing.Envelope{Payload: []byte(`{}`)}
	if _, err := outer.Build(got); err != nil {
		t.Errorf("outer.Build: %v", err)
	}
}
