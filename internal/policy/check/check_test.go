package check_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
)

const (
	people   = "people/people.yaml"
	retired  = "retired-ids"
	groups   = "groups.yaml"
	dev      = "machines/dev.yaml"
	gpu      = "machines/gpu.yaml"
	enrolled = "machines/enrolled.yaml"
	admins   = "admins.yaml"
)

// TestFirstLogin: the example directory passes every check, read from disk.
func TestFirstLogin(t *testing.T) {
	d, err := dirsource.Open("../testdata/first-login")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	expect(t, check.Tree(d, now))
}

// TestNames covers check 2.
func TestNames(t *testing.T) {
	long := strings.Repeat("a", 27)
	runRules(t, []rule{
		{"a username of 26 characters", func(t *testing.T, m *memsource.Mem) { addPerson(m, long[:26], 10001, 1879113728) }, nil},
		{"a username of 27 characters", func(t *testing.T, m *memsource.Mem) { addPerson(m, long, 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		{"a username that starts with _", func(t *testing.T, m *memsource.Mem) { addPerson(m, "_sarah", 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		{"a reserved username", func(t *testing.T, m *memsource.Mem) { addPerson(m, "daemon", 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		{"a username with a reserved prefix", func(t *testing.T, m *memsource.Mem) { addPerson(m, "bunkhouse-ci", 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		// "So bunkhouse and systemd are not usable usernames, because
		// bunkhouse-admin and systemd-admin start with reserved prefixes,
		// and neither is incus, because incus-admin is a refused local
		// group."
		{"bunkhouse", func(t *testing.T, m *memsource.Mem) { addPerson(m, "bunkhouse", 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		{"systemd", func(t *testing.T, m *memsource.Mem) { addPerson(m, "systemd", 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		{"incus", func(t *testing.T, m *memsource.Mem) { addPerson(m, "incus", 10001, 1879113728) }, []string{people + ":8 blocking 2"}},
		{"a reserved group name", func(t *testing.T, m *memsource.Mem) { addGroup(m, "docker", 40101, "[]") }, []string{groups + ":6 blocking 2"}},
		{"a group name of 33 characters", func(t *testing.T, m *memsource.Mem) { addGroup(m, strings.Repeat("g", 33), 40101, "[]") }, []string{groups + ":6 blocking 2"}},
		{"a group name of 32 characters", func(t *testing.T, m *memsource.Mem) { addGroup(m, strings.Repeat("g", 32), 40101, "[]") }, nil},
		{"a group with a person's name", func(t *testing.T, m *memsource.Mem) { addGroup(m, "tim", 40101, "[]") }, []string{groups + ":6 blocking 2", retired + ":7 blocking 3"}},
		{"a group with an admin account's name", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("people/admin-keys/tim.pub", sshKey(1)+"\n")
			addGroup(m, "tim-admin", 40101, "[]")
		}, []string{groups + ":6 blocking 5", "people/admin-keys/tim.pub:0 blocking 2"}},
		{"an admin name outside the username pattern", replaceIn(admins, "  tim:\n", "  _tim:\n"), []string{admins + ":12 blocking 2", admins + ":12 follow-up 6"}},
		{"a bundle key name with _", replaceIn(admins, "build-2026-12:", "build_2026_12:"), []string{admins + ":16 blocking 2"}},
		{"a tag name with _", func(t *testing.T, m *memsource.Mem) { addTag(m, "gpu_1", "delegated", "kind: delegated\n") }, []string{"machines/gpu_1.yaml:0 blocking 2"}},
		{"a tag name of 64 characters", func(t *testing.T, m *memsource.Mem) { addTag(m, strings.Repeat("t", 64), "protected", "") }, []string{"machines/" + strings.Repeat("t", 64) + ".yaml:0 blocking 2"}},
		{"a tag name that ends in -admin", func(t *testing.T, m *memsource.Mem) { addTag(m, "db-admin", "protected", "") }, nil},
		{"a host name with _", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, enrolled, fmt.Sprintf("  dev_2:\n    host_key: \"ed25519:%s\"\n    age_recipient: %s\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T09:30:00Z\n", ed25519Key(1), recipientN(1)))
			appendTo(m, retired, fmt.Sprintf("host_key ed25519:%s dev_2 2026-12-17\nage_recipient %s dev_2 2026-12-17\n", ed25519Key(1), recipientN(1)))
		}, []string{enrolled + ":8 blocking 2"}},
		{"a local group name with a capital", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "allowed_local_groups: [Render]\n")
		}, []string{gpu + ":2 blocking 2"}},
		{"a local group key of 33 characters", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "local_groups:\n  "+strings.Repeat("l", 33)+": [user:tim]\n")
		}, []string{dev + ":6 blocking 2"}},
		{"a local group name that ends in -admin", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "local_groups:\n  incus-admin: [user:tim]\n")
		}, nil},
	})
}

// replaceIn makes a change that edits one file.
func replaceIn(path, old, new string) func(*testing.T, *memsource.Mem) {
	return func(t *testing.T, m *memsource.Mem) { edit(t, m, path, old, new) }
}

// TestIDs covers check 3.
func TestIDs(t *testing.T) {
	sarah := func(m *memsource.Mem) { addPerson(m, "sarah", 10001, 1879113728) }
	runRules(t, []rule{
		{"a uid below 10000", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, people, "uid: 10000", "uid: 9999")
			edit(t, m, retired, "uid 10000", "uid 9999")
		}, []string{people + ":4 blocking 3", retired + ":1 blocking 3"}},
		{"a uid of 24999", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah", 24999, 1879113728) }, nil},
		{"a uid of 40000", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah", 40000, 1879113728) }, []string{people + ":9 blocking 3", retired + ":7 blocking 3"}},
		{"two people with one uid", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah", 10000, 1879113728) }, []string{people + ":9 blocking 3", retired + ":7 blocking 3"}},
		{"a sub-ID block that is not aligned", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, people, "1879048192", "1879048193")
			edit(t, m, retired, "1879048192", "1879048193")
		}, []string{people + ":5 blocking 3", retired + ":2 blocking 3"}},
		{"the last sub-ID block", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah", 10001, 2147287040) }, nil},
		{"a sub-ID block past the pool", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah", 10001, 2147287040+65536) }, []string{people + ":10 blocking 3", retired + ":8 blocking 3"}},
		{"two people with one block", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah", 10001, 1879048192) }, []string{people + ":10 blocking 3", retired + ":8 blocking 3"}},
		{"no uid or subid line", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, retired, "uid 10000 tim 2026-12-17\nsubid 1879048192 tim 2026-12-17\n", "")
		}, []string{people + ":4 blocking 3", people + ":5 blocking 3"}},
		{"a uid that differs from its line", func(t *testing.T, m *memsource.Mem) { edit(t, m, retired, "uid 10000", "uid 10001") }, []string{people + ":4 blocking 3"}},
		{"a gid below 40100", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, groups, "gid: 40100", "gid: 40099")
			edit(t, m, retired, "gid 40100", "gid 40099")
		}, []string{groups + ":4 blocking 3", retired + ":3 blocking 3"}},
		{"a gid of 59999", func(t *testing.T, m *memsource.Mem) { addGroup(m, "ops", 59999, "[]") }, nil},
		{"two groups with one gid", func(t *testing.T, m *memsource.Mem) { addGroup(m, "ops", 40100, "[]") }, []string{groups + ":7 blocking 3", retired + ":7 blocking 3"}},
		{"no gid line", func(t *testing.T, m *memsource.Mem) { edit(t, m, retired, "gid 40100 engineering 2026-12-17\n", "") }, []string{groups + ":4 blocking 3"}},
		{"a name on two uid lines", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "uid 10001 tim 2026-12-18\n") }, []string{retired + ":7 blocking 3"}},
		{"a deleted group's name and gid stay retired", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "gid 40101 old-team 2026-12-18\n") }, nil},
		{"a subid line before its uid line", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, retired, "uid 10000 tim 2026-12-17\nsubid 1879048192 tim 2026-12-17\n", "subid 1879048192 tim 2026-12-17\nuid 10000 tim 2026-12-17\n")
		}, []string{retired + ":1 blocking 3"}},
		{"a subid line past the pool", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "subid 2147352576 tim 2026-12-18\n") }, []string{retired + ":7 blocking 3", retired + ":7 blocking 3"}},
		{"a retired uid out of range", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "uid 70000 old 2026-12-18\n") }, []string{retired + ":7 blocking 3"}},
		{"a retired gid out of range", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "gid 70000 old 2026-12-18\n") }, []string{retired + ":7 blocking 3"}},
		{"an idp_id without sync.yaml", replaceIn(people, "    status:", "    idp_id: \"118234567890123456789\"\n    status:"), []string{people + ":7 blocking 3"}},
		{"sync.yaml and no idp_id", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			m.WriteString("usernames.go", usernamesGo)
		}, []string{people + ":3 blocking 3"}},
		{"sync.yaml and no email", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			m.WriteString("usernames.go", usernamesGo)
			edit(t, m, people, "    status:", "    idp_id: \"1\"\n    status:")
		}, []string{people + ":3 blocking 3"}},
		{"sync.yaml and every person from the identity provider", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			m.WriteString("usernames.go", usernamesGo)
			edit(t, m, people, "    status:", "    email: \"ana@example.com\"\n    idp_id: \"1\"\n    status:")
		}, nil},
		{"two people with one idp_id", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			m.WriteString("usernames.go", usernamesGo)
			edit(t, m, people, "    status:", "    email: \"ana@example.com\"\n    idp_id: \"1\"\n    status:")
			sarah(m)
			edit(t, m, people, "    status: \"active\"\n  sarah", "    status: \"active\"\n  sarah")
			edit(t, m, people, "name: \"sarah\"\n", "name: \"sarah\"\n    email: \"sarah@example.com\"\n    idp_id: \"1\"\n")
		}, []string{people + ":15 blocking 3"}},
	})
}

// TestReferences covers check 5.
func TestReferences(t *testing.T) {
	runRules(t, []rule{
		{"login names no one", replaceIn(dev, "login: [group:engineering]", "login: [user:sarah]"), []string{dev + ":3 blocking 5"}},
		{"sudo names no group", replaceIn(dev, "sudo: [user:tim]", "sudo: [group:ops]"), []string{dev + ":4 blocking 5"}},
		{"a local group member names no one", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "local_groups:\n  video: [user:sarah]\n") }, []string{dev + ":6 blocking 5"}},
		{"a group member names no one", replaceIn(groups, "[user:tim]", "[user:tim, user:sarah]"), []string{groups + ":5 blocking 5"}},
		{"a group member names another group", func(t *testing.T, m *memsource.Mem) { addGroup(m, "all", 40101, "[group:engineering]") }, nil},
		{"a standing admin who is no one", func(t *testing.T, m *memsource.Mem) { addTag(m, "gpu", "protected", "standing_admins: [user:sarah]\n") }, []string{gpu + ":2 blocking 5"}},
		{"extras for no one", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("people/extras.yaml", "schema: 1\npeople:\n  tim:\n    shell: /usr/bin/zsh\n  sarah: {}\n")
		}, []string{"people/extras.yaml:5 blocking 5"}},
		{"a key file for no one", func(t *testing.T, m *memsource.Mem) { m.WriteString("people/keys/sarah.pub", sshKey(1)+"\n") }, []string{"people/keys/sarah.pub:0 blocking 5"}},
		{"a recipient file for no one", func(t *testing.T, m *memsource.Mem) { m.WriteString("people/keys/sarah.age", recipientN(1)+"\n") }, []string{"people/keys/sarah.age:0 blocking 5"}},
		{"a recipient file for a person", func(t *testing.T, m *memsource.Mem) { m.WriteString("people/keys/tim.age", recipientN(1)+"\n") }, nil},
		{"a mirrored group that does not exist", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("people/idp-groups.yaml", "schema: 1\ngroups: {}\n")
			edit(t, m, dev, "login: [group:engineering]", "login: [group:ml-research]")
		}, []string{dev + ":3 blocking 5"}},
		{"a cycle of two groups", func(t *testing.T, m *memsource.Mem) {
			addGroup(m, "a", 40101, "[group:b]")
			addGroup(m, "b", 40102, "[group:a]")
		}, []string{groups + ":11 blocking 5"}},
		{"a group in itself", replaceIn(groups, "[user:tim]", "[user:tim, group:engineering]"), []string{groups + ":5 blocking 5"}},
		{"a cycle reached from outside it", func(t *testing.T, m *memsource.Mem) {
			addGroup(m, "a", 40101, "[group:b]")
			addGroup(m, "b", 40102, "[group:c]")
			addGroup(m, "c", 40103, "[group:b, group:engineering]")
		}, []string{groups + ":14 blocking 5"}},
		{"a username that ends in -admin", func(t *testing.T, m *memsource.Mem) { addPerson(m, "sarah-admin", 10001, 1879113728) }, []string{people + ":8 blocking 5"}},
		// "Example: a group called db-admin in groups.yaml fails bunkhouse
		// check; db-admins is fine."
		{"db-admin", func(t *testing.T, m *memsource.Mem) { addGroup(m, "db-admin", 40101, "[]") }, []string{groups + ":6 blocking 5"}},
		{"db-admins", func(t *testing.T, m *memsource.Mem) { addGroup(m, "db-admins", 40101, "[]") }, nil},
		{"a uid in the admin range", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, people, "uid: 10000", "uid: 25000")
			edit(t, m, retired, "uid 10000", "uid 25000")
		}, []string{people + ":4 blocking 5", retired + ":1 blocking 5"}},
		{"a gid in the admin range", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, groups, "gid: 40100", "gid: 39999")
			edit(t, m, retired, "gid 40100", "gid 39999")
		}, []string{groups + ":4 blocking 5", retired + ":3 blocking 5"}},
	})
}

// TestTags covers check 6.
func TestTags(t *testing.T) {
	adminKeys := func(m *memsource.Mem) { m.WriteString("people/admin-keys/tim.pub", sshKey(1)+"\n") }
	runRules(t, []rule{
		// C1's examples, made to resolve.
		{"a protected tag", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m)
			addTag(m, "gpu", "protected", "login: [group:engineering]\nstanding_admins: [user:tim]\nallowed_local_groups: [render]\nlocal_groups:\n  render: [group:engineering]\naddons: [postgres-roles]\n")
		}, nil},
		{"an admin-only tag", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m)
			addTag(m, "inference", "protected", "kind: protected\nadmin_only: true\nstanding_admins: [user:tim]\n")
		}, nil},
		{"a delegated tag with local groups", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "local_groups:\n  docker: [group:engineering]\naddons: [postgres-roles, mysql-roles]\n")
		}, nil},
		// "sudo in a protected tag's file fails bunkhouse check."
		{"sudo on a protected tag", func(t *testing.T, m *memsource.Mem) { addTag(m, "gpu", "protected", "sudo: [user:tim]\n") }, []string{gpu + ":2 blocking 6"}},
		{"sudo: [] on a protected tag", func(t *testing.T, m *memsource.Mem) { addTag(m, "gpu", "protected", "sudo: []\n") }, []string{gpu + ":2 blocking 6"}},
		{"admin_only: false on a delegated tag", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "admin_only: false\n") }, []string{dev + ":5 blocking 6"}},
		{"standing_admins on a delegated tag", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m)
			appendTo(m, dev, "standing_admins: [user:tim]\n")
		}, []string{dev + ":5 blocking 6"}},
		{"allowed_local_groups on a delegated tag", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "allowed_local_groups: [render]\n") }, []string{dev + ":5 blocking 6"}},
		{"admin_only with login", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "admin_only: true\nlogin: [user:tim]\n")
		}, []string{gpu + ":3 blocking 6"}},
		{"admin_only with local groups", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "admin_only: true\nallowed_local_groups: [render]\nlocal_groups:\n  render: [user:tim]\n")
		}, []string{gpu + ":3 blocking 6", gpu + ":4 blocking 6"}},
		{"admin_only with empty lists", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "admin_only: true\nlogin: []\nallowed_local_groups: []\nlocal_groups: {}\n")
		}, nil},
		{"a standing admin with no admin account", func(t *testing.T, m *memsource.Mem) { addTag(m, "gpu", "protected", "standing_admins: [user:tim]\n") }, []string{gpu + ":2 blocking 6"}},
		// "Adding docker to allowed_local_groups fails bunkhouse check, and
		// a local_groups entry for video fails it too, until an admin signs
		// video onto the list."
		{"docker allowed", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "allowed_local_groups: [render, docker]\n")
		}, []string{gpu + ":2 blocking 6"}},
		{"video not allowed", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "allowed_local_groups: [render]\nlocal_groups:\n  video: [user:tim]\n")
		}, []string{gpu + ":4 blocking 6"}},
		{"video allowed", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "allowed_local_groups: [render, video]\nlocal_groups:\n  video: [user:tim]\n")
		}, nil},
		{"a local group with a managed group's name", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "local_groups:\n  engineering: [user:tim]\n") }, []string{dev + ":6 blocking 6"}},
		{"a local group with a username", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "local_groups:\n  tim: [user:tim]\n") }, []string{dev + ":6 blocking 6"}},
		{"an add-on Bunkhouse does not ship", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "addons: [redis-roles]\n") }, []string{dev + ":5 follow-up 8"}},
		{"a shared folder", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "shared_folders:\n  - path: /data/eng\n    group: group:engineering\n    needs_mount: /data\n")
		}, nil},
		{"a shared folder of a group that is not in groups.yaml", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "shared_folders:\n  - path: /data/eng\n    group: group:nobody-here\n")
		}, []string{dev + ":7 blocking 5"}},
		{"a shared folder read-only for a group that is not in groups.yaml", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "shared_folders:\n  - path: /data/eng\n    group: group:engineering\n    read_only_for: group:interns\n")
		}, []string{dev + ":8 blocking 5"}},
		{"admin_only with shared folders", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "admin_only: true\nshared_folders:\n  - path: /data/eng\n    group: group:engineering\n")
		}, []string{gpu + ":3 blocking 6"}},
		{"user limits on a delegated tag", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "user_limits:\n  memory: 256M\n  cpus: \"0.01\"\n  tasks: 64\n")
		}, nil},
		{"user limits on a protected tag, at their highest", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "user_limits:\n  memory: 1024T\n  cpus: 4096\n  tasks: 4194304\n")
		}, nil},
		{"user limits below their lowest", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "user_limits:\n  memory: 255M\n  cpus: 0\n  tasks: 63\n")
		}, []string{dev + ":6 blocking 6", dev + ":7 blocking 6", dev + ":8 blocking 6"}},
		{"user limits above their highest", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, "user_limits:\n  memory: 1025T\n  cpus: \"4096.01\"\n  tasks: 4194305\n")
		}, []string{dev + ":6 blocking 6", dev + ":7 blocking 6", dev + ":8 blocking 6"}},
		{"admin_only with user limits", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "admin_only: true\nuser_limits:\n  tasks: 4096\n")
		}, []string{gpu + ":3 blocking 6"}},
		{"an add-on name that is not a name", func(t *testing.T, m *memsource.Mem) { appendTo(m, dev, "addons: [Redis_roles]\n") }, []string{dev + ":5 blocking 6"}},
		{"a host's tag with no file", replaceIn(enrolled, "[tag:dev]", "[tag:dev, tag:gpu]"), []string{enrolled + ":6 blocking 6"}},
		// "A host tagged [tag:gpu, tag:dev], where gpu is protected and dev
		// is delegated, fails bunkhouse check."
		{"a host with both kinds", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "")
			edit(t, m, enrolled, "[tag:dev]", "[tag:gpu, tag:dev]")
		}, []string{enrolled + ":6 blocking 6"}},
		{"a host with two delegated tags", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "web", "delegated", "kind: delegated\n")
			edit(t, m, enrolled, "[tag:dev]", "[tag:dev, tag:web]")
		}, nil},
		{"a host's tag of no kind", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, dev, "kind: delegated", "kind: shared")
		}, []string{dev + ":2 blocking 1"}},
	})
}

// syncYAML and usernamesGo are a sync.yaml and a usernames.go that pass.
const (
	syncYAML    = "schema: 1\nprovider: google\ndomain: example.com\n"
	usernamesGo = `package usernames

import "strings"

func Username(email, givenName, familyName string, attempt int) string {
	local, _, _ := cut(email)
	return strings.ToLower(local)
}

func cut(s string) (string, string, bool) {
	i := strings.Index(s, "@")
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}
`
)

// mirror turns the example into an organisation with an identity provider:
// sync.yaml, usernames.go, Tim with an idp_id and an email, and the mirrored
// group ml-research with him in it.
func mirror(t *testing.T, m *memsource.Mem) {
	m.WriteString("sync.yaml", syncYAML)
	m.WriteString("usernames.go", usernamesGo)
	edit(t, m, people, "    status:", "    email: \"ana@example.com\"\n    idp_id: \"1\"\n    status:")
	m.WriteString("people/idp-groups.yaml", "schema: 1\ngroups:\n  ml-research:\n    gid: 40101\n    idp_id: \"g1\"\n    status: \"active\"\n    members:\n      - \"user:tim\"\n")
	appendTo(m, retired, "gid 40101 ml-research 2026-12-17\n")
}

// TestMirroredGroups covers the rules on people/idp-groups.yaml that tie it
// to other files: checks 2, 3 and 5.
func TestMirroredGroups(t *testing.T) {
	idp := "people/idp-groups.yaml"
	runRules(t, []rule{
		{"a mirrored group in use", func(t *testing.T, m *memsource.Mem) {
			mirror(t, m)
			edit(t, m, dev, "login: [group:engineering]", "login: [group:engineering, group:ml-research]")
			edit(t, m, groups, "[user:tim]", "[user:tim, group:ml-research]")
		}, nil},
		{"a mirrored group without sync.yaml", func(t *testing.T, m *memsource.Mem) {
			mirror(t, m)
			m.Remove("sync.yaml")
			m.Remove("usernames.go")
			edit(t, m, people, "    email: \"ana@example.com\"\n    idp_id: \"1\"\n", "")
		}, []string{idp + ":3 blocking 3"}},
		{"a mirrored group with the name of a group", func(t *testing.T, m *memsource.Mem) {
			mirror(t, m)
			edit(t, m, idp, "ml-research:", "engineering:")
			edit(t, m, retired, "gid 40101 ml-research", "gid 40101 engineering")
		}, []string{idp + ":3 blocking 2", retired + ":7 blocking 3", idp + ":4 blocking 3"}},
		{"two mirrored groups with one idp_id", func(t *testing.T, m *memsource.Mem) {
			mirror(t, m)
			appendTo(m, idp, "  ml-ops:\n    gid: 40102\n    idp_id: \"g1\"\n    status: \"active\"\n    members: []\n")
			appendTo(m, retired, "gid 40102 ml-ops 2026-12-17\n")
		}, []string{idp + ":11 blocking 3"}},
		{"a mirrored group without its gid line", func(t *testing.T, m *memsource.Mem) {
			mirror(t, m)
			edit(t, m, retired, "gid 40101 ml-research 2026-12-17\n", "")
		}, []string{idp + ":4 blocking 3"}},
		{"a member who is no one", func(t *testing.T, m *memsource.Mem) {
			mirror(t, m)
			edit(t, m, idp, "\"user:tim\"", "\"user:zed\"")
		}, []string{idp + ":8 blocking 5"}},
	})
}

// TestUsernameFunction covers check 7.
func TestUsernameFunction(t *testing.T) {
	runRules(t, []rule{
		{"sync.yaml without usernames.go", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			edit(t, m, people, "    status:", "    email: \"ana@example.com\"\n    idp_id: \"1\"\n    status:")
		}, []string{"usernames.go:0 blocking 7"}},
		{"usernames.go without sync.yaml is not checked", func(t *testing.T, m *memsource.Mem) { m.WriteString("usernames.go", "package usernames\n") }, nil},
		{"usernames.go with another function", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			m.WriteString("usernames.go", strings.Replace(usernamesGo, "strings.ToLower(local)", "strings.Title(local)", 1))
			edit(t, m, people, "    status:", "    email: \"ana@example.com\"\n    idp_id: \"1\"\n    status:")
		}, []string{"usernames.go:7 blocking 7"}},
		{"usernames.go importing os", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("sync.yaml", syncYAML)
			m.WriteString("usernames.go", strings.Replace(usernamesGo, "import \"strings\"", "import (\n\t\"os\"\n\t\"strings\"\n)\n\nvar _ = os.Getenv", 1))
			edit(t, m, people, "    status:", "    email: \"ana@example.com\"\n    idp_id: \"1\"\n    status:")
		}, []string{"usernames.go:4 blocking 7"}},
	})
}

// TestLimits covers check 15 for the rows about these files.
func TestLimits(t *testing.T) {
	adminList := func(n, keys int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "  a%d:\n    keys:\n", i)
			for k := range keys {
				fmt.Fprintf(&b, "      - %q\n", sshKey(100+i*10+k))
			}
		}
		return b.String()
	}
	setAdmins := func(n, keys int) func(*testing.T, *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			edit(t, m, admins, "  tim:\n    keys:\n      - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd laptop\"\n", adminList(n, keys))
		}
	}
	followUps := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("%s:%d follow-up 6", admins, 12+i*3))
		}
		return out
	}
	bundleKeys := func(n int) func(*testing.T, *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			for i := 1; i < n; i++ {
				appendTo(m, admins, fmt.Sprintf("  k%d:\n    ed25519: %q\n    not_after: 2027-03-01T00:00:00Z\n", i, ed25519Key(i)))
			}
		}
	}
	pubFile := func(n int) func(*testing.T, *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			var b strings.Builder
			for i := range n {
				b.WriteString(sshKey(i) + "\n")
			}
			m.WriteString("people/keys/tim.pub", b.String())
		}
	}
	ageFile := func(n int) func(*testing.T, *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			var b strings.Builder
			for i := range n {
				b.WriteString(recipientN(i) + "\n")
			}
			m.WriteString("people/keys/tim.age", b.String())
		}
	}
	hostTags := func(n int) func(*testing.T, *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			tags := []string{"tag:dev"}
			for i := 1; i < n; i++ {
				addTag(m, fmt.Sprintf("dev%d", i), "delegated", "kind: delegated\n")
				tags = append(tags, fmt.Sprintf("tag:dev%d", i))
			}
			edit(t, m, enrolled, "[tag:dev]", "["+strings.Join(tags, ", ")+"]")
		}
	}
	allowed := func(n int) func(*testing.T, *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			var names []string
			for i := range n {
				names = append(names, fmt.Sprintf("g%d", i))
			}
			addTag(m, "gpu", "protected", "allowed_local_groups: ["+strings.Join(names, ", ")+"]\n")
		}
	}
	runRules(t, []rule{
		{"32 admins", setAdmins(32, 1), followUps(32)},
		{"33 admins", setAdmins(33, 1), append(followUps(33), admins+":11 blocking 15")},
		{"no admins", replaceIn(admins, "admins:\n  tim:\n    keys:\n      - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd laptop\"\n", "admins: {}\n"), []string{admins + ":11 blocking 15", admins + ":5 blocking 1", admins + ":6 blocking 1", admins + ":7 blocking 1"}},
		{"4 keys for an admin", setAdmins(1, 4), followUps(1)},
		{"5 keys for an admin", setAdmins(1, 5), append(followUps(1), admins+":12 blocking 15")},
		{"no keys for an admin", replaceIn(admins, "    keys:\n      - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd laptop\"\n", "    keys: []\n"), []string{admins + ":12 blocking 15"}},
		{"8 bundle keys", bundleKeys(8), nil},
		{"9 bundle keys", bundleKeys(9), []string{admins + ":15 blocking 15"}},
		{"no bundle keys", replaceIn(admins, "bundle_keys:\n  build-2026-12:\n    ed25519: \"4P/tE8TtaP4AUq8eeLPg6Hcw5+im8Bb1hDqXDHIOYZk=\"\n    not_after: 2027-03-01T00:00:00Z\n", "bundle_keys: {}\n"), []string{admins + ":15 blocking 15"}},
		{"16 keys in a .pub file", pubFile(16), nil},
		{"17 keys in a .pub file", pubFile(17), []string{"people/keys/tim.pub:0 blocking 15"}},
		{"8 recipients", ageFile(8), nil},
		{"9 recipients", ageFile(9), []string{"people/keys/tim.age:0 blocking 15"}},
		{"16 tags on a host", hostTags(16), nil},
		{"17 tags on a host", hostTags(17), []string{enrolled + ":6 blocking 15"}},
		{"no tags on a host", replaceIn(enrolled, "[tag:dev]", "[]"), []string{enrolled + ":6 blocking 15"}},
		{"16 allowed local groups", allowed(16), nil},
		{"17 allowed local groups", allowed(17), []string{gpu + ":2 blocking 15"}},
	})
}

// TestRetiredHostsAndTags covers check 16.
func TestRetiredHostsAndTags(t *testing.T) {
	runRules(t, []rule{
		{"a host key with no line at all", func(t *testing.T, m *memsource.Mem) {
			data, _ := m.Read(retired)
			var kept []string
			for _, l := range strings.SplitAfter(string(data), "\n") {
				if !strings.HasPrefix(l, "host_key ") {
					kept = append(kept, l)
				}
			}
			m.WriteString(retired, strings.Join(kept, ""))
		}, []string{enrolled + ":4 blocking 16"}},
		// "an age recipient under a second host name"
		{"a recipient first listed for another host", replaceIn(retired, " dev-1 2026-12-17\n", " gpu-3 2026-12-17\n"), []string{enrolled + ":4 blocking 16"}},
		{"a tag with no line", replaceIn(retired, "tag dev delegated 2026-12-17\n", ""), []string{dev + ":0 blocking 16"}},
		// "a tag that comes back with the other kind"
		{"a tag that comes back with the other kind", replaceIn(retired, "tag dev delegated", "tag dev protected"), []string{dev + ":0 blocking 16"}},
		{"a host key on two lines", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, retired, "host_key ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E= dev-2 2026-12-18\n")
		}, []string{retired + ":7 blocking 16"}},
		{"a tag on two lines", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "tag dev delegated 2026-12-18\n") }, []string{retired + ":7 blocking 16"}},
		{"a retired host key that is not listed", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, retired, "host_key ed25519:"+ed25519Key(1)+" old-1 2026-12-18\n")
		}, nil},
	})
}

// TestFollowUps covers follow-ups 2, 5 and 6.
func TestFollowUps(t *testing.T) {
	remove := func(t *testing.T, m *memsource.Mem) {
		edit(t, m, people, `status: "active"`, "status: \"removed\"\n    removed_at: \"2026-12-17T09:30:00Z\"")
	}
	runRules(t, []rule{
		{"a removed person with nothing left", func(t *testing.T, m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879113728)
			edit(t, m, people, "name: \"sarah\"\n    status: \"active\"", "name: \"sarah\"\n    status: \"removed\"\n    removed_at: \"2026-12-17T09:30:00Z\"")
		}, nil},
		// "For each removed person, what is still outstanding: their admin
		// account, each standing entry, each unexpired ticket, and their
		// entry in admins.yaml", as one finding.
		{"a removed admin with privileged access", func(t *testing.T, m *memsource.Mem) {
			remove(t, m)
			m.WriteString("people/admin-keys/tim.pub", sshKey(1)+"\n")
			addTag(m, "gpu", "protected", "standing_admins: [user:tim]\n")
			addTag(m, "inference", "protected", "admin_only: true\nstanding_admins: [user:tim]\n")
		}, []string{people + ":3 follow-up 2", admins + ":12 follow-up 6"}},
		{"a removed signing admin", remove, []string{people + ":3 follow-up 2", admins + ":12 follow-up 6"}},
		{"an admin who is not a person", replaceIn(admins, "  tim:\n", "  priya:\n"), []string{admins + ":12 follow-up 6"}},
	})

	for _, c := range []struct {
		name string
		now  time.Time
		want []string
	}{
		{"22 days before not_after", time.Date(2027, 2, 7, 0, 0, 0, 0, time.UTC), nil},
		{"21 days before not_after", time.Date(2027, 2, 8, 0, 0, 0, 0, time.UTC), []string{admins + ":18 follow-up 5"}},
		{"at not_after", time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC), []string{admins + ":18 follow-up 5"}},
		{"after not_after", time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC), []string{admins + ":18 follow-up 5"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			expect(t, check.Tree(example(t), c.now), c.want...)
		})
	}
}

// TestNoAdmins: the checks that read admins.yaml skip it when it is missing
// or did not load.
func TestNoAdmins(t *testing.T) {
	m := example(t)
	m.Remove("admins.yaml")
	expect(t, check.Tree(m, now), "admins.yaml:0 blocking 1")
	m.WriteString("admins.yaml", "schema: 1\norg_id: *x\n")
	expect(t, check.Tree(m, now), "admins.yaml:2 blocking 1")
	p, _ := load.Load(m)
	if got := check.All(p, now); len(got) != 0 {
		t.Errorf("All found %v", got)
	}
}

// TestPartlyLoaded: a value that did not load is reported once, by the
// loader, and the checks that need it skip it.
func TestPartlyLoaded(t *testing.T) {
	runRules(t, []rule{
		{"a gid that did not load", replaceIn(groups, "gid: 40100", `gid: "40100"`), []string{groups + ":4 blocking 1"}},
		{"a host key that did not load", replaceIn(enrolled, "ed25519:E3jd", "E3jd"), []string{enrolled + ":4 blocking 1"}},
		{"a not_after that did not load", replaceIn(admins, "    not_after: 2027-03-01T00:00:00Z\n", ""), []string{admins + ":16 blocking 1"}},
	})
}

// A tag that has no file is answered with the command that makes it, and
// then the file: the CLI first.
func TestMissingTagHint(t *testing.T) {
	m := example(t)
	edit(t, m, enrolled, "tags: [tag:dev]", "tags: [tag:gpu]")
	m.WriteString("secrets/access.yaml", "schema: 1\nsecrets:\n  hf-token:\n    generation: 1\n    machines:\n      - \"tag:dve\"\n")
	var messages []string
	for _, f := range check.Tree(m, now) {
		messages = append(messages, f.Message)
	}
	all := strings.Join(messages, "\n")
	for _, want := range []string{
		"the host \"dev-1\" has \"tag:gpu\", and there is no file machines/gpu.yaml: add the tag with `bunkhouse tag add gpu --delegated|--protected --login REF ...`, or by writing the file",
		"names \"tag:dve\", and there is no file machines/dve.yaml (did you mean \"dev\"?): name a tag that exists, or add the tag first with `bunkhouse tag add dve --delegated|--protected --login REF ...`, or by writing the file",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in:\n%s", want, all)
		}
	}
}
