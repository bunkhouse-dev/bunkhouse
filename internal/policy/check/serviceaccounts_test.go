package check_test

import (
	"fmt"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/source/memsource"
)

// The file of service accounts, as the tests write it.
const services = "people/service-accounts.yaml"

// addService appends a service account to people/service-accounts.yaml,
// making the file when it is missing, and its lines to retired-ids: a uid
// line, and a subid line when subid is not 0.
func addService(m *memsource.Mem, name string, uid, subid int64, status string) {
	if _, ok := m.Read(services); !ok {
		m.WriteString(services, "schema: 1\nservice_accounts:\n")
	}
	block := ""
	if subid != 0 {
		block = fmt.Sprintf("    subid_start: %d\n", subid)
	}
	appendTo(m, services, fmt.Sprintf("  %s:\n    uid: %d\n%s    name: \"%s\"\n    status: %s\n", name, uid, block, name, status))
	appendTo(m, "retired-ids", fmt.Sprintf("uid %d %s 2026-12-17\n", uid, name))
	if subid != 0 {
		appendTo(m, "retired-ids", fmt.Sprintf("subid %d %s 2026-12-17\n", subid, name))
	}
}

// The second sub-ID block, after tim's.
const block2 = 1879048192 + 65536

// The rules of C1 for a service account: one namespace and one UID
// sequence with people, retired-ids honoured, a user: reference resolving
// to a person or a service account wherever C1 allows a user, and the
// places that take a person alone.
func TestServiceAccountRules(t *testing.T) {
	ansible := func(t *testing.T, m *memsource.Mem) { addService(m, "ansible", 10001, 0, "active") }
	runRules(t, []rule{
		// Accepted.
		{"a service account in login and sudo", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			edit(t, m, dev, "login: [group:engineering]", "login: [group:engineering, user:ansible]")
			edit(t, m, dev, "sudo: [user:tim]", "sudo: [user:tim, user:ansible]")
		}, nil},
		{"a service account with a sub-ID block", func(t *testing.T, m *memsource.Mem) { addService(m, "batch-runner", 10001, block2, "active") }, nil},
		{"a removed service account, still named", func(t *testing.T, m *memsource.Mem) {
			addService(m, "ansible", 10001, 0, "removed")
			edit(t, m, dev, "login: [group:engineering]", "login: [group:engineering, user:ansible]")
		}, nil},
		{"a service account in a group", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			edit(t, m, groups, "[user:tim]", "[user:tim, user:ansible]")
		}, nil},
		{"its keys, laptop keys, extras and own dotfiles", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			m.WriteString("people/keys/ansible.pub", sshKey(7)+" ansible\n")
			m.WriteString("people/keys/ansible.age", recipientN(7)+"\n")
			m.WriteString("people/extras.yaml", "schema: 1\npeople:\n  ansible:\n    shell: /bin/sh\n")
			m.WriteString("people/dotfiles/ansible/.ansible.cfg", "[defaults]\n")
		}, nil},
		{"a person and a service account allocated in turn", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			addPerson(m, "sarah", 10002, block2)
			addService(m, "batch-runner", 10003, block2+65536, "active")
		}, nil},

		// Check 2: one namespace.
		{"the name of a person", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(services, "schema: 1\nservice_accounts:\n  tim:\n    uid: 10001\n    name: \"Tim's robot\"\n    status: active\n")
			appendTo(m, "retired-ids", "uid 10001 tim 2026-12-17\n")
		}, []string{services + ":3 blocking 2", "retired-ids:7 blocking 3", services + ":4 blocking 3", services + ":3 blocking 3"}},
		{"the name of a group", func(t *testing.T, m *memsource.Mem) {
			addService(m, "engineering", 10001, 0, "active")
		}, []string{groups + ":3 blocking 2", "retired-ids:7 blocking 3"}},
		{"a reserved name", func(t *testing.T, m *memsource.Mem) { addService(m, "daemon", 10001, 0, "active") }, []string{services + ":3 blocking 2"}},
		{"a name whose admin name is refused", func(t *testing.T, m *memsource.Mem) { addService(m, "incus", 10001, 0, "active") }, []string{services + ":3 blocking 2"}},
		{"a name of 27 characters", func(t *testing.T, m *memsource.Mem) { addService(m, "a"+strings.Repeat("b", 26), 10001, 0, "active") }, []string{services + ":3 blocking 2"}},
		{"a name of 26 characters", func(t *testing.T, m *memsource.Mem) { addService(m, "a"+strings.Repeat("b", 25), 10001, 0, "active") }, nil},
		{"a name ending in -admin", func(t *testing.T, m *memsource.Mem) { addService(m, "deploy-admin", 10001, 0, "active") }, []string{services + ":3 blocking 5"}},

		// Check 3: one UID sequence, and retired-ids.
		{"the uid of a person", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(services, "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10000\n    name: \"Ansible\"\n    status: active\n")
		}, []string{services + ":4 blocking 3", services + ":4 blocking 3"}},
		{"the sub-ID block of a person", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(services, "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10001\n    subid_start: 1879048192\n    name: \"Ansible\"\n    status: active\n")
			appendTo(m, "retired-ids", "uid 10001 ansible 2026-12-17\n")
		}, []string{services + ":5 blocking 3", services + ":5 blocking 3"}},
		{"no uid line", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(services, "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10001\n    name: \"Ansible\"\n    status: active\n")
		}, []string{services + ":4 blocking 3"}},
		{"a uid line with another number", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			edit(t, m, services, "uid: 10001", "uid: 10002")
		}, []string{services + ":4 blocking 3"}},
		{"a uid below the range", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(services, "schema: 1\nservice_accounts:\n  ansible:\n    uid: 9999\n    name: \"Ansible\"\n    status: active\n")
		}, []string{services + ":4 blocking 3", services + ":4 blocking 3"}},
		{"a uid in the range of admin accounts", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(services, "schema: 1\nservice_accounts:\n  ansible:\n    uid: 25001\n    name: \"Ansible\"\n    status: active\n")
		}, []string{services + ":4 blocking 3", services + ":4 blocking 5"}},
		{"a block with no subid line", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			edit(t, m, services, "    name:", fmt.Sprintf("    subid_start: %d\n    name:", block2))
		}, []string{services + ":5 blocking 3"}},
		{"a subid line and no block", func(t *testing.T, m *memsource.Mem) {
			addService(m, "batch-runner", 10001, block2, "active")
			edit(t, m, services, fmt.Sprintf("    subid_start: %d\n", block2), "")
		}, []string{services + ":3 blocking 3"}},

		// Check 5: the places that take a person alone.
		{"an admin account for a service account", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			m.WriteString("people/admin-keys/ansible.pub", sshKey(7)+"\n")
		}, []string{"people/admin-keys/ansible.pub:0 blocking 5"}},
		{"a service account as a standing admin", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			addTag(m, "gpu", "protected", "standing_admins: [user:ansible]\n")
		}, []string{gpu + ":2 blocking 5"}},
		{"a service account in a mirrored group", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			m.WriteString("people/idp-groups.yaml", "schema: 1\ngroups:\n  ml-research:\n    gid: 40101\n    idp_id: \"03q5sasy1abc123\"\n    status: \"active\"\n    members:\n      - \"user:ansible\"\n")
			appendTo(m, "retired-ids", "gid 40101 ml-research 2026-12-17\n")
		}, []string{"people/idp-groups.yaml:3 blocking 3", "people/idp-groups.yaml:8 blocking 5"}},

		// Check 6: a local group may not take its name.
		{"a local group with the name of a service account", func(t *testing.T, m *memsource.Mem) {
			ansible(t, m)
			appendTo(m, dev, "local_groups:\n  ansible: [user:tim]\n")
		}, []string{dev + ":6 blocking 6"}},
	})
}

// The messages say what a service account may not be, where a rule takes
// a person alone.
func TestServiceAccountMessages(t *testing.T) {
	m := example(t)
	addService(m, "ansible", 10001, 0, "active")
	m.WriteString("people/admin-keys/ansible.pub", sshKey(7)+"\n")
	addTag(m, "gpu", "protected", "standing_admins: [user:ansible]\n")
	var got []string
	for _, f := range check.Tree(m, now) {
		got = append(got, f.Message)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{
		`an admin account belongs to a person, never to a service account; "ansible" is a service account, in people/service-accounts.yaml`,
		`a standing admin is a person in people/people.yaml; "ansible" is a service account, in people/service-accounts.yaml`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in:\n%s", want, all)
		}
	}
}

// Check 4 for service accounts: an entry at the base is never deleted, its
// uid never changes, its block never changes or goes, and an account that
// had no block at the base does not get one. Its status may change.
func TestServiceAccountsAgainstBase(t *testing.T) {
	base := func(m *memsource.Mem) {
		addService(m, "ansible", 10001, 0, "active")
		addService(m, "batch-runner", 10002, block2, "active")
	}
	cases := []struct {
		name   string
		change func(m *memsource.Mem)
		want   string // "" for no finding
	}{
		{"removed", func(m *memsource.Mem) { edit(t, m, services, "status: active", "status: removed") }, ""},
		{"one more", func(m *memsource.Mem) { addService(m, "deploy", 10003, 0, "active") }, ""},
		{"an entry goes", func(m *memsource.Mem) {
			edit(t, m, services, "  ansible:\n    uid: 10001\n    name: \"ansible\"\n    status: active\n", "")
		}, `blocking 4: the service account "ansible" is at the base and missing here: an entry is never deleted`},
		{"the uid changes", func(m *memsource.Mem) { edit(t, m, services, "uid: 10001", "uid: 10009") }, `blocking 4: the uid of "ansible" is 10009 here and 10001 at the base`},
		{"the block changes", func(m *memsource.Mem) {
			edit(t, m, services, fmt.Sprintf("subid_start: %d", block2), fmt.Sprintf("subid_start: %d", block2+65536))
		}, `blocking 4: subid_start of "batch-runner" is 1879179264 here and 1879113728 at the base`},
		{"the block goes", func(m *memsource.Mem) {
			edit(t, m, services, fmt.Sprintf("    subid_start: %d\n", block2), "")
		}, `blocking 4: subid_start of "batch-runner" is 1879113728 at the base and missing here`},
		{"a block is added later", func(m *memsource.Mem) {
			edit(t, m, services, "    uid: 10001\n", fmt.Sprintf("    uid: 10001\n    subid_start: %d\n", block2+65536))
			appendTo(m, "retired-ids", fmt.Sprintf("subid %d ansible 2026-12-17\n", block2+65536))
		}, `blocking 4: the service account "ansible" has no sub-ID block at the base and has one here: a service account gets one only when asked for at allocation`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := example(t)
			base(b)
			m := b.Clone()
			c.change(m)
			var got []string
			for _, f := range againstBase(b, m) {
				got = append(got, fmt.Sprintf("%s %d: %s", f.Severity, f.Check, f.Message))
			}
			switch {
			case c.want == "" && len(got) > 0:
				t.Errorf("findings: %q", got)
			case c.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], c.want)):
				t.Errorf("findings %q, want one starting %q", got, c.want)
			}
		})
	}
}

// The sync job never touches service accounts (C1, "What the sync job may
// change": "touching any other file" is never allowed): a change of the
// sync job that adds, changes or removes one fails check 13, and one that
// leaves the file alone passes.
func TestSyncChangeLeavesServiceAccounts(t *testing.T) {
	base := example(t)
	addService(base, "ansible", 10001, 0, "active")
	for _, c := range []struct {
		name   string
		change func(m *memsource.Mem)
		want   []string
	}{
		{"a person added", func(m *memsource.Mem) { addPerson(m, "sarah", 10002, block2) }, nil},
		{"a service account added", func(m *memsource.Mem) { addService(m, "deploy", 10002, 0, "active") }, []string{services + ":0 blocking 13", "retired-ids:8 blocking 13"}},
		{"a service account removed", func(m *memsource.Mem) { edit(t, m, services, "status: active", "status: removed") }, []string{services + ":0 blocking 13"}},
		{"the file deleted", func(m *memsource.Mem) { m.Remove(services) }, []string{services + ":0 blocking 13"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := base.Clone()
			c.change(m)
			expect(t, check.SyncChange(base, m), c.want...)
		})
	}
}
