package edit_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/usernames"
)

const services = "people/service-accounts.yaml"

// A service account takes the next UID of the sequence people take from,
// a sub-ID block only when asked for, and is appended to its file, which is
// made when missing; the next person follows it.
func TestAddServiceAccount(t *testing.T) {
	m := example(t)
	key := newKey(t, "ci")
	c, err := edit.AddServiceAccount(m, now, edit.NewServiceAccount{Username: "ansible", Name: "Ansible", Keys: []string{key}, Groups: []string{"engineering"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Paths(), " "); got != "groups.yaml people/keys/ansible.pub people/service-accounts.yaml retired-ids" {
		t.Errorf("files %s", got)
	}
	apply(m, c)
	if got := read(t, m, services); got != "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10001\n    name: \"Ansible\"\n    status: active\n" {
		t.Errorf("%s:\n%s", services, got)
	}
	if r := read(t, m, "retired-ids"); !strings.HasSuffix(r, "dev-1 2026-12-17\nuid 10001 ansible 2026-12-18\n") {
		t.Errorf("retired-ids:\n%s", r)
	}
	if g := read(t, m, "groups.yaml"); !strings.Contains(g, "members: [user:ansible, user:tim]") {
		t.Errorf("groups.yaml:\n%s", g)
	}

	// The second is appended, with its block, below a comment people
	// wrote; the person after it takes the next UID and the next block.
	m.WriteString(services, read(t, m, services)+"  # the nightly jobs\n")
	c, err = edit.AddServiceAccount(m, now, edit.NewServiceAccount{Username: "batch-runner", Name: `Batch "nightly" runner`, SubIDs: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	want := "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10001\n    name: \"Ansible\"\n    status: active\n  # the nightly jobs\n" +
		"  batch-runner:\n    uid: 10002\n    subid_start: 1879113728\n    name: \"Batch \\\"nightly\\\" runner\"\n    status: active\n"
	if got := read(t, m, services); got != want {
		t.Errorf("%s:\n%s\nwant:\n%s", services, got, want)
	}
	if _, ok := c.Files["people/keys/batch-runner.pub"]; ok || !strings.Contains(strings.Join(c.Notes, "\n"), "has no SSH key") {
		t.Errorf("an account with no key: %v %q", c.Paths(), c.Notes)
	}
	c, err = edit.AddPerson(m, now, edit.NewPerson{Username: "sarah", Name: "Sarah Chen", Keys: []string{newKey(t, "s")}})
	if err != nil || !strings.Contains(string(c.Files["retired-ids"]), "uid 10003 sarah 2026-12-18\nsubid 1879179264 sarah") {
		t.Errorf("the next person: %v\n%s", err, c.Files["retired-ids"])
	}

	for name, n := range map[string]edit.NewServiceAccount{
		"a person's name":           {Username: "tim", Name: "T"},
		"a service account's name":  {Username: "ansible", Name: "A"},
		"a group's name":            {Username: "engineering", Name: "E"},
		"malformed":                 {Username: "Ansible", Name: "A"},
		"no display name":           {Username: "deploy"},
		"a display name with a tab": {Username: "deploy", Name: "De\tploy"},
		"ends in -admin":            {Username: "deploy-admin", Name: "D"},
		"a reserved name":           {Username: "daemon", Name: "D"},
		"an RSA key":                {Username: "deploy", Name: "D", Keys: []string{"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 x"}},
	} {
		c, err := edit.AddServiceAccount(m, now, n)
		if err == nil {
			err = edit.Check(m, c, now)
		}
		if err == nil {
			t.Errorf("%s: added", name)
		}
	}

	// service_accounts: {} is not rewritten: the lines are given to paste.
	m = example(t)
	m.WriteString(services, "schema: 1\nservice_accounts: {}\n")
	if _, err := edit.AddServiceAccount(m, now, edit.NewServiceAccount{Username: "deploy", Name: "Deploy"}); !errors.Is(err, edit.ErrPaste) || !strings.Contains(err.Error(), "  deploy:\n    uid: 10001\n") {
		t.Errorf("{}: %v", err)
	}

	// An identity provider does not stop it: service accounts are never
	// the sync job's.
	m = example(t)
	m.WriteString("people/people.yaml", strings.Replace(read(t, m, "people/people.yaml"), "    status:", "    email: \"ana@example.com\"\n    idp_id: \"u-tim\"\n    status:", 1))
	m.WriteString("sync.yaml", "schema: 1\nprovider: google\ndomain: example.com\ngroups:\n  include: [\"ml-*\"]\nmax_removals_per_run: 2\n")
	m.Write("usernames.go", usernames.Starter)
	if c, err := edit.AddServiceAccount(m, now, edit.NewServiceAccount{Username: "deploy", Name: "Deploy"}); err != nil || edit.Check(m, c, now) != nil {
		t.Errorf("with sync.yaml: %v", err)
	}
}

// remove and restore change the status value and no other byte of the
// file: comments, blank lines and the value's own quoting stay.
func TestServiceAccountStatus(t *testing.T) {
	m := example(t)
	before := "schema: 1\n# Accounts for jobs.\nservice_accounts:\n\n  ansible:   # runs the playbooks\n    uid: 10001\n    name: \"Ansible\"\n    status: \"active\"   # set by hand\n" +
		"  deploy:\n    uid: 10002\n    name: \"Deploy\"\n    status: active\n"
	m.WriteString(services, before)
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"uid 10001 ansible 2026-12-17\nuid 10002 deploy 2026-12-17\n")

	c, err := edit.SetServiceAccountStatus(m, now, "ansible", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files[services]), strings.Replace(before, `status: "active"   #`, `status: "removed"   #`, 1); got != want || len(c.Files) != 1 {
		t.Errorf("remove ansible:\n%s\nwant:\n%s", got, want)
	}
	apply(m, c)
	c, err = edit.SetServiceAccountStatus(m, now, "deploy", false)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if got := read(t, m, services); !strings.HasSuffix(got, "    name: \"Deploy\"\n    status: removed\n") {
		t.Errorf("remove deploy:\n%s", got)
	}
	if _, err := edit.SetServiceAccountStatus(m, now, "deploy", false); err == nil || !strings.Contains(err.Error(), "removed already") {
		t.Errorf("removed twice: %v", err)
	}
	c, err = edit.SetServiceAccountStatus(m, now, "ansible", true)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	c, err = edit.SetServiceAccountStatus(m, now, "deploy", true)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if got := read(t, m, services); got != before {
		t.Errorf("restored:\n%s\nwant:\n%s", got, before)
	}
	if _, err := edit.SetServiceAccountStatus(m, now, "tim", false); err == nil || !strings.Contains(err.Error(), "bunkhouse person remove") {
		t.Errorf("a person: %v", err)
	}
	if _, err := edit.SetServiceAccountStatus(m, now, "ansibel", false); err == nil || !strings.Contains(err.Error(), `did you mean "ansible"`) {
		t.Errorf("a typo: %v", err)
	}
}

// keys makes the account's keys the ones given: a key line not given goes,
// a given key the file lacks is appended, and comments, blank lines and
// the lines that stay are kept as they were.
func TestServiceAccountKeys(t *testing.T) {
	m := example(t)
	m.WriteString(services, "schema: 1\nservice_accounts:\n  ansible:\n    uid: 10001\n    name: \"Ansible\"\n    status: active\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"uid 10001 ansible 2026-12-17\n")
	old, keep, fresh := newKey(t, "old runner"), newKey(t, "ci runner"), newKey(t, "new runner")
	m.WriteString("people/keys/ansible.pub", "# Keys of the CI runners.\n"+old+"\n\n"+keep+"\n")

	c, err := edit.SetServiceAccountKeys(m, now, "ansible", []string{keep, fresh})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["people/keys/ansible.pub"]), "# Keys of the CI runners.\n\n"+keep+"\n"+fresh+"\n"; got != want {
		t.Errorf("keys:\n%s\nwant:\n%s", got, want)
	}
	apply(m, c)
	// The same keys again change nothing; a key compared without its
	// comment is the same key.
	if c, err := edit.SetServiceAccountKeys(m, now, "ansible", []string{fresh, strings.TrimSuffix(keep, " ci runner")}); err != nil || c != nil {
		t.Errorf("the same keys: %v %v", c, err)
	}
	for name, keys := range map[string][]string{
		"none":       nil,
		"an RSA key": {"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 x"},
	} {
		if _, err := edit.SetServiceAccountKeys(m, now, "ansible", keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := edit.SetServiceAccountKeys(m, now, "tim", []string{fresh}); err == nil || !strings.Contains(err.Error(), "is a person") {
		t.Errorf("a person: %v", err)
	}
	// An account with no keys file gets one.
	m.WriteString(services, read(t, m, services)+"  deploy:\n    uid: 10002\n    name: \"Deploy\"\n    status: active\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"uid 10002 deploy 2026-12-17\n")
	if c, err := edit.SetServiceAccountKeys(m, now, "deploy", []string{old}); err != nil || string(c.Files["people/keys/deploy.pub"]) != old+"\n" {
		t.Errorf("a first key: %v", err)
	}
}

// user:NAME names a service account wherever the tools take a member: a
// group's members, a tag's login and sudo, and a local group. It is not a
// standing admin, and no group or local group takes its name.
func TestServiceAccountReferences(t *testing.T) {
	m := example(t)
	c, err := edit.AddServiceAccount(m, now, edit.NewServiceAccount{Username: "deploy", Name: "Deploy", Keys: []string{newKey(t, "d")}})
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if c, err := edit.AddGroup(m, now, "deployers", []string{"user:deploy", "user:tim"}); err != nil || edit.Check(m, c, now) != nil {
		t.Errorf("a group with the account: %v", err)
	}
	if _, err := edit.AddGroup(m, now, "deploy", nil); err == nil || !strings.Contains(err.Error(), "is a service account") {
		t.Errorf("a group with its name: %v", err)
	}
	if _, err := edit.AddGroup(m, now, "x", []string{"deploy"}); err == nil || !strings.Contains(err.Error(), `did you mean "user:deploy"`) {
		t.Errorf("its name with no prefix: %v", err)
	}
	if c, err := edit.ChangeGroup(m, now, "engineering", []string{"user:deploy"}, nil); err != nil || edit.Check(m, c, now) != nil {
		t.Errorf("added to a group: %v", err)
	}
	tc := edit.TagChange{AddLogin: []string{"user:deploy"}, AddSudo: []string{"user:deploy"}, AddLocal: []edit.LocalGrant{{Group: "docker", Member: "user:deploy"}}}
	if c, err := edit.ChangeTag(m, now, "dev", tc); err != nil || edit.Check(m, c, now) != nil {
		t.Errorf("login, sudo and a local group of a tag: %v", err)
	} else if got := string(c.Files["machines/dev.yaml"]); got != "schema: 1\nkind: delegated\nlogin: [group:engineering, user:deploy]\nsudo: [user:deploy, user:tim]\nlocal_groups:\n  docker: [user:deploy]\n" {
		t.Errorf("machines/dev.yaml:\n%s", got)
	}
	if _, err := edit.ChangeTag(m, now, "dev", edit.TagChange{AddLocal: []edit.LocalGrant{{Group: "deploy", Member: "user:tim"}}}); err == nil || !strings.Contains(err.Error(), "a service account") {
		t.Errorf("a local group with its name: %v", err)
	}
	m.WriteString("machines/gpu.yaml", "schema: 1\nkind: protected\nlogin: [user:tim]\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"tag gpu protected 2026-12-17\n")
	if _, err := edit.ChangeTag(m, now, "gpu", edit.TagChange{AddStandingAdmins: []string{"user:deploy"}}); err == nil || !strings.Contains(err.Error(), "is a service account") {
		t.Errorf("a standing admin: %v", err)
	}
}
