package dirsync_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/dirsync"
	"bunkhouse.io/internal/dirsync/idp"
)

// The sync job never touches service accounts (C1, "What the sync job may
// change"): one the identity provider has never heard of is not removed,
// its file is never written, and a new person allocated beside it gets
// neither its name nor its UID nor its sub-ID block, since people and
// service accounts share one namespace and one sequence.
func TestLeavesServiceAccounts(t *testing.T) {
	const services = "schema: 1\nservice_accounts:\n" +
		"  # runs the nightly jobs\n" +
		"  schen:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Batch runner\"\n    status: active\n"
	r := newRun(t, "")
	r.store.m.WriteString("people/service-accounts.yaml", services)
	retired := r.store.file(t, "retired-ids")
	r.store.m.WriteString("retired-ids", retired+"uid 10001 schen 2026-12-17\nsubid 1879113728 schen 2026-12-17\n")
	r.store.passes(t)

	r.dir.User(idp.User{ID: "u-sarah", Email: "sarah.chen@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"})
	r.dir.Group(idp.Group{ID: "g-ml", Name: "ml-research", Email: "ml-research@example.com"}, "u-sarah")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	r.store.passes(t)
	for _, c := range r.store.accepted {
		if _, ok := c.Files["people/service-accounts.yaml"]; ok {
			t.Errorf("a change of the sync job writes people/service-accounts.yaml")
		}
	}
	if got := r.store.file(t, "people/service-accounts.yaml"); got != services {
		t.Errorf("people/service-accounts.yaml changed:\n%s", got)
	}
	people := r.store.file(t, "people/people.yaml")
	if strings.Contains(people, "  schen:") || !strings.Contains(people, "    uid: 10002\n    subid_start: 1879179264\n") {
		t.Errorf("the new person took the service account's name, UID or block:\n%s", people)
	}
	if strings.Contains(r.out.String(), "remove schen") {
		t.Errorf("the sync job removes a service account:\n%s", r.out.String())
	}
}
