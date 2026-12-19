package release_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// appendTo adds text at the end of a file of the organisation's tree.
func appendTo(o *buildtest.Org, path, text string) {
	data, _ := o.Tree.Read(path)
	o.Tree.WriteString(path, string(data)+text)
}

// teamOfOne is C1's team of one: tim is the only admin and the only
// person, has an admin account with two keys and signed admin dotfiles,
// and is the standing admin of the protected tag inference. It is snapshot
// 2, with tim-admin's since 2.
func teamOfOne(t *testing.T) *buildtest.Org {
	t.Helper()
	o := org(t)
	o.AddAdminKeys("tim", signingtest.LoginKey("tim-admin").String()+" yubikey")
	o.AddAdminKeys("tim", signingtest.LoginKey("tim-admin/2").String()+" spare")
	o.Tree.WriteString("machines/inference.yaml", "schema: 1\nkind: protected\nstanding_admins: [user:tim]\n")
	appendTo(o, "retired-ids", "tag inference protected 2026-12-17\n")
	o.Tree.WriteString("people/admin-dotfiles/tim/.bashrc", buildtest.AdminBashrc)
	o.Tree.WriteExec("people/admin-dotfiles/tim/bin/status", []byte("#!/bin/sh\nsystemctl --failed\n"))
	o.Sign()
	return o
}

// addSarah adds the person sarah, with uid 10001.
func addSarah(o *buildtest.Org) {
	appendTo(o, "people/people.yaml", "  sarah:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Sarah\"\n    status: \"active\"\n")
	appendTo(o, "retired-ids", "uid 10001 sarah 2026-12-17\nsubid 1879113728 sarah 2026-12-17\n")
}

// signPayload writes payload into the tree as the newest snapshot, signed by
// the organisation's admin, whatever it holds.
func signPayload(t *testing.T, o *buildtest.Org, payload []byte) {
	t.Helper()
	sig, err := signing.DecodeBase64(o.Admin.SignSSH(t, signing.SnapshotDomain, payload))
	if err != nil {
		t.Fatal(err)
	}
	e := signing.Envelope{Payload: payload, Signatures: []signing.AdminSignature{{Admin: "tim", Key: o.Admin.Public().Fingerprint(), SSHSig: sig}}}
	b, err := signed.WriteSnapshot(e)
	if err != nil {
		t.Fatal(err)
	}
	o.Tree.Write(signed.SnapshotFile, b)
	o.Snapshots = append(o.Snapshots, e)
}

// signWith signs the next snapshot of the tree as bunkhouse sign would, with
// change applied to it first.
func signWith(t *testing.T, o *buildtest.Org, change func(s *signing.Snapshot)) {
	t.Helper()
	o.Clock += 60
	s, err := derive.Snapshot(o.Policy(), o.Head().Hash, o.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	s.SignedAt = o.Clock
	change(s)
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	signPayload(t, o, payload)
}

// compare runs the release check on change, with base the accepted state
// before it and anchor the base's, and compares change with base. It fails
// the test when the release check does not pass.
func compare(t *testing.T, base, change *memsource.Mem, anchor signing.Anchor) []load.Finding {
	t.Helper()
	v, err := check(t, hist(t, base, change), anchor)
	if err != nil {
		t.Fatal(err)
	}
	findings, found, err := v.Compare("s0")
	if err != nil || !found {
		t.Fatalf("compare: %v %v", found, err)
	}
	return findings
}

// keys writes findings as file:line severity check, sorted.
func keys(findings []load.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s:%d %s %d", f.File, f.Line, f.Severity, f.Check))
	}
	slices.Sort(out)
	return out
}

func expect(t *testing.T, got []load.Finding, want ...string) {
	t.Helper()
	slices.Sort(want)
	if k := keys(got); !slices.Equal(k, want) {
		t.Errorf("findings %q, want %q: %v", k, want, got)
	}
}

// C1, Fixtures: "A team of one: one admin with two keys, the same person as
// the only person, added by hand with no sync.yaml, and as a standing admin,
// with signed admin dotfiles. It must pass bunkhouse check and build with no
// second signature anywhere."
func TestTeamOfOne(t *testing.T) {
	o := teamOfOne(t)
	v, err := check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.FollowUps) != 0 || len(v.Snapshot.AdminAccounts) != 1 || v.Snapshot.AdminAccounts[0].Since != 2 || len(v.Snapshot.AdminAccounts[0].Dotfiles) != 2 {
		t.Fatalf("follow-ups %v, accounts %+v", v.FollowUps, v.Snapshot.AdminAccounts)
	}
	findings, found, err := v.Compare("s0")
	if err != nil || !found || len(findings) != 0 {
		t.Errorf("against itself: %v %v %v", findings, found, err)
	}
}

// C1, check 9, since: compared with the base's snapshot.
func TestAdminSince(t *testing.T) {
	const at = signed.SnapshotFile + ":0 blocking 9"
	cases := []struct {
		name   string
		change func(t *testing.T, o *buildtest.Org)
		want   []string
	}{
		{"unchanged", func(t *testing.T, o *buildtest.Org) { o.Bump() }, nil},
		// The base is snapshot 3 and tim-admin's since is 2 there.
		{"a reinstatement to the snapshot's own number", func(t *testing.T, o *buildtest.Org) {
			signWith(t, o, func(s *signing.Snapshot) { s.AdminAccounts[0].Since = 4 })
		}, nil},
		{"an admin account whose since changed to a number that is not above the base's policy_serial", func(t *testing.T, o *buildtest.Org) {
			signWith(t, o, func(s *signing.Snapshot) { s.AdminAccounts[0].Since = 3 })
		}, []string{at}},
		{"a new account", func(t *testing.T, o *buildtest.Org) {
			addSarah(o)
			o.AddAdminKeys("sarah", signingtest.LoginKey("sarah-admin").String())
			o.Sign()
		}, nil},
		{"a new account whose since is not above the base's policy_serial", func(t *testing.T, o *buildtest.Org) {
			addSarah(o)
			o.AddAdminKeys("sarah", signingtest.LoginKey("sarah-admin").String())
			signWith(t, o, func(s *signing.Snapshot) { s.AdminAccounts[0].Since = 3 })
		}, []string{at}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := teamOfOne(t)
			o.Bump()
			base, anchor := o.State(), o.Anchor()
			c.change(t, o)
			expect(t, compare(t, base, o.State(), anchor), c.want...)
		})
	}

	// "an admin account whose since is above the snapshot's own
	// policy_serial": the snapshot is not a valid one, and the release
	// check refuses it.
	t.Run("an admin account whose since is above the snapshot's own policy_serial", func(t *testing.T) {
		o := teamOfOne(t)
		base, anchor := o.State(), o.Anchor()
		o.Clock += 60
		s, err := derive.Snapshot(o.Policy(), o.Head().Hash, o.Snapshot())
		if err != nil {
			t.Fatal(err)
		}
		s.SignedAt = o.Clock
		s.AdminAccounts[0].Since = 3 // the snapshot's own number, so it writes
		payload, err := s.Payload()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(payload, []byte(`"since":3`)) {
			t.Fatalf("payload %s", payload)
		}
		signPayload(t, o, bytes.Replace(payload, []byte(`"since":3`), []byte(`"since":4`), 1))
		if _, err := check(t, hist(t, base, o.State()), anchor); !errors.Is(err, release.ErrSnapshot) {
			t.Fatalf("got %v", err)
		}
	})
}

// C1, check 10: "A line present at the base is still present, unless the
// snapshot names a later admins record than the base's snapshot does."
func TestRevocationLines(t *testing.T) {
	const at = signed.TicketDir + "revoked:0 blocking 10"
	other := "apr-0000000000000000000000000z"
	cases := []struct {
		name   string
		change func(t *testing.T, o *buildtest.Org)
		want   []string
	}{
		{"a line added", func(t *testing.T, o *buildtest.Org) {
			o.Revoke(other)
			o.Sign()
		}, nil},
		{"a revocation line that changed", func(t *testing.T, o *buildtest.Org) {
			o.Tree.WriteString(signed.TicketDir+"revoked", other+"\n")
			o.Sign()
		}, []string{at}},
		{"a revocation line removed with no new admins record", func(t *testing.T, o *buildtest.Org) {
			o.Tree.Remove(signed.TicketDir + "revoked")
			o.Sign()
		}, []string{at}},
		{"a revocation line removed with a new admins record", func(t *testing.T, o *buildtest.Org) {
			o.Tree.Remove(signed.TicketDir + "revoked")
			o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
			o.Sign()
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := teamOfOne(t)
			id := o.Approve("tim-admin", "tag:inference", buildtest.Now.Add(-time.Hour), 2*time.Hour, "debug")
			o.Revoke(id)
			o.Sign()
			base, anchor := o.State(), o.Anchor()
			c.change(t, o)
			expect(t, compare(t, base, o.State(), anchor), c.want...)
		})
	}
}

// C1, check 14, against the base: a ticket file is never edited, a new one
// does not reuse a revoked id, and one that is gone was allowed to go.
func TestTicketFilesAgainstBase(t *testing.T) {
	cases := []struct {
		name string
		// base makes the base from the team of one and returns the
		// ticket's id; change makes the change from the base.
		base   func(t *testing.T, o *buildtest.Org) string
		change func(t *testing.T, o *buildtest.Org, id string)
		want   bool // a blocking finding of check 14 on the ticket's file
	}{
		{"kept", live, func(t *testing.T, o *buildtest.Org, id string) {}, false},
		{"deleted while live and not revoked", live, remove, true},
		{"deleted after it expired", func(t *testing.T, o *buildtest.Org) string {
			return o.Approve("tim-admin", "tag:inference", buildtest.Now.Add(-3*time.Hour), time.Hour, "done")
		}, remove, false},
		{"deleted after a new admins record", live, func(t *testing.T, o *buildtest.Org, id string) {
			o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
			o.Sign()
			remove(t, o, id)
		}, false},
		{"deleted after it was revoked", func(t *testing.T, o *buildtest.Org) string {
			id := live(t, o)
			o.Revoke(id)
			o.Sign()
			return id
		}, remove, false},
		{"a ticket file that was edited", live, func(t *testing.T, o *buildtest.Org, id string) {
			path := signed.TicketDir + id + ".json"
			data, _ := o.Tree.Read(path)
			e, err := signed.ReadTicket(data)
			if err != nil {
				t.Fatal(err)
			}
			zed := softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "release/zed")}
			sig, _ := signing.DecodeBase64(zed.SignSSH(t, signing.TicketDomain, e.Payload))
			e.Signatures = append(e.Signatures, signing.AdminSignature{Admin: "zed", Key: zed.Public().Fingerprint(), SSHSig: sig})
			data, err = signed.WriteTicket(e)
			if err != nil {
				t.Fatal(err)
			}
			o.Tree.Write(path, data)
		}, true},
		{"a new ticket whose id is on a revoked line at the base", func(t *testing.T, o *buildtest.Org) string {
			id := live(t, o)
			o.Revoke(id)
			o.Sign()
			remove(t, o, id)
			return id
		}, func(t *testing.T, o *buildtest.Org, id string) {
			data, err := signed.WriteTicket(o.Tickets[len(o.Tickets)-1])
			if err != nil {
				t.Fatal(err)
			}
			o.Tree.Write(signed.TicketDir+id+".json", data)
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := teamOfOne(t)
			id := c.base(t, o)
			base, anchor := o.State(), o.Anchor()
			c.change(t, o, id)
			var want []string
			if c.want {
				want = []string{signed.TicketDir + id + ".json:0 blocking 14"}
			}
			expect(t, compare(t, base, o.State(), anchor), want...)
		})
	}
}

// live approves a ticket for tim-admin on inference, live from an hour
// before the tests' clock to an hour after.
func live(t *testing.T, o *buildtest.Org) string {
	return o.Approve("tim-admin", "tag:inference", buildtest.Now.Add(-time.Hour), 2*time.Hour, "debug")
}

// remove deletes the ticket's file.
func remove(t *testing.T, o *buildtest.Org, id string) {
	o.Tree.Remove(signed.TicketDir + id + ".json")
}

// Follow-up 4: "A ticket in approvals/ that has expired, or that no longer
// verifies under the last chain record." Neither stops the release check.
func TestDeadTickets(t *testing.T) {
	o := teamOfOne(t)
	expiredID := o.Approve("tim-admin", "tag:inference", buildtest.Now.Add(-2*time.Hour), time.Hour, "done")
	liveID := live(t, o)
	v, err := check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	expect(t, v.FollowUps, signed.TicketDir+expiredID+".json:0 follow-up 4")
	if len(v.FollowUps) == 1 && !strings.Contains(v.FollowUps[0].Message, "expired at") {
		t.Errorf("message: %s", v.FollowUps[0].Message)
	}

	// A new admins record: the live ticket names the one before.
	o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
	o.Sign()
	v, err = check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	expect(t, v.FollowUps, signed.TicketDir+expiredID+".json:0 follow-up 4", signed.TicketDir+liveID+".json:0 follow-up 4")
}
