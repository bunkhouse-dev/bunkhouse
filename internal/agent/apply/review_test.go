package apply_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
)

// TestReviewAgentC2: an account that a clash kept out of the commit is not
// served by a later reconcile once the clash is gone, because the commit
// bound nothing for it. It is served from the next commit, which binds it.
func TestReviewAgentC2(t *testing.T) {
	h := newHost(t)
	passwd := h.fake.Files["/etc/passwd"]
	h.fake.Files["/etc/passwd"] = append(slices.Clone(passwd), "sarah:x:1001:1001::/home/sarah:/bin/sh\n"...)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	bound := func() bool {
		return slices.ContainsFunc(h.store.State().Bindings.Accounts, func(b state.Binding) bool { return b.Name == "sarah" })
	}
	if bound() {
		t.Fatal("a skipped account was bound")
	}

	h.fake.Files["/etc/passwd"] = passwd
	h.mustReconcile()
	if _, ok := h.table()["sarah"]; ok {
		t.Error("a reconcile serves sarah, whom no commit bound")
	}
	if _, ok := h.keys("sarah"); ok {
		t.Error("a reconcile gave keys to sarah, whom no commit bound")
	}

	h.commit(h.cp)
	h.mustReconcile()
	if a, ok := h.table()["sarah"]; !ok || !a.Login || !bound() {
		t.Errorf("after the next commit sarah is %+v, bound %v", a, bound())
	}
}

// TestReviewAgentC3: a local group with the name or the GID of
// bunkhouse-people stops the host serving anyone, and what it had put in
// place is withdrawn and torn down, not left as it was.
func TestReviewAgentC3(t *testing.T) {
	for name, line := range map[string]string{
		"name": "bunkhouse-people:x:4000:lou\n",
		"gid":  "people:x:40000:lou\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.commit(h.checkpoint(nil))
			h.mustReconcile()
			h.fake.Running[10042] = true
			h.fake.After = invariants(t)

			h.fake.Files["/etc/group"] = append(slices.Clone(h.fake.Files["/etc/group"]), line...)
			if err := h.reconcile(); err != nil {
				t.Fatal(err)
			}
			if tbl := h.table(); len(tbl) != 0 {
				t.Errorf("the table still serves %v", tbl)
			}
			for _, who := range []string{"priya", "sarah", "tim"} {
				if _, ok := h.keys(who); ok {
					t.Errorf("%s still has keys", who)
				}
				if _, ok := h.sudo(who); ok {
					t.Errorf("%s still has sudo", who)
				}
			}
			if h.fake.Running[10042] || !slices.Contains(h.fake.Ops, "end 10042") {
				t.Errorf("sarah (10042) was not torn down: %v", h.fake.Ops)
			}
		})
	}
}

// TestReviewLoginpathH6: the teardown of an account that is no longer
// active ends its scheduled work, cron, at, timers and linger, before its
// sessions; that of an account that stays active (it lost sudo) leaves
// them. C3, "What ends each thing": "cron, at, timers and linger of a
// locked account: Teardown (R14)."
func TestReviewLoginpathH6(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	for _, uid := range []uint32{10042, 10001} {
		h.fake.Running[uid] = true
		h.fake.Scheduled[uid] = true
	}
	h.fake.Ops = nil
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		p.Tags[0].Login = []string{"priya", "tim"}
		p.Tags[0].Delegated.Sudo = []string{"priya"}
	}))
	h.mustReconcile()
	if h.fake.Scheduled[10042] {
		t.Error("sarah's scheduled work is left")
	}
	if i, j := slices.Index(h.fake.Ops, "unschedule 10042"), slices.Index(h.fake.Ops, "end 10042"); i < 0 || j < i {
		t.Errorf("sarah's scheduled work is not ended before her sessions: %v", h.fake.Ops)
	}
	if !h.fake.Scheduled[10001] || !slices.Contains(h.fake.Ops, "end 10001") {
		t.Errorf("tim, who only lost sudo: scheduled %v, ops %v", h.fake.Scheduled[10001], h.fake.Ops)
	}
}

// TestReviewLoginpathH9: condition 2 covers an account's private group and
// a source after the agent's module, and condition 3 asks sudo itself.
func TestReviewLoginpathH9(t *testing.T) {
	t.Run("private group", func(t *testing.T) {
		h := newHost(t)
		h.fake.OtherGroup = []string{"sarah:x:20000:"}
		if p := h.resolveWith(h.checkpoint(nil), true); !skipped(p, "sarah") {
			t.Errorf("a group named sarah from another source: skipped %+v", p.Skipped)
		}
	})
	t.Run("source after the module", func(t *testing.T) {
		h := newHost(t)
		h.fake.Files["/etc/nsswitch.conf"] = []byte("passwd: files bunkhouse [NOTFOUND=return] sss\ngroup: files bunkhouse sss\n")
		h.fake.Later = map[string]fakesystem.Lines{"sss": {Passwd: []string{"tim:x:20050:20050::/home/tim:/bin/sh"}}}
		if p := h.resolveWith(h.checkpoint(nil), true); !skipped(p, "tim") {
			t.Errorf("tim from a source after the module: skipped %+v", p.Skipped)
		}
	})
	t.Run("sudo", func(t *testing.T) {
		h := newHost(t)
		h.commit(h.checkpoint(nil))
		h.mustReconcile()
		if _, ok := h.sudo("sarah"); !ok {
			t.Fatal("sarah has no sudo rule to compare")
		}
		f, err := apply.GatherFacts(h.fake, apply.Lookups{}, nil)
		if err != nil || len(f.Sudo) != 0 {
			t.Fatalf("the agent's own rules: %q %v", f.Sudo, err)
		}
		h.fake.SudoRules = map[string][]string{"tim": {"(root) /usr/bin/id"}, "sarah": {"(ALL) ALL"}}
		f, err = apply.GatherFacts(h.fake, apply.Lookups{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Sudo) != 2 || !strings.Contains(f.Sudo[0], "sarah") || !strings.Contains(f.Sudo[1], "tim") {
			t.Errorf("rules the agent did not write: %q", f.Sudo)
		}
		if p := h.resolve(); !slices.Equal(p.Reports[:2], f.Sudo) {
			t.Errorf("not reported: %q", p.Reports)
		}
	})
}

func skipped(p core.Plan, name string) bool {
	return slices.ContainsFunc(p.Skipped, func(s core.Skip) bool { return s.Name == name && !s.Group })
}
