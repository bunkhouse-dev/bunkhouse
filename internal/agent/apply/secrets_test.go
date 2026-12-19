package apply_test

import (
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// The secrets of these tests, on dev-1's tag dev: wiki-token is read by
// engineering (priya, sarah and tim), db-root by root only.
var (
	wikiToken = verify.Secret{Name: "wiki-token", Generation: 1, Tags: []string{"dev"}, Readers: "group",
		Group: "engineering", GID: 40111, EnvVar: "WIKI_TOKEN", Restart: "manual"}
	dbRoot = verify.Secret{Name: "db-root", Generation: 1, Tags: []string{"dev"}, Readers: "root", Restart: "manual"}
)

const (
	wikiPath = system.SecretsDir + "/wiki-token"
	dbPath   = system.SecretsDir + "/db-root"
)

// withKey gives the fake host an identity file, as enrollment makes one.
func withKey(t *testing.T, h *host) *identity.Identity {
	t.Helper()
	id, err := identity.New(rand.Reader, time.Unix(issued, 0))
	if err != nil {
		t.Fatal(err)
	}
	h.fake.Files[identity.Path] = id.Encode()
	return id
}

// sealed holds the files seal wrote, so that the same secret, value and
// recipients give the same file, as they do in a policy directory between
// two builds.
var sealed sync.Map

// seal writes s's file with value, for the scope that p and the entry
// give, encrypted to recipients.
func seal(t *testing.T, p *outer.Payload, s verify.Secret, value string, recipients ...string) []byte {
	t.Helper()
	key := fmt.Sprint(p.OrgID, s.Name, s.Generation, s.Tags, s.Readers, s.Group, s.GID, value, recipients)
	if b, ok := sealed.Load(key); ok {
		return b.([]byte)
	}
	scope, err := signing.SecretScope(p.OrgID, signing.SnapshotSecret{
		Name: s.Name, Generation: s.Generation, Tags: s.Tags, Readers: signing.Readers(s.Readers), Group: s.Group, GID: s.GID,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := sopsfile.Seal(sopsfile.Document{Scope: scope, Value: []byte(value)}, recipients, time.Unix(issued, 0))
	if err != nil {
		t.Fatal(err)
	}
	sealed.Store(key, b)
	return b
}

// setSecret puts the entry in the snapshot and the file in the payload, in
// place of any of that name.
func setSecret(s *verify.Snapshot, p *outer.Payload, entry verify.Secret, file []byte) {
	s.Secrets = slices.DeleteFunc(s.Secrets, func(x verify.Secret) bool { return x.Name == entry.Name })
	s.Secrets = append(s.Secrets, entry)
	slices.SortFunc(s.Secrets, func(a, b verify.Secret) int { return strings.Compare(a.Name, b.Name) })
	p.Secrets = slices.DeleteFunc(p.Secrets, func(x outer.Secret) bool { return x.Name == entry.Name })
	if file != nil {
		p.Secrets = append(p.Secrets, outer.Secret{Name: entry.Name, SOPS: file})
		slices.SortFunc(p.Secrets, func(a, b outer.Secret) int { return strings.Compare(a.Name, b.Name) })
	}
}

// secretsCheckpoint is the example with wiki-token and db-root, both
// encrypted to id, then changed by change.
func secretsCheckpoint(h *host, id *identity.Identity, wiki string, change func(p *outer.Payload, s *verify.Snapshot)) *core.Checkpoint {
	return h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		setSecret(s, p, wikiToken, seal(h.t, p, wikiToken, wiki, id.AgeRecipient()))
		setSecret(s, p, dbRoot, seal(h.t, p, dbRoot, "db-password", id.AgeRecipient()))
		if change != nil {
			change(p, s)
		}
	})
}

// reconcilePlan resolves and carries out the plan, and returns it, with the
// views as the reconcile left them.
func (h *host) reconcilePlan() (core.Plan, error) {
	h.t.Helper()
	p := h.resolve()
	r := apply.Reconciler{Sys: h.fake, Store: h.store, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return p, r.Reconcile(p)
}

func opsWith(ops []string, prefixes ...string) []string {
	var out []string
	for _, op := range ops {
		for _, p := range prefixes {
			if strings.HasPrefix(op, p) {
				out = append(out, op)
				break
			}
		}
	}
	return out
}

func TestSecretsDelivered(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
	h.mustReconcile()

	if got := string(h.fake.Files[wikiPath]); got != "wiki-v1" {
		t.Errorf("wiki-token holds %q", got)
	}
	if m := h.fake.Meta[wikiPath]; m != (fakesystem.Meta{GID: 40111, Mode: 0o440}) {
		t.Errorf("wiki-token's owner and mode %+v", m)
	}
	if got := string(h.fake.Files[dbPath]); got != "db-password" || h.fake.Meta[dbPath] != (fakesystem.Meta{Mode: 0o400}) {
		t.Errorf("db-root %q %+v", got, h.fake.Meta[dbPath])
	}
	st := h.store.State()
	wiki := st.InPlace.Secrets["wiki-token"]
	if wiki.Status != state.Done || wiki.GID != 40111 || !slices.Equal(wiki.Readers, []string{"priya", "sarah", "tim"}) ||
		wiki.File == "" || !strings.HasPrefix(wiki.Scope, "sha256:") {
		t.Errorf("wiki-token's record %+v", wiki)
	}
	if db := st.InPlace.Secrets["db-root"]; db.Status != state.Done || db.GID != 0 || len(db.Readers) != 0 {
		t.Errorf("db-root's record %+v", db)
	}
	if len(st.InPlace.Secrets) != 2 {
		t.Errorf("records %v: secrets on other tags are not delivered", st.InPlace.Secrets)
	}
	// The secrets are delivered after the table gives the group its
	// members.
	ops := h.fake.Ops
	if i, j := slices.Index(ops, "replace "+table.Path), slices.Index(ops, "secret wiki-token"); i < 0 || j < i {
		t.Errorf("ops %v", ops)
	}

	// Nothing changed: nothing is written, or decrypted.
	h.fake.Ops = nil
	delete(h.fake.Files, identity.Path)
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("a second reconcile changed %v", h.fake.Ops)
	}
}

func TestSecretsViews(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.commit(secretsCheckpoint(h, id, "wiki-v1", func(p *outer.Payload, s *verify.Snapshot) {
		// db-root's file is for another host only.
		other, err := agex25519.Generate()
		if err != nil {
			t.Fatal(err)
		}
		setSecret(s, p, dbRoot, seal(t, p, dbRoot, "x", other.Recipient()))
	}))
	p, err := h.reconcilePlan()
	if err != nil {
		t.Fatal(err)
	}
	var sarah []string
	for _, v := range p.Views["sarah"].Secrets {
		sarah = append(sarah, fmt.Sprintf("%s %v %s", v.Name, v.Readable, v.EnvVar))
	}
	if !slices.Equal(sarah, []string{"wiki-token true WIKI_TOKEN"}) {
		t.Errorf("sarah's view %v", sarah)
	}
	if _, ok := h.fake.Files[dbPath]; ok {
		t.Error("db-root was delivered without a wrapping for this host")
	}
	if _, ok := h.store.State().InPlace.Secrets["db-root"]; ok {
		t.Error("db-root has a record")
	}
}

// TestSecretsNotDelivered covers C2's examples: a file that another
// secret's file was put in place of, and one from before the generation
// was raised. Each is not delivered, the copy delivered earlier is removed,
// and the reason is in the views; the other secret is delivered all the
// same.
func TestSecretsNotDelivered(t *testing.T) {
	tests := []struct {
		name   string
		change func(t *testing.T, id *identity.Identity, p *outer.Payload, s *verify.Snapshot)
		reason string
	}{
		{"another secret's file", func(t *testing.T, id *identity.Identity, p *outer.Payload, s *verify.Snapshot) {
			setSecret(s, p, wikiToken, seal(t, p, dbRoot, "db-password", id.AgeRecipient()))
		}, "another scope"},
		{"an older generation", func(t *testing.T, id *identity.Identity, p *outer.Payload, s *verify.Snapshot) {
			old := seal(t, p, wikiToken, "wiki-v1", id.AgeRecipient())
			next := wikiToken
			next.Generation = 2
			setSecret(s, p, next, old)
		}, "another scope"},
		{"not in the profile", func(t *testing.T, id *identity.Identity, p *outer.Payload, s *verify.Snapshot) {
			setSecret(s, p, wikiToken, []byte("scope: x\nvalue: y\n"))
		}, "SOPS profile"},
		{"a changed value", func(t *testing.T, id *identity.Identity, p *outer.Payload, s *verify.Snapshot) {
			b := seal(t, p, wikiToken, "wiki-v1", id.AgeRecipient())
			f, err := sopsfile.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			other := seal(t, p, wikiToken, "wiki-v9", id.AgeRecipient())
			g, _ := sopsfile.Parse(other)
			setSecret(s, p, wikiToken, []byte(strings.Replace(string(b), f.Value, g.Value, 1)))
		}, "changed after it was written"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			id := withKey(t, h)
			h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
			h.mustReconcile()
			if _, ok := h.fake.Files[wikiPath]; !ok {
				t.Fatal("not delivered at first")
			}
			h.commit(secretsCheckpoint(h, id, "wiki-v1", func(p *outer.Payload, s *verify.Snapshot) {
				p.Serial++
				tt.change(t, id, p, s)
			}))
			p, err := h.reconcilePlan()
			if err != nil {
				t.Fatalf("a secret that fails a delivery rule fails the reconcile: %v", err)
			}
			if _, ok := h.fake.Files[wikiPath]; ok {
				t.Error("the earlier copy is still there")
			}
			if _, ok := h.store.State().InPlace.Secrets["wiki-token"]; ok {
				t.Error("the record is still there")
			}
			if _, ok := h.fake.Files[dbPath]; !ok {
				t.Error("db-root is gone too")
			}
			for _, v := range p.Views["sarah"].Secrets {
				if v.Name == "wiki-token" && (v.Readable || v.EnvVar != "" || !strings.Contains(v.WhyNot, tt.reason)) {
					t.Errorf("sarah's view %+v", v)
				}
			}
		})
	}
}

// TestSecretsProcessRule: before a delivery to a reader group, a process
// of an account that is not a reader and holds the group's GID is ended;
// a reader's and root's are left.
func TestSecretsProcessRule(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.fake.Procs = []fakesystem.Proc{
		{Proc: system.Proc{PID: 100, Start: 1, UID: 1000, Name: "lou's shell"}, GIDs: []uint32{1000, 40111}},
		{Proc: system.Proc{PID: 101, Start: 1, UID: 0, Name: "sudo"}, GIDs: []uint32{0, 40111}},
		{Proc: system.Proc{PID: 102, Start: 1, UID: 10042, Name: "sarah's shell"}, GIDs: []uint32{10042, 40111}},
		{Proc: system.Proc{PID: 103, Start: 1, UID: 1000, Name: "lou's other"}, GIDs: []uint32{1000}},
	}
	h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
	h.mustReconcile()
	var left []int
	for _, p := range h.fake.Procs {
		left = append(left, p.PID)
	}
	if !slices.Equal(left, []int{101, 102, 103}) {
		t.Errorf("left %v", left)
	}
	if got := opsWith(h.fake.Ops, "kill", "secret wiki-token"); !slices.Equal(got, []string{"kill 100", "secret wiki-token"}) {
		t.Errorf("ops %v", got)
	}

	// A new value is a delivery too: priya left engineering and kept the
	// GID in a process, which is ended before the new value is written.
	h.fake.Procs = append(h.fake.Procs, fakesystem.Proc{Proc: system.Proc{PID: 104, Start: 1, UID: 10007, Name: "priya's job"}, GIDs: []uint32{40111}})
	h.fake.Ops = nil
	h.commit(secretsCheckpoint(h, id, "wiki-v2", func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		for i := range p.Groups {
			if p.Groups[i].Name == "engineering" {
				p.Groups[i].Members = []string{"sarah", "tim"}
			}
		}
	}))
	h.mustReconcile()
	if got := opsWith(h.fake.Ops, "kill", "secret wiki-token"); !slices.Equal(got, []string{"kill 104", "secret wiki-token"}) {
		t.Errorf("ops %v", got)
	}
	if got := string(h.fake.Files[wikiPath]); got != "wiki-v2" {
		t.Errorf("wiki-token holds %q", got)
	}

	// A process that will not end: the delivery waits and is reported,
	// and the value delivered earlier stays.
	h.fake.Procs = append(h.fake.Procs, fakesystem.Proc{Proc: system.Proc{PID: 105, Start: 1, UID: 1000}, GIDs: []uint32{40111}})
	h.fake.Fail = map[string]error{"kill 105": fmt.Errorf("stuck")}
	h.commit(secretsCheckpoint(h, id, "wiki-v3", func(p *outer.Payload, s *verify.Snapshot) { p.Serial += 2 }))
	if err := h.reconcile(); err == nil || !strings.Contains(err.Error(), "delivery waits") {
		t.Errorf("reconcile: %v", err)
	}
	if got := string(h.fake.Files[wikiPath]); got != "wiki-v2" {
		t.Errorf("wiki-token holds %q", got)
	}
	h.fake.Fail = nil
	h.mustReconcile()
	if got := string(h.fake.Files[wikiPath]); got != "wiki-v3" {
		t.Errorf("wiki-token holds %q", got)
	}
}

// TestSecretsReaderLeaves: sarah leaves engineering while wiki-token is
// delivered to it. Her membership and her place in the record go before her
// sessions end (R14, event 2), and she keeps her login.
func TestSecretsReaderLeaves(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Ops = nil
	h.commit(secretsCheckpoint(h, id, "wiki-v1", func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		for i := range p.Groups {
			p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
		}
	}))
	owed := h.store.State().Owed
	if len(owed) != 1 || owed[0].Name != "sarah" || owed[0].Event != core.EventSensitive {
		t.Fatalf("owed %+v", owed)
	}
	var recorded []string
	h.fake.After = func(f *fakesystem.Fake, op string) {
		if op == "end 10042" {
			recorded = h.store.State().InPlace.Secrets["wiki-token"].Readers
		}
	}
	h.mustReconcile()
	if !slices.Equal(recorded, []string{"priya", "tim"}) {
		t.Errorf("the record when her sessions ended %v", recorded)
	}
	if h.fake.Running[10042] || !h.table()["sarah"].Login {
		t.Errorf("sarah running %v, table %+v", h.fake.Running[10042], h.table()["sarah"])
	}
	if slices.Contains(h.fake.Ops, "secret wiki-token") {
		t.Error("the file was written again")
	}
}

// TestSecretsGroupChanges: wiki-token moves from engineering to data
// (priya). The old group loses the file before the teardowns of its old
// readers, and it is delivered to the new group.
func TestSecretsGroupChanges(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
	h.mustReconcile()
	h.fake.Running[10042] = true
	h.fake.Ops = nil
	next := wikiToken
	next.Group, next.GID = "data", 40108
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		setSecret(s, p, next, seal(t, p, next, "wiki-v1", id.AgeRecipient()))
		setSecret(s, p, dbRoot, seal(t, p, dbRoot, "db-password", id.AgeRecipient()))
	}))
	h.mustReconcile()
	got := opsWith(h.fake.Ops, "unsecret wiki-token", "secret wiki-token", "end ")
	if len(got) != 4 || got[0] != "unsecret wiki-token" || got[3] != "secret wiki-token" ||
		!slices.Contains(got, "end 10001") || !slices.Contains(got, "end 10042") {
		t.Errorf("ops %v: the old group loses the file, then sarah and tim are torn down, then it is delivered", got)
	}
	if m := h.fake.Meta[wikiPath]; m.GID != 40108 {
		t.Errorf("wiki-token %+v", m)
	}
	if rec := h.store.State().InPlace.Secrets["wiki-token"]; rec.GID != 40108 || !slices.Equal(rec.Readers, []string{"priya"}) {
		t.Errorf("record %+v", rec)
	}
}

// TestSecretsReboot: after a reboot /run is empty, and every delivered
// secret is delivered again from the checkpoint, in take-away mode too. A
// clock fault removes nothing.
func TestSecretsReboot(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
	h.mustReconcile()

	reboot := func() {
		for p := range h.fake.Files {
			if strings.HasPrefix(p, system.SecretsDir+"/") {
				delete(h.fake.Files, p)
			}
		}
	}
	reboot()
	h.mustReconcile()
	if string(h.fake.Files[wikiPath]) != "wiki-v1" || string(h.fake.Files[dbPath]) != "db-password" {
		t.Error("not delivered again after a reboot")
	}

	h.wall = issued + verifytest.TTLLogin + 60
	reboot()
	h.mustReconcile()
	if string(h.fake.Files[wikiPath]) != "wiki-v1" || string(h.fake.Files[dbPath]) != "db-password" {
		t.Error("not delivered again in take-away mode")
	}

	h.wall = issued - 2*core.ClockFault
	h.fake.Ops = nil
	h.mustReconcile()
	if got := opsWith(h.fake.Ops, "unsecret"); len(got) != 0 || len(h.store.State().InPlace.Secrets) != 2 {
		t.Errorf("a clock fault removed %v", got)
	}
}

func TestSecretsHostLeaves(t *testing.T) {
	h := newHost(t)
	id := withKey(t, h)
	h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
	h.mustReconcile()
	h.fake.Files[system.SecretsDir+"/planted"] = []byte("x")
	h.commit(secretsCheckpoint(h, id, "wiki-v1", func(p *outer.Payload, s *verify.Snapshot) {
		p.Serial++
		s.Hosts = slices.DeleteFunc(s.Hosts, func(x verify.Host) bool { return x.Name == "dev-1" })
	}))
	h.mustReconcile()
	if names, _ := h.fake.ListSecrets(); len(names) != 0 {
		t.Errorf("left %v", names)
	}
	if recs := h.store.State().InPlace.Secrets; len(recs) != 0 {
		t.Errorf("records %v", recs)
	}
}

// TestCrashSecrets crashes the agent in place of each change of a reconcile
// that delivers, narrows and moves secrets, restarts it from what is on
// disk, and checks that it ends where it would have without the crash and
// that no file was ever readable by a group the record did not name.
func TestCrashSecrets(t *testing.T) {
	scenarios := []struct {
		name  string
		setup func(h *host, id *identity.Identity)
	}{
		{"the first delivery", func(h *host, id *identity.Identity) {
			h.fake.Procs = []fakesystem.Proc{{Proc: system.Proc{PID: 100, Start: 1, UID: 1000}, GIDs: []uint32{40111}}}
			h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
		}},
		{"a new value, a reader gone, a group moved", func(h *host, id *identity.Identity) {
			h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
			h.mustReconcile()
			h.fake.Running[10042] = true
			db := dbRoot
			db.Readers, db.Group, db.GID = "group", "data", 40108
			h.commit(secretsCheckpoint(h, id, "wiki-v2", func(p *outer.Payload, s *verify.Snapshot) {
				p.Serial++
				for i := range p.Groups {
					p.Groups[i].Members = slices.DeleteFunc(p.Groups[i].Members, func(m string) bool { return m == "sarah" })
				}
				setSecret(s, p, db, seal(h.t, p, db, "db-password", id.AgeRecipient()))
			}))
		}},
		{"a secret withdrawn", func(h *host, id *identity.Identity) {
			h.commit(secretsCheckpoint(h, id, "wiki-v1", nil))
			h.mustReconcile()
			h.commit(secretsCheckpoint(h, id, "wiki-v1", func(p *outer.Payload, s *verify.Snapshot) {
				p.Serial++
				setSecret(s, p, wikiToken, nil)
				s.Secrets = slices.DeleteFunc(s.Secrets, func(x verify.Secret) bool { return x.Name == "wiki-token" })
			}))
		}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			base := newHost(t)
			id := withKey(t, base)
			sc.setup(base, id)
			before := base.save()
			procs := slices.Clone(base.fake.Procs)

			clean := restore(t, before)
			clean.fake.Procs = slices.Clone(procs)
			clean.mustReconcile()
			clean.mustReconcile()
			steps := clean.fake.Changes()
			want := clean.fake.Files
			wantRecords := clean.store.State().InPlace.Secrets

			for k := 1; k <= steps; k++ {
				t.Run(fmt.Sprint("crash at ", k), func(t *testing.T) {
					h := restore(t, before)
					h.fake.Procs = slices.Clone(procs)
					h.fake.After = func(f *fakesystem.Fake, op string) {
						// A secret file on disk is readable by a group
						// only while the record names that group.
						for name, rec := range h.store.State().InPlace.Secrets {
							if m, ok := f.Meta[system.SecretsDir+"/"+name]; ok && m.GID != 0 && m.GID != rec.GID {
								t.Errorf("after %s %s is readable by %d and the record says %d", op, name, m.GID, rec.GID)
							}
						}
						if op == "secret wiki-token" {
							for _, p := range f.Procs {
								if p.UID == 1000 && slices.Contains(p.GIDs, 40111) {
									t.Errorf("after %s lou still holds 40111", op)
								}
							}
						}
					}
					h.fake.CrashAt = k
					func() {
						defer func() {
							if r := recover(); r != nil {
								if _, ok := r.(fakesystem.Crash); !ok {
									panic(r)
								}
							}
						}()
						h.reconcile()
					}()
					h.fake.CrashAt = 0
					h.reopen()
					h.mustReconcile()
					h.mustReconcile()
					if !maps.EqualFunc(h.fake.Files, want, func(a, b []byte) bool { return string(a) == string(b) }) {
						t.Errorf("after the restart the files differ:\n%v\nwant\n%v", slices.Sorted(maps.Keys(h.fake.Files)), slices.Sorted(maps.Keys(want)))
					}
					got := h.store.State().InPlace.Secrets
					if !maps.EqualFunc(got, wantRecords, func(a, b state.SecretRecord) bool {
						return a.GID == b.GID && a.Status == b.Status && slices.Equal(a.Readers, b.Readers) && a.Scope == b.Scope
					}) {
						t.Errorf("records %+v, want %+v", got, wantRecords)
					}
				})
			}
		})
	}
}
