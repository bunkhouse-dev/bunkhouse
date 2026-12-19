package core_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

var gpuKey = verifytest.HostKey("gpu-3")

// gpu is gpu-3 of C2's example: a protected host with the tag gpu, which
// lets priya and sarah log in. hf-token (ml-research: priya, sarah) and
// aws-research (ml-readers: sarah) go to gpu; models-deploy-key goes to
// inference only.
func gpu(t *testing.T) core.Input {
	t.Helper()
	return core.Input{
		Checkpoint: &core.Checkpoint{
			Payload:  verifytest.C2Example(t),
			Snapshot: verifytest.C2ExampleSnapshot(hostKey),
			IssuedAt: issued,
			TTL:      state.TTL{Login: verifytest.TTLLogin, Privileged: verifytest.TTLPrivileged},
		},
		HostKey: gpuKey,
		Kind:    verify.Protected,
		Commit:  true,
		Facts: core.Facts{
			Users:  []core.LocalUser{{Name: "root", UID: 0}},
			Groups: []core.LocalGroup{{Name: "root", GID: 0}, {Name: "render", GID: 109}},
			Shells: []string{"/bin/bash"},
		},
		Wall:  issued + 3600,
		Floor: issued,
	}
}

// scopeOf is the scope of the example's secret name, from the snapshot.
func scopeOf(t *testing.T, in core.Input, name string) signing.Hash {
	t.Helper()
	for _, s := range in.Checkpoint.Snapshot.Secrets {
		if s.Name == name {
			h, err := signing.SecretScope(in.Checkpoint.Payload.OrgID, signing.SnapshotSecret{
				Name: s.Name, Generation: s.Generation, Tags: s.Tags, Readers: signing.Readers(s.Readers), Group: s.Group, GID: s.GID,
			})
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
	}
	t.Fatalf("no secret %s", name)
	return signing.Hash{}
}

func hasReport(p core.Plan, parts ...string) bool {
	for _, r := range p.Reports {
		all := true
		for _, s := range parts {
			all = all && strings.Contains(r, s)
		}
		if all {
			return true
		}
	}
	return false
}

func viewSecret(p core.Plan, account, secret string) (accountview.ViewSecret, bool) {
	for _, v := range p.Views[account].Secrets {
		if v.Name == secret {
			return v, true
		}
	}
	return accountview.ViewSecret{}, false
}

func TestSecretsGroupReaders(t *testing.T) {
	in := gpu(t)
	p := core.Resolve(in)
	if p.Mode != core.Serve {
		t.Fatalf("mode %s: %s", p.Mode, p.Reason)
	}
	if got := slices.Sorted(func(yield func(string) bool) {
		for k := range p.Secrets {
			if !yield(k) {
				return
			}
		}
	}); !slices.Equal(got, []string{"aws-research", "hf-token"}) {
		t.Fatalf("secrets %v: models-deploy-key is on another tag", got)
	}
	hf := p.Secrets["hf-token"]
	if hf.GID != 40107 || !slices.Equal(hf.Readers, []string{"priya", "sarah"}) || hf.Reason != "" || hf.Scope != scopeOf(t, in, "hf-token") {
		t.Errorf("hf-token %+v", hf)
	}
	if hf.Scope.String() != "sha256:132b314b71564cd1cdd2178aa4ee89c59c3d33ca0eec22f17daf1b4a90607dd6" {
		t.Errorf("hf-token's scope is %s, not C2's", hf.Scope)
	}
	aws := p.Secrets["aws-research"]
	if aws.GID != 40112 || !slices.Equal(aws.Readers, []string{"sarah"}) || len(aws.SOPS) == 0 {
		t.Errorf("aws-research %+v", aws)
	}
	if g := p.Grants["sarah"].Readers; !slices.Equal(g, []string{"aws-research", "hf-token"}) {
		t.Errorf("sarah reads %v", g)
	}
	if g := p.Grants["priya"].Readers; !slices.Equal(g, []string{"hf-token"}) {
		t.Errorf("priya reads %v", g)
	}

	// Views: each reader sees what it reads, with env_var and home_link;
	// priya is not in ml-readers and does not see aws-research.
	if v, _ := viewSecret(p, "priya", "hf-token"); !v.Readable || v.EnvVar != "HF_TOKEN" || v.Path != "/run/bunkhouse/secrets/hf-token" {
		t.Errorf("priya's hf-token %+v", v)
	}
	if _, ok := viewSecret(p, "priya", "aws-research"); ok {
		t.Error("priya's view lists aws-research")
	}
	if v, _ := viewSecret(p, "sarah", "aws-research"); !v.Readable || v.HomeLink != ".aws/credentials" {
		t.Errorf("sarah's aws-research %+v", v)
	}
	// tim-admin, a standing admin on gpu, reads both with sudo.
	if v, ok := viewSecret(p, "tim-admin", "hf-token"); !ok || v.Readable || v.EnvVar != "" || !strings.Contains(v.WhyNot, "sudo") {
		t.Errorf("tim-admin's hf-token %+v %v", v, ok)
	}
	if p.Views["sarah"].Account != "sarah" || p.Views["sarah"].PolicySerial != 18 {
		t.Errorf("sarah's view %+v", p.Views["sarah"])
	}
	if _, ok := p.Views["tim"]; ok {
		t.Error("tim, who has no login on gpu-3, has a view")
	}
}

func TestSecretsRootOnly(t *testing.T) {
	tests := []struct {
		name   string
		change func(in *core.Input)
		reason string
		report bool
	}{
		{"GID mismatch", func(in *core.Input) {
			for i := range in.Checkpoint.Payload.Groups {
				if in.Checkpoint.Payload.Groups[i].Name == "ml-research" {
					in.Checkpoint.Payload.Groups[i].GID = 40109
				}
			}
		}, "GID 40107", true},
		{"no such group", func(in *core.Input) {
			in.Checkpoint.Payload.Groups = slices.DeleteFunc(in.Checkpoint.Payload.Groups, func(g outer.Group) bool { return g.Name == "ml-research" })
		}, "has no group ml-research", true},
		{"skipped group", func(in *core.Input) {
			in.Facts.Groups = append(in.Facts.Groups, core.LocalGroup{Name: "ml-research", GID: 1500})
		}, "skipped on this host", true},
		{"no member here", func(in *core.Input) {
			in.Checkpoint.Payload.Tags[1].Login = []string{"tim"}
		}, "no member who may log in", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := gpu(t)
			tt.change(&in)
			p := core.Resolve(in)
			hf, ok := p.Secrets["hf-token"]
			if !ok || hf.GID != 0 || len(hf.Readers) != 0 || !strings.Contains(hf.Reason, tt.reason) {
				t.Fatalf("hf-token %+v", hf)
			}
			if got := hasReport(p, "hf-token", "root-only"); got != tt.report {
				t.Errorf("reported %v, want %v: %v", got, tt.report, p.Reports)
			}
			for name, g := range p.Grants {
				if slices.Contains(g.Readers, "hf-token") {
					t.Errorf("%s reads hf-token", name)
				}
			}
			if v, ok := viewSecret(p, "priya", "hf-token"); ok && (v.Readable || !strings.Contains(v.WhyNot, "root-only")) {
				t.Errorf("priya's view %+v", v)
			}
		})
	}
}

func TestSecretsAdminOnly(t *testing.T) {
	in := protected(t)
	adminOnly(&in)
	in.Checkpoint.Snapshot.Secrets = verifytest.C2ExampleSnapshot(hostKey).Secrets
	// hf-token goes to inference too, read by ml-research.
	in.Checkpoint.Snapshot.Secrets[1].Tags = []string{"gpu", "inference"}
	p := core.Resolve(in)
	if !p.AdminOnly || len(p.Secrets) != 2 {
		t.Fatalf("admin-only %v secrets %v", p.AdminOnly, p.Secrets)
	}
	for name, sp := range p.Secrets {
		if sp.GID != 0 || len(sp.Readers) != 0 {
			t.Errorf("%s %+v", name, sp)
		}
	}
	if !strings.Contains(p.Secrets["hf-token"].Reason, "admin-only") || hasReport(p, "root-only") {
		t.Errorf("hf-token %+v, reports %v", p.Secrets["hf-token"], p.Reports)
	}
	if v, ok := viewSecret(p, "tim-admin", "models-deploy-key"); !ok || v.Readable {
		t.Errorf("tim-admin's view %+v", p.Views["tim-admin"])
	}
}

func TestSecretsDelegated(t *testing.T) {
	in := input(t)
	in.Checkpoint.Snapshot.Secrets = append(in.Checkpoint.Snapshot.Secrets,
		verify.Secret{Name: "wiki-token", Generation: 1, Tags: []string{"dev"}, Readers: "group", Group: "engineering", GID: 40111, EnvVar: "WIKI_TOKEN"})
	in.Checkpoint.Payload.Secrets = append(in.Checkpoint.Payload.Secrets, outer.Secret{Name: "wiki-token", SOPS: []byte("x")})
	p := core.Resolve(in)
	if len(p.Secrets) != 1 {
		t.Fatalf("secrets %v", p.Secrets)
	}
	if w := p.Secrets["wiki-token"]; w.GID != 40111 || !slices.Equal(w.Readers, []string{"priya", "sarah", "tim"}) {
		t.Errorf("wiki-token %+v", w)
	}
}

func TestSecretsNoFile(t *testing.T) {
	in := gpu(t)
	in.Checkpoint.Payload.Secrets = slices.DeleteFunc(in.Checkpoint.Payload.Secrets, func(s outer.Secret) bool { return s.Name == "hf-token" })
	p := core.Resolve(in)
	if _, ok := p.Secrets["hf-token"]; ok {
		t.Fatal("hf-token is delivered without a file")
	}
	if !hasReport(p, "hf-token", "no file") {
		t.Errorf("reports %v", p.Reports)
	}
	if v, ok := viewSecret(p, "sarah", "hf-token"); !ok || v.Readable || !strings.Contains(v.WhyNot, "no file") {
		t.Errorf("sarah's view %+v", v)
	}
}

// TestSecretsTakeAway is C3's example under "Take-away mode": a stale bundle
// gives ml-research a new secret, adds a reader, and changes the reader
// group of a delivered secret.
func TestSecretsTakeAway(t *testing.T) {
	in := gpu(t)
	fresh := core.Resolve(in)
	// What the host had in place: ml-research held sarah only, hf-token
	// was delivered to her, and aws-research was delivered to ml-research.
	had := core.Sorted(fresh.Table)
	for i, g := range had.Groups {
		if g.Name == "ml-research" {
			had.Groups[i].Members = []string{"sarah"}
		}
	}
	in.InPlace = state.InPlace{
		Table: &had,
		Secrets: map[string]state.SecretRecord{
			"hf-token":     {Scope: "x", GID: 40107, Readers: []string{"sarah"}, Status: state.Done},
			"aws-research": {Scope: "x", GID: 40107, Readers: []string{"sarah"}, Status: state.Done},
		},
	}
	in.Wall = issued + verifytest.TTLLogin + 10
	in.Commit = false
	in.Bindings = state.Bindings{}
	for _, b := range fresh.Bind.Accounts {
		in.Bindings.AddAccount(b.Name, b.ID)
	}
	for _, b := range fresh.Bind.Groups {
		in.Bindings.AddGroup(b.Name, b.ID)
	}
	in.Checkpoint.Snapshot.Secrets = append(in.Checkpoint.Snapshot.Secrets,
		verify.Secret{Name: "new-token", Generation: 1, Tags: []string{"gpu"}, Readers: "group", Group: "ml-research", GID: 40107})
	in.Checkpoint.Payload.Secrets = append(in.Checkpoint.Payload.Secrets, outer.Secret{Name: "new-token", SOPS: []byte("x")})

	p := core.Resolve(in)
	if !p.TakeAway {
		t.Fatal("not in take-away mode")
	}
	if _, ok := p.Secrets["new-token"]; ok || !hasReport(p, "new-token", "take-away") {
		t.Errorf("a new secret in take-away mode: %v %v", p.Secrets["new-token"], p.Reports)
	}
	if hf := p.Secrets["hf-token"]; hf.GID != 40107 || !slices.Equal(hf.Readers, []string{"sarah"}) {
		t.Errorf("hf-token %+v: priya is a new reader", hf)
	}
	if aws := p.Secrets["aws-research"]; aws.GID != 0 || !strings.Contains(aws.Reason, "take-away") {
		t.Errorf("aws-research %+v: its reader group changed", aws)
	}
	if v, _ := viewSecret(p, "priya", "hf-token"); v.Readable || !strings.Contains(v.WhyNot, "take-away") {
		t.Errorf("priya's view %+v", v)
	}

	// A record entered and not marked done is not in place.
	in.InPlace.Secrets["hf-token"] = state.SecretRecord{GID: 40107, Readers: []string{"sarah"}, Status: state.Entered}
	if _, ok := core.Resolve(in).Secrets["hf-token"]; ok {
		t.Error("an entered record counts as delivered in take-away mode")
	}
}

func TestSecretsHostLeft(t *testing.T) {
	in := gpu(t)
	in.HostKey = verifytest.HostKey("gpu-9")
	p := core.Resolve(in)
	if p.Mode != core.WithdrawAll || len(p.Secrets) != 0 {
		t.Errorf("mode %s secrets %v", p.Mode, p.Secrets)
	}
}

// TestSecretsReaderTeardown: sarah leaves ml-research while hf-token is
// delivered to it, which is R14's event 2, and may still log in.
func TestSecretsReaderTeardown(t *testing.T) {
	in := gpu(t)
	old := core.Resolve(in)
	for i := range in.Checkpoint.Payload.Groups {
		if in.Checkpoint.Payload.Groups[i].Name == "ml-research" {
			in.Checkpoint.Payload.Groups[i].Members = []string{"priya"}
		}
	}
	next := core.Resolve(in)
	owed := core.Teardowns(old, next, next.Now)
	if len(owed) != 1 || owed[0].Name != "sarah" || owed[0].Event != core.EventSensitive || !strings.Contains(owed[0].Reason, "hf-token") {
		t.Errorf("teardowns %+v", owed)
	}
	if !next.Grants["sarah"].Login {
		t.Error("sarah lost her login")
	}
}
