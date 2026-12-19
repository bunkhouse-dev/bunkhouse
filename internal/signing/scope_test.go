package signing_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// The two worked examples under "A secret names its signed scope" in C2,
// computed from the snapshot entries they come from.
func TestSecretScope(t *testing.T) {
	const org = "org-7f3k2m9xq4"
	hfToken := signing.SnapshotSecret{Name: "hf-token", Generation: 1, Tags: []string{"gpu"},
		Readers: signing.ReadersGroup, Group: "ml-research", GID: 40107, EnvVar: "HF_TOKEN",
		Restart: signing.RestartManual}
	deployKey := signing.SnapshotSecret{Name: "models-deploy-key", Generation: 1, Tags: []string{"inference"},
		Readers: signing.ReadersRoot, Services: []string{"model-server.service"}, Restart: signing.RestartAuto}

	for _, tt := range []struct {
		secret signing.SnapshotSecret
		want   string
	}{
		{hfToken, "sha256:132b314b71564cd1cdd2178aa4ee89c59c3d33ca0eec22f17daf1b4a90607dd6"},
		{deployKey, "sha256:83c52772a69f6c7d088075c83bbccdb0ae0568b3f64f74a1dd27eddece32cd0b"},
	} {
		got, err := signing.SecretScope(org, tt.secret)
		if err != nil {
			t.Fatalf("SecretScope(%s): %v", tt.secret.Name, err)
		}
		if got.String() != tt.want {
			t.Errorf("SecretScope(%s) = %s, want %s\nrule: %s", tt.secret.Name, got, tt.want, ruleScope)
		}
	}

	// "env_var, home_link, services and restart are not part of it."
	changed := hfToken
	changed.EnvVar, changed.HomeLink = "OTHER", ".hf/token"
	changed.Services, changed.Restart = []string{"a.service"}, signing.RestartAuto
	if a, b := mustScope(t, org, hfToken), mustScope(t, org, changed); a != b {
		t.Errorf("env_var, home_link, services and restart changed the scope: %s, then %s", a, b)
	}

	// Every member of the object changes it.
	base := mustScope(t, org, hfToken)
	for name, change := range map[string]func(*signing.SnapshotSecret) string{
		"org_id":     func(*signing.SnapshotSecret) string { return "org-0000000000" },
		"name":       func(s *signing.SnapshotSecret) string { s.Name = "hf-token-2"; return org },
		"generation": func(s *signing.SnapshotSecret) string { s.Generation = 2; return org },
		"tags":       func(s *signing.SnapshotSecret) string { s.Tags = []string{"dev", "gpu"}; return org },
		"group":      func(s *signing.SnapshotSecret) string { s.Group = "ml-readers"; return org },
		"gid":        func(s *signing.SnapshotSecret) string { s.GID = 40108; return org },
		"readers": func(s *signing.SnapshotSecret) string {
			s.Readers, s.Group, s.GID, s.EnvVar = signing.ReadersRoot, "", 0, ""
			return org
		},
	} {
		s := hfToken
		s.Tags = append([]string(nil), hfToken.Tags...)
		orgID := change(&s)
		if mustScope(t, orgID, s) == base {
			t.Errorf("changing %s left the scope as it was", name)
		}
	}

	// Tags are sorted whatever order they come in.
	a, b := hfToken, hfToken
	a.Tags, b.Tags = []string{"dev", "gpu"}, []string{"gpu", "dev"}
	if mustScope(t, org, a) != mustScope(t, org, b) {
		t.Error("the order of tags changed the scope")
	}
}

func mustScope(t *testing.T, org string, s signing.SnapshotSecret) signing.Hash {
	t.Helper()
	h, err := signing.SecretScope(org, s)
	if err != nil {
		t.Fatalf("SecretScope(%s): %v", s.Name, err)
	}
	return h
}

// A secret that no parsed snapshot holds has no scope.
func TestSecretScopeRefuses(t *testing.T) {
	good := signing.SnapshotSecret{Name: "hf-token", Generation: 1, Tags: []string{"gpu"},
		Readers: signing.ReadersGroup, Group: "ml-research", GID: 40107}
	for _, tt := range []struct {
		name   string
		change func(*signing.SnapshotSecret)
		want   string
	}{
		{"generation 0", func(s *signing.SnapshotSecret) { s.Generation = 0 }, "at least 1"},
		{"no tags", func(s *signing.SnapshotSecret) { s.Tags = nil }, "no tags"},
		{"readers signed", func(s *signing.SnapshotSecret) { s.Readers = "signed" }, "not root or group"},
		{"a group secret without gid", func(s *signing.SnapshotSecret) { s.GID = 0 }, "lacks group or gid"},
		{"a root secret with a group", func(s *signing.SnapshotSecret) { s.Readers = signing.ReadersRoot }, "names a group"},
		{"a name with a control character", func(s *signing.SnapshotSecret) { s.Name = "hf\x01" }, "hf"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := good
			tt.change(&s)
			_, err := signing.SecretScope("org-7f3k2m9xq4", s)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("SecretScope: %v, want an error that says %q", err, tt.want)
			}
		})
	}
}
