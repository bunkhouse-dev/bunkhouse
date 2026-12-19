package tailnet_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/tailscale/sshrules"
	"bunkhouse.io/internal/tailscale/sshrules/block"
	"bunkhouse.io/internal/tailscale/tailnet"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi"
	"bunkhouse.io/internal/tailscale/tailnet/tsapi/faketailscale"
)

// input: priya and sarah may log in on the delegated tag dev; gpu is
// protected.
func input() sshrules.Input {
	return sshrules.Input{
		People: []sshrules.Person{
			{Username: "priya", Email: "priya@example.com", Active: true},
			{Username: "sarah", Email: "sarah@example.com", Active: true},
		},
		Tags: []sshrules.Tag{
			{Name: "dev", Kind: sshrules.Delegated, Login: []string{"priya", "sarah"}},
			{Name: "gpu", Kind: sshrules.Protected, Login: []string{"priya"}},
		},
	}
}

const start = `{
	"tagOwners": {"tag:dev": [], "tag:gpu": []},
	"ssh": [
		// Mine, for my laptop.
		{"action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]},
	],
}
`

func client(s *faketailscale.Server) *tsapi.Client {
	return &tsapi.Client{BaseURL: s.URL, Credential: tsapi.APIToken(faketailscale.APIToken)}
}

func TestFirstSyncAsks(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, start)
	var out bytes.Buffer

	// Nobody to ask: nothing written.
	_, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out})
	if !errors.Is(err, tailnet.ErrNotAsked) || s.Writes != 0 {
		t.Fatalf("no one to ask: %v, %d writes", err, s.Writes)
	}
	if !strings.Contains(out.String(), "+\t\t"+block.BeginMarker) {
		t.Errorf("no diff shown:\n%s", out.String())
	}

	// Declined.
	asked := ""
	no := func(q string) (bool, error) { asked = q; return false, nil }
	if _, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, Ask: no}); !errors.Is(err, tailnet.ErrDeclined) || s.Writes != 0 {
		t.Fatalf("declined: %v", err)
	}
	if !strings.Contains(asked, "Add Bunkhouse's block") {
		t.Errorf("asked %q", asked)
	}

	// A dry run validates and writes nothing, asking nothing.
	got, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, DryRun: true})
	if err != nil || got.Written || !got.Changed || s.Writes != 0 || !slices.Contains(s.Requests, "POST /api/v2/tailnet/-/acl/validate") {
		t.Fatalf("dry run: %+v %v", got, err)
	}

	// Yes.
	yes := func(string) (bool, error) { return true, nil }
	got, err = tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, Ask: yes})
	if err != nil || !got.Written || !got.Added || s.Writes != 1 {
		t.Fatalf("yes: %+v %v", got, err)
	}
	if !strings.HasPrefix(s.Policy(), strings.TrimSuffix(start, "\t],\n}\n")) || !strings.Contains(s.Policy(), `"users": ["sarah"]},`) {
		t.Errorf("the file:\n%s", s.Policy())
	}
	if len(got.Warnings) != 0 {
		t.Errorf("warnings: %q", got.Warnings)
	}

	// Again: up to date, nothing written, nothing asked.
	out.Reset()
	got, err = tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out})
	if err != nil || got.Written || got.Changed || s.Writes != 1 || out.Len() != 0 {
		t.Fatalf("up to date: %+v %v\n%s", got, err, out.String())
	}

	// A change of the policy is written without asking.
	in := input()
	in.Tags[0].Login = []string{"priya"}
	got, err = tailnet.Sync(ctx, client(s), in, tailnet.Options{Out: &out})
	if err != nil || !got.Written || got.Added || strings.Contains(s.Policy(), `"users": ["sarah"]`) {
		t.Fatalf("a change: %+v %v\n%s", got, err, s.Policy())
	}
}

// Someone writes the file between the read and the write: the sync reads
// it again and keeps their edit.
func TestConcurrentEdit(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, start)
	edits := 0
	s.BeforeWrite = func(s *faketailscale.Server) {
		if edits < 1 {
			edits++
			s.Edit(func(p string) string {
				return strings.Replace(p, "// Mine, for my laptop.", "// Mine, edited meanwhile.", 1)
			})
		}
	}
	var out bytes.Buffer
	got, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, Yes: true})
	if err != nil || !got.Written {
		t.Fatalf("%+v %v", got, err)
	}
	if !strings.Contains(s.Policy(), "edited meanwhile") || !strings.Contains(s.Policy(), `"users": ["priya"]`) {
		t.Errorf("the file lost an edit:\n%s", s.Policy())
	}
	if !strings.Contains(out.String(), "reading it again") {
		t.Errorf("output:\n%s", out.String())
	}

	// An edit before every write: it gives up, having written nothing.
	s2 := faketailscale.New(t, start)
	s2.BeforeWrite = func(s *faketailscale.Server) { s.Edit(func(p string) string { return p + " " }) }
	_, err = tailnet.Sync(ctx, client(s2), input(), tailnet.Options{Out: &out, Yes: true})
	if err == nil || !strings.Contains(err.Error(), "changed each of the 3 times") || s2.Writes != 0 {
		t.Errorf("always edited: %v, %d writes", err, s2.Writes)
	}
}

func TestRefused(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, start)
	s.Refuse = func([]byte) (string, []string) { return "test(s) failed", []string{"user1: want Accept"} }
	var out bytes.Buffer
	_, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, Yes: true})
	var refused *tailnet.Refused
	if !errors.As(err, &refused) || s.Writes != 0 || slices.Contains(s.Requests, "POST /api/v2/tailnet/-/acl") {
		t.Errorf("%v; requests %v", err, s.Requests)
	}
}

// A file Bunkhouse cannot change safely is left as it is.
func TestBrokenBlock(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, "{\"ssh\": [\n// bunkhouse: begin\n]}")
	var out bytes.Buffer
	_, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, Yes: true})
	if err == nil || !strings.Contains(err.Error(), "no end marker") || s.Writes != 0 {
		t.Errorf("%v", err)
	}
}

// Rules outside the block that grant root or reach a protected tag are
// warned about; the block is written all the same.
func TestWarnsOutsideBlock(t *testing.T) {
	ctx := context.Background()
	s := faketailscale.New(t, strings.Replace(start, `"users": ["autogroup:nonroot"]},`,
		`"users": ["autogroup:nonroot"]},
		{"action": "accept", "src": ["priya@example.com"], "dst": ["tag:gpu", "tag:dev"], "users": ["root", "sarah"]},`, 1))
	var out bytes.Buffer
	got, err := tailnet.Sync(ctx, client(s), input(), tailnet.Options{Out: &out, Yes: true})
	if err != nil || !got.Written {
		t.Fatal(err)
	}
	want := []string{
		"ssh rule 2 reaches tag:gpu, which is protected: Tailscale SSH must not reach protected machines, which keep OpenSSH",
		"ssh rule 2 grants root on tag:dev and tag:gpu: never on Bunkhouse machines",
		"ssh rule 2 lets priya@example.com log in as sarah on tag:dev, which the policy does not grant",
	}
	if strings.Join(got.Warnings, "\n") != strings.Join(want, "\n") {
		t.Errorf("warnings:\n%s", strings.Join(got.Warnings, "\n"))
	}
}
