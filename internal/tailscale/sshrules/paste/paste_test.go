package paste_test

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"bunkhouse.io/internal/tailscale/hujson"
	"bunkhouse.io/internal/tailscale/sshrules"
	"bunkhouse.io/internal/tailscale/sshrules/paste"
)

var _ sshrules.Destination = (*paste.Printer)(nil)

func section() *sshrules.Section {
	return &sshrules.Section{
		Source: "snapshot 4, state abc",
		Rules: []sshrules.Rule{
			{Action: "accept", Src: []string{"priya@example.com"}, Dst: []string{"tag:dev"}, Users: []string{"priya"}},
			{Action: "accept", Src: []string{"o'neil@example.com"}, Dst: []string{"tag:dev"}, Users: []string{"sean"}},
		},
		Delegated: []string{"dev"},
		Protected: []string{"gpu", "prod"},
		LeftOut:   []sshrules.LeftOut{{Username: "tim", Reason: sshrules.NoEmail}},
	}
}

const want = `// Tailscale SSH rules, made by bunkhouse tailscale ssh-rules from the
// accepted policy: snapshot 4, state abc.
//
// Paste this over the "ssh" section of the tailnet policy file. Each rule
// lets one person, by their directory email, log in as their own account
// on the machines of one delegated tag.
//
// Never generated: rules for protected tags, admin accounts, root,
// autogroup:nonroot or localpart:. Protected machines keep OpenSSH, with
// the security key and tickets.
//
// Delegated tags: dev
// Protected tags, with no rule: gpu, prod
//
// Left out:
//   tim: no email in people/people.yaml
"ssh": [
	{"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["priya"]},
	{"action": "accept", "src": ["o'neil@example.com"], "dst": ["tag:dev"], "users": ["sean"]},
],
`

func TestPut(t *testing.T) {
	var b bytes.Buffer
	if err := paste.New(&b).Put(context.Background(), section()); err != nil {
		t.Fatal(err)
	}
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

// What it prints is a member of the policy file's object: wrapped in braces
// it reads back as the same rules.
func TestPutReadsBack(t *testing.T) {
	s := section()
	s.Rules = append(s.Rules, sshrules.Rule{Action: "accept", Src: []string{`a"b\c@example.com`}, Dst: []string{"tag:x"}, Users: []string{"u"}})
	s.Source = "a\nb"
	s.LeftOut = append(s.LeftOut, sshrules.LeftOut{Username: "x\n\"ssh\": [],", Reason: "y"})
	var b bytes.Buffer
	if err := paste.New(&b).Put(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var got struct {
		SSH []sshrules.Rule `json:"ssh"`
	}
	if err := hujson.Unmarshal([]byte("{\n"+b.String()+"}"), &got); err != nil {
		t.Fatalf("%v\n%s", err, b.String())
	}
	if !reflect.DeepEqual(got.SSH, s.Rules) {
		t.Errorf("read back %+v, want %+v", got.SSH, s.Rules)
	}
}

func TestPutEmpty(t *testing.T) {
	var b bytes.Buffer
	s := &sshrules.Section{Source: "x", Rules: []sshrules.Rule{}}
	if err := paste.New(&b).Put(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b.Bytes(), []byte("// Delegated tags: none\n// Protected tags, with no rule: none\n\"ssh\": [],\n")) {
		t.Errorf("got:\n%s", b.String())
	}
}
