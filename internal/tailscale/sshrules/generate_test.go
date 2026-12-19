package sshrules

import (
	"reflect"
	"testing"
)

// team is a small organisation: two delegated tags, one protected tag and
// one admin-only tag, people with and without an email.
func team() Input {
	return Input{
		Source: "snapshot 4 of state abc",
		People: []Person{
			{Username: "sarah", Email: "Sarah.Chen@Example.com", Active: true},
			{Username: "priya", Email: "priya@example.com", Active: true},
			{Username: "tim", Email: "", Active: true},
			{Username: "lou", Email: "lou@example.com", Active: false},
			{Username: "ann", Email: "ann@example.com", Active: true},
		},
		Tags: []Tag{
			{Name: "gpu", Kind: Protected, Login: []string{"ann", "priya", "sarah"}},
			{Name: "prod", Kind: Protected},
			{Name: "sandbox", Kind: Delegated, Login: []string{"sarah"}},
			{Name: "dev", Kind: Delegated, Login: []string{"tim", "sarah", "priya"}},
		},
		Hosts: []Host{
			{Name: "dev-1", Tags: []string{"dev"}},
			{Name: "gpu-1", Tags: []string{"gpu"}},
		},
	}
}

func TestGenerate(t *testing.T) {
	got := Generate(team())
	want := &Section{
		Source: "snapshot 4 of state abc",
		Rules: []Rule{
			{Action: "accept", Src: []string{"priya@example.com"}, Dst: []string{"tag:dev"}, Users: []string{"priya"}},
			{Action: "accept", Src: []string{"sarah.chen@example.com"}, Dst: []string{"tag:dev"}, Users: []string{"sarah"}},
			{Action: "accept", Src: []string{"sarah.chen@example.com"}, Dst: []string{"tag:sandbox"}, Users: []string{"sarah"}},
		},
		Delegated: []string{"dev", "sandbox"},
		Protected: []string{"gpu", "prod"},
		LeftOut:   []LeftOut{{Username: "tim", Reason: NoEmail}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Generate:\n got %+v\nwant %+v", got, want)
	}
}

// The order of the input never changes the output.
func TestGenerateIsSorted(t *testing.T) {
	in := team()
	for i, j := 0, len(in.People)-1; i < j; i, j = i+1, j-1 {
		in.People[i], in.People[j] = in.People[j], in.People[i]
	}
	in.Tags[0], in.Tags[3] = in.Tags[3], in.Tags[0]
	if a, b := Generate(team()), Generate(in); !reflect.DeepEqual(a, b) {
		t.Errorf("order changed the output:\n%+v\n%+v", a, b)
	}
}

// Never generated: rules for protected tags, admin accounts, root,
// autogroup:nonroot and localpart. Whatever reaches the generator, a rule
// names one plain account and one delegated tag.
func TestGenerateNeverGrants(t *testing.T) {
	in := Input{
		People: []Person{
			{Username: "root", Email: "root@example.com", Active: true},
			{Username: "sarah-admin", Email: "sarah@example.com", Active: true},
			{Username: "autogroup:nonroot", Email: "x@example.com", Active: true},
			{Username: "localpart:*@example.com", Email: "y@example.com", Active: true},
			{Username: "ok", Email: "ok@example.com", Active: true},
		},
		Tags: []Tag{
			{Name: "dev", Kind: Delegated, Login: []string{"root", "sarah-admin", "autogroup:nonroot", "localpart:*@example.com", "ok"}},
			{Name: "gpu", Kind: Protected, Login: []string{"ok"}},
			{Name: "odd", Kind: "", Login: []string{"ok"}},
		},
	}
	got := Generate(in)
	want := []Rule{{Action: "accept", Src: []string{"ok@example.com"}, Dst: []string{"tag:dev"}, Users: []string{"ok"}}}
	if !reflect.DeepEqual(got.Rules, want) {
		t.Errorf("rules %+v, want %+v", got.Rules, want)
	}
	for _, u := range []string{"autogroup:nonroot", "localpart:*@example.com", "root", "sarah-admin"} {
		if !hasLeftOut(got, u, NotPlainAccount) {
			t.Errorf("%s is not left out as not a plain account: %+v", u, got.LeftOut)
		}
	}
	// A tag of no known kind is treated as protected.
	if !reflect.DeepEqual(got.Protected, []string{"gpu", "odd"}) {
		t.Errorf("protected %v", got.Protected)
	}
}

func TestGenerateLeavesOut(t *testing.T) {
	in := Input{
		People: []Person{
			{Username: "a", Email: "same@example.com", Active: true},
			{Username: "b", Email: "SAME@example.com", Active: true},
			{Username: "c", Email: "c*@example.com", Active: true},
			{Username: "d", Email: "group:x@example.com", Active: true},
			{Username: "e", Email: "e@localhost", Active: true},
			{Username: "f", Email: "f@example.com", Active: true},
			// A removed person who shares an email takes nobody's rules away.
			{Username: "g", Email: "f@example.com", Active: false},
		},
		Tags: []Tag{{Name: "dev", Kind: Delegated, Login: []string{"a", "b", "c", "d", "e", "f", "g", "svc"}}},
	}
	got := Generate(in)
	want := []LeftOut{
		{Username: "a", Reason: SharedEmail},
		{Username: "b", Reason: SharedEmail},
		{Username: "c", Reason: UnusableEmail},
		{Username: "d", Reason: UnusableEmail},
		{Username: "e", Reason: UnusableEmail},
		{Username: "g", Reason: Removed},
		{Username: "svc", Reason: NotAPerson},
	}
	if !reflect.DeepEqual(got.LeftOut, want) {
		t.Errorf("left out %+v, want %+v", got.LeftOut, want)
	}
	if len(got.Rules) != 1 || got.Rules[0].Users[0] != "f" {
		t.Errorf("rules %+v", got.Rules)
	}
}

func TestGenerateEmpty(t *testing.T) {
	got := Generate(Input{})
	if got.Rules == nil || len(got.Rules) != 0 {
		t.Errorf("rules %#v, want an empty list", got.Rules)
	}
}

func hasLeftOut(s *Section, user string, reason Reason) bool {
	for _, l := range s.LeftOut {
		if l.Username == user && l.Reason == reason {
			return true
		}
	}
	return false
}
