package usernames

import (
	"strings"
	"testing"
)

// TestStarter runs the usernames.go that bunkhouse init writes.
func TestStarter(t *testing.T) {
	p, err := Compile(Starter)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for _, c := range []struct {
		email, given, family string
		attempt              int
		want                 string
	}{
		{"ana.okafor@example.com", "Ana", "Okafor", 0, "aokafor"},
		{"ana.okafor@example.com", "Ana", "Okafor", 1, "anokafor"},
		{"ana.okafor@example.com", "Ana", "Okafor", 2, "anaokafor"},
		{"ana.okafor@example.com", "Ana", "Okafor", 3, "aokafor2"},
		{"ana.okafor@example.com", "Ana", "Okafor", 4, "aokafor3"},
		{"ana.okafor@example.com", "Ana", "Okafor", 99, "aokafor98"},
		{"sarah.chen@example.com", "Sarah", "Chen", 0, "schen"},
		{"a.smith-jones@example.com", "Anna", "Smith-Jones", 0, "asmithjones"},
		{"j.vdberg@example.com", "Jan", "van der Berg", 0, "jvanderberg"},
		{"m.obrien@example.com", "Mary", "O'Brien", 0, "mobrien"},
		{"e.le@example.com", "Ève", "Lé", 0, "ele"},
		{"z.unal@example.com", "Zoë", "Ünal", 0, "zunal"},
		{"j.muller@example.com", "Jürgen", "Müller", 1, "jumuller"},
		{"lgarcia@example.com", "Lucía", "García Márquez", 0, "lgarciamarquez"},
		{"MARY.JANE@example.com", "MARY JANE", "WATSON", 1, "mawatson"},
		{"madonna@example.com", "Madonna", "", 0, "madonna"},
		{"madonna@example.com", "Madonna", "", 1, "madonna2"},
		{"x@example.com", "", "Prince", 0, "prince"},
		{"wei.zhang@example.com", "伟", "张", 0, "weizhang"},
		{"wei.zhang@example.com", "伟", "张", 1, "weizhang2"},
		{"9lives@example.com", "", "", 0, "u9lives"},
		{"x@example.com", "Christopher", "Wolfeschlegelsteinhausenbergerdorff", 0, "cwolfeschlegelsteinhausenb"},
		{"x@example.com", "Christopher", "Wolfeschlegelsteinhausenbergerdorff", 11, "cwolfeschlegelsteinhausen2"},
	} {
		got, err := p.Username(c.email, c.given, c.family, c.attempt)
		if err != nil || got != c.want {
			t.Errorf("Username(%q, %q, %q, %d) = %q, %v; want %q", c.email, c.given, c.family, c.attempt, got, err, c.want)
		}
		if strings.Contains(got, ".") || len(got) > 26 {
			t.Errorf("%q is not a username", got)
		}
	}
}
