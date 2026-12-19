package apply

import (
	"slices"
	"testing"
)

func TestIncludeDirective(t *testing.T) {
	for _, c := range []struct{ line, directive, path string }{
		{"@includedir /etc/sudoers.d", "includedir", "/etc/sudoers.d"},
		{"#includedir /etc/sudoers.d", "includedir", "/etc/sudoers.d"},
		{"  @include\textra  ", "include", "extra"},
		{`@include "/etc/with space\"q"`, "include", `/etc/with space"q`},
		{"# include /etc/x", "", ""},
		{"#includes /etc/x", "", ""},
		{"@include", "", ""},
		{"lou ALL=(ALL) ALL", "", ""},
	} {
		d, arg := includeDirective(c.line)
		if d != c.directive || d != "" && includePath(arg) != c.path {
			t.Errorf("%q: %q %q", c.line, d, includePath(arg))
		}
	}
}

func TestSudoersGroupNames(t *testing.T) {
	for _, c := range []struct {
		text  string
		names []string
		ok    bool
	}{
		{"%sudo\tALL=(ALL:ALL) ALL\n", []string{"sudo"}, true},
		{"%admin ALL=(ALL) ALL\n%Wheel ALL=(ALL) ALL\n", []string{"admin", "wheel"}, true},
		{"User_Alias GPU = %render, %:\"Domain Users\", %#4100, %:#4200\n", []string{"render", "domain users", "#4100", "#4200"}, true},
		{"Defaults:%ops !lecture\n", []string{"ops"}, true},
		{"%dev\\\n ALL = ALL\n", []string{"dev"}, true},
		{"%a\\ b ALL=ALL\n", []string{"a b"}, true},
		{"%ops,%dev ALL=ALL\n", []string{"ops", "dev"}, true},
		// Comments, quoted strings and UIDs name no group.
		{"# %commented ALL=ALL\nlou ALL=ALL # %trailing\n", nil, true},
		{"#1000 ALL=ALL\n", nil, true},
		{`Defaults passprompt="%p's password: "` + "\n", nil, true},
		{"#includedir /etc/sudoers.d\n@include /etc/sudoers.local\n", nil, true},
		{"sarah ALL=(ALL:ALL) NOTAFTER=20261217132959Z NOPASSWD: ALL\n", nil, true},
		// Collecting too much refuses a group, and is allowed.
		{"lou ALL=/bin/date +%s\n", []string{"s"}, true},
		// What does not parse.
		{"%\"open ALL=ALL\n", nil, false},
		{"Defaults x=\"open\n", nil, false},
		{"%ops ALL=ALL \\", nil, false},
		{"%#wheel ALL=ALL\n", nil, false},
		{"%# ALL=ALL\n", nil, false},
	} {
		names, ok := sudoersGroupNames(c.text)
		if ok != c.ok || !slices.Equal(names, c.names) {
			t.Errorf("%q: %q %v, want %q %v", c.text, names, ok, c.names, c.ok)
		}
	}
}
