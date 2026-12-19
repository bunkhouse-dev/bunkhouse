package name_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/authkeys/internal/name"
	"bunkhouse.io/internal/names"
)

// TestSameAsNames: the key lookup's copy of the name rules accepts exactly
// what internal/names accepts, on every string of up to three characters
// from an alphabet with each class of character the rules tell apart, and on
// names at each length limit with and without the -admin ending.
func TestSameAsNames(t *testing.T) {
	alphabet := []string{"a", "z", "0", "9", "_", "-", "A", ".", " ", "\n", "é", ":"}
	inputs := []string{"", "sarah", "sarah-admin", "db-admin", "x-admin-admin", "-admin", "bunkhouse-people", "_apt"}
	for _, a := range alphabet {
		inputs = append(inputs, a)
		for _, b := range alphabet {
			inputs = append(inputs, a+b)
			for _, c := range alphabet {
				inputs = append(inputs, a+b+c)
			}
		}
	}
	for _, n := range []int{20, 25, 26, 27, 31, 32, 33} {
		for _, s := range []string{strings.Repeat("a", n), "a" + strings.Repeat("_", n-1), strings.Repeat("a", n-6) + "-admin"} {
			inputs = append(inputs, s, s+"-admin")
		}
	}
	ok := func(check func(string) error) func(string) bool {
		return func(s string) bool { return check(s) == nil }
	}
	either := func(checks ...func(string) bool) func(string) bool {
		return func(s string) bool {
			for _, c := range checks {
				if c(s) {
					return true
				}
			}
			return false
		}
	}
	account := either(ok(names.Username), ok(names.AdminAccount))
	for _, c := range []struct {
		rule        string
		copy, names func(string) bool
	}{
		{"Username", name.Username, ok(names.Username)},
		{"AdminAccount", name.AdminAccount, ok(names.AdminAccount)},
		{"Account", name.Account, account},
		{"ManagedGroup", name.ManagedGroup, ok(names.Group)},
		{"Group", name.Group, either(ok(names.Group), account)},
	} {
		accepted := 0
		for _, s := range inputs {
			got := c.copy(s)
			if got != c.names(s) {
				t.Errorf("%s(%q) = %v, and internal/names says %v", c.rule, s, got, !got)
			}
			if got {
				accepted++
			}
		}
		if accepted == 0 {
			t.Errorf("%s: no input accepted, so the inputs test nothing", c.rule)
		}
	}
}
