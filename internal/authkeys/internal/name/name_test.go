package name

import (
	"strings"
	"testing"
)

func TestAccount(t *testing.T) {
	tests := []struct {
		s     string
		user  bool
		admin bool
	}{
		{"sarah", true, false},
		{"a", true, false},
		{"a0_-", true, false},
		{strings.Repeat("a", 26), true, false},
		{strings.Repeat("a", 27), false, false},
		{"sarah-admin", false, true},
		{strings.Repeat("a", 26) + "-admin", false, true},
		{strings.Repeat("a", 27) + "-admin", false, false},
		{"sarah-admin-admin", false, false},
		{"-admin", false, false},
		{"", false, false},
		{"Sarah", false, false},
		{"0sarah", false, false},
		{"_bunkhouse-keys", false, false},
		{".sarah", false, false},
		{"sa.rah", false, false},
		{"sa/rah", false, false},
		{"..", false, false},
		{"sarah\n", false, false},
		{"sarah ", false, false},
		{"sarah\x00", false, false},
		{"sar\xc3\xa9", false, false},
	}
	for _, tt := range tests {
		if got := Username(tt.s); got != tt.user {
			t.Errorf("Username(%q) = %v, want %v", tt.s, got, tt.user)
		}
		if got := AdminAccount(tt.s); got != tt.admin {
			t.Errorf("AdminAccount(%q) = %v, want %v", tt.s, got, tt.admin)
		}
		if got := Account(tt.s); got != (tt.user || tt.admin) {
			t.Errorf("Account(%q) = %v, want %v", tt.s, got, tt.user || tt.admin)
		}
	}
}

func TestGroup(t *testing.T) {
	tests := []struct {
		s       string
		managed bool
		group   bool
	}{
		{"bunkhouse-people", true, true},
		{"ml-research", true, true},
		{strings.Repeat("g", 32), true, true},
		{strings.Repeat("g", 33), false, false},
		{"db-admin", false, true}, // the private group of the admin account db-admin
		{"db-admin-admin", false, false},
		{"", false, false},
		{"_x", false, false},
	}
	for _, tt := range tests {
		if got := ManagedGroup(tt.s); got != tt.managed {
			t.Errorf("ManagedGroup(%q) = %v, want %v", tt.s, got, tt.managed)
		}
		if got := Group(tt.s); got != tt.group {
			t.Errorf("Group(%q) = %v, want %v", tt.s, got, tt.group)
		}
	}
}
