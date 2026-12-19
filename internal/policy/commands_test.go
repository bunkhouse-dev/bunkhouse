package policy_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/policy"
)

// The commands are in the order help lists them, and all are written
// (their tests are in internal/setup, internal/policy/check and
// internal/author).
func TestCommands(t *testing.T) {
	var names []string
	for _, c := range policy.Commands() {
		names = append(names, c.Name)
	}
	if want := []string{"init", "check", "sign", "person", "group", "service-account", "tag", "folder", "machine", "nfs", "bundle-key", "approve", "request", "access", "ssh-config"}; !slices.Equal(names, want) {
		t.Errorf("Commands() = %q, want %q", names, want)
	}
	for _, args := range [][]string{{"init"}, {"check"}, {"sign"}, {"person", "add"}, {"person", "welcome"}, {"person", "admin-key"}, {"person", "remove"}, {"group", "add"}, {"group", "set"}, {"group", "show"}, {"group", "list"}, {"group", "remove"}, {"service-account", "add"}, {"service-account", "keys"}, {"service-account", "remove"}, {"service-account", "restore"}, {"service-account", "show"}, {"service-account", "list"}, {"tag", "add"}, {"tag", "set"}, {"tag", "show"}, {"tag", "list"}, {"tag", "remove"}, {"folder", "add"}, {"folder", "set"}, {"folder", "show"}, {"folder", "list"}, {"folder", "remove"}, {"machine", "add"}, {"machine", "accept"}, {"nfs", "add"}, {"nfs", "mount"}, {"nfs", "unmount"}, {"nfs", "remove"}, {"nfs", "list"}, {"nfs", "show"}, {"bundle-key", "replace"}, {"approve"}, {"request", "admin"}, {"access"}, {"ssh-config"}} {
		name := strings.Join(args, " ")
		got := clitest.Run(t, policy.Commands(), append(args, "--no-such-option")...)
		if got.Code != cli.ExitUsage {
			t.Errorf("bunkhouse %s --no-such-option: exit code %d, want %d", name, got.Code, cli.ExitUsage)
		}
	}
}
