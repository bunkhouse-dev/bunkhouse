package names_test

import (
	"regexp"
	"strings"
	"testing"

	"bunkhouse.io/internal/names"
)

// The rows of the table under "Names" in C1, as the table writes them. want
// is the rule written a second way, with the pattern as a regular expression,
// to compare the functions with.
var rows = []struct {
	row   string
	check func(string) error
	want  func(string) bool
}{
	{
		"Username: ^[a-z][a-z0-9_-]{0,25}$, does not end in -admin",
		names.Username,
		func(s string) bool {
			return regexp.MustCompile(`^[a-z][a-z0-9_-]{0,25}$`).MatchString(s) && !strings.HasSuffix(s, "-admin")
		},
	},
	{
		"Admin name: follows the username pattern; it is a label",
		names.AdminName,
		regexp.MustCompile(`^[a-z][a-z0-9_-]{0,25}$`).MatchString,
	},
	{
		"Admin account name: a person's username followed by -admin",
		names.AdminAccount,
		func(s string) bool {
			owner, found := strings.CutSuffix(s, "-admin")
			return found && regexp.MustCompile(`^[a-z][a-z0-9_-]{0,25}$`).MatchString(owner) && !strings.HasSuffix(owner, "-admin")
		},
	},
	{
		"Group name: ^[a-z][a-z0-9_-]{0,31}$, and does not end in -admin",
		names.Group,
		func(s string) bool {
			return regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`).MatchString(s) && !strings.HasSuffix(s, "-admin")
		},
	},
	{
		"Tag, host and secret name: ^[a-z][a-z0-9-]{0,62}$",
		names.TagHostSecret,
		regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`).MatchString,
	},
	{
		"Local group name: ^[a-z_][a-z0-9_-]{0,31}$",
		names.LocalGroup,
		regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`).MatchString,
	},
	{
		"Bundle key name: ^[a-z][a-z0-9-]{0,31}$",
		names.BundleKey,
		regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`).MatchString,
	},
}

// Names at the edges of the rules, and the examples C1 gives.
var samples = []string{
	"", "a", "z", "_", "-", "0", "A", "a_", "a-", "a0", "aA", "a.", "a b", "a\n", "a\x00", "é", "aé", " a", "a ",
	"sarah", "tim", "batch-runner", "ml-research", "db-admins", "db-admin", "tim-admin", "sarah-admin", "x-admin-admin",
	"-admin", "admin", "a-admin", "_-admin", "incus-admin", "bunkhouse", "systemd", "gpu", "inf-1", "hf-token",
	"build-2026-12", "build_2026", "_apt", "_", "__", "1st", "-x",
	// A regular expression's $ also matches before a final newline. The
	// functions do not.
	"sarah\n", "gpu\n", "tim-admin\n",
}

func init() {
	// Every length around each limit, with and without the -admin ending.
	for _, n := range []int{20, 21, 25, 26, 27, 31, 32, 33, 62, 63, 64} {
		samples = append(samples, strings.Repeat("a", n), "a"+strings.Repeat("9", n-1), strings.Repeat("a", n)+"-admin")
		samples = append(samples, strings.Repeat("a", n-6)+"-admin")
	}
}

// Each function agrees with its row of the table, on the samples and on every
// string of up to three characters from an alphabet that has each class of
// character the patterns tell apart.
func TestEachRowOfTheTable(t *testing.T) {
	alphabet := []string{"a", "z", "0", "9", "_", "-", "A", ".", " ", "\n", "é"}
	inputs := append([]string(nil), samples...)
	for _, a := range alphabet {
		inputs = append(inputs, a)
		for _, b := range alphabet {
			inputs = append(inputs, a+b)
			for _, c := range alphabet {
				inputs = append(inputs, a+b+c)
			}
		}
	}
	for _, r := range rows {
		t.Run(r.row, func(t *testing.T) {
			accepted := 0
			for _, s := range inputs {
				err := r.check(s)
				// The regular expression's $ would let a final newline by.
				want := r.want(s) && !strings.HasSuffix(s, "\n")
				if (err == nil) != want {
					t.Errorf("%q: got %v, and the row says %v", s, err, want)
				}
				if err == nil {
					accepted++
				}
			}
			if accepted == 0 || accepted == len(inputs) {
				t.Errorf("%d of %d inputs accepted: the inputs do not test this row", accepted, len(inputs))
			}
		})
	}
}

// The edges of each rule, written out, so that a change to a limit shows here
// by name.
func TestEdges(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	for _, c := range []struct {
		name  string
		check func(string) error
		in    string
		ok    bool
	}{
		{"a username of 26 characters", names.Username, a(26), true},
		{"a username of 27 characters", names.Username, a(27), false},
		{"a username with an underscore and a hyphen", names.Username, "a_b-c", true},
		{"a username that starts with a digit", names.Username, "1a", false},
		{"a username that starts with an underscore", names.Username, "_a", false},
		{"a username with a capital", names.Username, "Sarah", false},
		{"a username with a dot", names.Username, "sarah.b", false},
		{"C1: a username does not end in -admin", names.Username, "tim-admin", false},
		{"a username that only holds admin", names.Username, "admin", true},
		{"a username that ends in _admin", names.Username, "tim_admin", true},

		{"an admin name of 26 characters", names.AdminName, a(26), true},
		{"an admin name of 27 characters", names.AdminName, a(27), false},
		{"an admin name that starts with an underscore", names.AdminName, "_tim", false},
		{"C1: the -admin ending is refused nowhere else, so an admin name may have it", names.AdminName, "tim-admin", true},

		{"C1: sarah-admin", names.AdminAccount, "sarah-admin", true},
		{"an admin account of the longest username", names.AdminAccount, a(26) + "-admin", true},
		{"an admin account of a username that is too long", names.AdminAccount, a(27) + "-admin", false},
		{"an admin account without the ending", names.AdminAccount, "sarah", false},
		{"an admin account of an admin account", names.AdminAccount, "sarah-admin-admin", false},
		{"the ending alone", names.AdminAccount, "-admin", false},

		{"a group name of 32 characters", names.Group, a(32), true},
		{"a group name of 33 characters", names.Group, a(33), false},
		{"C1: a group called db-admin", names.Group, "db-admin", false},
		{"C1: db-admins is fine", names.Group, "db-admins", true},
		{"a group name with an underscore", names.Group, "ml_research", true},

		{"a tag name of 63 characters", names.TagHostSecret, a(63), true},
		{"a tag name of 64 characters", names.TagHostSecret, a(64), false},
		{"C1: tag, host and secret names may end in -admin", names.TagHostSecret, "db-admin", true},
		{"a host name with an underscore", names.TagHostSecret, "gpu_3", false},
		{"a host name with a dot", names.TagHostSecret, "gpu-3.example", false},

		{"a local group name of 32 characters", names.LocalGroup, a(32), true},
		{"a local group name of 33 characters", names.LocalGroup, a(33), false},
		{"a local group name that starts with an underscore", names.LocalGroup, "_ssh", true},
		{"C1: incus-admin on a delegated tag", names.LocalGroup, "incus-admin", true},
		{"a local group name that starts with a hyphen", names.LocalGroup, "-ssh", false},

		{"C1: build-2026-12", names.BundleKey, "build-2026-12", true},
		{"a bundle key name of 32 characters", names.BundleKey, a(32), true},
		{"a bundle key name of 33 characters", names.BundleKey, a(33), false},
		{"a bundle key name with an underscore", names.BundleKey, "build_2026", false},
		{"an empty bundle key name", names.BundleKey, "", false},
	} {
		if err := c.check(c.in); (err == nil) != c.ok {
			t.Errorf("%s: %q: got %v, want accepted = %v", c.name, c.in, err, c.ok)
		}
	}
}

// An error says which part of the rule was broken and does not repeat the
// name, which may be text an attacker chose.
func TestErrorsDoNotRepeatTheName(t *testing.T) {
	for _, r := range rows {
		for _, s := range []string{"QQQ\n forged line", "qqq\x1b[2J", strings.Repeat("q", 100), "qqq-admin", "qqq.qqq"} {
			err := r.check(s)
			if err == nil {
				continue
			}
			if strings.Contains(err.Error(), "qqq") || strings.Contains(err.Error(), "QQQ") {
				t.Errorf("%s: the error for %q repeats the name: %v", r.row, s, err)
			}
		}
	}
}

// The refused local groups are C1's list, and nothing near them.
func TestRefusedLocalGroup(t *testing.T) {
	// C1, Names: "root, sudo, admin, wheel, disk, kmem, shadow, staff, docker,
	// lxd, incus-admin and libvirt".
	for _, s := range strings.Split("root sudo admin wheel disk kmem shadow staff docker lxd incus-admin libvirt", " ") {
		if !names.RefusedLocalGroup(s) {
			t.Errorf("%q is not refused", s)
		}
		if err := names.LocalGroup(s); err != nil {
			t.Errorf("%q is not a local group name: %v", s, err)
		}
	}
	for _, s := range []string{"", "render", "video", "Docker", "docker ", "dockers", "incus", "_ssh", "systemd-journal", "root\n"} {
		if names.RefusedLocalGroup(s) {
			t.Errorf("%q is refused", s)
		}
	}
}
