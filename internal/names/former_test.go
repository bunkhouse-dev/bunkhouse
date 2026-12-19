package names_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/names"
)

// formers are the name checks that other packages had before this package
// was their one home, and the names each accepted out of formerInputs, as
// each one answered when it was run on them. Each row names the shared
// function, or the combination of them, that its callers use in its place.
// The other packages keep only what is not a name rule of C1, such as the
// bunkhouse- prefix that internal/bundle/outer refuses in a local group.
//
// Two copies stay. The key lookup's in internal/authkeys is behind its fence,
// and its own test holds it to this package. internal/signing's checkUsername
// and checkBundleKeyID have messages its tests hold, and that package is
// worked on separately; their rows show they agree with this package.
var formers = []struct {
	former []string
	shared func(string) bool
	accept []string
}{
	{
		[]string{
			"internal/policy/check usernamePattern, a regular expression",
			"internal/signing checkUsername, the admin of a signature entry",
		},
		ok(names.UsernamePattern),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins",
			"db-admin", "tim-admin", "sarah-admin", "x-admin-admin", "admin", "a-admin", "incus-admin",
			"bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026",
			"bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-",
			"systemd-x-admin", "root", "sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd",
			"libvirt", "users", "dev", "dev-1", "gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999", "aaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999", "aaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa_", "aa",
			"az", "a9", "za", "zz", "z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/policy/check groupPattern",
		},
		ok(names.GroupPattern),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins",
			"db-admin", "tim-admin", "sarah-admin", "x-admin-admin", "admin", "a-admin", "incus-admin",
			"bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026",
			"bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-",
			"systemd-x-admin", "root", "sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd",
			"libvirt", "users", "dev", "dev-1", "gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999", "aaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za",
			"zz", "z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/policy/check tagPattern, for tag and host names",
			"internal/bundle/outer checkTagOrSecretName",
			"internal/agent/enroll hostName, a regular expression",
			"internal/policy/edit entryName, the name before the colon of an entry",
			"internal/setup hostNameRule",
		},
		ok(names.TagHostSecret),
		[]string{
			"a", "z", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins", "db-admin",
			"tim-admin", "sarah-admin", "x-admin-admin", "admin", "a-admin", "incus-admin", "bunkhouse",
			"systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "bunkhouse-x", "bunkhouse-",
			"bunkhouse-people", "systemd-journal", "systemd-", "systemd-x-admin", "root", "sudo", "wheel",
			"disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev", "dev-1",
			"aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999", "aaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a99999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999999999999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a99999999999999999999999999999999999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aa", "az", "a9", "za", "zz",
			"z0", "z9", "z-",
		},
	},
	{
		[]string{
			"internal/policy/check localGroupPattern",
		},
		ok(names.LocalGroup),
		[]string{
			"a", "z", "_", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins",
			"db-admin", "tim-admin", "sarah-admin", "x-admin-admin", "admin", "a-admin", "_-admin",
			"incus-admin", "bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12",
			"build_2026", "_apt", "__", "bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal",
			"systemd-", "systemd-x-admin", "root", "sudo", "wheel", "disk", "kmem", "shadow", "staff",
			"docker", "lxd", "libvirt", "users", "dev", "dev-1", "gpu_3", "_ssh", "a_b-c", "_a",
			"tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999", "aaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa_", "_aaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaa",
			"a99999999999999999999", "aaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaa_", "_aaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "_aaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa_", "_aaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-", "_z",
			"_0", "_9", "_-",
		},
	},
	{
		[]string{
			"internal/policy/check bundleKeyPattern",
			"internal/signing checkBundleKeyID",
		},
		ok(names.BundleKey),
		[]string{
			"a", "z", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins", "db-admin",
			"tim-admin", "sarah-admin", "x-admin-admin", "admin", "a-admin", "incus-admin", "bunkhouse",
			"systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "bunkhouse-x", "bunkhouse-",
			"bunkhouse-people", "systemd-journal", "systemd-", "systemd-x-admin", "root", "sudo", "wheel",
			"disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev", "dev-1",
			"aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999", "aaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999999999", "aa", "az", "a9", "za", "zz", "z0", "z9", "z-",
		},
	},
	{
		[]string{
			"internal/policy/check refusedLocalGroups",
		},
		names.RefusedLocalGroup,
		[]string{
			"admin", "incus-admin", "root", "sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker",
			"lxd", "libvirt",
		},
	},
	{
		[]string{
			"internal/policy/check reservedPrefixes",
		},
		reserved,
		[]string{
			"bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-",
			"systemd-x-admin",
		},
	},
	{
		[]string{
			"internal/bundle/outer checkUsername, with the reserved prefixes",
		},
		unreserved(names.Username),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins", "admin",
			"bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026", "root",
			"sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev",
			"dev-1", "gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/bundle/outer checkGroupName, with the reserved prefixes",
		},
		unreserved(names.Group),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins", "admin",
			"bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026", "root",
			"sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev",
			"dev-1", "gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/bundle/outer checkLocalGroupName, which also refuses bunkhouse-",
		},
		outerLocalGroup,
		[]string{
			"a", "z", "_", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins",
			"db-admin", "tim-admin", "sarah-admin", "x-admin-admin", "admin", "a-admin", "_-admin",
			"incus-admin", "bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12",
			"build_2026", "_apt", "__", "systemd-journal", "systemd-", "systemd-x-admin", "root", "sudo",
			"wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev", "dev-1",
			"gpu_3", "_ssh", "a_b-c", "_a", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa_", "_aaaaaaaaaaaaaaaaaaaaaaaaa",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a9999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-", "_z",
			"_0", "_9", "_-",
		},
	},
	{
		[]string{
			"internal/agent/enroll tagRef, a regular expression",
			"internal/policy/edit tagRef, a regular expression",
		},
		ok(names.TagRef),
		[]string{
			"tag:a", "tag:dev", "tag:gpu-3",
			"tag:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "tag:db-admin",
		},
	},
	{
		[]string{
			"internal/authkeys/internal/name Username",
		},
		ok(names.Username),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins", "admin",
			"bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026",
			"bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-", "root", "sudo",
			"wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev", "dev-1",
			"gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/authkeys/internal/name AdminAccount",
		},
		ok(names.AdminAccount),
		[]string{
			"db-admin", "tim-admin", "sarah-admin", "a-admin", "incus-admin", "systemd-x-admin",
			"aaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa-admin",
		},
	},
	{
		[]string{
			"internal/authkeys/internal/name Account",
		},
		either(names.Username, names.AdminAccount),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins",
			"db-admin", "tim-admin", "sarah-admin", "admin", "a-admin", "incus-admin", "bunkhouse",
			"systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026", "bunkhouse-x",
			"bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-", "systemd-x-admin", "root",
			"sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev",
			"dev-1", "gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999", "aaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za", "zz",
			"z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/authkeys/internal/name ManagedGroup",
		},
		ok(names.Group),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins", "admin",
			"bunkhouse", "systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026",
			"bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-", "root", "sudo",
			"wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev", "dev-1",
			"gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa", "a999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-",
		},
	},
	{
		[]string{
			"internal/authkeys/internal/name Group",
		},
		either(names.Group, names.Username, names.AdminAccount),
		[]string{
			"a", "z", "a_", "a-", "a0", "sarah", "tim", "batch-runner", "ml-research", "db-admins",
			"db-admin", "tim-admin", "sarah-admin", "admin", "a-admin", "incus-admin", "bunkhouse",
			"systemd", "gpu", "inf-1", "hf-token", "build-2026-12", "build_2026", "bunkhouse-x",
			"bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-", "systemd-x-admin", "root",
			"sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "dev",
			"dev-1", "gpu_3", "a_b-c", "tim_admin", "aaaaaaaaaaaaaaaaaaaa", "a9999999999999999999",
			"aaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaa", "a99999999999999999999", "aaaaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaa-admin",
			"aaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaa-admin", "aaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a99999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaa_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a999999999999999999999999999999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a9999999999999999999999999999999",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_", "aa", "az", "a9", "za", "zz", "z0", "z9", "z_", "z-",
		},
	},
}

func ok(check func(string) error) func(string) bool {
	return func(s string) bool { return check(s) == nil }
}

func either(checks ...func(string) error) func(string) bool {
	return func(s string) bool {
		for _, c := range checks {
			if c(s) == nil {
				return true
			}
		}
		return false
	}
}

func reserved(s string) bool { return names.ReservedPrefix(s) != "" }

func unreserved(check func(string) error) func(string) bool {
	return func(s string) bool { return check(s) == nil && !reserved(s) }
}

// outerLocalGroup is a local group name that internal/bundle/outer takes: C1's
// rule, and not bunkhouse-, which only Bunkhouse's own groups start with.
func outerLocalGroup(s string) bool {
	return names.LocalGroup(s) == nil && !strings.HasPrefix(s, "bunkhouse-")
}

// TestFormerImplementations: the shared functions accept what each former
// implementation accepted, and refuse what it refused.
func TestFormerImplementations(t *testing.T) {
	inputs := formerInputs()
	for _, f := range formers {
		accept := map[string]bool{}
		for _, s := range f.accept {
			if !slices.Contains(inputs, s) {
				t.Errorf("%s: %q is not an input", strings.Join(f.former, "; "), s)
			}
			accept[s] = true
		}
		for _, s := range inputs {
			if got := f.shared(s); got != accept[s] {
				t.Errorf("%s: %q: the shared rule says %v", strings.Join(f.former, "; "), s, got)
			}
		}
	}
}

// formerInputs are the inputs the former implementations were run on: the
// edges of every rule, C1's examples, and every string of up to two
// characters from an alphabet with each class of character they tell apart.
func formerInputs() []string {
	samples := []string{
		"", "a", "z", "_", "-", "0", "A", "a_", "a-", "a0", "aA", "a.", "a b", "a\n", "a\x00", "é", "aé", " a", "a ",
		"sarah", "tim", "batch-runner", "ml-research", "db-admins", "db-admin", "tim-admin", "sarah-admin", "x-admin-admin",
		"-admin", "admin", "a-admin", "_-admin", "incus-admin", "bunkhouse", "systemd", "gpu", "inf-1", "hf-token",
		"build-2026-12", "build_2026", "_apt", "_", "__", "1st", "-x",
		"sarah\n", "gpu\n", "tim-admin\n",
		"tag:", "tag:a", "tag:A", "tag:dev", "tag:gpu-3", "tag:_a", "tag:a_b", "tag:" + strings.Repeat("a", 63), "tag:" + strings.Repeat("a", 64),
		"TAG:a", "tag:tag:a", "tag: a", "tag:a\n", "tag:db-admin",
		"bunkhouse-x", "bunkhouse-", "bunkhouse-people", "systemd-journal", "systemd-", "systemd-x-admin",
		"root", "sudo", "wheel", "disk", "kmem", "shadow", "staff", "docker", "lxd", "libvirt", "users", "Root", "sudo ",
		"dev", "dev-1", "Dev_2", "gpu-3.example", "gpu_3", "_ssh", "-ssh", "Sarah", "sarah.b", "a_b-c", "1a", "_a", "tim_admin",
	}
	for _, n := range []int{20, 21, 25, 26, 27, 31, 32, 33, 62, 63, 64} {
		samples = append(samples, strings.Repeat("a", n), "a"+strings.Repeat("9", n-1), strings.Repeat("a", n)+"-admin")
		samples = append(samples, strings.Repeat("a", n-6)+"-admin", strings.Repeat("a", n-1)+"_", "_"+strings.Repeat("a", n-1))
	}
	alphabet := []string{"a", "z", "0", "9", "_", "-", "A", ".", " ", "\n", "é", ":"}
	for _, a := range alphabet {
		samples = append(samples, a)
		for _, b := range alphabet {
			samples = append(samples, a+b)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range samples {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
