package check_test

import (
	"testing"

	"bunkhouse.io/internal/policy/source/memsource"
)

const (
	homefs = "machines/homefs.yaml"
	lab    = "machines/lab.yaml"

	// homesTag is a delegated file server's tag that holds homes.
	homesTag = "kind: delegated\nlogin: [group:engineering]\nnfs_exports:\n  - name: home\n    path: /srv/home\n    homes: true\n"
	// homesMount mounts it at /shared/home.
	homesMount = "nfs_mounts:\n  - from: tag:homefs\n    export: home\n    path: /shared/home\n"
)

// homesBase has files-02 on tag:homefs export home, which tag:dev (dev-1)
// and tag:lab (dev-2) mount.
func homesBase(m *memsource.Mem) {
	addTag(m, "homefs", "delegated", homesTag)
	addHost(m, "files-02", 8, "[tag:homefs]")
	appendTo(m, dev, homesMount)
	addTag(m, "lab", "delegated", "kind: delegated\nlogin: [group:engineering]\n"+homesMount)
	addHost(m, "dev-2", 9, "[tag:lab]")
}

// C1, nfs_exports and nfs_mounts: a homes export, mounted by two tags; a
// tag and a machine mount at most one; and a secret with home_link goes to
// every tag that mounts a homes export or to none, so that the link does
// not come and go in a home that two machines share. The paths of a mount
// keep it off /home.
func TestNFSHomes(t *testing.T) {
	const accessFile = "secrets/access.yaml"
	linked := func(tags ...string) string {
		e := "  hf-token:\n    generation: 1\n    machines:\n"
		for _, t := range tags {
			e += "      - \"tag:" + t + "\"\n"
		}
		return e + "    reader_group: \"group:engineering\"\n    home_link: \".hf-token\"\n"
	}
	withSecret := func(entry string) func(t *testing.T, m *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			homesBase(m)
			access(m, entry)
			m.Write("secrets/hf-token.sops.yaml", sopsFile(t))
		}
	}
	runRules(t, []rule{
		{"a homes export mounted by two tags", func(t *testing.T, m *memsource.Mem) { homesBase(m) }, nil},
		{"two homes exports on one tag", func(t *testing.T, m *memsource.Mem) {
			homesBase(m)
			addTag(m, "files", "delegated", filesTag+"    homes: true\n")
			addHost(m, "files-01", 7, "[tag:files]")
			appendTo(m, dev, "  - from: tag:files\n    export: projects\n    path: /shared/projects\n")
		}, []string{dev + ":5 blocking 6", "machines/enrolled.yaml:6 blocking 6"}},
		{"two homes exports through two tags of one machine", func(t *testing.T, m *memsource.Mem) {
			homesBase(m)
			addTag(m, "files", "delegated", filesTag+"    homes: true\n")
			addHost(m, "files-01", 7, "[tag:files]")
			appendTo(m, lab, "  - from: tag:files\n    export: projects\n    path: /shared/projects\n")
			m.WriteString(lab, "schema: 1\nkind: delegated\nlogin: [group:engineering]\nnfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /shared/projects\n")
			addHost(m, "dev-3", 10, "[tag:dev, tag:lab]")
		}, []string{"machines/enrolled.yaml:26 blocking 6"}},
		{"a homes mount at /home", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "homefs", "delegated", homesTag)
			addHost(m, "files-02", 8, "[tag:homefs]")
			appendTo(m, dev, "nfs_mounts:\n  - from: tag:homefs\n    export: home\n    path: /home\n")
		}, []string{dev + ":8 blocking 1"}},
		{"a home_link secret on every tag that mounts the homes", withSecret(linked("dev", "lab")), nil},
		{"a home_link secret on one of them", withSecret(linked("dev")), []string{accessFile + ":8 blocking 6"}},
		{"a secret without home_link on one of them", withSecret(hfToken), nil},
	})
}
