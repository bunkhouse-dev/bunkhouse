package check_test

import (
	"fmt"
	"testing"

	"bunkhouse.io/internal/policy/source/memsource"
)

// addHost appends a host with the tags to machines/enrolled.yaml and its
// lines to retired-ids; n makes its keys distinct.
func addHost(m *memsource.Mem, name string, n int, tags string) {
	appendTo(m, enrolled, fmt.Sprintf("  %s:\n    host_key: \"ed25519:%s\"\n    age_recipient: %s\n    tags: %s\n    enrolled_at: 2026-12-17T09:30:00Z\n", name, ed25519Key(n), recipientN(n), tags))
	appendTo(m, "retired-ids", fmt.Sprintf("host_key ed25519:%s %s 2026-12-17\nage_recipient %s %s 2026-12-17\n", ed25519Key(n), name, recipientN(n), name))
}

const (
	files   = "machines/files.yaml"
	devfile = "machines/devfiles.yaml"

	// filesTag is a delegated file server's tag, with one export.
	filesTag = "kind: delegated\nlogin: [group:engineering]\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\"]\n"
	// devMount mounts it on tag:dev, which is delegated too.
	devMount = "nfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /shared/projects\n"
)

// nfsBase is the example with a delegated file server, files-01 on
// tag:files, exporting projects; dev-1 is the client.
func nfsBase(m *memsource.Mem) {
	addTag(m, "files", "delegated", filesTag)
	addHost(m, "files-01", 7, "[tag:files]")
}

func TestNFS(t *testing.T) {
	adminKeys := func(m *memsource.Mem) { m.WriteString("people/admin-keys/tim.pub", sshKey(1)+"\n") }
	runRules(t, []rule{
		{"an export and a mount of one kind", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, devMount)
		}, nil},
		{"an export with an address and two networks", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\", \"fd00:1::/64\"]\n    address: files-01.internal\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, nil},
		// "Kinds never mix", refused with the reason.
		{"a protected export mounted on a delegated tag", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "protected", "login: [group:engineering]\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
			appendTo(m, dev, devMount)
		}, []string{dev + ":6 blocking 6"}},
		// "A tag with nfs_exports must have exactly one machine."
		{"an export tag with no machine", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", filesTag)
		}, []string{files + ":4 blocking 6"}},
		{"an export tag with two machines", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			addHost(m, "files-02", 8, "[tag:files]")
		}, []string{files + ":4 blocking 6"}},
		{"an export name used by two tags", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			addTag(m, "files2", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/other\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-02", 8, "[tag:files2]")
		}, []string{"machines/files2.yaml:4 blocking 6"}},
		// Paths: the roots of shared folders, never a root itself.
		{"an export of /srv itself", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":5 blocking 1"}},
		{"an export of /home/sarah", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /home/sarah\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":5 blocking 1"}},
		{"a mount at /home", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, "nfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /home\n")
		}, []string{dev + ":8 blocking 1"}},
		{"a path with ..", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, "nfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /shared/../etc\n")
		}, []string{dev + ":8 blocking 1"}},
		// Networks: CIDR, no wildcard, not everything.
		{"a wildcard network", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"*\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":6 blocking 1"}},
		{"0.0.0.0/0", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\", \"0.0.0.0/0\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":6 blocking 1"}},
		{"::/0", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"::/0\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":6 blocking 1"}},
		{"a network with host bits", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.7/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":6 blocking 1"}},
		{"a host name for a network", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [dev-1]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":6 blocking 1"}},
		{"no network: open to the tailnet addresses of its mounts", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n")
			addHost(m, "files-01", 7, "[tag:files]")
			appendTo(m, dev, devMount)
		}, nil},
		{"an empty network", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: []\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":6 blocking 1"}},
		// Names.
		{"an export name that is not a name", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: Projects_1\n    path: /srv/projects\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":4 blocking 1"}},
		{"an address that is not a host name", func(t *testing.T, m *memsource.Mem) {
			addTag(m, "files", "delegated", "kind: delegated\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\"]\n    address: Files_01\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":7 blocking 1"}},
		{"a mount of an export that is not there", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, "nfs_mounts:\n  - from: tag:files\n    export: scratch\n    path: /shared/projects\n")
		}, []string{dev + ":7 blocking 6"}},
		{"a mount from a tag that is not there", func(t *testing.T, m *memsource.Mem) {
			appendTo(m, dev, devMount)
		}, []string{dev + ":6 blocking 6"}},
		{"two mounts inside each other", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, files, "  - name: scratch\n    path: /srv/scratch\n    network: [\"10.0.0.0/24\"]\n")
			appendTo(m, dev, devMount+"  - from: tag:files\n    export: scratch\n    path: /shared/projects/scratch\n")
		}, []string{dev + ":11 blocking 1"}},
		// admin_only.
		{"an admin-only tag that exports", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m)
			addTag(m, "files", "protected", "admin_only: true\nstanding_admins: [user:tim]\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
		}, []string{files + ":4 blocking 6"}},
		{"an admin-only tag that mounts", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m)
			addTag(m, "files", "protected", "login: [group:engineering]\nnfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"10.0.0.0/24\"]\n")
			addHost(m, "files-01", 7, "[tag:files]")
			addTag(m, "inference", "protected", "admin_only: true\nstanding_admins: [user:tim]\nnfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /shared/projects\n")
		}, []string{"machines/inference.yaml:4 blocking 6"}},
		// Shared folders on an NFS mount are kept by the server.
		{"a shared folder on the tag's own mount", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, devMount+"shared_folders:\n  - path: /shared/projects/eng\n    group: group:engineering\n")
		}, []string{dev + ":10 blocking 6"}},
		{"the shared folder on the server instead", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, files, "shared_folders:\n  - path: /srv/projects/eng\n    group: group:engineering\n")
			appendTo(m, dev, devMount)
		}, nil},
		// One machine's exports and mounts together.
		{"a machine that mounts its own export", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, devMount)
			edit(t, m, enrolled, "tags: [tag:files]", "tags: [tag:files, tag:dev]")
		}, []string{enrolled + ":11 blocking 6"}},
		{"two tags of a machine that mount one export at one path", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, dev, devMount)
			addTag(m, "web", "delegated", "kind: delegated\n"+devMount)
			edit(t, m, enrolled, "[tag:dev]", "[tag:dev, tag:web]")
		}, nil},
		{"two tags of a machine that mount two exports at one path", func(t *testing.T, m *memsource.Mem) {
			nfsBase(m)
			appendTo(m, files, "  - name: scratch\n    path: /srv/scratch\n    network: [\"10.0.0.0/24\"]\n")
			appendTo(m, dev, devMount)
			addTag(m, "web", "delegated", "kind: delegated\nnfs_mounts:\n  - from: tag:files\n    export: scratch\n    path: /shared/projects\n")
			edit(t, m, enrolled, "[tag:dev]", "[tag:dev, tag:web]")
		}, []string{enrolled + ":6 blocking 6"}},
	})
}
