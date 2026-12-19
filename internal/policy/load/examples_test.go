package load_test

import (
	"testing"

	"bunkhouse.io/internal/policy/load"
)

// TestC1Examples loads each example of C1 for the files this package reads,
// as C1 writes it, in place of that file of the first-login example. C1
// shortens keys with "..." and writes placeholders such as "<work email>";
// those, and nothing else, give findings.
func TestC1Examples(t *testing.T) {
	for _, c := range []struct {
		path, content string
		want          []string
	}{
		{"admins.yaml", `schema: 1
org_id: org-7f3k2m9xq4        # random, fixed forever, pinned by hosts at enrollment
epoch: 1                      # raised only to recover from a poisoned serial (C2)
quorum:
  admins: 2                   # distinct admins needed to change this file
  privileged: 1               # ... to sign privileged.sig.json
  approval: 1                 # ... to sign an approval ticket
ttl:
  login: 7d                   # how long a host trusts a bundle for ordinary logins
  privileged: 24h             # ... for admin accounts and sudo
require_security_keys: true   # optional; leave out to allow any of the four key types
admins:
  tim:
    keys:
      - "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t... yubikey-1"
      - "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t... yubikey-backup"
  priya:
    keys:
      - "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTY... yubikey"
bundle_keys:
  build-2026-12:
    ed25519: "6Hk0mXxq0G2hO1dK5U2cQ1p0b3o9Jm0Zr8mY3nE2x1A="
    not_after: 2027-03-01T00:00:00Z
`, []string{"admins.yaml:15 blocking 1", "admins.yaml:16 blocking 1", "admins.yaml:19 blocking 1"}},

		{"retired-ids", `uid 10042 sarah 2026-12-17
subid 1881800704 sarah 2026-12-17
gid 40107 ml-research 2026-12-17
host_key ed25519:mC5uQ0c2b2p4d1Jx... gpu-3 2026-12-16
age_recipient age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq gpu-3 2026-12-16
tag gpu protected 2026-12-16
`, []string{"retired-ids:4 blocking 1"}},

		{"people/people.yaml", `schema: 1
people:
  sarah:
    uid: 10042
    subid_start: 1881800704
    name: "Sarah Chen"
    email: "<work email>"
    idp_id: "118234567890123456789"
    status: "active"
`, []string{"people/people.yaml:7 blocking 1"}},

		{"groups.yaml", `schema: 1
groups:
  atlas:
    gid: 40102
    members: [user:sarah, group:ml-platform]
  ml-readers:
    gid: 40112
    members: [group:ml-research, group:ml-platform]
`, nil},

		{"people/extras.yaml", `schema: 1
people:
  sarah:
    shell: /usr/bin/zsh
    dotfiles:
      repo: "https://<host>/<path>/dotfiles"
      method: chezmoi                   # chezmoi | yadm | stow | install.sh
`, []string{"people/extras.yaml:6 blocking 1"}},

		{"machines/gpu.yaml", `# machines/gpu.yaml
schema: 1
kind: protected
login: [group:ml-research, group:ml-platform]
standing_admins: [user:tim]
allowed_local_groups: [render]
local_groups:
  render: [group:ml-research]
addons: [postgres-roles]
shared_folders:
  - path: /data/ml-research
    group: group:ml-research
    needs_mount: /data
    read_only_for: group:ml-readers
`, nil},

		{"machines/inference.yaml", `# machines/inference.yaml
schema: 1
kind: protected
admin_only: true
standing_admins: [user:priya, user:tim]
`, nil},

		{"machines/files.yaml", `# machines/files.yaml
schema: 1
kind: protected
login: [group:ml-research]
shared_folders:
  - path: /srv/projects/ml-research
    group: group:ml-research
nfs_exports:
  - name: projects
    path: /srv/projects
    network: ["10.0.0.0/24", "fd00:1::/64"]
    address: files-01.internal
`, nil},

		{"machines/gpu.yaml", `# machines/gpu.yaml, after the keys above
schema: 1
nfs_mounts:
  - from: tag:files
    export: projects
    path: /shared/projects
`, nil},

		{"machines/dev.yaml", `# machines/dev.yaml
schema: 1
kind: delegated
login: [group:engineering]
sudo: [group:engineering]
local_groups:
  docker: [group:engineering]
addons: [postgres-roles]
`, nil},

		{"machines/enrolled.yaml", `schema: 1
hosts:
  gpu-3:
    host_key: "ed25519:mC5uQ0c2b2p4d1Jx..."     # Bunkhouse host identity, not the SSH host key
    age_recipient: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
    tags: [tag:gpu]
    enrolled_at: 2026-12-16T09:30:00Z
`, []string{"machines/enrolled.yaml:4 blocking 1"}},
	} {
		t.Run(c.path, func(t *testing.T) {
			m := example(t)
			m.WriteString(c.path, c.content)
			_, findings := load.Load(m)
			expect(t, findings, c.want...)
		})
	}
}

// TestYAMLProfileExamples are the examples of C1, "YAML profile".
func TestYAMLProfileExamples(t *testing.T) {
	runRules(t, []rule{
		// "shell: /usr/bin/zsh is fine."
		{"shell unquoted", write("people/extras.yaml", "schema: 1\npeople:\n  tim:\n    shell: /usr/bin/zsh\n"), nil},
		// "idp_id: 118234567890123456789 is an error because the field is a
		// string; write it quoted."
		{"idp_id unquoted", replace("people/people.yaml", "    status:", "    idp_id: 118234567890123456789\n    status:"), []string{"people/people.yaml:7 blocking 1"}},
		// "An empty collection is written [] or {}. A key with nothing after
		// it is a null, and an error. Example: an organisation with no hosts
		// yet writes hosts: {}."
		{"hosts: {}", write("machines/enrolled.yaml", "schema: 1\nhosts: {}\n"), nil},
		{"hosts with nothing after it", write("machines/enrolled.yaml", "schema: 1\nhosts:\n"), []string{"machines/enrolled.yaml:2 blocking 1"}},
		// "under people, the key no: is the username no".
		{"the username no", write("people/extras.yaml", "schema: 1\npeople:\n  no: {}\n"), nil},
	})
}
