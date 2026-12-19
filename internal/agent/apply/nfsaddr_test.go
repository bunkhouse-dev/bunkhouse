package apply_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// node is a machine on the test tailnet.
func node(name string, ips ...string) system.TailnetNode {
	n := system.TailnetNode{HostName: name, DNSName: name + ".example.ts.net"}
	for _, ip := range ips {
		n.IPs = append(n.IPs, netip.MustParseAddr(ip))
	}
	return n
}

// onTailnet puts the host on a tailnet with MagicDNS, as self, with peers.
func onTailnet(h *host, self system.TailnetNode, peers ...system.TailnetNode) {
	h.fake.TailnetIs = system.Tailnet{Running: true, MagicDNS: true, Self: self, Peers: peers}
	h.fake.Resolvable = map[string]bool{}
	for _, p := range peers {
		h.fake.Resolvable[p.DNSName] = true
	}
}

// mountFromFiles has dev-1 mount projects, the export of files-01 (tag
// files), at /shared/projects; the export has the networks and the
// address given.
func mountFromFiles(network []string, address string) func(*outer.Payload, *verify.Snapshot) {
	return func(p *outer.Payload, s *verify.Snapshot) {
		nfsPolicy(nil, []signing.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}, address)(p, s)
		for i := range p.Tags {
			if p.Tags[i].Name == "files" {
				p.Tags[i].Delegated.NFSExports[0].Network = network
			}
		}
	}
}

func problems(h *host) string {
	if rec := h.store.State().InPlace.NFS; rec != nil {
		return strings.Join(rec.Problems, "\n")
	}
	return ""
}

func mountedFrom(h *host) string {
	if rec := h.store.State().InPlace.NFS; rec != nil {
		return rec.Mounts["/shared/projects"].What
	}
	return ""
}

// C3, NFS exports and mounts: a client mounts an export without address
// from the server's tailnet address when both are on the tailnet: its
// MagicDNS name when that resolves, or else its IPv4 address. An export
// open only to tailnet addresses is not mounted off the tailnet; one with
// networks falls back to the name the server was enrolled under unless the
// host's tailnet address is in them; an address overrides the tailnet.
func TestNFSTailnetMount(t *testing.T) {
	self := node("dev-1", "100.64.0.1", "fd7a:115c:a1e0::1")
	files := node("files-01", "100.64.0.9", "fd7a:115c:a1e0::9")
	for _, tt := range []struct {
		name    string
		network []string
		address string
		tailnet func(*host)
		what    string
		problem string
	}{
		{name: "MagicDNS", tailnet: func(h *host) { onTailnet(h, self, files) }, what: "files-01.example.ts.net:/data/projects"},
		{name: "the name does not resolve", tailnet: func(h *host) { onTailnet(h, self, files); h.fake.Resolvable = nil }, what: "100.64.0.9:/data/projects"},
		{name: "no MagicDNS", tailnet: func(h *host) { onTailnet(h, self, files); h.fake.TailnetIs.MagicDNS = false }, what: "100.64.0.9:/data/projects"},
		{name: "IPv6 only", tailnet: func(h *host) { onTailnet(h, self, node("files-01", "fd7a:115c:a1e0::9")); h.fake.Resolvable = nil }, what: "[fd7a:115c:a1e0::9]:/data/projects"},
		{name: "matched by host name", tailnet: func(h *host) {
			n := files
			n.DNSName = "files-01-1.example.ts.net"
			onTailnet(h, self, n)
		}, what: "files-01-1.example.ts.net:/data/projects"},
		{name: "two machines named so", tailnet: func(h *host) { onTailnet(h, self, files, files) }, problem: "does not see files-01 on its tailnet"},
		{name: "no Tailscale", tailnet: func(*host) {}, problem: "this host is not on a tailnet"},
		{name: "the server is not on the tailnet", tailnet: func(h *host) { onTailnet(h, self) }, problem: "does not see files-01 on its tailnet"},
		{name: "tailscaled cannot be read", tailnet: func(h *host) { h.fake.TailnetErr = errors.New("status 1") }, problem: "cannot read the tailnet"},
		{name: "networks without the tailnet", network: []string{"10.0.0.0/24"}, tailnet: func(h *host) { onTailnet(h, self, files) }, what: "files-01:/data/projects"},
		{name: "networks with the tailnet", network: []string{"100.64.0.0/10"}, tailnet: func(h *host) { onTailnet(h, self, files) }, what: "files-01.example.ts.net:/data/projects"},
		{name: "networks, off the tailnet", network: []string{"100.64.0.0/10"}, tailnet: func(*host) {}, what: "files-01:/data/projects"},
		{name: "address", network: []string{"100.64.0.0/10"}, address: "10.0.0.5", tailnet: func(h *host) { onTailnet(h, self, files) }, what: "10.0.0.5:/data/projects"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := nfsHost(t)
			tt.tailnet(h)
			h.commit(h.checkpoint(mountFromFiles(tt.network, tt.address)))
			h.mustReconcile()
			if got := mountedFrom(h); got != tt.what {
				t.Errorf("mounted from %q, want %q", got, tt.what)
			}
			if tt.problem != "" && !strings.Contains(problems(h), tt.problem) {
				t.Errorf("problems %q", problems(h))
			}
			if tt.what != "" {
				if unit := string(h.fake.Files["/etc/systemd/system/shared-projects.mount"]); !strings.Contains(unit, "What="+tt.what+"\n") {
					t.Errorf("unit:\n%s", unit)
				}
			}
		})
	}
}

// A mount from the tailnet follows the server's address, goes when the
// server leaves the tailnet, and stays as it is while tailscaled cannot
// be read.
func TestNFSTailnetMountChanges(t *testing.T) {
	self := node("dev-1", "100.64.0.1")
	h := nfsHost(t)
	onTailnet(h, self, node("files-01", "100.64.0.9"))
	h.commit(h.checkpoint(mountFromFiles(nil, "")))
	h.mustReconcile()

	h.fake.TailnetIs, h.fake.TailnetErr = system.Tailnet{}, errors.New("tailscale status exited with status 1 while tailscaled is running")
	h.fake.Ops = nil
	h.mustReconcile()
	if got := mountedFrom(h); got != "files-01.example.ts.net:/data/projects" || len(nfsOps(h.fake.Ops)) != 0 || !strings.Contains(problems(h), "stays mounted from files-01.example.ts.net") {
		t.Errorf("unreadable: %q, ops %q, problems %q", got, h.fake.Ops, problems(h))
	}

	h.fake.TailnetErr = nil
	onTailnet(h, self, node("files-01", "100.64.0.9"))
	h.fake.Resolvable = nil
	h.mustReconcile()
	if got := mountedFrom(h); got != "100.64.0.9:/data/projects" {
		t.Errorf("name no longer resolves: %q", got)
	}

	onTailnet(h, self)
	h.mustReconcile()
	if rec := h.store.State().InPlace.NFS; rec != nil && len(rec.Mounts) != 0 {
		t.Errorf("the server left the tailnet, and the mount stays: %+v", rec)
	}
	if _, ok := h.fake.Files["/etc/systemd/system/shared-projects.mount"]; ok {
		t.Error("the unit stays")
	}
}

// exportToLab has dev-1 export scratch at /data/scratch with the networks
// given, and puts dev-2 and dev-3 under tag lab, which mounts it, and
// gpu-3, protected, under tag gpu, which names it too.
func exportToLab(network []string) func(*outer.Payload, *verify.Snapshot) {
	return func(p *outer.Payload, s *verify.Snapshot) {
		mount := []signing.NFSMount{{From: "dev", Export: "scratch", Path: "/shared/scratch"}}
		d := *p.Tags[0].Delegated
		d.NFSExports = []signing.NFSExport{{Name: "scratch", Path: "/data/scratch", Network: network}}
		p.Tags[0].Delegated = &d
		p.Tags = append(p.Tags, outer.Tag{Name: "lab", Delegated: &outer.Delegated{NFSMounts: mount}})
		slices.SortFunc(p.Tags, func(a, b outer.Tag) int { return strings.Compare(a.Name, b.Name) })
		s.Hosts = append(s.Hosts,
			verify.Host{Name: "dev-2", HostKey: verifytest.HostKey("dev-2"), Tags: []string{"lab"}},
			verify.Host{Name: "dev-3", HostKey: verifytest.HostKey("dev-3"), Tags: []string{"lab"}})
		s.Tags = append(s.Tags, verify.Tag{Name: "lab", Kind: verify.Delegated})
		for i := range s.Tags {
			if s.Tags[i].Name == "gpu" {
				s.Tags[i].NFSMounts = []verify.NFSMount{{From: "dev", Export: "scratch", Path: "/shared/scratch"}}
			}
		}
		slices.SortFunc(s.Tags, func(a, b verify.Tag) int { return strings.Compare(a.Name, b.Name) })
	}
}

func exportLine(h *host) string {
	for line := range strings.SplitSeq(string(h.fake.Files[apply.NFSExportsFile]), "\n") {
		if strings.HasPrefix(line, "/data/scratch") {
			return line
		}
	}
	return ""
}

// C3, NFS exports and mounts: an export without network is open to the
// tailnet addresses of the machines of its own kind that mount it, each on
// its own and never the whole tailnet, as the server sees them at each
// reconcile. A machine it cannot see is reported and not given the
// export; a server off the tailnet serves it to no one; and while
// tailscaled cannot be read, the export stays as it is.
func TestNFSTailnetExport(t *testing.T) {
	self := node("dev-1", "100.64.0.1")
	dev2 := node("dev-2", "100.64.0.2", "fd7a:115c:a1e0::2")
	gpu3 := node("gpu-3", "100.64.0.3")
	h := nfsHost(t)
	onTailnet(h, self, dev2, gpu3)
	h.commit(h.checkpoint(exportToLab(nil)))
	h.mustReconcile()
	const opts = "(rw,sync,root_squash,no_subtree_check,sec=sys)"
	if got, want := exportLine(h), "/data/scratch 100.64.0.2/32"+opts+" fd7a:115c:a1e0::2/128"+opts; got != want {
		t.Errorf("exports %q, want %q", got, want)
	}
	if !strings.Contains(problems(h), "dev-3 mounts the export scratch and is not given it") {
		t.Errorf("problems %q", problems(h))
	}

	dev3 := node("dev-3", "100.64.0.4")
	onTailnet(h, self, dev2, dev3, gpu3)
	h.mustReconcile()
	if got := exportLine(h); !strings.Contains(got, "100.64.0.4/32") || strings.Contains(problems(h), "dev-3") {
		t.Errorf("dev-3 joined: %q, problems %q", got, problems(h))
	}

	h.fake.TailnetErr = errors.New("status 1")
	h.fake.Ops = nil
	h.mustReconcile()
	if len(nfsOps(h.fake.Ops)) != 0 || !strings.Contains(problems(h), "stays open to 100.64.0.2/32") {
		t.Errorf("unreadable: ops %q, problems %q", h.fake.Ops, problems(h))
	}

	h.fake.TailnetErr = nil
	onTailnet(h, self, dev3, gpu3)
	h.mustReconcile()
	if got := exportLine(h); strings.Contains(got, "100.64.0.2") || !strings.Contains(got, "100.64.0.4/32") {
		t.Errorf("dev-2 left: %q", got)
	}

	// With networks, the networks alone.
	h.commit(h.checkpoint(exportToLab([]string{"10.0.0.0/24"})))
	h.mustReconcile()
	if got := exportLine(h); got != "/data/scratch 10.0.0.0/24"+opts {
		t.Errorf("networks: %q", got)
	}

	// Off the tailnet, and with no network, it is served to no one.
	h.commit(h.checkpoint(exportToLab(nil)))
	h.fake.TailnetIs = system.Tailnet{}
	h.mustReconcile()
	if _, ok := h.fake.Files[apply.NFSExportsFile]; ok || !strings.Contains(problems(h), "this host is not on a tailnet") {
		t.Errorf("off the tailnet: %q, problems %q", h.fake.Files[apply.NFSExportsFile], problems(h))
	}
	if rec := h.store.State().InPlace.NFS; rec != nil && (rec.Server || rec.ExportsStatus != "") {
		t.Errorf("record %+v", rec)
	}
}
