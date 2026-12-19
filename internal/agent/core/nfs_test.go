package core_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// withNFS adds files-01, the one host of tag files, of kind, which exports
// projects; gives tag gpu (protected) and tag dev (delegated) the mounts
// given; and lets change change the rest.
func withNFS(in core.Input, kind verify.Kind, mounts []verify.NFSMount, change func(*outer.Payload, *verify.Snapshot)) core.Input {
	s := *in.Checkpoint.Snapshot
	s.Hosts = append(slices.Clone(s.Hosts), verify.Host{Name: "files-01", HostKey: verifytest.HostKey("files-01"), Tags: []string{"files"}})
	s.Tags = slices.Clone(s.Tags)
	p := *in.Checkpoint.Payload
	p.Tags = slices.Clone(p.Tags)
	export := verify.NFSExport{Name: "projects", Path: "/data/projects", Network: []string{"10.0.0.0/24"}}
	files := verify.Tag{Name: "files", Kind: kind}
	if kind == verify.Protected {
		files.NFSExports = []verify.NFSExport{export}
	} else {
		p.Tags = append(p.Tags, outer.Tag{Name: "files", Delegated: &outer.Delegated{NFSExports: []signing.NFSExport{{Name: export.Name, Path: export.Path, Network: export.Network}}}})
	}
	s.Tags = append(s.Tags, files)
	for i := range s.Tags {
		if s.Tags[i].Name == "gpu" {
			s.Tags[i].NFSMounts = mounts
		}
	}
	for i := range p.Tags {
		if p.Tags[i].Name == "dev" {
			d := *p.Tags[i].Delegated
			d.NFSMounts = verifyToSigning(mounts)
			p.Tags[i].Delegated = &d
		}
	}
	if change != nil {
		change(&p, &s)
	}
	slices.SortFunc(s.Tags, func(a, b verify.Tag) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(p.Tags, func(a, b outer.Tag) int { return strings.Compare(a.Name, b.Name) })
	cp := *in.Checkpoint
	cp.Snapshot, cp.Payload = &s, &p
	in.Checkpoint = &cp
	return in
}

func verifyToSigning(list []verify.NFSMount) []signing.NFSMount {
	var out []signing.NFSMount
	for _, m := range list {
		out = append(out, signing.NFSMount{From: m.From, Export: m.Export, Path: m.Path})
	}
	return out
}

var projects = []verify.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}

func hasNFSProblem(p core.Plan, parts ...string) bool {
	return slices.ContainsFunc(p.NFS.Problems, func(s string) bool {
		for _, part := range parts {
			if !strings.Contains(s, part) {
				return false
			}
		}
		return true
	})
}

// C3, NFS exports and mounts: a host mounts an export of its own kind from
// the one host of the export's tag, by name or by address.
func TestNFSMountsOfKind(t *testing.T) {
	want := []core.NFSMountPlan{{Export: "projects", Server: "files-01", Remote: "/data/projects", Path: "/shared/projects", Network: []string{"10.0.0.0/24"}, Tailnet: true}}
	same := func(a, b core.NFSMountPlan) bool { return a.Same(b) }
	if p := core.Resolve(withNFS(gpu(t), verify.Protected, projects, nil)); !slices.EqualFunc(p.NFS.Mounts, want, same) || len(p.NFS.Problems) != 0 {
		t.Errorf("protected: %+v", p.NFS)
	}
	if p := core.Resolve(withNFS(input(t), verify.Delegated, projects, nil)); !slices.EqualFunc(p.NFS.Mounts, want, same) || len(p.NFS.Problems) != 0 {
		t.Errorf("delegated: %+v", p.NFS)
	}
	addressed := withNFS(gpu(t), verify.Protected, projects, func(_ *outer.Payload, s *verify.Snapshot) {
		s.Tags[len(s.Tags)-1].NFSExports[0].Address = "10.0.0.5"
	})
	if p := core.Resolve(addressed); len(p.NFS.Mounts) != 1 || p.NFS.Mounts[0].What() != "10.0.0.5:/data/projects" || p.NFS.Mounts[0].Tailnet {
		t.Errorf("address: %+v", p.NFS)
	}
}

// noNetwork takes the network off the export of tag files.
func noNetwork(p *outer.Payload, s *verify.Snapshot) {
	for i := range s.Tags {
		for j := range s.Tags[i].NFSExports {
			s.Tags[i].NFSExports[j].Network = nil
		}
	}
	for i := range p.Tags {
		if d := p.Tags[i].Delegated; d != nil && len(d.NFSExports) > 0 {
			c := *d
			c.NFSExports = slices.Clone(c.NFSExports)
			c.NFSExports[0].Network = nil
			p.Tags[i].Delegated = &c
		}
	}
}

// An export without network is open to the hosts of its own kind that
// mount it, which the server's agent looks up on the tailnet: gpu-3 on a
// protected export, dev-1 on a delegated one, never a host of the other
// kind, though tags of both kinds name it here.
func TestNFSExportClients(t *testing.T) {
	for _, tt := range []struct {
		kind verify.Kind
		in   core.Input
		want string
	}{
		{verify.Protected, gpu(t), "gpu-3"},
		{verify.Delegated, input(t), "dev-1"},
	} {
		in := withNFS(tt.in, tt.kind, projects, noNetwork)
		in.HostKey = verifytest.HostKey("files-01")
		p := core.Resolve(in)
		if len(p.NFS.Exports) != 1 || !slices.Equal(p.NFS.Exports[0].Clients, []string{tt.want}) || len(p.NFS.Exports[0].Network) != 0 {
			t.Errorf("%s: %+v", tt.kind, p.NFS)
		}
	}
	p := core.Resolve(withNFS(gpu(t), verify.Protected, projects, noNetwork))
	if len(p.NFS.Mounts) != 1 || !p.NFS.Mounts[0].Tailnet || len(p.NFS.Mounts[0].Network) != 0 {
		t.Errorf("mount: %+v", p.NFS)
	}
}

// An export of the other kind is never mounted, either way round: root on
// a delegated host could be anyone on a protected host's share.
func TestNFSNeverCrossesKinds(t *testing.T) {
	if p := core.Resolve(withNFS(gpu(t), verify.Delegated, projects, nil)); len(p.NFS.Mounts) != 0 || !hasNFSProblem(p, "not mounted at /shared/projects", "never crosses kinds") {
		t.Errorf("protected host, delegated export: %+v", p.NFS)
	}
	if p := core.Resolve(withNFS(input(t), verify.Protected, projects, nil)); len(p.NFS.Mounts) != 0 || !hasNFSProblem(p, "never crosses kinds") {
		t.Errorf("delegated host, protected export: %+v", p.NFS)
	}
}

// An export tag on two hosts is served by neither and mounted from
// neither; a host never mounts its own export; an admin-only host has
// none.
func TestNFSRefusedAtRuntime(t *testing.T) {
	two := withNFS(gpu(t), verify.Protected, projects, func(_ *outer.Payload, s *verify.Snapshot) {
		s.Hosts = append(s.Hosts, verify.Host{Name: "files-02", HostKey: verifytest.HostKey("files-02"), Tags: []string{"files"}})
	})
	if p := core.Resolve(two); len(p.NFS.Mounts) != 0 || !hasNFSProblem(p, "2 hosts carry tag files") {
		t.Errorf("two servers: %+v", p.NFS)
	}
	own := withNFS(gpu(t), verify.Protected, projects, func(_ *outer.Payload, s *verify.Snapshot) {
		s.Hosts[1].Tags = []string{"files", "gpu"}
		s.Hosts = s.Hosts[:len(s.Hosts)-1]
	})
	p := core.Resolve(own)
	if len(p.NFS.Mounts) != 0 || !hasNFSProblem(p, "this host serves it") || len(p.NFS.Exports) != 1 {
		t.Errorf("own export: %+v", p.NFS)
	}
	inf := withNFS(gpu(t), verify.Protected, nil, func(_ *outer.Payload, s *verify.Snapshot) {
		for i := range s.Tags {
			if s.Tags[i].Name == "inference" {
				s.Tags[i].NFSMounts = projects
			}
		}
	})
	inf.HostKey = verifytest.HostKey("inf-1")
	if p := core.Resolve(inf); len(p.NFS.Mounts) != 0 || !hasNFSProblem(p, "admin-only") {
		t.Errorf("admin-only: %+v", p.NFS)
	}
}

// Take-away mode keeps what is in place as it is, and adds nothing.
func TestNFSTakeAway(t *testing.T) {
	in := withNFS(gpu(t), verify.Protected, append(slices.Clone(projects), verify.NFSMount{From: "files", Export: "projects", Path: "/shared/new"}), nil)
	in.Wall = issued + verifytest.TTLLogin + 1
	in.InPlace.NFS = &state.NFSRecord{Mounts: map[string]state.NFSMountRecord{
		"/shared/projects": {Unit: "shared-projects", What: "files-01:/data/projects", Status: state.Done},
	}}
	p := core.Resolve(in)
	if !p.TakeAway || len(p.NFS.Mounts) != 1 || p.NFS.Mounts[0].Path != "/shared/projects" || !hasNFSProblem(p, "take-away mode") {
		t.Errorf("take-away: %v %+v", p.TakeAway, p.NFS)
	}
	in.InPlace.NFS = nil
	if p := core.Resolve(in); len(p.NFS.Mounts) != 0 {
		t.Errorf("take-away added %+v", p.NFS.Mounts)
	}

	// From the tailnet, what is in place keeps the address it has.
	in = withNFS(gpu(t), verify.Protected, projects, noNetwork)
	in.Wall = issued + verifytest.TTLLogin + 1
	in.InPlace.NFS = &state.NFSRecord{Mounts: map[string]state.NFSMountRecord{
		"/shared/projects": {Unit: "shared-projects", What: "files-01.example.ts.net:/data/projects", Status: state.Done},
	}}
	if p := core.Resolve(in); len(p.NFS.Mounts) != 1 || !p.NFS.Mounts[0].Resolved || p.NFS.Mounts[0].Server != "files-01.example.ts.net" {
		t.Errorf("take-away, tailnet mount: %+v", p.NFS)
	}
	in.HostKey = verifytest.HostKey("files-01")
	in.InPlace.NFS = &state.NFSRecord{ExportsStatus: state.Done, Exports: []state.NFSExportRecord{{Name: "projects", Path: "/data/projects", Network: []string{"100.64.0.7/32"}}}}
	if p := core.Resolve(in); len(p.NFS.Exports) != 1 || !p.NFS.Exports[0].Resolved || !slices.Equal(p.NFS.Exports[0].Network, []string{"100.64.0.7/32"}) {
		t.Errorf("take-away, tailnet export: %+v", p.NFS)
	}
}
