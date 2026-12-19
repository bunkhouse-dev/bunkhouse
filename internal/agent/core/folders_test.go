package core_test

import (
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// withFolders gives the snapshot's tag gpu the folders given.
func withFolders(in core.Input, list ...verify.SharedFolder) core.Input {
	s := *in.Checkpoint.Snapshot
	s.Tags = slices.Clone(s.Tags)
	s.Tags[1].SharedFolders = list
	cp := *in.Checkpoint
	cp.Snapshot = &s
	in.Checkpoint = &cp
	return in
}

// C3, Shared folders, on a protected host: the folders are the snapshot's,
// each with the GID the snapshot signed when the bundle and the host agree
// on it.
func TestFoldersProtected(t *testing.T) {
	in := withFolders(gpu(t),
		verify.SharedFolder{Path: "/data/ml-research", Group: "ml-research", GID: 40107, NeedsMount: "/data", ReadOnlyFor: "ml-readers", ReadOnlyGID: 40112},
		// The bundle gives ml-research 40107: the snapshot is not followed
		// past it, nor the bundle past the snapshot.
		verify.SharedFolder{Path: "/data/wrong-gid", Group: "ml-research", GID: 40199},
		// tim, the one member of oncall, does not log in on gpu.
		verify.SharedFolder{Path: "/srv/oncall", Group: "oncall", GID: 40110},
		// A read-only group that is not served here is left out.
		verify.SharedFolder{Path: "/srv/research", Group: "ml-research", GID: 40107, ReadOnlyFor: "oncall", ReadOnlyGID: 40110},
	)
	p := core.Resolve(in)
	want := []core.FolderPlan{
		{Path: "/data/ml-research", Group: "ml-research", GID: 40107, NeedsMount: "/data", ReadOnlyFor: "ml-readers", ReadGID: 40112},
		{Path: "/srv/research", Group: "ml-research", GID: 40107},
	}
	if !slices.Equal(p.Folders, want) {
		t.Errorf("folders %+v", p.Folders)
	}
	if !hasReport(p, "/data/wrong-gid is not kept", "GID 40199", "gives it 40107") {
		t.Errorf("no report of the GID: %q", p.Reports)
	}
	if !hasReport(p, "/srv/oncall is not kept", "oncall is not served") {
		t.Errorf("no report of the group: %q", p.Reports)
	}

	// Take-away mode keeps no folder: it changes nothing on disk.
	stale := withFolders(gpu(t), verify.SharedFolder{Path: "/srv/research", Group: "ml-research", GID: 40107})
	stale.Wall = issued + verifytest.TTLLogin + 1
	if p := core.Resolve(stale); !p.TakeAway || len(p.Folders) != 0 || !hasReport(p, "take-away mode", "shared folders") {
		t.Errorf("take-away: %v %+v %q", p.TakeAway, p.Folders, p.Reports)
	}
}

// On a delegated host the folders are the outer payload's, with the GIDs of
// its groups. Two tags that name one path differently, or one path inside
// another, keep neither.
func TestFoldersDelegated(t *testing.T) {
	in := input(t)
	payload := *in.Checkpoint.Payload
	payload.Tags = slices.Clone(payload.Tags)
	dev := payload.Tags[0]
	dev.Delegated = &outer.Delegated{Sudo: dev.Delegated.Sudo, Addons: dev.Delegated.Addons, SharedFolders: []signing.SharedFolder{
		{Path: "/srv/eng", Group: "engineering", ReadOnlyFor: "oncall"},
		{Path: "/srv/both", Group: "engineering"},
		{Path: "/srv/twice", Group: "engineering"},
		{Path: "/srv/outer", Group: "engineering"},
	}}
	payload.Tags[0] = dev
	payload.Tags = append(payload.Tags, outer.Tag{Name: "web", Delegated: &outer.Delegated{SharedFolders: []signing.SharedFolder{
		{Path: "/srv/both", Group: "ml-research"},
		{Path: "/srv/outer/inner", Group: "engineering"},
		{Path: "/srv/twice", Group: "engineering"},
	}}})
	snap := *in.Checkpoint.Snapshot
	snap.Tags = append(slices.Clone(snap.Tags), verify.Tag{Name: "web", Kind: verify.Delegated})
	snap.Hosts = slices.Clone(snap.Hosts)
	snap.Hosts[0].Tags = []string{"dev", "web"}
	cp := *in.Checkpoint
	cp.Payload, cp.Snapshot = &payload, &snap
	in.Checkpoint = &cp

	p := core.Resolve(in)
	want := []core.FolderPlan{
		{Path: "/srv/eng", Group: "engineering", GID: 40111, ReadOnlyFor: "oncall", ReadGID: 40110},
		{Path: "/srv/twice", Group: "engineering", GID: 40111},
	}
	if !slices.Equal(p.Folders, want) {
		t.Errorf("folders %+v", p.Folders)
	}
	if !hasReport(p, "/srv/both is not kept", "dev and web name it differently") {
		t.Errorf("no report of the clash: %q", p.Reports)
	}
	if !hasReport(p, "/srv/outer is not kept", "/srv/outer/inner") || !hasReport(p, "/srv/outer/inner is not kept") {
		t.Errorf("no report of the nesting: %q", p.Reports)
	}
}
