package signing_test

import (
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// export is one entry of nfs_exports, with the members given after name,
// path and network.
func export(name, path string, networks []string, more ...signing.Member) signing.Object {
	nets := signing.Array{}
	for _, n := range networks {
		nets = append(nets, S(n))
	}
	return append(signing.Object{{Name: "name", Value: S(name)}, {Name: "network", Value: nets}, {Name: "path", Value: S(path)}}, more...)
}

// mount is one entry of nfs_mounts.
func mount(from, name, path string) signing.Object {
	return signing.Object{{Name: "export", Value: S(name)}, {Name: "from", Value: S(from)}, {Name: "path", Value: S(path)}}
}

func TestSnapshotNFS(t *testing.T) {
	lan := []string{"10.0.0.0/24"}
	exports := func(tag int, entries ...signing.Value) func(o signing.Object) signing.Value {
		return func(o signing.Object) signing.Value {
			return set(o, signing.Array(entries), "tags", tag, "nfs_exports")
		}
	}
	both := func(e, m signing.Array) func(o signing.Object) signing.Value {
		return func(o signing.Object) signing.Value {
			return set(set(o, e, "tags", 1, "nfs_exports"), m, "tags", 1, "nfs_mounts")
		}
	}
	gpuExport := signing.Array{export("projects", "/srv/projects", lan)}
	runSnapCases(t, []snapCase{
		{"an export", exports(1, export("projects", "/srv/projects", lan)), nil, ""},
		{"an export with an address and two networks", exports(1, export("projects", "/srv/projects", []string{"10.0.0.0/24", "fd00:1::/64"},
			signing.Member{Name: "address", Value: S("files-01.internal")})), nil, ""},
		{"networks out of order", exports(1, export("projects", "/srv/projects", []string{"fd00:1::/64", "10.0.0.0/24"})), signing.ErrSnapshotTags, "sorted"},
		{"a homes export", exports(1, export("home", "/srv/home", lan, signing.Member{Name: "homes", Value: signing.Bool(true)})), nil, ""},
		{"homes false", exports(1, export("home", "/srv/home", lan, signing.Member{Name: "homes", Value: signing.Bool(false)})), signing.ErrSnapshotTags, "left out for an export that holds no homes"},
		{"an empty network", exports(1, export("projects", "/srv/projects", nil)), signing.ErrSnapshotTags, "1 to 16"},
		{"no network: the tailnet addresses of its mounts", exports(1, signing.Object{{Name: "name", Value: S("projects")}, {Name: "path", Value: S("/srv/projects")}}), nil, ""},
		{"every address", exports(1, export("projects", "/srv/projects", []string{"0.0.0.0/0"})), signing.ErrSnapshotTags, "every address"},
		{"a wildcard", exports(1, export("projects", "/srv/projects", []string{"*"})), signing.ErrSnapshotTags, "wildcard"},
		{"an export under /home", exports(1, export("projects", "/home/x", lan)), signing.ErrSnapshotTags, "/data, /srv"},
		{"exports inside each other", exports(1, export("a", "/srv/p", lan), export("b", "/srv/p/q", lan)), signing.ErrSnapshotTags, "inside"},
		{"exports out of order", exports(1, export("b", "/srv/b", lan), export("a", "/srv/a", lan)), signing.ErrSnapshotTags, "sorted by name"},
		{"an empty list", exports(1), signing.ErrSnapshotTags, "left out"},
		// "A delegated tag carries nothing but its name and kind."
		{"on a delegated tag", exports(0, export("projects", "/srv/projects", lan)), signing.ErrMembers, "nfs_exports"},
		{"on an admin-only tag", exports(2, export("projects", "/srv/projects", lan)), signing.ErrSnapshotTags, "admin_only"},
		{"a mount of an export", both(gpuExport, signing.Array{mount("gpu", "projects", "/shared/projects")}), nil, ""},
		{"a mount of an export that is not there", both(gpuExport, signing.Array{mount("gpu", "scratch", "/shared/projects")}), signing.ErrSnapshotTags, "no such export"},
		{"a mount from a tag that is not there", both(gpuExport, signing.Array{mount("files", "projects", "/shared/projects")}), signing.ErrSnapshotTags, "not in tags"},
		// "Kinds never mix."
		{"a mount from a delegated tag", both(gpuExport, signing.Array{mount("dev", "projects", "/shared/projects")}), signing.ErrSnapshotTags, "never crosses kinds"},
		{"one export mounted twice", both(gpuExport, signing.Array{mount("gpu", "projects", "/shared/a"), mount("gpu", "projects", "/shared/b")}), signing.ErrSnapshotTags, "mounts already"},
		{"a member C2 does not give", exports(1, export("projects", "/srv/projects", lan, signing.Member{Name: "options", Value: S("no_root_squash")})), signing.ErrMembers, "options"},
	})
}

// A snapshot with NFS entries is written and read back the same.
func TestSnapshotNFSRoundTrip(t *testing.T) {
	s, err := signing.ParseSnapshot(readSnapshotFile(t, "example.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.Tags[1].NFSExports = []signing.NFSExport{{Name: "projects", Path: "/srv/projects", Network: []string{"10.0.0.0/24", "fd00:1::/64"}, Address: "files-01.internal"}}
	s.Tags[1].NFSMounts = []signing.NFSMount{{From: "gpu", Export: "projects", Path: "/shared/projects"}}
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	back, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Tags[1].NFSExports, s.Tags[1].NFSExports) || !reflect.DeepEqual(back.Tags[1].NFSMounts, s.Tags[1].NFSMounts) {
		t.Errorf("got %+v %+v", back.Tags[1].NFSExports, back.Tags[1].NFSMounts)
	}
	if !strings.Contains(string(payload), `"nfs_exports":[{"address":"files-01.internal","name":"projects","network":["10.0.0.0/24","fd00:1::/64"],"path":"/srv/projects"}],"nfs_mounts":[{"export":"projects","from":"gpu","path":"/shared/projects"}]`) {
		t.Errorf("the payload: %s", payload)
	}
	// A delegated tag that carries them is refused rather than losing them.
	s.Tags[0].NFSExports = s.Tags[1].NFSExports
	if payload, err := s.Payload(); err == nil {
		t.Errorf("a delegated tag with exports was written: %s", payload)
	}
}
