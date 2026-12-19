package derive_test

import (
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/signing"
)

const nfsExport = "nfs_exports:\n  - name: projects\n    path: /srv/projects\n    network: [\"fd00:1::/64\", \"10.0.0.0/24\"]\n  - name: home\n    path: /srv/home\n    network: [\"10.0.0.0/24\"]\n    address: files-01.internal\n"

const nfsMount = "nfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /shared/projects\n"

var (
	wantExports = []signing.NFSExport{
		{Name: "home", Path: "/srv/home", Network: []string{"10.0.0.0/24"}, Address: "files-01.internal"},
		{Name: "projects", Path: "/srv/projects", Network: []string{"10.0.0.0/24", "fd00:1::/64"}},
	}
	wantMounts = []signing.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}
)

// On a protected tag the NFS entries are signed: they are in the snapshot,
// sorted, and the outer payload has none.
func TestNFSProtectedSigned(t *testing.T) {
	m := example(t)
	m.WriteString("machines/files.yaml", "schema: 1\nlogin: [group:engineering]\n"+nfsExport)
	m.WriteString("machines/gpu.yaml", "schema: 1\nlogin: [group:engineering]\n"+nfsMount)
	p := loaded(t, m)
	s := outerSnapshot(t, p)
	files, gpu := s.Tags[1], s.Tags[2]
	if !reflect.DeepEqual(files.NFSExports, wantExports) || !reflect.DeepEqual(gpu.NFSMounts, wantMounts) {
		t.Errorf("files %+v, gpu %+v", files.NFSExports, gpu.NFSMounts)
	}
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"nfs_mounts":[{"export":"projects","from":"files","path":"/shared/projects"}]`) {
		t.Errorf("the snapshot: %s", payload)
	}
	// A change to an export is a change of signed content.
	before, _ := signing.ParseSnapshot(payload)
	edit(t, m, "machines/files.yaml", "fd00:1::/64\", \"10.0.0.0/24", "fd00:1::/64\", \"10.0.1.0/24")
	after, err := derive.Snapshot(loaded(t, m), before.AdminsHead, nil)
	if err != nil {
		t.Fatal(err)
	}
	if derive.SameContent(before, after) {
		t.Error("a changed network of a protected export is the same signed content")
	}
	o, err := derive.Outer(p, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range o.Tags {
		if tag.Name != "dev" && tag.Delegated != nil {
			t.Errorf("protected tag %s has a delegated part: %+v", tag.Name, tag.Delegated)
		}
	}
}

// On a delegated tag they are not signed: the outer payload carries them,
// and the snapshot's entry is its name and kind, whatever they say.
func TestNFSDelegatedUnsigned(t *testing.T) {
	m := example(t)
	m.WriteString("machines/files.yaml", "schema: 1\nkind: delegated\nlogin: [group:engineering]\n"+nfsExport)
	edit(t, m, "machines/dev.yaml", "sudo: [user:tim]\n", "sudo: [user:tim]\n"+nfsMount)
	p := loaded(t, m)
	s := outerSnapshot(t, p)
	for _, tag := range s.Tags {
		if len(tag.NFSExports)+len(tag.NFSMounts) > 0 {
			t.Errorf("the snapshot signs the delegated tag %s's NFS entries", tag.Name)
		}
	}
	before, _ := s.Payload()
	edit(t, m, "machines/files.yaml", "fd00:1::/64\", \"10.0.0.0/24", "fd00:1::/64\", \"10.0.1.0/24")
	after, err := derive.Snapshot(loaded(t, m), s.AdminsHead, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := signing.ParseSnapshot(before)
	if !derive.SameContent(parsed, after) {
		t.Error("a changed network of a delegated export changes the signed content")
	}

	got, err := derive.Outer(p, s)
	if err != nil {
		t.Fatal(err)
	}
	dev, files := got.Tags[0], got.Tags[1]
	if !reflect.DeepEqual(files.Delegated.NFSExports, wantExports) || !reflect.DeepEqual(dev.Delegated.NFSMounts, wantMounts) {
		t.Errorf("files %+v, dev %+v", files.Delegated, dev.Delegated)
	}
	// It builds, and reads back the same.
	got.Serial, got.IssuedAt, got.SourceID, got.AdminsHead = 1, 1797500100, "a1381420c5e7", outerHead
	got.Privileged = signing.Envelope{Payload: []byte(`{}`)}
	b, err := outer.Build(got)
	if err != nil {
		t.Fatal(err)
	}
	back, err := outer.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Tags[1].Delegated.NFSExports, wantExports) || !reflect.DeepEqual(back.Tags[0].Delegated.NFSMounts, wantMounts) {
		t.Errorf("read back: %+v %+v", back.Tags[1].Delegated, back.Tags[0].Delegated)
	}
}
