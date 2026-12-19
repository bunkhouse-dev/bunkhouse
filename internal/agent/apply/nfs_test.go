package apply_test

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

var updateNFS = flag.Bool("update-nfs", false, "rewrite the NFS files under testdata/nfs")

// golden compares got with testdata/nfs/name.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", "nfs", name)
	if *updateNFS {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
	}
}

// nfsHost is a host whose packages install, with nfs-server.service among
// the units once the server is installed, and firewalld running.
func nfsHost(t *testing.T) *host {
	h := newHost(t)
	h.fake.Dirs = map[string]fs.FileMode{"/data/projects": 0o755, "/data/scratch": 0o755}
	h.fake.Installable = map[string]func(*fakesystem.Fake){
		"nfs-kernel-server": func(f *fakesystem.Fake) {
			f.Files["/usr/lib/systemd/system/nfs-server.service"] = []byte("[Unit]\n")
		},
		"nfs-common": func(*fakesystem.Fake) {},
	}
	h.fake.Firewall = &fakesystem.Firewall{DefaultZone: "public", Permanent: map[string][]string{}, Runtime: map[string][]string{}}
	return h
}

// dev sets what tag dev, dev-1's, says of NFS, and adds files-01, the one
// host of tag files, which exports projects.
func nfsPolicy(exports []signing.NFSExport, mounts []signing.NFSMount, filesAddress string) func(*outer.Payload, *verify.Snapshot) {
	return func(p *outer.Payload, s *verify.Snapshot) {
		d := *p.Tags[0].Delegated
		d.NFSExports, d.NFSMounts = exports, mounts
		p.Tags[0].Delegated = &d
		p.Tags = append(p.Tags, outer.Tag{Name: "files", Delegated: &outer.Delegated{
			NFSExports: []signing.NFSExport{{Name: "projects", Path: "/data/projects", Network: []string{"10.0.0.0/24"}, Address: filesAddress}},
		}})
		slices.SortFunc(p.Tags, func(a, b outer.Tag) int { return strings.Compare(a.Name, b.Name) })
		s.Hosts = append(s.Hosts, verify.Host{Name: "files-01", HostKey: verifytest.HostKey("files-01"), Tags: []string{"files"}})
		s.Tags = append(s.Tags, verify.Tag{Name: "files", Kind: verify.Delegated})
		slices.SortFunc(s.Tags, func(a, b verify.Tag) int { return strings.Compare(a.Name, b.Name) })
	}
}

// nfsOps are the changes of ops that are NFS's.
func nfsOps(ops []string) []string {
	var out []string
	for _, op := range ops {
		for _, prefix := range []string{"install ", "write /etc/", "unwrite /etc/", "daemon-reload", "systemctl ", "firewall-cmd ", "exportfs"} {
			if strings.HasPrefix(op, prefix) {
				out = append(out, op)
				break
			}
		}
	}
	return out
}

func hasOps(ops []string, want ...string) bool {
	i := 0
	for _, op := range ops {
		if i < len(want) && op == want[i] {
			i++
		}
	}
	return i == len(want)
}

// TestNFSExport: an export is served with the fixed options, the package,
// the server and the firewall that it needs; a change of network is a
// withdrawal and a grant; and the last export taken out of the policy
// takes everything the agent did with it, and nothing it did not.
func TestNFSExport(t *testing.T) {
	h := nfsHost(t)
	scratch := signing.NFSExport{Name: "scratch", Path: "/data/scratch", Network: []string{"10.0.0.0/24", "fd00:1::/64"}}
	h.commit(h.checkpoint(nfsPolicy([]signing.NFSExport{scratch}, nil, "")))
	h.mustReconcile()
	golden(t, "bunkhouse.exports", h.fake.Files[apply.NFSExportsFile])
	golden(t, "bunkhouse.conf", h.fake.Files[apply.NFSConfFile])
	if !hasOps(h.fake.Ops,
		"install nfs-kernel-server",
		"write "+apply.NFSConfFile,
		"write "+apply.NFSExportsFile,
		"systemctl enable nfs-server.service",
		"systemctl start nfs-server.service",
		"firewall-cmd --zone=public --add-service=nfs",
		"firewall-cmd --permanent --zone=public --add-service=nfs") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	rec := h.store.State().InPlace.NFS
	if rec == nil || !rec.Server || rec.FirewalldZone != "public" || rec.ExportsStatus != state.Done || len(rec.Problems) != 0 {
		t.Fatalf("record %+v", rec)
	}

	h.fake.Ops = nil
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("a second reconcile changes %q", h.fake.Ops)
	}

	// One network fewer: the file narrows in step 4, before any grant.
	h.fake.Ops = nil
	narrow := scratch
	narrow.Network = []string{"10.0.0.0/24"}
	h.commit(h.checkpoint(nfsPolicy([]signing.NFSExport{narrow}, nil, "")))
	h.mustReconcile()
	if !slices.Equal(h.fake.Ops, []string{"write " + apply.NFSExportsFile, "exportfs"}) {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if strings.Contains(string(h.fake.Files[apply.NFSExportsFile]), "fd00:1::/64") {
		t.Error("the network taken out is still exported")
	}

	// Gone from the policy: file, drop-in, server and firewall go; the
	// directory and its files stay.
	h.fake.Ops = nil
	h.commit(h.checkpoint(nfsPolicy(nil, nil, "")))
	h.mustReconcile()
	want := []string{
		"unwrite " + apply.NFSExportsFile, "exportfs",
		"systemctl stop nfs-server.service", "systemctl disable nfs-server.service",
		"firewall-cmd --zone=public --remove-service=nfs", "firewall-cmd --permanent --zone=public --remove-service=nfs",
		"unwrite " + apply.NFSConfFile,
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops %q\nwant %q", h.fake.Ops, want)
	}
	if rec := h.store.State().InPlace.NFS; rec != nil {
		t.Errorf("record %+v", rec)
	}
	if _, ok := h.fake.Dirs["/data/scratch"]; !ok {
		t.Error("the exported directory went")
	}
	if len(h.fake.Firewall.Runtime["public"])+len(h.fake.Firewall.Permanent["public"]) != 0 {
		t.Errorf("firewall %+v", h.fake.Firewall)
	}
}

// TestNFSExportNotOurs: a server the host already ran and a firewall
// already open are not the agent's, and stay as they were; without
// firewalld, and with exports of the host's own, the host says what the
// team must do.
func TestNFSExportNotOurs(t *testing.T) {
	h := nfsHost(t)
	h.fake.Packages = map[string]string{"nfs-kernel-server": "ii"}
	h.fake.Files["/usr/lib/systemd/system/nfs-server.service"] = []byte("[Unit]\n")
	h.fake.Files["/etc/exports"] = []byte("# local\n/srv/old 192.168.1.0/24(ro)\n")
	h.fake.Units = map[string]*fakesystem.Unit{"nfs-server.service": {Enabled: true, Active: true}}
	h.fake.Firewall = nil
	scratch := signing.NFSExport{Name: "scratch", Path: "/data/scratch", Network: []string{"10.0.0.0/24"}}
	h.commit(h.checkpoint(nfsPolicy([]signing.NFSExport{scratch}, nil, "")))
	h.mustReconcile()
	if slices.Contains(h.fake.Ops, "install nfs-kernel-server") || !slices.Contains(h.fake.Ops, "systemctl restart nfs-server.service") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if strings.Contains(string(h.fake.Files[apply.NFSConfFile]), "vers3") {
		t.Errorf("NFSv3 turned off under the host's own exports:\n%s", h.fake.Files[apply.NFSConfFile])
	}
	rec := h.store.State().InPlace.NFS
	if rec.Server || rec.FirewalldZone != "" {
		t.Errorf("record %+v", rec)
	}
	problems := strings.Join(rec.Problems, "\n")
	for _, want := range []string{"NFSv3 stays on", "firewalld is not running here", "TCP port 2049 in from 10.0.0.0/24"} {
		if !strings.Contains(problems, want) {
			t.Errorf("no %q in %q", want, problems)
		}
	}
	h.fake.Ops = nil
	h.commit(h.checkpoint(nfsPolicy(nil, nil, "")))
	h.mustReconcile()
	if slices.ContainsFunc(h.fake.Ops, func(op string) bool { return strings.Contains(op, "nfs-server") }) {
		t.Errorf("the host's own server was touched: %q", h.fake.Ops)
	}
	if rec := h.store.State().InPlace.NFS; rec != nil {
		t.Errorf("record %+v", rec)
	}
}

// startsOnInstall is nfs-kernel-server as Debian and Ubuntu ship it: its
// postinst enables and starts the server.
func startsOnInstall(f *fakesystem.Fake) {
	f.Files["/usr/lib/systemd/system/nfs-server.service"] = []byte("[Unit]\n")
	if f.Units == nil {
		f.Units = map[string]*fakesystem.Unit{}
	}
	f.Units["nfs-server.service"] = &fakesystem.Unit{Enabled: true, Active: true}
}

// TestNFSExportStartsOnInstall: a server the agent installs is its own,
// though the package started it, and goes with the last export, as one
// the agent started does. A server the host ran before is left alone
// (TestNFSExportNotOurs). After a failed install there is none to stop.
func TestNFSExportStartsOnInstall(t *testing.T) {
	scratch := []signing.NFSExport{{Name: "scratch", Path: "/data/scratch", Network: []string{"10.0.0.0/24"}}}
	h := nfsHost(t)
	h.fake.Installable["nfs-kernel-server"] = startsOnInstall
	h.commit(h.checkpoint(nfsPolicy(scratch, nil, "")))
	h.mustReconcile()
	if !slices.Contains(h.fake.Ops, "install nfs-kernel-server") || slices.Contains(h.fake.Ops, "systemctl start nfs-server.service") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if rec := h.store.State().InPlace.NFS; rec == nil || !rec.Server {
		t.Fatalf("record %+v", rec)
	}
	h.fake.Ops = nil
	h.commit(h.checkpoint(nfsPolicy(nil, nil, "")))
	h.mustReconcile()
	if !hasOps(h.fake.Ops, "systemctl stop nfs-server.service", "systemctl disable nfs-server.service") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if u := h.fake.Units["nfs-server.service"]; u.Enabled || u.Active {
		t.Errorf("server %+v", u)
	}
	if rec := h.store.State().InPlace.NFS; rec != nil {
		t.Errorf("record %+v", rec)
	}

	h = nfsHost(t)
	delete(h.fake.Installable, "nfs-kernel-server")
	h.commit(h.checkpoint(nfsPolicy(scratch, nil, "")))
	h.mustReconcile()
	if rec := h.store.State().InPlace.NFS; rec == nil || !strings.Contains(strings.Join(rec.Problems, "\n"), "installing it failed") {
		t.Fatalf("record %+v", rec)
	}
	h.fake.Ops = nil
	h.commit(h.checkpoint(nfsPolicy(nil, nil, "")))
	h.mustReconcile()
	if slices.ContainsFunc(h.fake.Ops, func(op string) bool { return strings.Contains(op, "nfs-server") }) {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if rec := h.store.State().InPlace.NFS; rec != nil {
		t.Errorf("record %+v", rec)
	}
}

// TestNFSExportMissingDirectory: a directory that is not there is not
// exported, and the host says so.
func TestNFSExportMissingDirectory(t *testing.T) {
	h := nfsHost(t)
	h.commit(h.checkpoint(nfsPolicy([]signing.NFSExport{{Name: "gone", Path: "/data/gone", Network: []string{"10.0.0.0/24"}}}, nil, "")))
	h.mustReconcile()
	if _, ok := h.fake.Files[apply.NFSExportsFile]; ok {
		t.Error("exported a directory that is not there")
	}
	rec := h.store.State().InPlace.NFS
	if rec == nil || len(rec.Problems) != 1 || !strings.Contains(rec.Problems[0], "/data/gone is not a directory") {
		t.Errorf("record %+v", rec)
	}
}

// TestNFSMount: a mount is a pair of units started by the automount, the
// address follows the policy, and a mount taken out of the policy goes
// with its units and never with the files on the share.
func TestNFSMount(t *testing.T) {
	h := nfsHost(t)
	mount := signing.NFSMount{From: "files", Export: "projects", Path: "/shared/projects"}
	h.commit(h.checkpoint(nfsPolicy(nil, []signing.NFSMount{mount}, "")))
	h.mustReconcile()
	unit := "/etc/systemd/system/shared-projects"
	golden(t, "shared-projects.mount", h.fake.Files[unit+".mount"])
	golden(t, "shared-projects.automount", h.fake.Files[unit+".automount"])
	want := []string{
		"install nfs-common",
		"write " + unit + ".automount", "write " + unit + ".mount",
		"daemon-reload",
		"systemctl enable shared-projects.automount", "systemctl restart shared-projects.automount",
	}
	if !slices.Equal(nfsOps(h.fake.Ops), want) {
		t.Errorf("ops %q\nwant %q", nfsOps(h.fake.Ops), want)
	}
	h.fake.Ops = nil
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("a second reconcile changes %q", h.fake.Ops)
	}

	// The server moves to an address: the old units go, then the new.
	h.fake.Ops = nil
	h.commit(h.checkpoint(nfsPolicy(nil, []signing.NFSMount{mount}, "fd00:1::5")))
	h.mustReconcile()
	if !hasOps(h.fake.Ops, "systemctl stop shared-projects.automount", "unwrite "+unit+".mount", "write "+unit+".mount", "systemctl restart shared-projects.automount") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if !strings.Contains(string(h.fake.Files[unit+".mount"]), "What=[fd00:1::5]:/data/projects\n") {
		t.Errorf("unit:\n%s", h.fake.Files[unit+".mount"])
	}

	// A server that does not answer is reported.
	h.fake.Unreachable = map[string]bool{"fd00:1::5": true}
	h.mustReconcile()
	if p := h.store.State().InPlace.NFS.Problems; len(p) != 1 || !strings.Contains(p[0], "does not answer") {
		t.Errorf("problems %q", p)
	}

	// Out of the policy.
	h.fake.Ops = nil
	h.commit(h.checkpoint(nfsPolicy(nil, nil, "")))
	h.mustReconcile()
	want = []string{
		"systemctl stop shared-projects.automount", "systemctl stop shared-projects.mount", "systemctl disable shared-projects.automount",
		"unwrite " + unit + ".automount", "unwrite " + unit + ".mount", "daemon-reload",
	}
	if !slices.Equal(h.fake.Ops, want) {
		t.Errorf("ops %q\nwant %q", h.fake.Ops, want)
	}
	if rec := h.store.State().InPlace.NFS; rec != nil {
		t.Errorf("record %+v", rec)
	}
}

// TestNFSMountHides: a mount that would hide files is not made.
func TestNFSMountHides(t *testing.T) {
	h := nfsHost(t)
	h.fake.Files["/shared/projects/notes.txt"] = []byte("mine\n")
	h.commit(h.checkpoint(nfsPolicy(nil, []signing.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}, "")))
	h.mustReconcile()
	if ops := nfsOps(h.fake.Ops); len(ops) != 0 {
		t.Errorf("ops %q", ops)
	}
	if p := h.store.State().InPlace.NFS.Problems; len(p) != 1 || !strings.Contains(p[0], "not empty") {
		t.Errorf("problems %q", p)
	}
}

// TestNFSWithdrawAll: a host taken off the host list withdraws every
// export and mount, as unenrolling does first.
func TestNFSWithdrawAll(t *testing.T) {
	h := nfsHost(t)
	policy := func(p *outer.Payload, s *verify.Snapshot) {
		nfsPolicy([]signing.NFSExport{{Name: "scratch", Path: "/data/scratch", Network: []string{"10.0.0.0/24"}}},
			[]signing.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}, "")(p, s)
	}
	h.commit(h.checkpoint(policy))
	h.mustReconcile()
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		policy(p, s)
		p.Serial++
		s.Hosts = s.Hosts[1:]
	}))
	h.mustReconcile()
	for p := range h.fake.Files {
		if strings.HasPrefix(p, "/etc/exports.d/") || strings.HasPrefix(p, "/etc/nfs.conf.d/") || strings.HasPrefix(p, "/etc/systemd/system/shared-") {
			t.Errorf("%s is left", p)
		}
	}
	if u := h.fake.Units["nfs-server.service"]; u == nil || u.Enabled || u.Active {
		t.Errorf("server %+v", u)
	}
	if rec := h.store.State().InPlace.NFS; rec != nil {
		t.Errorf("record %+v", rec)
	}
}

// TestNFSUnitName: names as systemd-escape --path writes them.
func TestNFSUnitName(t *testing.T) {
	for in, want := range map[string]string{
		"/shared/projects":    "shared-projects",
		"/mnt/team-a/data":    `mnt-team\x2da-data`,
		"/srv/.hidden/x_y.z":  `srv-.hidden-x_y.z`,
		"/data/A1":            "data-A1",
		"/scratch/a/b/c/d/ee": "scratch-a-b-c-d-ee",
	} {
		if got := apply.NFSUnitName(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// TestNFSCrash crashes the agent in place of each change of a reconcile
// that exports, mounts and then takes both away, restarts it from what is
// on disk, and checks that the host ends as it would have without the
// crash: no unit, file or firewall opening left behind, and none missing.
// It does so with a server package that leaves the server stopped and with
// one that starts it.
func TestNFSCrash(t *testing.T) {
	t.Run("stopped", func(t *testing.T) { nfsCrash(t, nil) })
	t.Run("starts on install", func(t *testing.T) { nfsCrash(t, startsOnInstall) })
}

func nfsCrash(t *testing.T, install func(*fakesystem.Fake)) {
	both := nfsPolicy([]signing.NFSExport{{Name: "scratch", Path: "/data/scratch", Network: []string{"10.0.0.0/24"}}},
		[]signing.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}, "")
	steps := []func(*outer.Payload, *verify.Snapshot){both, nfsPolicy(nil, nil, "")}
	type end struct {
		files    map[string]string
		units    map[string]fakesystem.Unit
		firewall string
	}
	endOf := func(h *host) end {
		e := end{files: map[string]string{}, units: map[string]fakesystem.Unit{}}
		for p, b := range h.fake.Files {
			if strings.HasPrefix(p, "/etc/exports.d/") || strings.HasPrefix(p, "/etc/nfs.conf.d/") || strings.HasPrefix(p, "/etc/systemd/system/") {
				e.files[p] = string(b)
			}
		}
		for n, u := range h.fake.Units {
			e.units[n] = fakesystem.Unit{Enabled: u.Enabled, Active: u.Active}
		}
		e.firewall = strings.Join(h.fake.Firewall.Runtime["public"], ",") + "/" + strings.Join(h.fake.Firewall.Permanent["public"], ",")
		return e
	}
	for i, step := range steps {
		prepare := func() *host {
			h := nfsHost(t)
			if install != nil {
				h.fake.Installable["nfs-kernel-server"] = install
			}
			for _, s := range steps[:i] {
				h.commit(h.checkpoint(s))
				h.mustReconcile()
			}
			h.commit(h.checkpoint(step))
			return h
		}
		clean := prepare()
		before := clean.fake.Changes()
		clean.mustReconcile()
		want := endOf(clean)
		n := clean.fake.Changes() - before
		for k := 1; k <= n; k++ {
			h := prepare()
			h.fake.CrashAt = h.fake.Changes() + k
			func() {
				defer func() {
					if r := recover(); r != nil {
						if _, ok := r.(fakesystem.Crash); !ok {
							panic(r)
						}
					}
				}()
				h.reconcile()
			}()
			h.fake.CrashAt = 0
			h.reopen()
			h.mustReconcile()
			if got := endOf(h); !reflect.DeepEqual(got, want) {
				t.Errorf("step %d, crash at %d:\n%+v\nwant\n%+v", i, k, got, want)
			}
		}
	}
}
