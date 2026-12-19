package apply_test

import (
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// mountHomes has dev-1 mount home, the homes export of files-01, at
// /shared/home.
func mountHomes(p *outer.Payload, s *verify.Snapshot) {
	nfsPolicy(nil, []signing.NFSMount{{From: "files", Export: "home", Path: "/shared/home"}}, "")(p, s)
	for i := range p.Tags {
		if p.Tags[i].Name == "files" {
			p.Tags[i].Delegated.NFSExports = []signing.NFSExport{{Name: "home", Path: "/srv/home", Network: []string{"10.0.0.0/24"}, Homes: true}}
		}
	}
}

func viewOf(t *testing.T, h *host, name string) accountview.View {
	t.Helper()
	var v accountview.View
	if err := json.Unmarshal(h.fake.Files[path.Join(accountview.Dir, name+".json")], &v); err != nil {
		t.Fatalf("the view of %s: %v", name, err)
	}
	return v
}

// C3, Shared homes, on a host that mounts a homes export: each normal
// account's home is in the mount, and the host makes none of them; the
// mount gives up rather than hold a login; SELinux lets a login use it;
// Podman keeps its storage on the host's own disk. Taken out of the
// policy, the homes are back on the host's own disk and the boolean is as
// it was.
func TestNFSHomesClient(t *testing.T) {
	h := nfsHost(t)
	h.fake.SEBools = map[string]bool{apply.HomesSEBool: false, "nfs_export_all_rw": true}
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	for name, a := range h.table() {
		if a.Home != "/shared/home/"+name {
			t.Errorf("%s's home is %s", name, a.Home)
		}
	}
	for home := range h.fake.Homes {
		if strings.HasPrefix(home, "/shared/home/") {
			t.Errorf("the client made the home %s", home)
		}
	}
	unit := string(h.fake.Files["/etc/systemd/system/shared-home.mount"])
	if !strings.Contains(unit, "Options="+apply.NFSHomesMountOptions+"\n") || !strings.Contains(unit, "TimeoutSec=10\n") || !strings.Contains(apply.NFSHomesMountOptions, "soft") {
		t.Errorf("unit:\n%s", unit)
	}
	if rec := h.store.State().InPlace.NFS; !h.fake.SEBools[apply.HomesSEBool] || rec == nil || !rec.HomesSEBool {
		t.Errorf("SELinux: %v, record %+v", h.fake.SEBools, rec)
	}
	if !slices.Equal(slices.Sorted(maps.Keys(h.fake.ContainerDirs)), []string{"priya", "sarah", "tim"}) || h.fake.ContainerDirs["sarah"] != 10042 {
		t.Errorf("Podman directories %v", h.fake.ContainerDirs)
	}
	if v := viewOf(t, h, "sarah"); v.ContainerStorage != accountview.ContainerDir+"/sarah" || v.HomesMount == nil || *v.HomesMount != (accountview.HomesMount{Path: "/shared/home", Server: "files-01"}) {
		t.Errorf("view %+v", v)
	}

	h.fake.Ops = nil
	h.mustReconcile()
	if ops := nfsOps(h.fake.Ops); len(ops) != 0 {
		t.Errorf("a second reconcile changes %q", ops)
	}

	// Taken out: home on the host's own disk again, made there; the
	// boolean off, as the agent found it.
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		nfsPolicy(nil, nil, "")(p, s)
		p.Serial++
	}))
	h.mustReconcile()
	if a := h.table()["sarah"]; a.Home != "/home/sarah" {
		t.Errorf("sarah's home is %s", a.Home)
	}
	if _, ok := h.fake.Homes["/home/sarah"]; !ok {
		t.Error("no home on the host's own disk")
	}
	if h.fake.SEBools[apply.HomesSEBool] || h.store.State().InPlace.NFS != nil {
		t.Errorf("SELinux %v, record %+v", h.fake.SEBools, h.store.State().InPlace.NFS)
	}
	if v := viewOf(t, h, "sarah"); v.ContainerStorage != "" || v.HomesMount != nil {
		t.Errorf("view %+v", v)
	}
}

// A boolean that was on already is the host's: the agent leaves it on,
// and unenrolling leaves it as it was.
func TestNFSHomesSEBoolNotOurs(t *testing.T) {
	h := nfsHost(t)
	h.fake.SEBools = map[string]bool{apply.HomesSEBool: true}
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	if rec := h.store.State().InPlace.NFS; rec == nil || rec.HomesSEBool {
		t.Errorf("record %+v", rec)
	}
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		mountHomes(p, s)
		p.Serial++
		s.Hosts = s.Hosts[1:]
	}))
	h.mustReconcile()
	if !h.fake.SEBools[apply.HomesSEBool] {
		t.Error("the agent turned off a boolean it did not turn on")
	}
}

// Unenrolling a client (the host taken out of the policy) turns the
// boolean off and removes the homes mount.
func TestNFSHomesWithdrawAll(t *testing.T) {
	h := nfsHost(t)
	h.fake.SEBools = map[string]bool{apply.HomesSEBool: false}
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		mountHomes(p, s)
		p.Serial++
		s.Hosts = s.Hosts[1:]
	}))
	h.mustReconcile()
	if h.fake.SEBools[apply.HomesSEBool] || h.store.State().InPlace.NFS != nil {
		t.Errorf("SELinux %v, record %+v", h.fake.SEBools, h.store.State().InPlace.NFS)
	}
	if _, ok := h.fake.Files["/etc/systemd/system/shared-home.mount"]; ok {
		t.Error("the homes mount stays")
	}
}

// exportHomesToLab has dev-1 export home at /srv/home with homes, mounted
// by tag lab, whose hosts dev-2 and dev-3 priya and sarah log in on.
func exportHomesToLab(p *outer.Payload, s *verify.Snapshot) {
	d := *p.Tags[0].Delegated
	d.NFSExports = []signing.NFSExport{{Name: "home", Path: "/srv/home", Network: []string{"10.0.0.0/24"}, Homes: true}}
	p.Tags[0].Delegated = &d
	p.Tags = append(p.Tags, outer.Tag{Name: "lab", Login: []string{"priya", "sarah"}, Delegated: &outer.Delegated{
		Sudo: []string{}, NFSMounts: []signing.NFSMount{{From: "dev", Export: "home", Path: "/shared/home"}}}})
	slices.SortFunc(p.Tags, func(a, b outer.Tag) int { return strings.Compare(a.Name, b.Name) })
	s.Hosts = append(s.Hosts,
		verify.Host{Name: "dev-2", HostKey: verifytest.HostKey("dev-2"), Tags: []string{"lab"}},
		verify.Host{Name: "dev-3", HostKey: verifytest.HostKey("dev-3"), Tags: []string{"lab"}})
	s.Tags = append(s.Tags, verify.Tag{Name: "lab", Kind: verify.Delegated})
	slices.SortFunc(s.Tags, func(a, b verify.Tag) int { return strings.Compare(a.Name, b.Name) })
}

// C3, Shared homes, on the server: it makes a home in the export for each
// person who may log in on a host that mounts it, owned by the person, as
// a home is made on a host's own disk; it makes none in a directory
// others may write in; and it removes none when a person goes.
func TestNFSHomesServer(t *testing.T) {
	h := nfsHost(t)
	h.fake.Dirs["/srv/home"] = 0o755
	h.commit(h.checkpoint(exportHomesToLab))
	h.mustReconcile()
	var homes []string
	for home, uid := range h.fake.Homes {
		if strings.HasPrefix(home, "/srv/home/") {
			homes = append(homes, home)
			if want := h.table()[path.Base(home)].UID; want != 0 && uid != want {
				t.Errorf("%s belongs to %d", home, uid)
			}
		}
	}
	slices.Sort(homes)
	if !slices.Equal(homes, []string{"/srv/home/priya", "/srv/home/sarah"}) {
		t.Errorf("homes %q", homes)
	}
	if h.fake.Homes["/srv/home/sarah"] != 10042 {
		t.Errorf("sarah's home belongs to %d", h.fake.Homes["/srv/home/sarah"])
	}

	h2 := nfsHost(t)
	h2.fake.Dirs["/srv/home"] = 0o775
	h2.fake.Writable = map[string]bool{"/srv/home": true}
	h2.commit(h2.checkpoint(exportHomesToLab))
	h2.mustReconcile()
	for home := range h2.fake.Homes {
		if strings.HasPrefix(home, "/srv/home/") {
			t.Errorf("made %s in a directory others write in", home)
		}
	}
	if !strings.Contains(problems(h2), "may be written by others than root") {
		t.Errorf("problems %q", problems(h2))
	}
}

// homesDown is the file that holds the homes mount back, as the agent last
// wrote it, or ok false when it is not there.
func homesDown(t *testing.T, h *host) (accountview.HomesDown, bool) {
	t.Helper()
	b, ok := h.fake.Files[accountview.HomesDownFile]
	if !ok {
		return accountview.HomesDown{}, false
	}
	d, err := accountview.ParseHomesDown(b)
	if err != nil {
		t.Fatalf("%s: %v", accountview.HomesDownFile, err)
	}
	return d, true
}

// refusedHomes is what bunkhouse status says of the shared homes.
func refusedHomes(h *host) string {
	for _, x := range h.store.State().Refused {
		if strings.HasPrefix(x.What, "shared homes") {
			return x.What + ": " + x.Why
		}
	}
	return ""
}

// C3, Shared homes, while the server does not answer: the agent holds the
// homes mount back, so that a home fails at once and a login keeps its
// session, says since when in bunkhouse status, and mounts the homes again
// at the first reconcile after the server answers.
func TestNFSHomesServerDown(t *testing.T) {
	h := nfsHost(t)
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	unit := string(h.fake.Files["/etc/systemd/system/shared-home.mount"])
	for _, line := range []string{"ConditionPathExists=!" + accountview.HomesDownFile, "StartLimitIntervalSec=300", "StartLimitBurst=2"} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("no %s in the unit:\n%s", line, unit)
		}
	}
	if _, ok := homesDown(t, h); ok || !h.fake.Units["shared-home.automount"].Active {
		t.Fatalf("with the server up: held back %v, automount %+v", ok, h.fake.Units["shared-home.automount"])
	}

	// The server stops answering.
	h.fake.Unreachable = map[string]bool{"files-01": true}
	h.fake.Ops = nil
	h.mustReconcile()
	d, ok := homesDown(t, h)
	since := time.Unix(h.wall, 0).UTC()
	if !ok || d.Path != "/shared/home" || d.Server != "files-01" || !d.Since.Equal(since) {
		t.Errorf("held back %v: %+v", ok, d)
	}
	if !hasOps(h.fake.Ops, "replace "+accountview.HomesDownFile, "systemctl stop shared-home.automount") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if got := refusedHomes(h); !strings.Contains(got, "files-01 has not answered on port 2049 since "+since.Format(time.RFC3339)) {
		t.Errorf("status says %q", got)
	}

	// Still down at the next tick: nothing changes, and the time stays.
	h.wall += 300
	h.fake.Ops = nil
	h.mustReconcile()
	if ops := nfsOps(h.fake.Ops); len(ops) != 0 {
		t.Errorf("a reconcile while the server is down changes %q", ops)
	}
	if d, _ := homesDown(t, h); !d.Since.Equal(since) {
		t.Errorf("since %v, want %v", d.Since, since)
	}

	// Back: the file goes before the automount starts, after the mount's
	// start limit is reset.
	delete(h.fake.Unreachable, "files-01")
	h.fake.Ops = nil
	h.mustReconcile()
	if !hasOps(h.fake.Ops, "remove "+accountview.HomesDownFile, "systemctl reset-failed shared-home.mount", "systemctl start shared-home.automount") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if _, ok := homesDown(t, h); ok || !h.fake.Units["shared-home.automount"].Active || refusedHomes(h) != "" {
		t.Errorf("held back %v, automount %+v, status %q", ok, h.fake.Units["shared-home.automount"], refusedHomes(h))
	}
}

// A homes mount written while its server is down is enabled and not
// started, and the file goes with the mount when the policy drops it.
func TestNFSHomesServerDownFirst(t *testing.T) {
	h := nfsHost(t)
	h.fake.Unreachable = map[string]bool{"files-01": true}
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	if u := h.fake.Units["shared-home.automount"]; u == nil || !u.Enabled || u.Active || u.Starts != 0 {
		t.Errorf("automount %+v", u)
	}
	if _, ok := homesDown(t, h); !ok {
		t.Error("not held back")
	}
	if rec := h.store.State().InPlace.NFS; rec == nil || rec.Mounts["/shared/home"].Status != "done" {
		t.Errorf("record %+v", rec)
	}
	h.commit(h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		nfsPolicy(nil, nil, "")(p, s)
		p.Serial++
	}))
	h.mustReconcile()
	if _, ok := homesDown(t, h); ok {
		t.Error("the file outlives the homes mount")
	}
}

// C3, Shared homes: once the mount's start limit is hit, systemd fails the
// automount, and nothing mounts the homes until the agent starts it again.
// The agent takes that as the server being down, though its port answers:
// it holds the homes back, so that a login's session skips the mount, and
// tries them again at the next reconcile.
func TestNFSHomesStartLimit(t *testing.T) {
	h := nfsHost(t)
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	automount := h.fake.Units["shared-home.automount"]
	automount.Active, automount.Failed = false, true

	h.fake.Ops = nil
	h.mustReconcile()
	d, ok := homesDown(t, h)
	since := time.Unix(h.wall, 0).UTC()
	if !ok || d.Path != "/shared/home" || d.Server != "files-01" || !d.Since.Equal(since) {
		t.Errorf("held back %v: %+v", ok, d)
	}
	if !hasOps(h.fake.Ops, "replace "+accountview.HomesDownFile) || hasOps(h.fake.Ops, "systemctl start shared-home.automount") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if got := refusedHomes(h); !strings.Contains(got, "mounting them from files-01 failed until systemd gave up, at "+since.Format(time.RFC3339)) {
		t.Errorf("status says %q", got)
	}

	// The next reconcile finds the server answering, and tries again.
	h.wall += 300
	h.fake.Ops = nil
	h.mustReconcile()
	if !hasOps(h.fake.Ops, "remove "+accountview.HomesDownFile, "systemctl reset-failed shared-home.mount", "systemctl start shared-home.automount") {
		t.Errorf("ops %q", h.fake.Ops)
	}
	if _, ok := homesDown(t, h); ok || !automount.Active || automount.Failed || refusedHomes(h) != "" {
		t.Errorf("held back %v, automount %+v, status %q", ok, automount, refusedHomes(h))
	}
}

// C3, Shared homes: the session hook holds the homes back at a login, as a
// reconcile does, when the server does not answer or systemd has given up
// on the automount, and only then: a login whose homes are mounted, or
// held back already, dials nothing and changes nothing.
func TestNFSHomesAtLogin(t *testing.T) {
	h := nfsHost(t)
	h.commit(h.checkpoint(mountHomes))
	h.mustReconcile()
	automount := h.fake.Units["shared-home.automount"]
	login := time.Unix(h.wall+60, 0)
	check := func(label string, wantDial, wantHeld bool, wantOps ...string) {
		t.Helper()
		h.fake.Ops, h.fake.Dialed = nil, nil
		why, err := apply.HoldHomesAtLogin(h.fake, "/shared/home", "files-01", login)
		if err != nil || (why != nil) != wantHeld || !slices.Equal(h.fake.Ops, wantOps) || (len(h.fake.Dialed) > 0) != wantDial {
			t.Errorf("%s: held %v (%v), dialed %q, ops %q, want %q", label, why, err, h.fake.Dialed, h.fake.Ops, wantOps)
		}
	}

	check("the server answers", true, false)
	h.fake.Unreachable = map[string]bool{"files-01": true}
	h.fake.NFSAt = map[string]bool{"/shared/home": true}
	check("the homes are mounted", false, false)
	h.fake.NFSAt = nil
	check("the server does not answer", true, true, "replace "+accountview.HomesDownFile, "systemctl stop shared-home.automount")
	if d, ok := homesDown(t, h); !ok || d.Path != "/shared/home" || d.Server != "files-01" || !d.Since.Equal(login.UTC()) || automount.Active {
		t.Errorf("held back %v: %+v, automount %+v", ok, d, automount)
	}
	check("held back already", false, false)

	// The next reconcile finds the server still down: it keeps the time
	// of the hook's file, says so in bunkhouse status, and logs the hold,
	// once for the outage.
	var log strings.Builder
	h.log = &log
	h.wall += 300
	h.mustReconcile()
	if d, _ := homesDown(t, h); !d.Since.Equal(login.UTC()) || !strings.Contains(refusedHomes(h), "since "+login.UTC().Format(time.RFC3339)) {
		t.Errorf("since %v, status %q", d.Since, refusedHomes(h))
	}
	h.wall += 300
	h.mustReconcile()
	if n := strings.Count(log.String(), `msg="nfs homes held back"`); n != 1 {
		t.Errorf("the hold is logged %d times:\n%s", n, log.String())
	}
	h.log = nil

	// Back, and then systemd gives up on the automount: the hook holds
	// the homes back though the server answers.
	delete(h.fake.Unreachable, "files-01")
	h.mustReconcile()
	automount.Active, automount.Failed = false, true
	check("the automount failed", false, true, "replace "+accountview.HomesDownFile)
}
