package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	policysource "bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
)

func TestHelpListsEverySubcommand(t *testing.T) {
	got := clitest.Run(t, Commands(), "migrate", "--help")
	if got.Code != 0 || got.Stderr != "" {
		t.Fatalf("bunkhouse migrate --help: %+v", got)
	}
	if listed := clitest.Listed(got.Stdout); !slices.Equal(listed, []string{"scan"}) {
		t.Errorf("help lists %q, want [scan]", listed)
	}
}

// machine is what the probe prints on a made-up machine: its files, by
// kind, and the probe's other lines without the marker.
type machine struct {
	files []string // kind, then content, in pairs
	lines []string
}

// output is the probe's output on the machine, with marker m.
func (x machine) output(m string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s hostname made-up\n", m)
	for i := 0; i < len(x.files); i += 2 {
		fmt.Fprintf(&b, "%s file %s /etc/%s\n%s\n%s end\n", m, x.files[i], x.files[i], x.files[i+1], m)
	}
	for _, l := range x.lines {
		fmt.Fprintf(&b, "%s %s\n", m, l)
	}
	fmt.Fprintf(&b, "%s done\n", m)
	return b.String()
}

// gpu1 has a local sarah with files, a cloud image's ubuntu with keys and
// sudo, lou in Bunkhouse's range, priya's UID on files with no local
// owner, a local ml-research, a docker group that lists priya, a sub-ID
// range in Bunkhouse's pool and a local account the policy does not name.
var gpu1 = machine{
	files: []string{
		"os", `PRETTY_NAME="Ubuntu 24.04.1 LTS"` + "\nID=ubuntu",
		"passwd", "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n" +
			"sarah:x:1001:1001::/home/sarah:/bin/bash\nana:x:1002:1002::/home/ana:/bin/bash\n" +
			"lou:x:20000:20000::/home/lou:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin",
		"group", "root:x:0:\nsudo:x:27:ubuntu\ndocker:x:999:priya\nubuntu:x:1000:\nsarah:x:1001:\n" +
			"ana:x:1002:\nlou:x:20000:\nml-research:x:1005:sarah",
		"subuid", "sarah:100000:65536\nlou:1879048192:65536",
		"sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL",
	},
	lines: []string{
		"password set root", "password none ubuntu", "password set sarah", "password none ana", "password none lou",
		"pwfield none root", "pwfield none ubuntu", "pwfield none sarah", "pwfield none ana", "pwfield none lou", "pwfield none nobody",
		"keys 2 root", "keys 1 ubuntu", "keys 1 sarah",
		"path /home", "path /data", "missing /srv",
		"own uid 1001 1200 5000000000", "own uid 1002 3 300", "own uid 10001 7 7000", "own uid 20000 1 10",
		"own gid 1001 1200 5000000000", "own gid 40101 2 20",
		"find status 0",
	},
}

// gpu2 has sarah with another UID, and is enrolled already.
var gpu2 = machine{
	files: []string{
		"os", `PRETTY_NAME="Rocky Linux 9.5 (Blue Onyx)"` + "\nID=rocky",
		"passwd", "root:x:0:0:root:/root:/bin/bash\nsarah:x:1003:1003::/home/sarah:/bin/bash\nana:x:1002:1002::/home/ana:/bin/bash",
		"group", "root:x:0:\nwheel:x:10:ana\nsarah:x:1003:\nana:x:1002:",
	},
	lines: []string{"pwfield none root", "pwfield none sarah", "pwfield none ana", "installed", "enrolled", "path /home", "find status 124"},
}

// fakeRemote answers for the made-up machines; another target cannot be
// reached. It records the scripts it was given.
type fakeRemote struct {
	mu      sync.Mutex
	scripts map[string]string
}

var markerLine = regexp.MustCompile(`(?m)^m='(@@bunkhouse-[0-9a-f]+)'$`)

func (f *fakeRemote) run(_ context.Context, target, script string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.scripts == nil {
		f.scripts = map[string]string{}
	}
	f.scripts[target] = script
	m := markerLine.FindStringSubmatch(script)
	if m == nil {
		return nil, errors.New("no marker")
	}
	switch target {
	case "root@gpu-1", "local":
		return []byte(gpu1.output(m[1])), nil
	case "root@gpu-2":
		return []byte(gpu2.output(m[1])), nil
	}
	return nil, errors.New("exit status 255: ssh: connect to host gpu-9 port 22: Connection refused")
}

// testDeps scan the made-up machines against a copy of the access fixture,
// where sarah is 10002, priya 10001, ben a removed person with an admin
// account, and ml-research is GID 40101.
func testDeps(t *testing.T) (deps, *fakeRemote) {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../policy/testdata/access")); err != nil {
		t.Fatal(err)
	}
	f := &fakeRemote{}
	return deps{
		remote: f.run,
		local:  func(ctx context.Context, script string) ([]byte, error) { return f.run(ctx, "local", script) },
		policy: func(context.Context, *cli.Env, string, string) (policysource.Source, string, error) {
			src, err := dirsource.Open(dir)
			if err != nil {
				return nil, "", err
			}
			t.Cleanup(func() { src.Close() })
			return src, "main", nil
		},
		root: func() bool { return true },
	}, f
}

func runScan(t *testing.T, d deps, args ...string) clitest.Result {
	t.Helper()
	return clitest.Run(t, commands(d), append([]string{"migrate", "scan"}, args...)...)
}

// The comparison with the policy, machine by machine and across machines,
// as JSON.
func TestScanJSON(t *testing.T) {
	d, _ := testDeps(t)
	got := runScan(t, d, "--ssh", "root@gpu-1", "--ssh", "root@gpu-2", "--json")
	if got.Code != cli.ExitOK {
		t.Fatalf("exit %d\n%s", got.Code, got.Stderr)
	}
	if !strings.HasSuffix(got.Stderr, "Nothing was changed.\n") {
		t.Errorf("stderr: %q", got.Stderr)
	}
	var r Report
	if err := json.Unmarshal([]byte(got.Stdout), &r); err != nil {
		t.Fatal(err)
	}
	if r.Policy != "main" || len(r.Machines) != 2 || len(r.NotScanned) != 0 {
		t.Fatalf("report: %+v", r)
	}
	m := r.Machines[0]
	if m.Target != "root@gpu-1" || m.Hostname != "made-up" || m.OS != "Ubuntu 24.04.1 LTS" || m.OSID != "ubuntu" || m.Installed || m.Enrolled {
		t.Errorf("gpu-1: %+v", m)
	}
	if want := (FileCount{Paths: []string{"/home", "/data"}, Missing: []string{"/srv"}, Complete: true, TimeoutSeconds: 300}); !equalJSON(m.Files, want) {
		t.Errorf("files: %+v", m.Files)
	}

	// sarah clashes: the local account stays, and Bunkhouse's sarah is
	// not served there.
	if len(m.Clashes) != 1 {
		t.Fatalf("clashes: %+v", m.Clashes)
	}
	c := m.Clashes[0]
	if c.Name != "sarah" || c.Kind != "person" || c.Status != "active" || c.LocalUID != 1001 || c.PolicyUID != 10002 ||
		c.Files != 1200 || c.Bytes != 5000000000 || !strings.Contains(c.Meaning, "Bunkhouse does not serve sarah on this machine") {
		t.Errorf("sarah: %+v", c)
	}

	// IDs in the range: lou's own, files of priya's UID with no local
	// owner, and files of ml-research's GID with no local group.
	var ranges []string
	for _, e := range m.InRange {
		ranges = append(ranges, fmt.Sprintf("%s %d %q %q %d", e.Kind, e.ID, e.LocalName, e.PolicyName, e.Files))
	}
	if want := []string{`uid 20000 "lou" "" 1`, `uid 10001 "" "priya" 7`, `gid 20000 "lou" "" 0`, `gid 40101 "" "ml-research" 2`}; !slices.Equal(ranges, want) {
		t.Errorf("in range:\n got %q\nwant %q", ranges, want)
	}
	if !strings.Contains(m.InRange[1].Meaning, "they will be priya's on this machine") {
		t.Errorf("priya's files: %q", m.InRange[1].Meaning)
	}

	// The local ml-research, and docker listing priya, who has no local
	// account. The local sarah group is sarah's own clash, not another.
	var groups []string
	for _, g := range m.GroupClashes {
		groups = append(groups, fmt.Sprintf("%s %d %q %q", g.Name, g.LocalGID, g.PolicyKind, g.Member))
	}
	if want := []string{`docker 999 "" "priya"`, `ml-research 1005 "group" ""`}; !slices.Equal(groups, want) {
		t.Errorf("group clashes:\n got %q\nwant %q", groups, want)
	}

	if len(m.SubIDOverlaps) != 1 || m.SubIDOverlaps[0].Name != "lou" || !strings.Contains(m.SubIDOverlaps[0].Meaning, "Enrollment refuses") {
		t.Errorf("sub-IDs: %+v", m.SubIDOverlaps)
	}

	// Shared accounts with a way in: root's keys and password, ubuntu's
	// key and sudo through the group. nobody has none and is not listed.
	var shared []string
	for _, a := range m.SharedAccounts {
		shared = append(shared, fmt.Sprintf("%s keys=%d password=%s sudo=%q", a.Name, a.Keys, a.Password, a.Sudo))
	}
	if want := []string{
		`root keys=2 password=set sudo=[]`,
		`ubuntu keys=1 password=none sudo=["/etc/sudoers" "group sudo"]`,
	}; !slices.Equal(shared, want) {
		t.Errorf("shared:\n got %q\nwant %q", shared, want)
	}

	// ana and lou are named nowhere in the policy.
	var unmatched []string
	for _, a := range m.Unmatched {
		unmatched = append(unmatched, fmt.Sprintf("%s %d %d", a.Name, a.UID, a.Files))
	}
	if want := []string{"ana 1002 3", "lou 20000 1"}; !slices.Equal(unmatched, want) {
		t.Errorf("unmatched: %q", unmatched)
	}

	// gpu-2: enrolled, a count cut short, and ana with sudo through
	// wheel.
	m2 := r.Machines[1]
	if !m2.Installed || !m2.Enrolled || m2.Files.Complete || !strings.Contains(m2.Files.Note, "time limit") {
		t.Errorf("gpu-2: %+v", m2)
	}
	if len(m2.Unmatched) != 1 || m2.Unmatched[0].Name != "ana" || !slices.Equal(m2.Unmatched[0].Sudo, []string{"group wheel"}) || len(m2.SharedAccounts) != 0 {
		t.Errorf("gpu-2 accounts: unmatched %+v shared %+v", m2.Unmatched, m2.SharedAccounts)
	}
	if len(m2.Clashes) != 1 || m2.Clashes[0].LocalUID != 1003 {
		t.Errorf("gpu-2 clashes: %+v", m2.Clashes)
	}

	// Across machines: sarah is 1001 on one and 1003 on the other; ana is
	// 1002 on both.
	if want := []DifferentUID{{Name: "sarah", PolicyUID: 10002, UIDs: []MachineUID{{"root@gpu-1", 1001}, {"root@gpu-2", 1003}}}}; !equalJSON(r.DifferentUIDs, want) {
		t.Errorf("different UIDs: %+v", r.DifferentUIDs)
	}
}

// equalJSON reports whether a and b have the same JSON.
func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// Every list of the JSON is there, empty when there is nothing, so that a
// script can read it without checking for null.
func TestScanJSONListsAreNeverNull(t *testing.T) {
	d, _ := testDeps(t)
	got := runScan(t, d, "--ssh", "root@gpu-2", "--json", "--no-policy")
	if got.Code != cli.ExitOK {
		t.Fatalf("exit %d\n%s", got.Code, got.Stderr)
	}
	if strings.Contains(got.Stdout, "null") {
		t.Errorf("null in the JSON:\n%s", got.Stdout)
	}
	for _, key := range []string{`"different_uids": []`, `"not_scanned": []`, `"clashes": []`, `"in_range": []`, `"group_clashes": []`, `"subid_overlaps": []`, `"missing": []`, `"policy": ""`} {
		if !strings.Contains(got.Stdout, key) {
			t.Errorf("no %s in:\n%s", key, got.Stdout)
		}
	}
}

// The report for people names each finding and what it means, says that
// nothing was changed and ends with the page on moving off shared
// accounts.
func TestScanText(t *testing.T) {
	d, _ := testDeps(t)
	got := runScan(t, d, "--ssh", "root@gpu-1", "--ssh", "root@gpu-2")
	if got.Code != cli.ExitOK {
		t.Fatalf("exit %d\n%s", got.Code, got.Stderr)
	}
	for _, want := range []string{
		"Compared with the accepted policy (main).",
		"root@gpu-1 (made-up, Ubuntu 24.04.1 LTS). Bunkhouse is not installed.",
		"  Files counted under /home, /data.",
		"    sarah (person): local UID 1001, Bunkhouse UID 10002, 1200 files, 5.0 GB",
		"      sarah keeps the local account here, and Bunkhouse does not serve sarah on this machine",
		"    UID 10001 (no local account): 7 files, 7.0 kB",
		"    docker (GID 999) lists priya",
		"    lou in /etc/subuid: 1879048192-1879113727",
		"    ubuntu (UID 1000): 1 authorized key, sudo (/etc/sudoers, group sudo)",
		"    ana (UID 1002): 3 files, 300 bytes",
		"root@gpu-2 (made-up, Rocky Linux 9.5 (Blue Onyx)). Bunkhouse is enrolled here already",
		"  Files counted under /home, partly: the count stopped at the time limit of 5m0s: the numbers are partial.",
		"  sarah: 1001 on root@gpu-1, 1003 on root@gpu-2; the policy gives 10002",
		"Summary: 2 machines scanned; 2 account clashes, 4 IDs in Bunkhouse's range, 2 group clashes, 1 sub-ID overlap, 2 shared accounts with a way in, 1 username with different UIDs.",
	} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("no %q in:\n%s", want, got.Stdout)
		}
	}
	if !strings.HasSuffix(got.Stdout, "Nothing was changed.\nMoving people off local and shared accounts: "+movingOffDocs+"\n") {
		t.Errorf("the end of the report:\n%s", got.Stdout)
	}
}

// A machine that cannot be reached is named with ssh's error, the others
// are still reported, and the exit status is 1.
func TestScanUnreachable(t *testing.T) {
	d, _ := testDeps(t)
	got := runScan(t, d, "--ssh", "root@gpu-9", "--ssh", "root@gpu-1")
	if got.Code != cli.ExitFailure {
		t.Errorf("exit %d, want 1", got.Code)
	}
	if !strings.Contains(got.Stdout, "root@gpu-9 could not be scanned: exit status 255: ssh: connect to host gpu-9 port 22: Connection refused") ||
		!strings.Contains(got.Stdout, "Summary: 1 machine scanned, 1 not;") || !strings.Contains(got.Stdout, "sarah (person)") {
		t.Errorf("report:\n%s", got.Stdout)
	}
	got = runScan(t, d, "--ssh", "root@gpu-9", "--json")
	var r Report
	if err := json.Unmarshal([]byte(got.Stdout), &r); err != nil || got.Code != cli.ExitFailure || len(r.NotScanned) != 1 || r.NotScanned[0].Target != "root@gpu-9" {
		t.Errorf("JSON: exit %d, %+v, %v", got.Code, r, err)
	}
}

// --local runs the same probe here, and only as root.
func TestScanLocal(t *testing.T) {
	d, f := testDeps(t)
	got := runScan(t, d, "--local", "--path", "/data", "--path", "/data/sub", "--timeout", "90s")
	if got.Code != cli.ExitOK || !strings.Contains(got.Stdout, "\nlocal (made-up, Ubuntu 24.04.1 LTS)") {
		t.Fatalf("exit %d\n%s%s", got.Code, got.Stdout, got.Stderr)
	}
	if !strings.Contains(f.scripts["local"], "\nlimit=90\nset -- '/data'\n") {
		t.Errorf("the script's head:\n%s", f.scripts["local"][:200])
	}
	d.root = func() bool { return false }
	got = runScan(t, d, "--local")
	if got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "runs as root on the Linux machine to scan") {
		t.Errorf("--local without root: %+v", got)
	}
}

// The defaults, and what the scan sends for --path.
func TestScanPaths(t *testing.T) {
	d, f := testDeps(t)
	if got := runScan(t, d, "--ssh", "root@gpu-1"); got.Code != cli.ExitOK {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(f.scripts["root@gpu-1"], "\nlimit=300\nset -- '/home' '/data' '/srv' '/scratch' '/shared' '/mnt'\n") {
		t.Errorf("default paths:\n%s", f.scripts["root@gpu-1"][:250])
	}
	for _, c := range []struct {
		given, want []string
	}{
		{[]string{"/data/", "/data/x", "/home"}, []string{"/data", "/home"}},
		{[]string{"/srv", "/"}, []string{"/"}},
		{[]string{"/a/../b", "/b"}, []string{"/b"}},
	} {
		if got, err := cleanPaths(c.given); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("cleanPaths(%q) = %q, %v; want %q", c.given, got, err, c.want)
		}
	}
}

// The command line that the scan refuses.
func TestScanUsage(t *testing.T) {
	d, _ := testDeps(t)
	for _, c := range []struct {
		args []string
		says string
	}{
		{nil, "give the machines to scan with --ssh root@HOST, or --local for this one"},
		{[]string{"--local", "--ssh", "root@gpu-1"}, "--local scans this machine and --ssh another; give one"},
		{[]string{"--ssh", "-oProxyCommand=x"}, "is not a machine ssh can reach"},
		{[]string{"--ssh", "root@gpu-1", "--ssh", "root@gpu-1"}, "--ssh root@gpu-1 is given twice"},
		{[]string{"--ssh", "root@gpu-1", "--path", "data"}, `"data" is not an absolute path on the machine`},
		{[]string{"--ssh", "root@gpu-1", "--timeout", "0s"}, "--timeout is at least 1s"},
		{[]string{"--ssh", "root@gpu-1", "--no-policy", "--dir", "x"}, "--no-policy reads no policy"},
		{[]string{"--ssh", "root@gpu-1", "extra"}, `unexpected argument "extra"`},
	} {
		got := runScan(t, d, c.args...)
		if got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, c.says) {
			t.Errorf("%q: exit %d, %q; want 2 and %q", c.args, got.Code, got.Stderr, c.says)
		}
	}
}

// Without a policy the scan says how to go on, and with --no-policy it
// compares with the ranges alone.
func TestScanPolicy(t *testing.T) {
	d, _ := testDeps(t)
	d.policy = func(context.Context, *cli.Env, string, string) (policysource.Source, string, error) {
		return nil, "", errors.New("no organisation is set up here; give the policy directory with --dir")
	}
	got := runScan(t, d, "--ssh", "root@gpu-1")
	if got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "--dir; or give --no-policy to compare with Bunkhouse's ID ranges only") {
		t.Errorf("no policy: %+v", got)
	}
	got = runScan(t, d, "--ssh", "root@gpu-1", "--no-policy")
	if got.Code != cli.ExitOK || !strings.Contains(got.Stdout, "Compared with Bunkhouse's ID ranges only: no policy was read.") ||
		strings.Contains(got.Stdout, "sarah (person)") || !strings.Contains(got.Stdout, "    sarah (UID 1001): 1200 files") {
		t.Errorf("--no-policy:\n%s", got.Stdout)
	}
}

// The policy's names and IDs: people and their private groups, admin
// accounts at the owner's UID plus 15000, groups, retired-ids, and
// bunkhouse-people.
func TestReadPolicy(t *testing.T) {
	src, err := dirsource.Open("../policy/testdata/access")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	v, err := readPolicy(src, "x")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]managed{
		"sarah":       {Name: "sarah", ID: 10002, Kind: "person", Status: "active"},
		"ben":         {Name: "ben", ID: 10003, Kind: "person", Status: "removed"},
		"sarah-admin": {Name: "sarah-admin", ID: 25002, Kind: "admin account"},
		"ben-admin":   {Name: "ben-admin", ID: 25003, Kind: "admin account"},
	} {
		if got := v.accounts[name]; got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	for name, want := range map[string]managed{
		"ml-research":      {Name: "ml-research", ID: 40101, Kind: "group"},
		"sarah":            {Name: "sarah", ID: 10002, Kind: "private group", PrivateOf: "sarah"},
		"bunkhouse-people": {Name: "bunkhouse-people", ID: 40000, Kind: "built-in group"},
	} {
		if got := v.groups[name]; got != want {
			t.Errorf("group %s: %+v, want %+v", name, got, want)
		}
	}
	if v.uids[25000].Name != "tim-admin" || v.gids[40102].Name != "ml-readers" {
		t.Errorf("by ID: %+v %+v", v.uids[25000], v.gids[40102])
	}
}

// What a local account with each kind of managed name means.
func TestClashMeaning(t *testing.T) {
	for _, c := range []struct {
		m    managed
		says string
	}{
		{managed{Name: "sarah", Kind: "person", Status: "active"}, "none of the policy's keys, groups, sudo or secrets reach it until the local account is moved"},
		{managed{Name: "ben", Kind: "person", Status: "removed"}, "ben is removed in the policy, so nobody loses access here"},
		{managed{Name: "sarah-admin", Kind: "admin account"}, "its owner cannot be root here through Bunkhouse"},
		{managed{Name: "ansible", ID: 10009, Kind: "account"}, "The policy binds ansible to UID 10009"},
	} {
		if got := clashMeaning(c.m); !strings.Contains(got, c.says) {
			t.Errorf("%+v: %q", c.m, got)
		}
	}
}

// The sudoers forms teams write: users, %groups, #IDs, aliases, ALL,
// continuation lines and comments; negations and Defaults grant nothing.
func TestReadSudoers(t *testing.T) {
	r := readSudoers([]sudoersFile{{Path: "/etc/sudoers", Text: `
Defaults env_reset
Defaults:lou !requiretty
User_Alias OPS = jlee, %ops : DBA = tim
# priya ALL=(ALL) ALL
OPS ALL=(ALL) ALL
lou , #1005 ALL = (root) /usr/bin/systemctl
%#2000 ALL=(ALL) ALL
!ana ALL=(ALL) ALL
sarah \
  ALL=(ALL) NOPASSWD: ALL
`}, {Path: "/etc/sudoers.d/everyone", Text: "ALL ALL=(ALL) /usr/bin/uptime # anyone"}})
	for _, c := range []struct {
		a      localAccount
		groups []localGroup
		want   []string
	}{
		{localAccount{Name: "jlee", UID: 1001}, nil, []string{"/etc/sudoers", "/etc/sudoers.d/everyone"}},
		{localAccount{Name: "x", UID: 1002}, []localGroup{{Name: "ops", GID: 1500}}, []string{"/etc/sudoers", "/etc/sudoers.d/everyone"}},
		{localAccount{Name: "y", UID: 1005}, nil, []string{"/etc/sudoers", "/etc/sudoers.d/everyone"}},
		{localAccount{Name: "z", UID: 1006}, []localGroup{{Name: "g", GID: 2000}, {Name: "wheel", GID: 10}}, []string{"/etc/sudoers", "/etc/sudoers.d/everyone", "group wheel"}},
		{localAccount{Name: "sarah", UID: 1007}, nil, []string{"/etc/sudoers", "/etc/sudoers.d/everyone"}},
		{localAccount{Name: "priya", UID: 1008}, nil, []string{"/etc/sudoers.d/everyone"}},
		{localAccount{Name: "ana", UID: 1009}, nil, []string{"/etc/sudoers.d/everyone"}},
	} {
		if got := r.sudoFor(c.a, c.groups); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.a.Name, got, c.want)
		}
	}
}
