package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// accessNow is the clock of the access tests: the fixture's tickets are
// judged at it.
var accessNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// The approval ids of the fixture's tickets, by what each tests.
const (
	ticketGPU      = "apr-01jf3k9t7q2m8x4v6b0n5c1d2a" // sarah-admin on tag:gpu: counts
	ticketHost     = "apr-01jf3k9t7q2m8x4v6b0n5c1d2b" // sarah-admin on gpu-1: counts there
	ticketRevoked  = "apr-01jf3k9t7q2m8x4v6b0n5c1d2c" // on tag:inference, revoked
	ticketExpired  = "apr-01jf3k9t7q2m8x4v6b0n5c1d2d" // on tag:gpu, expired
	ticketDev      = "apr-01jf3k9t7q2m8x4v6b0n5c1d2e" // on the delegated tag:dev
	ticketOldHead  = "apr-01jf3k9t7q2m8x4v6b0n5c1d2f" // under another admins record
	ticketNotStart = "apr-01jf3k9t7q2m8x4v6b0n5c1d2g" // starts after accessNow
)

// accessPolicy copies the access fixture to a new directory and adds what
// is signed: a chain of one record whose admin is the fixture's tim, and
// the tickets above.
func accessPolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../policy/testdata/access")); err != nil {
		t.Fatal(err)
	}
	tim := signingtest.NewAdmin(t, "tim", sshsig.KeyTypeEd25519)
	record0CreatedAt := accessNow.Add(-24 * time.Hour).Unix()
	record := &signing.AdminsRecord{
		OrgID: "org-7f3k2m9xq4", Version: 1, Epoch: 1, CreatedAt: record0CreatedAt,
		Quorum: signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL:    signing.TTL{Login: 604800, Privileged: 86400},
		Admins: []signing.Admin{tim.Entry()},
		BundleKeys: []signing.BundleKey{{
			ID: "build-2026-12", Key: signingtest.HostKey("bundle key"), NotAfter: record0CreatedAt + signing.MaxBundleKeyLife,
		}},
	}
	payload, err := record.Payload()
	if err != nil {
		t.Fatal(err)
	}
	head, err := signing.ParseAdminsRecord(payload)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := signed.WriteChain([]signing.Envelope{{Payload: payload, Signatures: signingtest.SignedBy(t, payload, signing.AdminsDomain, tim)}})
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(signed.ChainFile, chain)

	at := func(h, m int) int64 { return time.Date(2026, 12, 17, h, m, 0, 0, time.UTC).Unix() }
	ticket := func(id, tag string, hostKey []byte, issued, expires int64, adminsHead signing.Hash) {
		t.Helper()
		tk := &signing.Ticket{
			OrgID: record.OrgID, Epoch: 1, AdminsHead: adminsHead, ApprovalID: id,
			Account: "sarah-admin", UID: 25002, MinPolicySerial: 1,
			IssuedAt: issued, ExpiresAt: expires, Reason: "debug OOM",
		}
		if hostKey != nil {
			tk.Target.HostKey = hostKey
		} else {
			tk.Target.Tag = tag
		}
		data, err := signed.WriteTicket(signingtest.SignTicket(t, tk, tim))
		if err != nil {
			t.Fatal(err)
		}
		write(signed.TicketDir+id+".json", data)
	}
	ticket(ticketGPU, "gpu", nil, at(9, 0), at(14, 0), head.Hash)
	ticket(ticketHost, "", signingtest.HostKey("gpu-1"), at(9, 0), at(12, 0), head.Hash)
	ticket(ticketRevoked, "inference", nil, at(9, 0), at(14, 0), head.Hash)
	ticket(ticketExpired, "gpu", nil, at(8, 0), at(9, 30), head.Hash)
	ticket(ticketDev, "dev", nil, at(9, 0), at(14, 0), head.Hash)
	ticket(ticketOldHead, "gpu", nil, at(9, 0), at(14, 0), signing.HashOf([]byte("an earlier record")))
	ticket(ticketNotStart, "gpu", nil, at(11, 0), at(14, 0), head.Hash)
	write(signed.TicketDir+"revoked", []byte(ticketRevoked+"\n"))
	return dir
}

// access runs bunkhouse access with args.
func access(t *testing.T, args ...string) result {
	t.Helper()
	config := t.TempDir()
	d := deps{
		now:       func() time.Time { return accessNow },
		getenv:    func(string) string { return "" },
		configDir: func() (string, error) { return config, nil },
		home:      func() (string, error) { return config, nil },
		gitEnv:    identity,
	}
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{accessCommand(d)}}
	code := p.Run(context.Background(), env, append([]string{"access"}, args...))
	return result{code, stdout.String(), stderr.String()}
}

// The fixture is a policy that passes the checks of one state, apart from
// follow-ups: what bunkhouse access reads is an accepted policy.
func TestAccessFixturePasses(t *testing.T) {
	src, err := dirsource.Open(accessPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	for _, f := range check.Tree(src, accessNow) {
		if f.Severity != load.FollowUp {
			t.Errorf("%s", f)
		}
	}
}

func TestAccessText(t *testing.T) {
	dir := accessPolicy(t)
	r := access(t, "--dir", dir)
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("bunkhouse access: %s", r)
	}
	want := `Organisation  org-7f3k2m9xq4
Accepted      DIR
Tickets       as of 2026-12-17T10:00:00Z

tag:dev, delegated
  Machines      dev-1
  Log in        priya, tim
  sudo          priya, tim
  Local groups  docker: priya
  Secrets       none
  Shared        /srv/eng, group engineering: priya, tim

tag:gpu, protected
  Machines      gpu-1, gpu-2, gpu-3
  Log in        priya, sarah
  Admins        ben-admin, standing, locked: ben is not active
                sarah-admin, ticket until 2026-12-17T14:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2a: "debug OOM"
                sarah-admin, ticket on gpu-1 until 2026-12-17T12:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2b: "debug OOM"
                tim-admin, standing
  Local groups  render: priya, sarah
  Secrets       deploy-key, root only
                hf-token, group ml-readers: priya, sarah
  Shared        /data/ml-research, group ml-research: priya, sarah;
                  read-only ml-readers: nobody else; once /data is
                  mounted

tag:inference, protected, admin-only
  Machines      gpu-3, inf-1
  Log in        nobody: no normal account on admin-only machines
  Admins        tim-admin, standing
  Secrets       deploy-key, root only

A machine with several tags gets what they give together, and is
admin-only if one of them is:

gpu-3 (tag:gpu, tag:inference), protected, admin-only
  Log in        nobody: no normal account on admin-only machines
  Admins        ben-admin, standing, locked: ben is not active
                sarah-admin, ticket until 2026-12-17T14:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2a: "debug OOM"
                tim-admin, standing
  Secrets       deploy-key, root only
                hf-token, group ml-readers: nobody here but root
`
	if got := strings.ReplaceAll(r.stdout, dir, "DIR"); got != want {
		t.Errorf("bunkhouse access:\n%s\nwant:\n%s", got, want)
	}
	for i, line := range strings.Split(r.stdout, "\n") {
		if len(line) > accessWidth && !strings.Contains(line, dir) {
			t.Errorf("line %d is %d wide: %q", i+1, len(line), line)
		}
	}
}

func TestAccessPerson(t *testing.T) {
	dir := accessPolicy(t)
	tests := []struct{ person, want string }{
		{"sarah", `Organisation  org-7f3k2m9xq4
Accepted      DIR
Tickets       as of 2026-12-17T10:00:00Z
Person        sarah (Sarah), active
Admin account sarah-admin

tag:gpu, protected
  Machines      gpu-1, gpu-2, gpu-3
  Log in        yes
  Root          sarah-admin, ticket until 2026-12-17T14:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2a: "debug OOM"
                sarah-admin, ticket on gpu-1 until 2026-12-17T12:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2b: "debug OOM"
  Local groups  render
  Secrets       hf-token
  Shared        /data/ml-research

A machine with several tags gets what they give together, and is
admin-only if one of them is:

gpu-3 (tag:gpu, tag:inference), protected, admin-only
  Log in        no
  Root          sarah-admin, ticket until 2026-12-17T14:00:00Z
                  apr-01jf3k9t7q2m8x4v6b0n5c1d2a: "debug OOM"
`},
		// sudo on dev reaches only people who may log in there: sarah
		// is in its sudo list and not in its login list.
		{"priya", `Organisation  org-7f3k2m9xq4
Accepted      DIR
Tickets       as of 2026-12-17T10:00:00Z
Person        priya (Priya), active
Admin account none

tag:dev, delegated
  Machines      dev-1
  Log in        yes
  Root          sudo
  Local groups  docker
  Secrets       none
  Shared        /srv/eng

tag:gpu, protected
  Machines      gpu-1, gpu-2, gpu-3
  Log in        yes
  Root          no
  Local groups  render
  Secrets       hf-token
  Shared        /data/ml-research
`},
		// A removed person logs in nowhere, and their admin account is
		// locked: it is still listed, as what is left to take away.
		{"ben", `Organisation  org-7f3k2m9xq4
Accepted      DIR
Tickets       as of 2026-12-17T10:00:00Z
Person        ben (Ben), not active: no login of theirs works, and their
                admin account is locked
Admin account ben-admin

tag:gpu, protected
  Machines      gpu-1, gpu-2, gpu-3
  Log in        no
  Root          ben-admin, standing, locked: ben is not active

A machine with several tags gets what they give together, and is
admin-only if one of them is:

gpu-3 (tag:gpu, tag:inference), protected, admin-only
  Log in        no
  Root          ben-admin, standing, locked: ben is not active
`},
	}
	for _, tt := range tests {
		t.Run(tt.person, func(t *testing.T) {
			r := access(t, "--dir", dir, "--person", tt.person)
			if got := strings.ReplaceAll(r.stdout, dir, "DIR"); r.code != 0 || got != tt.want {
				t.Errorf("bunkhouse access --person %s: %s\nwant:\n%s", tt.person, r, tt.want)
			}
		})
	}

	r := access(t, "--dir", dir, "--person", "nobody")
	if r.code != cli.ExitFailure || !strings.Contains(r.stderr, "nobody is not a person of people/people.yaml or a service account of people/service-accounts.yaml") {
		t.Errorf("bunkhouse access --person nobody: %s", r)
	}
}

func TestAccessJSON(t *testing.T) {
	dir := accessPolicy(t)
	r := access(t, "--dir", dir, "--json")
	if r.code != 0 {
		t.Fatalf("bunkhouse access --json: %s", r)
	}
	var got accessReport
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.OrgID != "org-7f3k2m9xq4" || got.Policy != dir || got.At != "2026-12-17T10:00:00Z" || len(got.Tags) != 3 || len(got.Machines) != 1 {
		t.Fatalf("the report: %s", r.stdout)
	}
	gpu, _ := json.Marshal(got.Tags[1])
	want := `{"name":"gpu","machines":["gpu-1","gpu-2","gpu-3"],"kind":"protected","admin_only":false,"login":["priya","sarah"],"sudo":[],` +
		`"admins":[{"account":"ben-admin","owner":"ben","active":false,"standing":true,"tickets":[]},` +
		`{"account":"sarah-admin","owner":"sarah","active":true,"standing":false,"tickets":[` +
		`{"approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2a","expires_at":"2026-12-17T14:00:00Z","reason":"debug OOM"},` +
		`{"approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2b","host":"gpu-1","expires_at":"2026-12-17T12:00:00Z","reason":"debug OOM"}]},` +
		`{"account":"tim-admin","owner":"tim","active":true,"standing":true,"tickets":[]}],` +
		`"local_groups":[{"group":"render","members":["priya","sarah"]}],` +
		`"secrets":[{"name":"deploy-key","readers":"root","read_by":[]},{"name":"hf-token","readers":"group","group":"ml-readers","read_by":["priya","sarah"]}],` +
		`"shared_folders":[{"path":"/data/ml-research","group":"ml-research","needs_mount":"/data","write":["priya","sarah"],"read_only_for":"ml-readers","read":[]}]}`
	if string(gpu) != want {
		t.Errorf("tag gpu:\n%s\nwant:\n%s", gpu, want)
	}
	dev, _ := json.Marshal(got.Tags[0])
	if want := `{"name":"dev","machines":["dev-1"],"kind":"delegated","admin_only":false,"login":["priya","tim"],"sudo":["priya","tim"],"admins":[],"local_groups":[{"group":"docker","members":["priya"]}],"secrets":[],` +
		`"shared_folders":[{"path":"/srv/eng","group":"engineering","write":["priya","tim"],"read":[]}]}`; string(dev) != want {
		t.Errorf("tag dev:\n%s\nwant:\n%s", dev, want)
	}

	r = access(t, "--dir", dir, "--json", "--person", "priya")
	var person map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &person); err != nil {
		t.Fatalf("%v: %s", err, r)
	}
	delete(person, "policy")
	out, _ := json.Marshal(person)
	if want := `{"active":true,"admin_account":"","at":"2026-12-17T10:00:00Z","machines":[],"name":"Priya","org_id":"org-7f3k2m9xq4","service_account":false,"tags":[` +
		`{"admin":null,"admin_only":false,"kind":"delegated","local_groups":["docker"],"login":true,"machines":["dev-1"],"name":"dev","secrets":[],"shared_folders":["/srv/eng"],"sudo":true},` +
		`{"admin":null,"admin_only":false,"kind":"protected","local_groups":["render"],"login":true,"machines":["gpu-1","gpu-2","gpu-3"],"name":"gpu","secrets":["hf-token"],"shared_folders":["/data/ml-research"],"sudo":false}],` +
		`"username":"priya"}`; string(out) != want {
		t.Errorf("--person priya:\n%s\nwant:\n%s", out, want)
	}
}

// In Git, what is shown is the accepted branch, not what the working copy
// has and has not committed.
func TestAccessReadsTheAcceptedBranch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := accessPolicy(t)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), identity...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	git("init", "--quiet", "--initial-branch=main")
	git("add", ".")
	git("commit", "--quiet", "-m", "The policy")
	os.WriteFile(filepath.Join(dir, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:sarah]\n"), 0o644)

	r := access(t, "--dir", dir, "--person", "sarah", "--json")
	var got accessPersonReport
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatalf("%v: %s", err, r)
	}
	if got.Policy != "main" || len(got.Tags) != 1 || got.Tags[0].Name != "gpu" {
		t.Errorf("sarah under the accepted branch: %s", r.stdout)
	}
}

// A machine keeps no shared folder where two of its tags name one path
// differently, or one path is inside another (C3, "Shared folders"); a
// person who only reads one sees it marked so.
func TestAccessFolders(t *testing.T) {
	x := &accessIndex{
		tags: map[string]signing.SnapshotTag{
			"a": {Name: "a", Kind: signing.Protected, SharedFolders: []signing.SharedFolder{
				{Path: "/data/x", Group: "eng", GID: 40100, ReadOnlyFor: "ops", ReadOnlyGID: 40101},
				{Path: "/data/y", Group: "eng", GID: 40100},
				{Path: "/srv/z", Group: "eng", GID: 40100},
			}},
			"b": {Name: "b", Kind: signing.Protected, SharedFolders: []signing.SharedFolder{
				{Path: "/data/x", Group: "eng", GID: 40100, ReadOnlyFor: "ops", ReadOnlyGID: 40101},
				{Path: "/data/y", Group: "ops", GID: 40101},
				{Path: "/srv/z/inner", Group: "eng", GID: 40100},
			}},
		},
		groups: map[string][]string{"eng": {"priya"}, "ops": {"priya", "tim"}},
	}
	all := func(list []string) []string { return sortedSet(list) }
	got := x.folders([]string{"a", "b"}, all)
	notKept := map[string]string{}
	for _, f := range got {
		notKept[f.Path] = f.NotKept
	}
	if len(got) != 4 || notKept["/data/x"] != "" || notKept["/data/y"] != "two tags name it differently" ||
		notKept["/srv/z"] == "" || notKept["/srv/z/inner"] == "" {
		t.Errorf("%+v", got)
	}
	if !slices.Equal(got[0].Write, []string{"priya"}) || !slices.Equal(got[0].Read, []string{"tim"}) {
		t.Errorf("/data/x: %+v", got[0])
	}
	pg, _ := accessGrants{Login: []string{"tim"}, Folders: got}.forPerson("tim")
	if !slices.Equal(pg.Folders, []string{"/data/x (read-only)"}) {
		t.Errorf("tim: %v", pg.Folders)
	}
}

// withServices adds to the access fixture an active service account and a
// removed one, both members of engineering, which logs in on dev.
func withServices(t *testing.T) string {
	t.Helper()
	dir := accessPolicy(t)
	appendFile := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		data, _ := os.ReadFile(path)
		if err := os.WriteFile(path, append(data, text...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	appendFile("people/service-accounts.yaml", "schema: 1\nservice_accounts:\n  deploy:\n    uid: 10004\n    name: \"Deploy\"\n    status: active\n"+
		"  old-robot:\n    uid: 10005\n    name: \"Old robot\"\n    status: removed\n")
	appendFile("retired-ids", "uid 10004 deploy 2026-12-17\nuid 10005 old-robot 2026-12-17\n")
	data, _ := os.ReadFile(filepath.Join(dir, "groups.yaml"))
	os.WriteFile(filepath.Join(dir, "groups.yaml"), []byte(strings.Replace(string(data), "[user:ben, user:priya, user:tim]", "[user:ben, user:deploy, user:old-robot, user:priya, user:tim]", 1)), 0o644)
	return dir
}

// A service account is in the lists like a person, marked in the text and
// listed in the JSON, and --person takes one. A removed one is in no list.
func TestAccessServiceAccounts(t *testing.T) {
	dir := withServices(t)
	r := access(t, "--dir", dir)
	if r.code != 0 {
		t.Fatalf("bunkhouse access: %s", r)
	}
	want := `tag:dev, delegated
  Machines      dev-1
  Log in        deploy (service account), priya, tim
  sudo          deploy (service account), priya, tim
  Local groups  docker: priya
  Secrets       none
  Shared        /srv/eng, group engineering: deploy (service account),
                  priya, tim
`
	if !strings.Contains(r.stdout, want) || strings.Contains(r.stdout, "old-robot") {
		t.Errorf("bunkhouse access:\n%s\nwant a part:\n%s", r.stdout, want)
	}

	r = access(t, "--dir", dir, "--json")
	var got accessReport
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.ServiceAccounts, []string{"deploy"}) || !slices.Equal(got.Tags[0].Login, []string{"deploy", "priya", "tim"}) {
		t.Errorf("--json: %s", r.stdout)
	}

	r = access(t, "--dir", dir, "--person", "deploy")
	if got := strings.ReplaceAll(r.stdout, dir, "DIR"); r.code != 0 || !strings.HasPrefix(got, `Organisation  org-7f3k2m9xq4
Accepted      DIR
Tickets       as of 2026-12-17T10:00:00Z
Account       deploy (Deploy), a service account, active

tag:dev, delegated
  Machines      dev-1
  Log in        yes
  Root          sudo
`) {
		t.Errorf("--person deploy: %s", r)
	}
	r = access(t, "--dir", dir, "--person", "old-robot")
	if r.code != 0 || !strings.Contains(r.stdout, "Account       old-robot (Old robot), a service account, removed: it is\n") || !strings.Contains(r.stdout, "old-robot may log in on no machine.\n") {
		t.Errorf("--person old-robot: %s", r)
	}
	r = access(t, "--dir", dir, "--person", "deploy", "--json")
	var person accessPersonReport
	if err := json.Unmarshal([]byte(r.stdout), &person); err != nil || !person.ServiceAccount || !person.Active || person.AdminAccount != "" {
		t.Errorf("--person deploy --json: %v %s", err, r.stdout)
	}
	r = access(t, "--dir", dir, "--person", "priya", "--json")
	if err := json.Unmarshal([]byte(r.stdout), &person); err != nil || person.ServiceAccount {
		t.Errorf("--person priya --json: %v %s", err, r.stdout)
	}
}
