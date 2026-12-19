package setup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing/sshsig"
)

// zeroID is the request id drawn from zero bytes.
const zeroID = "req-00000000000000000000000000"

// newRequestWorld is ana's organisation in local Git, as newAdminWorld
// makes it, with admin accounts for ana and omar, signed, the protected
// tag prod, where ana is a standing admin, with the machine prod-1, and
// the delegated tag dev that init made.
func newRequestWorld(t *testing.T) *adminWorld {
	t.Helper()
	w := newAdminWorld(t)
	w.must(w.command(w.dir, "", "person", "admin-key", "ana", "--key", w.writeFile("ana-admin.pub", w.anaAdmin+"\n"), "--yes"))
	w.must(w.command(w.dir, "", "person", "admin-key", "omar", "--key", w.writeFile("omar-admin.pub", w.omarAdmin+"\n"), "--yes"))
	w.must(w.command(w.dir, "", "tag", "add", "prod", "--protected", "--standing-admin", "user:ana", "--yes"))
	if dev := string(mustRead(t, filepath.Join(w.dir, "machines/dev.yaml"))); !strings.Contains(dev, "kind: delegated") {
		t.Fatalf("machines/dev.yaml:\n%s", dev)
	}
	os.WriteFile(filepath.Join(w.dir, "machines/enrolled.yaml"), []byte("schema: 1\nhosts:\n  prod-1:\n    host_key: \""+verifytest.HostKey("prod-1")+
		"\"\n    age_recipient: "+ageRecipient+"\n    tags: [tag:prod]\n    enrolled_at: 2026-12-17T09:00:00Z\n"), 0o644)
	w.must(w.command(w.dir, "", "sign", "--yes"))
	return w
}

// omar asks for admin on prod, in local Git: the request is committed on a
// branch of its own from main, alone, in its fixed form, and the command
// prints what to send an admin. main, and the branch omar was on, are as
// they were.
func TestRequestAdminLocalGit(t *testing.T) {
	w := newRequestWorld(t)
	main := w.git(w.dir, "rev-parse", "main")
	w.person, w.env["USER"] = "omar", "omar"
	w.random = bytes.NewReader(make([]byte, 26))
	r := w.must(w.command(w.dir, "", "request", "admin", "--as", "omar", "--tag", "tag:prod", "--for", "240m", "--reason", "fix the disk on prod-1"))
	for _, want := range []string{
		"Committed on bunkhouse/request-omar-prod in " + w.dir + ".",
		"Send ana this, to run in their copy of the policy:\n  bunkhouse approve omar --tag prod --for 4h --reason 'fix the disk on prod-1'\n",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("request admin does not say %q:\n%s", want, r)
		}
	}
	if strings.Contains(r.stdout, "becomes the accepted policy") {
		t.Errorf("request admin says the branch is to be merged:\n%s", r)
	}
	want := "schema: 1\nperson: \"omar\"\ntag: \"prod\"\nfor: \"4h\"\nreason: \"fix the disk on prod-1\"\nasked_at: \"2026-12-17T10:00:00Z\"\n"
	if got := w.git(w.dir, "show", "bunkhouse/request-omar-prod:requests/"+zeroID+".yaml") + "\n"; got != want {
		t.Errorf("the request file:\n%s\nwant\n%s", got, want)
	}
	if files := w.git(w.dir, "diff", "--name-status", "main", "bunkhouse/request-omar-prod"); files != "A\trequests/"+zeroID+".yaml" {
		t.Errorf("the request's branch changes:\n%s", files)
	}
	if subject := w.git(w.dir, "log", "-1", "--format=%s", "bunkhouse/request-omar-prod"); subject != "omar asks for admin on prod for 4h: fix the disk on prod-1" {
		t.Errorf("the commit: %q", subject)
	}
	if got := w.git(w.dir, "rev-parse", "main"); got != main {
		t.Error("main moved")
	}
	if branch := w.git(w.dir, "symbolic-ref", "--short", "HEAD"); branch != "main" {
		t.Errorf("the working copy is on %s", branch)
	}

	// A start, and a host for a target: a second request, on a branch of
	// its own beside the first. The approve command gives the start.
	w.random = bytes.NewReader(bytes.Repeat([]byte{1}, 26))
	r = w.must(w.command(w.dir, "", "request", "admin", "--host", "prod-1", "--for", "1d", "--reason", "upgrade", "--start", "2026-12-18T08:00:00Z"))
	if !strings.Contains(r.stdout, "bunkhouse approve omar --host prod-1 --for 1d --reason upgrade --start 2026-12-18T08:00:00Z") {
		t.Errorf("request admin --host:\n%s", r)
	}
	if got := w.git(w.dir, "show", "bunkhouse/request-omar-prod-1:requests/req-11111111111111111111111111.yaml"); !strings.Contains(got, "host: \"prod-1\"\nstart: \"2026-12-18T08:00:00Z\"\nfor: \"1d\"\n") {
		t.Errorf("the second request:\n%s", got)
	}
}

// What request admin refuses, each with what to do instead: no admin
// account, one not signed yet, a tag that is not protected or not there,
// a machine with no protected tag, more than 7 days, and no reason.
// Nothing is committed and no branch is made.
func TestRequestAdminRefusals(t *testing.T) {
	w := newRequestWorld(t)
	lenaPub, _ := w.key("lena", "id_ed25519", sshsig.KeyTypeEd25519)
	w.must(w.command(w.dir, "", "person", "add", "lena", "Lena Novak", "--key", lenaPub))
	// kim's admin key is proposed, by kim, and no admin has signed it.
	kimPub, _ := w.key("kim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, kimAdmin := w.key("kim", "id_admin", sshsig.KeyTypeEd25519)
	w.must(w.command(w.dir, "", "person", "add", "kim", "Kim Ito", "--key", kimPub))
	w.person, w.env["USER"] = "kim", "kim"
	w.must(w.command(w.dir, "", "person", "admin-key", "kim", "--key", w.writeFile("kim-admin.pub", keyLine(kimAdmin, "kim@laptop")+"\n")))
	head := w.git(w.dir, "rev-parse", "HEAD")

	w.person, w.env["USER"] = "omar", "omar"
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no admin account", []string{"--as", "lena", "--tag", "prod", "--for", "4h", "--reason", "r"}, 1,
			"you (lena) have no admin account to be given access with: an admin adds it with bunkhouse person admin-key lena --key FILE"},
		{"an admin account not signed yet", []string{"--as", "kim", "--tag", "prod", "--for", "4h", "--reason", "r"}, 1,
			"kim-admin is in people/admin-keys and not signed yet: an admin signs it first, with bunkhouse sign"},
		{"a delegated tag", []string{"--as", "omar", "--tag", "dev", "--for", "4h", "--reason", "r"}, 1,
			"the tag dev is delegated, not protected: there sudo is given in machines/dev.yaml, unsigned"},
		{"no such tag", []string{"--as", "omar", "--tag", "gpu", "--for", "4h", "--reason", "r"}, 1, "there is no tag gpu"},
		{"no such machine", []string{"--as", "omar", "--host", "gpu-1", "--for", "4h", "--reason", "r"}, 1, "there is no machine gpu-1 in machines/enrolled.yaml"},
		{"more than 7 days", []string{"--as", "omar", "--tag", "prod", "--for", "8d", "--reason", "r"}, 2,
			"--for 8d: a request asks for at most 7 days (7d), the longest a ticket runs"},
		{"7 days and a minute", []string{"--as", "omar", "--tag", "prod", "--for", "10081m", "--reason", "r"}, 2, "at most 7 days"},
		{"an empty reason", []string{"--as", "omar", "--tag", "prod", "--for", "4h", "--reason", ""}, 2, "--reason is required: say why you need root"},
		{"no reason", []string{"--as", "omar", "--tag", "prod", "--for", "4h"}, 2, "--reason is required"},
		{"a reason on two lines", []string{"--as", "omar", "--tag", "prod", "--for", "4h", "--reason", "a\nb"}, 2, "a reason is printable ASCII"},
		{"no target", []string{"--as", "omar", "--for", "4h", "--reason", "r"}, 2, "give where: --tag TAG or --host NAME, one of them"},
		{"a start that has passed", []string{"--as", "omar", "--tag", "prod", "--for", "4h", "--reason", "r", "--start", "2026-12-17T09:00:00Z"}, 2, "is not in the future"},
	} {
		r := w.command(w.dir, "", append([]string{"request", "admin"}, c.args...)...)
		if r.code != c.code || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%s: want exit %d and %q\n%s", c.name, c.code, c.want, r)
		}
	}
	if w.git(w.dir, "rev-parse", "HEAD") != head || w.git(w.dir, "status", "--porcelain") != "" {
		t.Error("something was committed or left behind")
	}
	if branches := w.git(w.dir, "branch", "--list", "bunkhouse/request-*"); branches != "" {
		t.Errorf("branches were made:\n%s", branches)
	}
}

// The loader reads back what request admin writes: RenderRequest and the
// loader agree on every key, so check passes on a request.
func TestRequestRoundTrip(t *testing.T) {
	q := load.Request{ID: zeroID, Person: "omar", Host: "prod-1", Start: time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC), For: 90 * 60,
		Reason: `a "quoted" reason`, AskedAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	path := load.RequestFile(zeroID)
	got, findings := load.ParseRequest(path, load.RenderRequest(q))
	q.Pos = load.Pos{File: path}
	if len(findings) != 0 || got != q {
		t.Errorf("read back %+v %v\nwant %+v", got, findings, q)
	}
}
