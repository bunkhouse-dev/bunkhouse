package setup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
	"bunkhouse.io/internal/signing/sshsig"
)

// zeroTicket is the approval id drawn from zero bytes.
const zeroTicket = "apr-00000000000000000000000000"

// requestPRWorld is ana's organisation on GitHub: ana is its admin, with
// lena a second one when a ticket needs two signatures, and omar a person
// with an admin account who is no admin. prod is a protected tag where ana
// is a standing admin. omar's clone has no settings of init's: its origin
// is the policy repository on github.com, which git reaches as the bare
// repository that stands for it.
type requestPRWorld struct {
	*world
	dir, bare, tmp, clone string
	lenaPub               string
}

func newRequestPRWorld(t *testing.T, twoAdmins bool) *requestPRWorld {
	t.Helper()
	w := newWorld(t)
	tmp := filepath.Join(w.root, "tmp")
	os.MkdirAll(tmp, 0o700)
	for _, v := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(v, tmp)
	}
	w.person, w.env["USER"] = "ana", "ana"
	anaPub, _ := w.key("ana", "id_ed25519", sshsig.KeyTypeEd25519)
	_, anaAdmin := w.key("ana", "id_admin", sshsig.KeyTypeEd25519)
	omarPub, _ := w.key("omar", "id_ed25519", sshsig.KeyTypeEd25519)
	_, omarAdmin := w.key("omar", "id_admin", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "ana", "policy")
	args := []string{"--yes", "--admin", "ana=" + anaPub, "--key", anaPub, "--dir", dir, "--name", "Ana Okafor"}
	var lenaPub string
	if twoAdmins {
		lenaPub, _ = w.key("lena", "id_ed25519", sshsig.KeyTypeEd25519)
		args = append(args, "--admin", "lena="+lenaPub, "--quorum", "1,1,2")
	}
	w.must(w.run(false, "", args...))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]

	// The organisation's state, written and signed in ana's copy and
	// pushed to main as a merge would leave it.
	w.must(w.command(dir, "", "person", "add", "omar", "Omar Haddad", "--key", omarPub, "--write-only"))
	w.must(w.command(dir, "", "person", "admin-key", "ana", "--key", w.writeFile("ana-admin.pub", keyLine(anaAdmin, "ana@laptop")+"\n"), "--write-only"))
	w.must(w.command(dir, "", "person", "admin-key", "omar", "--key", w.writeFile("omar-admin.pub", keyLine(omarAdmin, "omar@laptop")+"\n"), "--write-only"))
	os.WriteFile(filepath.Join(dir, "machines/prod.yaml"), []byte("schema: 1\nkind: protected\nlogin: [user:omar]\nstanding_admins: [user:ana]\n"), 0o644)
	w.must(w.command(dir, "", "sign", "--write-only", "--yes"))
	w.git(dir, "add", "-A")
	w.git(dir, "commit", "--quiet", "-m", "omar, admin accounts and prod")
	w.git(dir, "push", "--quiet", "origin", "HEAD:main")

	w.gh.Lock()
	w.gh.Tokens["gho_omar"] = &fakegithub.Token{Login: "omar", Scopes: []string{"repo"}}
	w.gh.Repos["tim/bunkhouse-policy"].Collaborators["omar"] = "write"
	w.gh.Unlock()
	clone := filepath.Join(w.root, "omar", "policy")
	w.git(w.root, "clone", "--quiet", bare, clone)
	const github = "git@github.com:tim/bunkhouse-policy.git"
	w.git(clone, "remote", "set-url", "origin", github)
	w.git(clone, "config", "url."+bare+".insteadOf", github)
	return &requestPRWorld{world: w, dir: dir, bare: bare, tmp: tmp, clone: clone, lenaPub: lenaPub}
}

// asOmar and asAna switch the person who runs the next command.
func (w *requestPRWorld) asOmar() {
	w.person, w.env["USER"], w.env["GITHUB_TOKEN"] = "omar", "omar", "gho_omar"
}

func (w *requestPRWorld) asAna() {
	w.person, w.env["USER"], w.env["GITHUB_TOKEN"] = "ana", "ana", adminToken
}

// request has omar ask for admin on prod, with the request id drawn from
// seed, and returns the pull request it opened.
func (w *requestPRWorld) request(seed byte, reason string) *fakegithub.Pull {
	w.t.Helper()
	w.asOmar()
	w.random = bytes.NewReader(bytes.Repeat([]byte{seed}, 26))
	w.must(w.command(w.clone, "", "request", "admin", "--as", "omar", "--tag", "prod", "--for", "4h", "--reason", reason))
	w.gh.Lock()
	defer w.gh.Unlock()
	pulls := w.gh.Repos["tim/bunkhouse-policy"].Pulls
	return pulls[len(pulls)-1]
}

// at is where branch is on GitHub.
func (w *requestPRWorld) at(branch string) string {
	return w.git(w.bare, "rev-parse", "refs/heads/"+branch)
}

func (w *requestPRWorld) noCopyLeft() {
	w.t.Helper()
	if left, _ := filepath.Glob(filepath.Join(w.tmp, "bunkhouse-pr-*")); len(left) != 0 {
		w.t.Errorf("temporary copies left behind: %v", left)
	}
}

// omar asks for admin on prod from his clone, which has no settings: the
// request goes on a branch of its own and a pull request with its title.
// ana sees it in status, and approve --pr shows it in plain words, with who
// holds admin on prod now, and signs the ticket that bunkhouse approve signs
// for the same request, byte for byte; the request file goes in the same
// commit, pushed to the pull request's branch, which then holds the ticket
// and nothing else.
func TestRequestAndApprovePR(t *testing.T) {
	w := newRequestPRWorld(t, false)
	w.asOmar()
	w.random = bytes.NewReader(make([]byte, 26))
	// Both approvals below issue their tickets at this one second, so
	// that they can be compared byte for byte.
	at := time.Now().Truncate(time.Second)
	w.approveNow = func() time.Time { return at }
	r := w.must(w.command(w.clone, "", "request", "admin", "--as", "omar", "--tag", "prod", "--for", "4h", "--reason", "fix the disk"))
	for _, want := range []string{
		"No settings of init's here: the request goes to tim/bunkhouse-policy, the clone's origin, with the GitHub token from GITHUB_TOKEN.",
		"Pushed bunkhouse/request-omar-prod and proposed it: https://github.com/tim/bunkhouse-policy/pull/1",
		"It grants nothing yet. ana approves it with bunkhouse approve --pr 1, then merges the pull request; or turns it down with bunkhouse approve --deny --pr 1.",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("request admin does not say %q:\n%s", want, r)
		}
	}
	w.gh.Lock()
	pr := *w.gh.Repos["tim/bunkhouse-policy"].Pulls[0]
	w.gh.Unlock()
	if pr.Title != "omar asks for admin on prod for 4h: fix the disk" || pr.Head != "bunkhouse/request-omar-prod" || pr.Base != "main" || !strings.Contains(pr.Body, "It grants nothing by itself.") {
		t.Errorf("the pull request: %+v", pr)
	}
	requested := w.at(pr.Head)
	path := "requests/" + zeroID + ".yaml"
	if files := w.git(w.bare, "diff", "--name-status", "main", requested); files != "A\t"+path {
		t.Errorf("the request's branch changes:\n%s", files)
	}

	w.asAna()
	if r := w.status(w.dir); !strings.Contains(r.stdout, "omar asks for admin on prod for 4h: fix the disk (bunkhouse/request-omar-prod) https://github.com/tim/bunkhouse-policy/pull/1; a request: to approve it, bunkhouse approve --pr 1, or --deny --pr 1") {
		t.Errorf("status:\n%s", r)
	}
	if rep := w.statusJSON(w.dir); len(rep.Pending) != 1 || rep.Pending[0].Request != path {
		t.Errorf("status --json: %+v", rep.Pending)
	}

	w.random = bytes.NewReader(make([]byte, 26))
	r = w.must(w.command(w.dir, "", "approve", "--pr", "1", "--yes"))
	for _, want := range []string{
		"Pull request 1 asks for this, in " + path + ":",
		"omar asks for root as omar-admin on the protected tag prod (now no host), for 4h from when it is approved",
		"reason: fix the disk",
		"who holds admin there now: ana-admin, standing admin of tag prod",
		"What you are about to sign: a new approval ticket.",
		"Ticket " + zeroTicket + ": 1 of the 1 admins it needs (quorum.approval) have signed.",
		"Pushed the signature to bunkhouse/request-omar-prod, the branch of pull request 1",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("approve --pr does not say %q:\n%s", want, r)
		}
	}
	approved := w.at(pr.Head)
	if parent := w.git(w.bare, "rev-parse", approved+"^"); parent != requested {
		t.Errorf("the ticket's commit follows %s, want the request's %s", parent, requested)
	}
	ticket := "approvals/" + zeroTicket + ".json"
	if files := w.git(w.bare, "diff", "--name-status", requested, approved); files != "A\t"+ticket+"\nD\t"+path {
		t.Errorf("the ticket's commit changes:\n%s", files)
	}
	if files := w.git(w.bare, "diff", "--name-status", "main", approved); files != "A\t"+ticket {
		t.Errorf("the pull request changes:\n%s", files)
	}
	if log := w.git(w.bare, "log", "-1", "--format=%B", approved); log != "Approve "+zeroTicket+" for omar-admin on tag prod, as "+zeroID+" asked\n\nWritten by bunkhouse approve --pr 1." {
		t.Errorf("the commit:\n%s", log)
	}
	w.noCopyLeft()

	// The same ticket from bunkhouse approve, with the same inputs, the
	// same clock and the same draw, in a clone of main.
	plain := filepath.Join(w.root, "ana", "plain")
	w.git(w.root, "clone", "--quiet", w.bare, plain)
	w.random = bytes.NewReader(make([]byte, 26))
	w.must(w.command(plain, "", "approve", "omar", "--tag", "prod", "--for", "4h", "--reason", "fix the disk", "--write-only", "--yes", "--dir", plain))
	if got, want := w.git(w.bare, "show", approved+":"+ticket), strings.TrimSuffix(string(mustRead(t, filepath.Join(plain, ticket))), "\n"); got != want {
		t.Errorf("approve --pr's ticket:\n%s\napprove's:\n%s", got, want)
	}
}

// What approve --pr refuses: a pull request that changes anything but its
// request file. Nothing is pushed and no copy is left. A branch that moves
// while ana reads the request: nothing is pushed. Then ana turns the
// request down: the pull request is closed with her comment, and no
// ticket is written.
func TestApprovePRRefusalsAndDeny(t *testing.T) {
	w := newRequestPRWorld(t, false)

	// omar's request, with a change to people/people.yaml beside it.
	w.asOmar()
	w.git(w.clone, "switch", "--quiet", "-c", "omar/more")
	q := load.Request{Person: "omar", Tag: "prod", For: 4 * 3600, Reason: "fix the disk", AskedAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	os.MkdirAll(filepath.Join(w.clone, "requests"), 0o755)
	os.WriteFile(filepath.Join(w.clone, load.RequestFile("req-11111111111111111111111111")), load.RenderRequest(q), 0o644)
	people := filepath.Join(w.clone, "people/people.yaml")
	os.WriteFile(people, append(mustRead(t, people), "# and this\n"...), 0o644)
	w.git(w.clone, "add", "-A")
	w.git(w.clone, "commit", "--quiet", "-m", "omar asks for admin on prod for 4h: fix the disk")
	w.git(w.clone, "push", "--quiet", "origin", "omar/more")
	w.git(w.clone, "switch", "--quiet", "main")
	more := w.openPull("omar asks for admin on prod for 4h: fix the disk", "omar/more", "main")
	before := w.at("omar/more")

	w.asAna()
	r := w.command(w.dir, "", "approve", "--pr", fmt.Sprint(more.Number), "--yes")
	if r.code != 1 || !strings.Contains(r.stderr, "pull request 1 is not a request: a request changes only its request file, requests/<request_id>.yaml, which it adds, and this one changes people/people.yaml, requests/req-11111111111111111111111111.yaml") {
		t.Errorf("a request with more: %s", r)
	}
	if r := w.command(w.dir, "", "approve", "--deny", "--pr", "1", "--yes"); r.code != 1 || !strings.Contains(r.stderr, "a request changes only its request file") {
		t.Errorf("--deny on a request with more: %s", r)
	}
	if w.at("omar/more") != before {
		t.Error("the branch moved")
	}
	w.noCopyLeft()

	// A real request, whose branch omar pushes to while ana reads it.
	pr := w.request(2, "fix the disk")
	requested := w.at(pr.Head)
	w.asOmar()
	w.git(w.clone, "fetch", "--quiet", "origin")
	other := filepath.Join(w.root, "omar", "other")
	w.git(w.root, "clone", "--quiet", "--branch", pr.Head, w.bare, other)
	file := filepath.Join(other, "requests/req-22222222222222222222222222.yaml")
	os.WriteFile(file, bytes.Replace(mustRead(t, file), []byte("fix the disk"), []byte("fix the disk, today"), 1), 0o644)
	w.git(other, "commit", "--quiet", "-am", "today")
	moved := w.git(other, "rev-parse", "HEAD")
	w.asAna()
	w.random = nil
	r = w.commandIn(context.Background(), w.dir, &stdinThen{before: func() { w.git(other, "push", "--quiet", "origin", pr.Head) }, answer: strings.NewReader("y\n")},
		"approve", "--pr", fmt.Sprint(pr.Number))
	if r.code != 1 || !strings.Contains(r.stderr, fmt.Sprintf("the branch of pull request %d, %s, moved while this ran: nothing was pushed. Run bunkhouse approve --pr %d again", pr.Number, pr.Head, pr.Number)) {
		t.Errorf("the branch moved: %s", r)
	}
	if got := w.at(pr.Head); got != moved || got == requested {
		t.Errorf("the branch is at %s, want %s", got, moved)
	}
	w.noCopyLeft()

	// ana turns it down.
	r = w.must(w.command(w.dir, "", "approve", "--deny", "--pr", fmt.Sprint(pr.Number), "--reason", "not this week", "--yes"))
	comment := "Turned down by ana, with bunkhouse approve --deny: not this week"
	if !strings.Contains(r.stdout, "omar asks for root as omar-admin on the protected tag prod, for 4h.\n  reason: fix the disk, today") ||
		!strings.Contains(r.stdout, fmt.Sprintf("Closed pull request %d, with the comment: %s\nNo ticket was signed.", pr.Number, comment)) {
		t.Errorf("approve --deny:\n%s", r)
	}
	w.gh.Lock()
	closed := *pr
	w.gh.Unlock()
	if closed.State != "closed" || closed.Merged || len(closed.Comments) != 1 || closed.Comments[0] != comment {
		t.Errorf("the pull request: %+v", closed)
	}
	if w.at(pr.Head) != moved {
		t.Error("--deny pushed to the branch")
	}
	if r := w.command(w.dir, "", "approve", "--pr", fmt.Sprint(pr.Number), "--yes"); r.code != 1 || !strings.Contains(r.stderr, "is closed") {
		t.Errorf("approve after --deny: %s", r)
	}

	// Usage: --pr takes nothing a request gives, and --deny needs --pr.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"approve", "--pr", "1", "--tag", "prod"}, "--pr takes the account, the target and the time from the request"},
		{[]string{"approve", "omar", "--pr", "1"}, "--pr takes the account, the target and the time from the request"},
		{[]string{"approve", "--pr", "1", "--reason", "x"}, "--reason goes with --deny"},
		{[]string{"approve", "--deny", "--reason", "x"}, "--deny turns down the request in a pull request: give --pr NUMBER"},
		{[]string{"approve", "--pr", "1", "--dir", w.dir}, "it takes no --dir"},
	} {
		if r := w.command(w.dir, "", c.args...); r.code != 2 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %s", c.args, r)
		}
	}
}

// With two signatures needed on a ticket, approve --pr signs once and says
// who co-signs, by the same pull request; approve --cosign --pr adds the
// second signature on the branch, and the request stays gone.
func TestApprovePRCosign(t *testing.T) {
	w := newRequestPRWorld(t, true)
	pr := w.request(0, "fix the disk")
	w.asAna()
	w.random = bytes.NewReader(make([]byte, 26))
	r := w.must(w.command(w.dir, "", "approve", "--pr", fmt.Sprint(pr.Number), "--yes"))
	if !strings.Contains(r.stdout, "Ticket "+zeroTicket+": 1 of the 2 admins it needs (quorum.approval) have signed.") ||
		!strings.Contains(r.stdout, fmt.Sprintf("A co-signer runs: bunkhouse approve --cosign %s --pr %d\n", zeroTicket, pr.Number)) {
		t.Errorf("approve --pr:\n%s", r)
	}
	signed := w.at(pr.Head)
	r = w.must(w.command(w.dir, "", "approve", "--cosign", zeroTicket, "--pr", fmt.Sprint(pr.Number), "--key", w.lenaPub, "--yes"))
	cosigned := w.at(pr.Head)
	if !strings.Contains(r.stdout, "Ticket "+zeroTicket+": 2 of the 2 admins") || w.git(w.bare, "rev-parse", cosigned+"^") != signed {
		t.Errorf("approve --cosign --pr:\n%s", r)
	}
	ticket := "approvals/" + zeroTicket + ".json"
	if files := w.git(w.bare, "diff", "--name-only", signed, cosigned); files != ticket {
		t.Errorf("the co-signature changes:\n%s", files)
	}
	if sig := w.git(w.bare, "show", cosigned+":"+ticket); !regexp.MustCompile(`"admin": "ana"[\s\S]*"admin": "lena"`).MatchString(sig) {
		t.Errorf("the ticket:\n%s", sig)
	}
	if files := w.git(w.bare, "diff", "--name-status", "main", cosigned); files != "A\t"+ticket {
		t.Errorf("the pull request changes:\n%s", files)
	}
	w.noCopyLeft()
}

// approve --pr and approve --cosign --pr hold nothing in their copy while
// they ask, and an interrupt there removes it.
func TestApprovePRLetsGoBeforeAsking(t *testing.T) {
	w := newRequestPRWorld(t, true)
	pr := w.request(0, "fix the disk")
	requested := w.at(pr.Head)
	w.asAna()
	w.random = bytes.NewReader(make([]byte, 26))
	(&atTheQuestion{tmp: w.tmp}).interrupt(t, w.world, w.dir, "approve", "--pr", fmt.Sprint(pr.Number))
	w.noCopyLeft()
	if w.at(pr.Head) != requested {
		t.Error("the interrupted approval was pushed")
	}

	w.random = bytes.NewReader(make([]byte, 26))
	w.must(w.command(w.dir, "", "approve", "--pr", fmt.Sprint(pr.Number), "--yes"))
	signed := w.at(pr.Head)
	(&atTheQuestion{tmp: w.tmp}).interrupt(t, w.world, w.dir, "approve", "--cosign", zeroTicket, "--pr", fmt.Sprint(pr.Number), "--key", w.lenaPub)
	w.noCopyLeft()
	if w.at(pr.Head) != signed {
		t.Error("the interrupted co-signature was pushed")
	}
}
