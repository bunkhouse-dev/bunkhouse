package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/build"
	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/checkcmd"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// secretWorld is an organisation on local Git with what the secret
// commands need: tim, an admin; sarah and priya; the group ml-research
// (priya, sarah, tim); the protected tags gpu (gpu-1) and inference
// (inf-1, admin-only); and laptop keys for tim and sarah, made with
// bunkhouse secret key.
type secretWorld struct {
	*world
	dir        string
	anchor     signing.Anchor
	bundleSeed ed25519.PrivateKey
	sd         secretDeps
}

func newSecretWorld(t *testing.T) *secretWorld {
	t.Helper()
	w := newWorld(t)
	w.clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	priyaPub, _ := w.key("priya", "id_ed25519", sshsig.KeyTypeEd25519)
	_, seed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sw := &secretWorld{world: w, dir: filepath.Join(w.root, "policy"), bundleSeed: seed}
	sw.sd = secretDeps{viewDir: filepath.Join(w.root, "views"), viewOwner: uint32(os.Getuid()), ssh: func(context.Context, string, []string, io.Writer) ([]byte, error) {
		return nil, fmt.Errorf("no ssh in this test")
	}, privateDir: secrets.HasPrivateDir}
	r := w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", sw.dir, "--name", "Ana Okafor",
		"--bundle-key", "build-1="+bundlekey.Public(seed)))
	if sw.anchor, err = signing.ParseAnchor(anchorRE.FindString(r.stdout)); err != nil {
		t.Fatalf("%v\n%s", err, r)
	}
	t.Setenv("BUNKHOUSE_ANCHOR", sw.anchor.String())
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub, "--group", "ml-research"))
	w.must(w.command("", "", "person", "add", "priya", "Priya", "--key", priyaPub, "--group", "ml-research"))
	groups := string(mustRead(t, filepath.Join(sw.dir, "groups.yaml")))
	groups = regexp.MustCompile(`(ml-research:\n    gid: [0-9]+\n    members: \[[^\]]*)\]`).ReplaceAllString(groups, "$1, user:tim]")
	sw.write("groups.yaml", groups)
	sw.write("machines/gpu.yaml", "schema: 1\nkind: protected\nlogin: [group:ml-research]\n")
	sw.write("machines/inference.yaml", "schema: 1\nkind: protected\nadmin_only: true\n")
	w.git(sw.dir, "add", "-A")
	w.git(sw.dir, "commit", "-q", "-m", "Tags and tim in ml-research")
	w.must(w.command(sw.dir, "", "sign", "--yes"))
	sw.accept("gpu-1", "gpu")
	sw.accept("inf-1", "inference")
	sw.must(sw.secret("", "key"))
	sw.as("sarah", func() { sw.must(sw.secret("", "key", "--user", "sarah")) })
	return sw
}

// write writes a file of the policy directory.
func (sw *secretWorld) write(path, content string) {
	sw.t.Helper()
	p := filepath.Join(sw.dir, filepath.FromSlash(path))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		sw.t.Fatal(err)
	}
}

// accept enrolls a machine whose identity is buildtest.Identity(name).
func (sw *secretWorld) accept(name, tag string) result {
	sw.t.Helper()
	id := buildtest.Identity(sw.t, name)
	entry := fmt.Sprintf("  %s:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:%s]\n    enrolled_at: %s\n",
		name, id.HostKey(), id.AgeRecipient(), tag, sw.clock().Format(time.RFC3339))
	from := sw.writeFile(name+".entry", entry)
	return sw.must(sw.command(sw.dir, "", "machine", "accept", "--from", from, "--yes"))
}

// as runs f as another person: their configuration directory and login.
func (sw *secretWorld) as(person string, f func()) {
	was, user := sw.person, sw.env["USER"]
	sw.person, sw.env["USER"] = person, person
	defer func() { sw.person, sw.env["USER"] = was, user }()
	f()
}

// secret runs bunkhouse secret ARGS in the policy directory, with stdin.
func (sw *secretWorld) secret(stdin string, args ...string) result {
	sw.t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	code := sw.secretIn(env, sw.deps(false), args...)
	return result{code, stdout.String(), stderr.String()}
}

// secretIn runs bunkhouse secret ARGS in the policy directory, in env and
// with d, and returns its exit code.
func (sw *secretWorld) secretIn(env *cli.Env, d deps, args ...string) int {
	sw.t.Helper()
	sw.t.Setenv("XDG_CONFIG_HOME", sw.config())
	sw.t.Setenv("APPDATA", sw.config())
	sw.t.Setenv("HOME", sw.home())
	sw.t.Setenv("USERPROFILE", sw.home())
	sw.t.Chdir(sw.dir)
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{secretCommand(d, sw.sd), machineCommand(d), signCommand(d), checkcmd.Command()}}
	return p.Run(context.Background(), env, append([]string{"secret"}, args...))
}

// laptop is the laptop key a person made with bunkhouse secret key.
func (sw *secretWorld) laptop(person string) *agex25519.Identity {
	sw.t.Helper()
	matches, _ := filepath.Glob(filepath.Join(sw.root, person, "config", "bunkhouse", "age", "*.key"))
	if len(matches) != 1 {
		sw.t.Fatalf("%s's laptop keys: %v", person, matches)
	}
	data := mustRead(sw.t, matches[0])
	for l := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(l, "AGE-SECRET-KEY-") {
			id, err := agex25519.ParseIdentity(l)
			if err != nil {
				sw.t.Fatal(err)
			}
			return id
		}
	}
	sw.t.Fatalf("no key in %s", matches[0])
	return nil
}

// host is a machine's age key.
func host(t *testing.T, name string) *agex25519.Identity {
	id, err := agex25519.ParseIdentity(buildtest.Identity(t, name).AgeIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// file parses the secret file of name.
func (sw *secretWorld) file(name string) *sopsfile.File {
	sw.t.Helper()
	f, err := sopsfile.Parse(mustRead(sw.t, filepath.Join(sw.dir, "secrets", name+".sops.yaml")))
	if err != nil {
		sw.t.Fatalf("secrets/%s.sops.yaml: %v", name, err)
	}
	return f
}

// opens reports whether the secret file of name opens with id, and its
// value.
func (sw *secretWorld) opens(name string, id sopsfile.Unwrapper) (string, bool) {
	sw.t.Helper()
	doc, err := sopsfile.Open(sw.file(name), id)
	if err != nil {
		return "", false
	}
	return string(doc.Value), true
}

// clean fails the test when the working copy has changes left.
func (sw *secretWorld) clean(what string) {
	sw.t.Helper()
	if st := sw.git(sw.dir, "status", "--porcelain"); st != "" {
		sw.t.Errorf("%s left behind:\n%s", what, st)
	}
}

func contains(t *testing.T, r result, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(r.stdout+r.stderr, want) {
			t.Errorf("no %q in:\n%s", want, r)
		}
	}
}

// As an admin, add is one flow: the summary, the signature, the value and
// the file, committed. The file opens with the machine's key and each
// member's laptop key and nobody else's; check passes the tree and build
// carries the file. Review finding cli H10, for secrets.
func TestReviewCliH10Secret(t *testing.T) {
	sw := newSecretWorld(t)
	value := sw.writeFile("hf.txt", "hf_first")
	r := sw.must(sw.secret("", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--env", "HF_TOKEN", "--from-file", value, "--yes"))
	contains(t, r,
		"hf-token:\n  Machines: gpu-1 (tag:gpu)\n  Readers: root, and the group ml-research: priya, sarah, tim\n  Laptop keys: sarah, tim\n  No laptop key (reads it on the machines only): priya\n  Variable: HF_TOKEN",
		"Machines that gain it: gpu-1", "People who gain it: priya, sarah, tim",
		"hf-token is signed and its value written.", "Committed on main",
		"The next build publishes it, and the machines pick it up within minutes.")
	sw.clean("add")
	if log := sw.git(sw.dir, "log", "-1", "--format=%s"); log != "Add the secret hf-token" {
		t.Errorf("commit %q", log)
	}
	for _, id := range []struct {
		name string
		key  sopsfile.Unwrapper
		want bool
	}{{"gpu-1", host(t, "gpu-1"), true}, {"tim", sw.laptop("tim"), true}, {"sarah", sw.laptop("sarah"), true}, {"inf-1", host(t, "inf-1"), false}} {
		if v, ok := sw.opens("hf-token", id.key); ok != id.want || ok && v != "hf_first" {
			t.Errorf("%s opens it: %v %q", id.name, ok, v)
		}
	}
	if n := len(sw.file("hf-token").Age); n != 3 {
		t.Errorf("%d wrappings", n)
	}

	// bunkhouse check passes the tree.
	r = sw.must(sw.secret("", "list"))
	contains(t, r, "File: written for its expected recipients", "You: your laptop key can read it (bunkhouse secret get hf-token)")
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	if code := (&cli.Program{Name: "bunkhouse", Commands: []cli.Command{checkcmd.Command()}}).Run(context.Background(), env, []string{"check", "--dir", sw.dir, "--base-ref", "main"}); code != cli.ExitOK {
		t.Fatalf("check: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}

	// build carries the file, and a host accepts the bundle.
	keyFile := sw.writeFile("bundle.key", base64.StdEncoding.EncodeToString(sw.bundleSeed.Seed()))
	out := filepath.Join(sw.root, "published")
	os.MkdirAll(out, 0o755)
	stdout.Reset()
	stderr.Reset()
	if code := (&cli.Program{Name: "bunkhouse", Commands: build.Commands()}).Run(context.Background(), env, []string{"build", "--policy", sw.dir, "--publish", "dir:" + out, "--first-publish",
		"--anchor", sw.anchor.String(), "--bundle-key-file", keyFile}); code != cli.ExitOK {
		t.Fatalf("build: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
	wall := time.Now().Unix()
	c, err := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.NoTickets{}}.Verify(mustRead(t, filepath.Join(out, "bundle.json")), verify.State{
		Pin:  sw.anchor.Pin(),
		Held: verify.Held{Hash: sw.anchor.SnapshotHash, PolicySerial: sw.anchor.PolicySerial},
	}, wall, wall)
	if err != nil {
		t.Fatalf("the host refuses the bundle: %v", err)
	}
	want := mustRead(t, filepath.Join(sw.dir, "secrets/hf-token.sops.yaml"))
	if i := slices.IndexFunc(c.Payload.Secrets, func(s outer.Secret) bool { return s.Name == "hf-token" }); i < 0 || !bytes.Equal(c.Payload.Secrets[i].SOPS, want) {
		t.Errorf("the bundle's secrets: %v", c.Payload.Secrets)
	}
}

// get, set, edit and list, on the secret's value.
func TestSecretValue(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf_first", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	if r := sw.must(sw.secret("", "get", "hf-token")); r.stdout != "hf_first" {
		t.Errorf("get: %q", r.stdout)
	}
	// set: from standard input, no signature.
	r := sw.must(sw.secret("hf_second", "set", "hf-token"))
	contains(t, r, "hf-token is encrypted for the machines gpu-1 and the laptop keys of sarah, tim.", "Committed on main")
	sw.clean("set")
	if r := sw.must(sw.as2("sarah", "get", "hf-token")); r.stdout != "hf_second" {
		t.Errorf("sarah gets %q", r.stdout)
	}

	// edit: the editor sees the value in a private file, which is gone
	// afterwards.
	record := filepath.Join(sw.root, "record")
	script := sw.writeFile("editor.sh", "#!/bin/sh\nprintf '%s\\n' \"$1\" > \""+record+"\"\nstat -c '%a' \"$1\" >> \""+record+"\"\nprintf '_edited' >> \"$1\"\n")
	sw.env["EDITOR"] = "sh " + script
	if runtime.GOOS == "windows" {
		// Windows has no stat; the file's access list is checked in
		// internal/localfile.
		ps := sw.writeFile("editor.ps1", "param($p)\n[IO.File]::WriteAllText('"+record+"', $p)\n[IO.File]::AppendAllText($p, '_edited')\n")
		sw.env["EDITOR"] = `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "` + ps + `"`
	}
	r = sw.secret("", "edit", "hf-token", "x")
	if r.code != cli.ExitUsage {
		t.Errorf("edit with two names: %s", r)
	}
	r = sw.secret("", "edit", "hf-token")
	if r.code != 0 && strings.Contains(r.stderr, "no private directory in memory") {
		t.Skip(r.stderr)
	}
	sw.must(r)
	contains(t, r, "may keep swap or backup files elsewhere", "hf-token is encrypted for")
	if v, _ := sw.opens("hf-token", sw.laptop("tim")); v != "hf_second_edited" {
		t.Errorf("edited value %q", v)
	}
	rec := strings.Split(string(mustRead(t, record)), "\n")
	if runtime.GOOS != "windows" && (len(rec) < 2 || rec[1] != "600") {
		t.Errorf("the private file: %q", rec)
	}
	if _, err := os.Stat(filepath.Dir(rec[0])); !os.IsNotExist(err) {
		t.Errorf("the private directory is still there: %v", err)
	}

	// A root-only secret: only its machines.
	sw.must(sw.secret("deploy", "add", "models-deploy-key", "--tags", "inference", "--yes"))
	if got := sw.file("models-deploy-key").Recipients(); !slices.Equal(got, []string{buildtest.Identity(t, "inf-1").AgeRecipient()}) {
		t.Errorf("root-only recipients %v", got)
	}
	r = sw.secret("", "get", "models-deploy-key")
	contains(t, r, "nobody away from its machines can read models-deploy-key, which is root-only: give the new value with bunkhouse secret set models-deploy-key")

	r = sw.must(sw.secret("", "list"))
	contains(t, r, "models-deploy-key:\n  Machines: inf-1 (tag:inference)\n  Readers: root on those machines only\n  File: written for its expected recipients")
	r = sw.must(sw.secret("", "list", "--host", "inf-1"))
	if strings.Contains(r.stdout, "hf-token") {
		t.Errorf("list --host inf-1:\n%s", r)
	}
}

// as2 runs a secret command as another person.
func (sw *secretWorld) as2(person string, args ...string) result {
	var r result
	sw.as(person, func() { r = sw.secret("", args...) })
	return r
}

// A person who cannot sign proposes the entry; once an admin signs it,
// set writes the value. C1: "If the entry was changed and not yet signed,
// the tool stops and says to sign first."
func TestSecretTwoSteps(t *testing.T) {
	sw := newSecretWorld(t)
	r := sw.must(sw.as2("sarah", "add", "wandb-key", "--tags", "gpu", "--group", "ml-research"))
	contains(t, r, "Machines: gpu-1 (tag:gpu)", "An admin signs this change. Then run bunkhouse secret set wandb-key on it; the value is kept nowhere until then.")
	if _, err := os.Stat(filepath.Join(sw.dir, "secrets/wandb-key.sops.yaml")); !os.IsNotExist(err) {
		t.Errorf("a file was written: %v", err)
	}
	r = sw.as2("sarah", "set", "wandb-key")
	contains(t, r, "wandb-key's entry changed and is not signed: run bunkhouse sign, or ask an admin")
	sw.must(sw.command(sw.dir, "", "sign", "--yes"))
	var set result
	sw.as("sarah", func() { set = sw.secret("w_value", "set", "wandb-key") })
	sw.must(set)
	if v, ok := sw.opens("wandb-key", sw.laptop("tim")); !ok || v != "w_value" {
		t.Errorf("tim opens %q %v", v, ok)
	}
}

// grant and revoke carry the value over when this laptop can read it;
// revoke says to rotate; a root-only secret's value is asked for.
func TestSecretGrantRevoke(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	r := sw.must(sw.secret("", "grant", "hf-token", "tag:inference", "--yes"))
	contains(t, r, "Machines that gain it: inf-1")
	if v, ok := sw.opens("hf-token", host(t, "inf-1")); !ok || v != "hf" {
		t.Errorf("inf-1 opens %q %v", v, ok)
	}
	r = sw.must(sw.secret("", "revoke", "hf-token", "group:ml-research", "--yes"))
	contains(t, r, "People who lose it: priya, sarah, tim", "Their sessions on gpu-1, inf-1 end when those machines apply this change.",
		"Whoever could read hf-token may have kept a copy: bunkhouse secret rotate hf-token.")
	if _, ok := sw.opens("hf-token", sw.laptop("sarah")); ok {
		t.Error("sarah still opens it")
	}
	if v, ok := sw.opens("hf-token", host(t, "gpu-1")); !ok || v != "hf" {
		t.Errorf("gpu-1 opens %q %v", v, ok)
	}
	sw.clean("revoke")
	// Root-only now: nobody here can carry it, so the value is asked for.
	r = sw.secret("", "grant", "hf-token", "group:ml-research", "--yes")
	contains(t, r, "hf-token is root-only, so nobody away from its machines can read it: give the value with --from-file")
	sw.clean("a refused grant")
	value := sw.writeFile("hf.txt", "hf")
	sw.must(sw.secret("", "grant", "hf-token", "group:ml-research", "--yes", "--from-file", value))
	if v, ok := sw.opens("hf-token", sw.laptop("sarah")); !ok || v != "hf" {
		t.Errorf("sarah opens %q %v", v, ok)
	}
	for _, tc := range []struct{ args, want []string }{
		{[]string{"grant", "hf-token", "group:ml-reserch"}, []string{"there is no group ml-reserch; did you mean ml-research?"}},
		{[]string{"grant", "hf-token", "tag:gpu-1"}, []string{"secrets go to tags, not machines. gpu-1 has tag gpu, which reaches no other machine yet"}},
		{[]string{"revoke", "hf-token", "tag:nope"}, []string{"hf-token does not go to tag:nope"}},
	} {
		r := sw.secret("", append(tc.args, "--yes")...)
		if r.code == 0 {
			t.Errorf("%v: %s", tc.args, r)
		}
		contains(t, r, tc.want...)
	}
	sw.clean("refusals")
}

// machine accept and remove sync the secrets on the machine's tags in the
// same change; a root-only one is resealed on a machine once the change is
// built.
func TestSecretMachines(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	sw.must(sw.secret("root", "add", "gpu-root", "--tags", "gpu", "--yes"))
	r := sw.accept("gpu-2", "gpu")
	contains(t, r, "Encrypted again for gpu-2, in this change: hf-token.",
		"gpu-root is root-only, so it is resealed on one of its machines, and they hold the accepted policy",
		"run bunkhouse secret sync gpu-root")
	sw.clean("accept")
	if v, ok := sw.opens("hf-token", host(t, "gpu-2")); !ok || v != "hf" {
		t.Errorf("gpu-2 opens hf-token: %q %v", v, ok)
	}
	if log := sw.git(sw.dir, "show", "--stat", "--format=%s", "HEAD"); !strings.Contains(log, "secrets/hf-token.sops.yaml") || !strings.Contains(log, "machines/enrolled.yaml") {
		t.Errorf("not one change:\n%s", log)
	}

	// The reseal: on gpu-1, which the file was written for, as tim-admin.
	var called []string
	snap := sw.snapshot()
	sw.sd.ssh = func(_ context.Context, dest string, args []string, _ io.Writer) ([]byte, error) {
		called = append(called, dest+" "+strings.Join(args, " "))
		doc, err := sopsfile.Open(sw.file("gpu-root"), host(t, strings.TrimPrefix(dest, "tim-admin@")))
		if err != nil {
			return nil, err
		}
		return sopsfile.Seal(*doc, []string{buildtest.Identity(t, "gpu-1").AgeRecipient(), buildtest.Identity(t, "gpu-2").AgeRecipient()}, time.Now())
	}
	r = sw.must(sw.secret("", "sync", "gpu-root"))
	contains(t, r, "gpu-root: resealed on gpu-1 for the machines gpu-1, gpu-2.")
	if len(called) != 1 || called[0] != "tim-admin@gpu-1 sudo bunkhoused secret reseal gpu-root --snapshot "+snap.Hash.String() {
		t.Errorf("ssh: %q", called)
	}
	if v, ok := sw.opens("gpu-root", host(t, "gpu-2")); !ok || v != "root" {
		t.Errorf("gpu-2 opens gpu-root: %q %v", v, ok)
	}
	r = sw.must(sw.secret("", "sync", "gpu-root"))
	contains(t, r, "gpu-root is up to date")

	// A machine that writes for other recipients is refused.
	sw.sd.ssh = func(context.Context, string, []string, io.Writer) ([]byte, error) {
		return sopsfile.Seal(sopsfile.Document{Scope: signing.Hash{}, Value: []byte("x")}, []string{buildtest.Identity(t, "inf-1").AgeRecipient()}, time.Now())
	}
	sw.accept("gpu-4", "gpu")
	r = sw.secret("", "sync", "gpu-root", "--via", "gpu-1")
	if r.code == 0 {
		t.Errorf("a file for others was kept: %s", r)
	}
	contains(t, r, "gpu-1 wrote a file for other recipients than the signed snapshot gives")
	sw.clean("a refused reseal")

	r = sw.must(sw.command(sw.dir, "", "machine", "remove", "gpu-2", "--yes"))
	contains(t, r, "Encrypted again without gpu-2, in this change: hf-token.", "gpu-2 could read gpu-root, hf-token. Rotate these if the machine is not trusted any more")
	if _, ok := sw.opens("hf-token", host(t, "gpu-2")); ok {
		t.Error("gpu-2 still opens hf-token")
	}
}

// snapshot is the policy directory's signed snapshot.
func (sw *secretWorld) snapshot() *signing.Snapshot {
	sw.t.Helper()
	env, err := signed.ReadSnapshot(mustRead(sw.t, filepath.Join(sw.dir, signed.SnapshotFile)))
	if err != nil {
		sw.t.Fatal(err)
	}
	s, err := signing.ParseSnapshot(env.Payload)
	if err != nil {
		sw.t.Fatal(err)
	}
	return s
}

// rotate, remove and rotation-checklist.
func TestSecretRotateRemove(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	r := sw.must(sw.secret("", "rotation-checklist", "sarah"))
	contains(t, r, "hf-token:\n  How: member of ml-research; their laptop key is among its file's recipients\n  Rotate: bunkhouse secret rotate hf-token")
	r = sw.must(sw.secret("hf2", "rotate", "hf-token", "--yes"))
	contains(t, r, "Generation 1 to 2: every earlier file stops being delivered", "hf-token is rotated")
	if !strings.Contains(string(mustRead(t, filepath.Join(sw.dir, "secrets/access.yaml"))), "generation: 2") {
		t.Error("generation")
	}
	if v, _ := sw.opens("hf-token", sw.laptop("tim")); v != "hf2" {
		t.Errorf("rotated value %q", v)
	}
	r = sw.must(sw.secret("", "remove", "hf-token", "--yes"))
	contains(t, r, "hf-token, removed:", "Machines that lose it: gpu-1", "hf-token is removed.")
	if _, err := os.Stat(filepath.Join(sw.dir, "secrets/hf-token.sops.yaml")); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	sw.clean("remove")
	r = sw.must(sw.secret("", "list"))
	contains(t, r, "hf-token: removed")
}

// The refusals of PLAN, section 1.3, each naming the secret and the fix.
func TestSecretRefusals(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	sw.must(sw.secret("aws", "add", "aws-research", "--tags", "gpu", "--group", "ml-research", "--yes"))
	big := sw.writeFile("big", strings.Repeat("x", 1<<20))
	for _, tc := range []struct {
		stdin string
		args  []string
		want  string
	}{
		{"", []string{"set", "hf-token", "--from-file", big}, "the value of hf-token is"},
		{"v", []string{"add", "x", "--tags", "gpu-1", "--yes"}, "secrets go to tags, not machines. gpu-1 has tag gpu"},
		{"v", []string{"add", "x", "--tags", "gpu", "--group", "ml-reserch", "--yes"}, "did you mean ml-research?"},
		{"v", []string{"add", "x", "--tags", "gpu"}, "the value comes on standard input, so the question before signing cannot: give --yes"},
		{"", []string{"get", "hf-tokn"}, "did you mean hf-token?"},
		{"", []string{"set", "hf-token", "--value", "x"}, "flag provided but not defined: -value"},
	} {
		r := sw.secret(tc.stdin, tc.args...)
		if r.code == 0 {
			t.Errorf("%v: %s", tc.args, r)
		}
		contains(t, r, tc.want)
	}
	sw.clean("refusals")

	// A planted file: aws-research's file under hf-token's name. get and
	// sync refuse it.
	planted := mustRead(t, filepath.Join(sw.dir, "secrets/aws-research.sops.yaml"))
	sw.write("secrets/hf-token.sops.yaml", string(planted))
	sw.git(sw.dir, "commit", "-q", "-am", "planted")
	for _, args := range [][]string{{"get", "hf-token"}, {"sync", "hf-token"}} {
		r := sw.secret("", args...)
		if r.code == 0 || strings.Contains(r.stdout, "aws") {
			t.Errorf("%v: %s", args, r)
		}
		contains(t, r, "was not written for hf-token's signed entry", "bunkhouse secret set hf-token")
	}

	// A stale copy: an older state, which the tools' memory is past.
	old := filepath.Join(sw.root, "old")
	sw.git(sw.root, "clone", "-q", sw.dir, old)
	sw.git(old, "remote", "remove", "origin")
	sw.git(old, "reset", "-q", "--hard", "HEAD~4")
	sw.t.Chdir(old)
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader("v"), Stdout: &stdout, Stderr: &stderr}
	d := sw.deps(false)
	code := (&cli.Program{Name: "bunkhouse", Commands: []cli.Command{secretCommand(d, sw.sd)}}).Run(context.Background(), env, []string{"secret", "set", "hf-token", "--dir", old})
	if code == 0 || !strings.Contains(stderr.String(), "update your copy of the policy directory") {
		t.Errorf("a stale copy: %d\n%s%s", code, stdout.String(), stderr.String())
	}
}

// Where changes are reviewed, a command makes its change on a branch of its
// own from the accepted policy, pushes it, and says who reviews it.
func TestSecretReviewed(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	bare := filepath.Join(sw.root, "remote.git")
	sw.git(sw.root, "clone", "-q", "--bare", sw.dir, bare)
	clone := filepath.Join(sw.root, "sarah", "policy")
	sw.git(sw.root, "clone", "-q", bare, clone)

	r := sw.must(sw.as2("sarah", "set", "hf-token", "--dir", clone, "--from-file", sw.writeFile("v", "hf_new")))
	contains(t, r, "Pushed the branch bunkhouse/set-hf-token: open a pull request for it into main.",
		"Someone with merge rights reviews it. After the merge the next build publishes it")
	if b := sw.git(clone, "symbolic-ref", "--short", "HEAD"); b != "main" {
		t.Errorf("left on %s", b)
	}
	data := sw.git(bare, "show", "bunkhouse/set-hf-token:secrets/hf-token.sops.yaml")
	f, err := sopsfile.Parse([]byte(data + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := sopsfile.Open(f, sw.laptop("tim")); err != nil || string(doc.Value) != "hf_new" {
		t.Errorf("the proposed file: %v", err)
	}

	r = sw.must(sw.as2("sarah", "add", "wandb-key", "--tags", "gpu", "--dir", clone))
	contains(t, r, "Pushed the branch bunkhouse/secret-wandb-key", "An admin signs this change. Then run bunkhouse secret set wandb-key on it")
}

// A person whose copy of the policy is on the default branch, with nothing
// of their own, and behind the accepted policy, as after someone else's
// change was merged, works from the accepted policy: the copy is brought up
// to it, as git pull would, and is not refused as a change that needs
// signing again. Found by the end-to-end test.
func TestSecretStaleCopy(t *testing.T) {
	sw := newSecretWorld(t)
	bare := filepath.Join(sw.root, "policy.git")
	sw.git(sw.root, "init", "-q", "--bare", "-b", "main", bare)
	sw.git(sw.dir, "remote", "add", "origin", bare)
	sw.git(sw.dir, "push", "-q", "-u", "origin", "main")
	clone := filepath.Join(sw.root, "sarah-policy")
	sw.git(sw.root, "clone", "-q", bare, clone)
	sw.must(sw.secret("v1", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	if got := sw.git(bare, "show", "main:secrets/access.yaml"); !strings.Contains(got, "hf-token") {
		t.Fatalf("the secret did not reach origin:\n%s", got)
	}
	r := sw.as2("sarah", "list", "--dir", clone)
	sw.must(r)
	contains(t, r, "hf-token", "Brought your copy of the policy up to the accepted policy")
	if sw.git(clone, "rev-parse", "HEAD") != sw.git(bare, "rev-parse", "main") {
		t.Error("the copy is not at the accepted policy")
	}
	// A copy with a commit of its own is a change, and is left as it is.
	sw.must(sw.secret("v2", "add", "wandb-key", "--tags", "gpu", "--group", "ml-research", "--yes"))
	os.WriteFile(filepath.Join(clone, "notes.txt"), []byte("mine\n"), 0o644)
	sw.git(clone, "add", "notes.txt")
	sw.git(clone, "commit", "-q", "-m", "mine")
	head := sw.git(clone, "rev-parse", "HEAD")
	r = sw.as2("sarah", "list", "--dir", clone)
	if sw.git(clone, "rev-parse", "HEAD") != head {
		t.Errorf("a copy with its own commit was moved: %s", r)
	}
}
