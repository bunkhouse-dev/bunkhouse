package author

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/author/signer/signertest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// world is a test's machines: one configuration directory per admin, the
// keys each admin signs with, and a clock.
type world struct {
	t    *testing.T
	now  time.Time
	keys map[string]*sshsigtest.SoftKey // by the path of the .pub file
	// touches counts the signatures each key was asked for.
	touches map[string]int
	env     map[string]string
	// root holds one configuration directory for each admin.
	root string
}

func newWorld(t *testing.T) *world {
	return &world{
		t:       t,
		now:     time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
		keys:    map[string]*sshsigtest.SoftKey{},
		touches: map[string]int{},
		env:     map[string]string{},
		root:    t.TempDir(),
	}
}

// key makes a key of keyType and writes its public half as a .pub file with
// a comment, as ssh-keygen does. It returns the path of the .pub file.
func (w *world) key(name, keyType string) string {
	w.t.Helper()
	k := sshsigtest.NewSoftKey(w.t, keyType, "ssh:")
	path := filepath.Join(w.t.TempDir(), name+".pub")
	if err := os.WriteFile(path, []byte(k.Public().String()+" "+name+"@laptop\n"), 0o644); err != nil {
		w.t.Fatal(err)
	}
	w.keys[path] = k
	return path
}

// store is the configuration directory of one admin's machine.
func (w *world) store(admin string) anchors.Store {
	return anchors.Store{Dir: filepath.Join(w.root, admin)}
}

// deps returns the world as one admin's machine sees it.
func (w *world) deps(admin string) deps {
	return deps{
		now:    func() time.Time { return w.now },
		getenv: func(name string) string { return w.env[name] },
		store:  func() (anchors.Store, error) { return w.store(admin), nil },
		newSigner: func(path string, _ *cli.Env) (signer.Signer, error) {
			k, ok := w.keys[path]
			if !ok {
				return nil, os.ErrNotExist
			}
			return &signertest.Func{PublicKey: k.Public(), Fn: func(ns string, msg []byte) ([]byte, error) {
				w.touches[path]++
				return base64.StdEncoding.DecodeString(k.Sign(w.t, msg, sshsigtest.Good(ns)))
			}}, nil
		},
		random:   rand.Reader,
		finisher: printFinisher{},
	}
}

// result is what one run of a command did.
type result struct {
	code           int
	stdout, stderr string
}

// run runs "bunkhouse <command> <args>" as admin, with stdin as its standard
// input.
func (w *world) run(admin, stdin string, command func(deps) cli.Command, args ...string) result {
	w.t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{command(w.deps(admin))}}
	code := p.Run(context.Background(), env, args)
	return result{code, stdout.String(), stderr.String()}
}

// must fails the test unless r succeeded.
func (w *world) must(r result) result {
	w.t.Helper()
	if r.code != 0 {
		w.t.Fatalf("exit code %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	return r
}

// anchorRE finds a printed anchor.
var anchorRE = regexp.MustCompile(`bha1:org-[a-z0-9]{10}:[0-9]+:[0-9a-f]{64}:[0-9]+:[0-9a-f]{64}`)

// printedAnchor returns the anchor r printed, and fails the test if it
// printed none.
func (w *world) printedAnchor(r result) signing.Anchor {
	w.t.Helper()
	text := anchorRE.FindString(r.stdout)
	if text == "" {
		w.t.Fatalf("no anchor was printed:\n%s", r.stdout)
	}
	a, err := signing.ParseAnchor(text)
	if err != nil {
		w.t.Fatal(err)
	}
	return a
}

// bundleKey returns a --bundle-key value with a new Ed25519 key.
func bundleKey(t *testing.T, name string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return name + "=" + base64.StdEncoding.EncodeToString(pub)
}

// copyDir copies the regular files of src into a new directory and returns
// it.
func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// addFirstLogin adds to dir, an organisation that init started with the
// admin tim, the files of the first-login example: one person, one group,
// one delegated tag and one machine.
func addFirstLogin(t *testing.T, dir string) {
	t.Helper()
	example := "../policy/testdata/first-login"
	for _, name := range []string{"groups.yaml", "machines/dev.yaml", "machines/enrolled.yaml", "people/people.yaml", "people/keys/tim.pub", "retired-ids"} {
		data, err := os.ReadFile(filepath.Join(example, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// editFile replaces old with new in a file of dir.
func editFile(t *testing.T, dir, name, old, new string) {
	t.Helper()
	path := filepath.Join(dir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("%s does not hold %q", name, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// readDir reads the signed files of a policy directory.
func readDir(t *testing.T, dir string) signedFiles {
	t.Helper()
	src, err := dirsource.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	files, err := readSigned(src)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// releaseCheck verifies dir as the release check does for what this
// package writes: the blocking checks pass, the chain walks with every
// quorum met, admins.yaml matches the last record, and the snapshot reaches
// its quorum under the head and is trusted from a.
func releaseCheck(t *testing.T, dir string, a signing.Anchor, now int64, find signing.FindSnapshot) *signing.Snapshot {
	t.Helper()
	src, err := dirsource.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	p, findings := load.Load(src)
	findings = append(findings, check.All(p, time.Unix(now, 0))...)
	if load.Blocked(findings) {
		t.Fatalf("the blocking checks fail: %v", findings)
	}
	files, err := readSigned(src)
	if err != nil {
		t.Fatal(err)
	}
	records, err := signing.ToolWalk(files.chain, now)
	if err != nil {
		t.Fatalf("the chain does not walk: %v", err)
	}
	head := records[len(records)-1]
	s, err := signing.ParseSnapshot(files.snapshot.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if s.AdminsHead != head.Hash {
		t.Fatalf("the snapshot names %s, and the head is %s", s.AdminsHead, head.Hash)
	}
	if _, err := signing.VerifyAdminSigned(files.snapshot.Payload, signing.SnapshotDomain, files.snapshot.Signatures,
		signing.Judge{Admins: head.Admins, Quorum: head.Quorum.Privileged, Domain: signing.SnapshotDomain}); err != nil {
		t.Fatalf("the snapshot does not reach its quorum: %v", err)
	}
	if err := signing.TrustFrom(a, records, s, find); err != nil {
		t.Fatalf("the snapshot is not trusted from %s: %v", a, err)
	}
	return s
}

// hostVerify checks dir's chain and snapshot as a host checks a bundle at
// steps 3 and 8, holding held, with lineage, and returns the snapshot.
func hostVerify(t *testing.T, dir string, pin signing.Pin, held signing.SnapshotRef, lineage [][]byte, now int64) (*signing.Snapshot, error) {
	t.Helper()
	files := readDir(t, dir)
	head, _, err := signing.HostWalk(files.chain, pin, signing.RetiredKeys{}, now)
	if err != nil {
		return nil, err
	}
	var entries []signing.LineageEntry
	for _, payload := range lineage {
		entries = append(entries, signing.LineageEntry{Snapshot: payload})
	}
	c := signing.SnapshotCheck{Head: head.AdminsRecord, OrgID: head.OrgID, Epoch: head.Epoch, Held: held}
	return c.Verify(files.snapshot, entries)
}

func noFind(signing.Hash) ([]byte, bool) { return nil, false }

// findIn finds a snapshot among the payloads given.
func findIn(payloads ...[]byte) signing.FindSnapshot {
	return func(h signing.Hash) ([]byte, bool) {
		for _, p := range payloads {
			if signing.HashOf(p) == h {
				return p, true
			}
		}
		return nil, false
	}
}
