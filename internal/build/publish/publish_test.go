package publish_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/memhistory"
	"bunkhouse.io/internal/build/location"
	"bunkhouse.io/internal/build/location/dirloc"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// world is an organisation, its accepted states, and a publishing location.
type world struct {
	t      *testing.T
	o      *buildtest.Org
	states []*memsource.Mem
	loc    *dirloc.File
	path   string
	now    time.Time
	anchor signing.Anchor
}

func newWorld(t *testing.T) *world { return newWorldOf(t, "publish") }

func newWorldOf(t *testing.T, seed string) *world {
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", seed+"/tim")}, seed)
	path := filepath.Join(t.TempDir(), "bundle.json")
	loc, err := dirloc.New(path)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, o: o, loc: loc, path: path, now: buildtest.Now, anchor: o.Anchor()}
	w.accept()
	return w
}

// accept makes the organisation's tree as it stands the accepted policy.
func (w *world) accept() { w.states = append(w.states, w.o.State()) }

// history returns the first n accepted states, or all when n is 0.
func (w *world) history(n int) history.History {
	w.t.Helper()
	if n == 0 {
		n = len(w.states)
	}
	var states []history.State
	for i, s := range w.states[:n] {
		states = append(states, history.State{ID: fmt.Sprintf("state-%d", i), Files: s})
	}
	h, err := memhistory.New(states...)
	if err != nil {
		w.t.Fatal(err)
	}
	return h
}

func (w *world) options(mode publish.Mode, above int64, n int) publish.Options {
	return publish.Options{
		History:      w.history(n),
		Anchor:       w.anchor,
		Location:     w.loc,
		Key:          w.o.BundleKey,
		Mode:         mode,
		RecoverAbove: above,
		Clock:        func() time.Time { return w.now },
	}
}

func (w *world) publish(mode publish.Mode, above int64) (*publish.Result, error) {
	w.t.Helper()
	w.now = w.now.Add(time.Minute)
	return publish.Publish(context.Background(), w.options(mode, above, 0))
}

func (w *world) must(mode publish.Mode, above int64) *publish.Result {
	w.t.Helper()
	r, err := w.publish(mode, above)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

// published reads the published bundle back as a host would read it, with
// the anchor's record as its pin.
func (w *world) published() *outer.Payload {
	w.t.Helper()
	file, err := os.ReadFile(w.path)
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		w.t.Fatal(err)
	}
	head, _, err := signing.HostWalk(env.AdminsChain, w.anchor.Pin(), signing.RetiredKeys{}, w.now.Unix())
	if err != nil {
		w.t.Fatal(err)
	}
	var keys []signing.BundleKey
	keys = append(keys, head.BundleKeys...)
	if _, err := signing.VerifyBundle(env.Payload, env.Signatures, keys, w.now.Unix()); err != nil {
		w.t.Fatal(err)
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := p.CheckHeader(w.anchor.OrgID, head.Epoch, head.Hash); err != nil {
		w.t.Fatal(err)
	}
	return p
}

// The first publish writes serial 1 where nothing is, and only there.
func TestFirstPublish(t *testing.T) {
	w := newWorld(t)
	if _, err := w.publish(publish.Normal, 0); !errors.Is(err, publish.ErrNothingPublished) {
		t.Fatalf("a normal build with nothing published: %v", err)
	}
	r := w.must(publish.FirstPublish, 0)
	if r.Serial != 1 || r.Epoch != 1 || r.SourceID != "state-0" || r.PolicySerial != 1 || r.KeyID != buildtest.BundleKeyID || r.Attempts != 1 || r.Lineage != 0 || r.Previous != nil {
		t.Fatalf("result: %+v", r)
	}
	info, _ := os.Stat(w.path)
	if int64(r.Size) != info.Size() {
		t.Errorf("size %d, file %d", r.Size, info.Size())
	}
	p := w.published()
	if p.Serial != 1 || p.SourceID != "state-0" || p.IssuedAt != w.now.Unix() || len(p.Accounts) != 1 {
		t.Fatalf("payload: %+v", p)
	}
	before, _ := os.ReadFile(w.path)
	if _, err := w.publish(publish.FirstPublish, 0); !errors.Is(err, publish.ErrAlreadyPublished) {
		t.Fatalf("a second first publish: %v", err)
	}
	if after, _ := os.ReadFile(w.path); !bytes.Equal(before, after) {
		t.Fatal("the refused first publish wrote")
	}
}

// Each normal build of the same state is the next serial.
func TestNormal(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	for serial := int64(2); serial <= 4; serial++ {
		r := w.must(publish.Normal, 0)
		if r.Serial != serial || r.Previous == nil || r.Previous.Serial != serial-1 {
			t.Fatalf("result: %+v", r)
		}
		if p := w.published(); p.Serial != serial {
			t.Fatalf("published serial %d", p.Serial)
		}
	}
}

// States accepted after the published one: the snapshots between go into
// lineage with the published bundle's issued_at, and drop out once 30 days
// have passed, the longest ttl.login can be, whatever the head's ttl.login.
// C2, "How far back lineage reaches".
func TestLineage(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	firstIssued := w.now.Unix()

	w.o.Edit("people/people.yaml", "name: \"Tim\"", "name: \"Tim B\"")
	w.accept() // an unsigned change
	w.o.Bump()
	w.accept() // snapshot 2
	w.o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
	w.o.Sign()
	w.accept() // admins record 2 and snapshot 3

	r := w.must(publish.Normal, 0)
	if r.Serial != 2 || r.PolicySerial != 3 || r.Lineage != 2 || r.Reaches != 1 || r.Cut || r.SourceID != "state-3" {
		t.Fatalf("result: %+v", r)
	}
	p := w.published()
	if !bytes.Equal(p.Lineage[0].Snapshot, w.o.Snapshots[0].Payload) || !bytes.Equal(p.Lineage[1].Snapshot, w.o.Snapshots[1].Payload) {
		t.Fatal("lineage is not snapshots 1 and 2")
	}
	for _, e := range p.Lineage {
		if e.LastCarried != firstIssued {
			t.Errorf("last_carried %d, want %d", e.LastCarried, firstIssued)
		}
	}

	// Past the head's ttl.login of 7 days the entries stay: a host whose
	// checkpoint carries a longer ttl.login may still hold one of them.
	w.now = time.Unix(firstIssued, 0).Add(7*24*time.Hour - time.Minute)
	if r := w.must(publish.Normal, 0); r.Lineage != 2 {
		t.Fatalf("after 7 days: %+v", r)
	}
	w.now = w.now.Add(22 * 24 * time.Hour)
	if r := w.must(publish.Normal, 0); r.Lineage != 2 {
		t.Fatalf("after 29 days: %+v", r)
	}
	// From 30 days after the bundle that last carried them, they go.
	w.now = time.Unix(firstIssued, 0).Add(30*24*time.Hour - time.Minute)
	r = w.must(publish.Normal, 0)
	if r.Lineage != 0 || r.Reaches != 2 {
		t.Fatalf("after 30 days: %+v", r)
	}
}

// A first publish carries every accepted snapshot the new one is built on.
func TestFirstPublishLineage(t *testing.T) {
	w := newWorld(t)
	w.o.Bump()
	w.accept()
	w.o.Bump()
	w.accept()
	r := w.must(publish.FirstPublish, 0)
	if r.Lineage != 2 || r.Reaches != 1 {
		t.Fatalf("result: %+v", r)
	}
	for _, e := range w.published().Lineage {
		if e.LastCarried != w.now.Unix() {
			t.Errorf("last_carried %d", e.LastCarried)
		}
	}
}

// C2's example: "A build of state A finishes after a build of B, an accepted
// state after A, has been published: A is neither B nor an accepted state
// after it, so the build stops."
func TestStale(t *testing.T) {
	w := newWorld(t)
	w.o.Edit("people/people.yaml", "name: \"Tim\"", "name: \"Tim B\"")
	w.accept()
	w.must(publish.FirstPublish, 0) // of state-1
	before, _ := os.ReadFile(w.path)
	_, err := publish.Publish(context.Background(), w.options(publish.Normal, 0, 1)) // of state-0
	if !errors.Is(err, publish.ErrStale) {
		t.Fatalf("got %v", err)
	}
	if after, _ := os.ReadFile(w.path); !bytes.Equal(before, after) {
		t.Fatal("the stale build wrote")
	}
}

// racing is a location where another build publishes between this build's
// read and its write, as many times as it is told.
type racing struct {
	location.Location
	races int
	other func()
}

func (r *racing) Replace(ctx context.Context, data []byte, token location.Token) error {
	if r.races > 0 {
		r.races--
		r.other()
	}
	return r.Location.Replace(ctx, data, token)
}

// C2's example: "Two builders read serial 100 and both try to publish 101:
// one write succeeds, the other is refused by the publishing location,
// re-reads, and publishes 102".
func TestConcurrentWriter(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	o := w.options(publish.Normal, 0, 0)
	o.Location = &racing{Location: w.loc, races: 1, other: func() { w.must(publish.Normal, 0) }}
	r, err := publish.Publish(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Serial != 3 || r.Attempts != 2 {
		t.Fatalf("result: %+v", r)
	}
	if p := w.published(); p.Serial != 3 {
		t.Fatalf("published %d", p.Serial)
	}

	// A location that changes under every attempt ends the build.
	o.Location = &racing{Location: w.loc, races: 100, other: func() { w.must(publish.Normal, 0) }}
	o.Attempts = 3
	if _, err := publish.Publish(context.Background(), o); !errors.Is(err, publish.ErrContention) {
		t.Fatalf("got %v", err)
	}
}

// Builds that run at once each publish their own serial.
func TestManyBuilders(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	var wg sync.WaitGroup
	results := make([]*publish.Result, 4)
	errs := make([]error, 4)
	for i := range results {
		o := w.options(publish.Normal, 0, 0)
		o.Attempts = 20
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = publish.Publish(context.Background(), o)
		}()
	}
	wg.Wait()
	seen := map[int64]bool{}
	for i, r := range results {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if seen[r.Serial] {
			t.Fatalf("serial %d published twice", r.Serial)
		}
		seen[r.Serial] = true
	}
	if p := w.published(); p.Serial != 5 {
		t.Fatalf("published %d", p.Serial)
	}
}

// A published object that does not verify stops every normal build until an
// operator runs a recovery, which starts above the serial given.
func TestRecoveryFromInvalid(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	file, _ := os.ReadFile(w.path)
	broken := bytes.Replace(file, []byte(`"key_id":"build-2026-12"`), []byte(`"key_id":"build-2026-13"`), 1)
	if err := os.WriteFile(w.path, broken, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.publish(publish.Normal, 0); !errors.Is(err, publish.ErrPublishedInvalid) {
		t.Fatalf("got %v", err)
	}
	if _, err := w.publish(publish.FirstPublish, 0); !errors.Is(err, publish.ErrAlreadyPublished) {
		t.Fatalf("first publish over it: %v", err)
	}
	r := w.must(publish.Recovery, 40)
	if r.Serial != 41 || r.Previous != nil {
		t.Fatalf("result: %+v", r)
	}
	if r := w.must(publish.Normal, 0); r.Serial != 42 {
		t.Fatalf("after the recovery: %+v", r)
	}
}

// A recovery where the object is missing creates it.
func TestRecoveryFromMissing(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	os.Remove(w.path)
	if _, err := w.publish(publish.Normal, 0); !errors.Is(err, publish.ErrNothingPublished) {
		t.Fatalf("got %v", err)
	}
	if r := w.must(publish.Recovery, 7); r.Serial != 8 {
		t.Fatalf("result: %+v", r)
	}
}

// L30: a location that goes back to an older bundle that verifies makes a
// normal build issue a serial again. A recovery above the highest serial
// any host shows is the way out, and a recovery below the published serial
// is refused.
func TestBackwards(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	w.must(publish.Normal, 0)
	two, _ := os.ReadFile(w.path)
	w.must(publish.Normal, 0)
	if err := os.WriteFile(w.path, two, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := w.must(publish.Normal, 0); r.Serial != 3 {
		t.Fatalf("after going back: %+v", r)
	}
	if _, err := w.publish(publish.Recovery, 1); !errors.Is(err, publish.ErrSerial) {
		t.Fatalf("a recovery below the published serial: %v", err)
	}
	if r := w.must(publish.Recovery, 3); r.Serial != 4 || r.Previous.Serial != 3 {
		t.Fatalf("recovery: %+v", r)
	}
}

// Raising the epoch starts serial at 1. A policy directory from before the
// raise stops: the published chain, which holds the record that raised the
// epoch, is not a prefix of its chain. (Step 4's "If it is lower, stop" is
// checked too, but a chain whose records only raise the epoch cannot reach
// it once step 2 has passed.)
func TestEpoch(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	w.must(publish.Normal, 0)
	w.o.Edit("admins.yaml", "epoch: 1", "epoch: 2")
	w.o.Sign()
	w.accept()
	r := w.must(publish.Normal, 0)
	if r.Serial != 1 || r.Epoch != 2 || r.Previous.Epoch != 1 || r.Lineage != 1 {
		t.Fatalf("result: %+v", r)
	}
	if r := w.must(publish.Normal, 0); r.Serial != 2 {
		t.Fatalf("result: %+v", r)
	}
	_, err := publish.Publish(context.Background(), w.options(publish.Normal, 0, 1))
	if !errors.Is(err, publish.ErrNotPrefix) {
		t.Fatalf("got %v", err)
	}
}

// C2's example of the prefix rule: admins sign record 2, which replaces the
// bundle key, and the builder's anchor moves to it. The published bundle
// still ends at record 1, and the build publishes the first bundle under
// record 2, signed by the new key.
func TestAnchorMoves(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	old := w.o.BundleKey
	w.o.BundleKey = bundleKey(t, "publish/new")
	w.o.Edit("admins.yaml", "  build-2026-12:\n    ed25519: \""+bundlekey.Public(old)+"\"\n    not_after: 2027-03-01T00:00:00Z\n",
		"  build-2027-01:\n    ed25519: \""+bundlekey.Public(w.o.BundleKey)+"\"\n    not_after: 2027-03-10T00:00:00Z\n")
	w.o.Sign()
	w.accept()
	w.anchor = w.o.Anchor()
	r := w.must(publish.Normal, 0)
	if r.Serial != 2 || r.KeyID != "build-2027-01" {
		t.Fatalf("result: %+v", r)
	}

	// The old key is no longer in the head.
	o := w.options(publish.Normal, 0, 0)
	o.Key = old
	if _, err := publish.Publish(context.Background(), o); !errors.Is(err, bundlekey.ErrNotListed) {
		t.Fatalf("the old key: %v", err)
	}
}

func bundleKey(t *testing.T, seed string) ed25519.PrivateKey {
	t.Helper()
	sum := sha256.Sum256([]byte(seed))
	return ed25519.NewKeyFromSeed(sum[:])
}

// A bundle published under another chain is not a prefix of this one.
func TestNotPrefix(t *testing.T) {
	w := newWorld(t)
	other := newWorldOf(t, "other")
	other.loc, other.path = w.loc, w.path
	other.must(publish.FirstPublish, 0)
	_, err := w.publish(publish.Normal, 0)
	if !errors.Is(err, publish.ErrPublishedInvalid) || !errors.Is(err, publish.ErrNotPrefix) {
		t.Fatalf("got %v", err)
	}
}

// An expired bundle key signs nothing.
func TestExpiredKey(t *testing.T) {
	w := newWorld(t)
	w.now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC).Add(-time.Minute)
	if _, err := w.publish(publish.FirstPublish, 0); !errors.Is(err, bundlekey.ErrExpired) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(w.path); err == nil {
		t.Fatal("something was written")
	}
}

// A state that fails the release check publishes nothing.
func TestReleaseCheckFirst(t *testing.T) {
	w := newWorld(t)
	w.o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
	w.states[0] = w.o.State()
	if _, err := w.publish(publish.FirstPublish, 0); !errors.Is(err, release.ErrAdminsYAML) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(w.path); err == nil {
		t.Fatal("something was written")
	}
}

// C2: "A recovery starts the same way" as a first publish, "and its entries
// get the same last_carried": every accepted snapshot the new one is built
// on, with the new bundle's issued_at, whatever the published bundle
// carried.
func TestRecoveryLineage(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	w.o.Bump()
	w.accept()
	w.must(publish.Normal, 0) // lineage: snapshot 1, last carried by serial 1
	w.o.Bump()
	w.accept()
	r := w.must(publish.Recovery, 10)
	if r.Serial != 11 || r.Lineage != 2 || r.Reaches != 1 {
		t.Fatalf("result: %+v", r)
	}
	p := w.published()
	for i, e := range p.Lineage {
		if e.LastCarried != w.now.Unix() || !bytes.Equal(e.Snapshot, w.o.Snapshots[i].Payload) {
			t.Errorf("lineage[%d]: last_carried %d, want %d", i, e.LastCarried, w.now.Unix())
		}
	}
}

// "If serial would pass 2^53 - 1, the build stops. The way out is a new
// epoch."
func TestSerialLimit(t *testing.T) {
	w := newWorld(t)
	if r := w.must(publish.Recovery, signing.MaxInt-1); r.Serial != signing.MaxInt {
		t.Fatalf("result: %+v", r)
	}
	if _, err := w.publish(publish.Normal, 0); !errors.Is(err, publish.ErrSerial) {
		t.Fatalf("got %v", err)
	}
	if _, err := w.publish(publish.Recovery, signing.MaxInt); !errors.Is(err, publish.ErrSerial) {
		t.Fatalf("a recovery above the limit: %v", err)
	}
}

// Review cli C2: a recovery over a published bundle that verifies keeps
// step 4's order. The published bundle is of state-1; a recovery that builds
// state-0, which is before it, is stale and writes nothing.
func TestReviewCliC2(t *testing.T) {
	w := newWorld(t)
	w.o.Edit("people/people.yaml", "name: \"Tim\"", "name: \"Tim B\"")
	w.accept()
	w.must(publish.FirstPublish, 0) // of state-1
	before, _ := os.ReadFile(w.path)
	w.now = w.now.Add(time.Minute)
	_, err := publish.Publish(context.Background(), w.options(publish.Recovery, 5, 1)) // of state-0
	if !errors.Is(err, publish.ErrStale) {
		t.Fatalf("got %v", err)
	}
	if after, _ := os.ReadFile(w.path); !bytes.Equal(before, after) {
		t.Fatal("the stale recovery wrote")
	}
	// A recovery of state-1 itself, or of a later state, still runs.
	if r := w.must(publish.Recovery, 5); r.Serial != 6 {
		t.Fatalf("recovery: %+v", r)
	}
}

// Review cli C1: a build compares the state it builds with the published
// state. Here the accepted policy gives tim's uid and sub-ID block to sarah:
// one state on its own passes, and against the published state the
// person and the retired-ids lines that went are blocking.
func TestReviewCliC1(t *testing.T) {
	w := newWorld(t)
	w.must(publish.FirstPublish, 0)
	before, _ := os.ReadFile(w.path)
	w.o.Edit("people/people.yaml", "  tim:", "  sarah:")
	w.o.Edit("retired-ids", "uid 10000 tim", "uid 10000 sarah")
	w.o.Edit("retired-ids", "subid 1879048192 tim", "subid 1879048192 sarah")
	w.o.Edit("groups.yaml", "user:tim", "user:sarah")
	w.o.Edit("machines/dev.yaml", "user:tim", "user:sarah")
	key, _ := w.o.Tree.Read("people/keys/tim.pub")
	w.o.Tree.Remove("people/keys/tim.pub")
	w.o.Tree.Write("people/keys/sarah.pub", key)
	w.o.Sign()
	w.accept()
	_, err := w.publish(publish.Normal, 0)
	if !errors.Is(err, release.ErrFindings) || !strings.Contains(err.Error(), "blocking 3") || !strings.Contains(err.Error(), "blocking 4") {
		t.Fatalf("got %v", err)
	}
	if after, _ := os.ReadFile(w.path); !bytes.Equal(before, after) {
		t.Fatal("the build wrote")
	}
}
