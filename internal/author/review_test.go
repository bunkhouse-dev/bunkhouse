package author

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// Review cli C3: init --cosign on a machine with no anchor configured but a
// memory of the organisation further on never moves that memory back to the
// first record. C1: "The memory can be replaced by hand with an anchor that
// came from outside the policy directory".
func TestReviewCliC3(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := filepath.Join(t.TempDir(), "policy")
	first := w.printedAnchor(w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes")))
	genesis := copyDir(t, dir)

	base := copyDir(t, dir)
	addFirstLogin(t, dir)
	w.now = w.now.Add(3600e9)
	second := w.printedAnchor(w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", dir, "--key", key, "--yes")))
	if second.PolicySerial != 2 {
		t.Fatalf("second anchor %s", second)
	}
	// Accepting the change: the next sign from it remembers serial 2.
	accepted := copyDir(t, dir)
	w.must(w.run("tim", "", signCommand, "sign", "--base", accepted, "--dir", copyDir(t, accepted), "--key", key, "--yes"))
	if got, _ := w.store("tim").Remembered(first.OrgID); got == nil || got.PolicySerial != 2 {
		t.Fatalf("remembered before: %v", got)
	}

	// The configured anchor goes; the memory stays.
	if err := os.Remove(w.store("tim").ConfigFile()); err != nil {
		t.Fatal(err)
	}
	r := w.run("tim", "", initCommand, "init", "--cosign", "--dir", genesis, "--key", key, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "remember") {
		t.Errorf("init --cosign over a memory: %+v", r)
	}
	if got, _ := w.store("tim").Remembered(first.OrgID); got == nil || *got == first {
		t.Errorf("the memory went back to the first record: %v", got)
	}
}

// Review cli C4: a sign that runs while another command holds the memory
// waits for it, and then checks its base against what the other wrote.
// Here the other command remembers snapshot 2 while this one holds a base at
// snapshot 1: the base is refused, and the memory stays at 2.
func TestReviewCliC4(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := filepath.Join(t.TempDir(), "policy")
	first := w.printedAnchor(w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes")))
	old := copyDir(t, dir)
	addFirstLogin(t, dir)
	w.now = w.now.Add(3600e9)
	second := w.printedAnchor(w.must(w.run("tim", "", signCommand, "sign", "--base", copyDir(t, old), "--dir", dir, "--key", key, "--yes")))

	store := w.store("tim")
	unlock, err := store.Lock(first.OrgID)
	if err != nil {
		t.Fatal(err)
	}
	change := copyDir(t, old)
	addFirstLogin(t, change)
	done := make(chan result, 1)
	go func() {
		done <- w.run("tim", "", signCommand, "sign", "--base", old, "--dir", change, "--key", key, "--yes")
	}()
	time.Sleep(200 * time.Millisecond)
	// The other command, done with its base at snapshot 2.
	if err := store.Remember(second); err != nil {
		t.Fatal(err)
	}
	unlock()
	r := <-done
	if r.code == 0 || !strings.Contains(r.stderr, "update your copy") {
		t.Errorf("sign from the old base: %+v", r)
	}
	if got, _ := store.Remembered(first.OrgID); got == nil || *got != second {
		t.Errorf("the memory went back: %v", got)
	}
}

// Review cli H6: sign compares the change with the base, so a host taken
// out at the base does not come back with its old identity under its own
// name.
func TestReviewCliH6(t *testing.T) {
	w := newWorld(t)
	key := w.key("tim", sshsig.KeyTypeEd25519)
	dir := filepath.Join(t.TempDir(), "policy")
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+key, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	base := copyDir(t, dir)
	addFirstLogin(t, dir)
	w.now = w.now.Add(3600e9)
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", dir, "--key", key, "--yes"))
	enrolled, err := os.ReadFile(filepath.Join(dir, "machines/enrolled.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	// The host is taken out, and that is accepted.
	base = copyDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "machines/enrolled.yaml"), []byte("schema: 1\nhosts: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(3600e9)
	w.must(w.run("tim", "", signCommand, "sign", "--base", base, "--dir", dir, "--key", key, "--yes"))

	// It comes back, as it was.
	base = copyDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "machines/enrolled.yaml"), enrolled, 0o644); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(3600e9)
	r := w.run("tim", "", signCommand, "sign", "--base", base, "--dir", dir, "--key", key, "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "blocking 16") {
		t.Errorf("sign of a retired host identity: %+v", r)
	}
}

// Review cli H7: what sign shows before a touch names the key material it
// signs: a new bundle key's public key, a new host's host key and age
// recipient, and the old and new values when a host's change.
func TestReviewCliH7(t *testing.T) {
	bk := func(b byte) ed25519.PublicKey { return ed25519.PublicKey(bytes.Repeat([]byte{b}, 32)) }
	base := &signing.AdminsRecord{Version: 1, BundleKeys: []signing.BundleKey{{ID: "build-1", Key: bk(1), NotAfter: 1}}}
	next := &signing.AdminsRecord{Version: 2, BundleKeys: []signing.BundleKey{{ID: "build-1", Key: bk(1), NotAfter: 1}, {ID: "build-2", Key: bk(2), NotAfter: 2}}}
	host := func(name string, key byte, age string) signing.SnapshotHost {
		return signing.SnapshotHost{Name: name, HostKey: bk(key), AgeRecipient: age, Tags: []string{"dev"}}
	}
	ageA := "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"
	ageB := "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"
	old := &signing.Snapshot{PolicySerial: 1, Hosts: []signing.SnapshotHost{host("dev-1", 3, ageA)}}
	cur := &signing.Snapshot{PolicySerial: 2, Hosts: []signing.SnapshotHost{host("dev-1", 4, ageB), host("dev-2", 5, ageA)}}
	var out strings.Builder
	describe(&out, change{baseRecord: base, newRecord: next, baseSnapshot: old, snapshot: cur})
	for _, want := range []string{
		"+ bundle key build-2 (ed25519 " + signing.EncodeBase64(bk(2)) + ")",
		"+ host dev-2 is in the signed host list, with tags dev, host key ed25519:" + signing.EncodeBase64(bk(5)) + " and age recipient " + ageA,
		"~ host dev-1 gets another host key: ed25519:" + signing.EncodeBase64(bk(3)) + " -> ed25519:" + signing.EncodeBase64(bk(4)),
		"~ host dev-1 gets another age recipient: " + ageA + " -> " + ageB,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("describe does not say %q:\n%s", want, out.String())
		}
	}
}
