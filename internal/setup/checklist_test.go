package setup

import (
	"fmt"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

// A person who was removed is still listed for the secrets of a group they
// were in: first while the removal leaves them in the group, then from the
// accepted policy's history once they are taken out of it, as a directory
// sync does.
func TestChecklistAfterRemoval(t *testing.T) {
	sw := newSecretWorld(t)
	sw.must(sw.secret("hf", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--yes"))
	r := sw.must(sw.secret("", "rotation-checklist", "priya"))
	contains(t, r, "hf-token:\n  How: member of ml-research\n  Rotate: bunkhouse secret rotate hf-token")

	sw.must(sw.command(sw.dir, "", "person", "remove", "priya"))
	removal := sw.git(sw.dir, "rev-parse", "HEAD")
	r = sw.must(sw.secret("", "rotation-checklist", "priya"))
	contains(t, r, "hf-token:\n  How: member of ml-research\n  Rotate: bunkhouse secret rotate hf-token")

	groups := string(mustRead(t, filepath.Join(sw.dir, "groups.yaml")))
	without := strings.Replace(groups, "user:priya, ", "", 1)
	if without == groups {
		t.Fatalf("priya is not in groups.yaml as expected:\n%s", groups)
	}
	sw.write("groups.yaml", without)
	sw.git(sw.dir, "commit", "-q", "-am", "Take priya out of ml-research")
	r = sw.must(sw.secret("", "rotation-checklist", "priya"))
	contains(t, r, "hf-token:\n  How: member of ml-research, in the accepted policy at commit "+removal[:12]+"\n  Rotate: bunkhouse secret rotate hf-token")
	if strings.Contains(r.stdout+r.stderr, "was not read back") {
		t.Errorf("the history was read to priya's last active version, and the output says otherwise:\n%s", r)
	}

	// Someone who was never in the group is not listed.
	r = sw.must(sw.secret("", "rotation-checklist", "sarah"))
	contains(t, r, "hf-token:\n  How: member of ml-research; their laptop key is among its file's recipients")
	sw.clean("the checklist")
}

// An approval ticket for one machine counts: its admin account is root
// there, and reads every secret the machine gets.
func TestChecklistHostTicket(t *testing.T) {
	sw := newSecretWorld(t)
	_, account := sw.key("priya", "id_admin", sshsig.KeyTypeEd25519)
	sw.write("people/admin-keys/priya.pub", keyLine(account, "priya@laptop")+"\n")
	sw.git(sw.dir, "add", "-A")
	sw.git(sw.dir, "commit", "-q", "-m", "An admin account for priya")
	sw.must(sw.command(sw.dir, "", "sign", "--yes"))
	sw.must(sw.secret("pw", "add", "db-password", "--tags", "inference", "--yes"))

	r := sw.must(sw.secret("", "rotation-checklist", "priya"))
	if strings.Contains(r.stdout, "db-password") {
		t.Fatalf("db-password is listed before any ticket:\n%s", r)
	}
	r = sw.must(sw.command(sw.dir, "", "approve", "priya", "--host", "inf-1", "--for", "1h", "--reason", "restart the model server", "--yes"))
	id := regexp.MustCompile(`apr-[0-9a-z]{26}`).FindString(r.stdout)
	if id == "" {
		t.Fatalf("approve:\n%s", r)
	}
	r = sw.must(sw.secret("", "rotation-checklist", "priya"))
	contains(t, r, "db-password:\n  How: root on inf-1 (approval ticket "+id+" for priya-admin)\n  Rotate: bunkhouse secret rotate db-password")

	// After the person is removed and the ticket file is gone, the
	// history still has it.
	sw.must(sw.command(sw.dir, "", "person", "remove", "priya"))
	removal := sw.git(sw.dir, "rev-parse", "HEAD")
	if err := os.Remove(filepath.Join(sw.dir, "approvals", id+".json")); err != nil {
		t.Fatal(err)
	}
	sw.git(sw.dir, "commit", "-q", "-am", "Tidy approvals")
	r = sw.must(sw.secret("", "rotation-checklist", "priya"))
	contains(t, r, "db-password:\n  How: root on inf-1 (approval ticket "+id+" for priya-admin), in the accepted policy at commit "+removal[:12])
	sw.clean("the checklist")
}

// Root through any tag of a machine reads every secret the machine gets: a
// standing admin entry on tag:batch counts for a secret sent to tag:gpu
// when one machine carries both.
func TestChecklistOtherTagOfAMachine(t *testing.T) {
	sw := newSecretWorld(t)
	_, account := sw.key("priya", "id_admin", sshsig.KeyTypeEd25519)
	sw.write("people/admin-keys/priya.pub", keyLine(account, "priya@laptop")+"\n")
	sw.write("machines/batch.yaml", "schema: 1\nkind: protected\nadmin_only: true\nstanding_admins: [user:priya]\n")
	sw.git(sw.dir, "add", "-A")
	sw.git(sw.dir, "commit", "-q", "-m", "tag:batch with priya as a standing admin")
	sw.must(sw.command(sw.dir, "", "sign", "--yes"))
	sw.must(sw.secret("pw", "add", "db-password", "--tags", "gpu", "--yes"))

	r := sw.must(sw.secret("", "rotation-checklist", "priya"))
	if strings.Contains(r.stdout, "db-password") {
		t.Fatalf("db-password is listed while no machine carries tag:gpu and tag:batch:\n%s", r)
	}
	id := buildtest.Identity(t, "gpu-2")
	entry := fmt.Sprintf("  gpu-2:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:batch, tag:gpu]\n    enrolled_at: %s\n",
		id.HostKey(), id.AgeRecipient(), sw.clock().Format(time.RFC3339))
	sw.must(sw.command(sw.dir, "", "machine", "accept", "--from", sw.writeFile("gpu-2.entry", entry), "--yes"))
	r = sw.must(sw.secret("", "rotation-checklist", "priya"))
	contains(t, r, "db-password:\n  How: root on gpu-2 through tag:batch (standing admin as priya-admin)\n  Rotate: bunkhouse secret rotate db-password")
	sw.clean("the checklist")
}
