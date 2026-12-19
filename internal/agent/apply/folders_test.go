package apply_test

import (
	"errors"
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// TestSharedFolders: a folder is made once, set again when it was changed,
// left alone without its mount point, and left as it is, with its files,
// when the policy no longer has it.
func TestSharedFolders(t *testing.T) {
	h := newHost(t)
	folders := func(list ...signing.SharedFolder) func(*outer.Payload, *verify.Snapshot) {
		return func(p *outer.Payload, _ *verify.Snapshot) {
			d := *p.Tags[0].Delegated
			d.SharedFolders = list
			p.Tags[0].Delegated = &d
		}
	}
	h.fake.Missing["/mnt/nas"] = true
	h.commit(h.checkpoint(folders(
		signing.SharedFolder{Path: "/srv/eng", Group: "engineering"},
		signing.SharedFolder{Path: "/mnt/nas/ml", Group: "ml-research", NeedsMount: "/mnt/nas"},
	)))
	h.mustReconcile()
	if !slices.Contains(h.fake.Ops, "folder /srv/eng") || slices.Contains(h.fake.Ops, "folder /mnt/nas/ml") {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if got := h.fake.Folders["/srv/eng"]; got != (system.SharedFolder{Path: "/srv/eng", GID: 40111}) {
		t.Errorf("folder %+v", got)
	}
	if _, ok := h.fake.Folders["/mnt/nas/ml"]; ok {
		t.Error("a folder was made under a mount point that is not mounted")
	}

	h.fake.Ops = nil
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("a second reconcile changes %v", h.fake.Ops)
	}

	// Mounted now, the folder is made.
	h.fake.Mounts["/mnt/nas"] = true
	delete(h.fake.Missing, "/mnt/nas")
	h.mustReconcile()
	if !slices.Contains(h.fake.Ops, "folder /mnt/nas/ml") {
		t.Errorf("ops %v", h.fake.Ops)
	}

	// Out of the policy, the folders are left as they are.
	h.fake.Ops = nil
	h.commit(h.checkpoint(folders()))
	h.mustReconcile()
	if len(h.fake.Folders) != 2 || slices.ContainsFunc(h.fake.Ops, func(op string) bool { return op == "folder /srv/eng" }) {
		t.Errorf("folders %v, ops %v", h.fake.Folders, h.fake.Ops)
	}

	// A failure to set a folder fails the reconcile.
	h.commit(h.checkpoint(folders(signing.SharedFolder{Path: "/srv/new", Group: "engineering"})))
	h.fake.Fail = map[string]error{"folder ": errors.New("read-only file system")}
	if err := h.reconcile(); err == nil {
		t.Error("no error")
	}
}
