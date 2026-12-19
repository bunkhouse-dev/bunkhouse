package apply_test

import (
	"path"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/state"
)

// refusedOf returns the recorded refusal about what, if there is one.
func refusedOf(h *host, what string) (state.Refusal, bool) {
	list := h.store.State().Refused
	i := slices.IndexFunc(list, func(x state.Refusal) bool { return x.What == what })
	if i < 0 {
		return state.Refusal{}, false
	}
	return list[i], true
}

// What the agent refuses reaches its records for bunkhouse status, with why
// and what to do, and goes once its cause has: C3, R9 ("A contradicting
// entry is skipped and reported in bunkhouse status") and "A local account
// that collides".
func TestRefusedRecorded(t *testing.T) {
	h := newHost(t)
	passwd := h.fake.Files["/etc/passwd"]
	h.fake.Files["/etc/passwd"] = append(slices.Clone(passwd), "sarah:x:1001:1001::/home/sarah:/bin/sh\n"...)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	x, ok := refusedOf(h, "account sarah (10042)")
	if !ok || x.Why != "not served: a local account has the name" ||
		x.Fix != "remove or rename that local account (getent passwd sarah shows it)" {
		t.Errorf("sarah's clash is recorded as %+v, %v, in %+v", x, ok, h.store.State().Refused)
	}
	if _, ok := refusedOf(h, "account tim (10001)"); ok {
		t.Errorf("tim, who is served, is refused: %+v", h.store.State().Refused)
	}

	// The local account goes: so does the entry.
	h.fake.Files["/etc/passwd"] = passwd
	h.mustReconcile()
	if _, ok := refusedOf(h, "account sarah (10042)"); ok {
		t.Errorf("the clash is still recorded once it is gone: %+v", h.store.State().Refused)
	}

	// A binding that the bundle contradicts names the binding to clear.
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	if err := h.store.Update(func(st *state.State) error {
		st.Bindings.Accounts = slices.DeleteFunc(st.Bindings.Accounts, func(b state.Binding) bool { return b.Name == "sarah" })
		st.Bindings.AddAccount("sarah", 10999)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.mustReconcile()
	if x, ok := refusedOf(h, "account sarah (10042)"); !ok || x.Why != "not served: the host has bound the name to 10999" ||
		!strings.Contains(x.Fix, "bunkhoused clear-binding account sarah") {
		t.Errorf("a contradicted binding is recorded as %+v, %v", x, ok)
	}
}

// Each kept copy of an admin account's edit is listed for bunkhouse status
// until root removes it: C3, "The agent reports each kept copy in bunkhouse
// status".
func TestRefusedKeptCopies(t *testing.T) {
	h := newHost(t)
	files := map[string]string{".bashrc": "bashrc 20\n"}
	h.mustApply(withAdminFiles(active, 20, files))
	h.fake.Files[path.Join(adminHome, ".bashrc")] = []byte("my own bashrc\n")
	files[".bashrc"] = "bashrc 21\n"
	h.mustApply(withAdminFiles(active, 21, files))
	copyPath := accountview.ReplacedDir + "/" + adminName + "/21/.bashrc"
	x, ok := refusedOf(h, adminName+"'s .bashrc")
	if !ok || !strings.Contains(x.Why, copyPath) || x.Fix != "give the copy to the account's owner if they want it, then remove it: sudo rm "+copyPath {
		t.Errorf("the kept copy is recorded as %+v, %v, in %+v", x, ok, h.store.State().Refused)
	}

	delete(h.fake.Files, copyPath)
	h.mustApply(withAdminFiles(active, 21, files))
	if _, ok := refusedOf(h, adminName+"'s .bashrc"); ok {
		t.Errorf("a removed copy is still listed: %+v", h.store.State().Refused)
	}

	// A bundle that lacks a file's content: none is written, and that is
	// recorded with what to do.
	files[".inputrc"] = "inputrc\n"
	h.mustApply(withAdminFiles(active, 22, files, ".inputrc"))
	if x, ok := refusedOf(h, adminName+"'s dotfiles"); !ok || !strings.Contains(x.Why, "lacks the content of .inputrc") || x.Fix == "" {
		t.Errorf("missing content is recorded as %+v, %v", x, ok)
	}
}
