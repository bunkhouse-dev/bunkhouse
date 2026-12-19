package apply

import "testing"

// TestEditSubIDs: only the agent's own lines change; every local line stays
// byte for byte, in its place, whatever its form.
func TestEditSubIDs(t *testing.T) {
	local := "# local ranges\nlou:100000:65536\n  odd line kept as is \nsys:165536:65536"
	ours := subIDLine("sarah", 1881800704)
	if ours != "sarah:1881800704:65536" {
		t.Fatalf("line %q", ours)
	}
	added := string(editSubIDs([]byte(local), nil, []string{ours}))
	if want := local + "\n" + ours + "\n"; added != want {
		t.Fatalf("added\n%q\nwant\n%q", added, want)
	}
	if again := string(editSubIDs([]byte(added), nil, []string{ours})); again != added {
		t.Errorf("adding twice: %q", again)
	}
	// A local line for the same name with another range is not the agent's.
	withLocal := added + "sarah:200000:10\n"
	removed := string(editSubIDs([]byte(withLocal), []string{ours}, nil))
	if want := local + "\nsarah:200000:10\n"; removed != want {
		t.Errorf("removed\n%q\nwant\n%q", removed, want)
	}
	if got := string(editSubIDs(nil, nil, []string{ours})); got != ours+"\n" {
		t.Errorf("into an empty file: %q", got)
	}
	if got := string(editSubIDs([]byte(ours+"\n"), []string{ours}, nil)); got != "" {
		t.Errorf("the last line removed: %q", got)
	}
}
