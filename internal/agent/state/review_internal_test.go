package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestReviewAgentH6: when the directory cannot be flushed after state.json
// was replaced, the store holds what the file holds, so the next write does
// not put the old state back.
func TestReviewAgentH6(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	s, err := Create(dir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	boom := errors.New("flush failed")
	syncDir = func(*os.File) error { return boom }
	defer func() { syncDir = (*os.File).Sync }()
	if err := s.Update(func(st *State) error { st.TimeFloor = 1797500100; return nil }); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	syncDir = (*os.File).Sync
	if s.State().TimeFloor != 1797500100 {
		t.Errorf("the store holds floor %d, and the file the new one", s.State().TimeFloor)
	}
	if err := s.Update(func(st *State) error { st.LastReconcile = 1797500200; return nil }); err != nil {
		t.Fatal(err)
	}
	st, err := Read(dir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	if st.TimeFloor != 1797500100 {
		t.Errorf("a later write lowered the floor to %d", st.TimeFloor)
	}
}
