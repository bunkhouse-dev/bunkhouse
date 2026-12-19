package memhistory_test

import (
	"context"
	"testing"

	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/memhistory"
	"bunkhouse.io/internal/policy/source/memsource"
)

func ids(t *testing.T, h history.History) []string {
	t.Helper()
	var out []string
	for s, err := range h.States(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s.ID)
	}
	return out
}

// States come newest first, starting with the accepted policy.
func TestOrder(t *testing.T) {
	m, err := memhistory.New(history.State{ID: "a", Files: memsource.New()}, history.State{ID: "b", Files: memsource.New()})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Accept(history.State{ID: "c", Files: memsource.New()}); err != nil {
		t.Fatal(err)
	}
	if got := ids(t, m); len(got) != 3 || got[0] != "c" || got[1] != "b" || got[2] != "a" {
		t.Fatalf("got %v", got)
	}
	for range m.States(context.Background()) {
		break
	}
}

// An ID that is not a source id is refused.
func TestBadID(t *testing.T) {
	for _, id := range []string{"", "a b", "a/b", string(make([]byte, 129))} {
		if _, err := memhistory.New(history.State{ID: id}); err == nil {
			t.Errorf("%q was taken", id)
		}
	}
}
