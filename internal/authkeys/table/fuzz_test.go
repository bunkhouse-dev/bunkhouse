package table

import (
	"bytes"
	"testing"
)

// FuzzParse checks, for any bytes, that Parse does not panic, and for the
// bytes it accepts, that every lookup answers without error and that Write
// gives the same bytes again from what they hold: the reader accepts
// nothing the writer would not write.
//
// Random bytes almost never pass the checksum, so each input is also tried
// with its size and checksum set to match, which lets the fuzzer reach the
// checks behind them.
func FuzzParse(f *testing.F) {
	f.Add(example(f))
	f.Add(twoAccounts(f))
	empty, _ := Write(nil, nil)
	f.Add(empty)
	big, err := Write(bigContent(5))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(big)
	f.Fuzz(func(t *testing.T, b []byte) {
		check(t, b)
		if len(b) >= headerSize {
			check(t, fix(bytes.Clone(b)))
		}
	})
}

func check(t *testing.T, b []byte) {
	tab, err := Parse(b)
	if err != nil {
		return
	}
	accounts, err := tab.Accounts()
	if err != nil {
		t.Fatalf("Accounts after Parse: %v", err)
	}
	groups, err := tab.Groups()
	if err != nil {
		t.Fatalf("Groups after Parse: %v", err)
	}
	again, err := Write(accounts, groups)
	if err != nil {
		t.Fatalf("Parse accepted a table that Write refuses: %v", err)
	}
	if !bytes.Equal(again, b) {
		t.Fatalf("Parse accepted bytes that Write does not give for their content")
	}
	for _, a := range accounts {
		if got, ok, err := tab.AccountByName(a.Name); !ok || err != nil || !equalAccount(got, a) {
			t.Fatalf("AccountByName(%q) = %+v, %v, %v", a.Name, got, ok, err)
		}
		if got, ok, err := tab.AccountByUID(a.UID); !ok || err != nil || !equalAccount(got, a) {
			t.Fatalf("AccountByUID(%d) = %+v, %v, %v", a.UID, got, ok, err)
		}
	}
	for _, g := range groups {
		if got, ok, err := tab.GroupByName(g.Name); !ok || err != nil || got.GID != g.GID {
			t.Fatalf("GroupByName(%q) = %+v, %v, %v", g.Name, got, ok, err)
		}
		if got, ok, err := tab.GroupByGID(g.GID); !ok || err != nil || got.Name != g.Name {
			t.Fatalf("GroupByGID(%d) = %+v, %v, %v", g.GID, got, ok, err)
		}
	}
}
