package table

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The worked example of C4, "Worked example", byte for byte.
const exampleHex = "" +
	"42484e535354424c" + "01000000d8000000" + "64fe9b1001000000" + "0300000004000000" +
	"000000003a270000" + "3a27000006000000" + "110000001d000000" + "0100000000000000" +
	"0200000000000000" + "27000000409c0000" + "0200000001000000" + "38000000ab9c0000" +
	"0300000001000000" + "000000003a270000" + "0000000000000000" + "0200000000000000" +
	"01000000409c0000" + "ab9c000000000000" + "0000000073617261" + "6800536172616820" +
	"4368656e002f686f" + "6d652f7361726168" + "002f62696e2f6261" + "7368006275" + "6e6b68" +
	"6f7573652d70656f" + "706c65006d6c2d72" + "6573656172636800"

const exampleSHA256 = "4cb45896c78e59d8ebfc12a57768bd9125f9e878c3370d0ba9fb99e441ced712"

func exampleContent() ([]Account, []Group) {
	return []Account{{
		Name: "sarah", UID: 10042, GID: 10042, Gecos: "Sarah Chen",
		Home: "/home/sarah", Shell: "/bin/bash", Login: true,
	}}, []Group{
		{Name: "sarah", GID: 10042},
		{Name: "ml-research", GID: 40107, Members: []string{"sarah"}},
		{Name: "bunkhouse-people", GID: 40000, Members: []string{"sarah"}},
	}
}

func example(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString(exampleHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWorkedExample(t *testing.T) {
	want := example(t)
	if len(want) != 216 {
		t.Fatalf("the example as typed here is %d bytes, C4 says 216", len(want))
	}
	if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != exampleSHA256 {
		t.Fatalf("the example as typed here has SHA-256 %x, not C4's", sum)
	}

	got, err := Write(exampleContent())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		for i := range min(len(got), len(want)) {
			if got[i] != want[i] {
				t.Fatalf("Write differs from C4's example first at byte 0x%x: %02x, want %02x (lengths %d and %d)", i, got[i], want[i], len(got), len(want))
			}
		}
		t.Fatalf("Write gives %d bytes, C4's example has %d", len(got), len(want))
	}
}

// The writer refuses content that breaks a rule, one fault each.
func TestWriteRefuses(t *testing.T) {
	tests := []struct {
		name   string
		change func(a []Account, g []Group) ([]Account, []Group)
	}{
		{"an account name that breaks its pattern", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Name = "Sarah"
			return a, g
		}},
		{"two accounts with one name", func(a []Account, g []Group) ([]Account, []Group) {
			b := a[0]
			b.UID++
			return append(a, b), g
		}},
		{"two accounts with one UID", func(a []Account, g []Group) ([]Account, []Group) {
			b := a[0]
			b.Name = "sarai"
			return append(a, b), g
		}},
		{"a UID below 10000", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].UID = 9999
			return a, g
		}},
		{"a UID above 39999", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].UID = 40000
			return a, g
		}},
		{"a primary GID of 0", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].GID = 0
			return a, g
		}},
		{"an empty display name", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Gecos = ""
			return a, g
		}},
		{"a display name with a colon", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Gecos = "Sarah: Chen"
			return a, g
		}},
		{"a display name with a newline", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Gecos = "Sarah\nChen"
			return a, g
		}},
		{"a display name that turns text around", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Gecos = "Sarah \u202eChen"
			return a, g
		}},
		{"a display name that is not UTF-8", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Gecos = "Sarah \xff"
			return a, g
		}},
		{"a display name of 129 bytes", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Gecos = strings.Repeat("s", 129)
			return a, g
		}},
		{"a relative home", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Home = "home/sarah"
			return a, g
		}},
		{"a shell with a colon", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Shell = "/bin/ba:sh"
			return a, g
		}},
		{"a shell that is not ASCII", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Shell = "/bin/bash\u00e9"
			return a, g
		}},
		{"a group name that breaks its pattern", func(a []Account, g []Group) ([]Account, []Group) {
			g[1].Name = "ml research"
			return a, g
		}},
		{"two groups with one name", func(a []Account, g []Group) ([]Account, []Group) {
			return a, append(g, Group{Name: "ml-research", GID: 40108})
		}},
		{"two groups with one GID", func(a []Account, g []Group) ([]Account, []Group) {
			return a, append(g, Group{Name: "ml-other", GID: 40107})
		}},
		{"a GID above 59999", func(a []Account, g []Group) ([]Account, []Group) {
			g[1].GID = 60000
			return a, g
		}},
		{"bunkhouse-people with another GID", func(a []Account, g []Group) ([]Account, []Group) {
			g[2].GID = 40001
			return a, g
		}},
		{"another group with GID 40000", func(a []Account, g []Group) ([]Account, []Group) {
			g[2].GID = 40001
			g[1].GID = 40000
			return a, g
		}},
		{"a member that is not an account", func(a []Account, g []Group) ([]Account, []Group) {
			g[1].Members = append(g[1].Members, "lou")
			return a, g
		}},
		{"a member listed twice", func(a []Account, g []Group) ([]Account, []Group) {
			g[1].Members = append(g[1].Members, "sarah")
			return a, g
		}},
		{"a private group with a member", func(a []Account, g []Group) ([]Account, []Group) {
			g[0].Members = []string{"sarah"}
			return a, g
		}},
		{"an account that bunkhouse-people does not list", func(a []Account, g []Group) ([]Account, []Group) {
			g[2].Members = nil
			return a, g
		}},
		{"accounts and no bunkhouse-people", func(a []Account, g []Group) ([]Account, []Group) {
			return a, g[:2]
		}},
		{"an account's list that differs from the groups", func(a []Account, g []Group) ([]Account, []Group) {
			a[0].Groups = []uint32{40000}
			return a, g
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if b, err := Write(tt.change(exampleContent())); err == nil {
				t.Errorf("Write succeeded: %x", b)
			}
		})
	}

	// The right list of groups is accepted.
	a, g := exampleContent()
	a[0].Groups = []uint32{40000, 40107}
	if _, err := Write(a, g); err != nil {
		t.Errorf("Write with the account's list given: %v", err)
	}
}
