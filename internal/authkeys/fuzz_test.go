package authkeys

import (
	"strings"
	"testing"
)

// FuzzArgs runs the lookup with arguments an attacker chooses, on a host
// where only sarah, UID 10042, and sarah-admin, UID 25042, may log in. Keys
// come out for those two pairs and for nothing else, and every run holds to
// what host.run checks: keys in one write and nothing on stderr, or nothing
// on either stream.
func FuzzArgs(f *testing.F) {
	h := newHost(f)
	for _, seed := range [][2]string{
		{"sarah", "10042"}, {"sarah-admin", "25042"}, {"lou", "10050"}, {"tim", "10060"},
		{"sarah", "010042"}, {"../keys/sarah", "10042"}, {".", ""}, {strings.Repeat("a", 300), "1"},
	} {
		f.Add(seed[0], seed[1], false)
	}
	f.Add("sarah", "10042", true)
	f.Fuzz(func(t *testing.T, login, uid string, third bool) {
		h.t = t
		args := []string{login, uid}
		if third {
			args = append(args, "")
		}
		code, _ := h.run(args...)
		allowed := !third && (login == "sarah" && uid == "10042" || login == "sarah-admin" && uid == "25042")
		if (code == 0) != allowed {
			t.Fatalf("%q: exit %d", args, code)
		}
	})
}
