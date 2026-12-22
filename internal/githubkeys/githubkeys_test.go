package githubkeys

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestHostKeys(t *testing.T) {
	// The fingerprints GitHub lists in "GitHub's SSH key fingerprints".
	want := []string{
		"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
		"SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
		"SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
	}
	keys := HostKeys()
	if len(keys) != len(want) {
		t.Fatalf("%d keys", len(keys))
	}
	for i, k := range keys {
		if got := ssh.FingerprintSHA256(k); got != want[i] {
			t.Errorf("key %d: %s, want %s", i, got, want[i])
		}
	}
}

func TestKnownHosts(t *testing.T) {
	rest := KnownHosts()
	seen := map[string]int{}
	for len(strings.TrimSpace(string(rest))) > 0 {
		_, hosts, key, _, r, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			t.Fatal(err)
		}
		rest = r
		for _, h := range hosts {
			seen[h]++
		}
		found := false
		for _, k := range HostKeys() {
			if string(k.Marshal()) == string(key.Marshal()) {
				found = true
			}
		}
		if !found {
			t.Errorf("a key that is not pinned: %s", ssh.FingerprintSHA256(key))
		}
	}
	if seen["github.com"] != 3 || seen["[ssh.github.com]:443"] != 3 || len(seen) != 2 {
		t.Errorf("hosts %v", seen)
	}
}

func TestParseExtra(t *testing.T) {
	if keys, err := ParseExtra(nil); err != nil || len(keys) != 0 {
		t.Errorf("none: %v %v", keys, err)
	}
	keys, err := ParseExtra(lines)
	if err != nil || len(keys) != len(lines) {
		t.Fatalf("GitHub's own: %d %v", len(keys), err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&small.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	many := make([]string, MaxExtra+1)
	for i := range many {
		many[i] = lines[0]
	}
	for _, bad := range [][]string{
		{lines[0] + " github.com"},
		{"github.com " + lines[0]},
		{" " + lines[0]},
		{strings.Replace(lines[0], " ", "  ", 1)},
		{strings.Replace(lines[0], "ssh-ed25519", "ssh-rsa", 1)},
		{"ssh-ed25519 AAAA"},
		{"ssh-dss AAAAB3NzaC1kc3M="},
		{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))},
		many,
	} {
		if _, err := ParseExtra(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
