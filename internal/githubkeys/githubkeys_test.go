package githubkeys

import (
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
