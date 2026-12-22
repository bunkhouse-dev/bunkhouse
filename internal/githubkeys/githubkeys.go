// Package githubkeys holds GitHub's SSH host keys, pinned, for everything
// that speaks SSH to GitHub: a host fetching the bundle with its deploy key
// (internal/agent/source/gitsshsource) and the build job pushing it with
// its own (internal/build/location/githubssh). One list, so the two cannot
// disagree.
//
// It is shared: the host agent links it.
package githubkeys

import (
	"crypto/rsa"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// lines are GitHub's SSH host keys, for github.com and for ssh.github.com
// on port 443, as GitHub publishes them in "GitHub's SSH key fingerprints"
// (docs.github.com, Authentication, "Keeping your account and data
// secure") and in the ssh_keys of https://api.github.com/meta. Their SHA256
// fingerprints, as that page lists them, are:
//
//	SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU (Ed25519)
//	SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM (ECDSA)
//	SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s (RSA)
//
// The RSA key is the one GitHub has used since it replaced its old one on
// 24 March 2023. A server that presents any other key is refused. When
// GitHub rotates a key, this list changes in a release of Bunkhouse; until
// a host runs that release, its agent.json can list the new key
// (ParseExtra).
var lines = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

// Hosts are the names GitHub serves SSH under, as a known_hosts file
// names them: github.com on port 22, and ssh.github.com on port 443 for
// networks that block port 22.
var Hosts = []string{"github.com", "[ssh.github.com]:443"}

// HostKeys returns GitHub's host keys, parsed.
func HostKeys() []ssh.PublicKey {
	keys := make([]ssh.PublicKey, len(lines))
	for i, line := range lines {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			// The keys above are constants, and a test parses them.
			panic(err)
		}
		keys[i] = k
	}
	return keys
}

// KnownHosts is a known_hosts file that holds GitHub's host keys for each
// of Hosts and nothing else, for an ssh program that must accept GitHub
// and no other server.
func KnownHosts() []byte {
	var b strings.Builder
	for _, h := range Hosts {
		for _, l := range lines {
			b.WriteString(h + " " + l + "\n")
		}
	}
	return []byte(b.String())
}

// MaxExtra is the most host keys a configuration may add.
const MaxExtra = 16

// extraTypes are the key types a configuration may add: those GitHub has
// served, and the other ECDSA curves.
var extraTypes = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA,
}

// ParseExtra parses host keys that a configuration adds to the pinned
// ones, for when GitHub has rotated a key and a host does not yet run a
// release that pins the new one. Each line is a key type and the key in
// base64, as GitHub publishes them, with nothing else: no host name, no
// options and no comment. An RSA key has at least 2048 bits.
func ParseExtra(lines []string) ([]ssh.PublicKey, error) {
	if len(lines) > MaxExtra {
		return nil, fmt.Errorf("%d host keys, and at most %d may be added", len(lines), MaxExtra)
	}
	keys := make([]ssh.PublicKey, 0, len(lines))
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) != 2 || line != f[0]+" "+f[1] {
			return nil, fmt.Errorf("host key %q: not a key type and a key in base64, with one space between", line)
		}
		k, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("host key %q: not a key", line)
		}
		if k.Type() != f[0] || !contains(extraTypes, f[0]) {
			return nil, fmt.Errorf("host key %q: the type must be one of %s", line, strings.Join(extraTypes, ", "))
		}
		if c, ok := k.(ssh.CryptoPublicKey); ok {
			if r, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok && r.N.BitLen() < 2048 {
				return nil, fmt.Errorf("host key %q: an RSA key of %d bits, and at least 2048 are needed", line, r.N.BitLen())
			}
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
