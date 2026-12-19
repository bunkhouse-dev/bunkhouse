package gitsshsource

import (
	"bytes"
	"errors"
	"fmt"
	"net"

	"bunkhouse.io/internal/githubkeys"
	"golang.org/x/crypto/ssh"
)

// GitHubHostKeys returns GitHub's host keys, parsed: the list pinned in
// internal/githubkeys, which the build job's push uses too.
func GitHubHostKeys() []ssh.PublicKey { return githubkeys.HostKeys() }

// errHostKey is a server whose host key is not pinned.
var errHostKey = errors.New("gitsshsource: the server's host key is not one of GitHub's")

// pinned returns a host key callback that accepts only keys, byte for byte.
func pinned(keys []ssh.PublicKey) ssh.HostKeyCallback {
	return func(host string, _ net.Addr, key ssh.PublicKey) error {
		got := key.Marshal()
		for _, k := range keys {
			if bytes.Equal(k.Marshal(), got) {
				return nil
			}
		}
		return fmt.Errorf("%w: %s presented %s %s", errHostKey, host, key.Type(), ssh.FingerprintSHA256(key))
	}
}

// hostKeyAlgorithms are the algorithms of keys, so that the server offers
// one of them and no other.
func hostKeyAlgorithms(keys []ssh.PublicKey) []string {
	var algs []string
	for _, k := range keys {
		switch k.Type() {
		case ssh.KeyAlgoRSA:
			algs = append(algs, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		default:
			algs = append(algs, k.Type())
		}
	}
	return algs
}
