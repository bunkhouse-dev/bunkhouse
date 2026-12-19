// Package packaging holds the files that install Bunkhouse on a host, for
// the programs that install them.
package packaging

import (
	_ "embed"
	"strings"
)

// Unit is the agent's systemd unit, bunkhoused.service, which enrollment
// installs when no package has.
//
//go:embed bunkhoused.service
var Unit []byte

// ReleaseSigners is the public half of the release key, which signs every
// release's SHA256SUMS, in ssh-keygen's allowed_signers form
// (release/README.md).
//
//go:embed release/keys/allowed_signers
var ReleaseSigners []byte

//go:embed release/base-url
var baseURL string

// ReleaseBase is where anyone can download the latest release's files with
// no login, or "" while there is no such address: the one line of
// release/base-url that is not a comment.
func ReleaseBase() string {
	for line := range strings.SplitSeq(baseURL, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			return line
		}
	}
	return ""
}
