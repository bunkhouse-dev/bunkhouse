package setup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/signing/sshsig"
)

// localKey is a signing key found on this machine.
type localKey struct {
	key     *sshsig.PublicKey
	comment string

	// path is a .pub file of it, or "" when it is only in the agent.
	path string

	// inAgent is whether ssh-agent holds it.
	inAgent bool
}

// line is the key as a .pub file holds it.
func (k localKey) line() string {
	if k.comment == "" {
		return k.key.String()
	}
	return k.key.String() + " " + k.comment
}

// security reports whether the key is a security key's.
func (k localKey) security() bool { return k.key.SecurityKey() }

// describe names the key for a choice.
func (k localKey) describe() string {
	var where []string
	if k.inAgent {
		where = append(where, "in ssh-agent")
	}
	if k.path != "" {
		where = append(where, k.path)
	}
	kind := "a key that signs without asking"
	if k.security() {
		kind = "a security key: asks for a touch"
	}
	s := k.key.Type() + " " + k.key.Fingerprint()
	if k.comment != "" {
		s += " " + k.comment
	}
	return s + " (" + kind + "; " + strings.Join(where, ", ") + ")"
}

// findKeys lists the keys this machine has that can sign for an admin: the
// agent's (ssh-add -L) and the .pub files in ~/.ssh, security keys first.
// Keys of other types, such as RSA, are left out: an admin key is one of
// the four types C1 allows.
func findKeys(ctx context.Context, d deps) []localKey {
	var keys []localKey
	add := func(line, path string, agent bool) {
		key, comment, err := signer.ParseKeyLine(line)
		if err != nil {
			return
		}
		for i := range keys {
			if keys[i].key.String() == key.String() {
				if path != "" && keys[i].path == "" {
					keys[i].path = path
				}
				keys[i].inAgent = keys[i].inAgent || agent
				return
			}
		}
		keys = append(keys, localKey{key: key, comment: comment, path: path, inAgent: agent})
	}
	if path, err := d.lookPath("ssh-add"); err == nil {
		if out, err := d.run(ctx, path, "-L"); err == nil {
			for l := range strings.SplitSeq(out, "\n") {
				add(strings.TrimSpace(l), "", true)
			}
		}
	}
	if home, err := d.home(); err == nil {
		files, _ := filepath.Glob(filepath.Join(home, ".ssh", "*.pub"))
		slices.Sort(files)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for l := range strings.SplitSeq(string(data), "\n") {
				if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
					add(t, f, false)
					break
				}
			}
		}
	}
	slices.SortStableFunc(keys, func(a, b localKey) int {
		switch {
		case a.security() && !b.security():
			return -1
		case b.security() && !a.security():
			return 1
		}
		return 0
	})
	return keys
}

// readKeyArg reads a key given as an answer or an option: a key line, or
// the path of a .pub file or of a key with its .pub beside it. It returns
// the line and the path to sign with, which is "" for a line.
func readKeyArg(s string) (line, path string, err error) {
	s = strings.TrimSpace(s)
	if _, _, err := signer.ParseKeyLine(s); err == nil {
		return s, "", nil
	}
	pub := s
	if !strings.HasSuffix(pub, ".pub") {
		pub += ".pub"
	}
	data, err := os.ReadFile(pub)
	if err != nil {
		return "", "", err
	}
	for l := range strings.SplitSeq(string(data), "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			if _, _, err := signer.ParseKeyLine(t); err != nil {
				return "", "", err
			}
			return t, s, nil
		}
	}
	return "", "", os.ErrNotExist
}
