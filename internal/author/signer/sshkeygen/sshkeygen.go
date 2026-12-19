// Package sshkeygen is the signer backend that runs `ssh-keygen -Y sign` on
// the admin's machine. C2, "Admin signatures": an admin signature is "made on
// the admin's laptop with ssh-keygen -Y sign".
//
// The key is named by a path, as ssh-keygen's -f takes it. It can be a
// private key file with its .pub beside it, a security key's handle file
// with its .pub, or a public key whose private half is in an agent or a
// hardware token that the agent reaches. ssh-keygen finds the private half
// and asks for a passphrase or a touch itself; this package never sees it.
package sshkeygen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/signing/sshsig"
)

// Options are the parts of the environment ssh-keygen runs in.
type Options struct {
	// Program is the ssh-keygen to run. Empty means "ssh-keygen", found on
	// PATH, except that on macOS a security key is signed with Homebrew's
	// ssh-keygen when PATH finds Apple's: Apple's cannot use security keys.
	Program string

	// Stdin and Stderr are given to ssh-keygen, so that it can ask for a
	// passphrase and say that a security key waits for a touch. Nil means
	// none.
	Stdin  io.Reader
	Stderr io.Writer
}

// Signer signs with the key at one path.
type Signer struct {
	path string
	key  *sshsig.PublicKey
	opts Options
}

var _ signer.Signer = (*Signer)(nil)

// New returns a signer for the key at path. Its public half is read from
// path when path ends in .pub, and from path with .pub added otherwise.
func New(path string, opts Options) (*Signer, error) {
	pub := path
	if !strings.HasSuffix(path, ".pub") {
		pub = path + ".pub"
	}
	data, err := os.ReadFile(pub)
	if err != nil {
		return nil, fmt.Errorf("the public half of the signing key: %w", err)
	}
	var key *sshsig.PublicKey
	for line := range strings.SplitSeq(string(data), "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if key != nil {
			return nil, fmt.Errorf("%s holds more than one key: give the file of one key", pub)
		}
		if key, _, err = signer.ParseKeyLine(line); err != nil {
			return nil, fmt.Errorf("%s: %w", pub, err)
		}
	}
	if key == nil {
		return nil, fmt.Errorf("%s holds no key", pub)
	}
	if opts.Program == "" {
		opts.Program = program(key.SecurityKey(), runtime.GOOS, exec.LookPath, exists)
	}
	return &Signer{path: path, key: key, opts: opts}, nil
}

// Key returns the public half of the key.
func (s *Signer) Key() *sshsig.PublicKey { return s.key }

// Sign runs `ssh-keygen -Y sign -n <namespace> -f <path> <file>` on a file
// that holds message, in a directory of its own, and reads the armored
// signature ssh-keygen writes beside it. The message goes in a file, not on
// standard input, so that a passphrase read from standard input cannot take
// it.
func (s *Signer) Sign(ctx context.Context, namespace string, message []byte) ([]byte, error) {
	dir, err := os.MkdirTemp("", "bunkhouse-sign-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "payload")
	if err := os.WriteFile(file, message, 0o600); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, s.opts.Program, "-Y", "sign", "-n", namespace, "-f", s.path, file)
	cmd.Stdin = s.opts.Stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var shown *quiet
	if s.opts.Stderr != nil {
		shown = &quiet{w: s.opts.Stderr}
		cmd.Stderr = io.MultiWriter(&stderr, shown)
	}
	err = cmd.Run()
	if shown != nil {
		shown.flush()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			msg := fmt.Sprintf("%s -Y sign failed: %v: %s", s.opts.Program, err, strings.TrimSpace(stderr.String()))
			if s.key.SecurityKey() {
				msg += "\n" + securityKeyHint(runtime.GOOS, s.opts.Program)
			}
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("running %s: %w", s.opts.Program, err)
	}
	armored, err := os.ReadFile(file + ".sig")
	if err != nil {
		return nil, fmt.Errorf("%s -Y sign wrote no signature: %w", s.opts.Program, err)
	}
	return signer.Unarmor(armored)
}

// Apple's ssh-keygen, and where Homebrew installs its own: /opt/homebrew on
// Apple silicon, /usr/local on Intel Macs.
const appleKeygen = "/usr/bin/ssh-keygen"

var homebrewKeygens = []string{"/opt/homebrew/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"}

// program picks the ssh-keygen to run. It is "ssh-keygen", found on PATH,
// unless the key is a security key on macOS, PATH finds Apple's ssh-keygen,
// and Homebrew's is installed: Apple builds OpenSSH without security key
// support, so Apple's would fail.
func program(securityKey bool, goos string, lookPath func(string) (string, error), exists func(string) bool) string {
	if !securityKey || goos != "darwin" {
		return "ssh-keygen"
	}
	if found, err := lookPath("ssh-keygen"); err == nil && found != appleKeygen {
		return "ssh-keygen"
	}
	for _, p := range homebrewKeygens {
		if exists(p) {
			return p
		}
	}
	return "ssh-keygen"
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// securityKeyHint is added to the error when signing with a security key
// fails: what most often stops one, on this system.
func securityKeyHint(goos, program string) string {
	switch goos {
	case "darwin":
		if found, err := exec.LookPath(program); program == appleKeygen || err == nil && found == appleKeygen {
			return "This is a security key, and the ssh-keygen that comes with macOS cannot use security keys. " +
				"Install OpenSSH with Homebrew (brew install openssh) and sign again: Bunkhouse uses Homebrew's ssh-keygen for security keys."
		}
		return "This is a security key: check that it is plugged in, and touch it when it blinks."
	case "windows":
		return "This is a security key: check that it is plugged in, and touch it when it blinks. " +
			"Windows' OpenSSH can use security keys from version 8.9 on (ssh -V shows yours). " +
			"If your key can't make an Ed25519 security key on Windows, make an ecdsa-sk one."
	default:
		return "This is a security key: check that it is plugged in, and touch it when it blinks. " +
			"ssh-keygen needs OpenSSH 8.2 or later, built with security key support."
	}
}

// noise are the starts of the lines ssh-keygen writes for every signature:
// "Signing file /tmp/.../payload" before it signs and "Write signature to
// /tmp/.../payload.sig" after. They name temporary files the admin never
// sees, so they are not shown.
var noise = []string{"Signing file ", "Write signature to "}

// quiet passes what ssh-keygen writes to standard error on to w, all but
// its noise lines. ssh-keygen asks for a touch on standard error, so a line
// is held back only while it can still turn out to be noise; anything else
// goes on at once.
type quiet struct {
	w    io.Writer
	line []byte // the start of the current line, while it may be noise
	drop bool   // the current line is noise
	pass bool   // the current line is not noise, and is being passed on
}

func (q *quiet) Write(p []byte) (int, error) {
	for _, c := range p {
		switch {
		case q.drop:
		case q.pass:
			if _, err := q.w.Write([]byte{c}); err != nil {
				return 0, err
			}
		default:
			q.line = append(q.line, c)
			switch {
			case slices.Contains(noise, string(q.line)):
				q.drop, q.line = true, q.line[:0]
			case !slices.ContainsFunc(noise, func(n string) bool { return strings.HasPrefix(n, string(q.line)) }):
				q.pass = true
				if _, err := q.w.Write(q.line); err != nil {
					return 0, err
				}
				q.line = q.line[:0]
			}
		}
		if c == '\n' {
			q.drop, q.pass = false, false
		}
	}
	return len(p), nil
}

// flush passes on a line that was held back when ssh-keygen ended.
func (q *quiet) flush() {
	if len(q.line) > 0 {
		q.w.Write(q.line)
		q.line = q.line[:0]
	}
}
