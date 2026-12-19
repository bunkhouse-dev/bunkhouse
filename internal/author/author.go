// Package author is the authoring and co-signing side of the signing tools:
// the genesis behind `bunkhouse init` (Start and Cosign, which
// internal/setup calls) and the command `bunkhouse sign`, which an admin
// runs on their own machine. C1, "Signing, co-signing and the release check", names
// the three modes; this package carries out the first two.
//
//   - Authoring: init derives version 1 of the admins chain and the first
//     snapshot; sign derives the signed objects of a proposed change from its
//     files, shows what changed against the base, and signs.
//   - Co-signing: `init --cosign` and `sign --cosign` add a signature to
//     bytes that already exist, after checking that they are what the files
//     give, and change nothing else.
//
// Where a team's choices enter, there is a seam:
//
//   - How an admin signs is a signer.Signer. The command builds one with
//     sshkeygen, which runs ssh-keygen -Y sign; the tests use signertest.
//   - The base is a source.Source: a Git ref and the accepted states
//     before it, read as bunkhouse build reads them (githistory), or a
//     directory given by --base with earlier states given by --earlier.
//   - What happens to the written files is a Finisher. The one here prints
//     what to commit; internal/setup passes one that commits, and pushes or
//     opens a pull request, through the policy's host.
//
// The tools' memory and the configured anchor are package anchors.
//
// It is CLI-only: the host agent must not link it (internal/fence).
package author

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/author/signer/sshkeygen"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/termfmt"
)

// deps are the parts of the world the commands use, so that tests can stand
// in for them.
type deps struct {
	// now is the signer's clock. C2: "bunkhouse sign sets created_at from
	// the signer's clock."
	now func() time.Time

	// getenv reads an environment variable: BUNKHOUSE_ANCHOR.
	getenv func(string) string

	// store opens the configured anchor and the memory.
	store func() (anchors.Store, error)

	// newSigner makes the signer for the key given with --key.
	newSigner func(path string, env *cli.Env) (signer.Signer, error)

	// random is where init takes a new org_id from.
	random io.Reader

	// finisher finishes the job once the files are written.
	finisher Finisher

	// defaults fills in what sign's command line leaves out, or is nil.
	defaults func(ctx context.Context, env *cli.Env, dir string) (SignDefaults, error)

	// pullRequest makes the copy sign --pr signs in, or is nil.
	pullRequest func(ctx context.Context, env *cli.Env, number int) (SignDefaults, error)

	// requestCopy makes the copy approve --pr works in, and decline turns
	// a request down; either may be nil.
	requestCopy func(ctx context.Context, env *cli.Env, number int, request bool) (RequestDefaults, error)
	decline     func(ctx context.Context, env *cli.Env, number int, reason string, yes bool) error
}

// osDeps are the real ones.
func osDeps() deps {
	return deps{
		now:    time.Now,
		getenv: os.Getenv,
		store:  anchors.DefaultStore,
		newSigner: func(path string, env *cli.Env) (signer.Signer, error) {
			return sshkeygen.New(path, sshkeygen.Options{Stdin: env.Stdin, Stderr: env.Stderr})
		},
		random:   rand.Reader,
		finisher: printFinisher{},
	}
}

// Sign returns the bunkhouse sign command.
func Sign() cli.Command { return signCommand(osDeps()) }

// A Finisher finishes the job once a command has written its files into the
// policy directory: it commits and pushes them, or opens a pull request.
type Finisher interface {
	Finish(ctx context.Context, env *cli.Env, dir string, files []string, summary string) error
}

// printFinisher says what was written and leaves the rest to the admin. It
// stands until there is a Git backend.
type printFinisher struct{}

func (printFinisher) Finish(_ context.Context, env *cli.Env, dir string, files []string, summary string) error {
	fmt.Fprintf(env.Stdout, "\nWrote %s in %s.\nCommit them with the change: %s\n", strings.Join(files, ", "), dir, summary)
	return nil
}

// openState opens a state of the policy directory named on the command line.
// It is a directory for now; a Git ref is the next backend here.
func openState(spec string) (source.Source, func(), error) {
	d, err := dirsource.Open(spec)
	if err != nil {
		return nil, nil, err
	}
	var once sync.Once
	return d, func() { once.Do(func() { d.Close() }) }, nil
}

// confirm asks the admin whether to sign, unless yes is set. Only "y" or
// "yes" signs; anything else, an empty line or the end of standard input
// does not.
func confirm(env *cli.Env, yes bool) bool {
	if yes {
		return true
	}
	s := termfmt.For(env.Stderr)
	fmt.Fprintf(env.Stderr, "\n%s %s ", s.Bold("Sign this?"), s.Dim("[y/N]"))
	line, err := bufio.NewReader(env.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

// signAs makes one signature entry: it has s sign payload in domain, checks
// with Bunkhouse's own code that the signature counts, and labels it with
// admin, the name the judging record lists the key under. C2: "Signatures
// are always verified by Bunkhouse's own code."
func signAs(ctx context.Context, s signer.Signer, admin, domain string, payload []byte) (signing.AdminSignature, error) {
	blob, err := s.Sign(ctx, domain, payload)
	if err != nil {
		return signing.AdminSignature{}, err
	}
	if err := sshsig.Verify(s.Key(), domain, payload, signing.EncodeBase64(blob)); err != nil {
		return signing.AdminSignature{}, fmt.Errorf("the signature that was made does not count: %w", err)
	}
	return signing.AdminSignature{Admin: admin, Key: s.Key().Fingerprint(), SSHSig: blob}, nil
}

// withSignature returns sigs with sig in its place: sorted by admin and then
// key, and in place of an entry with the same key. C2: "sorted by admin and
// then key, with no key repeated."
func withSignature(sigs []signing.AdminSignature, sig signing.AdminSignature) []signing.AdminSignature {
	out := slices.DeleteFunc(slices.Clone(sigs), func(s signing.AdminSignature) bool { return s.Key == sig.Key })
	out = append(out, sig)
	slices.SortFunc(out, func(a, b signing.AdminSignature) int {
		if c := strings.Compare(a.Admin, b.Admin); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

// adminOf returns the name under which r lists key, or "".
func adminOf(r *signing.AdminsRecord, key *sshsig.PublicKey) string {
	for _, a := range r.Admins {
		if slices.ContainsFunc(a.Keys, sameKey(key)) {
			return a.Name
		}
	}
	return ""
}

// tally counts the signatures of an object under judge, for its quorum. A
// count below the quorum is not an error here: it is a change that waits for
// a co-signer.
func tally(payload []byte, domain string, sigs []signing.AdminSignature, judge *signing.AdminsRecord, quorum int) (signing.Tally, error) {
	t, err := signing.VerifyAdminSigned(payload, domain, sigs, signing.Judge{Admins: judge.Admins, Quorum: quorum, Domain: domain})
	if err != nil && !errors.Is(err, signing.ErrQuorum) {
		return t, err
	}
	return t, nil
}

// missing names the admins of judge who could still sign, for a message.
func missing(t signing.Tally, judge *signing.AdminsRecord) string {
	var names []string
	for _, a := range judge.Admins {
		if !slices.Contains(t.Signers, a.Name) {
			names = append(names, a.Name)
		}
	}
	return strings.Join(names, ", ")
}

// writeFiles writes each file into dir, whole or not at all: to a new file
// beside it, then renamed into place.
func writeFiles(dir string, files map[string][]byte) ([]string, error) {
	names := slices.Sorted(func(yield func(string) bool) {
		for name := range files {
			if !yield(name) {
				return
			}
		}
	})
	for _, name := range names {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		f, err := os.CreateTemp(filepath.Dir(path), ".bunkhouse-")
		if err != nil {
			return nil, err
		}
		_, err = f.Write(files[name])
		if err == nil {
			err = f.Chmod(0o644)
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(f.Name(), path)
		}
		if err != nil {
			os.Remove(f.Name())
			return nil, err
		}
	}
	return names, nil
}

// failf writes a message that starts with the command and returns
// ExitFailure.
func failf(env *cli.Env, format string, args ...any) int {
	fmt.Fprintln(env.Stderr, termfmt.For(env.Stderr).Error(env.Prog, fmt.Sprintf(format, args...)))
	return cli.ExitFailure
}

// multiFlag is a flag that may be given more than once.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
