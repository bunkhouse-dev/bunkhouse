package author

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/author/signer/sshkeygen"
	"bunkhouse.io/internal/cli"
)

// The first login signed with real ssh-keygen and plain keys, the way an
// admin without a hardware key signs: an Ed25519 and an ECDSA key, each
// written as OpenSSH files. It runs only where BUNKHOUSE_TEST_SSH_KEYGEN is
// set, in a container with OpenSSH, so that nothing relies on the OpenSSH
// of the machine the tests run on.
func TestFirstLoginWithSSHKeygen(t *testing.T) {
	if os.Getenv("BUNKHOUSE_TEST_SSH_KEYGEN") == "" {
		t.Skip("set BUNKHOUSE_TEST_SSH_KEYGEN=1 to run ssh-keygen, in a container with OpenSSH")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("BUNKHOUSE_TEST_SSH_KEYGEN is set and there is no ssh-keygen: %v", err)
	}
	for _, kind := range []string{"ed25519", "ecdsa"} {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t)
			path := writeOpenSSHKey(t, kind)
			d := w.deps("tim")
			d.newSigner = func(p string, env *cli.Env) (signer.Signer, error) {
				return sshkeygen.New(p, sshkeygen.Options{Stdin: env.Stdin, Stderr: env.Stderr})
			}
			run := func(command func(deps) cli.Command, args ...string) result {
				t.Helper()
				var out, errOut strings.Builder
				env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
				p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{command(d)}}
				return result{p.Run(t.Context(), env, args), out.String(), errOut.String()}
			}

			dir := filepath.Join(t.TempDir(), "policy")
			// --admin takes the private key's path, with its .pub beside it.
			r := w.must(run(initCommand, "init", "--dir", dir, "--admin", "tim="+path, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
			first := w.printedAnchor(r)
			releaseCheck(t, dir, first, w.now.Unix(), noFind)
			s1 := readDir(t, dir).snapshot.Payload

			base := copyDir(t, dir)
			addFirstLogin(t, dir)
			r = w.must(run(signCommand, "sign", "--base", base, "--dir", dir, "--key", path, "--yes"))
			w.printedAnchor(r)
			s := releaseCheck(t, dir, first, w.now.Unix(), findIn(s1))
			if s.PolicySerial != 2 || len(s.Hosts) != 1 {
				t.Errorf("snapshot %d with %d hosts", s.PolicySerial, len(s.Hosts))
			}
			if _, err := hostVerify(t, dir, first.Pin(), first.Snapshot(), nil, w.now.Unix()); err != nil {
				t.Errorf("a host refuses the snapshot: %v", err)
			}
		})
	}
}

// writeOpenSSHKey writes a new key as OpenSSH files, path and path.pub, and
// returns path.
func writeOpenSSHKey(t *testing.T, kind string) string {
	t.Helper()
	var priv crypto.Signer
	var err error
	switch kind {
	case "ed25519":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case "ecdsa":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "tim@laptop")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_"+kind)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n") + " tim@laptop\n"
	if err := os.WriteFile(path+".pub", []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
