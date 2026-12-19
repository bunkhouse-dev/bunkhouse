package sshkeygen_test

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
	"time"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/author/signer/sshkeygen"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// needSSHKeygen skips the test unless BUNKHOUSE_TEST_SSH_KEYGEN is set. The
// tests that run ssh-keygen are meant for a container that has OpenSSH, so
// that nothing relies on the OpenSSH of the machine the tests run on.
func needSSHKeygen(t *testing.T) {
	t.Helper()
	if os.Getenv("BUNKHOUSE_TEST_SSH_KEYGEN") == "" {
		t.Skip("set BUNKHOUSE_TEST_SSH_KEYGEN=1 to run ssh-keygen, in a container with OpenSSH")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("BUNKHOUSE_TEST_SSH_KEYGEN is set and there is no ssh-keygen: %v", err)
	}
}

// writeKey writes a new key of the given kind as OpenSSH files, path and
// path.pub, the way ssh-keygen writes them, and returns path.
func writeKey(t *testing.T, kind string) string {
	t.Helper()
	var priv crypto.Signer
	switch kind {
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv = k
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv = k
	}
	block, err := ssh.MarshalPrivateKey(priv, "test key")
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
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n") + " admin@laptop\n"
	if err := os.WriteFile(path+".pub", []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// A signature from ssh-keygen counts under C2's rules, checked by
// Bunkhouse's own code as a host checks it.
func TestSignWithKeyFile(t *testing.T) {
	needSSHKeygen(t)
	for _, kind := range []string{"ed25519", "ecdsa"} {
		t.Run(kind, func(t *testing.T) {
			path := writeKey(t, kind)
			for _, given := range []string{path, path + ".pub"} {
				s, err := sshkeygen.New(given, sshkeygen.Options{})
				if err != nil {
					t.Fatal(err)
				}
				message := []byte(`{"domain":"bunkhouse-admins-v1"}`)
				blob, err := s.Sign(t.Context(), signing.AdminsDomain, message)
				if err != nil {
					t.Fatal(err)
				}
				if err := sshsig.Verify(s.Key(), signing.AdminsDomain, message, signing.EncodeBase64(blob)); err != nil {
					t.Errorf("the signature made with -f %s does not count: %v", filepath.Base(given), err)
				}
				if err := sshsig.Verify(s.Key(), signing.SnapshotDomain, message, signing.EncodeBase64(blob)); err == nil {
					t.Error("the signature counts in another namespace")
				}
			}
		})
	}
}

// A public key whose private half is only in an agent signs through the
// agent.
func TestSignWithAgent(t *testing.T) {
	needSSHKeygen(t)
	path := writeKey(t, "ed25519")
	sock := filepath.Join(t.TempDir(), "agent.sock")
	agent := exec.Command("ssh-agent", "-D", "-a", sock)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Process.Kill(); agent.Wait() })
	for i := 0; ; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if i == 100 {
			t.Fatal("ssh-agent made no socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Setenv("SSH_AUTH_SOCK", sock)
	if out, err := exec.Command("ssh-add", "-q", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-add: %v: %s", err, out)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	s, err := sshkeygen.New(path+".pub", sshkeygen.Options{})
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("payload")
	blob, err := s.Sign(t.Context(), signing.SnapshotDomain, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshsig.Verify(s.Key(), signing.SnapshotDomain, message, signing.EncodeBase64(blob)); err != nil {
		t.Errorf("the signature made through the agent does not count: %v", err)
	}
}

func TestNewRefuses(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"
	for name, path := range map[string]string{
		"no public half": filepath.Join(dir, "missing"),
		"two keys":       write("two.pub", key+" a\n"+key+" b\n"),
		"no key":         write("none.pub", "# nothing\n"),
		"an RSA key":     write("rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ== x\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := sshkeygen.New(path, sshkeygen.Options{}); err == nil {
				t.Error("New accepted it")
			}
		})
	}
	s, err := sshkeygen.New(write("one.pub", "# a comment\n\n"+key+" laptop\n"), sshkeygen.Options{})
	if err != nil || s.Key().String() != key {
		t.Errorf("New: %v", err)
	}
}
