package sopsfile

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/sopsfile/agex25519"
)

// TestInterop checks the files of this package against the real sops and age
// programs: what Seal writes opens with sops and with age, and what they
// write opens here once the one member outside the profile is taken out. It
// runs when BUNKHOUSE_SOPS and BUNKHOUSE_AGE name the two programs;
// packaging/interop/sops-age.sh fetches pinned releases and runs it.
func TestInterop(t *testing.T) {
	sopsBin, ageBin := os.Getenv("BUNKHOUSE_SOPS"), os.Getenv("BUNKHOUSE_AGE")
	if sopsBin == "" || ageBin == "" {
		t.Skip("BUNKHOUSE_SOPS and BUNKHOUSE_AGE are not set; packaging/interop/sops-age.sh sets them")
	}
	dir := t.TempDir()
	id1, id2 := identity(t, testIdentity1), identity(t, testIdentity2)
	keyFile := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(keyFile, []byte(id1.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(stdin []byte, name string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		// No configuration of the user who runs the test: an empty home,
		// and the one key file.
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "SOPS_AGE_KEY_FILE=" + keyFile}
		cmd.Stdin = bytes.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, stderr.String())
		}
		return out
	}
	t.Logf("%s", bytes.TrimSpace(run(nil, sopsBin, "--version", "--disable-version-check")))
	t.Logf("age %s", bytes.TrimSpace(run(nil, ageBin, "--version")))

	value := "hf_AbCdEfGh: a value with spaces, a colon and\na second line"
	doc := Document{Scope: hfTokenScope, Value: []byte(value)}

	t.Run("sops decrypts what Seal writes", func(t *testing.T) {
		path := filepath.Join(dir, "sealed.sops.yaml")
		if err := os.WriteFile(path, seal(t, doc, id1.Recipient(), id2.Recipient()), 0o600); err != nil {
			t.Fatal(err)
		}
		gotValue := run(nil, sopsBin, "decrypt", "--extract", `["value"]`, path)
		gotScope := run(nil, sopsBin, "decrypt", "--extract", `["scope"]`, path)
		if string(gotValue) != value || string(gotScope) != hfTokenScope.String() {
			t.Errorf("sops decrypt gave scope %q and value %q", gotScope, gotValue)
		}
	})

	t.Run("age unwraps what Seal writes", func(t *testing.T) {
		f, err := Parse(seal(t, doc, id1.Recipient()))
		if err != nil {
			t.Fatal(err)
		}
		key := run([]byte(f.Age[0].Enc), ageBin, "--decrypt", "--identity", keyFile)
		if len(key) != agex25519.DataKeySize {
			t.Fatalf("age decrypted %d bytes, not a data key", len(key))
		}
		gcm, err := newGCM(key)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := openEnc(gcm, f.Value, "value:", 1, MaxFile); err != nil || string(got) != value {
			t.Errorf("the data key age unwrapped does not open the value: %q, %v", got, err)
		}
	})

	t.Run("a file sops writes opens without unencrypted_suffix", func(t *testing.T) {
		for _, order := range []string{"scope first", "value first"} {
			plain := "scope: " + hfTokenScope.String() + "\nvalue: hf_AbCdEfGh\n"
			if order == "value first" {
				plain = "value: hf_AbCdEfGh\nscope: " + hfTokenScope.String() + "\n"
			}
			path := filepath.Join(dir, "plain.yaml")
			if err := os.WriteFile(path, []byte(plain), 0o600); err != nil {
				t.Fatal(err)
			}
			written := run(nil, sopsBin, "encrypt", "--age", id1.Recipient()+","+id2.Recipient(),
				"--input-type", "yaml", "--output-type", "yaml", path)

			_, err := Parse(written)
			if !errors.Is(err, ErrProfile) || !strings.Contains(err.Error(), "unencrypted_suffix") {
				t.Fatalf("%s: Parse of the file sops wrote: %v, want unencrypted_suffix refused\n%s", order, err, written)
			}
			var kept []string
			for l := range strings.Lines(string(written)) {
				if !strings.HasPrefix(l, "    unencrypted_suffix: ") {
					kept = append(kept, l)
				}
			}
			for _, id := range []*agex25519.Identity{id1, id2} {
				d, err := open(t, []byte(strings.Join(kept, "")), id)
				if err != nil {
					t.Fatalf("%s: Open of the file sops wrote: %v", order, err)
				}
				if string(d.Value) != "hf_AbCdEfGh" || d.CheckScope(hfTokenScope) != nil {
					t.Errorf("%s: the file sops wrote opened to %s %q", order, d.Scope, d.Value)
				}
			}
		}
	})

	t.Run("a wrapping age writes unwraps here", func(t *testing.T) {
		key := make([]byte, agex25519.DataKeySize)
		rand.Read(key)
		enc := run(key, ageBin, "--encrypt", "--armor", "--recipient", id2.Recipient())
		if err := agex25519.CheckEnc(string(enc)); err != nil {
			t.Fatalf("CheckEnc of age's output: %v\n%s", err, enc)
		}
		got, err := id2.Unwrap(string(enc))
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("Unwrap of age's output = %x, %v; want %x", got, err, key)
		}
		if _, err := id1.Unwrap(string(enc)); !errors.Is(err, ErrNotMine) {
			t.Errorf("Unwrap of age's output by another key: %v, want ErrNotMine", err)
		}
	})
}
