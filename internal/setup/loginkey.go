package setup

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/signing/sshsig"
)

// gatherLoginKey sets the first admin's login key, the key init writes to
// people/keys/NAME.pub in place of their signing keys: from --login-key, or
// on a terminal when the key that signs here is a hardware key, from the
// answer to one question. A hardware key asks for a touch at every login
// with it; a normal key for logins does not, and the hardware key stays the
// admin key. With neither, the signing keys are the login keys, as they
// were before.
//
// With an identity provider, init adds no person, so it writes no login
// key and asks nothing.
func gatherLoginKey(ctx context.Context, d deps, o *options, ui *prompter, ask bool, p *plan) error {
	if o.loginKey != "" {
		if p.directory != "" {
			return errors.New("--login-key: with an identity provider the sync job adds you as a person, so init writes no login key. After its first run, add yours as people/keys/USERNAME.pub in a pull request")
		}
		line, err := readLoginKey(o.loginKey)
		if err != nil {
			return fmt.Errorf("--login-key %s: %v", o.loginKey, err)
		}
		p.loginKey = line
		return nil
	}
	if !ask || p.directory != "" || !hardwareKey(p.signKeyLine) {
		return nil
	}
	ok, err := ui.yesNo("Your admin key is a hardware key, so each login with it needs a touch. Use a normal SSH key for everyday logins?",
		"The hardware key stays your admin key and signs. Answer no to log in with it too.", true)
	if err != nil || !ok {
		return err
	}
	var found []localKey
	for _, k := range findKeys(ctx, d) {
		if !k.security() {
			found = append(found, k)
		}
	}
	if len(found) == 0 {
		ui.Say("  No normal SSH key is in ssh-agent or %s. Make one with ssh-keygen -t ed25519, then add its .pub line to people/keys/%s.pub in a pull request. Until then you log in with your hardware key.", sshDirName(runtime.GOOS), p.admins[0].name)
		return nil
	}
	options := make([]string, 0, len(found)+1)
	for _, k := range found {
		options = append(options, k.describe())
	}
	options = append(options, "another key: a .pub file")
	i, err := ui.choose("Your login key", "It goes in people/keys/"+p.admins[0].name+".pub. Machines take it for your own account, never for an admin account.", options, 1)
	if err != nil {
		return err
	}
	if i < len(found) {
		p.loginKey = found[i].line()
		return nil
	}
	answer, err := ui.ask("The key's .pub file", "", "", func(s string) error {
		_, err := readLoginKey(s)
		return err
	})
	if err != nil {
		return err
	}
	p.loginKey, err = readLoginKey(answer)
	return err
}

// readLoginKey reads a login key from a .pub file, or from a key with its
// .pub beside it, and returns its line. It must be a normal key of one of
// the two types C1 allows that need no touch: ssh-ed25519 or
// ecdsa-sha2-nistp256.
func readLoginKey(path string) (string, error) {
	line, _, err := readKeyArg(path)
	if errors.Is(err, sshsig.ErrKeyType) {
		return "", fmt.Errorf("%v. A login key here is ssh-ed25519 or ecdsa-sha2-nistp256: make one with ssh-keygen -t ed25519", err)
	}
	if err != nil {
		return "", err
	}
	key, _, err := signer.ParseKeyLine(line)
	if err != nil {
		return "", err
	}
	if key.SecurityKey() {
		return "", fmt.Errorf("%s %s is a hardware key, and the login key is the normal key that needs no touch. To log in with your hardware key, give no login key", key.Type(), key.Fingerprint())
	}
	return line, nil
}

// hardwareKey reports whether line is a security key's.
func hardwareKey(line string) bool {
	key, _, err := signer.ParseKeyLine(line)
	return err == nil && key.SecurityKey()
}

// sshDirName is the directory of a person's SSH keys as their system names
// it: ~/.ssh, and %USERPROFILE%\.ssh on Windows.
func sshDirName(goos string) string {
	if goos == "windows" {
		return `%USERPROFILE%\.ssh`
	}
	return "~/.ssh"
}
