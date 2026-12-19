package setup

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
)

const secretSetUsage = `usage: bunkhouse secret set NAME [--from-file FILE] [options]

Replaces the value of the secret NAME and writes its encrypted file, for
the machines and readers its signed entry gives. No signature is needed.
The value comes from --from-file, or from standard input when it is not a
terminal. On a terminal it comes from your editor, on a private file in
memory (on disk on Windows: see bunkhouse secret edit --help); where there
is no directory in memory, as on macOS, you type or paste it at a prompt
that does not show it. The prompt takes one line: give a value of more than
one line, such as a PEM key or a JSON credential, with --from-file. The
value never comes from the command line.

If NAME's entry was changed and is not signed yet, it stops: the value is
written for the signed entry only.

Options:
`

func (r *secretRun) set(args []string) int {
	pos, code := r.parse(secretSetUsage, args, true, false)
	if pos == nil && code >= 0 {
		return code
	}
	name, code := secretName(r.env, pos, 1, "the secret's name, once")
	if code >= 0 {
		return code
	}
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	// Refuse before the value is asked for.
	v, err := r.verify("")
	if err != nil {
		return r.fail(err)
	}
	if _, _, err := v.st.Signed(name); err != nil {
		return r.fail(err)
	}
	value, err := r.readValue(name)
	if err != nil {
		return r.fail(err)
	}
	defer clear(value)
	return r.writeValue("secret set", "set-"+name, name, value)
}

// writeValue writes the secret's file with value in a change of its own,
// and says who it was encrypted for and what happens next.
func (r *secretRun) writeValue(command, slug, name string, value []byte) int {
	var rc *secrets.Recipients
	v, err := r.valueChange(command, slug, "set the value of the secret "+name, func(v *verified) ([]string, error) {
		files, got, err := r.seal(v.st, name, value)
		rc = got
		return files, err
	})
	if err != nil {
		return r.fail(err)
	}
	r.ui.Say("%s is encrypted for %s.", name, recipientWords(rc))
	r.whatNext(v)
	return cli.ExitOK
}

// recipientWords names recipients for a person: machines and laptop keys.
func recipientWords(rc *secrets.Recipients) string {
	if rc == nil {
		return "nobody"
	}
	var parts []string
	if len(rc.Hosts) > 0 {
		parts = append(parts, "the machines "+strings.Join(rc.HostNames(), ", "))
	}
	if len(rc.Laptops) > 0 {
		var people []string
		for _, l := range rc.Laptops {
			if len(people) == 0 || people[len(people)-1] != l.Person {
				people = append(people, l.Person)
			}
		}
		parts = append(parts, "the laptop keys of "+strings.Join(people, ", "))
	}
	return strings.Join(parts, " and ")
}

const secretEditUsage = `usage: bunkhouse secret edit NAME [options]

Decrypts the secret NAME with this laptop's key, after checking that its
file was written for its signed entry, into a private file in memory
($XDG_RUNTIME_DIR, else /dev/shm; directory 0700, file 0600), and opens
$VISUAL or $EDITOR on it. If the value changed, it writes the file again
and commits it, as bunkhouse secret set does. The private file is
overwritten with zeros and removed when the editor exits, also on an
interrupt. Your editor may keep swap or backup files elsewhere.

On Windows there is no directory in memory: the private file is on disk,
under %LOCALAPPDATA%\bunkhouse\tmp, readable by you alone, and the editor
is %VISUAL% or %EDITOR%, else Notepad. bunkhouse secret set, with
--from-file or on standard input, keeps a value off the disk.

On macOS, and on Linux where neither directory is in memory, edit refuses:
give the new value with bunkhouse secret set NAME --from-file FILE, or type
a value of one line at the prompt of bunkhouse secret set NAME.

Options:
`

func (r *secretRun) edit(args []string) int {
	pos, code := r.parse(secretEditUsage, args, false, false)
	if pos == nil && code >= 0 {
		return code
	}
	name, code := secretName(r.env, pos, 1, "the secret's name, once")
	if code >= 0 {
		return code
	}
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	v, err := r.verify("")
	if err != nil {
		return r.fail(err)
	}
	if _, _, err := v.st.Signed(name); err != nil {
		return r.fail(err)
	}
	if !r.sd.privateDir(r.d.getenv("XDG_RUNTIME_DIR")) {
		return r.fail(fmt.Errorf("there is no private directory in memory here for the editor ($XDG_RUNTIME_DIR or /dev/shm on tmpfs; macOS has none), so the value is not opened: give the new value from a file with bunkhouse secret set %s --from-file FILE, or type a value of one line at the prompt of bunkhouse secret set %s", name, name))
	}
	value, err := r.current(v, name)
	if err != nil {
		return r.fail(err)
	}
	edited, err := r.editValue(name, value)
	same := err == nil && bytes.Equal(edited, value)
	clear(value)
	if err != nil {
		return r.fail(err)
	}
	defer clear(edited)
	if same {
		r.ui.Say("%s's value did not change: nothing was written.", name)
		return cli.ExitOK
	}
	if len(edited) == 0 {
		return r.fail(fmt.Errorf("the value of %s is empty now: a secret's value is at least one byte, so nothing was written (bunkhouse secret remove %s removes it)", name, name))
	}
	return r.writeValue("secret edit", "edit-"+name, name, edited)
}

// current is the secret's value, decrypted with this laptop's key, after
// the scope check against the snapshot in hand. C1: "before get shows one,
// it decrypts the file and makes the scope check".
func (r *secretRun) current(v *verified, name string) ([]byte, error) {
	sec, ok := secrets.Find(v.st.Snapshot, name)
	if !ok {
		if e := v.st.Entry(name); e != nil && !e.Removed {
			return nil, fmt.Errorf("%s's entry is not signed yet: run bunkhouse sign, or ask an admin", name)
		}
		return nil, edit.NoSecret(v.st.Policy, name)
	}
	if sec.Readers != signing.ReadersGroup {
		return nil, fmt.Errorf("nobody away from its machines can read %s, which is root-only: give the new value with bunkhouse secret set %s", name, name)
	}
	data, err := r.readSecretFile(name)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, fmt.Errorf("%s has no file yet: give its value with bunkhouse secret set %s", name, name)
	}
	value, why := r.openFile(v, name, data, v.st.Snapshot)
	if value == nil {
		return nil, errors.New(why)
	}
	return value, nil
}

const secretGetUsage = `usage: bunkhouse secret get NAME [options]

Writes the value of the secret NAME to standard output, exactly as it is,
after decrypting it with this laptop's key and checking that its file was
written for its signed entry. Only the members of its reader group who have
a laptop key can; a root-only secret is read on its machines alone.

Options:
`

func (r *secretRun) get(args []string) int {
	pos, code := r.parse(secretGetUsage, args, false, false)
	if pos == nil && code >= 0 {
		return code
	}
	name, code := secretName(r.env, pos, 1, "the secret's name, once")
	if code >= 0 {
		return code
	}
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	v, err := r.verify("")
	if err != nil {
		return r.fail(err)
	}
	value, err := r.current(v, name)
	if err != nil {
		return r.fail(err)
	}
	defer clear(value)
	if _, err := r.env.Stdout.Write(value); err != nil {
		return r.fail(err)
	}
	return cli.ExitOK
}
