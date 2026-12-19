package setup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

// entryChange is a change to a secret's entry in secrets/access.yaml:
// add, rotate, grant, revoke and remove. Each changes the signed scope or
// where the secret goes, so it is signed (C1, "The whole entry is signed").
type entryChange struct {
	command, slug, name string
	make                func(src *dirsource.Dir, now time.Time) (*edit.Change, error)

	// newValue: the command takes a new value (add, rotate).
	newValue bool

	// carry: the value is carried over to the new entry (grant, revoke);
	// drop: when it cannot be, the file is taken out (revoke).
	carry, drop bool

	// remove: the file is taken out (remove).
	remove bool

	// waiting is what a person who cannot sign is told to do next.
	waiting string

	// done is said once the change is made, as an admin.
	done string
}

// changeEntry makes an entry change. PLAN, section 1.1: a plain summary
// before anything is written, then the one flow: for an admin, edit, sign,
// encrypt and commit; for anyone else, the entry is proposed and the
// command says who signs it and what then. C1 forces the two steps for a
// person who cannot sign: "If the entry was changed and not yet signed,
// the tool stops and says to sign first."
func (r *secretRun) changeEntry(ec entryChange) int {
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	v, err := r.verify("")
	if err != nil {
		return r.fail(err)
	}
	now := r.d.now().UTC().Truncate(time.Second)

	// The change on the working copy as it is, for the summary and to
	// refuse early: the same change is made again where it is committed.
	src, err := dirsource.Open(r.w.dir)
	if err != nil {
		return r.fail(err)
	}
	c, err := ec.make(src, now)
	src.Close()
	if err != nil {
		return r.fail(err)
	}
	p1, err := r.loadWith(c)
	if err != nil {
		return r.fail(err)
	}
	var before *secrets.Summary
	if sec, _, err := v.st.Signed(ec.name); err == nil {
		before = v.st.Describe(v.st.Snapshot, sec)
	}
	after := summaryOf(v.st, p1, v.st.Snapshot, ec.name)
	switch {
	case after != nil:
		r.say(ec.name+":", append(after.Lines(), secrets.Changes(before, after)...))
		if len(after.Machines) == 0 && len(after.Laptops) == 0 {
			return r.fail(nobodyCouldRead(after))
		}
	case before != nil:
		r.say(ec.name+", removed:", []string{"Machines that lose it: " + orNone(before.Machines), "People who lose it: " + orNone(before.Members)})
	}

	key, admin, cleanup, err := r.signer(v.acc)
	if err != nil {
		return r.fail(err)
	}
	defer cleanup()

	var value []byte
	if admin != "" && ec.newValue {
		if r.valueOnStdin() && !r.o.yes {
			return r.fail(errValueStdin)
		}
		if value, err = r.readValue(ec.name); err != nil {
			return r.fail(err)
		}
		defer clear(value)
		if after != nil {
			n := len(after.Machines) + len(after.Laptops)
			if most := sopsfile.MaxValue(n); len(value) > most {
				return r.fail(fmt.Errorf("the value of %s is %d KiB; with %d recipients the largest value that fits a 1 MiB file is %d KiB", ec.name, len(value)/1024, n, most/1024))
			}
		}
	}

	spec := changeSpec{
		command: ec.command, slug: ec.slug, writeOnly: r.o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) { return ec.make(src, now) },
	}
	var signedState *verified
	var notes []string
	signed := false
	switch {
	case admin != "":
		sign := signAfter(r.ctx, r.env, r.d, r.w, r.ui, key, r.o.yes, &signed)
		spec.after = func(ctx context.Context, ref string) ([]string, error) {
			var files []string
			if ec.remove {
				// A removed secret has no file: it goes before the
				// signing, whose checks refuse one.
				var err error
				if files, err = r.takeOut(ec.name); err != nil {
					return files, err
				}
			}
			more, err := sign(ctx, ref)
			files = append(files, more...)
			if err != nil || !signed {
				return files, err
			}
			v2, err := r.verify(ref)
			if err != nil {
				return files, err
			}
			signedState = v2
			more, note, err := r.afterSign(v2, ec, value)
			if note != "" {
				notes = append(notes, note)
			}
			return append(files, more...), err
		}
	case ec.remove:
		spec.after = func(context.Context, string) ([]string, error) { return r.takeOut(ec.name) }
	}
	if err := r.w.change(r.ctx, r.env, spec); err != nil {
		return r.fail(err)
	}
	for _, n := range notes {
		r.ui.Say("%s", n)
	}
	if admin == "" || !signed {
		r.ui.Say("%s", ec.waiting)
		return cli.ExitOK
	}
	if ec.done != "" {
		r.ui.Say("%s", ec.done)
	}
	r.whatNext(signedState)
	return cli.ExitOK
}

// afterSign writes the secret's file once its entry is signed: the new
// value, the value carried over, or no file.
func (r *secretRun) afterSign(v *verified, ec entryChange, value []byte) ([]string, string, error) {
	switch {
	case ec.newValue:
		files, _, err := r.seal(v.st, ec.name, value)
		return files, "", err
	case ec.carry:
		return r.carry(v, ec)
	}
	return nil, "", nil
}

// carry writes the secret's file for its new entry with the value of the
// file there. PLAN, unclear line 3: the old file is checked against the
// accepted policy's entry, which it was written for, and the new one is
// written under the newly signed one, so that a grant does not mean typing
// the value again. Where nobody here can decrypt it, the value is asked
// for; revoke, which must not wait for it, takes the file out instead.
func (r *secretRun) carry(v *verified, ec entryChange) ([]string, string, error) {
	data, err := r.readSecretFile(ec.name)
	if err != nil {
		return nil, "", err
	}
	if data == nil {
		return nil, fmt.Sprintf("%s has no file yet: give its value with bunkhouse secret set %s.", ec.name, ec.name), nil
	}
	value, why := r.openFile(v, ec.name, data, v.st.Base, v.st.Snapshot)
	if value == nil && (r.o.fromFile != "" || r.d.terminal(r.env)) {
		r.ui.Say("%s: give its value.", why)
		var err error
		if value, err = r.readValue(ec.name); err != nil {
			return nil, "", err
		}
	}
	if value == nil {
		if ec.drop {
			files, err := r.takeOut(ec.name)
			return files, fmt.Sprintf("%s, so its file is taken out: the machines stop delivering it until someone runs bunkhouse secret set %s with the value.", why, ec.name), err
		}
		return nil, "", fmt.Errorf("%s: give the value with --from-file, or run this on a terminal", why)
	}
	defer clear(value)
	files, _, err := r.seal(v.st, ec.name, value)
	return files, "", err
}

// openFile decrypts the secret's file with this laptop's key and makes the
// scope check against the entry in one of the snapshots given. It returns
// the value, or nil and why not.
func (r *secretRun) openFile(v *verified, name string, data []byte, against ...*signing.Snapshot) ([]byte, string) {
	// The file was written for the accepted entry, or the one in hand
	// when the accepted policy does not have it yet.
	sec, ok := secrets.Find(v.st.Base, name)
	if !ok {
		sec, ok = secrets.Find(v.st.Snapshot, name)
	}
	if ok && sec.Readers != signing.ReadersGroup {
		return nil, fmt.Sprintf("%s is root-only, so nobody away from its machines can read it", name)
	}
	id, err := r.laptopKey(v.st.OrgID)
	if err != nil {
		return nil, fmt.Sprintf("you cannot decrypt %s: %v", name, err)
	}
	value, err := v.st.Open(name, data, id, against...)
	if errors.Is(err, sopsfile.ErrScope) {
		return nil, err.Error()
	}
	if err != nil {
		return nil, fmt.Sprintf("you cannot decrypt %s: %v", name, err)
	}
	return value, ""
}

// takeOut deletes the secret's file from the working copy, and returns its
// path when there was one to commit.
func (r *secretRun) takeOut(name string) ([]string, error) {
	path := edit.SecretFile(name)
	err := os.Remove(filepath.Join(r.w.dir, filepath.FromSlash(path)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []string{path}, nil
}

// nobodyCouldRead is the error for an entry that reaches no machine and no
// laptop.
func nobodyCouldRead(sm *secrets.Summary) error {
	tags := strings.Join(sm.Tags, ", ")
	if sm.Group == "" {
		return fmt.Errorf("no machine has tag %s yet and the secret is root-only, so nobody could read %s: enroll a machine with that tag first", tags, sm.Name)
	}
	return fmt.Errorf("no machine has tag %s yet and nobody in the group %s has a laptop key, so nobody could read %s: enroll a machine with that tag first, or a member runs bunkhouse secret key", tags, sm.Group, sm.Name)
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

// secretName checks a secret's name from the command line.
func secretName(env *cli.Env, pos []string, want int, what string) (string, int) {
	if len(pos) != want {
		return "", usageFail(env, "give %s", what)
	}
	if err := names.TagHostSecret(pos[0]); err != nil {
		return "", usageFail(env, "%q is not a secret's name: %v", pos[0], err)
	}
	return pos[0], -1
}

const secretAddUsage = `usage: bunkhouse secret add NAME --tags TAG[,TAG...] [--group GROUP] [--env VAR | --link PATH] [options]

Adds the secret NAME to secrets/access.yaml: the machines of the tags get
it, root reads it there, and so does the group, when one is given. It shows
who will be able to read it, by machine and person, before it writes.

As an admin it then signs the entry, takes the value and writes the
encrypted file, in one change. The value comes from --from-file, from
standard input when it is not a terminal, or from your editor; where the
editor has no private directory in memory, as on macOS, you type or paste
it at a prompt that does not show it, which takes one line: give a value of
more than one line, such as a PEM key, with --from-file. The value never
comes from the command line. Anyone else proposes the entry: once an admin
has signed it, run bunkhouse secret set NAME on it.

Options:
`

func (r *secretRun) add(args []string) int {
	var tags, group, envVar, link, services, restart string
	fs := flag.NewFlagSet(r.env.Prog, flag.ContinueOnError)
	r.o.define(fs, true, true)
	fs.StringVar(&tags, "tags", "", "the tags of the machines that get it, such as gpu or tag:gpu, separated by commas")
	fs.StringVar(&group, "group", "", "the group whose members read it (default: root alone)")
	fs.StringVar(&envVar, "env", "", "an environment variable that holds the value in the readers' login shells, such as HF_TOKEN")
	fs.StringVar(&link, "link", "", "a path in each reader's home that links to the file, such as .aws/credentials")
	fs.StringVar(&services, "services", "", "systemd units that use it, separated by commas")
	fs.StringVar(&restart, "restart", "", "auto: restart those units when the value changes (default: manual)")
	pos, code := parseMixed(r.env, fs, secretAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	name, code := secretName(r.env, pos, 1, "the secret's name, once")
	if code >= 0 {
		return code
	}
	if tags == "" {
		return usageFail(r.env, "give --tags: the tags of the machines that get %s", name)
	}
	n := edit.NewSecret{Name: name, Tags: splitTags(tags), Group: group, EnvVar: envVar, HomeLink: link, Restart: restart}
	for u := range strings.SplitSeq(services, ",") {
		if u = strings.TrimSpace(u); u != "" {
			n.Services = append(n.Services, u)
		}
	}
	return r.changeEntry(entryChange{
		command: "secret add", slug: "secret-" + name, name: name, newValue: true,
		make:    func(src *dirsource.Dir, now time.Time) (*edit.Change, error) { return edit.AddSecret(src, now, n) },
		waiting: fmt.Sprintf("An admin signs this change. Then run bunkhouse secret set %s on it; the value is kept nowhere until then.", name),
		done:    fmt.Sprintf("%s is signed and its value written.", name),
	})
}

const secretRotateUsage = `usage: bunkhouse secret rotate NAME [options]

Rotates the secret NAME: raises its generation, which makes every earlier
file of it undeliverable, and writes the new value. This is what to do
after someone who could read it leaves, or when a machine that got it is
no longer trusted: bunkhouse secret rotation-checklist USER lists them.

As an admin it signs and writes the value in one change. The value comes
from --from-file, from standard input when it is not a terminal, or from
your editor; where the editor has no private directory in memory, as on
macOS, from a hidden prompt of one line. Anyone else proposes the new
generation: once an admin has signed it, run bunkhouse secret set NAME on
it.

Options:
`

func (r *secretRun) rotate(args []string) int {
	pos, code := r.parse(secretRotateUsage, args, true, true)
	if pos == nil && code >= 0 {
		return code
	}
	name, code := secretName(r.env, pos, 1, "the secret's name, once")
	if code >= 0 {
		return code
	}
	return r.changeEntry(entryChange{
		command: "secret rotate", slug: "rotate-" + name, name: name, newValue: true,
		make: func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
			return edit.ChangeSecret(src, now, name, "rotate the secret "+name, func(s *edit.Secrets, e *load.SecretEntry) error { return edit.Rotate(s, e) })
		},
		waiting: fmt.Sprintf("An admin signs this change. Then run bunkhouse secret set %s on it with the new value; until it is written, the machines stop delivering %s.", name, name),
		done:    fmt.Sprintf("%s is rotated: the new generation is signed and its value written. Change the value wherever it came from too, if you have not.", name),
	})
}

const secretGrantUsage = `usage: bunkhouse secret grant NAME tag:TAG | group:GROUP [options]

Sends the secret NAME to the machines of another tag, or lets a group read
it. A secret has one reader group. It shows who gains it, by machine and
person, before it writes.

As an admin it signs and carries the value over in one change, when your
laptop key can read it; otherwise it asks for the value. Anyone else
proposes the change: once an admin has signed it, someone who can read the
secret runs bunkhouse secret sync NAME on it, before it is merged.

Options:
`

func (r *secretRun) grant(args []string) int { return r.grantOrRevoke(args, true) }

const secretRevokeUsage = `usage: bunkhouse secret revoke NAME tag:TAG | group:GROUP [options]

Stops sending the secret NAME to the machines of a tag, or stops a group
reading it (root alone reads it then). It shows who loses it before it
writes. Whoever could read it may have kept a copy: rotate it too.

As an admin it signs and carries the value over in one change, when your
laptop key can read it; when nobody here can, the file is taken out until
someone sets the value again. Anyone else proposes the change.

Options:
`

func (r *secretRun) revoke(args []string) int { return r.grantOrRevoke(args, false) }

func (r *secretRun) grantOrRevoke(args []string, grant bool) int {
	usage, verb := secretGrantUsage, "grant"
	if !grant {
		usage, verb = secretRevokeUsage, "revoke"
	}
	pos, code := r.parse(usage, args, true, true)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 2 {
		return usageFail(r.env, "give the secret's name and tag:TAG or group:GROUP")
	}
	name, code := secretName(r.env, pos[:1], 1, "the secret's name")
	if code >= 0 {
		return code
	}
	what := pos[1]
	ec := entryChange{
		command: "secret " + verb, slug: verb + "-" + name, name: name, carry: true, drop: !grant,
		make: func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
			return edit.ChangeSecret(src, now, name, fmt.Sprintf("%s %s on the secret %s", verb, what, name), func(s *edit.Secrets, e *load.SecretEntry) error {
				if grant {
					return edit.Grant(s, e, what)
				}
				return edit.Revoke(s, e, what)
			})
		},
		waiting: fmt.Sprintf("An admin signs this change: bunkhouse sign, where it is. Then, before it is merged, someone who can read %s runs bunkhouse secret sync %s there, which carries the value over; merged without that, the machines stop delivering %s until its value is set again.", name, name, name),
	}
	if !grant {
		ec.done = fmt.Sprintf("Whoever could read %s may have kept a copy: bunkhouse secret rotate %s.", name, name)
		ec.waiting += fmt.Sprintf(" Whoever could read it may have kept a copy: bunkhouse secret rotate %s.", name)
	}
	return r.changeEntry(ec)
}

const secretRemoveUsage = `usage: bunkhouse secret remove NAME [options]

Removes the secret NAME: marks its entry removed, which is signed, and
deletes its file. The machines take it away once the change is built. The
name is never used again.

Options:
`

func (r *secretRun) remove(args []string) int {
	pos, code := r.parse(secretRemoveUsage, args, false, true)
	if pos == nil && code >= 0 {
		return code
	}
	name, code := secretName(r.env, pos, 1, "the secret's name, once")
	if code >= 0 {
		return code
	}
	return r.changeEntry(entryChange{
		command: "secret remove", slug: "remove-" + name, name: name, remove: true,
		make: func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
			return edit.RemoveSecret(src, now, name)
		},
		waiting: fmt.Sprintf("An admin signs this change. Once it is merged and built, the machines take %s away. Whoever could read it may have kept a copy: change it wherever it came from.", name),
		done:    fmt.Sprintf("%s is removed. Whoever could read it may have kept a copy: change it wherever it came from.", name),
	})
}
