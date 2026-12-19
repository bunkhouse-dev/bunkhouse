package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policy/load"
)

// SSHConfig returns the bunkhouse ssh-config command.
func SSHConfig() cli.Command { return sshConfigCommand(osDeps()) }

const sshConfigUsage = `usage: bunkhouse ssh-config [USERNAME] [--key FILE] [--admin-key FILE] [--write [--file PATH]] [options]

Prints the entries of an SSH config that log USERNAME in to every machine
they may log in to under the accepted policy, the machines bunkhouse access
--person USERNAME lists: a Host block with the username and the key, so
that ssh MACHINE is enough. A pattern such as dev-* stands for several
machines when it matches no other machine of the policy. A person with an
admin account also gets a Match user block, so that their admin key logs
in to it: ssh USERNAME-admin@MACHINE.

USERNAME is you when it is left out: the person dotfiles --as named here,
else the admin whose key init set up here, else the only person whose key
this computer has.

It reads the accepted policy as bunkhouse access does, from a copy of the
policy repository. Someone without one gets the same entries in the note
bunkhouse person welcome prints.

The entries sit between a # BEGIN bunkhouse and a # END bunkhouse line.
--write puts them in your SSH config, ~/.ssh/config or the file --file
names, and changes nothing else in it. It replaces those lines and what is
between them where they are. A file without them gets them just above its
first Host or Match line, so that they come after the options at the top
and before a Host * block, since ssh takes the first value it reads; a
file with neither gets them at the end. It warns of a User or IdentityFile
line above the entries that holds for every host. The first time, it keeps
the file as it was in config.bunkhouse-backup beside it. A new file is
readable by you alone. On Windows the file is %USERPROFILE%\.ssh\config,
and a file with CRLF line ends keeps them. Without --write the entries are
only printed.

Options:
`

// The keys the entries name unless told otherwise: the names the SSH guide
// gives them (bunkhouse.io/docs/ssh-setup/).
const (
	defaultLoginKey = "~/.ssh/id_ed25519"
	defaultAdminKey = "~/.ssh/id_ed25519_sk_admin"
)

// The lines that hold the entries in an SSH config.
const (
	sshBlockBegin = "# BEGIN bunkhouse"
	sshBlockEnd   = "# END bunkhouse"
)

// sshBackupSuffix follows the SSH config's name in the name of its backup.
const sshBackupSuffix = ".bunkhouse-backup"

func sshConfigCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "ssh-config",
		Summary: "Write SSH config entries for the machines a person may log in to.",
		Run: func(ctx context.Context, env *cli.Env, args []string) int {
			return runSSHConfig(ctx, env, d, args)
		},
	}
}

func runSSHConfig(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var dir, org, file string
	keys := sshKeys{login: defaultLoginKey, admin: defaultAdminKey}
	var write bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.StringVar(&keys.login, "key", defaultLoginKey, "the private key you log in with")
	fs.StringVar(&keys.admin, "admin-key", defaultAdminKey, "the private key of your admin account")
	fs.BoolVar(&write, "write", false, "put the entries in your SSH config rather than print them")
	fs.StringVar(&file, "file", "", "with --write, the SSH config to change (default: ~/.ssh/config)")
	pos, code := parseMixed(env, fs, sshConfigUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 1 {
		return usageFail(env, "give one username at most")
	}
	if file != "" && !write {
		return usageFail(env, "--file goes with --write")
	}
	for _, k := range []struct{ option, path string }{{"--key", keys.login}, {"--admin-key", keys.admin}} {
		if err := checkKeyPath(k.path); err != nil {
			return usageFail(env, "%s %q: %v", k.option, k.path, err)
		}
	}
	w, src, from, err := openAcceptedIn(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	r, err := gatherAccess(src, d.now())
	if err != nil {
		return fail(env, fmt.Errorf("the accepted policy (%s): %w", from, err))
	}
	var username string
	if len(pos) == 1 {
		username = pos[0]
	} else {
		p, _ := load.Load(src)
		if username, err = whoAmI(ctx, d, w, p, ""); err != nil {
			return fail(env, errors.New("cannot tell which person you are: give your username, as people/people.yaml has it: bunkhouse ssh-config USERNAME"))
		}
	}
	a, err := r.sshAccess(username)
	if err != nil {
		return fail(env, err)
	}
	block := sshConfigBlock(a, keys, d.now())
	if !write {
		io.WriteString(env.Stdout, block)
		return cli.ExitOK
	}
	path := file
	if path == "" {
		home, err := d.home()
		if err != nil {
			return fail(env, fmt.Errorf("your home directory: %w", err))
		}
		path = filepath.Join(home, ".ssh", "config")
	}
	done, warnings, err := writeSSHConfig(path, block)
	if err != nil {
		return fail(env, err)
	}
	for _, w := range warnings {
		fmt.Fprintf(env.Stderr, "%s: warning: %s\n", env.Prog, w)
	}
	fmt.Fprintf(env.Stdout, "%s\n", done)
	return cli.ExitOK
}

// sshKeys are the private keys the entries name, as the person gave them.
type sshKeys struct{ login, admin string }

// checkKeyPath refuses a key path that an SSH config cannot hold: one with
// a double quote or a control character in it.
func checkKeyPath(path string) error {
	if path == "" {
		return errors.New("give the path of a private key")
	}
	if strings.ContainsFunc(path, func(r rune) bool { return r == '"' || r < ' ' || r == 0x7f }) {
		return errors.New("an SSH config cannot name a file with a double quote or a control character in its name")
	}
	return nil
}

// configValue writes a value as an SSH config line takes it: in double
// quotes when it holds a space.
func configValue(v string) string {
	if strings.ContainsAny(v, " \t") {
		return `"` + v + `"`
	}
	return v
}

// sshAccess is what the SSH config entries of one person say, from what
// bunkhouse access --person shows for them.
type sshAccess struct {
	username string

	// login are the machines the person may log in to, sorted.
	login []string

	// adminAccount is the person's admin account, or "" for none; admin
	// are the machines where it has root now, sorted.
	adminAccount string
	admin        []string

	// all are every machine of the policy, sorted: a pattern stands for
	// some of them only when it matches no other.
	all []string
}

// sshAccess works out a person's machines from forPerson, the report
// bunkhouse access --person shows: a machine with one tag gets what that
// tag gives the person, and a machine with several what they give
// together. The admin account has root on a machine when its owner is
// active and it is a standing admin there, or a ticket for the tag or for
// that machine counts.
func (r *accessReport) sshAccess(username string) (*sshAccess, error) {
	pr, err := r.forPerson(username)
	if err != nil {
		return nil, err
	}
	several := map[string]bool{}
	for _, m := range r.Machines {
		several[m.Name] = true
	}
	a := &sshAccess{username: username, adminAccount: pr.AdminAccount}
	add := func(machine string, g accessPersonGrants) {
		if g.Login {
			a.login = append(a.login, machine)
		}
		if adminOn(g.Admin, machine) {
			a.admin = append(a.admin, machine)
		}
	}
	for _, t := range pr.Tags {
		for _, m := range t.Machines {
			if !several[m] {
				add(m, t.accessPersonGrants)
			}
		}
	}
	for _, m := range pr.Machines {
		add(m.Name, m.accessPersonGrants)
	}
	for _, t := range r.Tags {
		a.all = append(a.all, t.Machines...)
	}
	a.login, a.admin, a.all = sortedSet(a.login), sortedSet(a.admin), sortedSet(a.all)
	return a, nil
}

// adminOn reports whether an admin account with a source on a tag, or on
// the tags of one machine, has root on machine: a ticket for one machine
// counts on that machine alone.
func adminOn(ad *accessAdmin, machine string) bool {
	if ad == nil || !ad.Active {
		return false
	}
	return ad.Standing || slices.ContainsFunc(ad.Tickets, func(t accessTicket) bool { return t.Host == "" || t.Host == machine })
}

// sshConfigBlock is what ssh-config prints and --write puts in the SSH
// config: the entries between the BEGIN and END lines, with a comment that
// says what wrote them and when.
func sshConfigBlock(a *sshAccess, keys sshKeys, now time.Time) string {
	var b strings.Builder
	b.WriteString(sshBlockBegin + "\n")
	writeComment(&b, fmt.Sprintf("Written by bunkhouse ssh-config for %s on %s.", a.username, now.UTC().Format(time.DateOnly)))
	writeComment(&b, "Safe to write again: bunkhouse ssh-config --write replaces these lines, from BEGIN to END, and leaves the rest of the file alone.")
	b.WriteString(a.entries(keys))
	b.WriteString(sshBlockEnd + "\n")
	return b.String()
}

// entries are the SSH config entries, each after a blank line: a Match
// block for the admin account when there is one, above the Host block, so
// that the admin key is the first one offered to the admin account; then
// the Host block of the machines the person logs in to.
func (a *sshAccess) entries(keys sshKeys) string {
	var b strings.Builder
	if a.adminAccount != "" {
		b.WriteString("\n")
		if len(a.admin) == 0 {
			writeComment(&b, fmt.Sprintf("Your admin account, %s, has root on no machine now. An approval gives it root on a machine for a time.", a.adminAccount))
		} else {
			writeComment(&b, fmt.Sprintf("Your admin account, %s, has root on %s. Log in to it with ssh %s@%s.", a.adminAccount, listed(a.admin), a.adminAccount, a.admin[0]))
		}
		fmt.Fprintf(&b, "Match user %s\n    IdentityFile %s\n    IdentitiesOnly yes\n", a.adminAccount, configValue(keys.admin))
	}
	b.WriteString("\n")
	if len(a.login) == 0 {
		writeComment(&b, fmt.Sprintf("%s may log in to no machine.", a.username))
		return b.String()
	}
	writeComment(&b, fmt.Sprintf("%s logs in to %s.", a.username, listed(a.login)))
	fmt.Fprintf(&b, "Host %s\n    User %s\n    IdentityFile %s\n    IdentitiesOnly yes\n", strings.Join(hostPatterns(a.login, a.all), " "), a.username, configValue(keys.login))
	return b.String()
}

// hostPatterns are the names of a Host line for machines, of all: a
// pattern, the name's stem with *, for two or more machines whose names
// are the same stem and then digits, such as dev-* for dev-01 and dev-02,
// when it matches no other machine of all; each other machine by its name.
func hostPatterns(machines, all []string) []string {
	var out []string
	byStem := map[string][]string{}
	for _, m := range machines {
		stem := strings.TrimRight(m, "0123456789")
		if stem == m || stem == "" {
			out = append(out, m)
			continue
		}
		byStem[stem] = append(byStem[stem], m)
	}
	for stem, list := range byStem {
		other := slices.ContainsFunc(all, func(h string) bool {
			return strings.HasPrefix(h, stem) && !slices.Contains(machines, h)
		})
		if len(list) < 2 || other {
			out = append(out, list...)
			continue
		}
		out = append(out, stem+"*")
	}
	slices.Sort(out)
	return out
}

// commentWidth is the widest comment line of the entries.
const commentWidth = 78

// writeComment writes text as comment lines, wrapped.
func writeComment(b *strings.Builder, text string) {
	line := "#"
	for _, word := range strings.Fields(text) {
		if len(line) > 1 && len(line)+1+len(word) > commentWidth {
			b.WriteString(line + "\n")
			line = "#"
		}
		line += " " + word
	}
	b.WriteString(line + "\n")
}

// writeSSHConfig puts block, which runs from its BEGIN line to its END
// line, in the SSH config at path, and says what it did and what in the
// file may win over the entries. It replaces the file's own BEGIN and END
// lines and what is between them; a file without them gets block above its
// first Host or Match line, and the comment lines just above that, so that
// the entries come after the options for every host at the top of the file
// and before any Host * block; a file with no such line gets block at the
// end. No other byte changes. A file with CRLF line ends gets block with
// CRLF line ends. The first time it changes a file, it keeps the file as it
// was beside it, in NAME.bunkhouse-backup, and never writes over that
// backup again. A new file, and the .ssh directory it is in when it is
// made too, are readable by their owner alone (package localfile). A path
// that is a symbolic link is followed, so that the file it names is
// changed, and what it says names that file. Any other path is named as
// it was given: resolving it would spell it anew, and on Windows turn a
// short name such as RUNNER~1 into its long one.
func writeSSHConfig(path, block string) (done string, warnings []string, err error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if target, err := filepath.EvalSymlinks(path); err == nil {
			path = target
		}
	}
	old, err := os.ReadFile(path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", nil, err
	}
	nl := "\n"
	if bytes.Contains(old, []byte("\r\n")) {
		nl = "\r\n"
		block = strings.ReplaceAll(block, "\n", nl)
	}
	lines := configLines(old)
	start, end, err := findSSHBlock(lines, len(old))
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", path, err)
	}
	var updated []byte
	at := start // where block starts in updated
	switch {
	case start >= 0:
		updated = slices.Concat(old[:start], []byte(block), old[end:])
	case len(old) == 0:
		updated, at = []byte(block), 0
	default:
		if i := firstHostLine(lines); i >= 0 {
			// The comment lines right above the Host or Match line are
			// its own, and stay with it.
			for i > 0 && strings.HasPrefix(strings.TrimSpace(string(lines[i-1].text)), "#") {
				i--
			}
			at = lines[i].start
			before := ""
			if at > 0 && strings.TrimSpace(string(lines[i-1].text)) != "" {
				before = nl
			}
			updated = slices.Concat(old[:at], []byte(before+block+nl), old[at:])
			at += len(before)
			break
		}
		updated = slices.Clone(old)
		if !bytes.HasSuffix(updated, []byte("\n")) {
			updated = append(updated, nl...)
		}
		updated = append(updated, nl...)
		at = len(updated)
		updated = append(updated, block...)
	}
	warnings = earlierSettings(path, configLines(updated[:at]))
	if exists && bytes.Equal(updated, old) {
		return fmt.Sprintf("%s already holds these entries.", path), warnings, nil
	}

	mode := os.FileMode(0o600)
	backup := ""
	if exists {
		info, err := os.Stat(path)
		if err != nil {
			return "", nil, err
		}
		mode = info.Mode().Perm()
		backup = path + sshBackupSuffix
		f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		switch {
		case errors.Is(err, fs.ErrExist):
			backup = ""
		case err != nil:
			return "", nil, fmt.Errorf("keeping a copy of %s: %w", path, err)
		default:
			_, err = f.Write(old)
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				os.Remove(backup)
				return "", nil, fmt.Errorf("keeping a copy of %s: %w", path, err)
			}
		}
	} else if _, err := os.Stat(filepath.Dir(path)); errors.Is(err, fs.ErrNotExist) {
		if err := localfile.PrivateDir(filepath.Dir(path)); err != nil {
			return "", nil, err
		}
	}
	if err := replaceFile(path, updated, mode, !exists); err != nil {
		return "", nil, err
	}
	done = fmt.Sprintf("Added the Bunkhouse entries to %s, above its first Host or Match line", path)
	switch {
	case !exists:
		return fmt.Sprintf("Wrote %s, readable by you alone.", path), nil, nil
	case start >= 0:
		done = fmt.Sprintf("Replaced the Bunkhouse entries in %s", path)
	case at == len(updated)-len(block):
		done = fmt.Sprintf("Added the Bunkhouse entries at the end of %s", path)
	}
	if backup != "" {
		done += ", and kept the file as it was in " + backup
	}
	return done + ".", warnings, nil
}

// configLine is one line of an SSH config: where it starts in the file,
// and its text without its line end.
type configLine struct {
	start int
	text  []byte
}

// configLines splits data into its lines.
func configLines(data []byte) []configLine {
	var out []configLine
	for at := 0; at < len(data); {
		text := data[at:]
		next := len(data)
		if i := bytes.IndexByte(text, '\n'); i >= 0 {
			text, next = text[:i], at+i+1
		}
		out = append(out, configLine{start: at, text: bytes.TrimSuffix(text, []byte("\r"))})
		at = next
	}
	return out
}

// keyword splits a line of an SSH config into its keyword, lower case, and
// its value; "" for a blank line or a comment. The keyword ends at a space
// or an equals sign, as ssh reads it.
func (l configLine) keyword() (string, string) {
	t := strings.TrimSpace(string(l.text))
	if t == "" || strings.HasPrefix(t, "#") {
		return "", ""
	}
	key, value := t, ""
	if i := strings.IndexAny(t, " \t="); i >= 0 {
		key, value = t[:i], strings.TrimLeft(t[i:], " \t")
		value = strings.TrimLeft(strings.TrimPrefix(value, "="), " \t")
	}
	return strings.ToLower(key), value
}

// firstHostLine is the index of the first Host or Match line, or -1.
func firstHostLine(lines []configLine) int {
	return slices.IndexFunc(lines, func(l configLine) bool {
		k, _ := l.keyword()
		return k == "host" || k == "match"
	})
}

// earlierSettings warns of each User and IdentityFile line of lines, the
// part of the file above the entries, that holds for every host: at the
// top of the file, or in a Host * or Match all block. ssh takes the first
// User it reads, and offers keys in the order it reads them.
func earlierSettings(path string, lines []configLine) []string {
	var out []string
	every, block := true, ""
	for i, l := range lines {
		k, v := l.keyword()
		switch k {
		case "host":
			every, block = slices.Contains(strings.Fields(v), "*"), strings.TrimSpace(string(l.text))
		case "match":
			every, block = slices.Contains(strings.Fields(strings.ToLower(v)), "all"), strings.TrimSpace(string(l.text))
		case "user", "identityfile":
			if !every {
				continue
			}
			where := "at the top of the file"
			if block != "" {
				where = "under " + block
			}
			effect := "ssh takes the first User it reads, so this one wins over the entries'"
			if k == "identityfile" {
				effect = "ssh offers this key before the entries' key"
			}
			out = append(out, fmt.Sprintf("%s, line %d, %q, %s, comes before the Bunkhouse entries: %s", path, i+1, strings.TrimSpace(string(l.text)), where, effect))
		}
	}
	return out
}

// findSSHBlock finds the BEGIN line and the END line after it in the lines
// of a file of size bytes, and returns where the BEGIN line starts and
// where the END line, with its line end, ends; -1 and -1 when there is no
// BEGIN line and no END line. Anything else is for the person to set right.
func findSSHBlock(lines []configLine, size int) (start, end int, err error) {
	start, end = -1, -1
	for i, l := range lines {
		switch string(bytes.TrimSpace(l.text)) {
		case sshBlockBegin:
			if start >= 0 {
				return -1, -1, fmt.Errorf("it has two %q lines: take one of them and its entries out by hand", sshBlockBegin)
			}
			start = l.start
		case sshBlockEnd:
			if start < 0 || end >= 0 {
				return -1, -1, fmt.Errorf("it has a %q line with no %q line before it: set the file right by hand", sshBlockEnd, sshBlockBegin)
			}
			end = size
			if i+1 < len(lines) {
				end = lines[i+1].start
			}
		}
	}
	if start >= 0 && end < 0 {
		return -1, -1, fmt.Errorf("it has a %q line and no %q line after it: set the file right by hand", sshBlockBegin, sshBlockEnd)
	}
	return start, end, nil
}

// replaceFile writes a file whole with mode, through a file beside it that
// takes its place, so that the file is never half written. A private file
// is readable by its owner alone from the moment it exists: on Windows,
// where a mode says nothing of who may read, by its access control list.
func replaceFile(path string, data []byte, mode os.FileMode, private bool) error {
	var f *os.File
	var err error
	if private {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		f, err = localfile.CreatePrivate(filepath.Join(filepath.Dir(path), ".bunkhouse-"+hex.EncodeToString(random[:])))
	} else {
		f, err = os.CreateTemp(filepath.Dir(path), ".bunkhouse-")
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
