package setup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/signing"
)

// BundleKey returns the bunkhouse bundle-key command: replace the bundle
// key, before it expires or because it was stolen, and give the build job
// the new one once the change is accepted.
func BundleKey() cli.Command { return bundleKeyCommand(osDeps()) }

func bundleKeyCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "bundle-key",
		Summary: "Replace the bundle key: before it expires, or at once when it was stolen.",
		Subcommands: []cli.Command{
			{Name: "replace", Summary: "Make a new bundle key and add it to admins.yaml, for bunkhouse sign to sign.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return bundleKeyReplace(ctx, env, d, args)
			}},
			{Name: "install", Summary: "Give the build job the new bundle key, once the change that lists it is accepted.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return bundleKeyInstall(ctx, env, d, args)
			}},
		},
	}
}

const bundleKeyReplaceUsage = `usage: bunkhouse bundle-key replace [--retire NAME]... [options]

Makes a new bundle key, keeps its private half in a file only you can read,
and appends its public half under bundle_keys in admins.yaml. Then run
bunkhouse sign: replacing a bundle key is a new admins record, which the
admins sign.

Before a key expires, the old one stays listed until its not_after, so the
build job goes on signing with it until it has the new one.

A stolen key is retired at once: give --retire with its name. Tools only
append to admins.yaml, so this prints the lines to delete before you sign;
the record you sign then leaves the stolen key out, and every snapshot
signed under the old record ends with it.

The policy directory must be up to date with the accepted policy, with no
changes to its files that are not committed.

Options:
`

func bundleKeyReplace(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var dir, org, name, expires string
	var retire multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.Var(&retire, "retire", "a bundle key to take out at once, by name, because it was stolen; may be repeated")
	fs.StringVar(&name, "name", "", "the new key's name (default: build-YYYY-MM-DD)")
	fs.StringVar(&expires, "expires", "", "when the new key expires, as 2027-03-17T09:30:00Z (default and most: 90 days from now)")
	pos, code := parseMixed(env, fs, bundleKeyReplaceUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	now := d.now().UTC().Truncate(time.Second)
	notAfter := now.Add(signing.MaxBundleKeyLife * time.Second)
	if expires != "" {
		t, err := time.Parse(time.RFC3339, expires)
		if err != nil || t.Location() != time.UTC {
			return usageFail(env, "--expires is a time such as 2027-03-17T09:30:00Z, in UTC")
		}
		notAfter = t
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, dir, org, false)
	if err != nil {
		return fail(env, err)
	}
	if err := w.current(ctx); err != nil {
		return fail(env, err)
	}
	r, err := prepareBundleKey(w.dir, now, name, notAfter, retire)
	if err != nil {
		return fail(env, err)
	}
	orgID, err := orgOf(w.dir)
	if err != nil {
		return fail(env, err)
	}
	keyFile, err := saveBundleKey(d, orgID, r.key.Name, r.private)
	if err != nil {
		return fail(env, fmt.Errorf("keeping the new key: %w", err))
	}
	if err := writeIn(w.dir, edit.AdminsFile, r.change.Files[edit.AdminsFile]); err != nil {
		os.Remove(keyFile)
		return fail(env, err)
	}

	ui.Say("Added the bundle key %s to %s, expiring at %s.", r.key.Name, edit.AdminsFile, r.key.NotAfter.Format(time.RFC3339))
	ui.Say("Its private half is in %s, which only you can read. It is kept nowhere else.", keyFile)
	for _, l := range r.retire {
		ui.Say("\nThe stolen key %s is retired at once. Tools only append to %s (C1, \"Who writes each file\"), so delete its lines yourself, lines %d to %d:\n\n%s", l.name, edit.AdminsFile, l.first, l.last, indent(l.text))
	}
	ui.Say("\nNext:")
	step := 1
	if len(r.retire) > 0 {
		ui.Say("  %d. Delete the lines above.", step)
		step++
	}
	ui.Say("  %d. bunkhouse sign: it shows the admins record that lists the new key, signs it and the snapshot again, and commits the change, and pushes it or opens a pull request.", step)
	if w.s != nil && w.s.Host == "github" {
		ui.Say("  %d. Once the change is accepted, give the build job the new key; this deletes the copy here:", step+1)
	} else {
		ui.Say("  %d. Once the change is accepted, give the build job the new key, then delete this copy:", step+1)
	}
	for _, line := range installSteps(w.s, r.key.Name, keyFile) {
		ui.Say("       %s", line)
	}
	if len(r.retire) > 0 {
		ui.Say("     Do it as soon as the change is accepted: the build job's key is no longer listed then, so nothing is published until it has the new one.")
	} else {
		ui.Say("     Until then the build job signs with the key it has, which hosts accept until its not_after.")
	}
	return cli.ExitOK
}

// current refuses a working copy with changes to the policy files that are
// not committed, and one that the accepted policy, as just fetched, has
// moved past: a new admins record is built on the accepted one, and the
// change would not be what is signed.
func (w *workspace) current(ctx context.Context) error {
	if w.repo == nil {
		return nil
	}
	if dirty, err := w.repo.Status(ctx, existing(w.dir, policyPaths)...); err != nil {
		return err
	} else if len(dirty) > 0 {
		return fmt.Errorf("%s has changes that are not committed (%s): commit them first", w.dir, strings.Join(dirty, ", "))
	}
	ref, err := w.accepted(ctx)
	if err != nil {
		return err
	}
	return w.upToDate(ctx, ref)
}

// bundleKeyChange is a new bundle key and the change that lists it.
type bundleKeyChange struct {
	key     edit.NewBundleKey
	private ed25519.PrivateKey
	change  *edit.Change
	retire  []retiredLines
}

// retiredLines are the lines of admins.yaml that list a key to retire.
type retiredLines struct {
	name        string
	first, last int
	text        string
}

// prepareBundleKey makes the new key and the change, and finds the lines
// of each key to retire, without writing anything.
func prepareBundleKey(dir string, now time.Time, name string, notAfter time.Time, retire []string) (*bundleKeyChange, error) {
	src, err := dirsource.Open(dir)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	if name == "" {
		if name, err = edit.BundleKeyName(src, now); err != nil {
			return nil, err
		}
	}
	r := &bundleKeyChange{}
	for _, old := range retire {
		if old == name || slices.ContainsFunc(r.retire, func(l retiredLines) bool { return l.name == old }) {
			return nil, fmt.Errorf("--retire %s is given twice, or is the new key", old)
		}
		first, last, text, err := edit.BundleKeyLines(src, old)
		if err != nil {
			return nil, fmt.Errorf("--retire %s: %w", old, err)
		}
		r.retire = append(r.retire, retiredLines{name: old, first: first, last: last, text: text})
	}
	if _, r.private, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	r.key = edit.NewBundleKey{Name: name, Public: bundlekey.Public(r.private), NotAfter: notAfter}
	c, err := edit.AddBundleKey(src, now, r.key)
	if err != nil {
		return nil, err
	}
	if err := edit.Check(src, c, now); err != nil {
		return nil, err
	}
	r.change = c
	return r, nil
}

// saveBundleKey writes the private half of a new bundle key, as bunkhouse
// build reads a key file, to <config>/bunkhouse/bundle-keys/<org_id>/:
// readable and writable by its owner only, and never over another file.
func saveBundleKey(d deps, org, name string, key ed25519.PrivateKey) (string, error) {
	base, err := d.configDir()
	if err != nil {
		return "", fmt.Errorf("the user's configuration directory: %w", err)
	}
	dir := filepath.Join(base, "bunkhouse", "bundle-keys", org)
	for _, p := range []string{filepath.Dir(dir), dir} {
		if err := localfile.PrivateDir(p); err != nil {
			return "", err
		}
	}
	path := filepath.Join(dir, name+".key")
	f, err := localfile.CreatePrivate(path)
	if errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("%s is there already, from a replace whose change was not kept: delete it, or give another --name", path)
	}
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n")
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// installSteps are the commands that give the build job the key in file,
// named name, where init's settings s say the build job is: bundle-key
// install where the host runs one, which deletes the file once the key is
// stored, or by hand.
func installSteps(s *settings, name, file string) []string {
	if s == nil || s.Host != "github" {
		return []string{
			"store it where the job that runs bunkhouse build reads it: as " + bundlekey.EnvVar + ", or as the file it gives --bundle-key-file;",
			"rm " + shellQuote(file),
		}
	}
	return []string{"bunkhouse bundle-key install " + shellQuote(name) + " --org " + s.OrgID}
}

const bundleKeyInstallUsage = `usage: bunkhouse bundle-key install [NAME] [options]

Gives the build job the bundle key that bunkhouse bundle-key replace made
and kept here, once the change that lists it is accepted: it stores the key
where the host's build job reads it, on GitHub as its secret, and then
deletes the copy here. NAME is the key's name; it may be left out when one
key is kept here.

It refuses while the last admins record of the accepted policy, as just
fetched, does not list the key: the build job would sign bundles that no
host accepts. It refuses a key that has expired.

Options:
`

func bundleKeyInstall(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var dir, org, file string
	var keep bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.StringVar(&file, "file", "", "the key file, in place of NAME: the base64 of the 32-byte Ed25519 seed")
	fs.BoolVar(&keep, "keep", false, "keep the copy here once the key is stored")
	pos, code := parseMixed(env, fs, bundleKeyInstallUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 1 || len(pos) == 1 && file != "" {
		return usageFail(env, "give one key: NAME or --file")
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, dir, org, false)
	if err != nil {
		return fail(env, err)
	}
	if w.host == nil {
		return fail(env, fmt.Errorf("init's settings for the policy in %s are not on this machine, so where the build job runs is not known: run this where init ran, or store the key by hand", w.dir))
	}
	orgID, err := orgOf(w.dir)
	if err != nil {
		return fail(env, err)
	}
	if file == "" {
		name := ""
		if len(pos) == 1 {
			name = pos[0]
		}
		if file, err = keptBundleKey(d, orgID, name); err != nil {
			return fail(env, err)
		}
	}
	key, err := bundlekey.Load(file, nil)
	if err != nil {
		return fail(env, err)
	}
	listed, ref, err := acceptedBundleKey(ctx, w, key, d.now())
	if err != nil {
		return fail(env, err)
	}
	if err := w.host.SetBundleKey(ctx, key); err != nil {
		return fail(env, err)
	}
	ui.Say("The accepted policy (%s) lists the bundle key %s, expiring at %s. Stored it for the build job of %s: it signs with it from its next run.",
		ref, listed.ID, time.Unix(listed.NotAfter, 0).UTC().Format(time.RFC3339), w.host)
	if keep {
		ui.Say("The copy in %s is kept, as asked: delete it once the build has published with the new key.", file)
		return cli.ExitOK
	}
	if err := os.Remove(file); err != nil {
		return fail(env, fmt.Errorf("the key is stored, and deleting the copy here failed: %w; delete %s yourself", err, file))
	}
	ui.Say("Deleted the copy in %s: the build job's is the only one.", file)
	return cli.ExitOK
}

// keptBundleKey is the file of the bundle key name that bundle-key replace
// kept for org, or of the only one kept when name is "".
func keptBundleKey(d deps, org, name string) (string, error) {
	base, err := d.configDir()
	if err != nil {
		return "", fmt.Errorf("the user's configuration directory: %w", err)
	}
	dir := filepath.Join(base, "bunkhouse", "bundle-keys", org)
	if name != "" {
		if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			return "", fmt.Errorf("%q is not the name of a bundle key", name)
		}
		path := filepath.Join(dir, name+".key")
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("no bundle key %s is kept here (%s): it was installed already, or made on another machine; give it with --file", name, path)
		}
		return path, nil
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.key"))
	switch len(files) {
	case 0:
		return "", fmt.Errorf("no bundle key is kept in %s: make one with bunkhouse bundle-key replace, or give it with --file", dir)
	case 1:
		return files[0], nil
	}
	var names []string
	for _, f := range files {
		names = append(names, strings.TrimSuffix(filepath.Base(f), ".key"))
	}
	return "", fmt.Errorf("%s are kept here: say which to install", strings.Join(names, ", "))
}

// acceptedBundleKey returns the entry of key in the last admins record of
// the accepted policy, as just fetched, and the ref it was read at. It
// refuses a key that record does not list, and one that has expired at now.
func acceptedBundleKey(ctx context.Context, w *workspace, key ed25519.PrivateKey, now time.Time) (signing.BundleKey, string, error) {
	var data []byte
	ref, err := w.accepted(ctx)
	if err != nil {
		return signing.BundleKey{}, "", err
	}
	if w.repo != nil {
		data, err = w.repo.Show(ctx, ref, signed.ChainFile)
	} else {
		ref = w.dir
		data, err = os.ReadFile(filepath.Join(w.dir, signed.ChainFile))
	}
	if err != nil {
		return signing.BundleKey{}, "", fmt.Errorf("the admins chain of the accepted policy: %w", err)
	}
	chain, err := signed.ReadChain(data)
	if err != nil {
		return signing.BundleKey{}, "", fmt.Errorf("%s on %s: %w", signed.ChainFile, ref, err)
	}
	head, err := signing.ParseAdminsRecord(chain[len(chain)-1].Payload)
	if err != nil {
		return signing.BundleKey{}, "", fmt.Errorf("the last record of %s on %s: %w", signed.ChainFile, ref, err)
	}
	listed, err := bundlekey.Find(key, head.BundleKeys, now.Unix())
	switch {
	case errors.Is(err, bundlekey.ErrNotListed):
		return signing.BundleKey{}, "", fmt.Errorf("the accepted policy (%s) does not list this bundle key yet: install it once the change that adds it, signed with bunkhouse sign, is merged. Until then the build job keeps signing with the key it has", ref)
	case err != nil:
		return signing.BundleKey{}, "", err
	}
	return listed, ref, nil
}

// indent puts two spaces before each line of text.
func indent(text string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, l := range lines {
		lines[i] = "  " + l
	}
	return strings.Join(lines, "\n")
}
