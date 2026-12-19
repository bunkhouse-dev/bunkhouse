package setup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/policyhost/localgit"
)

// policyPaths are the paths of the policy directory that the tools read
// (C1, "The tree"): what a change is made of. A working copy with changes
// to them that are not committed is not changed by a command, so that a
// command never commits a person's work in progress by accident.
var policyPaths = []string{
	"admins.yaml", "admins.chain.json", "privileged.sig.json", "retired-ids", "usernames.go", "sync.yaml",
	"groups.yaml", "shares.yaml", "people", "machines", "secrets", "approvals", "requests", "dotfiles",
}

// workspace is where a day-to-day command makes its change: the working
// copy of the policy, and what init set up for it on this machine.
//
// Each day-to-day command edits the files, then commits and pushes, or opens
// the pull request. How
// a change reaches the accepted policy is the host's (policyhost.Host):
//
//   - On the default branch, a command starts a new change from the
//     accepted policy as just fetched. Where the host reviews changes, that
//     is a branch of its own, pushed and proposed (a pull request on
//     GitHub), and the working copy goes back to the default branch; where
//     it does not, the change is committed to the default branch, and
//     pushed when there is somewhere to push.
//   - On another branch, a command adds its commit to that branch's change
//     and pushes and proposes it as above.
//   - Outside Git, or with --write-only, it only writes the files.
type workspace struct {
	d  deps
	ui *prompter

	// s are init's settings for this organisation, or nil when they are
	// not on this machine: another admin's laptop, say.
	s *settings

	dir    string
	branch string          // the accepted policy
	host   policyhost.Host // nil without settings
	repo   *localgit.Repo  // nil outside Git

	// target is the branch the last change was committed on, and
	// proposal the link the host gave when it proposed it; both "" when
	// there was none.
	target, proposal string

	// command is sign or approve, for --pr's messages and commits; ""
	// elsewhere.
	command string

	// proposer, where there is no host, opens the pull request for a
	// pushed branch: the clone's origin on GitHub, for a request. Nil
	// leaves it to the person.
	proposer proposer
}

// proposer opens a pull request from branch into base.
type proposer interface {
	Propose(ctx context.Context, branch, base, title, body string) (string, error)
}

// openWorkspace finds the working copy: dir, or the current directory when
// it holds admins.yaml, or the one init set up for org. With local, the
// host is not opened: nothing will be pushed.
func openWorkspace(ctx context.Context, d deps, ui *prompter, dir, org string, local bool) (*workspace, error) {
	w := &workspace{d: d, ui: ui}
	if dir == "" {
		if _, err := os.Stat("admins.yaml"); err == nil {
			dir = "."
		}
	}
	if dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		w.dir = abs
		if id, err := orgOf(abs); err == nil {
			if s, err := loadSettings(d, id); err == nil {
				w.s = s
			}
		} else {
			return nil, fmt.Errorf("%s is not a policy directory: %v", abs, err)
		}
	} else {
		s, err := findSettings(d, org)
		if err != nil {
			return nil, fmt.Errorf("%v; give the policy directory with --dir", err)
		}
		w.s, w.dir = s, s.Dir
	}
	if w.s != nil {
		w.branch = w.s.Branch
		if !local {
			host, err := hostFor(ctx, d, w.s, ui, hostAsk{})
			if err != nil {
				return nil, err
			}
			w.host = host
		}
	}
	if repo, err := localgit.Open(ctx, w.dir, "", d.gitEnv); err == nil {
		w.repo = repo
		if w.branch == "" {
			w.branch = defaultBranch(ctx, repo)
		}
	}
	return w, nil
}

// defaultBranch is the accepted policy's branch of a working copy without
// settings: what origin calls its default, or the current branch.
func defaultBranch(ctx context.Context, repo *localgit.Repo) string {
	if name := repo.OriginHead(ctx); name != "" {
		return name
	}
	b, _ := repo.Branch(ctx)
	return b
}

// remote is where the working copy pushes, with the host's credentials
// when the host has them.
func (w *workspace) remote() *policyhost.Remote {
	if w.host != nil {
		return w.host.Remote()
	}
	return nil
}

// hasRemote reports whether there is somewhere to push.
func (w *workspace) hasRemote(ctx context.Context) bool {
	return w.repo != nil && w.repo.HasOrigin(ctx)
}

// reviewed reports whether a change reaches the default branch only
// through review. Without settings, a working copy with an origin is
// treated as reviewed: the change goes on a branch of its own.
func (w *workspace) reviewed(ctx context.Context) bool {
	if w.host != nil {
		return w.host.Reviewed()
	}
	return w.hasRemote(ctx)
}

// accepted fetches the accepted policy, when there is an origin, and
// returns the ref that names it.
func (w *workspace) accepted(ctx context.Context) (string, error) {
	if w.repo == nil {
		return "", nil
	}
	if !w.hasRemote(ctx) {
		return w.branch, nil
	}
	if err := w.repo.Fetch(ctx, w.remote(), w.branch); err != nil {
		return "", fmt.Errorf("fetching %s: %w", w.branch, err)
	}
	return "origin/" + w.branch, nil
}

// signKey is the key init signs with here, and what to call when done
// with it; "" when init's settings are not here.
func (w *workspace) signKey() (string, func(), error) {
	if w.s == nil || (w.s.SignKey == "" && w.s.SignKeyLine == "") {
		return "", func() {}, nil
	}
	return signPath(w.s.SignKeyLine, w.s.SignKey)
}

// changeSpec is one change a command makes.
type changeSpec struct {
	// command names the command, for the commit message: "person add".
	command string

	// slug names the change's branch: "add-sarah".
	slug string

	// make reads the state in the working copy and returns the change.
	make func(src *dirsource.Dir) (*edit.Change, error)

	// after, when set, runs once the files are written, on the ref of
	// the accepted policy, and returns further files it wrote: sign.
	after func(ctx context.Context, acceptedRef string) ([]string, error)

	writeOnly bool

	// fromAccepted starts the change from the accepted policy even on
	// another branch, and goes back to that branch after: init --repair,
	// whose change is no part of the person's.
	fromAccepted bool

	// ownBranch puts the change on a new branch of its own from the
	// accepted policy, whatever branch the working copy is on and whether
	// or not the host reviews changes, and goes back after: a request,
	// which a pull request carries alone. title, when set, is the commit's
	// and the pull request's title in place of the summary's, and body
	// the pull request's text.
	ownBranch   bool
	title, body string
}

// change makes a change and finishes the job, as workspace says.
func (w *workspace) change(ctx context.Context, env *cli.Env, spec changeSpec) error {
	if spec.writeOnly || w.repo == nil {
		c, written, err := w.apply(ctx, spec, "")
		if err != nil {
			return err
		}
		w.notes(c)
		w.ui.Say("Wrote %s in %s. Commit them as one change: %s.", strings.Join(written, ", "), w.dir, c.Summary)
		if runtime.GOOS == "windows" {
			for _, path := range c.Paths() {
				if c.Exec[path] {
					w.ui.Say("%s is executable, and Windows cannot mark it so: after git add, run git update-index --chmod=+x %s.", path, path)
				}
			}
		}
		return nil
	}
	if dirty, err := w.repo.Status(ctx, existing(w.dir, policyPaths)...); err != nil {
		return err
	} else if len(dirty) > 0 {
		return fmt.Errorf("%s has changes that are not committed (%s): commit them first, or give --write-only", w.dir, strings.Join(dirty, ", "))
	}
	orig, _ := w.repo.Branch(ctx)
	base, err := w.accepted(ctx)
	if err != nil {
		return err
	}
	remote, reviewed := w.hasRemote(ctx), w.reviewed(ctx)
	target, back := orig, ""
	var undo func()
	switch {
	case orig != "" && orig != w.branch && !spec.fromAccepted && !spec.ownBranch:
		// Add to the change on this branch.
	case reviewed || spec.ownBranch:
		target = w.newBranch(ctx, spec.slug)
		if err := w.repo.NewBranch(ctx, target, base); err != nil {
			return err
		}
		back = orig
		if back == "" {
			back = w.branch
		}
		undo = func() {
			w.repo.Switch(ctx, back)
			w.repo.DeleteBranch(ctx, target)
		}
	default:
		target = w.branch
		if orig != w.branch {
			if err := w.repo.Switch(ctx, w.branch); err != nil {
				return err
			}
			undo = func() { w.repo.Switch(ctx, orig) }
			back = orig
		}
		if base != w.branch {
			if err := w.repo.FastForward(ctx, base); err != nil {
				return fmt.Errorf("bringing %s up to date with %s: %w", w.branch, base, err)
			}
		}
	}
	c, written, err := w.apply(ctx, spec, base)
	if err != nil {
		w.repo.Discard(ctx, written)
		if undo != nil {
			undo()
		}
		return err
	}
	title := capitalise(c.Summary)
	if spec.title != "" {
		title = spec.title
	}
	if err := w.repo.Commit(ctx, written, title+"\n\nWritten by bunkhouse "+spec.command+"."); err != nil {
		return err
	}
	w.notes(c)
	return w.finish(ctx, finishing{target: target, back: back, title: title, body: spec.body, remote: remote,
		reviewed: (reviewed || spec.ownBranch && w.host != nil) && target != w.branch, ownBranch: spec.ownBranch})
}

// catchUp brings a working copy that is on the accepted policy's branch,
// with nothing of its own (no commit the accepted policy lacks, nothing
// uncommitted), up to the accepted policy at base, as git pull would, and
// says so. Such a copy is only behind: a command works from the accepted
// policy, and is not refused as a change that needs signing again. A copy
// on another branch, or with commits of its own, is a change, and is left.
func (w *workspace) catchUp(ctx context.Context, base string) error {
	if w.repo == nil || base == "" || base == w.branch {
		return nil
	}
	if b, _ := w.repo.Branch(ctx); b != w.branch {
		return nil
	}
	if dirty, err := w.repo.Status(ctx, existing(w.dir, policyPaths)...); err != nil || len(dirty) > 0 {
		return err
	}
	if own, err := w.repo.Count(ctx, base, "HEAD"); err != nil || own > 0 {
		return err
	}
	if behind, err := w.repo.Count(ctx, "HEAD", base); err != nil || behind == 0 {
		return err
	}
	if err := w.repo.FastForward(ctx, base); err != nil {
		return fmt.Errorf("bringing %s up to date with %s: %w", w.branch, base, err)
	}
	w.ui.Say("Brought your copy of the policy up to the accepted policy (%s), as git pull would.", base)
	return nil
}

// finishing is a committed change on its way to the accepted policy.
type finishing struct {
	target, back, title, body string
	remote, reviewed          bool

	// ownBranch is a change that stays on its branch until an admin acts
	// on it: no line about its merge.
	ownBranch bool
}

// finish pushes the committed change and proposes it, and goes back to
// the branch the person was on.
func (w *workspace) finish(ctx context.Context, f finishing) error {
	defer func() {
		if f.back != "" {
			w.repo.Switch(ctx, f.back)
		}
	}()
	w.target = f.target
	if !f.remote {
		w.ui.Say("Committed on %s in %s.", f.target, w.dir)
		if f.target != w.branch && !f.ownBranch {
			w.ui.Say("It becomes the accepted policy once %s is merged into %s.", f.target, w.branch)
		}
		return nil
	}
	if err := w.repo.PushBranch(ctx, w.remote(), f.target); err != nil {
		return fmt.Errorf("the change is committed on %s, and pushing it failed: %w", f.target, err)
	}
	if !f.reviewed {
		w.ui.Say("Committed and pushed to %s.", f.target)
		return nil
	}
	body := f.body
	if body == "" {
		body = "Made with bunkhouse. Merging it makes it the accepted policy."
	}
	var link string
	var err error
	switch {
	case w.host != nil:
		link, err = w.host.Propose(ctx, f.target, f.title, body)
	case w.proposer != nil:
		link, err = w.proposer.Propose(ctx, f.target, w.branch, f.title, body)
	default:
		w.ui.Say("Pushed the branch %s: open a pull request for it into %s.", f.target, w.branch)
		return nil
	}
	if err != nil {
		return fmt.Errorf("pushed the branch %s, and proposing it failed: %w", f.target, err)
	}
	if link == "" {
		w.ui.Say("Pushed the branch %s.", f.target)
		return nil
	}
	w.proposal = link
	w.ui.Say("Pushed %s and proposed it: %s", f.target, link)
	return nil
}

// apply makes the change in the working copy: it writes the files and
// runs spec.after. It returns the paths it wrote, even on an error, so
// that they can be put back.
func (w *workspace) apply(ctx context.Context, spec changeSpec, acceptedRef string) (*edit.Change, []string, error) {
	src, err := dirsource.Open(w.dir)
	if err != nil {
		return nil, nil, err
	}
	c, err := spec.make(src)
	src.Close()
	if err != nil {
		return nil, nil, err
	}
	var written []string
	for _, path := range c.Removed {
		written = append(written, path)
		if err := removeIn(w.dir, path); err != nil {
			return nil, written, err
		}
	}
	for _, path := range c.Paths() {
		written = append(written, path)
		mode := os.FileMode(0o644)
		if c.Exec[path] {
			mode = 0o755
		}
		if err := writeInMode(w.dir, path, c.Files[path], mode); err != nil {
			return nil, written, err
		}
		if w.repo != nil && !spec.writeOnly {
			if err := w.repo.StageMode(ctx, path, c.Exec[path]); err != nil {
				return nil, written, err
			}
		}
	}
	if spec.after != nil {
		more, err := spec.after(ctx, acceptedRef)
		for _, p := range more {
			if !slices.Contains(written, p) {
				written = append(written, p)
			}
		}
		if err != nil {
			return nil, written, err
		}
	}
	return c, written, nil
}

// notes says a change's notes.
func (w *workspace) notes(c *edit.Change) {
	for _, n := range c.Notes {
		w.ui.Say("%s", n)
	}
}

// newBranch is a branch name for a change that no branch here or on
// origin has.
func (w *workspace) newBranch(ctx context.Context, slug string) string {
	name := "bunkhouse/" + slug
	for i := 2; ; i++ {
		_, onOrigin := w.repo.Resolve(ctx, "refs/remotes/origin/"+name)
		if !w.repo.HasBranch(ctx, name) && onOrigin != nil {
			return name
		}
		name = fmt.Sprintf("bunkhouse/%s-%d", slug, i)
	}
}

// existing are the paths of list that are in dir.
func existing(dir string, list []string) []string {
	var out []string
	for _, p := range list {
		if _, err := os.Lstat(filepath.Join(dir, p)); err == nil {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"admins.yaml"}
	}
	return out
}

// writeIn writes the file at path, a slash path, whole into the directory
// dir: to a new file beside it, then renamed into place. Every step stays
// inside dir (os.Root): a symbolic link on the way that leads out of it is
// refused, so that a working copy never has a file written elsewhere, and
// a link in the file's place is replaced, not followed.
func writeIn(dir, path string, data []byte) error {
	return writeInMode(dir, path, data, 0o644)
}

// writeInMode is writeIn with the file's mode: 0755 for an executable
// dotfile.
func writeInMode(dir, path string, data []byte, mode os.FileMode) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.FromSlash(path)
	if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(name), ".bunkhouse-"+hex.EncodeToString(random[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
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
		err = root.Rename(tmp, name)
	}
	if err != nil {
		root.Remove(tmp)
	}
	return err
}

// removeIn deletes the file at path, a slash path, in the directory dir,
// as writeIn writes one: never outside dir. A file that is not there is
// not an error. The directories it leaves empty are removed too, up to
// the first one that is not empty, so that no empty directory is left in a
// dotfiles tree.
func removeIn(dir, path string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.FromSlash(path)
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for d := filepath.Dir(name); d != "." && strings.Count(filepath.ToSlash(d), "/") > 0; d = filepath.Dir(d) {
		if root.Remove(d) != nil {
			break
		}
	}
	return nil
}

// capitalise makes the first letter of s upper case.
func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// errNoKey is a signing with no key given and none set up here.
var errNoKey = errors.New("no signing key: give --key, the key you sign with")
