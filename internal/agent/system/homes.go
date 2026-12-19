package system

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/nofollow"
)

// agentDirs are the directories of the agent's own that WriteUnder and
// WriteView make, owned by the agent's user, when they are missing, with
// the mode of each. Every other dir given to WriteUnder must exist: an
// admin account's home is made by CreateAdminHome and nothing else.
var agentDirs = map[string]fs.FileMode{
	accountview.Dir:         0o755,
	accountview.DotfilesDir: 0o755,
	accountview.TeamDir:     0o755,
	accountview.OwnDir:      0o755,
	accountview.AdminDir:    0o755,
	// C3: kept copies are "in directories owned by root with mode 0700".
	accountview.ReplacedDir: 0o700,
}

// openUnder opens the host directory dir, every part of it without
// following a link, making it first if it is one of agentDirs. The parts of
// dir may be on other file systems (a home on its own mount); nothing below
// it may.
func (h Host) openUnder(dir string) (*nofollow.Dir, error) {
	if !path.IsAbs(dir) || path.Clean(dir) != dir {
		return nil, fmt.Errorf("system: not a clean absolute path: %q", dir)
	}
	prefix, err := h.path("/")
	if err != nil {
		return nil, err
	}
	root, err := nofollow.Open(prefix)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	rel := strings.TrimPrefix(dir, "/")
	if rel == "" {
		rel = "."
	}
	d, err := root.Walk(rel, true, 0, nofollow.Owner{})
	if mode, ok := agentDirs[dir]; ok && errors.Is(err, fs.ErrNotExist) {
		if parent, perr := root.Walk(path.Dir(rel), true, 0o755, nofollow.Owner{}); perr == nil {
			d, err = parent.Walk(path.Base(rel), false, mode, nofollow.Owner{})
			parent.Close()
		}
	}
	return d, err
}

// searchable is mode with the search bit added wherever the read bit is:
// the mode of a directory that holds files of mode.
func searchable(mode fs.FileMode) fs.FileMode {
	m := mode.Perm()
	return m | m&0o444>>2
}

// WriteUnder writes the file with nofollow: every directory from the root
// down is opened without following a link, those below dir also without
// leaving dir's file system, and the missing ones below dir are made owned
// by uid and gid.
func (h Host) WriteUnder(dir, rel string, content []byte, mode fs.FileMode, uid, gid uint32) error {
	d, err := h.openUnder(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	sub, name := nofollow.Split(rel)
	own := nofollow.Owner{UID: int(uid), GID: int(gid), Chown: true}
	in, err := d.Walk(sub, false, searchable(mode), own)
	if err != nil {
		return err
	}
	defer in.Close()
	return in.Write(name, content, mode, own)
}

// RemoveUnder removes the file with nofollow. A directory on the way that
// is missing means the file is not there.
func (h Host) RemoveUnder(dir, rel string) error {
	d, err := h.openUnder(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	sub, name := nofollow.Split(rel)
	in, err := d.Walk(sub, false, 0, nofollow.Owner{})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()
	return in.Remove(name)
}

// ReadUnder reads the file with nofollow.
func (h Host) ReadUnder(dir, rel string, max int64) ([]byte, error) {
	d, err := h.openUnder(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	sub, name := nofollow.Split(rel)
	in, err := d.Walk(sub, false, 0, nofollow.Owner{})
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return in.Read(name, max)
}

// WriteView writes the two files of a view in accountview.Dir, each as a
// new file renamed into place, owned by the agent's user with group gid.
// The .env file is written first: a view names no variable that its .env
// lacks.
func (h Host) WriteView(name string, view, env []byte, gid uint32) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || strings.HasPrefix(name, ".") {
		return fmt.Errorf("system: not an account name: %q", name)
	}
	d, err := h.openUnder(accountview.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	own := nofollow.Owner{UID: os.Geteuid(), GID: int(gid), Chown: true}
	if err := d.Write(name+".env", env, 0o440, own); err != nil {
		return err
	}
	return d.Write(name+".json", view, 0o440, own)
}

// agentProgram is the agent's own program, which RemoveLinks runs again as
// the account.
var agentProgram = "/proc/self/exe"

// linksLimit is how long RemoveLinks waits for the account's part.
const linksLimit = 30 * time.Second

// RemoveLinks runs `bunkhoused session-open --remove-links HOME` as the
// account, with a fixed environment, from /, in its own process group,
// which is ended at linksLimit. As the account it changes only what the
// account may change, also in a home on a network mount with root
// squashing; it follows no link (session.RemoveLinks).
func (h Host) RemoveLinks(home string, uid, gid uint32) error {
	if !path.IsAbs(home) || path.Clean(home) != home || uid == 0 {
		return fmt.Errorf("system: no removal of links in %q as %d", home, uid)
	}
	dir, err := h.path(home)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), linksLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, agentProgram, "session-open", "--remove-links", dir)
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}},
		Setpgid:    true,
	}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("system: the removal of the secret links in %s: %w: %s", home, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
