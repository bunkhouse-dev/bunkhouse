package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/nofollow"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/bundle/outer"
)

// PersonalLimit is how long the run of a personal repository may take.
const PersonalLimit = 10 * time.Minute

// retryAfter is how long after a failed or cut-off run the next login
// tries again.
const retryAfter = 24 * time.Hour

// cloneDir is where the hook clones a repository for stow and install.sh,
// relative to the home. chezmoi and yadm keep their own.
const cloneDir = ".local/share/bunkhouse/personal-dotfiles"

// readPersonal reads the record of the last run.
func readPersonal(home *nofollow.Dir) (*accountview.PersonalRun, error) {
	d, err := home.Walk(accountview.StateDir, false, 0, nofollow.Owner{})
	if err != nil {
		return nil, err
	}
	defer d.Close()
	b, err := d.Read(accountview.PersonalName, 1<<20)
	if err != nil {
		return nil, err
	}
	var r accountview.PersonalRun
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func writePersonal(home *nofollow.Dir, r accountview.PersonalRun) error {
	d, err := home.Walk(accountview.StateDir, false, 0o700, nofollow.Owner{})
	if err != nil {
		return err
	}
	defer d.Close()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return d.Write(accountview.PersonalName, append(b, '\n'), 0o600, nofollow.Owner{})
}

// personalDue reports whether the personal repository runs at this login:
// once, at the account's first session, and again only when repo or method
// changes (PLAN.md 1.2), or a day after a run that failed or was cut off.
func personalDue(dir string, want accountview.ViewRepo, now time.Time) bool {
	home, err := nofollow.Open(dir)
	if err != nil {
		return false
	}
	defer home.Close()
	r, err := readPersonal(home)
	if err != nil {
		return true
	}
	if r.Repo != want.Repo || r.Method != want.Method {
		return true
	}
	if r.Finished != 0 && r.Error == "" {
		return false
	}
	return now.Sub(time.Unix(r.Started, 0)) > retryAfter
}

// startPersonal records the run as started and starts it, detached, in a
// session of its own, with its output in the log. It does not wait.
func startPersonal(a table.Account) {
	home, err := nofollow.Open(a.Home)
	if err != nil {
		return
	}
	defer home.Close()
	v, err := accountview.Read(a.Name)
	if err != nil || v.Personal == nil {
		return
	}
	if err := writePersonal(home, accountview.PersonalRun{Repo: v.Personal.Repo, Method: v.Personal.Method, Started: time.Now().Unix()}); err != nil {
		return
	}
	logFile, err := os.OpenFile(filepath.Join(a.Home, accountview.StateDir, accountview.PersonalLog), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer logFile.Close()
	cmd := exec.Command(self, "session-open", "--personal")
	cmd.Dir = a.Home
	cmd.Env = accountEnv(a)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		cmd.Process.Release()
	}
}

// personalRun is the run of the personal repository, as the account, with
// its output in the log: C1's repo and method. chezmoi, yadm and stow are
// run so that they never overwrite a file that exists in the home;
// install.sh is the account's own script and does what it does.
func personalRun(ctx context.Context) {
	a, err := me()
	if err != nil {
		return
	}
	v, err := accountview.Read(a.Name)
	if err != nil || v.Personal == nil {
		return
	}
	home, err := nofollow.Open(a.Home)
	if err != nil {
		return
	}
	defer home.Close()
	state, err := home.Walk(accountview.StateDir, false, 0o700, nofollow.Owner{})
	if err != nil {
		return
	}
	state.Close()
	lock, err := os.OpenFile(filepath.Join(a.Home, accountview.StateDir, "personal-dotfiles.lock"), os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		fmt.Println("bunkhouse: another run of the personal repository is going on")
		return
	}
	rec, err := readPersonal(home)
	if err != nil {
		rec = &accountview.PersonalRun{Started: time.Now().Unix()}
	}
	rec.Repo, rec.Method = v.Personal.Repo, v.Personal.Method
	fmt.Printf("bunkhouse: %s: %s %s\n", time.Now().UTC().Format(time.RFC3339), rec.Method, rec.Repo)

	ctx, cancel := context.WithTimeout(ctx, PersonalLimit)
	defer cancel()
	// The account's own programs come first, as in its own shell.
	env := append(accountEnv(a), "GIT_TERMINAL_PROMPT=0")
	for i, kv := range env {
		if dirs, ok := strings.CutPrefix(kv, "PATH="); ok {
			env[i] = "PATH=" + a.Home + "/.local/bin:" + a.Home + "/bin:" + dirs
		}
	}
	r := &runner{ctx: ctx, home: a.Home, env: env, out: os.Stdout}
	err = r.apply(*v.Personal)
	if ctx.Err() != nil {
		err = fmt.Errorf("cut off after %s", PersonalLimit)
	}
	rec.Finished = time.Now().Unix()
	rec.Error = ""
	if err != nil {
		rec.Error = err.Error()
		fmt.Printf("bunkhouse: failed: %v\n", err)
	} else {
		fmt.Println("bunkhouse: done")
	}
	writePersonal(home, *rec)
}

// runner runs the programs of one method in the home.
type runner struct {
	ctx  context.Context
	home string
	env  []string
	out  io.Writer
}

// run runs a program in dir, with its output in the log.
func (r *runner) run(dir, name string, args ...string) error {
	_, err := r.output(dir, name, false, args...)
	return err
}

// output runs a program in dir and returns its standard output, which goes
// to the log as well unless keep is set; its standard error goes to the
// log.
func (r *runner) output(dir, name string, keep bool, args ...string) ([]byte, error) {
	if !strings.Contains(name, "/") {
		if _, err := lookPath(name, r.env); err != nil {
			return nil, fmt.Errorf("%s is not installed on this machine; ask an admin of the machine to install it", name)
		}
	}
	cmd := exec.CommandContext(r.ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = r.env
	cmd.Stderr = r.out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	out, err := cmd.Output()
	if !keep {
		r.out.Write(out)
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out, nil
}

// lookPath finds a program on the PATH of env.
func lookPath(name string, env []string) (string, error) {
	for _, kv := range env {
		if dirs, ok := strings.CutPrefix(kv, "PATH="); ok {
			for dir := range strings.SplitSeq(dirs, ":") {
				p := filepath.Join(dir, name)
				if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
					return p, nil
				}
			}
		}
	}
	return "", exec.ErrNotFound
}

// fresh moves aside what is at rel in the home, so that a repository is
// cloned anew: when it changed, or after a run that did not finish.
func (r *runner) fresh(rel string) error {
	p := filepath.Join(r.home, rel)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return os.MkdirAll(filepath.Dir(p), 0o700)
	}
	aside := p + ".old-" + time.Now().UTC().Format("20060102T150405Z")
	fmt.Fprintf(r.out, "bunkhouse: moving the earlier clone to %s\n", aside)
	return os.Rename(p, aside)
}

// apply applies the repository by its method.
func (r *runner) apply(repo accountview.ViewRepo) error {
	switch repo.Method {
	case outer.MethodChezmoi:
		return r.chezmoi(repo.Repo)
	case outer.MethodYadm:
		return r.yadm(repo.Repo)
	case outer.MethodStow:
		return r.stow(repo.Repo)
	case outer.MethodInstallSh:
		return r.installSh(repo.Repo)
	}
	return fmt.Errorf("%q is not a method this version knows", repo.Method)
}

// chezmoi clones the repository as chezmoi's source and applies only the
// targets that do not exist in the home: chezmoi would otherwise replace a
// file that differs. Scripts in the repository are not run.
func (r *runner) chezmoi(repo string) error {
	if err := r.fresh(".local/share/chezmoi"); err != nil {
		return err
	}
	if err := r.run(r.home, "chezmoi", "init", "--no-tty", "--", repo); err != nil {
		return err
	}
	out, err := r.output(r.home, "chezmoi", true, "managed", "--include=files,symlinks", "--path-style=absolute")
	if err != nil {
		return err
	}
	var absent, kept []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if line == "" || !strings.HasPrefix(line, r.home+"/") {
			continue
		}
		if _, err := os.Lstat(line); errors.Is(err, fs.ErrNotExist) {
			absent = append(absent, line)
		} else {
			kept = append(kept, strings.TrimPrefix(line, r.home+"/"))
		}
	}
	if len(kept) > 0 {
		fmt.Fprintf(r.out, "bunkhouse: left as they are, because they exist: %s (chezmoi diff shows the differences)\n", strings.Join(kept, ", "))
	}
	if len(absent) == 0 {
		return nil
	}
	return r.run(r.home, "chezmoi", append([]string{"apply", "--no-tty", "--"}, absent...)...)
}

// yadm clones the repository with yadm, which checks out only the files
// that do not exist and leaves the others as they are. Its bootstrap is
// not run.
func (r *runner) yadm(repo string) error {
	if err := r.fresh(".local/share/yadm/repo.git"); err != nil {
		return err
	}
	return r.run(r.home, "yadm", "clone", "--no-bootstrap", repo)
}

// stow clones the repository and stows each of its packages (its top-level
// directories) into the home. stow changes nothing for a package when a
// file of it exists in the home.
func (r *runner) stow(repo string) error {
	if err := r.fresh(cloneDir); err != nil {
		return err
	}
	dir := filepath.Join(r.home, cloneDir)
	if err := r.run(r.home, "git", "clone", "--depth", "1", "--", repo, dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var failed []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := r.run(dir, "stow", "--no-folding", "-d", dir, "-t", r.home, "--", e.Name()); err != nil {
			fmt.Fprintf(r.out, "bunkhouse: %v\n", err)
			failed = append(failed, e.Name())
		}
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		return fmt.Errorf("stow left these packages out, usually because a file of theirs exists in the home: %s", strings.Join(failed, ", "))
	}
	return nil
}

// installSh clones the repository and runs its install.sh there.
func (r *runner) installSh(repo string) error {
	if err := r.fresh(cloneDir); err != nil {
		return err
	}
	dir := filepath.Join(r.home, cloneDir)
	if err := r.run(r.home, "git", "clone", "--depth", "1", "--", repo, dir); err != nil {
		return err
	}
	info, err := os.Lstat(filepath.Join(dir, "install.sh"))
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("the repository has no install.sh at its top")
	}
	if info.Mode()&0o100 != 0 {
		return r.run(dir, "./install.sh")
	}
	return r.run(dir, "sh", "install.sh")
}
