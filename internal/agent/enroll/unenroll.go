package enroll

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
)

// Unenroll takes the host back out of Bunkhouse and puts back what
// enrollment changed, leaving the accounts' homes in place. Each step looks
// before it changes anything, so a second run changes nothing and a run
// after a crash finishes the first.
//
// The order keeps logins closed throughout. The service is stopped first, so
// that nothing writes again what is being removed. The agent then withdraws
// everything, as for a host that has left the signed host list (R5): keys,
// sudo rules, secrets and their drop-ins for services, whose units it
// restarts, and every account's sessions and processes. The per-person
// limits go after it. Then the lookup
// module leaves nsswitch.conf, so that no managed name resolves, and only
// after that does the sshd drop-in go. A failure in any step up to the
// module stops before the drop-in is removed. The command sudo goes back to
// what it was once the agent's sudo rules are gone. A withdrawal that fails
// leaves the agent's configuration and records in place for the next run.
func (e *Enroller) Unenroll() error {
	e.hostFamily()
	if err := e.stopService(); err != nil {
		return err
	}
	// A withdrawal that fails does not stop what follows: the steps up to
	// the drop-in only close logins further. It is returned at the end.
	withdrawErr := e.withdraw()
	if withdrawErr != nil {
		e.say("Could not withdraw everything: %v", withdrawErr)
	}
	if err := e.removeKeysAndRules(); err != nil {
		return err
	}
	if err := e.restoreSudo(); err != nil {
		return err
	}
	if err := e.removeServiceDropIns(); err != nil {
		return err
	}
	if err := e.removeNFS(); err != nil {
		return err
	}
	if err := e.removeLimits(); err != nil {
		return err
	}
	if err := e.removeSessionHook(); err != nil {
		return err
	}
	if err := e.removeModule(); err != nil {
		return err
	}
	if err := e.removeIfThere(table.Path); err != nil {
		return err
	}
	if err := e.removeDropIn(); err != nil {
		return err
	}
	if err := e.removeKeysUser(); err != nil {
		return err
	}
	if err := e.removeUnit(); err != nil {
		return err
	}
	// The content the agent holds for dotfiles goes too; the copies it
	// kept of admin accounts' edits (accountview.ReplacedDir) stay, as the
	// homes do.
	dirs := []string{ConfigDir, e.StateDir, filepath.Dir(table.Path), keyfile.Dir, accountview.DotfilesDir, accountview.AdminDir}
	if withdrawErr != nil {
		// The configuration and the records stay, so that unenrolling
		// again can carry out the withdrawal, owed teardowns included.
		// Without them a second run would find nothing to withdraw.
		dirs = dirs[2:]
	}
	for _, dir := range dirs {
		if err := e.removeTree(dir); err != nil {
			return err
		}
	}
	// The agent's staging directory, which holds a file only while it is
	// installed, and then /var/lib/bunkhouse, go only when nothing else is
	// in them.
	for _, dir := range []string{system.StagingDir, VarDir} {
		if err := e.removeIfEmpty(dir); err != nil {
			return err
		}
	}
	if withdrawErr != nil {
		return fmt.Errorf("logins are closed, and the withdrawal failed: %w; %s and %s are kept, and running bunkhoused unenroll again finishes it", withdrawErr, ConfigDir, e.StateDir)
	}
	e.say("This host is no longer enrolled. The homes of its managed accounts are left in place.")
	return nil
}

// unitInstalled reports whether the agent's unit is on the host.
func (e *Enroller) unitInstalled() (bool, error) {
	for _, p := range []string{UnitPath, PackagedUnitPath} {
		if _, err := e.Host.Stat(p); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// stopService stops and disables the agent's service.
func (e *Enroller) stopService() error {
	installed, err := e.unitInstalled()
	if err != nil || !installed {
		return err
	}
	for _, step := range [][2]string{{"is-active", "stop"}, {"is-enabled", "disable"}} {
		status, err := e.Host.Systemctl(step[0], UnitName)
		if err != nil {
			return err
		}
		if status != 0 {
			continue
		}
		if status, err := e.Host.Systemctl(step[1], UnitName); err != nil {
			return err
		} else if status != 0 {
			return fmt.Errorf("systemctl %s %s exited with status %d", step[1], UnitName, status)
		}
	}
	e.say("Stopped and disabled %s.", UnitName)
	return nil
}

// withdraw has the agent withdraw everything it put in place.
func (e *Enroller) withdraw() error {
	_, cfgErr := e.Host.ReadFile(e.ConfigPath)
	_, stateErr := os.Stat(filepath.Join(e.StateDir, "state.json"))
	if cfgErr != nil || stateErr != nil {
		return nil
	}
	a, err := e.agent(false)
	if err != nil {
		return err
	}
	defer a.Store.Close()
	return a.Withdraw()
}

// removeKeysAndRules removes whatever keys file or sudo rule of the agent's
// is still there after the withdrawal.
func (e *Enroller) removeKeysAndRules() error {
	// C4, "The order of writes": the keys files go before the table.
	names, err := e.Host.ListDir(keyfile.Dir)
	if err != nil {
		return err
	}
	for _, n := range names {
		// A name that starts with a dot is a file a crash left half
		// written (C4, "A file is replaced whole"). No reader opens it,
		// and it goes with the directory.
		if strings.HasPrefix(n, ".") {
			continue
		}
		if err := e.Host.RemoveFile(keyfile.Dir, n); err != nil {
			return err
		}
	}
	names, err = e.Host.ListDir(system.SudoersDir)
	if err != nil {
		return err
	}
	for _, n := range names {
		if strings.HasPrefix(n, apply.SudoersPrefix) {
			if err := e.Host.RemoveSudoers(n); err != nil {
				return err
			}
		}
	}
	return nil
}

// removeServiceDropIns removes every drop-in of the agent's that hands a
// secret to a service and is still there after the withdrawal, and then
// reloads systemd once. The withdrawal removes the ones it has records of,
// and restarts the units that had them (C3, "Services"); this removes any
// other, so that no unit is left with a credential the host no longer
// delivers.
func (e *Enroller) removeServiceDropIns() error {
	if !e.Host.SystemdRunning() {
		return nil
	}
	dropIns, err := e.Host.DropIns()
	if err != nil {
		return err
	}
	n := 0
	for _, unit := range slices.Sorted(maps.Keys(dropIns)) {
		for _, secret := range dropIns[unit] {
			if err := e.Host.RemoveDropIn(unit, secret); err != nil {
				return err
			}
			n++
		}
	}
	if n == 0 {
		return nil
	}
	if err := e.Host.DaemonReload(); err != nil {
		return err
	}
	e.say("Removed %d drop-ins that handed secrets to services, and reloaded systemd.", n)
	return nil
}

// removeNFS removes every file the agent wrote for NFS that is still there
// after the withdrawal: its exports file, its drop-in for nfs-utils, and
// each mount's units, stopped first, known by the line they start with,
// and accountview.HomesDownFile.
// The withdrawal removes the ones it has records of, and stops the server
// and closes the firewall where the agent started or opened them; this
// removes any other, so that no export or mount of the agent's outlives
// it. The files on a share and the directories it was mounted at stay.
func (e *Enroller) removeNFS() error {
	n, exports, units := 0, false, false
	for _, p := range []string{apply.NFSExportsFile, apply.NFSConfFile} {
		if _, err := e.Host.ReadFile(p); err != nil {
			continue
		}
		if err := e.Host.RemoveSystemFile(p); err != nil {
			return err
		}
		n++
		exports = exports || p == apply.NFSExportsFile
	}
	names, err := e.Host.ListDir(apply.NFSUnitDir)
	if err != nil {
		return err
	}
	slices.Sort(names)
	// The automounts first, so that nothing mounts again what is being
	// unmounted.
	for _, suffix := range []string{".automount", ".mount"} {
		for _, name := range names {
			if !strings.HasSuffix(name, suffix) {
				continue
			}
			p := apply.NFSUnitDir + "/" + name
			b, err := e.Host.ReadFile(p)
			if err != nil || !bytes.HasPrefix(b, []byte(apply.NFSMarker)) {
				continue
			}
			if e.Host.SystemdRunning() {
				for _, verb := range []string{"stop", "disable"} {
					if _, err := e.Host.Systemctl(verb, name); err != nil {
						return err
					}
				}
			}
			if err := e.Host.RemoveSystemFile(p); err != nil {
				return err
			}
			n++
			units = true
		}
	}
	// The word that the homes' server is down goes with the units it held
	// back.
	if _, err := e.Host.Stat(accountview.HomesDownFile); err == nil {
		if err := e.Host.Remove(accountview.HomesDownFile); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return nil
	}
	if units && e.Host.SystemdRunning() {
		if err := e.Host.DaemonReload(); err != nil {
			return err
		}
	}
	if exports {
		server, _ := e.Host.NFSPackages()
		if ok, err := e.Host.PackageInstalled(server); err == nil && ok {
			if err := e.Host.ExportFS(); err != nil {
				return err
			}
		}
	}
	e.say("Removed %d files the agent wrote for NFS.", n)
	return nil
}

// removeLimits removes every drop-in of per-person limits, which the
// withdrawal leaves as they are, and then reloads systemd once, so that it
// no longer holds them; the withdrawal has ended every managed session. C3, "Per-person limits":
// "Unenrolling removes every drop-in of the agent's and reloads systemd."
func (e *Enroller) removeLimits() error {
	if !e.Host.SystemdRunning() {
		return nil
	}
	limits, err := e.Host.Limits()
	if err != nil {
		return err
	}
	if len(limits) == 0 {
		return nil
	}
	for _, uid := range slices.Sorted(maps.Keys(limits)) {
		if err := e.Host.RemoveLimits(uid); err != nil {
			return err
		}
	}
	if err := e.Host.DaemonReload(); err != nil {
		return err
	}
	e.say("Removed the per-person limits of %d accounts, and reloaded systemd.", len(limits))
	return nil
}

// removeModule takes the lookup module out of nsswitch.conf, and removes the
// copy enrollment kept when the file is back to it. A host set up through
// authselect gets back what it had there, the session hook's PAM lines
// with it.
func (e *Enroller) removeModule() error {
	if r, err := e.readAuthselectRecord(); err != nil {
		return err
	} else if r != nil {
		return e.restoreAuthselect()
	}
	b, err := e.Host.ReadFile(NsswitchPath)
	if err != nil {
		return err
	}
	next, changed, err := RemoveModule(b)
	if err != nil {
		return err
	}
	if changed {
		if err := e.Host.WriteFile(NsswitchPath, next, 0o644); err != nil {
			return err
		}
		e.say("Took the lookup module out of %s.", NsswitchPath)
	}
	backup, err := e.Host.ReadFile(NsswitchBackup)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if bytes.Equal(backup, next) {
		return e.Host.Remove(NsswitchBackup)
	}
	e.say("%s has changed since enrollment in more than the lookup module; %s is kept.", NsswitchPath, NsswitchBackup)
	return nil
}

// removeDropIn removes the sshd drop-in and reloads sshd, once the module is
// out of nsswitch.conf.
func (e *Enroller) removeDropIn() error {
	if _, err := e.Host.Stat(SSHDropIn); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := e.Host.Remove(SSHDropIn); err != nil {
		return err
	}
	if out, status, err := e.Host.SSHD("-t"); err != nil || status != 0 {
		return errors.Join(err, fmt.Errorf("removed %s, and sshd -t refuses the configuration without it, so sshd was not reloaded: %s",
			SSHDropIn, strings.TrimSpace(string(out))))
	}
	if err := e.Host.ReloadSSH(); err != nil {
		return err
	}
	e.say("Removed %s and reloaded sshd.", SSHDropIn)
	return nil
}

// removeKeysUser removes the key lookup's account, if it is the system
// account enrollment makes.
func (e *Enroller) removeKeysUser() error {
	lines, err := e.Host.Getent("passwd", "files", KeysUser)
	if err != nil || len(lines) == 0 {
		return err
	}
	fields := strings.Split(lines[0], ":")
	if len(fields) != 7 || fields[5] != "/nonexistent" || fields[6] != system.NologinShell {
		return fmt.Errorf("the account %s is not the one enrollment makes, so it is left: %s", KeysUser, lines[0])
	}
	if err := e.Host.RemoveSystemUser(KeysUser); err != nil {
		return err
	}
	e.say("Removed the system account %s.", KeysUser)
	return nil
}

// removeUnit removes the unit that enrollment installed. A packaged unit is
// the package's.
func (e *Enroller) removeUnit() error {
	if _, err := e.Host.Stat(UnitPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := e.Host.Remove(UnitPath); err != nil {
		return err
	}
	if status, err := e.Host.Systemctl("daemon-reload", ""); err != nil {
		return err
	} else if status != 0 {
		return fmt.Errorf("systemctl daemon-reload exited with status %d", status)
	}
	return nil
}

// removeIfEmpty removes dir when it is there with nothing in it.
func (e *Enroller) removeIfEmpty(dir string) error {
	names, err := e.Host.ListDir(dir)
	if err != nil {
		return err
	}
	if _, err := e.Host.Stat(dir); len(names) > 0 || err != nil {
		return nil
	}
	return e.Host.RemoveAll(dir)
}

func (e *Enroller) removeIfThere(path string) error {
	if _, err := e.Host.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return e.Host.Remove(path)
}

// removeTree removes a directory of enrollment's. The state directory is
// the agent's own, outside Host, like its records.
func (e *Enroller) removeTree(dir string) error {
	if dir == e.StateDir {
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return os.RemoveAll(dir)
	}
	if _, err := e.Host.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return e.Host.RemoveAll(dir)
}
