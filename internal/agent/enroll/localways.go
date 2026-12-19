package enroll

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// CloudDefaultAccounts are the accounts that cloud images make for whoever
// launches them, with the launch key and sudo with no password: Ubuntu's,
// Debian's on AWS (admin) and elsewhere (debian), Amazon Linux's, Rocky's,
// AlmaLinux's, RHEL's and CentOS's on OpenStack (cloud-user, centos), and
// Fedora's.
var CloudDefaultAccounts = []string{"ubuntu", "admin", "debian", "ec2-user", "rocky", "almalinux", "cloud-user", "centos", "fedora"}

// authorizedKeysFiles are where sshd looks for an account's own keys when
// its configuration does not say otherwise.
var authorizedKeysFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// localWay is a local account and what lets it in without Bunkhouse.
type localWay struct {
	name  string
	cloud bool
	ways  []string
}

// localWays finds the local accounts that can log in and have a way in
// that Bunkhouse did not make (L42): a password, an empty password, keys
// of their own for sshd, or a sudo rule. root counts with a password or
// keys; it needs no sudo. It reads and changes nothing else, and what it
// cannot read it leaves out.
func (e *Enroller) localWays(logins []string) []localWay {
	shadow := map[string]string{}
	if b, err := e.Host.ReadFile("/etc/shadow"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) > 1 {
				shadow[f[0]] = f[1]
			}
		}
	}
	var out []localWay
	for _, name := range logins {
		w := localWay{name: name, cloud: slices.Contains(CloudDefaultAccounts, name)}
		switch pw, ok := shadow[name]; {
		case !ok:
		case pw == "":
			w.ways = append(w.ways, "an empty password")
		case !strings.HasPrefix(pw, "!") && !strings.HasPrefix(pw, "*"):
			w.ways = append(w.ways, "a password")
		}
		if lines, err := e.Host.Getent("passwd", "files", name); err == nil && len(lines) == 1 {
			if f := strings.Split(lines[0], ":"); len(f) == 7 && strings.HasPrefix(f[5], "/") {
				for _, k := range authorizedKeysFiles {
					if info, err := e.Host.Stat(path.Join(f[5], k)); err == nil && !info.Mode.IsDir() {
						w.ways = append(w.ways, "an "+path.Base(k)+" file")
						break
					} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
						break
					}
				}
			}
		}
		if name != "root" {
			if rules, status, ran, err := e.Host.SudoList("sudo", name); err == nil && ran && status == 0 &&
				strings.Contains(string(rules), "may run the following commands") {
				w.ways = append(w.ways, "a sudo rule")
			}
		}
		if len(w.ways) > 0 {
			out = append(out, w)
		}
	}
	return out
}

// reportLocalWays tells the person enrolling which local accounts can get
// in without Bunkhouse: L42, "Enrollment reports the local accounts that
// can log in or use sudo." Bunkhouse leaves them as they are.
func (e *Enroller) reportLocalWays(logins []string) {
	ways := e.localWays(logins)
	if len(ways) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString("These local accounts can get into this machine without Bunkhouse, which leaves them as they are (limit L42):")
	for _, w := range ways {
		b.WriteString("\n  " + w.name + ": ")
		if w.cloud {
			b.WriteString("a cloud image's default account, with ")
		}
		b.WriteString(strings.Join(w.ways, ", "))
	}
	b.WriteString("\nOn a protected machine, lock or remove those that only Bunkhouse should let in.")
	e.say("%s", b.String())
}
