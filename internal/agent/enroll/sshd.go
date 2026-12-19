package enroll

import (
	"slices"

	"bunkhouse.io/internal/agent/sshdrop"
)

// The login path's fixed names, kept by package sshdrop.
const (
	KeyLookup = sshdrop.KeyLookup
	KeysUser  = sshdrop.KeysUser
	SSHDropIn = sshdrop.Path
)

// installDropIn installs the drop-in (sshdrop.Install) and says so when it
// wrote it.
func (e *Enroller) installDropIn(c sshdrop.Check) error {
	written, err := sshdrop.Install(e.Host, c)
	if err != nil {
		return err
	}
	if written {
		e.say("Wrote %s, checked it with sshd -t and sshd -T, and reloaded sshd.", SSHDropIn)
	}
	return nil
}

// sshdCheck is the check of the drop-in for enrollment: the client
// addresses of sshdrop, and that of the person enrolling.
func (e *Enroller) sshdCheck(local, logins []string) sshdrop.Check {
	c := sshdrop.Check{Local: local, Logins: logins, Addrs: slices.Clone(sshdrop.ProbeAddrs)}
	if e.Getenv != nil {
		if a, ok := sshdrop.ClientAddr(e.Getenv("SSH_CLIENT")); ok && !slices.Contains(c.Addrs, a) {
			c.Addrs = append(c.Addrs, a)
		}
	}
	return c
}
