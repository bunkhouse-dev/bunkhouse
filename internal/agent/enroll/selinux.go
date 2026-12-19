package enroll

import "fmt"

// SELinuxModule is the name of the SELinux policy module that the RPM
// package installs. It lets sshd and the other programs that look up
// accounts read the table, and sshd's key lookup read the keys (C3-notes,
// "SELinux").
const SELinuxModule = "bunkhouse"

// checkSELinux refuses a host of the RHEL family whose SELinux is enabled
// and whose policy lacks SELinuxModule: there, sshd could read neither
// the table nor the keys, and no managed account could log in.
func (e *Enroller) checkSELinux() error {
	enabled, loaded, err := e.Host.SELinuxModule(SELinuxModule)
	if err != nil {
		return err
	}
	if enabled && !loaded {
		return fmt.Errorf("SELinux is enabled and its policy has no %s module, which the package installs and without which sshd cannot read the agent's keys and accounts. Run dnf reinstall bunkhouse, check that semodule -l lists %s, and enroll again", SELinuxModule, SELinuxModule)
	}
	return nil
}
