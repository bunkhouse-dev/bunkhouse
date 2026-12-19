package sshdrop_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/paths"
)

// TestDropInOnHost installs the drop-in on the real host it runs on, as
// root, with the host's own sshd and its stock configuration, and checks
// with sshd -T that managed names get the key lookup from every probe
// address and that root and the host's other accounts keep what they had.
// It runs only with BUNKHOUSE_SSHD_HOST=1, in the throwaway containers of
// packaging/install/container-test-sshd.sh.
func TestDropInOnHost(t *testing.T) {
	if os.Getenv("BUNKHOUSE_SSHD_HOST") != "1" {
		t.Skip("changes the host: set BUNKHOUSE_SSHD_HOST=1 in a throwaway container")
	}
	h := system.Host{Root: paths.SystemRoot(), Run: system.Exec}
	version, _ := exec.Command("sh", "-c", "sshd -V 2>&1 || ssh -V 2>&1").CombinedOutput()
	t.Logf("%s", strings.TrimSpace(string(version)))
	local, logins, err := sshdrop.LocalAccounts(h)
	if err != nil {
		t.Fatal(err)
	}
	c := sshdrop.Check{Local: local, Logins: logins, Managed: []string{"sarah", "priya"}, Addrs: sshdrop.ProbeAddrs}
	written, err := sshdrop.Install(h, c)
	if err != nil || !written {
		t.Fatalf("install: %v %v", written, err)
	}
	if err := sshdrop.Verify(h, c); err != nil {
		t.Fatal(err)
	}
	// root keeps its own authorized_keys, and is not sent to the lookup.
	out, status, err := h.SSHD("-T", "-C", "user=root,host=203.0.113.7,addr=203.0.113.7")
	if err != nil || status != 0 {
		t.Fatalf("sshd -T for root: %d %v %s", status, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && (f[0] == "authorizedkeyscommand" && f[1] != "none" || f[0] == "authorizedkeysfile" && f[1] == "none") {
			t.Errorf("root: %s", line)
		}
	}
	// The files sshd reads, in order: the drop-in must come first.
	includes, _ := exec.Command("sh", "-c", "grep -n '^Include' /etc/ssh/sshd_config; ls /etc/ssh/sshd_config.d").CombinedOutput()
	t.Logf("drop-in in force for managed names; sshd reads:\n%s", includes)
}
