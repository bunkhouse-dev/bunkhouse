package enroll_test

import (
	"strings"
	"testing"
)

// Enrollment reports the local accounts that can get in without Bunkhouse
// (L42), and names a cloud image's default account as such.
func TestEnrollReportsLocalWays(t *testing.T) {
	w, a := rhelWorld(t, "minimal", minimalNsswitch)
	f := w.fake
	f.Files["/etc/passwd"] = []byte("root:x:0:0:root:/root:/bin/bash\n" +
		"rocky:x:1000:1000:Rocky:/home/rocky:/bin/bash\n" +
		"ops:x:1001:1001::/home/ops:/bin/bash\n" +
		"lou:x:1002:1002::/home/lou:/bin/bash\n" +
		"svc:x:990:990::/var/lib/svc:/sbin/nologin\n")
	f.Files["/etc/shadow"] = []byte("root:!!:20000::::::\nrocky:!!:20000::::::\nops:$6$salt$hash:20000::::::\nlou::20000::::::\nsvc:$6$salt$hash:20000::::::\n")
	f.Files["/home/rocky/.ssh/authorized_keys"] = []byte("ssh-ed25519 AAAA rocky\n")
	f.Files["/root/.ssh/authorized_keys"] = []byte("ssh-ed25519 AAAA root\n")
	f.SudoRules = map[string][]string{"rocky": {"(ALL) NOPASSWD: ALL"}, "root": {"(ALL) ALL"}}
	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatal(err)
	}
	want := "These local accounts can get into this machine without Bunkhouse, which leaves them as they are (limit L42):\n" +
		"  root: an authorized_keys file\n" +
		"  rocky: a cloud image's default account, with an authorized_keys file, a sudo rule\n" +
		"  ops: a password\n" +
		"  lou: an empty password\n" +
		"On a protected machine, lock or remove those that only Bunkhouse should let in."
	if !strings.Contains(w.out.String(), want) {
		t.Errorf("out:\n%s\nwant\n%s", w.out.String(), want)
	}
}
