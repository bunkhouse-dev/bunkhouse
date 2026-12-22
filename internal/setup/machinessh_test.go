package setup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// exitStatus is a command on the machine that exited with a status.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

// fakeMachine is a Debian machine reached over ssh: it answers the probe,
// takes the package, and answers each enroll with the next of statuses,
// printing its entry.
type fakeMachine struct {
	t        *testing.T
	release  string // its /etc/os-release; Debian 13 when empty
	arch     string
	statuses []int
	commands []string
	got      []byte // the package it was sent
	enrolled func() // runs at each enroll
}

func (m *fakeMachine) run(_ context.Context, target, command string, stdin io.Reader) ([]byte, error) {
	m.commands = append(m.commands, target+" "+command)
	switch {
	case strings.Contains(command, "BUNKHOUSE_ARCH="):
		release := m.release
		if release == "" {
			release = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nID=debian\n"
		}
		return []byte(release + "BUNKHOUSE_ARCH=" + m.arch + "\n"), nil
	case strings.Contains(command, "apt-get install") || strings.Contains(command, "dnf install"):
		if stdin == nil {
			m.t.Fatal("the package was not sent")
		}
		m.got, _ = io.ReadAll(stdin)
		sum := sha256.Sum256(m.got)
		if !strings.Contains(command, hex.EncodeToString(sum[:])+"  ") {
			return nil, exitStatus(1)
		}
		return []byte("bunkhouse 1.0.0\n"), nil
	case strings.Contains(command, "bunkhoused enroll"):
		if m.enrolled != nil {
			m.enrolled()
		}
		status := m.statuses[0]
		m.statuses = m.statuses[1:]
		out := "This host's entry for machines/enrolled.yaml, under hosts:\n\n  dev-2:\n    host_key: \"" + verifytest.HostKey("dev-2") +
			"\"\n    age_recipient: " + ageRecipient + "\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T09:30:00Z\n\nWaiting for an admin.\n"
		if status == 1 {
			return []byte("bunkhoused enroll: no\n"), exitStatus(1)
		}
		if status != 0 {
			return []byte(out), exitStatus(status)
		}
		return []byte(out), nil
	}
	return nil, exitStatus(127)
}

// releaseFiles are a release's SHA256SUMS, its signature by k and the
// packages.
func releaseFiles(t *testing.T, k *sshsigtest.SoftKey) map[string][]byte {
	files := map[string][]byte{"bunkhouse-amd64.deb": []byte("the amd64 package"), "bunkhouse-arm64.deb": []byte("the arm64 package"),
		"bunkhouse-x86_64.rpm": []byte("the x86_64 rpm"), "bunkhouse-aarch64.rpm": []byte("the aarch64 rpm"), "VERSION": []byte("1.0.0\n")}
	var sums strings.Builder
	for _, name := range []string{"VERSION", "bunkhouse-amd64.deb", "bunkhouse-arm64.deb", "bunkhouse-x86_64.rpm", "bunkhouse-aarch64.rpm"} {
		s := sha256.Sum256(files[name])
		sums.WriteString(hex.EncodeToString(s[:]) + "  " + name + "\n")
	}
	files["SHA256SUMS"] = []byte(sums.String())
	blob := k.Sign(t, files["SHA256SUMS"], sshsigtest.Good("bunkhouse-release"))
	files["SHA256SUMS.sig"] = []byte("-----BEGIN SSH SIGNATURE-----\n" + blob + "\n-----END SSH SIGNATURE-----\n")
	return files
}

// sshWorld is a policy directory on a local Git repository with the tag
// dev, a release served at BUNKHOUSE_RELEASE_URL, and a machine.
func sshWorld(t *testing.T) (*world, string, *fakeMachine, map[string][]byte) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, seed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor",
		"--bundle-key", "build-1="+bundlekey.Public(seed)))
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	os.WriteFile(filepath.Join(dir, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n"), 0o644)
	w.must(w.command(dir, "", "sign", "--yes"))

	k := sshsigtest.NewSoftKey(t, sshsig.KeyTypeEd25519, "")
	w.releaseSigners = []byte("# the release key\n" + `bunkhouse-release namespaces="bunkhouse-release" ` + k.Public().String() + "\n")
	files := releaseFiles(t, k)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/v/")]
		if !ok {
			http.NotFound(rw, r)
			return
		}
		rw.Write(data)
	}))
	t.Cleanup(srv.Close)
	w.env["BUNKHOUSE_RELEASE_URL"] = srv.URL + "/v"

	m := &fakeMachine{t: t, arch: "arm64", statuses: []int{3}}
	w.remote = m.run
	return w, dir, m, files
}

func TestMachineAddSSH(t *testing.T) {
	w, dir, m, files := sshWorld(t)
	r := w.must(w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle", "--ssh", "root@dev-2", "--yes"))
	if len(m.commands) != 3 {
		t.Fatalf("commands on the machine:\n%s", strings.Join(m.commands, "\n"))
	}
	if string(m.got) != "the arm64 package" {
		t.Errorf("the machine got %q", m.got)
	}
	for i, want := range []string{"root@dev-2 sh -c ", "root@dev-2 sh -c ", "root@dev-2 sh -c 'bunkhoused enroll -anchor bha1:"} {
		if !strings.HasPrefix(m.commands[i], want) {
			t.Errorf("command %d: %s", i, m.commands[i])
		}
	}
	if !strings.Contains(m.commands[2], "-bundle /srv/bundle -tags tag:dev -kind delegated -wait 0'") {
		t.Errorf("enroll: %s", m.commands[2])
	}
	for _, want := range []string{"bunkhouse-arm64.deb from " + w.env["BUNKHOUSE_RELEASE_URL"], "root@dev-2 has bunkhouse 1.0.0.",
		"  |     host_key:", "dev-2 is signed", "Committed on main", "root@dev-2 is enrolled."} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %q in:\n%s", want, r)
		}
	}
	if e, _ := os.ReadFile(filepath.Join(dir, "machines/enrolled.yaml")); !strings.Contains(string(e), "dev-2:") {
		t.Errorf("enrolled.yaml:\n%s", e)
	}

	// A machine reached as a user of its own runs each command with sudo.
	// A tampered package is refused before anything is sent.
	m.commands, m.statuses = nil, []int{3}
	files["bunkhouse-arm64.deb"] = []byte("the arm64 packagf")
	r = w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle", "--ssh", "admin@dev-3", "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "bunkhouse-arm64.deb is not the file SHA256SUMS lists") || len(m.commands) != 1 ||
		!strings.HasPrefix(m.commands[0], "admin@dev-3 sudo -n sh -c ") {
		t.Errorf("a tampered package: %s\n%s", r, strings.Join(m.commands, "\n"))
	}
}

// A release older than the bunkhouse that installs it is refused before
// anything is sent: whoever serves the files could serve an old one in
// place of the latest. The same release, or a newer one, is installed.
func TestMachineAddSSHOlderRelease(t *testing.T) {
	w, dir, m, _ := sshWorld(t)
	w.version = "1.1.0"
	r := w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle", "--ssh", "root@dev-2", "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "is Bunkhouse 1.0.0, older than this bunkhouse, 1.1.0") ||
		!strings.Contains(r.stderr, "give the package with --deb") || len(m.commands) != 1 {
		t.Fatalf("an older release: %s\n%s", r, strings.Join(m.commands, "\n"))
	}
	m.commands, m.statuses = nil, []int{3}
	w.version = "1.0.0"
	w.must(w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle", "--ssh", "root@dev-2", "--yes"))
	if string(m.got) != "the arm64 package" {
		t.Errorf("the machine got %q", m.got)
	}
}

// A machine of the RHEL family gets the .rpm for its architecture, as rpm
// names it, installed with dnf; --rpm gives the file, and --deb does not fit.
func TestMachineAddSSHRHEL(t *testing.T) {
	w, dir, m, files := sshWorld(t)
	m.release = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.8\"\n"
	m.arch = "x86_64"
	add := []string{"machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle", "--ssh", "root@dev-2", "--yes"}
	r := w.must(w.command(dir, "", add...))
	if string(m.got) != "the x86_64 rpm" || len(m.commands) != 3 || !strings.Contains(m.commands[1], "dnf install -y -q") ||
		strings.Contains(m.commands[1], "apt-get") || !strings.Contains(r.stdout, "bunkhouse-x86_64.rpm from ") {
		t.Errorf("the machine got %q:\n%s\n%s", m.got, strings.Join(m.commands, "\n"), r)
	}

	rpms := filepath.Join(w.root, "rpms")
	os.MkdirAll(rpms, 0o755)
	for name, data := range files {
		os.WriteFile(filepath.Join(rpms, name), data, 0o644)
	}
	m.commands, m.statuses, m.got = nil, []int{3}, nil
	w.must(w.command(dir, "", append(add, "--rpm", filepath.Join(rpms, "bunkhouse-x86_64.rpm"))...))
	if string(m.got) != "the x86_64 rpm" {
		t.Errorf("--rpm: the machine got %q", m.got)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--deb", filepath.Join(rpms, "bunkhouse-amd64.deb")}, "root@dev-2 is of the RHEL family and needs bunkhouse-x86_64.rpm: give it with --rpm"},
		{[]string{"--rpm", filepath.Join(rpms, "bunkhouse-aarch64.rpm")}, "--rpm " + filepath.Join(rpms, "bunkhouse-aarch64.rpm") + ": the machine needs bunkhouse-x86_64.rpm"},
	} {
		m.commands, m.statuses = nil, []int{3}
		if r := w.command(dir, "", append(add, c.args...)...); r.code == 0 || !strings.Contains(r.stderr, c.want) || len(m.commands) != 1 {
			t.Errorf("%v: %s", c.args, r)
		}
	}
	// A Debian machine given an .rpm says which flag it needs.
	m.release, m.arch, m.commands = "", "arm64", nil
	if r := w.command(dir, "", append(add, "--rpm", filepath.Join(rpms, "bunkhouse-aarch64.rpm"))...); r.code == 0 ||
		!strings.Contains(r.stderr, "root@dev-2 is Debian or Ubuntu and needs bunkhouse-arm64.deb: give it with --deb") {
		t.Errorf("an .rpm for Debian: %s", r)
	}
}

// With a bundle on GitHub, the first enroll stops at the entry (status 4);
// once the entry is accepted, enrolling again sets the machine up.
func TestMachineAddSSHEnrollsAgain(t *testing.T) {
	w, dir, m, _ := sshWorld(t)
	m.statuses = []int{4, 3}
	enrolls := 0
	m.enrolled = func() {
		enrolls++
		e, _ := os.ReadFile(filepath.Join(dir, "machines/enrolled.yaml"))
		if accepted := strings.Contains(string(e), "dev-2:"); accepted != (enrolls == 2) {
			t.Errorf("enroll %d with the entry accepted: %v", enrolls, accepted)
		}
	}
	r := w.must(w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle", "--ssh", "root@dev-2", "--yes"))
	if enrolls != 2 || !strings.Contains(r.stdout, "root@dev-2 is enrolled.") {
		t.Errorf("enrolled %d times:\n%s", enrolls, r)
	}
}

func TestMachineAddSSHRefusals(t *testing.T) {
	w, dir, m, files := sshWorld(t)
	add := []string{"machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle"}

	// Enroll fails: its output is shown and nothing is accepted.
	m.statuses = []int{1}
	r := w.command(dir, "", append(add, "--ssh", "root@dev-2", "--yes")...)
	if r.code == 0 || !strings.Contains(r.stderr, "bunkhoused enroll: no") {
		t.Errorf("enroll failed: %s", r)
	}
	if e, _ := os.ReadFile(filepath.Join(dir, "machines/enrolled.yaml")); strings.Contains(string(e), "dev-2:") {
		t.Error("accepted after a failed enroll")
	}

	// --deb: the package, with SHA256SUMS and its signature beside it.
	m.commands, m.statuses = nil, []int{3}
	debs := filepath.Join(w.root, "debs")
	os.MkdirAll(debs, 0o755)
	for name, data := range files {
		os.WriteFile(filepath.Join(debs, name), data, 0o644)
	}
	delete(w.env, "BUNKHOUSE_RELEASE_URL")
	w.must(w.command(dir, "", append(add, "--ssh", "root@dev-2", "--yes", "--deb", filepath.Join(debs, "bunkhouse-arm64.deb"))...))
	if string(m.got) != "the arm64 package" {
		t.Errorf("--deb: the machine got %q", m.got)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--deb", filepath.Join(debs, "bunkhouse-amd64.deb")}, "the machine needs bunkhouse-arm64.deb"},
		{[]string{"--deb", "/nonexistent/bunkhouse-arm64.deb"}, "/nonexistent/bunkhouse-arm64.deb"},
		// While the repository is private, the release needs a GitHub
		// login; the test's GITHUB_TOKEN is gone.
		{nil, "private for now"},
	} {
		m.commands = nil
		w.env["GITHUB_TOKEN"] = ""
		r := w.command(dir, "", append(append(add, "--ssh", "root@dev-2", "--yes"), c.args...)...)
		if r.code == 0 || !strings.Contains(r.stderr, c.want) || len(m.commands) > 1 {
			t.Errorf("%v: %s", c.args, r)
		}
	}

	// A system or an architecture that has no package is refused after
	// the probe, before anything is sent.
	for _, c := range []struct{ release, arch, want string }{
		{"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"8.10\"\n", "x86_64", "supports the RHEL family from version 9"},
		{"ID=\"amzn\"\nVERSION_ID=\"2\"\n", "aarch64", "supports Amazon Linux 2023"},
		{"ID=alpine\nVERSION_ID=3.22\n", "x86_64", "Bunkhouse supports Debian, Ubuntu, and the RHEL family"},
		{"", "armhf", "no Bunkhouse package for \"armhf\""},
	} {
		m.commands, m.release, m.arch = nil, c.release, c.arch
		if r := w.command(dir, "", append(add, "--ssh", "root@dev-2", "--yes")...); r.code == 0 || !strings.Contains(r.stderr, c.want) || len(m.commands) != 1 {
			t.Errorf("%q on %s: %s", c.release, c.arch, r)
		}
	}
	m.release, m.arch = "", "arm64"

	// No release key pinned.
	w.releaseSigners = []byte("# none\n")
	if r := w.command(dir, "", append(add, "--ssh", "root@dev-2", "--yes")...); r.code == 0 || !strings.Contains(r.stderr, "no release key pinned") {
		t.Errorf("no key: %s", r)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--deb", "x.deb"}, "--deb, --rpm, --key and --yes go with --ssh"},
		{[]string{"--rpm", "x.rpm"}, "--deb, --rpm, --key and --yes go with --ssh"},
		{[]string{"--ssh", "-oProxyCommand=x"}, "is not a machine ssh can reach"},
		{[]string{"--ssh", "root@dev 2"}, "is not a machine ssh can reach"},
	} {
		if r := w.command(dir, "", append(add, c.args...)...); r.code != 2 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %s", c.args, r)
		}
	}
}

// Once there is an address to download from, machine add prints the line
// that installs and enrolls.
func TestMachineAddInstallLine(t *testing.T) {
	w, dir, _, _ := sshWorld(t)
	w.env["BUNKHOUSE_RELEASE_URL"] = "https://example.com/dl"
	r := w.must(w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle"))
	if !strings.Contains(r.stdout, "curl -fsSL https://example.com/dl/install-machine.sh | sudo BUNKHOUSE_RELEASE_URL=https://example.com/dl sh -s -- -anchor bha1:") ||
		!strings.Contains(r.stdout, "sudo bunkhoused enroll -anchor bha1:") {
		t.Errorf("machine add:\n%s", r)
	}
}
