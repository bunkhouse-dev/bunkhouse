package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/osrelease"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/release"
	"bunkhouse.io/internal/release/githubrelease"
	"bunkhouse.io/internal/release/httprelease"
)

// envReleaseURL overrides where Bunkhouse's releases are downloaded from,
// for this command and for the install scripts alike.
const envReleaseURL = "BUNKHOUSE_RELEASE_URL"

// bunkhoused enroll's exit statuses that are not failures (cmd/bunkhoused):
// serving, waiting for a bundle that lists the host, and waiting for the
// host's fetch key to be let in.
const (
	enrollServing     = 0
	enrollWaiting     = 3
	enrollNotAccepted = 4
)

// releaseBase is where anyone can download the latest release's files, or
// "" while there is no such address.
func releaseBase(d deps) string {
	if u := strings.TrimSpace(d.getenv(envReleaseURL)); u != "" {
		return strings.TrimSuffix(u, "/")
	}
	return d.releaseBase
}

// releaseTag is the release a bunkhouse of version v installs on machines:
// its own, or the latest for a development build.
func releaseTag(v string) string {
	if v == "" || strings.HasSuffix(v, "-dev") {
		return ""
	}
	return "v" + v
}

// openRelease returns where the release's files come from: the plain
// address when there is one, else GitHub's API with the person's own
// login.
func openRelease(ctx context.Context, d deps, tag string) (release.Source, error) {
	if base := releaseBase(d); base != "" {
		return httprelease.Source{Base: base, Client: d.http}, nil
	}
	token, _, err := github.FindToken(ctx, d.lookPath, d.run, d.getenv)
	if err != nil {
		return nil, fmt.Errorf("the Bunkhouse repository is private for now, so its releases need your GitHub login: log in with gh auth login, or set GITHUB_TOKEN to a token that can read %s; or give --deb", release.Repo)
	}
	return &githubrelease.Source{API: d.githubAPI, Repo: release.Repo, Tag: tag, Token: token, Client: d.http}, nil
}

// checkSSHTarget refuses a --ssh value that ssh could read as an option or
// that holds anything but a user, a host and a port.
func checkSSHTarget(target string) error {
	if target == "" || strings.HasPrefix(target, "-") || strings.ContainsFunc(target, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_@:", r))
	}) {
		return fmt.Errorf("%q is not a machine ssh can reach: root@HOST", target)
	}
	return nil
}

// sshAdd is what machine add --ssh was given.
type sshAdd struct {
	target, debFile, rpmFile, key string
	yes                           bool
	enroll                        []string // bunkhoused enroll's options
}

// The scripts run on the machine, each through sh -c.
const (
	// probeScript says which system and architecture the machine has: its
	// /etc/os-release, then a line BUNKHOUSE_ARCH= with dpkg's name for
	// the architecture, or the kernel's where there is no dpkg.
	probeScript = `cat /etc/os-release; echo "BUNKHOUSE_ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)"`

	// installScript takes the package on standard input, checks it
	// against its SHA-256 and installs it with %[3]s; it prints the
	// version installed. %[1]s is the file's name, %[2]s its SHA-256. apt
	// reads the file as a user of its own, so the directory is readable.
	installScript = `set -e
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
chmod 0755 "$d"
cat >"$d/%[1]s"
chmod 0644 "$d/%[1]s"
echo "%[2]s  $d/%[1]s" | sha256sum -c --quiet - >&2
%[3]s
bunkhouse --version`

	// The installers, for installScript's %[3]s: apt-get on Debian and
	// Ubuntu, dnf on the RHEL family, which also installs authselect.
	aptInstall = `export DEBIAN_FRONTEND=noninteractive
apt-get update -q >&2
apt-get install -y -q "$d/%[1]s" >&2`
	dnfInstall = `dnf install -y -q "$d/%[1]s" >&2`
)

// machineAddSSH installs Bunkhouse on a machine over ssh, enrolls it and
// accepts the entry it prints: the steps of the line machine add prints,
// done from the laptop, which can read Bunkhouse's releases when the
// machine cannot.
//
// Enrolling does not wait: with a bundle on GitHub the machine stops once
// it has printed its entry (status 4), the entry is accepted, which lets
// the machine's fetch key read the bundle, and enrolling runs again and
// sets the machine up. Elsewhere it sets the machine up the first time.
func machineAddSSH(ctx context.Context, env *cli.Env, d deps, ui *prompter, o common, a sshAdd) int {
	if d.remote == nil {
		return fail(env, errors.New("no ssh here"))
	}
	run := func(script string, stdin []byte) ([]byte, error) {
		return runAsRoot(ctx, d.remote, a.target, script, stdin)
	}

	out, err := run(probeScript, nil)
	if err != nil {
		return fail(env, fmt.Errorf("asking %s which system it is: %w", a.target, err))
	}
	family, arch, err := probed(out)
	if err != nil {
		return fail(env, fmt.Errorf("%s: %w", a.target, err))
	}
	// The package of the machine's family, and the flag that names a file
	// of it; a file given with the other flag does not fit.
	name, file, installer, flag, system, wrong := release.DebName(arch), a.debFile, aptInstall, "--deb", "Debian or Ubuntu", a.rpmFile
	if family == osrelease.RHEL {
		name, file, installer, flag, system, wrong = release.RPMName(arch), a.rpmFile, dnfInstall, "--rpm", "of the RHEL family", a.debFile
	}
	if wrong != "" {
		return fail(env, fmt.Errorf("%s is %s and needs %s: give it with %s", a.target, system, name, flag))
	}
	pkg, sum, from, err := machinePackage(ctx, d, file, flag, name)
	if err != nil {
		return fail(env, err)
	}
	ui.Say("Installing Bunkhouse on %s: %s from %s, checked against the release key...", a.target, name, from)
	out, err = run(fmt.Sprintf(installScript, name, sum, fmt.Sprintf(installer, name)), pkg)
	if err != nil {
		return fail(env, fmt.Errorf("installing on %s: %w", a.target, err))
	}
	ui.Say("%s has %s.", a.target, lastLine(out))

	enroll := "bunkhoused enroll " + shellJoin(a.enroll) + " -wait 0"
	enrollAgain := func() (string, int, error) {
		ui.Say("Enrolling %s...", a.target)
		out, err := run(enroll, nil)
		status := enrollServing
		if err != nil {
			var exit interface{ ExitCode() int }
			if !errors.As(err, &exit) || exit.ExitCode() != enrollWaiting && exit.ExitCode() != enrollNotAccepted {
				return "", 0, fmt.Errorf("enrolling %s: %w\n%s", a.target, err, out)
			}
			status = exit.ExitCode()
		}
		for line := range strings.SplitSeq(strings.TrimRight(string(out), "\n"), "\n") {
			ui.Say("  | %s", line)
		}
		return string(out), status, nil
	}
	text, status, err := enrollAgain()
	if err != nil {
		return fail(env, err)
	}
	if code := acceptEntry(ctx, env, d, o, text, "", a.key, a.yes); code != cli.ExitOK {
		ui.Say("%s has Bunkhouse and its identity, and its entry is not accepted. Accept it with bunkhouse machine accept, pasting the entry above, then run there: sudo %s", a.target, enroll)
		return code
	}
	if status == enrollNotAccepted {
		if _, status, err = enrollAgain(); err != nil {
			return fail(env, err)
		}
		if status == enrollNotAccepted {
			return fail(env, fmt.Errorf("%s still cannot read the bundle: once its deploy key is on the bundle's repository, run there: sudo %s", a.target, enroll))
		}
	}
	if status == enrollServing {
		ui.Say("%s is enrolled, and serves the bundle.", a.target)
	} else {
		ui.Say("%s is enrolled. Its agent applies the first bundle that lists it, once the change is accepted and built.", a.target)
	}
	return cli.ExitOK
}

// probed reads the probe's answer: the machine's family of systems and its
// architecture as Debian names it, amd64 or arm64.
func probed(out []byte) (osrelease.Family, string, error) {
	family, err := osrelease.Detect(out)
	if err != nil {
		return "", "", err
	}
	arch := ""
	for line := range strings.SplitSeq(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "BUNKHOUSE_ARCH="); ok {
			arch = v
		}
	}
	switch arch {
	case "amd64", "x86_64":
		return family, "amd64", nil
	case "arm64", "aarch64":
		return family, "arm64", nil
	}
	return "", "", fmt.Errorf("there is no Bunkhouse package for %q, its architecture: only amd64 and arm64", arch)
}

// machinePackage returns the package name, checked against the release
// key, its SHA-256, and where it came from: from file, with the release's
// SHA256SUMS and SHA256SUMS.sig beside it, or else from the release.
func machinePackage(ctx context.Context, d deps, file, flag, name string) (data []byte, sum, from string, err error) {
	signers, err := release.Signers(d.releaseSigners)
	if err != nil {
		return nil, "", "", err
	}
	if file == "" {
		src, err := openRelease(ctx, d, releaseTag(d.version))
		if err != nil {
			return nil, "", "", err
		}
		data, sum, version, err := release.Fetch(ctx, src, signers, name, release.MaxPackage)
		if err != nil {
			return nil, "", "", err
		}
		if err := notOlder(version, d.version, src.String(), flag); err != nil {
			return nil, "", "", err
		}
		return data, sum, src.String(), nil
	}
	if filepath.Base(file) != name {
		return nil, "", "", fmt.Errorf("%s %s: the machine needs %s", flag, file, name)
	}
	dir := filepath.Dir(file)
	read := func(path string, max int64) ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%s needs the release's %s beside the package: %w", flag, filepath.Base(path), err)
		}
		defer f.Close()
		var b bytes.Buffer
		if n, err := b.ReadFrom(io.LimitReader(f, max+1)); err != nil {
			return nil, err
		} else if n > max {
			return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
		}
		return b.Bytes(), nil
	}
	if data, err = read(file, release.MaxPackage); err != nil {
		return nil, "", "", err
	}
	sums, err := read(filepath.Join(dir, release.Sums), release.MaxSums)
	if err != nil {
		return nil, "", "", err
	}
	sig, err := read(filepath.Join(dir, release.Sig), release.MaxSig)
	if err != nil {
		return nil, "", "", err
	}
	if sum, err = release.Check(signers, sums, sig, name, data); err != nil {
		return nil, "", "", fmt.Errorf("%s %s: %w", flag, file, err)
	}
	return data, sum, file, nil
}

// notOlder refuses a release, got, older than this bunkhouse, ours. The release
// key signed every release, so whoever serves the files could serve an old
// one, with fixes missing, in place of the latest. A development build
// has no place in that order, and installs what it is given. An older
// release can still be installed on purpose, from a file with flag.
func notOlder(got, ours, from, flag string) error {
	if development(ours) {
		return nil
	}
	older, err := release.Older(got, ours)
	if err != nil {
		return err
	}
	if older {
		return fmt.Errorf("%s is Bunkhouse %s, older than this bunkhouse, %s, so it is not installed: someone may be serving an old release in place of the latest. To install an older release on purpose, download it and give the package with %s", from, got, ours, flag)
	}
	return nil
}

// lastLine is the last line of out that is not empty.
func lastLine(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
