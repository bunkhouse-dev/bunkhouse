package migrate

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// probeCommands are the only commands the probe may run. None of them
// writes a file or changes the machine: say and emit are the probe's own
// functions, and $t is timeout or nothing.
var probeCommands = []string{
	"renice", "ionice", "say", "emit", "emitx", "pwstate", "printf", "cat", "echo", "uname", "sed", "read",
	"grep", "command", "find", "awk", "timeout", "set", "shift", "[", "$t",
}

// shellReserved are the words of sh that start a compound command or a part
// of one.
var shellReserved = []string{"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "esac", "!"}

var (
	redirection = regexp.MustCompile(`[0-9]?>>?(&[0-9]|[^\s;|&()]*)`)
	inRedirect  = regexp.MustCompile(`<\S*`)
	braceVar    = regexp.MustCompile(`\$\{[^}]*\}`)
	separators  = regexp.MustCompile("\\$\\(|[\n;|&(){}`]")
	assignment  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	sedScript   = regexp.MustCompile(`^s/[^/]*/[^/]*/p?$`)
	findWriters = regexp.MustCompile(`(^|\s)-(delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)(\s|$)`)
	sedInPlace  = regexp.MustCompile(`(^|\s)(-[a-zA-Z]*i|--in-place)`)
)

// probeProblems says how a probe script could write or change something:
// a command outside probeCommands, a redirection to anything but /dev/null
// or standard error, a command substitution in double quotes (which hides
// a command from this check), find's writing actions, sed -i, a sed script
// other than s/A/B/ or s/A/B/p, and an awk program or other single-quoted
// word that could write (>, |, system, getline, fflush).
func probeProblems(script string) []string {
	var problems []string
	var kept []string
	for line := range strings.SplitSeq(script, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			kept = append(kept, line)
		}
	}
	text := strings.Join(kept, "\n")

	// Quoted words, which the shell does not split: single-quoted ones are
	// checked for themselves, double-quoted ones for command
	// substitutions.
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\'':
			end := strings.IndexByte(text[i+1:], '\'')
			if end < 0 {
				return append(problems, "an unterminated single quote")
			}
			word := text[i+1 : i+1+end]
			if strings.ContainsAny(word, ">|") || strings.Contains(word, "system") || strings.Contains(word, "getline") || strings.Contains(word, "fflush") {
				problems = append(problems, "a single-quoted word that could write: "+word)
			}
			if strings.HasPrefix(word, "s/") && !sedScript.MatchString(word) {
				problems = append(problems, "a sed script other than s/A/B/ or s/A/B/p: "+word)
			}
			b.WriteString("''")
			i += end + 1
		case '"':
			j := i + 1
			for ; j < len(text) && text[j] != '"'; j++ {
				if text[j] == '\\' {
					j++
				}
			}
			word := text[i+1 : min(j, len(text))]
			if strings.Contains(word, "$(") || strings.Contains(word, "`") {
				problems = append(problems, "a command substitution in double quotes: "+word)
			}
			b.WriteString(`""`)
			i = j
		default:
			b.WriteByte(text[i])
		}
	}
	text = b.String()

	// The patterns of case items, which are not commands.
	var lines []string
	depth := 0
	for line := range strings.SplitSeq(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "case "):
			depth++
		case trimmed == "esac":
			depth--
		case depth > 0:
			if _, after, found := strings.Cut(line, ")"); found {
				line = after
			}
		}
		lines = append(lines, line)
	}
	text = strings.Join(lines, "\n")

	for _, r := range redirection.FindAllString(text, -1) {
		target := strings.TrimLeft(r, "0123456789>")
		if strings.Contains(r, ">>") || target != "/dev/null" && target != "&1" && target != "&2" {
			problems = append(problems, "a redirection that writes: "+r)
		}
	}
	text = redirection.ReplaceAllString(text, " ")
	text = inRedirect.ReplaceAllString(text, " ")
	text = braceVar.ReplaceAllString(text, "$v")
	if findWriters.MatchString(text) {
		problems = append(problems, "an action of find that writes or runs a command")
	}

	for _, segment := range separators.Split(text, -1) {
		words := strings.Fields(segment)
		for len(words) > 0 && slices.Contains(shellReserved, words[0]) {
			words = words[1:]
		}
		if len(words) > 0 && (words[0] == "for" || words[0] == "case") {
			continue // for NAME in WORDS, case WORD in: no command
		}
		for len(words) > 0 && assignment.MatchString(words[0]) {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		cmd := words[0]
		if !slices.Contains(probeCommands, cmd) {
			problems = append(problems, "a command outside the probe's list: "+cmd)
		}
		if cmd == "sed" && sedInPlace.MatchString(strings.Join(words[1:], " ")) {
			problems = append(problems, "sed changing a file in place")
		}
	}
	return problems
}

// The probe writes nothing and changes nothing on the machine it reads
// (decision 2 of the brief): its script passes probeProblems, and each
// way of writing that the check knows is caught when added to it.
func TestProbeWritesNothing(t *testing.T) {
	p := probe{marker: "@@bunkhouse-test", limit: 5 * time.Minute, paths: []string{"/home", "/data"}}
	script := p.script()
	if problems := probeProblems(script); len(problems) > 0 {
		t.Fatalf("the probe could change the machine:\n%s", strings.Join(problems, "\n"))
	}
	for _, mutation := range []string{
		"touch /tmp/x",
		"rm -f /etc/passwd",
		"echo x >/etc/motd",
		"echo x >>/etc/motd",
		"printf x 2>/var/log/x",
		"sed -i s/a/b/ /etc/passwd",
		"sed -n 's/a/b/w /tmp/x' /etc/passwd",
		"find / -delete",
		"find / -exec chmod 777 {} +",
		"useradd sarah",
		"cat /etc/passwd | tee /root/x",
		`awk '{ print > "/tmp/x" }' /etc/passwd`,
		`awk 'BEGIN { system("id") }'`,
		"x=$(mktemp)",
		`say "$(touch /x)"`,
		"getent passwd sarah",
		"mkdir -p /var/tmp/scan",
		"chown sarah /data",
		"apt-get install -y findutils",
	} {
		t.Run(mutation, func(t *testing.T) {
			if problems := probeProblems(script + mutation + "\n"); len(problems) == 0 {
				t.Errorf("the check let %q through", mutation)
			}
		})
	}
}

// The probe lowers its own priority before it reads anything, and the file
// count stays on the file system of each path (decisions 2 and 3).
func TestProbeIsGentle(t *testing.T) {
	body := strings.Split(probeBody, "\n")
	if body[0] != "renice -n 19 -p $$ >/dev/null 2>&1" || body[1] != "ionice -c 3 -p $$ >/dev/null 2>&1" {
		t.Errorf("the probe starts with %q", body[:2])
	}
	if !strings.Contains(probeBody, `$t find -H "$@" -xdev -printf`) || !strings.Contains(probeBody, `t="timeout $limit"`) {
		t.Error("the file count is not find -xdev under timeout")
	}
}

// The probe's text quotes the marker, the paths and the root so that none
// of them is read as shell, and gives the time limit in seconds.
func TestProbeHead(t *testing.T) {
	p := probe{marker: "@@bunkhouse-ab", limit: 90 * time.Second, paths: []string{"/data/it's here", "/home"}}
	head, _, _ := strings.Cut(p.script(), probeBody)
	want := "# bunkhouse migrate scan: reads this machine and changes nothing.\n" +
		"m='@@bunkhouse-ab'\nr=''\nlimit=90\nset -- '/data/it'\\''s here' '/home'\n"
	if head != want {
		t.Errorf("head:\n%s\nwant:\n%s", head, want)
	}
	q, err := newProbe(time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := newProbe(time.Minute, nil)
	if !regexp.MustCompile(`^@@bunkhouse-[0-9a-f]{24}$`).MatchString(q.marker) || q.marker == r.marker {
		t.Errorf("markers %q and %q: each run has a fresh one", q.marker, r.marker)
	}
}

// writeTree writes files under root, each path relative to it.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The real probe, run by sh against a directory that stands in for a
// machine's root, finds what that machine's files say: accounts, the
// state of each password and never the hash, keys, sudo from the
// sudoers files and their included directory, groups, sub-ID ranges,
// Bunkhouse installed, and files by owner under the paths.
func TestProbeReadsAMachine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the probe is sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	root := t.TempDir()
	data := filepath.Join(root, "data")
	writeTree(t, root, map[string]string{
		"etc/os-release": "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n",
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
			"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\nsarah:x:1001:1001:Sarah,,,:/home/sarah:/bin/bash\n" +
			"lou:x:20000:20000::/home/lou:/bin/sh\n+::::::\nold:oldhash:1002:1002::/nonexistent:/bin/sh",
		"etc/shadow":                        "root:*:19000:0:99999:7:::\nubuntu:!:19000::::::\nsarah:$6$salt$hashhashhash:19000::::::\nlou::19000::::::\n",
		"etc/group":                         "root:x:0:\nsudo:x:27:ubuntu\ndocker:x:999:priya,lou\nubuntu:x:1000:\nsarah:x:1001:\nlou:x:20000:\n",
		"etc/subuid":                        "# local ranges\nsarah:100000:65536\nlou:1879048192:65536\n",
		"etc/sudoers":                       "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n",
		"etc/sudoers.d/90-cloud-init-users": "# Created by cloud-init\nubuntu ALL=(ALL) NOPASSWD:ALL\n",
		"etc/sudoers.d/README.txt":          "lou ALL=(ALL) ALL\n",
		"etc/sudoers.d/old~":                "lou ALL=(ALL) ALL\n",
		"home/ubuntu/.ssh/authorized_keys":  "# keys\nssh-ed25519 AAAA one\n\nssh-ed25519 AAAA two\n",
		"home/ubuntu/.ssh/authorized_keys2": "ssh-ed25519 AAAA three",
		"home/sarah/.ssh/authorized_keys":   "",
		"usr/sbin/bunkhoused":               "",
		"data/a":                            "12345",
		"data/b/c":                          "1234567890",
	})
	if err := os.Chmod(filepath.Join(root, "usr/sbin/bunkhoused"), 0o755); err != nil {
		t.Fatal(err)
	}
	// As root, the files under data belong to sarah and lou's group; as
	// anyone else, to whoever runs the test.
	uid, gid := int64(os.Getuid()), int64(os.Getgid())
	if uid == 0 {
		for _, f := range []string{"data", "data/a", "data/b", "data/b/c"} {
			if err := os.Lchown(filepath.Join(root, f), 1001, 20000); err != nil {
				t.Fatal(err)
			}
		}
		uid, gid = 1001, 20000
	}

	p := probe{marker: "@@bunkhouse-test", limit: time.Minute, paths: []string{data, filepath.Join(root, "scratch")}, root: root}
	out, err := runLocal(t.Context(), p.script())
	if err != nil {
		t.Fatalf("the probe: %v\n%s", err, out)
	}
	f, err := parseProbe(p.marker, out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(string(out), "hashhash") || strings.Contains(string(out), "oldhash") {
		t.Errorf("the probe passed on a password hash:\n%s", out)
	}
	if f.OS != "Debian GNU/Linux 13 (trixie)" || f.OSID != "debian" || !f.Installed || f.Enrolled || f.Hostname == "" {
		t.Errorf("system: %q %q installed %v enrolled %v hostname %q", f.OS, f.OSID, f.Installed, f.Enrolled, f.Hostname)
	}
	wantAccounts := []localAccount{
		{Name: "root", UID: 0, GID: 0, Home: "/root", Password: "none"},
		{Name: "daemon", UID: 1, GID: 1, Home: "/usr/sbin", Password: "none"},
		{Name: "ubuntu", UID: 1000, GID: 1000, Home: "/home/ubuntu", Password: "none", Keys: 3},
		{Name: "sarah", UID: 1001, GID: 1001, Home: "/home/sarah", Password: "set"},
		{Name: "lou", UID: 20000, GID: 20000, Home: "/home/lou", Password: "empty"},
		{Name: "old", UID: 1002, GID: 1002, Home: "/nonexistent", Password: "set"},
	}
	if !slices.Equal(f.Accounts, wantAccounts) {
		t.Errorf("accounts:\n got %+v\nwant %+v", f.Accounts, wantAccounts)
	}
	if len(f.Groups) != 6 || f.Groups[2].Name != "docker" || !slices.Equal(f.Groups[2].Members, []string{"priya", "lou"}) {
		t.Errorf("groups: %+v", f.Groups)
	}
	if len(f.SubIDs) != 2 || f.SubIDs[1] != (subIDRange{File: filepath.Join(root, "etc/subuid"), Name: "lou", Start: 1879048192, Count: 65536}) {
		t.Errorf("sub-IDs: %+v", f.SubIDs)
	}
	var read []string
	for _, s := range f.sudoers {
		read = append(read, strings.TrimPrefix(s.Path, root))
	}
	if !slices.Equal(read, []string{"/etc/sudoers", "/etc/sudoers.d/90-cloud-init-users"}) {
		t.Errorf("sudoers read: %q (sudo skips names with a dot or ending in ~)", read)
	}
	rules := readSudoers(f.sudoers)
	ubuntu := f.Accounts[2]
	if got := rules.sudoFor(ubuntu, memberOf(ubuntu, f.Groups)); !slices.Equal(got, []string{
		filepath.Join(root, "etc/sudoers"), filepath.Join(root, "etc/sudoers.d/90-cloud-init-users"), "group sudo",
	}) {
		t.Errorf("ubuntu's sudo: %q", got)
	}
	if got := rules.sudoFor(f.Accounts[4], memberOf(f.Accounts[4], f.Groups)); got != nil {
		t.Errorf("lou's sudo: %q; only skipped files name lou", got)
	}

	if !slices.Equal(f.Paths, []string{data}) || !slices.Equal(f.Missing, []string{filepath.Join(root, "scratch")}) {
		t.Errorf("paths %q, missing %q", f.Paths, f.Missing)
	}
	if f.FindNote == "noprintf" {
		t.Skip("this find has no -printf: the file count is checked where GNU find is")
	}
	if f.FindCode != 0 || f.TimedOut || f.FindNote != "" {
		t.Errorf("find: code %d, timed out %v, note %q", f.FindCode, f.TimedOut, f.FindNote)
	}
	if uid >= firstLocalUser {
		if u := f.ByUID[uid]; u.Files != 4 || u.Bytes < 15 {
			t.Errorf("files of UID %d: %+v, want the 4 under data", uid, u)
		}
	}
	if gid >= firstLocalUser {
		if u := f.ByGID[gid]; u.Files != 4 {
			t.Errorf("files of GID %d: %+v, want the 4 under data", gid, u)
		}
	}
	for id := range f.ByUID {
		if id < firstLocalUser {
			t.Errorf("UID %d was counted; the count is for 1000 and up", id)
		}
	}
}

// A probe that did not reach its end is not a scan: the machine is
// reported as not scanned rather than with what came before.
func TestProbeMustFinish(t *testing.T) {
	m := "@@bunkhouse-x"
	out := m + " file passwd /etc/passwd\nroot:x:0:0:root:/root:/bin/sh\n" + m + " end\n"
	if _, err := parseProbe(m, []byte(out)); err == nil || !strings.Contains(err.Error(), "stopped before it finished") {
		t.Errorf("an unfinished probe: %v", err)
	}
	if f, err := parseProbe(m, []byte(out+m+" done\n")); err != nil || len(f.Accounts) != 1 {
		t.Errorf("a finished probe: %+v, %v", f, err)
	}
	// A line that looks like a marker but has another word is content.
	other := "@@bunkhouse-y done\n"
	if _, err := parseProbe(m, []byte(other)); err == nil {
		t.Error("another run's marker ended the probe")
	}
}

// What a file count that was cut short, could not run, or ran without a
// time limit says.
func TestFileCountNotes(t *testing.T) {
	for _, c := range []struct {
		f        facts
		complete bool
		note     string
	}{
		{facts{Paths: []string{"/home"}, FindCode: 0}, true, ""},
		{facts{Paths: []string{"/home"}, FindCode: 1}, true, ""},
		{facts{Paths: []string{"/home"}, FindCode: 124, TimedOut: true}, false, "the count stopped at the time limit of 5m0s: the numbers are partial"},
		{facts{Paths: []string{"/home"}, FindCode: 0, NoLimit: true}, true, "this machine has no timeout command, so the count ran with no time limit"},
		{facts{FindCode: -1, FindNote: "none"}, false, "none of the paths is on this machine"},
		{facts{Paths: []string{"/home"}, FindCode: -1, FindNote: "noprintf"}, false, "this machine's find is not GNU find, which the count needs"},
		{facts{Paths: []string{"/home"}, FindCode: -1, FindNote: "noawk"}, false, "this machine has no awk command, which the count needs"},
	} {
		got := fileCount(&c.f, 300)
		if got.Complete != c.complete || got.Note != c.note {
			t.Errorf("%+v: complete %v, note %q; want %v, %q", c.f, got.Complete, got.Note, c.complete, c.note)
		}
	}
}
