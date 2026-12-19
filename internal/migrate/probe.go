package migrate

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The probe is the one script the scan runs on a machine, as root, with
// sh -c: over ssh, or on the machine itself with --local. It is POSIX sh
// and uses only what Debian, Ubuntu and the RHEL family install in their
// base: coreutils, findutils, grep, sed, awk and util-linux, and never
// busybox.
//
// It changes nothing on the machine. It writes no file: its only
// redirections go to /dev/null and standard error, and every result goes to
// standard output. It installs nothing and changes no account or
// permission. It lowers its own CPU and I/O priority first, with renice and
// ionice where they exist, so that the file count gives way to the
// machine's work. TestProbeWritesNothing holds the script to this.
//
// It reads local sources only, never NSS: /etc/os-release, /etc/passwd and
// /etc/group with their password fields made x, the state of each password
// in /etc/shadow and /etc/passwd (never the hash),
// the sudoers files, /etc/subuid and /etc/subgid, the number of keys in
// each account's ~/.ssh/authorized_keys and authorized_keys2, and whether
// Bunkhouse is installed or enrolled. Then it counts the files under the
// paths, by owner and group, with find -xdev, for at most the time limit.
//
// What it prints is lines that start with the marker, a word that the
// command makes afresh for each run so that no file's content can pass for
// one, and between them the files it passes on:
//
//	MARK hostname NAME
//	MARK file KIND PATH        then the file's lines, then MARK end
//	MARK password STATE NAME   from /etc/shadow; STATE is set, empty or none
//	MARK pwfield STATE NAME    from /etc/passwd's password field
//	MARK keys COUNT NAME
//	MARK installed | MARK enrolled
//	MARK path PATH | MARK missing PATH
//	MARK limit none            no timeout command: no time limit
//	MARK find STATUS           none, nofind, noprintf or noawk
//	MARK own uid|gid ID FILES BYTES
//	MARK find status CODE      find's exit status; 124 is the time limit
//	MARK done
const probeBody = `renice -n 19 -p $$ >/dev/null 2>&1
ionice -c 3 -p $$ >/dev/null 2>&1
say() {
	printf '%s %s\n' "$m" "$*"
}
emit() {
	if [ -f "$2" ] && [ -r "$2" ]; then
		say file "$1" "$2"
		cat -- "$2"
		echo
		say end
	fi
}
emitx() {
	if [ -f "$2" ] && [ -r "$2" ]; then
		say file "$1" "$2"
		sed 's/^\([^:]*\):[^:]*:/\1:x:/' "$2"
		echo
		say end
	fi
}
pwstate() {
	case $1 in
	'') state=empty ;;
	x | '!'* | '*'*) state=none ;;
	*) state=set ;;
	esac
}
h=$(uname -n)
say hostname "$h"
emit os "$r/etc/os-release"
emitx passwd "$r/etc/passwd"
emitx group "$r/etc/group"
emit subuid "$r/etc/subuid"
emit subgid "$r/etc/subgid"
emit sudoers "$r/etc/sudoers"
if [ -f "$r/etc/sudoers" ]; then
	sed -n 's/^[#@]includedir[[:space:]][[:space:]]*//p' "$r/etc/sudoers" | while IFS= read -r dir; do
		for f in "$r$dir"/*; do
			case ${f##*/} in
			*~ | *.*) ;;
			*) emit sudoers "$f" ;;
			esac
		done
	done
	sed -n 's/^[#@]include[[:space:]][[:space:]]*//p' "$r/etc/sudoers" | while IFS= read -r f; do
		emit sudoers "$r$f"
	done
fi
if [ -r "$r/etc/shadow" ]; then
	while IFS=: read -r name pw rest || [ -n "$name" ]; do
		pwstate "$pw"
		say password "$state" "$name"
	done <"$r/etc/shadow"
fi
while IFS=: read -r name pw uid gid gecos home shell || [ -n "$name" ]; do
	pwstate "$pw"
	say pwfield "$state" "$name"
	for f in "$r$home/.ssh/authorized_keys" "$r$home/.ssh/authorized_keys2"; do
		if [ -n "$home" ] && [ -f "$f" ]; then
			n=$(grep -c -v -e '^[[:space:]]*$' -e '^[[:space:]]*#' -- "$f" 2>/dev/null)
			say keys "${n:-0}" "$name"
		fi
	done
done <"$r/etc/passwd"
if [ -x "$r/usr/sbin/bunkhoused" ]; then
	say installed
fi
if [ -e "$r/etc/bunkhouse/identity.json" ] || [ -e "$r/etc/bunkhouse/agent.json" ]; then
	say enrolled
fi
for p in "$@"; do
	shift
	if [ -d "$p" ]; then
		set -- "$@" "$p"
		say path "$p"
	else
		say missing "$p"
	fi
done
if [ $# -eq 0 ]; then
	say find none
elif ! command -v find >/dev/null 2>&1; then
	say find nofind
elif ! find / -maxdepth 0 -printf '' >/dev/null 2>&1; then
	say find noprintf
elif ! command -v awk >/dev/null 2>&1; then
	say find noawk
else
	t=
	if command -v timeout >/dev/null 2>&1; then
		t="timeout $limit"
	else
		say limit none
	fi
	{
		$t find -H "$@" -xdev -printf '%U %G %s\n' 2>/dev/null
		say find status $?
	} | awk -v m="$m" -v min=1000 '
		$1 == m { print; next }
		NF == 3 {
			if (min <= $1 + 0) { uc[$1]++; ub[$1] += $3 }
			if (min <= $2 + 0) { gc[$2]++; gb[$2] += $3 }
		}
		END {
			for (u in uc) printf "%s own uid %s %d %.0f\n", m, u, uc[u], ub[u]
			for (g in gc) printf "%s own gid %s %d %.0f\n", m, g, gc[g], gb[g]
		}'
fi
say done
`

// probe is a script for one run: the marker, the time limit in seconds
// and the paths, then probeBody.
type probe struct {
	marker string
	limit  time.Duration
	paths  []string

	// root is put in front of every path the probe reads but the paths
	// it counts files under: "" on a machine, a directory that stands in
	// for one in tests.
	root string
}

// newProbe makes a probe with a fresh marker.
func newProbe(limit time.Duration, paths []string) (probe, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return probe{}, err
	}
	return probe{marker: "@@bunkhouse-" + hex.EncodeToString(b), limit: limit, paths: paths}, nil
}

// script is the text sh -c runs.
func (p probe) script() string {
	var b strings.Builder
	b.WriteString("# bunkhouse migrate scan: reads this machine and changes nothing.\n")
	fmt.Fprintf(&b, "m=%s\n", quote(p.marker))
	fmt.Fprintf(&b, "r=%s\n", quote(p.root))
	fmt.Fprintf(&b, "limit=%d\n", int64(p.limit.Round(time.Second)/time.Second))
	b.WriteString("set --")
	for _, path := range p.paths {
		b.WriteString(" " + quote(path))
	}
	b.WriteString("\n")
	b.WriteString(probeBody)
	return b.String()
}

// quote is s as one word of sh.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// facts is what the probe found on one machine.
type facts struct {
	Hostname  string
	OS        string // PRETTY_NAME of /etc/os-release
	OSID      string // ID
	Installed bool   // /usr/sbin/bunkhoused is there
	Enrolled  bool   // /etc/bunkhouse holds an identity or the agent's settings

	Accounts []localAccount // /etc/passwd, in its order
	Groups   []localGroup   // /etc/group, in its order
	SubIDs   []subIDRange   // /etc/subuid, then /etc/subgid

	// sudoers are the sudoers files read, by path, in the order read.
	sudoers []sudoersFile

	Paths    []string // the paths that were counted
	Missing  []string // the paths that are not directories there
	NoLimit  bool     // the machine has no timeout command
	FindNote string   // why nothing was counted: none, nofind, noprintf or noawk
	TimedOut bool     // the count stopped at the time limit
	FindCode int      // find's exit status, -1 when it did not run

	ByUID map[int64]usage // files by owner, for IDs of 1000 and up
	ByGID map[int64]usage // files by group, for IDs of 1000 and up
}

// localAccount is a line of /etc/passwd, with what else the probe found.
type localAccount struct {
	Name     string
	UID, GID int64
	Home     string

	// Password is set (a hash that a login can match), empty (no password
	// at all: some PAM setups let anyone in) or none (locked, or no
	// password).
	Password string

	Keys int // lines in authorized_keys and authorized_keys2
}

// localGroup is a line of /etc/group.
type localGroup struct {
	Name    string
	GID     int64
	Members []string
}

// subIDRange is a line of /etc/subuid or /etc/subgid.
type subIDRange struct {
	File         string
	Name         string
	Start, Count int64
}

// sudoersFile is a sudoers file as the probe passed it on.
type sudoersFile struct {
	Path string
	Text string
}

// usage is a number of files and their bytes.
type usage struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
}

// parseProbe reads what the probe printed. It fails unless the probe
// finished.
func parseProbe(marker string, out []byte) (*facts, error) {
	f := &facts{FindCode: -1, ByUID: map[int64]usage{}, ByGID: map[int64]usage{}}
	passwords := map[string]string{} // from /etc/shadow
	fields := map[string]string{}    // from /etc/passwd
	keys := map[string]int{}
	done := false
	lines := strings.Split(string(out), "\n")
	for i := 0; i < len(lines); i++ {
		rest, ok := strings.CutPrefix(lines[i], marker+" ")
		if !ok {
			continue
		}
		word, rest, _ := strings.Cut(rest, " ")
		switch word {
		case "hostname":
			f.Hostname = rest
		case "file":
			kind, path, _ := strings.Cut(rest, " ")
			var body []string
			for i++; i < len(lines) && lines[i] != marker+" end"; i++ {
				body = append(body, lines[i])
			}
			text := strings.Join(body, "\n")
			switch kind {
			case "os":
				f.OS, f.OSID = osRelease(text)
			case "passwd":
				f.Accounts = passwdLines(text)
			case "group":
				f.Groups = groupLines(text)
			case "subuid", "subgid":
				f.SubIDs = append(f.SubIDs, subIDLines(path, text)...)
			case "sudoers":
				f.sudoers = append(f.sudoers, sudoersFile{Path: path, Text: text})
			}
		case "password":
			state, name, _ := strings.Cut(rest, " ")
			passwords[name] = state
		case "pwfield":
			state, name, _ := strings.Cut(rest, " ")
			fields[name] = state
		case "keys":
			count, name, _ := strings.Cut(rest, " ")
			n, err := strconv.Atoi(count)
			if err != nil {
				return nil, fmt.Errorf("the probe's line %q", lines[i])
			}
			keys[name] += n
		case "installed":
			f.Installed = true
		case "enrolled":
			f.Enrolled = true
		case "path":
			f.Paths = append(f.Paths, rest)
		case "missing":
			f.Missing = append(f.Missing, rest)
		case "limit":
			f.NoLimit = true
		case "find":
			if code, ok := strings.CutPrefix(rest, "status "); ok {
				n, err := strconv.Atoi(code)
				if err != nil {
					return nil, fmt.Errorf("the probe's line %q", lines[i])
				}
				f.FindCode = n
				f.TimedOut = n == 124
			} else {
				f.FindNote = rest
			}
		case "own":
			fields := strings.Fields(rest)
			if len(fields) != 4 {
				return nil, fmt.Errorf("the probe's line %q", lines[i])
			}
			id, err1 := strconv.ParseInt(fields[1], 10, 64)
			n, err2 := strconv.ParseInt(fields[2], 10, 64)
			size, err3 := strconv.ParseInt(fields[3], 10, 64)
			if err1 != nil || err2 != nil || err3 != nil {
				return nil, fmt.Errorf("the probe's line %q", lines[i])
			}
			switch fields[0] {
			case "uid":
				f.ByUID[id] = usage{Files: n, Bytes: size}
			case "gid":
				f.ByGID[id] = usage{Files: n, Bytes: size}
			}
		case "done":
			done = true
		}
	}
	if !done {
		return nil, fmt.Errorf("the scan stopped before it finished")
	}
	if f.Accounts == nil {
		return nil, fmt.Errorf("the scan found no /etc/passwd")
	}
	for i := range f.Accounts {
		a := &f.Accounts[i]
		a.Keys = keys[a.Name]
		// Without a line in /etc/shadow the password, if any, is in the
		// field of /etc/passwd.
		switch state, ok := passwords[a.Name]; {
		case ok && fields[a.Name] == "none":
			a.Password = state
		case fields[a.Name] != "":
			a.Password = fields[a.Name]
		default:
			a.Password = "none"
		}
	}
	return f, nil
}

// osRelease returns PRETTY_NAME and ID of /etc/os-release.
func osRelease(text string) (pretty, id string) {
	for line := range strings.SplitSeq(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			pretty = v
		case "ID":
			id = v
		}
	}
	return pretty, id
}

// passwdLines reads /etc/passwd. It skips lines that are not seven fields
// with numeric IDs, such as NIS's +:: lines.
func passwdLines(text string) []localAccount {
	accounts := []localAccount{}
	for line := range strings.SplitSeq(text, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) != 7 || parts[0] == "" {
			continue
		}
		uid, err1 := strconv.ParseInt(parts[2], 10, 64)
		gid, err2 := strconv.ParseInt(parts[3], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		accounts = append(accounts, localAccount{Name: parts[0], UID: uid, GID: gid, Home: parts[5]})
	}
	return accounts
}

// groupLines reads /etc/group, skipping lines that are not four fields with
// a numeric GID.
func groupLines(text string) []localGroup {
	var groups []localGroup
	for line := range strings.SplitSeq(text, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) != 4 || parts[0] == "" {
			continue
		}
		gid, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			continue
		}
		g := localGroup{Name: parts[0], GID: gid}
		for m := range strings.SplitSeq(parts[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.Members = append(g.Members, m)
			}
		}
		groups = append(groups, g)
	}
	return groups
}

// subIDLines reads /etc/subuid or /etc/subgid: name:start:count. A UID in
// place of the name stays as it is.
func subIDLines(file, text string) []subIDRange {
	var out []subIDRange
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 3 {
			continue
		}
		start, err1 := strconv.ParseInt(parts[1], 10, 64)
		count, err2 := strconv.ParseInt(parts[2], 10, 64)
		if err1 != nil || err2 != nil || count <= 0 {
			continue
		}
		out = append(out, subIDRange{File: file, Name: parts[0], Start: start, Count: count})
	}
	return out
}
