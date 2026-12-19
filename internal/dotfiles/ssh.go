package dotfiles

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SSH runs command on target over ssh and returns what it wrote to its
// standard output. target is what ssh takes: user@host, or a name of the
// person's ssh configuration.
type SSH func(ctx context.Context, target, command string) ([]byte, error)

// Fetch reads files from a home on another machine over SSH, for
// bunkhouse dotfiles push --from (owner decision 4: the laptop fetches the
// files and signs there, so that shared machines hold no policy
// credentials). It runs one POSIX sh script there, in the home ssh starts
// in, that reports for each path whether it is a link (on the way to it
// too), a directory, a regular file and its size, and writes the bytes of
// each regular file of at most max bytes. Nothing is written there.
//
// The script is one line, so that any login shell passes it to sh whole.
// Each path must have passed CheckPath: it holds no character that the
// shell would read as anything but itself.
func Fetch(ctx context.Context, run SSH, target string, paths []string, max int64) (Fetched, error) {
	out := Fetched{Name: target, Files: map[string]HomeFile{}}
	if len(paths) == 0 {
		return out, nil
	}
	var script strings.Builder
	for _, p := range paths {
		segments := strings.Split(p, "/")
		script.WriteString("if false; then :; ")
		for i := range segments {
			at := strings.Join(segments[:i+1], "/")
			fmt.Fprintf(&script, "elif [ -L ./%s ]; then echo \"L 0 %s\"; ", at, at)
		}
		fmt.Fprintf(&script, "elif [ -d ./%[1]s ]; then echo \"D 0 %[1]s\"; ", p)
		fmt.Fprintf(&script, "elif [ -f ./%[1]s ]; then n=$(wc -c < ./%[1]s | tr -d \" \"); t=F; if [ -x ./%[1]s ]; then t=X; fi; "+
			"if [ \"$n\" -gt %[2]d ]; then echo \"B $n %[1]s\"; else echo \"$t $n %[1]s\"; head -c \"$n\" ./%[1]s; fi; ", p, max)
		fmt.Fprintf(&script, "elif [ -e ./%[1]s ]; then echo \"O 0 %[1]s\"; ", p)
		fmt.Fprintf(&script, "else echo \"N 0 %s\"; fi; ", p)
	}
	data, err := run(ctx, target, "sh -c '"+script.String()+"'")
	if err != nil {
		return out, fmt.Errorf("fetching from %s over ssh: %w", target, err)
	}
	r := bufio.NewReader(bytes.NewReader(data))
	for _, p := range paths {
		line, err := r.ReadString('\n')
		if err != nil {
			return out, fmt.Errorf("fetching from %s: the answer about %s ended early", target, p)
		}
		fields := strings.SplitN(strings.TrimSuffix(line, "\n"), " ", 3)
		if len(fields) != 3 {
			return out, fmt.Errorf("fetching from %s: an answer about %s that is not understood: %q", target, p, line)
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || size < 0 {
			return out, fmt.Errorf("fetching from %s: a size that is not understood: %q", target, line)
		}
		at := fields[2]
		if at != p && !strings.HasPrefix(p, at+"/") {
			return out, fmt.Errorf("fetching from %s: an answer about %s where %s was asked", target, at, p)
		}
		f := HomeFile{Path: at, Size: size, Mode: 420}
		switch fields[0] {
		case "L":
			f.Kind = Link
		case "D":
			f.Kind = Dir
		case "O":
			f.Kind = Other
		case "N":
			f.Kind = Missing
			f.Path = p
		case "B":
			f.Kind = Regular
		case "F", "X":
			f.Kind = Regular
			if fields[0] == "X" {
				f.Mode = 493
			}
			f.Data = make([]byte, size)
			if _, err := io.ReadFull(r, f.Data); err != nil {
				return out, fmt.Errorf("fetching from %s: %s changed while it was read, or the answer ended early: run the command again", target, p)
			}
		default:
			return out, fmt.Errorf("fetching from %s: an answer about %s that is not understood: %q", target, p, line)
		}
		out.Files[p] = f
	}
	return out, nil
}
