package enroll

import (
	"strings"

	"bunkhouse.io/internal/agent/session"
)

// AddZshLine returns zsh's login profile with session.ZshLine at its end,
// and whether that changed it. Every other byte stays as it was.
func AddZshLine(content []byte) ([]byte, bool) {
	s := string(content)
	for line := range strings.SplitSeq(s, "\n") {
		if line == session.ZshLine {
			return content, false
		}
	}
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return []byte(s + session.ZshLine + "\n"), true
}

// RemoveZshLine undoes AddZshLine: it takes out every line that is exactly
// session.ZshLine, and reports whether that changed the file.
func RemoveZshLine(content []byte) ([]byte, bool) {
	lines := strings.SplitAfter(string(content), "\n")
	kept := lines[:0]
	for _, l := range lines {
		if strings.TrimSuffix(l, "\n") == session.ZshLine {
			continue
		}
		kept = append(kept, l)
	}
	if len(kept) == len(lines) {
		return content, false
	}
	return []byte(strings.Join(kept, "")), true
}
