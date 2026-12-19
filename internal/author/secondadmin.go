package author

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/load"
)

// optBool is a yes-or-no flag that knows whether it was given.
type optBool struct{ set, v bool }

func (o *optBool) String() string {
	if !o.set {
		return ""
	}
	return strconv.FormatBool(o.v)
}

func (o *optBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return errors.New("true or false")
	}
	o.set, o.v = true, v
	return nil
}

func (o *optBool) IsBoolFlag() bool { return true }

// secondAdmin reports whether the change takes the admins from one to two
// and leaves changing the admins to one signature. C1: with one admin
// quorum.admins is 1, and the first admin can raise it in the change that
// adds the second.
func secondAdmin(b *base, p *load.Policy) bool {
	return len(b.head.Admins) == 1 && p.Admins != nil && len(p.Admins.Admins) == 2 && p.Admins.Quorum.Admins.V == 1
}

// requireBoth decides, for a change that adds a second admin, whether both
// must sign changes to the admins: --require-both, or yes with --yes, or
// the person's answer, yes by default. It reads the answer a byte at a
// time, so that the question after it reads the next line.
func requireBoth(env *cli.Env, f signFlags) bool {
	switch {
	case f.requireBoth.set:
		return f.requireBoth.v
	case f.yes:
		return true
	}
	fmt.Fprintln(env.Stderr, "\nThis change adds a second admin. Then a lost key is replaced with your backup key and the other admin's signature, so each admin should register a backup key.")
	fmt.Fprint(env.Stderr, "Require both admins to sign changes to the admins? [Y/n] ")
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := env.Stdin.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return true
			}
			break
		}
	}
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	return answer != "n" && answer != "no"
}

// raiseAdminsQuorum returns admins.yaml with quorum.admins set to 2, the
// value at pos, which reads 1, replaced and nothing else changed.
func raiseAdminsQuorum(data []byte, pos load.Pos) ([]byte, error) {
	lines := bytes.SplitAfter(data, []byte("\n"))
	if pos.Line < 1 || pos.Line > len(lines) {
		return nil, errors.New("admins.yaml: quorum.admins is not where it was read")
	}
	line := lines[pos.Line-1]
	col := pos.Column - 1
	if col < 0 || col >= len(line) || line[col] != '1' || col+1 < len(line) && line[col+1] >= '0' && line[col+1] <= '9' {
		return nil, errors.New("admins.yaml: quorum.admins is not the 1 it was read as")
	}
	edited := append(append(append([]byte(nil), line[:col]...), '2'), line[col+1:]...)
	lines[pos.Line-1] = edited
	return bytes.Join(lines, nil), nil
}
