package author

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// retiredFile is the policy directory's log of every ID, host key,
// recipient and tag name ever bound.
const retiredFile = "retired-ids"

// retiredLines returns the lines that bunkhouse sign appends to retired-ids
// for p, dated date. C1, "retired-ids": the file "records every host_key and
// age_recipient that machines/enrolled.yaml ever listed, each with the host
// name it was first listed for, and every tag name with its kind. bunkhouse
// sign appends the line the first time it signs one, and nothing ever gets a
// second line."
//
// A value that already has a line of its kind gets none, even when that line
// names another host or kind: check 16 refuses that change, and a second line
// would hide it.
func retiredLines(p *load.Policy, date time.Time) []string {
	have := map[string]bool{}
	for _, l := range p.RetiredIDs {
		have[l.Kind+" "+l.Value] = true
	}
	day := date.UTC().Format("2006-01-02")
	var out []string
	add := func(kind, value, name string) {
		if value == "" || have[kind+" "+value] {
			return
		}
		have[kind+" "+value] = true
		out = append(out, kind+" "+value+" "+name+" "+day)
	}
	for _, t := range p.Tags {
		if t.Kind != "" {
			add("tag", t.Name, t.Kind)
		}
	}
	for _, h := range p.Hosts {
		if h.HostKey.Line != 0 {
			add("host_key", h.HostKey.V, h.Name)
		}
		if h.AgeRecipient.Line != 0 {
			add("age_recipient", h.AgeRecipient.V, h.Name)
		}
	}
	return out
}

// withRetired returns the content of retired-ids in src with lines appended,
// and src as it would be with that content.
func withRetired(src source.Source, lines []string) ([]byte, source.Source, error) {
	old, err := src.ReadFile(retiredFile, load.MaxFileSize)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("%s: %w", retiredFile, err)
	}
	data := append([]byte(nil), old...)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, strings.Join(lines, "\n")+"\n"...)
	return data, overlay{Source: src, data: data, add: !exists}, nil
}

// overlay is a state with retired-ids replaced by data, and listed in the
// root when add is set.
type overlay struct {
	source.Source
	data []byte
	add  bool
}

func (o overlay) ReadDir(dir string) ([]source.Entry, error) {
	entries, err := o.Source.ReadDir(dir)
	if err != nil || dir != "." || !o.add {
		return entries, err
	}
	entries = append(slices.Clone(entries), source.Entry{Name: retiredFile, Kind: source.File})
	slices.SortFunc(entries, func(a, b source.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

func (o overlay) ReadFile(name string, max int64) ([]byte, error) {
	if name != retiredFile {
		return o.Source.ReadFile(name, max)
	}
	if int64(len(o.data)) > max {
		return nil, fmt.Errorf("%s: %w", name, source.ErrTooLarge)
	}
	return slices.Clone(o.data), nil
}
