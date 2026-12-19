package edit

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// Entry is a host's entry for machines/enrolled.yaml, as bunkhoused enroll
// prints it (C2, Enrollment: "It prints its entry for
// machines/enrolled.yaml").
type Entry struct {
	Name         string
	HostKey      string
	AgeRecipient string
	Tags         []string // tag:NAME
	EnrolledAt   time.Time

	// FetchKey is the key the host fetches the bundle with, when the entry
	// has one: a line of authorized_keys. It is written in the entry, and
	// is not part of the snapshot (C1, "machines/enrolled.yaml").
	FetchKey string
}

var entryKey = regexp.MustCompile(`^(host_key|age_recipient|tags|enrolled_at|fetch_key):[ ]+(.*)$`)

// entryName returns the host name of a line that opens an entry: the name
// and a colon.
func entryName(line string) (string, bool) {
	name, ok := strings.CutSuffix(line, ":")
	return name, ok && names.TagHostSecret(name) == nil
}

// ParseEntry reads the entry from text as the host printed it, pasted
// whole or in part. Lines before the entry's name, such as the sentence the
// host prints above it, and blank lines are skipped; comments are dropped.
// A blank line after the entry ends it, and text after that, such as the
// sentence the host prints below it, is skipped. Exactly one entry is read,
// and every one of its four keys must be there.
func ParseEntry(text string) (Entry, error) {
	var e Entry
	seen := map[string]bool{}
	ended := false
	for raw := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "  #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			ended = e.Name != "" && len(seen) > 0
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, opens := entryName(line)
		if ended && !opens {
			continue
		}
		if opens {
			if e.Name != "" {
				return Entry{}, errors.New("the text holds more than one entry: paste one host's entry")
			}
			e.Name = name
			continue
		}
		m := entryKey.FindStringSubmatch(line)
		if m == nil {
			if e.Name == "" {
				continue // text above the entry
			}
			return Entry{}, fmt.Errorf("the entry has a line that is not one of its keys: %q", line)
		}
		if e.Name == "" {
			return Entry{}, errors.New("the entry's first line, the host's name followed by \":\", is missing")
		}
		key, value := m[1], unquote(strings.TrimSpace(m[2]))
		if seen[key] {
			return Entry{}, fmt.Errorf("the entry gives %s twice", key)
		}
		seen[key] = true
		switch key {
		case "host_key":
			e.HostKey = value
		case "age_recipient":
			e.AgeRecipient = value
		case "fetch_key":
			e.FetchKey = value
		case "enrolled_at":
			t, err := time.Parse(time.RFC3339, value)
			if err != nil || !strings.HasSuffix(value, "Z") {
				return Entry{}, fmt.Errorf("enrolled_at %q is not a time like 2026-12-17T09:30:00Z", value)
			}
			e.EnrolledAt = t
		case "tags":
			list, open := strings.CutPrefix(value, "[")
			list, closed := strings.CutSuffix(list, "]")
			if !open || !closed {
				return Entry{}, fmt.Errorf("tags %q is not a list such as [tag:dev]", value)
			}
			for t := range strings.SplitSeq(list, ",") {
				if t = strings.TrimSpace(t); t != "" {
					e.Tags = append(e.Tags, t)
				}
			}
		}
	}
	if e.Name == "" {
		return Entry{}, errors.New("no entry found: paste the lines the machine printed, from its name to enrolled_at")
	}
	for _, k := range []string{"host_key", "age_recipient", "tags", "enrolled_at"} {
		if !seen[k] {
			return Entry{}, fmt.Errorf("the entry of %s has no %s", e.Name, k)
		}
	}
	return e, nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

// CheckTags checks a list of tag references.
func CheckTags(tags []string) error {
	if len(tags) < 1 || len(tags) > 16 {
		return fmt.Errorf("a host has 1 to 16 tags, and %d were given", len(tags))
	}
	for i, t := range tags {
		if names.TagRef(t) != nil {
			return fmt.Errorf("%q is not a tag reference such as tag:dev", t)
		}
		if slices.Contains(tags[:i], t) {
			return fmt.Errorf("%s is given twice", t)
		}
	}
	return nil
}

// Lines writes the entry as it goes under hosts in machines/enrolled.yaml.
func (e Entry) Lines() string {
	s := fmt.Sprintf("  %s:\n    host_key: %q\n    age_recipient: %q\n    tags: [%s]\n    enrolled_at: %s\n",
		e.Name, e.HostKey, e.AgeRecipient, strings.Join(e.Tags, ", "), e.EnrolledAt.UTC().Format(time.RFC3339))
	if e.FetchKey != "" {
		s += fmt.Sprintf("    fetch_key: %q\n", e.FetchKey)
	}
	return s
}

// AddHost appends the entry under hosts in machines/enrolled.yaml, making
// the file when there is none. C1, "Appending to YAML that people own": the
// hosts mapping is the last top-level key, so its entries end the file, and
// a mapping still written {} is not appended to.
//
// The tags must exist. The entry is signed: it "takes effect only once it
// is in privileged.sig.json", so the caller has bunkhouse sign sign the
// change, which also appends the host's retired-ids lines. Check is not
// run here for the same reason: check 16 holds only once sign has appended
// those lines.
//
// A host that is enrolled again keeps its identity, and so its name,
// host_key and age_recipient; it may come with a new fetch_key. When the
// entry is the one listed but for its fetch_key, AddHost replaces the
// fetch_key line of that entry, or adds one at its end, and changes nothing
// else (C1, "machines/enrolled.yaml"). It returns ErrEnrolled when the
// entry is listed as it is.
func AddHost(src source.Source, now time.Time, e Entry) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if err := names.TagHostSecret(e.Name); err != nil {
		return nil, err
	}
	if err := CheckTags(e.Tags); err != nil {
		return nil, err
	}
	var fetchKey string
	if e.FetchKey != "" {
		var problem string
		if fetchKey, problem = load.ParseFetchKey(e.FetchKey); problem != "" {
			return nil, errors.New(problem)
		}
	}
	var same *load.Host
	for i, h := range s.p.Hosts {
		if fetchKey != "" && h.Name != e.Name && h.FetchKey.V != "" {
			if k, _ := load.ParseFetchKey(h.FetchKey.V); k == fetchKey {
				return nil, fmt.Errorf("the host %s has this fetch_key already", h.Name)
			}
		}
		switch {
		case h.Name == e.Name && h.HostKey.V == e.HostKey && h.AgeRecipient.V == e.AgeRecipient:
			same = &s.p.Hosts[i]
		case h.Name == e.Name:
			return nil, fmt.Errorf("a host named %s is enrolled already: a host is enrolled again under a new name", e.Name)
		case h.HostKey.V == e.HostKey:
			return nil, fmt.Errorf("the host %s has this host_key already", h.Name)
		case h.AgeRecipient.V == e.AgeRecipient:
			return nil, fmt.Errorf("the host %s has this age_recipient already", h.Name)
		}
	}
	if same != nil {
		return s.setFetchKey(*same, e.FetchKey, fetchKey)
	}
	// No host lists this host_key or age_recipient now, so a line for
	// either means it was listed and taken out: "It is retired from the
	// moment machines/enrolled.yaml stops listing it, and it is never
	// listed again, under that name or any other" (C1, "retired-ids").
	for _, l := range s.p.RetiredIDs {
		if l.Kind == "host_key" && l.Value == e.HostKey || l.Kind == "age_recipient" && l.Value == e.AgeRecipient {
			return nil, fmt.Errorf("this machine's %s was listed for %s before and is retired: never listed again, under that name or any other. Enroll the machine again, with a new identity", l.Kind, l.Name)
		}
	}
	for _, t := range e.Tags {
		name := strings.TrimPrefix(t, "tag:")
		if !slices.ContainsFunc(s.p.Tags, func(tag load.Tag) bool { return tag.Name == name }) {
			return nil, fmt.Errorf("%s has no file machines/%s.yaml: make the tag first, with its kind and who may log in: %s, or write the file by hand", t, name, TagAddHint(name))
		}
	}
	data, exists, err := s.read(EnrolledFile)
	if err != nil {
		return nil, err
	}
	c := &Change{Files: map[string][]byte{}, Summary: "enroll the machine " + e.Name}
	switch {
	case !exists:
		c.Files[EnrolledFile] = []byte("schema: 1\nhosts:\n" + e.Lines())
	case emptyMapping(data, "hosts"):
		return nil, fmt.Errorf("%w: %s writes hosts: {}, which a tool does not rewrite. Replace that line with these and run the command again:\nhosts:\n%s", ErrPaste, EnrolledFile, e.Lines())
	default:
		c.Files[EnrolledFile] = appendText(data, e.Lines())
	}
	return c, nil
}

// ErrEnrolled is an entry that is listed already, as it is.
var ErrEnrolled = errors.New("the host is enrolled already with this entry")

// setFetchKey gives a listed host the fetch_key line, as written (line)
// and without its comment (key).
func (s *state) setFetchKey(h load.Host, line, key string) (*Change, error) {
	if h.FetchKey.V != "" {
		if have, _ := load.ParseFetchKey(h.FetchKey.V); have == key {
			return nil, fmt.Errorf("%w: %s", ErrEnrolled, h.Name)
		}
	} else if key == "" {
		return nil, fmt.Errorf("%w: %s", ErrEnrolled, h.Name)
	}
	data, _, err := s.read(EnrolledFile)
	if err != nil {
		return nil, err
	}
	text := strings.SplitAfter(string(data), "\n")
	first, end, ok := entrySpan(text, h.Name)
	if !ok {
		return nil, fmt.Errorf("%s: the entry of %s is not written as a tool can change it: two-space indentation, its keys four spaces deep", EnrolledFile, h.Name)
	}
	var out []string
	out = append(out, text[:first]...)
	replaced := false
	for _, l := range text[first:end] {
		if strings.HasPrefix(l, "    fetch_key:") {
			replaced = true
			if line != "" {
				out = append(out, fmt.Sprintf("    fetch_key: %q\n", line))
			}
			continue
		}
		out = append(out, l)
	}
	if !replaced && line != "" {
		if n := len(out); n > 0 && !strings.HasSuffix(out[n-1], "\n") {
			out[n-1] += "\n"
		}
		out = append(out, fmt.Sprintf("    fetch_key: %q\n", line))
	}
	out = append(out, text[end:]...)
	c := &Change{Files: map[string][]byte{EnrolledFile: []byte(strings.Join(out, ""))}, Summary: "give the machine " + h.Name + " a new fetch key"}
	return c, nil
}

// entrySpan finds a host's entry among the lines of machines/enrolled.yaml:
// the line "  NAME:" and the lines after it up to its last key line. A key
// line is indented deeper than the name; the entry ends at the first line
// with content that is not. Blank lines and comments do not end it, as in
// YAML: those between its key lines are part of it, and those after its
// last key line are not. It returns the index of the first line and of the
// line after the last.
func entrySpan(text []string, name string) (first, end int, ok bool) {
	first = -1
	for i, l := range text {
		if strings.TrimRight(l, "\n") == "  "+name+":" {
			first = i
			break
		}
	}
	if first < 0 {
		return 0, 0, false
	}
	end = first + 1
	for i := first + 1; i < len(text); i++ {
		content := strings.TrimSpace(text[i])
		if content == "" || strings.HasPrefix(content, "#") {
			continue
		}
		if !strings.HasPrefix(text[i], "   ") {
			break
		}
		end = i + 1
	}
	return first, end, true
}

// RemoveHost takes a host's entry out of machines/enrolled.yaml: the
// entry's own lines, and nothing else (C1, "machines/enrolled.yaml"). The
// last entry leaves hosts written {}. Like adding one, it is signed: the
// caller has bunkhouse sign sign the change.
func RemoveHost(src source.Source, now time.Time, name string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	var host *load.Host
	for i, h := range s.p.Hosts {
		if h.Name == name {
			host = &s.p.Hosts[i]
		}
	}
	if host == nil {
		return nil, fmt.Errorf("no host named %s is enrolled", name)
	}
	data, _, err := s.read(EnrolledFile)
	if err != nil {
		return nil, err
	}
	text := strings.SplitAfter(string(data), "\n")
	first, end, ok := entrySpan(text, name)
	if !ok {
		return nil, fmt.Errorf("%s: the entry of %s is not written as a tool can change it: two-space indentation, its keys four spaces deep", EnrolledFile, name)
	}
	out := slices.Concat(text[:first], text[end:])
	if len(s.p.Hosts) == 1 {
		i := slices.IndexFunc(out, func(l string) bool { return strings.TrimRight(l, "\n") == "hosts:" })
		if i < 0 {
			return nil, fmt.Errorf("%s: the hosts key is not written as a tool can change it, so the last entry cannot leave it written {}", EnrolledFile)
		}
		out[i] = "hosts: {}\n"
	}
	c := &Change{Files: map[string][]byte{EnrolledFile: []byte(strings.Join(out, ""))}, Summary: "remove the machine " + name}
	c.Notes = append(c.Notes, fmt.Sprintf("The host_key and age_recipient of %s stay in retired-ids and are never listed again: the machine comes back only enrolled again, with a new identity.", name))
	return c, nil
}
