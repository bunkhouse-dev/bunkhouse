package edit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// keyFolders is the key of a tag file that bunkhouse folder changes.
const keyFolders = "shared_folders"

// Folder is one shared folder of a tag as a person types it. Group and
// ReadOnlyFor are group:NAME or NAME; NeedsMount and ReadOnlyFor may be
// empty.
type Folder struct {
	Path, Group, NeedsMount, ReadOnlyFor string
}

// FolderChange is what bunkhouse folder set changes in one entry of
// shared_folders: each field given is set, and NoNeedsMount and
// NoReadOnlyFor take those keys out.
type FolderChange struct {
	Group, NeedsMount, ReadOnlyFor string
	NoNeedsMount, NoReadOnlyFor    bool
}

// The rules of shared_folders that the functions here do not check
// themselves are checked by Check on the state with the change in place, in
// the words of bunkhouse check: that the groups exist, that no two entries
// of a tag share a path or have one inside the other, that read_only_for is
// another group, the limit of 16 entries, and that an admin_only tag has
// none. Path and needs_mount are checked here first, in the same words,
// since they are written into the file as they are typed.

// AddFolder adds an entry to shared_folders in the tag's file, in the form
// C1's example writes it:
//
//	shared_folders:
//	  - path: /data/ml-research
//	    group: group:ml-research
//	    needs_mount: /data
//	    read_only_for: group:ml-readers
//
// C1, "Who writes each file": in machines/<tag>.yaml a tool may "add an
// entry to a shared_folders list written in block style", and "add a key
// that the file lacks at its end". An entry goes where it keeps the paths in
// byte order, when they are in that order, and after the last entry
// otherwise. Every other byte of the file stays as it was.
func AddFolder(src source.Source, now time.Time, tagName string, n Folder) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag, err := s.existingTag(tagName)
	if err != nil {
		return nil, err
	}
	if err := load.SharedFolderPath(n.Path); err != nil {
		return nil, err
	}
	group, err := folderGroup("--group", n.Group)
	if err != nil {
		return nil, err
	}
	fields := []string{"path: " + n.Path, "group: " + group}
	if n.NeedsMount != "" {
		if err := load.NeedsMount(n.NeedsMount, n.Path); err != nil {
			return nil, err
		}
		fields = append(fields, "needs_mount: "+n.NeedsMount)
	}
	readOnly := ""
	if n.ReadOnlyFor != "" {
		if readOnly, err = folderGroup("--read-only-for", n.ReadOnlyFor); err != nil {
			return nil, err
		}
		fields = append(fields, "read_only_for: "+readOnly)
	}
	f, err := s.tagFile(tagName)
	if err != nil {
		return nil, err
	}
	b, present, err := f.folders(tag)
	if err != nil {
		return nil, err
	}
	if !present {
		f.appendLines(keyFolders + ":\n" + entryText(2, 4, fields))
	} else {
		f.insertAt(b.insertion(n.Path), entryText(b.dash, b.col, fields))
	}
	c := &Change{
		Files:   map[string][]byte{TagFile(tagName): []byte(strings.Join(f.lines, ""))},
		Summary: fmt.Sprintf("add the shared folder %s to the tag %s", n.Path, tagName),
		Notes:   []string{folderNote(tagName, n.Path, group, n.NeedsMount, readOnly)},
	}
	return c, nil
}

// ChangeFolder changes the entry of shared_folders at path in the tag's
// file in place: the value of its group, needs_mount or read_only_for line,
// a needs_mount or read_only_for line added after the keys C1 writes before
// it, or one taken out. C1, "Who writes each file": a tool may "replace,
// add or take out one entry's group, needs_mount or read_only_for line".
// An entry in another shape than "- key: value" followed by "key: value"
// lines is left to people: the change is refused with what to change by
// hand.
func ChangeFolder(src source.Source, now time.Time, tagName, path string, fc FolderChange) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag, err := s.existingTag(tagName)
	if err != nil {
		return nil, err
	}
	if fc.NeedsMount != "" && fc.NoNeedsMount {
		return nil, errors.New("--needs-mount and --no-needs-mount: give one")
	}
	if fc.ReadOnlyFor != "" && fc.NoReadOnlyFor {
		return nil, errors.New("--read-only-for and --no-read-only-for: give one")
	}
	if fc == (FolderChange{}) {
		return nil, errors.New("nothing to change: give --group, --needs-mount, --read-only-for, --no-needs-mount or --no-read-only-for")
	}
	sf, err := tagFolder(tag, path)
	if err != nil {
		return nil, err
	}
	group, needsMount, readOnly := sf.Group.String(), sf.NeedsMount.V, ""
	if sf.ReadOnlyFor != nil {
		readOnly = sf.ReadOnlyFor.String()
	}
	type op struct {
		key, value string // value "" takes the line out
		did        string
	}
	var ops []op
	if fc.Group != "" {
		if group, err = folderGroup("--group", fc.Group); err != nil {
			return nil, err
		}
		ops = append(ops, op{"group", group, "group " + group})
	}
	switch {
	case fc.NeedsMount != "":
		if err := load.NeedsMount(fc.NeedsMount, path); err != nil {
			return nil, err
		}
		needsMount = fc.NeedsMount
		ops = append(ops, op{"needs_mount", needsMount, "needs_mount " + needsMount})
	case fc.NoNeedsMount:
		needsMount = ""
		ops = append(ops, op{"needs_mount", "", "no needs_mount"})
	}
	switch {
	case fc.ReadOnlyFor != "":
		if readOnly, err = folderGroup("--read-only-for", fc.ReadOnlyFor); err != nil {
			return nil, err
		}
		ops = append(ops, op{"read_only_for", readOnly, "read_only_for " + readOnly})
	case fc.NoReadOnlyFor:
		readOnly = ""
		ops = append(ops, op{"read_only_for", "", "no read_only_for"})
	}
	f, err := s.tagFile(tagName)
	if err != nil {
		return nil, err
	}
	before := strings.Join(f.lines, "")
	b, _, err := f.folders(tag)
	if err != nil {
		return nil, err
	}
	e, err := f.entry(b, path)
	if err != nil {
		return nil, err
	}
	var did []string
	for _, o := range ops {
		keys, col, ok := f.entryKeys(e, b.dash)
		if !ok {
			return nil, f.byHand(fmt.Sprintf("the entry of shared_folders for %s", path))
		}
		at, has := keys[o.key]
		switch {
		case o.value == "" && !has:
			return nil, fmt.Errorf("the shared folder %s of tag:%s has no %s to take out", path, tagName, o.key)
		case o.value == "" && at == e.start:
			return nil, f.byHand(fmt.Sprintf("the entry of shared_folders for %s, whose first line is %s,", path, o.key))
		case o.value == "":
			f.lines = slices.Delete(f.lines, at, at+1)
			e.end--
		case has:
			f.editLine(at, func(body string) (string, bool) {
				return body[:col] + o.key + ": " + o.value + trailingComment(body[col+len(o.key)+1:]), true
			})
		default:
			after := e.start
			for _, k := range folderKeys[:slices.Index(folderKeys, o.key)] {
				if i, ok := keys[k]; ok {
					after = i
				}
			}
			f.insertAt(after+1, strings.Repeat(" ", col)+o.key+": "+o.value+"\n")
			e.end++
		}
		did = append(did, o.did)
	}
	data := strings.Join(f.lines, "")
	if data == before {
		return nil, fmt.Errorf("the shared folder %s of tag:%s has those values already: nothing to change", path, tagName)
	}
	c := &Change{
		Files:   map[string][]byte{TagFile(tagName): []byte(data)},
		Summary: fmt.Sprintf("change the shared folder %s of the tag %s: %s", path, tagName, strings.Join(did, ", ")),
		Notes:   []string{folderNote(tagName, path, group, needsMount, readOnly)},
	}
	return c, nil
}

// RemoveFolder takes the entry of shared_folders at path out of the tag's
// file: its lines, and the shared_folders line when no entry is left, as a
// key left out is an empty list. C1: "Taking an entry out stops the
// machines managing the folder. They delete nothing."
func RemoveFolder(src source.Source, now time.Time, tagName, path string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag, err := s.existingTag(tagName)
	if err != nil {
		return nil, err
	}
	if _, err := tagFolder(tag, path); err != nil {
		return nil, err
	}
	f, err := s.tagFile(tagName)
	if err != nil {
		return nil, err
	}
	b, _, err := f.folders(tag)
	if err != nil {
		return nil, err
	}
	e, err := f.entry(b, path)
	if err != nil {
		return nil, err
	}
	f.lines = slices.Delete(f.lines, e.start, e.end)
	if len(b.entries) == 1 {
		f.lines = slices.Delete(f.lines, b.key, b.key+1)
	}
	c := &Change{
		Files:   map[string][]byte{TagFile(tagName): []byte(strings.Join(f.lines, ""))},
		Summary: fmt.Sprintf("remove the shared folder %s from the tag %s", path, tagName),
		Notes:   []string{fmt.Sprintf("The machines of tag:%s stop managing %s. They delete nothing: the folder and its files stay as they are.", tagName, path)},
	}
	return c, nil
}

// folderKeys are the keys of an entry of shared_folders, in the order C1
// writes them.
var folderKeys = []string{"path", "group", "needs_mount", "read_only_for"}

// folderGroup reads a group as a person typed it, group:NAME or NAME, for
// option. Whether the group exists is check 5's to say; the name is checked
// here only for its form, since it is written into the file as it is.
func folderGroup(option, text string) (string, error) {
	name := text
	if prefix, rest, ok := strings.Cut(text, ":"); ok {
		if prefix != "group" {
			return "", fmt.Errorf("%s %s: a shared folder's group is a group, group:NAME", option, load.Quote(text))
		}
		name = rest
	}
	if err := names.GroupPattern(name); err != nil {
		return "", fmt.Errorf("%s %s: %v", option, load.Quote(text), err)
	}
	return "group:" + name, nil
}

// tagFolder is the entry of the tag's shared_folders at path.
func tagFolder(t *load.Tag, path string) (load.SharedFolder, error) {
	var paths []string
	for _, sf := range t.SharedFolders {
		if sf.Path.V == path {
			return sf, nil
		}
		paths = append(paths, sf.Path.V)
	}
	if len(paths) == 0 {
		return load.SharedFolder{}, fmt.Errorf("tag:%s has no shared folders: bunkhouse folder add %s --tag %s --group GROUP adds one", t.Name, path, t.Name)
	}
	return load.SharedFolder{}, fmt.Errorf("tag:%s has no shared folder %s; it has %s%s", t.Name, load.Quote(path), strings.Join(paths, ", "), didYouMean(path, paths))
}

// folderNote says in plain words what the machines of the tag keep.
func folderNote(tag, path, group, needsMount, readOnly string) string {
	s := fmt.Sprintf("Each machine of tag:%s keeps %s for %s, which owns it and writes in it", tag, path, group)
	if readOnly != "" {
		s += fmt.Sprintf("; %s reads it and does not write", readOnly)
	}
	s += "."
	if needsMount != "" {
		s += fmt.Sprintf(" Nothing is made there until %s is a mount point.", needsMount)
	}
	return s + " A machine makes only the folder itself, never a missing directory above it."
}

// tagFile reads the file of the tag name as lines, to change in place.
func (s *state) tagFile(name string) (*tagFile, error) {
	data, _, err := s.read(TagFile(name))
	if err != nil {
		return nil, err
	}
	return &tagFile{path: TagFile(name), lines: strings.SplitAfter(string(data), "\n")}, nil
}

// folderBlock is shared_folders in a tag file, written in block style.
type folderBlock struct {
	// key is the index of the shared_folders line, and end the index
	// after the block's last line that is not a comment.
	key, end int

	// dash is the indentation of the "-" lines, and col the column where
	// the first entry's keys start.
	dash, col int

	entries []folderEntry
}

// folderEntry is one entry of shared_folders: its lines from its "-" line
// to its last line that is not a comment, [start, end), and its path as
// the loader read it.
type folderEntry struct {
	start, end int
	path       string
}

// folders reads shared_folders in the file, where t is the tag as the
// loader read it, which gives each entry its path. present is false when
// the file lacks the key. A shared_folders in another shape than a list in
// block style is refused, for people to change by hand.
func (f *tagFile) folders(t *load.Tag) (b folderBlock, present bool, err error) {
	b.key = f.top(keyFolders)
	if b.key < 0 {
		return b, false, nil
	}
	if rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimRight(f.lines[b.key], "\r\n"), keyFolders+":")); rest != "" && !strings.HasPrefix(rest, "#") {
		return b, true, f.byHandFolders()
	}
	b.dash = -1
	for i := b.key + 1; i < len(f.lines); i++ {
		body := strings.TrimRight(f.lines[i], "\r\n")
		trimmed := strings.TrimLeft(body, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(body) - len(trimmed)
		dash := trimmed == "-" || strings.HasPrefix(trimmed, "- ")
		if b.dash < 0 {
			if !dash {
				break
			}
			b.dash = indent
		}
		if indent < b.dash || (indent == b.dash && !dash) {
			break
		}
		if indent == b.dash {
			b.entries = append(b.entries, folderEntry{start: i})
		}
		b.entries[len(b.entries)-1].end = i + 1
		b.end = i + 1
	}
	if len(b.entries) == 0 {
		return b, true, f.byHandFolders()
	}
	b.col = entryCol(f.lines[b.entries[0].start], b.dash)
	for _, sf := range t.SharedFolders {
		for k, e := range b.entries {
			if line := sf.Path.Line - 1; e.start <= line && line < e.end {
				b.entries[k].path = sf.Path.V
			}
		}
	}
	return b, true, nil
}

// byHandFolders is the refusal of a shared_folders the tool does not change.
func (f *tagFile) byHandFolders() error {
	return fmt.Errorf("%s writes shared_folders in a form the tool does not change, only a list in block style, one \"- path: ...\" entry after another, is: change it there by hand", f.path)
}

// insertion is the index of the line where an entry for path goes: where
// it keeps the paths in byte order, when they are in that order, and after
// the last entry otherwise.
func (b folderBlock) insertion(path string) int {
	paths := make([]string, len(b.entries))
	for k, e := range b.entries {
		if e.path == "" {
			return b.end
		}
		paths[k] = e.path
	}
	if !slices.IsSorted(paths) {
		return b.end
	}
	k := slices.IndexFunc(paths, func(p string) bool { return p > path })
	switch k {
	case -1:
		return b.end
	case 0:
		return b.key + 1
	}
	return b.entries[k-1].end
}

// entryCol is the column where the keys of the entry whose "-" line is
// line start: after the "-" and the spaces that follow it.
func entryCol(line string, dash int) int {
	rest := strings.TrimRight(line, "\r\n")[dash+1:]
	if strings.TrimSpace(rest) == "" {
		return dash + 2
	}
	return dash + 1 + len(rest) - len(strings.TrimLeft(rest, " "))
}

// entryText is an entry of shared_folders, its "-" in column dash and its
// keys in column col.
func entryText(dash, col int, fields []string) string {
	var b strings.Builder
	for i, field := range fields {
		if i == 0 {
			b.WriteString(strings.Repeat(" ", dash) + "-" + strings.Repeat(" ", col-dash-1))
		} else {
			b.WriteString(strings.Repeat(" ", col))
		}
		b.WriteString(field + "\n")
	}
	return b.String()
}

// insertAt puts text, whole lines each ending in "\n", before line i.
func (f *tagFile) insertAt(i int, text string) {
	if i > 0 && !strings.HasSuffix(f.lines[i-1], "\n") {
		f.lines[i-1] += "\n"
	}
	lines := strings.SplitAfter(text, "\n")
	f.lines = slices.Insert(f.lines, i, lines[:len(lines)-1]...)
}

// entry is the entry for path.
func (f *tagFile) entry(b folderBlock, path string) (folderEntry, error) {
	k := slices.IndexFunc(b.entries, func(e folderEntry) bool { return e.path == path })
	if k < 0 {
		return folderEntry{}, f.byHandFolders()
	}
	return b.entries[k], nil
}

// entryKeys reads the keys of an entry written "- key: value" and then
// "key: value" on each line, in the column of the first key, comments
// allowed: the index of each key's line, and that column. ok is false for
// an entry in any other shape.
func (f *tagFile) entryKeys(e folderEntry, dash int) (keys map[string]int, col int, ok bool) {
	keys = map[string]int{}
	col = entryCol(f.lines[e.start], dash)
	for i := e.start; i < e.end; i++ {
		body := strings.TrimRight(f.lines[i], "\r\n")
		trimmed := strings.TrimLeft(body, " ")
		if i > e.start && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if i > e.start && len(body)-len(trimmed) != col || col >= len(body) {
			return nil, 0, false
		}
		key, rest, found := strings.Cut(body[col:], ":")
		if _, dup := keys[key]; !found || dup || !slices.Contains(folderKeys, key) || (rest != "" && rest[0] != ' ') || strings.TrimSpace(rest) == "" {
			return nil, 0, false
		}
		keys[key] = i
	}
	return keys, col, true
}

// trailingComment is the comment at the end of a value, rest being what
// follows the key's colon, with the spaces before it; "" when there is
// none.
func trailingComment(rest string) string {
	v := strings.TrimLeft(rest, " ")
	from := 0
	if v != "" && (v[0] == '"' || v[0] == '\'') {
		end := strings.IndexByte(v[1:], v[0])
		if end < 0 {
			return ""
		}
		from = end + 2
	}
	i := strings.Index(v[from:], " #")
	if i < 0 {
		return ""
	}
	at := from + i
	for at > 0 && v[at-1] == ' ' {
		at--
	}
	return v[at:]
}
