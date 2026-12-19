package edit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// The keys of a tag file that hold NFS entries. A tool writes each as a
// block list, an entry per item, and adds or takes out a whole item (C1,
// "Who writes each file").
const (
	keyExports = "nfs_exports"
	keyMounts  = "nfs_mounts"
)

// NewExport is an export to add, and the tags that mount it.
type NewExport struct {
	Name string

	// Server is the tag of the one machine that exports it.
	Server string

	Path    string
	Network []string
	Address string

	// Homes makes it a homes export.
	Homes bool

	// MountTags mount it at MountPath.
	MountTags []string
	MountPath string
}

// NFSExportOf is an export of the policy: its entry and its tag.
type NFSExportOf struct {
	Tag   string
	Entry load.NFSExport
}

// NFSMountOf is a mount of the policy: its entry and its tag.
type NFSMountOf struct {
	Tag   string
	Entry load.NFSMount
}

// NFSExports lists every export of the policy, by name.
func NFSExports(p *load.Policy) []NFSExportOf {
	var out []NFSExportOf
	for _, t := range p.Tags {
		for _, e := range t.NFSExports {
			out = append(out, NFSExportOf{Tag: t.Name, Entry: e})
		}
	}
	slices.SortFunc(out, func(a, b NFSExportOf) int { return strings.Compare(a.Entry.Name.V, b.Entry.Name.V) })
	return out
}

// NFSMounts lists the mounts of the export name, by tag.
func NFSMounts(p *load.Policy, name string) []NFSMountOf {
	var out []NFSMountOf
	for _, t := range p.Tags {
		for _, m := range t.NFSMounts {
			if m.Export.V == name {
				out = append(out, NFSMountOf{Tag: t.Name, Entry: m})
			}
		}
	}
	return out
}

// NFSSigned reports whether a change to the NFS entries of these tags is
// signed: on a protected tag it is (C1, "What needs an admin signature").
func NFSSigned(p *load.Policy, tags ...string) bool {
	for _, t := range p.Tags {
		if t.Kind == "protected" && slices.Contains(tags, t.Name) {
			return true
		}
	}
	return false
}

// AddExport adds the export to its server's tag file, and a mount of it to
// each mount tag's file. Every rule of C1 is bunkhouse check's, which the
// caller runs on the change.
func AddExport(src source.Source, now time.Time, n NewExport) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	n.Server = strings.TrimPrefix(n.Server, "tag:")
	if _, err := s.existingTag(n.Server); err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(NFSExports(s.p), func(e NFSExportOf) bool { return e.Entry.Name.V == n.Name }); i >= 0 {
		return nil, fmt.Errorf("there is an export %s already, on tag:%s: an export name is used once", load.Quote(n.Name), NFSExports(s.p)[i].Tag)
	}
	if (len(n.MountTags) == 0) != (n.MountPath == "") {
		return nil, errors.New("give --mount-tags and --mount together: the tags that mount it, and where")
	}
	c := &Change{Files: map[string][]byte{}}
	item := fmt.Sprintf("- name: %s\n  path: %s\n", n.Name, n.Path)
	if len(n.Network) > 0 {
		quoted := make([]string, len(n.Network))
		for i, net := range n.Network {
			quoted[i] = `"` + net + `"`
		}
		item += fmt.Sprintf("  network: [%s]\n", strings.Join(quoted, ", "))
	}
	if n.Address != "" {
		item += fmt.Sprintf("  address: %s\n", yamlScalar(n.Address))
	}
	if n.Homes {
		item += "  homes: true\n"
	}
	if err := s.addItem(c, n.Server, keyExports, item); err != nil {
		return nil, err
	}
	did := []string{fmt.Sprintf("tag:%s exports %s", n.Server, n.Name)}
	for _, t := range n.MountTags {
		t = strings.TrimPrefix(t, "tag:")
		if _, err := s.existingTag(t); err != nil {
			return nil, err
		}
		if err := s.addItem(c, t, keyMounts, mountItem(n.Server, n.Name, n.MountPath)); err != nil {
			return nil, err
		}
		did = append(did, fmt.Sprintf("tag:%s mounts it", t))
	}
	c.Summary = "NFS: " + strings.Join(did, ", ")
	return c, nil
}

// AddMount adds a mount of the export name to the tag's file.
func AddMount(src source.Source, now time.Time, name, tag, path string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag = strings.TrimPrefix(tag, "tag:")
	if _, err := s.existingTag(tag); err != nil {
		return nil, err
	}
	e, err := s.export(name)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(NFSMounts(s.p, name), func(m NFSMountOf) bool { return m.Tag == tag }) {
		return nil, fmt.Errorf("tag:%s mounts %s already: bunkhouse nfs unmount takes it out first", tag, name)
	}
	c := &Change{Files: map[string][]byte{}, Summary: fmt.Sprintf("NFS: tag:%s mounts %s at %s", tag, name, path)}
	if err := s.addItem(c, tag, keyMounts, mountItem(e.Tag, name, path)); err != nil {
		return nil, err
	}
	return c, nil
}

// RemoveMount takes the tag's mount of the export name out of its file.
func RemoveMount(src source.Source, now time.Time, name, tag string) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	tag = strings.TrimPrefix(tag, "tag:")
	if _, err := s.existingTag(tag); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(NFSMounts(s.p, name), func(m NFSMountOf) bool { return m.Tag == tag })
	if i < 0 {
		return nil, fmt.Errorf("tag:%s does not mount %s", tag, load.Quote(name))
	}
	c := &Change{Files: map[string][]byte{}, Summary: fmt.Sprintf("NFS: tag:%s no longer mounts %s", tag, name)}
	if err := s.removeItem(c, tag, keyMounts, NFSMounts(s.p, name)[i].Entry.Pos); err != nil {
		return nil, err
	}
	return c, nil
}

// RemoveExport takes the export name out of its tag's file. While a tag
// mounts it, it is refused unless andMounts, which takes those mounts out
// in the same change.
func RemoveExport(src source.Source, now time.Time, name string, andMounts bool) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	e, err := s.export(name)
	if err != nil {
		return nil, err
	}
	mounts := NFSMounts(s.p, name)
	if len(mounts) > 0 && !andMounts {
		var tags []string
		for _, m := range mounts {
			tags = append(tags, "tag:"+m.Tag)
		}
		return nil, fmt.Errorf("%s is mounted by %s: give --and-mounts to take those mounts out too, or bunkhouse nfs unmount %s --tag TAG first", name, strings.Join(tags, ", "), name)
	}
	c := &Change{Files: map[string][]byte{}}
	if err := s.removeItem(c, e.Tag, keyExports, e.Entry.Pos); err != nil {
		return nil, err
	}
	did := []string{fmt.Sprintf("tag:%s no longer exports %s", e.Tag, name)}
	for _, m := range mounts {
		if err := s.removeItem(c, m.Tag, keyMounts, m.Entry.Pos); err != nil {
			return nil, err
		}
		did = append(did, fmt.Sprintf("tag:%s no longer mounts it", m.Tag))
	}
	c.Summary = "NFS: " + strings.Join(did, ", ")
	return c, nil
}

// export is the export name, or an error that names the ones there are.
func (s *state) export(name string) (NFSExportOf, error) {
	all := NFSExports(s.p)
	if i := slices.IndexFunc(all, func(e NFSExportOf) bool { return e.Entry.Name.V == name }); i >= 0 {
		return all[i], nil
	}
	var known []string
	for _, e := range all {
		known = append(known, e.Entry.Name.V)
	}
	return NFSExportOf{}, fmt.Errorf("there is no NFS export %s%s", load.Quote(name), didYouMean(name, known))
}

func mountItem(server, export, path string) string {
	return fmt.Sprintf("- from: tag:%s\n  export: %s\n  path: %s\n", server, export, path)
}

// yamlScalar quotes an address that YAML would not read as a plain string.
func yamlScalar(s string) string {
	if strings.Contains(s, ":") {
		return `"` + s + `"`
	}
	return s
}

// file returns the tag's file as the change has it so far.
func (s *state) file(c *Change, tag string) (*tagFile, error) {
	path := TagFile(tag)
	data, ok := c.Files[path]
	if !ok {
		var err error
		if data, _, err = s.read(path); err != nil {
			return nil, err
		}
	}
	return &tagFile{path: path, lines: strings.SplitAfter(string(data), "\n")}, nil
}

// addItem adds item, a block list item written at no indent, at the end
// of the list key of the tag's file.
func (s *state) addItem(c *Change, tag, key, item string) error {
	f, err := s.file(c, tag)
	if err != nil {
		return err
	}
	if err := f.blockAdd(key, item); err != nil {
		return err
	}
	c.Files[f.path] = []byte(strings.Join(f.lines, ""))
	return nil
}

// removeItem takes out the item of the list key that starts on the line
// of at.
func (s *state) removeItem(c *Change, tag, key string, at load.Pos) error {
	if _, changed := c.Files[TagFile(tag)]; changed {
		// Positions are those of the file as it was; one change edits a
		// file once.
		return fmt.Errorf("%s would change twice in one change", TagFile(tag))
	}
	f, err := s.file(c, tag)
	if err != nil {
		return err
	}
	if err := f.blockRemove(key, at.Line-1); err != nil {
		return err
	}
	c.Files[f.path] = []byte(strings.Join(f.lines, ""))
	return nil
}

// block is the span of the top-level key's block list: its key line, the
// line after its last item, and the indent of its items. ok is false when
// the file has no such key.
func (f *tagFile) block(key string) (start, end int, indent string, err error) {
	start = f.top(key)
	if start < 0 {
		return -1, -1, "", nil
	}
	_, value, _ := strings.Cut(strings.TrimRight(f.lines[start], "\r\n"), ":")
	if v := strings.TrimSpace(value); v != "" && v != "[]" && !strings.HasPrefix(v, "#") {
		return 0, 0, "", fmt.Errorf("%s writes %s in a form the tool does not change, only a block list with an entry per item is: change it there by hand", f.path, key)
	}
	end = start + 1
	last := start + 1
	for ; end < len(f.lines); end++ {
		line := f.lines[end]
		body := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(body) == "" || strings.HasPrefix(strings.TrimSpace(body), "#") {
			continue
		}
		if !strings.HasPrefix(body, " ") && !strings.HasPrefix(body, "-") {
			break
		}
		if indent == "" {
			indent = body[:len(body)-len(strings.TrimLeft(body, " "))]
		}
		last = end + 1
	}
	return start, last, indent, nil
}

// blockAdd adds item at the end of the block list key, or adds the key at
// the end of the file.
func (f *tagFile) blockAdd(key, item string) error {
	start, end, indent, err := f.block(key)
	if err != nil {
		return err
	}
	if start < 0 {
		f.appendLines(key + ":\n" + indented(item, "  "))
		return nil
	}
	if indent == "" {
		indent = "  "
		f.lines[start] = key + ":\n"
	}
	if end > 0 && !strings.HasSuffix(f.lines[end-1], "\n") {
		f.lines[end-1] += "\n"
	}
	add := strings.SplitAfter(indented(item, indent), "\n")
	add = add[:len(add)-1]
	f.lines = slices.Insert(f.lines, end, add...)
	return nil
}

// blockRemove takes out the item of the block list key that starts on
// line i, counted from 0, and the key with its last item.
func (f *tagFile) blockRemove(key string, i int) error {
	start, end, indent, err := f.block(key)
	if err != nil {
		return err
	}
	if start < 0 || i <= start || i >= end || !strings.HasPrefix(strings.TrimLeft(f.lines[i], " "), "-") {
		return fmt.Errorf("%s writes %s in a form the tool does not change, only a block list with an entry per item is: change it there by hand", f.path, key)
	}
	j := i + 1
	for ; j < end; j++ {
		if strings.HasPrefix(f.lines[j], indent+"-") {
			break
		}
	}
	f.lines = slices.Delete(f.lines, i, j)
	end -= j - i
	for k := start + 1; k < end; k++ {
		if t := strings.TrimSpace(f.lines[k]); t != "" && !strings.HasPrefix(t, "#") {
			return nil
		}
	}
	f.lines = slices.Delete(f.lines, start, end)
	return nil
}

// indented puts indent before each line of text.
func indented(text, indent string) string {
	var b strings.Builder
	for line := range strings.SplitAfterSeq(text, "\n") {
		if line != "" {
			b.WriteString(indent + line)
		}
	}
	return b.String()
}
