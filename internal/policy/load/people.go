package load

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// idpID is the form of an idp_id. C1, "people/people.yaml": "1 to 64
// characters of [A-Za-z0-9._-]".
var idpID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// people reads people/people.yaml and carries out the rules of its section
// for each entry: uid, subid_start, name and status are present ("Every
// person gets" a sub-ID block); name, email and idp_id have their forms;
// status is active or removed; removed_at "is present exactly when status
// is removed". Then, if every entry read cleanly, the file must equal its
// fixed form byte for byte: "bunkhouse check re-renders the file and fails
// if the bytes differ."
//
// Whether email and idp_id must be present depends on sync.yaml, which is
// check 3; names are check 2 and IDs check 3.
func people(r *Report, path string, data []byte) []Person {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "people"}, nil)
	e, ok := top["people"]
	if !ok {
		return nil
	}
	var out []Person
	for _, pe := range f.mapping(e.Value, "people") {
		if p, ok := person(f, pe); ok {
			out = append(out, p)
		}
	}
	if !f.failed {
		fixedForm(f, data, RenderPeople(out))
	}
	return out
}

// person reads one entry of people.
func person(f *yamlFile, e yamlprofile.Entry) (Person, bool) {
	p := Person{Pos: f.entry(e), Username: e.Key}
	fields, ok := f.fields(e.Value, p.Pos, "the person "+Quote(e.Key),
		[]string{"uid", "subid_start", "name", "status"},
		[]string{"email", "idp_id", "removed_at"})
	if !ok {
		return p, false
	}
	if v, ok := fields["uid"]; ok {
		p.UID, _ = f.integer(v.Value)
	}
	if v, ok := fields["subid_start"]; ok {
		p.SubIDStart, _ = f.integer(v.Value)
	}
	if v, ok := fields["name"]; ok {
		if name, ok := f.text(v.Value); ok {
			if problem := displayName(name); problem != "" {
				f.block(1, f.node(v.Value), "the display name %s %s", Quote(name), problem)
			}
			p.Name = name
		}
	}
	if v, ok := fields["email"]; ok {
		if email, ok := f.str(v.Value); ok {
			if problem := emailProblem(email.V); problem != "" {
				f.block(1, email.Pos, "the email %s %s", Quote(email.V), problem)
			}
			p.Email = email
		}
	}
	if v, ok := fields["idp_id"]; ok {
		if id, ok := f.str(v.Value); ok {
			if !idpID.MatchString(id.V) {
				f.block(1, id.Pos, "idp_id is %s: it is 1 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\" and \"-\"", Quote(id.V))
			}
			p.IDPID = id
		}
	}
	if v, ok := fields["status"]; ok {
		p.Status, _ = f.oneOf(v.Value, "status", "active", "removed")
	}
	removedAt, hasRemovedAt := fields["removed_at"]
	if hasRemovedAt {
		if t, ok := f.timestamp(removedAt.Value); ok {
			p.RemovedAt = t.V
		}
	}
	switch {
	case p.Status == "removed" && !hasRemovedAt:
		f.block(1, p.Pos, "the person %s is removed and has no removed_at: removed_at is present exactly when status is removed", Quote(p.Username))
	case p.Status == "active" && hasRemovedAt:
		f.block(1, f.entry(removedAt), "the person %s is active and has removed_at: removed_at is present exactly when status is removed", Quote(p.Username))
	}
	return p, true
}

// displayName checks a display name. C1, "people/people.yaml": "UTF-8, 1 to
// 128 bytes, with no :, no control character (U+0000 to U+001F and U+007F to
// U+009F), neither of the Unicode line and paragraph separators (U+2028,
// U+2029), and no character that changes the direction of text (U+202A to
// U+202E, U+2066 to U+2069)." It returns what is wrong, or "".
func displayName(s string) string {
	if len(s) < 1 || len(s) > 128 {
		return fmt.Sprintf("is %d bytes: a display name is 1 to 128 bytes", len(s))
	}
	// The characters are refused for the whole file by yamlprofile.Parse,
	// which a display name has passed.
	if strings.Contains(s, ":") {
		return "holds a \":\", which a display name may not"
	}
	return ""
}

// emailProblem checks an email. C1: "3 to 254 printable ASCII characters
// with exactly one @, no space, and at least one character on each side of
// the @." The value is already printable ASCII.
func emailProblem(s string) string {
	local, domain, _ := strings.Cut(s, "@")
	switch {
	case len(s) < 3 || len(s) > 254:
		return "is not 3 to 254 characters long"
	case strings.Count(s, "@") != 1:
		return "does not have exactly one @"
	case strings.Contains(s, " "):
		return "holds a space"
	case local == "" || domain == "":
		return "has nothing on one side of the @"
	}
	return ""
}

// RenderPeople writes people/people.yaml in its fixed form. C1, "Fixed form
// for YAML that tools own": "schema: 1 is the literal first line. Two-space
// indentation. ... Keys in the order shown in this document. An optional key
// that is unset is left out. Integers unquoted. Every other value
// double-quoted, escaping only " and \. ... No comments, no blank lines, no
// trailing spaces. People in ascending uid order".
//
// An optional value is written when its Line is not 0, or, for removed_at,
// when it is not the zero time.
func RenderPeople(people []Person) []byte {
	var b bytes.Buffer
	b.WriteString("schema: 1\n")
	if len(people) == 0 {
		b.WriteString("people: {}\n")
		return b.Bytes()
	}
	sorted := slices.Clone(people)
	slices.SortStableFunc(sorted, func(a, b Person) int { return cmp.Compare(a.UID.V, b.UID.V) })
	b.WriteString("people:\n")
	for _, p := range sorted {
		fmt.Fprintf(&b, "  %s:\n", p.Username)
		fmt.Fprintf(&b, "    uid: %d\n", p.UID.V)
		fmt.Fprintf(&b, "    subid_start: %d\n", p.SubIDStart.V)
		fmt.Fprintf(&b, "    name: %s\n", fixedQuote(p.Name))
		if p.Email.Line != 0 {
			fmt.Fprintf(&b, "    email: %s\n", fixedQuote(p.Email.V))
		}
		if p.IDPID.Line != 0 {
			fmt.Fprintf(&b, "    idp_id: %s\n", fixedQuote(p.IDPID.V))
		}
		fmt.Fprintf(&b, "    status: %s\n", fixedQuote(p.Status))
		if !p.RemovedAt.IsZero() {
			fmt.Fprintf(&b, "    removed_at: %s\n", fixedQuote(p.RemovedAt.UTC().Format("2006-01-02T15:04:05Z")))
		}
	}
	return b.Bytes()
}

// fixedQuote writes a value in double quotes, "escaping only " and \".
func fixedQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// fixedForm compares a file that tools own with its rendering and reports
// the first line that differs. C1: "People do not edit it by hand, except
// secrets/access.yaml, which a person may edit by hand as long as it stays in
// that form."
func fixedForm(f *yamlFile, data, want []byte) {
	if bytes.Equal(data, want) {
		return
	}
	got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	exp := strings.Split(strings.TrimSuffix(string(want), "\n"), "\n")
	for i := 0; ; i++ {
		var g, w string
		if i < len(got) {
			g = got[i]
		}
		if i < len(exp) {
			w = exp[i]
		}
		if g != w || i >= len(got) || i >= len(exp) {
			rule := "the tools write the whole file, and it is not edited by hand"
			if f.path == "secrets/access.yaml" {
				rule = "bunkhouse secret writes the whole file, and an edit by hand keeps this form"
			}
			f.block(1, f.at(i+1, 1), "%s is not in the fixed form that tools write: this line is %s and the fixed form has %s; %s", f.path, Quote(g), Quote(w), rule)
			return
		}
	}
}

// DisplayNameProblem says what is wrong with a display name under C1's rule
// for name, or returns "". It makes the whole rule, the characters a file
// could not hold included.
func DisplayNameProblem(s string) string {
	for _, r := range s {
		switch {
		case r < 0x20, r >= 0x7f && r <= 0x9f:
			return "holds a control character"
		case r == 0x2028 || r == 0x2029:
			return "holds a line or paragraph separator"
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return "holds a character that changes the direction of text"
		case r == 0xfeff:
			return "holds a byte order mark"
		case r == 0xfffe || r == 0xffff:
			return "holds U+FFFE or U+FFFF, which are not characters"
		case r == utf8.RuneError:
			return "is not UTF-8"
		}
	}
	return displayName(s)
}

// EmailProblem says what is wrong with an email under C1's rule, or
// returns "".
func EmailProblem(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "is not printable ASCII"
		}
	}
	return emailProblem(s)
}

// ValidIDPID reports whether s has the form of an idp_id.
func ValidIDPID(s string) bool { return idpID.MatchString(s) }
