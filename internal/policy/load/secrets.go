package load

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/yamlprofile"
	"bunkhouse.io/internal/sopsfile"
)

// The value rules of an entry of secrets/access.yaml. C1:
//
//   - "env_var matches ^[A-Z_][A-Z0-9_]{0,63}$, does not start with LD_, and
//     is not PATH, HOME, SHELL, USER, LOGNAME, IFS, ENV or BASH_ENV."
//   - home_link is "a path relative to each reader's home, of 1 to 4
//     segments, each matching ^[A-Za-z0-9._-]{1,64}$ and none equal to . or
//     ..".
//   - "services is a list of at most 16 systemd unit names, each matching
//     ^[A-Za-z0-9:_.@-]{1,200}\.service$."
var (
	envVar      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	pathSegment = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	unitName    = regexp.MustCompile(`^[A-Za-z0-9:_.@-]{1,200}\.service$`)
)

// refusedEnvVars are the names env_var may not be.
var refusedEnvVars = []string{"PATH", "HOME", "SHELL", "USER", "LOGNAME", "IFS", "ENV", "BASH_ENV"}

// The limits of an entry. C1: home_link has "1 to 4 segments"; "services is a
// list of at most 16 systemd unit names".
const (
	MaxHomeLinkSegments = 4
	MaxSecretServices   = 16
)

// The values of restart and status. C1: "restart is manual (the default) or
// auto"; status: "removed" "is the one value of status, which is otherwise
// left out".
const (
	RestartManual = "manual"
	RestartAuto   = "auto"
	StatusRemoved = "removed"
)

// secretKeys are the keys of an entry, in the order C1 gives them: "An
// entry's keys are in this order: generation, machines, reader_group,
// env_var, home_link, services, restart, status."
var secretKeys = []string{"generation", "machines", "reader_group", "env_var", "home_link", "services", "restart", "status"}

// secretAccess reads secrets/access.yaml and carries out the value rules of
// its section of C1 for each entry. Then, if every entry read cleanly, the
// file must equal its fixed form byte for byte: it is YAML that tools own,
// and "a person may edit it by hand, keeping that form".
//
// Whether the name of a secret follows its rule is check 2, and whether the
// tags and the group exist is check 5.
func secretAccess(r *Report, path string, data []byte) *SecretAccess {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	out := &SecretAccess{Pos: Pos{File: path}}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "secrets"}, nil)
	e, ok := top["secrets"]
	if !ok {
		return nil
	}
	out.Pos = f.entry(e)
	for _, se := range f.mapping(e.Value, "secrets") {
		if s, ok := secretEntry(f, se); ok {
			out.Secrets = append(out.Secrets, s)
		}
	}
	if f.failed {
		// A list with an entry left out would sign that secret away, so a
		// file with a blocking finding gives no list at all.
		return nil
	}
	fixedForm(f, data, RenderSecretAccess(out.Secrets))
	return out
}

// secretEntry reads one entry of secrets.
func secretEntry(f *yamlFile, e yamlprofile.Entry) (SecretEntry, bool) {
	s := SecretEntry{Pos: f.entry(e), Name: e.Key}
	what := "the secret " + Quote(e.Key)
	fields, ok := f.fields(e.Value, s.Pos, what, secretKeys[:2], secretKeys[2:])
	if !ok {
		return s, false
	}
	// "generation. A required integer, at least 1."
	if v, ok := fields["generation"]; ok {
		if g, ok := f.integer(v.Value); ok {
			if g.V < 1 {
				f.block(1, g.Pos, "%s has generation %d: generation is at least 1", what, g.V)
			}
			s.Generation = g
		}
	}
	// "machines holds 1 or more tag: references."
	if v, ok := fields["machines"]; ok {
		s.Machines = f.refs(v.Value, what+": machines", "tag")
		if v.Value.Kind == yamlprofile.Sequence && len(v.Value.Items) == 0 {
			f.block(1, f.node(v.Value), "%s has no machines: it holds 1 or more tag: references", what)
		}
	}
	// "reader_group is one group: reference, or absent. Absent means root
	// only."
	if v, ok := fields["reader_group"]; ok {
		if g, ok := f.str(v.Value); ok {
			if ref, ok := f.ref(g, what+": reader_group", "group"); ok {
				s.ReaderGroup = &ref
			}
		}
	}
	if v, ok := fields["env_var"]; ok {
		if name, ok := f.str(v.Value); ok {
			if problem := envVarProblem(name.V); problem != "" {
				f.block(1, name.Pos, "%s has env_var %s, which %s", what, Quote(name.V), problem)
			}
			s.EnvVar = name
		}
	}
	if v, ok := fields["home_link"]; ok {
		if link, ok := f.str(v.Value); ok {
			if problem := homeLinkProblem(link.V); problem != "" {
				f.block(1, link.Pos, "%s has home_link %s, which %s", what, Quote(link.V), problem)
			}
			s.HomeLink = link
		}
	}
	// "env_var and home_link need a reader_group."
	if _, ok := fields["reader_group"]; !ok {
		for _, key := range []string{"env_var", "home_link"} {
			if v, ok := fields[key]; ok {
				f.block(1, f.entry(v), "%s has %s and no reader_group: %s is for the readers of a group, so it needs a reader_group", what, key, key)
			}
		}
	}
	// Check 11: "In an entry, services has at most 16 unit names that match
	// their pattern, and restart is manual or auto."
	if v, ok := fields["services"]; ok {
		s.Services = f.strings(v.Value, what+": services")
		if len(s.Services) > MaxSecretServices {
			f.block(11, f.node(v.Value), "%s lists %d services: a secret lists at most %d", what, len(s.Services), MaxSecretServices)
		}
		for _, u := range s.Services {
			if !unitName.MatchString(u.V) {
				f.block(11, u.Pos, "%s lists the service %s, which is not a systemd unit name ending in .service (1 to 200 characters of A-Z, a-z, 0-9, \":\", \"_\", \".\", \"@\" and \"-\" before it)", what, Quote(u.V))
			}
		}
	}
	if v, ok := fields["restart"]; ok {
		if rv, ok := f.str(v.Value); ok {
			if rv.V != RestartManual && rv.V != RestartAuto {
				f.block(11, rv.Pos, "%s has restart %s: restart is manual or auto", what, Quote(rv.V))
			}
			s.Restart = rv
		}
	}
	// status: "removed" "is the one value of status".
	if v, ok := fields["status"]; ok {
		status, ok := f.oneOf(v.Value, "status", StatusRemoved)
		s.Removed = ok && status == StatusRemoved
	}
	return s, true
}

// secretFile reads secrets/<name>.sops.yaml under the SOPS profile, as far
// as it can be checked without a key. C1, check 1: "Every file parses under
// the rules above: ... the SOPS profile for secret files", and check 11:
// every secret file "obeys the SOPS profile as far as that can be checked
// without a key". The finding is the profile's rule at its line, with the
// fix: nobody writes a secret file by hand, so the fix is to write it again.
func secretFile(r *Report, fl file, data []byte) SecretFile {
	sf := SecretFile{Pos: Pos{File: fl.path}, Name: fl.name, Data: data}
	parsed, err := sopsfile.Parse(data)
	if err != nil {
		at := sf.Pos
		msg := err.Error()
		var pe *sopsfile.ProfileError
		if errors.As(err, &pe) {
			at.Line, msg = pe.Line, pe.Msg
			if at.Line > 0 {
				at.Column = 1
			}
		}
		r.Block(1, at, "the secret file breaks the SOPS profile: %s. Secret files are written by bunkhouse, not by hand: write it again with `bunkhouse secret set %s`", msg, fl.name)
		return sf
	}
	sf.Parsed = parsed
	return sf
}

// envVarProblem says what is wrong with an env_var, or "".
func envVarProblem(s string) string {
	switch {
	case !envVar.MatchString(s):
		return "is not 1 to 64 characters of A-Z, 0-9 and \"_\" that do not start with a digit"
	case strings.HasPrefix(s, "LD_"):
		return "starts with LD_, which the dynamic linker reads"
	case slices.Contains(refusedEnvVars, s):
		return "the shell or the login sets itself; " + strings.Join(refusedEnvVars, ", ") + " are refused"
	}
	return ""
}

// homeLinkProblem says what is wrong with a home_link, or "".
func homeLinkProblem(s string) string {
	segments := strings.Split(s, "/")
	if len(segments) > MaxHomeLinkSegments {
		return fmt.Sprintf("has %d segments: a home_link has 1 to %d", len(segments), MaxHomeLinkSegments)
	}
	for _, seg := range segments {
		if seg == "." || seg == ".." || !pathSegment.MatchString(seg) {
			return fmt.Sprintf("has the segment %s: each segment is 1 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\" and \"-\", and not \".\" or \"..\"", Quote(seg))
		}
	}
	return ""
}

// RenderSecretAccess writes secrets/access.yaml in its fixed form. C1,
// "Fixed form for YAML that tools own", and "secrets/access.yaml":
//
//   - "schema: 1 is the literal first line. Two-space indentation. Block style
//     only, except that an empty list is written [] and an empty mapping {}."
//   - "An entry's keys are in this order: generation, machines, reader_group,
//     env_var, home_link, services, restart, status. In the fixed form
//     services is left out when it is empty, and restart when it is manual."
//   - "Integers unquoted. Every other value double-quoted".
//   - "secrets by name in byte order. ... machines and services sorted by
//     byte value."
//
// An optional value is written when it is set: env_var and home_link when
// their Line is not 0, restart when it is not "" or manual.
func RenderSecretAccess(secrets []SecretEntry) []byte {
	var b bytes.Buffer
	b.WriteString("schema: 1\n")
	if len(secrets) == 0 {
		b.WriteString("secrets: {}\n")
		return b.Bytes()
	}
	sorted := slices.Clone(secrets)
	slices.SortStableFunc(sorted, func(x, y SecretEntry) int { return cmp.Compare(x.Name, y.Name) })
	b.WriteString("secrets:\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "  %s:\n", s.Name)
		fmt.Fprintf(&b, "    generation: %d\n", s.Generation.V)
		machines := make([]string, len(s.Machines))
		for i, m := range s.Machines {
			machines[i] = m.String()
		}
		list(&b, "machines", machines, true)
		if s.ReaderGroup != nil {
			fmt.Fprintf(&b, "    reader_group: %s\n", fixedQuote(s.ReaderGroup.String()))
		}
		if s.EnvVar.Line != 0 {
			fmt.Fprintf(&b, "    env_var: %s\n", fixedQuote(s.EnvVar.V))
		}
		if s.HomeLink.Line != 0 {
			fmt.Fprintf(&b, "    home_link: %s\n", fixedQuote(s.HomeLink.V))
		}
		services := make([]string, len(s.Services))
		for i, u := range s.Services {
			services[i] = u.V
		}
		list(&b, "services", services, false)
		if s.Restart.V != "" && s.Restart.V != RestartManual {
			fmt.Fprintf(&b, "    restart: %s\n", fixedQuote(s.Restart.V))
		}
		if s.Removed {
			fmt.Fprintf(&b, "    status: %s\n", fixedQuote(StatusRemoved))
		}
	}
	return b.Bytes()
}

// list writes a list of an entry, sorted, one item per line two spaces deeper
// than its key. An empty list is written [] when always is set, and left out
// otherwise.
func list(b *bytes.Buffer, key string, items []string, always bool) {
	if len(items) == 0 {
		if always {
			fmt.Fprintf(b, "    %s: []\n", key)
		}
		return
	}
	fmt.Fprintf(b, "    %s:\n", key)
	for _, item := range slices.Sorted(slices.Values(items)) {
		fmt.Fprintf(b, "      - %s\n", fixedQuote(item))
	}
}
