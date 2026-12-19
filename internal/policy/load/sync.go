package load

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Sync is sync.yaml: what the sync job mirrors (C1, "sync.yaml").
type Sync struct {
	Pos

	// Provider is google or microsoft.
	Provider string

	// Domain is set with google, Tenant with microsoft; each has Line 0
	// when absent.
	Domain, Tenant Value[string]

	// Include are the patterns of groups.include.
	Include []Value[string]

	// MaxRemovals is max_removals_per_run, 5 when the key is absent.
	MaxRemovals Value[int64]
}

// DefaultMaxRemovals is max_removals_per_run when sync.yaml leaves it out.
// C1: "The default is 5."
const DefaultMaxRemovals = 5

// The forms of C1, "sync.yaml".
var (
	domainForm  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	tenantForm  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	patternForm = regexp.MustCompile(`^[a-z0-9_*-]{1,64}$`)
)

// syncFile reads sync.yaml under the rules of its section of C1:
// "provider is google ... or microsoft"; "With google, domain is present and
// tenant is not"; "With microsoft, tenant is present and domain is not";
// "groups.include has 0 to 64 patterns. A pattern matches
// ^[a-z0-9_*-]{1,64}$"; "max_removals_per_run is an integer from 0 to
// 10000. The default is 5."
//
// The example writes groups with include under it; both are taken as
// optional, and an absent groups mirrors no group.
func syncFile(r *Report, path string, data []byte) *Sync {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	s := &Sync{Pos: f.node(root), MaxRemovals: Value[int64]{V: DefaultMaxRemovals}}
	top, ok := f.fields(root, f.node(root), path, []string{"schema", "provider"}, []string{"domain", "tenant", "groups", "max_removals_per_run"})
	if !ok {
		return nil
	}
	if v, ok := top["provider"]; ok {
		s.Provider, _ = f.oneOf(v.Value, "provider", "google", "microsoft")
	}
	for _, key := range []string{"domain", "tenant"} {
		v, ok := top[key]
		if !ok {
			continue
		}
		val, ok := f.str(v.Value)
		if !ok {
			continue
		}
		if key == "domain" {
			s.Domain = val
			if !domainForm.MatchString(val.V) {
				f.block(1, val.Pos, "domain is %s: it is a DNS name in lower case, ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", Quote(val.V))
			}
		} else {
			s.Tenant = val
			if !tenantForm.MatchString(val.V) {
				f.block(1, val.Pos, "tenant is %s: it is the directory's tenant ID, a GUID in lower case", Quote(val.V))
			}
		}
	}
	switch s.Provider {
	case "google":
		if s.Domain.Line == 0 {
			f.block(1, s.Pos, "provider is google and there is no domain: with google, domain is present")
		}
		if s.Tenant.Line != 0 {
			f.block(1, s.Tenant.Pos, "provider is google and tenant is set: tenant is for microsoft only")
		}
	case "microsoft":
		if s.Tenant.Line == 0 {
			f.block(1, s.Pos, "provider is microsoft and there is no tenant: with microsoft, tenant is present")
		}
		if s.Domain.Line != 0 {
			f.block(1, s.Domain.Pos, "provider is microsoft and domain is set: domain is for google only")
		}
	}
	if v, ok := top["groups"]; ok {
		if g, ok := f.fields(v.Value, f.entry(v), "groups", nil, []string{"include"}); ok {
			if inc, ok := g["include"]; ok {
				s.Include = f.strings(inc.Value, "groups.include")
				if len(s.Include) > 64 {
					f.block(1, f.entry(inc), "groups.include has %d patterns: it has 0 to 64", len(s.Include))
				}
				for _, p := range s.Include {
					if !patternForm.MatchString(p.V) {
						f.block(1, p.Pos, "the pattern %s does not match ^[a-z0-9_*-]{1,64}$", Quote(p.V))
					}
				}
			}
		}
	}
	if v, ok := top["max_removals_per_run"]; ok {
		if n, ok := f.integer(v.Value); ok {
			s.MaxRemovals = n
			if n.V > 10000 {
				f.block(1, n.Pos, "max_removals_per_run is %d: it is 0 to 10000", n.V)
			}
		}
	}
	if f.failed {
		return nil
	}
	return s
}

// MatchInclude reports whether name matches one of the patterns. C1: "A *
// stands for any run of characters that are allowed in a group name,
// including none. There is no other wildcard."
func (s *Sync) MatchInclude(name string) bool {
	for _, p := range s.Include {
		if globMatch(p.V, name) {
			return true
		}
	}
	return false
}

// globMatch matches name against a pattern whose only wildcard is *, which
// stands for a run of characters allowed in a group name.
func globMatch(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	rest := name[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(rest, mid)
		if i < 0 {
			return false
		}
		if !groupChars(rest[:i]) {
			return false
		}
		rest = rest[i+len(mid):]
	}
	if !strings.HasSuffix(rest, last) {
		return false
	}
	return groupChars(rest[:len(rest)-len(last)])
}

// groupChars reports whether every character of s is allowed in a group
// name: a-z, 0-9, _ and -.
func groupChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// idpGroups reads people/idp-groups.yaml and carries out the rules of its
// section: gid, idp_id, status and members are present; idp_id and
// idp_email have their forms; status is active or removed; a removed group
// has members: []; members are user: references. Then, if every entry read
// cleanly, the file must equal its fixed form byte for byte.
//
// The groups are returned as Groups with Mirrored set, so that every rule
// on groups (names, IDs, references) covers them.
func idpGroups(r *Report, path string, data []byte) []Group {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "groups"}, nil)
	e, ok := top["groups"]
	if !ok {
		return nil
	}
	var out []Group
	for _, ge := range f.mapping(e.Value, "groups") {
		g := Group{Pos: f.entry(ge), Name: ge.Key, Mirrored: true}
		what := "the mirrored group " + Quote(ge.Key)
		fields, ok := f.fields(ge.Value, g.Pos, what, []string{"gid", "idp_id", "status", "members"}, []string{"idp_email"})
		if !ok {
			continue
		}
		if v, ok := fields["gid"]; ok {
			g.GID, _ = f.integer(v.Value)
		}
		if v, ok := fields["idp_id"]; ok {
			if id, ok := f.str(v.Value); ok {
				if !idpID.MatchString(id.V) {
					f.block(1, id.Pos, "idp_id is %s: it is 1 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\" and \"-\"", Quote(id.V))
				}
				g.IDPID = id
			}
		}
		if v, ok := fields["idp_email"]; ok {
			if email, ok := f.str(v.Value); ok {
				if problem := emailProblem(email.V); problem != "" {
					f.block(1, email.Pos, "the idp_email %s %s", Quote(email.V), problem)
				}
				g.IDPEmail = email
			}
		}
		if v, ok := fields["status"]; ok {
			g.Status, _ = f.oneOf(v.Value, "status", "active", "removed")
		}
		if v, ok := fields["members"]; ok {
			g.Members = f.refs(v.Value, "members of "+Quote(ge.Key), "user")
			if g.Status == "removed" && len(g.Members) > 0 {
				f.block(1, f.entry(v), "%s is removed and has members: a group that disappears from the identity provider stays with status: \"removed\" and members: []", what)
			}
		}
		out = append(out, g)
	}
	if !f.failed {
		fixedForm(f, data, RenderIDPGroups(out))
	}
	return out
}

// RenderIDPGroups writes people/idp-groups.yaml in its fixed form: the
// rules of "Fixed form for YAML that tools own", with groups in ascending
// gid order and members sorted by byte value.
func RenderIDPGroups(groups []Group) []byte {
	var b bytes.Buffer
	b.WriteString("schema: 1\n")
	if len(groups) == 0 {
		b.WriteString("groups: {}\n")
		return b.Bytes()
	}
	sorted := slices.Clone(groups)
	slices.SortStableFunc(sorted, func(a, b Group) int { return cmp.Compare(a.GID.V, b.GID.V) })
	b.WriteString("groups:\n")
	for _, g := range sorted {
		fmt.Fprintf(&b, "  %s:\n", g.Name)
		fmt.Fprintf(&b, "    gid: %d\n", g.GID.V)
		fmt.Fprintf(&b, "    idp_id: %s\n", fixedQuote(g.IDPID.V))
		if g.IDPEmail.Line != 0 {
			fmt.Fprintf(&b, "    idp_email: %s\n", fixedQuote(g.IDPEmail.V))
		}
		fmt.Fprintf(&b, "    status: %s\n", fixedQuote(g.Status))
		if len(g.Members) == 0 {
			b.WriteString("    members: []\n")
			continue
		}
		members := make([]string, len(g.Members))
		for i, m := range g.Members {
			members[i] = m.String()
		}
		slices.Sort(members)
		b.WriteString("    members:\n")
		for _, m := range members {
			fmt.Fprintf(&b, "      - %s\n", fixedQuote(m))
		}
	}
	return b.Bytes()
}

// ValidTenant reports whether s is a tenant as sync.yaml takes it: a GUID
// in lower case.
func ValidTenant(s string) bool { return tenantForm.MatchString(s) }
